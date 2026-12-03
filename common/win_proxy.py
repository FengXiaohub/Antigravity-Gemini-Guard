"""Windows network adapter: WinINet registry proxy, ProxyOverride repair, TUN detection, curl probe."""

import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from common.helper_state import StateError, is_reparse_or_symlink, write_json
from common.proxy_discovery import (
    COMMON_PORTS,
    DEFAULT_PROBE_TIMEOUT,
    DEFAULT_PROBE_URLS,
    ProxyEndpoint,
    SOCKS_FIRST_PORTS,
    is_loopback_host,
    is_tcp_port_open,
)

try:
    import winreg
except ImportError:  # Non-Windows (macOS/Linux test host)
    winreg = None


WINDOWS_INTERNET_SETTINGS_SUBKEY = r'Software\Microsoft\Windows\CurrentVersion\Internet Settings'
WINDOWS_COMMON_PORTS: Tuple[int, ...] = COMMON_PORTS + (12334, 10810)
WINDOWS_REQUIRED_BYPASS_ENTRIES: Tuple[str, ...] = (
    'localhost',
    '127.*',
    '127.0.0.1',
    '[::1]',
    '<local>',
)

# WinINet option constants for broadcasting registry proxy changes
_INTERNET_OPTION_REFRESH = 37
_INTERNET_OPTION_SETTINGS_CHANGED = 39

# Windows process creation flag to suppress console window flash
_CREATE_NO_WINDOW = 0x08000000

# IP Helper interface types (ipifcons.h)
IF_TYPE_ETHERNET_CSMACD = 6
IF_TYPE_PPP = 23
IF_TYPE_SOFTWARE_LOOPBACK = 24
IF_TYPE_PROP_VIRTUAL = 53
IF_TYPE_TUNNEL = 131

_TUN_INCLUDE_KEYWORDS: Tuple[str, ...] = (
    'wintun',
    'wireguard',
    'tap-windows',
    'tap-win',
    'openvpn',
    'clash',
    'mihomo',
    'sing-box',
    'singbox',
    'letsvpn',
    'astrill',
    'nekobox',
    'nekoray',
    'flclash',
    'v2ray',
    'shadowsocks',
    'tailscale',
    'zerotier',
    'mullvad',
    'nordlynx',
    'protonvpn',
    'surfshark',
    'expressvpn',
    'anyconnect',
    'globalprotect',
    'fortinet',
    'fortissl',
    'pulse secure',
    'pptp',
    'l2tp',
    'sstp',
    'ikev2',
)

_TUN_WORD_BOUNDARY_RE = re.compile(r'(?<![a-z0-9])(tun|vpn)(?![a-z])', re.IGNORECASE)

_PPPOE_NON_VPN_KEYWORDS: Tuple[str, ...] = (
    'pppoe',
    '宽带',
    'broadband',
)

_TUN_EXCLUDE_KEYWORDS: Tuple[str, ...] = (
    'teredo',
    'isatap',
    '6to4',
    'ip-https',
    'iphttps',
    'kernel debug',
    'hyper-v',
    'vethernet',
    'wsl',
    'docker',
    'vmware',
    'virtualbox',
    'bluetooth',
    'loopback',
    'npcap',
)


def _canonical_loopback(host: str) -> str:
    cleaned = host.strip().lower()
    if cleaned.startswith('[') and cleaned.endswith(']'):
        cleaned = cleaned[1:-1]
    if cleaned == 'localhost':
        return '127.0.0.1'
    if not is_loopback_host(cleaned):
        raise ValueError(f'non-loopback proxy host rejected: {host}')
    return cleaned


def _parse_single_win_proxy_entry(raw_value: str, default_scheme: str, source: str) -> Optional[ProxyEndpoint]:
    text = raw_value.strip()
    if not text:
        return None
    if '://' in text:
        parsed = urlsplit(text)
        raw_scheme = parsed.scheme.lower()
        if raw_scheme in ('http', 'https'):
            scheme = 'http'
        elif raw_scheme in ('socks', 'socks5', 'socks5h', 'socks4', 'socks4a'):
            scheme = 'socks5'
        else:
            return None
        host = parsed.hostname
        try:
            port = parsed.port
        except ValueError:
            return None
    else:
        scheme = default_scheme
        candidate = f'http://{text}'
        parsed = urlsplit(candidate)
        host = parsed.hostname
        try:
            port = parsed.port
        except ValueError:
            return None

    if not host or port is None or port < 1 or port > 65535:
        return None
    try:
        canonical = _canonical_loopback(host)
        return ProxyEndpoint(scheme=scheme, host=canonical, port=port, source=source)
    except ValueError:
        return None


def parse_windows_proxy_server(proxy_server: str, proxy_enable: int = 1) -> List[ProxyEndpoint]:
    """
    Parse Windows `Internet Settings` `ProxyServer` value into loopback `ProxyEndpoint` entries.

    Supports both unified syntax (`127.0.0.1:7897`, `socks5://127.0.0.1:10808`) and
    per-protocol syntax (`http=127.0.0.1:7897;https=127.0.0.1:7897;socks=127.0.0.1:7898`).
    """
    if int(proxy_enable or 0) != 1:
        return []
    raw = (proxy_server or '').strip()
    if not raw:
        return []

    results: List[ProxyEndpoint] = []
    seen = set()

    def add(ep: Optional[ProxyEndpoint]) -> None:
        if ep is None:
            return
        sig = (ep.scheme, ep.host, ep.port)
        if sig not in seen:
            seen.add(sig)
            results.append(ep)

    if '=' in raw:
        proto_map: Dict[str, str] = {}
        for item in raw.split(';'):
            part = item.strip()
            if not part or '=' not in part:
                continue
            k, v = part.split('=', 1)
            proto_map[k.strip().lower()] = v.strip()

        ordered_keys = (
            ('http', 'http', 'winreg-http'),
            ('https', 'http', 'winreg-https'),
            ('socks', 'socks5', 'winreg-socks'),
            ('socks5', 'socks5', 'winreg-socks'),
        )
        for key, scheme, source in ordered_keys:
            if key in proto_map:
                add(_parse_single_win_proxy_entry(proto_map[key], scheme, source))
    else:
        for chunk in raw.split(';'):
            part = chunk.strip()
            if part:
                add(_parse_single_win_proxy_entry(part, 'http', 'winreg-proxy'))

    return results


def _parse_proxy_enable(val: Any) -> int:
    """Parse HKCU ProxyEnable tolerantly across DWORD, REG_BINARY, or malformed string values."""
    if val is None:
        return 0
    if isinstance(val, bool):
        return 1 if val else 0
    if isinstance(val, int):
        return val
    if isinstance(val, (bytes, bytearray)):
        if not val:
            return 0
        return int.from_bytes(val[:4], 'little', signed=False)
    if isinstance(val, str):
        cleaned = val.strip().lower()
        if not cleaned:
            return 0
        if cleaned.isdigit():
            try:
                return int(cleaned)
            except ValueError:
                return 0
        if cleaned in ('true', 'on'):
            return 1
        return 0
    try:
        return int(val)
    except (ValueError, TypeError):
        return 0


def read_windows_internet_settings(
    reg_reader: Optional[Callable[[], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Read HKCU Windows Internet Settings proxy keys safely."""
    if reg_reader is not None:
        data = reg_reader()
        return {
            'ProxyEnable': _parse_proxy_enable(data.get('ProxyEnable', 0)),
            'ProxyServer': str(data.get('ProxyServer', '') or ''),
            'ProxyOverride': str(data.get('ProxyOverride', '') or ''),
            'AutoConfigURL': str(data.get('AutoConfigURL', '') or ''),
        }

    result: Dict[str, Any] = {
        'ProxyEnable': 0,
        'ProxyServer': '',
        'ProxyOverride': '',
        'AutoConfigURL': '',
    }
    if winreg is None:
        return result

    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            WINDOWS_INTERNET_SETTINGS_SUBKEY,
            0,
            winreg.KEY_READ,
        ) as key:
            for name in ('ProxyEnable', 'ProxyServer', 'ProxyOverride', 'AutoConfigURL'):
                try:
                    val, _ = winreg.QueryValueEx(key, name)
                    if name == 'ProxyEnable':
                        result[name] = _parse_proxy_enable(val)
                    else:
                        result[name] = str(val or '')
                except FileNotFoundError:
                    pass
    except OSError:
        pass
    return result


def _write_windows_proxy_override_registry(value: str) -> None:
    if winreg is None:
        raise OSError('winreg unavailable on non-Windows platform')
    with winreg.CreateKeyEx(
        winreg.HKEY_CURRENT_USER,
        WINDOWS_INTERNET_SETTINGS_SUBKEY,
        0,
        winreg.KEY_SET_VALUE,
    ) as key:
        winreg.SetValueEx(key, 'ProxyOverride', 0, winreg.REG_SZ, value)


def notify_wininet_proxy_changed() -> bool:
    """Broadcast WinINet settings refresh so running apps observe ProxyOverride updates."""
    if os.name != 'nt':
        return False
    try:
        wininet = ctypes.windll.wininet
        ok1 = bool(wininet.InternetSetOptionW(None, _INTERNET_OPTION_SETTINGS_CHANGED, None, 0))
        ok2 = bool(wininet.InternetSetOptionW(None, _INTERNET_OPTION_REFRESH, None, 0))
        return ok1 and ok2
    except (OSError, AttributeError):
        return False


def normalize_windows_proxy_override(raw_override: str) -> str:
    """
    Normalize Windows `ProxyOverride` string while preserving private/corporate rules.

    Splits malformed comma/newline/semicolon-glued tokens, deduplicates case-insensitively,
    ensures loopback entries (`localhost`, `127.*`, `127.0.0.1`, `[::1]`, `<local>`) exist,
    and places `<local>` last per WinINet convention.
    """
    tokens: List[str] = []
    seen_lower = set()
    has_local_sentinel = False

    normalized_sep = (raw_override or '').replace('，', ';').replace(',', ';')
    for piece in normalized_sep.split(';'):
        for sub in piece.split():
            cleaned = sub.strip().strip('"\'')
            if not cleaned:
                continue
            low = cleaned.lower()
            if low == '<local>':
                has_local_sentinel = True
                continue
            if low not in seen_lower:
                seen_lower.add(low)
                tokens.append(cleaned)

    for required in WINDOWS_REQUIRED_BYPASS_ENTRIES:
        if required == '<local>':
            has_local_sentinel = True
            continue
        low = required.lower()
        if low not in seen_lower:
            seen_lower.add(low)
            tokens.append(required)

    if has_local_sentinel:
        tokens.append('<local>')
    return ';'.join(tokens)


def proxy_override_backup_path(state_dir: Path) -> Path:
    return Path(state_dir) / 'proxyoverride-backup.json'


def repair_windows_proxy_override(
    reg_reader: Optional[Callable[[], Dict[str, Any]]] = None,
    reg_writer: Optional[Callable[[str], None]] = None,
    notify_wininet: Optional[Callable[[], bool]] = None,
    state_dir: Optional[Path] = None,
    force: bool = False,
) -> Dict[str, Any]:
    """
    Ensure Windows `ProxyOverride` protects loopback traffic without leaking private domains.

    Skips registry mutation when manual proxy and PAC are both inactive (unless *force* is True)
    or when the user explicitly configured `<-loopback>` (e.g. Fiddler capture). When *state_dir*
    is provided, records the original value in `proxyoverride-backup.json` once so uninstall can
    safely restore it if unmodified externally.
    """
    settings = read_windows_internet_settings(reg_reader=reg_reader)
    current = settings.get('ProxyOverride', '')
    had_pac = bool((settings.get('AutoConfigURL') or '').strip())
    proxy_enabled = bool(settings.get('ProxyEnable'))
    current_tokens = [x for x in current.replace(',', ';').split(';') if x.strip()]

    if not force and not proxy_enabled and not had_pac:
        return {
            'repaired': False,
            'entry_count': len(current_tokens),
            'had_pac': had_pac,
            'skipped_reason': 'proxy_disabled',
            'error': None,
        }

    if '<-loopback>' in current.lower():
        return {
            'repaired': False,
            'entry_count': len(current_tokens),
            'had_pac': had_pac,
            'skipped_reason': 'explicit_no_loopback',
            'error': None,
        }

    normalized = normalize_windows_proxy_override(current)
    entry_count = len([x for x in normalized.split(';') if x])

    if current.strip() == normalized:
        return {
            'repaired': False,
            'entry_count': entry_count,
            'had_pac': had_pac,
            'error': None,
        }

    writer = _write_windows_proxy_override_registry if reg_writer is None else reg_writer
    notifier = notify_wininet_proxy_changed if notify_wininet is None else notify_wininet
    try:
        writer(normalized)
        notifier()
    except OSError as exc:
        return {
            'repaired': False,
            'entry_count': entry_count,
            'had_pac': had_pac,
            'error': type(exc).__name__,
        }

    if state_dir is not None:
        backup_path = proxy_override_backup_path(Path(state_dir))
        if not is_reparse_or_symlink(backup_path) and not is_reparse_or_symlink(backup_path.parent):
            original_val = current
            if backup_path.is_file():
                try:
                    existing = json.loads(backup_path.read_text(encoding='utf-8'))
                    if (
                        isinstance(existing, dict)
                        and 'original' in existing
                        and str(existing.get('written', '')).strip() == current.strip()
                    ):
                        original_val = str(existing['original'])
                except (OSError, ValueError):
                    pass
            try:
                write_json(backup_path, {'original': original_val, 'written': normalized})
            except (OSError, StateError):
                pass
    return {
        'repaired': True,
        'entry_count': entry_count,
        'had_pac': had_pac,
        'error': None,
    }


def restore_windows_proxy_override(
    state_dir: Path,
    reg_reader: Optional[Callable[[], Dict[str, Any]]] = None,
    reg_writer: Optional[Callable[[str], None]] = None,
    notify_wininet: Optional[Callable[[], bool]] = None,
) -> Dict[str, Any]:
    """Restore backed-up `ProxyOverride` if current registry value still matches what we wrote."""
    backup_path = proxy_override_backup_path(Path(state_dir))
    if is_reparse_or_symlink(backup_path) or not backup_path.is_file():
        return {'restored': False, 'reason': 'no_backup', 'error': None}
    try:
        data = json.loads(backup_path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {'restored': False, 'reason': 'invalid_backup', 'error': None}
    if not isinstance(data, dict) or 'original' not in data or 'written' not in data:
        return {'restored': False, 'reason': 'invalid_backup', 'error': None}

    original = str(data['original'])
    written = str(data['written'])
    settings = read_windows_internet_settings(reg_reader=reg_reader)
    current = settings.get('ProxyOverride', '')

    if current.strip() != written.strip():
        try:
            backup_path.unlink()
        except OSError:
            pass
        return {'restored': False, 'reason': 'modified_externally', 'error': None}

    writer = _write_windows_proxy_override_registry if reg_writer is None else reg_writer
    notifier = notify_wininet_proxy_changed if notify_wininet is None else notify_wininet
    try:
        writer(original)
        notifier()
    except OSError as exc:
        return {'restored': False, 'reason': 'write_failed', 'error': type(exc).__name__}

    try:
        backup_path.unlink()
    except OSError:
        pass
    return {'restored': True, 'reason': 'ok', 'error': None}


def _matches_tun_keyword(combined: str) -> bool:
    return any(kw in combined for kw in _TUN_INCLUDE_KEYWORDS) or bool(
        _TUN_WORD_BOUNDARY_RE.search(combined)
    )


def is_tun_vpn_adapter(if_type: int, name: str, description: str) -> bool:
    """Return True if an interface descriptor represents an active VPN / TUN virtual NIC."""
    combined = f'{name or ""} {description or ""}'.strip().lower()
    if if_type == IF_TYPE_SOFTWARE_LOOPBACK:
        return False
    if any(excl in combined for excl in _TUN_EXCLUDE_KEYWORDS):
        return False
    if if_type == IF_TYPE_PPP:
        if any(pppoe in combined for pppoe in _PPPOE_NON_VPN_KEYWORDS):
            return False
        return _matches_tun_keyword(combined)
    if _matches_tun_keyword(combined):
        return True
    if if_type == IF_TYPE_TUNNEL:
        return True
    return False


def _inspect_windows_default_route_iphlpapi() -> Optional[Tuple[int, str, str]]:
    """
    Query default route adapter `(if_type, friendly_name, description)` via iphlpapi.dll.

    Zero-subprocess lookup (<1 ms) safe for 2-second polling loops.
    """
    if os.name != 'nt':
        return None
    try:
        iphlpapi = ctypes.windll.iphlpapi
    except (OSError, AttributeError):
        return None

    class _MIB_IPFORWARDROW(ctypes.Structure):
        _fields_ = [
            ('dwForwardDest', wintypes.DWORD),
            ('dwForwardMask', wintypes.DWORD),
            ('dwForwardPolicy', wintypes.DWORD),
            ('dwForwardNextHop', wintypes.DWORD),
            ('dwForwardIfIndex', wintypes.DWORD),
            ('dwForwardType', wintypes.DWORD),
            ('dwForwardProto', wintypes.DWORD),
            ('dwForwardAge', wintypes.DWORD),
            ('dwForwardNextHopAS', wintypes.DWORD),
            ('dwForwardMetric1', wintypes.DWORD),
            ('dwForwardMetric2', wintypes.DWORD),
            ('dwForwardMetric3', wintypes.DWORD),
            ('dwForwardMetric4', wintypes.DWORD),
            ('dwForwardMetric5', wintypes.DWORD),
        ]

    # 8.8.8.8 in network byte order = 0x08080808
    row = _MIB_IPFORWARDROW()
    iphlpapi.GetBestRoute.argtypes = [
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(_MIB_IPFORWARDROW),
    ]
    iphlpapi.GetBestRoute.restype = wintypes.DWORD
    rc = iphlpapi.GetBestRoute(wintypes.DWORD(0x08080808), wintypes.DWORD(0), ctypes.byref(row))
    if rc != 0 or row.dwForwardIfIndex == 0:
        return None
    if_index = int(row.dwForwardIfIndex)

    class _GUID(ctypes.Structure):
        _fields_ = [
            ('Data1', wintypes.DWORD),
            ('Data2', wintypes.WORD),
            ('Data3', wintypes.WORD),
            ('Data4', ctypes.c_ubyte * 8),
        ]

    # MIB_IF_ROW2 lookup via GetIfEntry2 for friendly alias, description, and IANA type
    class _MIB_IF_ROW2(ctypes.Structure):
        _fields_ = [
            ('InterfaceLuid', ctypes.c_uint64),
            ('InterfaceIndex', wintypes.DWORD),
            ('InterfaceGuid', _GUID),
            ('Alias', ctypes.c_wchar * 257),
            ('Description', ctypes.c_wchar * 257),
            ('PhysicalAddressLength', wintypes.DWORD),
            ('PhysicalAddress', ctypes.c_ubyte * 32),
            ('PermanentPhysicalAddress', ctypes.c_ubyte * 32),
            ('Mtu', wintypes.DWORD),
            ('Type', wintypes.DWORD),
            ('TunnelType', wintypes.DWORD),
            ('MediaType', wintypes.DWORD),
            ('PhysicalMediumType', wintypes.DWORD),
            ('AccessType', wintypes.DWORD),
            ('DirectionType', wintypes.DWORD),
            ('InterfaceAndOperStatusFlags', ctypes.c_ubyte),
            ('OperStatus', wintypes.DWORD),
            ('AdminStatus', wintypes.DWORD),
            ('MediaConnectState', wintypes.DWORD),
            ('NetworkGuid', _GUID),
            ('ConnectionType', wintypes.DWORD),
            ('TransmitLinkSpeed', ctypes.c_uint64),
            ('ReceiveLinkSpeed', ctypes.c_uint64),
            ('InOctets', ctypes.c_uint64),
            ('InUcastPkts', ctypes.c_uint64),
            ('InNUcastPkts', ctypes.c_uint64),
            ('InDiscards', ctypes.c_uint64),
            ('InErrors', ctypes.c_uint64),
            ('InUnknownProtos', ctypes.c_uint64),
            ('InUcastOctets', ctypes.c_uint64),
            ('InMulticastOctets', ctypes.c_uint64),
            ('InBroadcastOctets', ctypes.c_uint64),
            ('OutOctets', ctypes.c_uint64),
            ('OutUcastPkts', ctypes.c_uint64),
            ('OutNUcastPkts', ctypes.c_uint64),
            ('OutDiscards', ctypes.c_uint64),
            ('OutErrors', ctypes.c_uint64),
            ('OutUcastOctets', ctypes.c_uint64),
            ('OutMulticastOctets', ctypes.c_uint64),
            ('OutBroadcastOctets', ctypes.c_uint64),
            ('OutQLen', ctypes.c_uint64),
        ]

    if_row = _MIB_IF_ROW2()
    if_row.InterfaceIndex = if_index
    iphlpapi.GetIfEntry2.argtypes = [ctypes.POINTER(_MIB_IF_ROW2)]
    iphlpapi.GetIfEntry2.restype = wintypes.DWORD
    rc2 = iphlpapi.GetIfEntry2(ctypes.byref(if_row))
    if rc2 != 0:
        return None
    return (int(if_row.Type), str(if_row.Alias or ''), str(if_row.Description or ''))


def detect_windows_tun_vpn(
    route_inspector: Optional[Callable[[], Optional[Tuple[int, str, str]]]] = None,
) -> Optional[str]:
    """Return active VPN/TUN adapter label if it owns Windows default route, else None."""
    inspector = _inspect_windows_default_route_iphlpapi if route_inspector is None else route_inspector
    try:
        info = inspector()
    except OSError:
        return None
    if not info:
        return None
    if_type, alias, desc = info
    if is_tun_vpn_adapter(if_type, alias, desc):
        return (alias or desc or f'iftype-{if_type}').strip()
    return None


def resolve_windows_system_exe(*rel_parts: str) -> str:
    """Resolve a trusted Windows System32 executable path using %SystemRoot%."""
    sys_root = os.environ.get('SystemRoot', r'C:\Windows') or r'C:\Windows'
    return str(Path(sys_root).joinpath('System32', *rel_parts))


def resolve_windows_powershell_path() -> str:
    """Locate Windows PowerShell 5.1 under System32 without searching CWD or user PATH."""
    return resolve_windows_system_exe('WindowsPowerShell', 'v1.0', 'powershell.exe')


def resolve_windows_schtasks_path() -> str:
    """Locate schtasks.exe under System32 without searching CWD or user PATH."""
    return resolve_windows_system_exe('schtasks.exe')


def resolve_windows_cmd_path() -> str:
    """Locate cmd.exe under System32 without searching CWD or user PATH."""
    return resolve_windows_system_exe('cmd.exe')


def resolve_windows_curl_path() -> str:
    """Locate built-in Windows 10/11 System32 curl.exe safely."""
    system_curl = Path(resolve_windows_system_exe('curl.exe'))
    if os.name == 'nt':
        return str(system_curl)
    found = shutil.which('curl.exe') or shutil.which('curl')
    if found:
        return found
    return str(system_curl)


def _run_windows_curl_status(
    url: str,
    args: Sequence[str],
    run: Callable,
    timeout: float,
    stdin_bytes: Optional[bytes] = None,
    curl_path: Optional[str] = None,
) -> bool:
    binary = resolve_windows_curl_path() if curl_path is None else curl_path
    cmd = [
        binary,
        '-sS',
        '--connect-timeout',
        '2',
        '--max-time',
        str(timeout),
        '-o',
        'NUL',
        '-w',
        '%{http_code}',
    ]
    cmd.extend(args)
    cmd.append(url)
    kwargs: Dict[str, Any] = {
        'capture_output': True,
        'timeout': timeout + 2.0,
        'check': False,
    }
    if os.name == 'nt':
        kwargs['creationflags'] = _CREATE_NO_WINDOW
    if stdin_bytes is not None:
        kwargs['input'] = stdin_bytes
    try:
        completed = run(cmd, **kwargs)
    except (OSError, subprocess.SubprocessError):
        return False
    if getattr(completed, 'returncode', 1) != 0:
        return False
    stdout = getattr(completed, 'stdout', b'')
    if isinstance(stdout, bytes):
        code = stdout.decode('utf-8', errors='replace').strip()
    else:
        code = str(stdout).strip()
    return code in ('200', '204')


def probe_endpoint_windows(
    endpoint: ProxyEndpoint,
    run: Callable = subprocess.run,
    urls: Sequence[str] = DEFAULT_PROBE_URLS,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
    abort_check: Optional[Callable[[], bool]] = None,
    curl_path: Optional[str] = None,
) -> bool:
    """Verify Google connectivity via *endpoint* using Windows curl with stdin credentials."""
    args: List[str] = ['--proxy', endpoint.proxy_url_no_auth()]
    stdin_bytes = endpoint.curl_config_bytes()
    if stdin_bytes is not None:
        args.extend(['-K', '-'])
    for url in urls:
        if abort_check is not None and abort_check():
            return False
        if _run_windows_curl_status(
            url,
            args,
            run=run,
            timeout=timeout,
            stdin_bytes=stdin_bytes,
            curl_path=curl_path,
        ):
            return True
    return False


def probe_direct_windows(
    run: Callable = subprocess.run,
    urls: Sequence[str] = DEFAULT_PROBE_URLS,
    timeout: float = 3.0,
    abort_check: Optional[Callable[[], bool]] = None,
    curl_path: Optional[str] = None,
) -> bool:
    """Return True if direct Windows outbound route reaches Google 204."""
    for url in urls:
        if abort_check is not None and abort_check():
            return False
        if _run_windows_curl_status(
            url,
            ['--noproxy', '*'],
            run=run,
            timeout=timeout,
            curl_path=curl_path,
        ):
            return True
    return False


def windows_candidates_from_settings(
    settings: Dict[str, Any],
    custom: Sequence[ProxyEndpoint] = (),
    common_ports: Sequence[int] = WINDOWS_COMMON_PORTS,
    port_checker: Optional[Callable[[str, int], bool]] = None,
) -> List[ProxyEndpoint]:
    """Build ordered Windows loopback proxy candidates from proxy.txt, registry, and ports."""
    ordered: List[ProxyEndpoint] = []
    seen = set()

    def add(ep: ProxyEndpoint) -> None:
        sig = ep.signature()
        if sig not in seen:
            seen.add(sig)
            ordered.append(ep)

    for ep in custom:
        if port_checker is None or port_checker(ep.host, ep.port):
            add(ep)

    reg_eps = parse_windows_proxy_server(
        settings.get('ProxyServer', ''),
        proxy_enable=settings.get('ProxyEnable', 0),
    )
    for ep in reg_eps:
        if port_checker is None or port_checker(ep.host, ep.port):
            add(ep)

    for ep in list(custom) + reg_eps:
        if ep.scheme == 'http' and (port_checker is None or port_checker(ep.host, ep.port)):
            add(
                ProxyEndpoint(
                    scheme='socks5',
                    host=ep.host,
                    port=ep.port,
                    username=ep.username,
                    password=ep.password,
                    source=ep.source,
                )
            )

    for port in common_ports:
        if port_checker is not None and not port_checker('127.0.0.1', port):
            continue
        schemes = ('socks5', 'http') if port in SOCKS_FIRST_PORTS else ('http', 'socks5')
        for scheme in schemes:
            add(ProxyEndpoint(scheme=scheme, host='127.0.0.1', port=port, source='port-scan'))

    return ordered


def discover_windows_proxy(
    custom: Sequence[ProxyEndpoint] = (),
    settings: Optional[Dict[str, Any]] = None,
    reg_reader: Optional[Callable[[], Dict[str, Any]]] = None,
    route_inspector: Optional[Callable[[], Optional[Tuple[int, str, str]]]] = None,
    run: Callable = subprocess.run,
    port_checker: Optional[Callable[[str, int], bool]] = is_tcp_port_open,
    urls: Sequence[str] = DEFAULT_PROBE_URLS,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
    abort_check: Optional[Callable[[], bool]] = None,
    curl_path: Optional[str] = None,
) -> Tuple[Optional[ProxyEndpoint], str]:
    """
    Resolve active Windows loopback proxy or detect active TUN/VPN direct route.

    Returns `(endpoint, mode)` where `mode` is `'proxy'`, `'vpn_direct'`, or `'none'`.
    """
    if abort_check is not None and abort_check():
        return None, 'none'

    win_settings = (
        read_windows_internet_settings(reg_reader=reg_reader)
        if settings is None
        else settings
    )
    probed_signatures = set()

    explicit = windows_candidates_from_settings(
        win_settings,
        custom=custom,
        common_ports=(),
        port_checker=port_checker,
    )
    for ep in explicit:
        if abort_check is not None and abort_check():
            return None, 'none'
        sig = ep.signature()
        if sig in probed_signatures:
            continue
        probed_signatures.add(sig)
        if probe_endpoint_windows(
            ep,
            run=run,
            urls=urls,
            timeout=timeout,
            abort_check=abort_check,
            curl_path=curl_path,
        ):
            return ep, 'proxy'

    if abort_check is not None and abort_check():
        return None, 'none'

    tun_iface = detect_windows_tun_vpn(route_inspector=route_inspector)
    if tun_iface and probe_direct_windows(
        run=run,
        urls=urls,
        abort_check=abort_check,
        curl_path=curl_path,
    ):
        return None, 'vpn_direct'

    fallback = windows_candidates_from_settings(
        {},
        custom=(),
        common_ports=WINDOWS_COMMON_PORTS,
        port_checker=port_checker,
    )
    for ep in fallback:
        if abort_check is not None and abort_check():
            return None, 'none'
        sig = ep.signature()
        if sig in probed_signatures:
            continue
        probed_signatures.add(sig)
        if probe_endpoint_windows(
            ep,
            run=run,
            urls=urls,
            timeout=timeout,
            abort_check=abort_check,
            curl_path=curl_path,
        ):
            return ep, 'proxy'

    return None, 'none'

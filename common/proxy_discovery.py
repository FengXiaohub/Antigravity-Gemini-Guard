"""Loopback proxy discovery, VPN routing detection, and macOS bypass repair."""

from dataclasses import dataclass, field
import ipaddress
from pathlib import Path
import socket
import subprocess
from typing import Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import unquote, urlsplit

try:
    from common.helper_state import is_reparse_or_symlink
except ImportError:
    from helper_state import is_reparse_or_symlink


DEFAULT_PROBE_URLS: Tuple[str, ...] = (
    'https://www.gstatic.com/generate_204',
    'https://clients3.google.com/generate_204',
)

# Common proxy ports across Mihomo/Clash/Verge, Surge, V2Ray/Xray, Sing-box,
# Nekoray, Shadowsocks, Privoxy, Quantumult/Loon/Stash, and Charles/Proxyman.
# Explicitly avoids control-API ports such as 9090.
COMMON_PORTS: Tuple[int, ...] = (
    7897,
    7890,
    7891,
    7892,
    7893,
    12000,
    10808,
    10809,
    1087,
    1080,
    1086,
    6152,
    6153,
    2080,
    20171,
    8888,
    8118,
    9910,
    4780,
)

SOCKS_FIRST_PORTS = frozenset((7891, 10808, 1080, 1086, 6153))

REQUIRED_BYPASS_DOMAINS: Tuple[str, ...] = (
    'localhost',
    '*.local',
    '169.254/16',
    '127.0.0.1',
    '127.*',
    '::1',
)

TUN_INTERFACE_PREFIXES = ('utun', 'ppp', 'ipsec', 'tun', 'tap')

DEFAULT_PROBE_TIMEOUT = 4.0
DEFAULT_PORT_TIMEOUT = 0.15


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def is_loopback_host(host: str) -> bool:
    """Return True if *host* resolves syntactically to loopback."""
    lowered = host.strip().lower()
    if lowered.startswith('[') and lowered.endswith(']'):
        lowered = lowered[1:-1]
    if lowered == 'localhost':
        return True
    try:
        return ipaddress.ip_address(lowered).is_loopback
    except ValueError:
        return False


def _canonical_loopback_host(host: str) -> str:
    lowered = host.strip().lower()
    if lowered.startswith('[') and lowered.endswith(']'):
        lowered = lowered[1:-1]
    if lowered == 'localhost':
        return '127.0.0.1'
    addr = ipaddress.ip_address(lowered)
    if not addr.is_loopback:
        raise ValueError('only loopback hosts are allowed')
    return str(addr)


@dataclass(frozen=True)
class ProxyEndpoint:
    """Validated loopback proxy endpoint with redacted string formatting."""

    scheme: str
    host: str
    port: int
    username: Optional[str] = field(default=None, repr=False)
    password: Optional[str] = field(default=None, repr=False)
    source: str = 'unknown'

    def __post_init__(self) -> None:
        if self.scheme not in ('http', 'socks5'):
            raise ValueError(f'unsupported proxy scheme: {self.scheme}')
        if not isinstance(self.port, int) or self.port < 1 or self.port > 65535:
            raise ValueError(f'invalid proxy port: {self.port}')
        if not is_loopback_host(self.host):
            raise ValueError('only loopback proxy hosts are allowed')
        if self.username is not None and _has_control_chars(self.username):
            raise ValueError('invalid control character in proxy username')
        if self.password is not None and _has_control_chars(self.password):
            raise ValueError('invalid control character in proxy password')

    @property
    def has_auth(self) -> bool:
        return self.username is not None

    @property
    def url_host(self) -> str:
        return f'[{self.host}]' if ':' in self.host else self.host

    def protocol_for_proxybridge(self) -> str:
        """Return ProxyBridge CLIProfile protocol (`TCP` for HTTP, `BOTH` for SOCKS5)."""
        return 'TCP' if self.scheme == 'http' else 'BOTH'

    def proxy_url_no_auth(self) -> str:
        """Return curl-compatible proxy URL without embedding credentials."""
        curl_scheme = 'socks5h' if self.scheme == 'socks5' else 'http'
        return f'{curl_scheme}://{self.url_host}:{self.port}'

    def curl_config_bytes(self) -> Optional[bytes]:
        """Serialize proxy-user config for `curl -K -` stdin so argv stays secret-free."""
        if not self.has_auth:
            return None
        password = '' if self.password is None else self.password
        raw = f'{self.username}:{password}'
        escaped = raw.replace('\\', '\\\\').replace('"', '\\"')
        return f'proxy-user = "{escaped}"\n'.encode('utf-8')

    def signature(self) -> Tuple[str, str, int, Optional[str], Optional[str]]:
        """Return identity tuple used for reload change detection."""
        return (self.scheme, self.host, self.port, self.username, self.password)

    def redacted(self) -> str:
        """Return safe string representation with credentials redacted."""
        auth = '***@' if self.has_auth else ''
        return f'{self.scheme}://{auth}{self.url_host}:{self.port}'

    def __str__(self) -> str:
        return self.redacted()

    def __repr__(self) -> str:
        return f'ProxyEndpoint({self.redacted()!r}, source={self.source!r})'


def parse_proxy_spec(
    raw: str,
    allow_auth: bool = True,
    default_source: str = 'custom',
) -> ProxyEndpoint:
    """Parse bare port, host:port, or scheme://[user:pass@]loopback:port spec."""
    if not isinstance(raw, str):
        raise ValueError('proxy spec must be a string')
    text = raw.strip()
    if not text:
        raise ValueError('proxy spec is empty')
    if _has_control_chars(text) or any(ch.isspace() for ch in text):
        raise ValueError('proxy spec contains invalid whitespace or control chars')

    if text.isdigit():
        port = int(text)
        return ProxyEndpoint('http', '127.0.0.1', port, source=default_source)

    if '://' not in text and not text.startswith('['):
        head = text.split(':', 1)[0].lower()
        if head in ('http', 'https', 'socks', 'socks4', 'socks4a', 'socks5', 'socks5h') and text.count(':') >= 2:
            raise ValueError(f'malformed proxy scheme (missing "://"): {head}')

    candidate = text if '://' in text else f'http://{text}'
    parsed = urlsplit(candidate)
    raw_scheme = parsed.scheme.lower()
    if raw_scheme == 'http':
        scheme = 'http'
    elif raw_scheme in ('socks5', 'socks5h', 'socks'):
        scheme = 'socks5'
    else:
        raise ValueError(f'unsupported proxy scheme: {raw_scheme}')

    if parsed.path not in ('', '/') or parsed.query or parsed.fragment:
        raise ValueError('proxy spec cannot contain path, query, or fragment')

    if parsed.hostname is None:
        raise ValueError('proxy spec missing host')
    host = _canonical_loopback_host(parsed.hostname)

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError('invalid proxy port') from exc
    if port is None or port < 1 or port > 65535:
        raise ValueError('proxy spec missing valid port')

    username: Optional[str] = None
    password: Optional[str] = None
    if parsed.username is not None or parsed.password is not None:
        if not allow_auth:
            raise ValueError('proxy authentication is disabled for this parser')
        decoded_user = unquote(parsed.username or '')
        decoded_pass = unquote(parsed.password or '')
        if not decoded_user:
            raise ValueError('proxy auth requires non-empty username')
        username = decoded_user
        password = decoded_pass

    return ProxyEndpoint(
        scheme=scheme,
        host=host,
        port=port,
        username=username,
        password=password,
        source=default_source,
    )


def load_custom_proxy_file(path: Path) -> List[ProxyEndpoint]:
    """Load non-empty, non-comment proxy specs from *path* (rejecting symlinks/junctions)."""
    if is_reparse_or_symlink(path):
        raise ValueError(f'custom proxy file must not be a symlink: {path}')
    if not path.is_file():
        return []
    endpoints: List[ProxyEndpoint] = []
    text = path.read_text(encoding='utf-8', errors='replace')
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith('#'):
            continue
        endpoints.append(parse_proxy_spec(line, allow_auth=True, default_source='custom'))
    return endpoints


def parse_scutil_proxy(text: str) -> List[ProxyEndpoint]:
    """Parse top-level HTTP/HTTPS/SOCKS loopback proxies from `scutil --proxy`."""
    values: Dict[str, str] = {}
    depth = 0
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line == '}':
            depth = max(0, depth - 1)
            continue
        if depth == 1 and ':' in line and '{' not in line:
            key, value = line.split(':', 1)
            values[key.strip()] = value.strip()
        if line.endswith('{'):
            depth += 1

    mappings = (
        ('HTTPEnable', 'HTTPProxy', 'HTTPPort', 'http', 'scutil-http'),
        ('HTTPSEnable', 'HTTPSProxy', 'HTTPSPort', 'http', 'scutil-https'),
        ('SOCKSEnable', 'SOCKSProxy', 'SOCKSPort', 'socks5', 'scutil-socks'),
    )
    results: List[ProxyEndpoint] = []
    seen = set()
    for enable_key, host_key, port_key, scheme, source in mappings:
        if values.get(enable_key) != '1':
            continue
        raw_host = values.get(host_key, '').strip()
        raw_port = values.get(port_key, '').strip()
        if not raw_host or not raw_port.isdigit():
            continue
        try:
            endpoint = ProxyEndpoint(
                scheme=scheme,
                host=_canonical_loopback_host(raw_host),
                port=int(raw_port),
                source=source,
            )
        except ValueError:
            continue
        sig = (endpoint.scheme, endpoint.host, endpoint.port)
        if sig not in seen:
            seen.add(sig)
            results.append(endpoint)
    return results


def read_scutil_proxy(run: Callable = subprocess.run, timeout: float = 3.0) -> str:
    """Read live macOS system proxy configuration via `scutil --proxy`."""
    try:
        completed = run(
            ['/usr/sbin/scutil', '--proxy'],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ''
    if getattr(completed, 'returncode', 1) != 0:
        return ''
    return getattr(completed, 'stdout', '') or ''


def is_tcp_port_open(
    host: str,
    port: int,
    timeout: float = DEFAULT_PORT_TIMEOUT,
) -> bool:
    """Fast loopback TCP reachability check to skip closed ports before curl."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def candidates_from_snapshot(
    snapshot: str,
    custom: Sequence[ProxyEndpoint] = (),
    common_ports: Sequence[int] = COMMON_PORTS,
    port_checker: Optional[Callable[[str, int], bool]] = None,
) -> List[ProxyEndpoint]:
    """Build ordered proxy candidates from custom specs, `scutil`, and listening ports."""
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

    scutil_eps = parse_scutil_proxy(snapshot)
    for ep in scutil_eps:
        if port_checker is None or port_checker(ep.host, ep.port):
            add(ep)

    # Secondary protocol fallbacks if an explicit HTTP endpoint actually runs SOCKS5
    for ep in list(custom) + scutil_eps:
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


def _run_curl_status(
    url: str,
    args: Sequence[str],
    run: Callable,
    timeout: float,
    stdin_bytes: Optional[bytes] = None,
) -> bool:
    cmd = [
        '/usr/bin/curl',
        '-sS',
        '--connect-timeout',
        '2',
        '--max-time',
        str(timeout),
        '-o',
        '/dev/null',
        '-w',
        '%{http_code}',
    ]
    cmd.extend(args)
    cmd.append(url)
    kwargs: Dict[str, object] = {
        'capture_output': True,
        'timeout': timeout + 2.0,
        'check': False,
    }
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


def probe_endpoint_via_curl(
    endpoint: ProxyEndpoint,
    run: Callable = subprocess.run,
    urls: Sequence[str] = DEFAULT_PROBE_URLS,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
    abort_check: Optional[Callable[[], bool]] = None,
) -> bool:
    """Verify outbound Google connectivity through *endpoint* without putting secrets in argv."""
    args: List[str] = ['--proxy', endpoint.proxy_url_no_auth()]
    stdin_bytes = endpoint.curl_config_bytes()
    if stdin_bytes is not None:
        args.extend(['-K', '-'])
    for url in urls:
        if abort_check is not None and abort_check():
            return False
        if _run_curl_status(url, args, run=run, timeout=timeout, stdin_bytes=stdin_bytes):
            return True
    return False


def probe_direct(
    run: Callable = subprocess.run,
    urls: Sequence[str] = DEFAULT_PROBE_URLS,
    timeout: float = 3.0,
    abort_check: Optional[Callable[[], bool]] = None,
) -> bool:
    """Return True if direct outbound route (`--noproxy '*'`) reaches Google 204."""
    for url in urls:
        if abort_check is not None and abort_check():
            return False
        if _run_curl_status(url, ['--noproxy', '*'], run=run, timeout=timeout):
            return True
    return False


def detect_tun_vpn(run: Callable = subprocess.run) -> Optional[str]:
    """Return active VPN/TUN interface name if it holds the macOS default route."""
    for cmd in (
        ['/sbin/route', '-n', 'get', 'default'],
        ['/sbin/route', '-n', 'get', '-inet6', 'default'],
    ):
        try:
            completed = run(cmd, capture_output=True, text=True, timeout=2.0, check=False)
        except (OSError, subprocess.SubprocessError):
            continue
        if getattr(completed, 'returncode', 1) != 0:
            continue
        stdout = getattr(completed, 'stdout', '') or ''
        for raw_line in stdout.splitlines():
            line = raw_line.strip()
            if line.startswith('interface:'):
                iface = line.split(':', 1)[1].strip()
                if iface.startswith(TUN_INTERFACE_PREFIXES):
                    return iface
                return None
    return None


def discover_proxy(
    custom: Sequence[ProxyEndpoint] = (),
    snapshot: Optional[str] = None,
    run: Callable = subprocess.run,
    port_checker: Optional[Callable[[str, int], bool]] = is_tcp_port_open,
    urls: Sequence[str] = DEFAULT_PROBE_URLS,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
    abort_check: Optional[Callable[[], bool]] = None,
) -> Tuple[Optional[ProxyEndpoint], Optional[str]]:
    """
    Resolve active loopback proxy or detect active TUN/NIC direct VPN.

    Returns ``(endpoint, mode)`` where ``mode`` is one of:
    - ``'proxy'``: verified loopback *endpoint* ready for ProxyBridge
    - ``'vpn_direct'``: TUN/NIC VPN owns default route and direct outbound succeeds
    - ``'none'``: no working proxy and no working TUN direct VPN
    """
    if abort_check is not None and abort_check():
        return None, 'none'
    sys_snapshot = read_scutil_proxy(run=run) if snapshot is None else snapshot

    probed_signatures = set()

    # Tier 1 & Tier 2: explicit custom config or explicit macOS system proxy
    explicit = candidates_from_snapshot(
        sys_snapshot,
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
        if probe_endpoint_via_curl(ep, run=run, urls=urls, timeout=timeout, abort_check=abort_check):
            return ep, 'proxy'

    if abort_check is not None and abort_check():
        return None, 'none'

    # If no explicit proxy is active and a NIC/TUN VPN holds the default route
    # with working direct connectivity, yield to the TUN VPN without hijacking.
    tun_iface = detect_tun_vpn(run=run)
    if tun_iface and probe_direct(run=run, urls=urls, abort_check=abort_check):
        return None, 'vpn_direct'

    # Tier 3: common local proxy port scan (skipping any signature already probed above)
    fallback = candidates_from_snapshot(
        '',
        custom=(),
        common_ports=COMMON_PORTS,
        port_checker=port_checker,
    )
    for ep in fallback:
        if abort_check is not None and abort_check():
            return None, 'none'
        sig = ep.signature()
        if sig in probed_signatures:
            continue
        probed_signatures.add(sig)
        if probe_endpoint_via_curl(ep, run=run, urls=urls, timeout=timeout, abort_check=abort_check):
            return ep, 'proxy'

    return None, 'none'


def _split_bypass_entry(raw: str) -> List[str]:
    text = raw.strip()
    if not text or text.startswith("There aren't any bypass domains"):
        return []
    normalized = text.replace('，', ',').replace(';', ',')
    tokens: List[str] = []
    for comma_part in normalized.split(','):
        for piece in comma_part.split():
            cleaned = piece.strip().strip('"\'')
            if cleaned:
                tokens.append(cleaned)
    return tokens


def normalize_bypass_list(entries: Sequence[str]) -> List[str]:
    """Split malformed compound entries, deduplicate, and enforce loopback entries."""
    result: List[str] = []
    seen_lower = set()
    for entry in entries:
        for token in _split_bypass_entry(entry):
            key = token.lower()
            if key not in seen_lower:
                seen_lower.add(key)
                result.append(token)
    for required in REQUIRED_BYPASS_DOMAINS:
        key = required.lower()
        if key not in seen_lower:
            seen_lower.add(key)
            result.append(required)
    return result


def list_network_services(run: Callable = subprocess.run) -> List[str]:
    """Return active macOS network service names from `networksetup`."""
    try:
        completed = run(
            ['/usr/sbin/networksetup', '-listallnetworkservices'],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if getattr(completed, 'returncode', 1) != 0:
        return []
    services: List[str] = []
    for index, raw_line in enumerate((completed.stdout or '').splitlines()):
        line = raw_line.strip()
        if not line:
            continue
        if index == 0 and line.lower().startswith('an asterisk'):
            continue
        if line.startswith('*'):
            continue
        services.append(line)
    return services


def repair_bypass_domains(
    run: Callable = subprocess.run,
    services: Optional[Sequence[str]] = None,
) -> Dict[str, object]:
    """
    Normalize macOS `proxybypassdomains` without logging or exposing private domains.

    Fixes comma/newline-glued entries and ensures loopback bypass entries exist so
    Chromium/WKWebView local callbacks (`127.0.0.1` / `localhost` / `::1`) never
    hairpin into the upstream proxy.
    """
    target_services = list(services) if services is not None else list_network_services(run=run)
    checked: List[str] = []
    repaired: List[str] = []
    errors: Dict[str, str] = {}
    entry_counts: Dict[str, int] = {}

    for service in target_services:
        checked.append(service)
        try:
            get_res = run(
                ['/usr/sbin/networksetup', '-getproxybypassdomains', service],
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            errors[service] = type(exc).__name__
            continue
        if getattr(get_res, 'returncode', 1) != 0:
            errors[service] = f'get_exit_{getattr(get_res, "returncode", "unknown")}'
            continue

        raw_lines = [line.rstrip('\r\n') for line in (get_res.stdout or '').splitlines() if line.strip()]
        if raw_lines and raw_lines[0].strip().startswith("There aren't any bypass domains"):
            current_raw: List[str] = []
        else:
            current_raw = [line.strip() for line in raw_lines]

        normalized = normalize_bypass_list(current_raw)
        entry_counts[service] = len(normalized)
        if current_raw == normalized:
            continue

        try:
            set_res = run(
                ['/usr/sbin/networksetup', '-setproxybypassdomains', service] + normalized,
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            errors[service] = type(exc).__name__
            continue
        if getattr(set_res, 'returncode', 1) != 0:
            errors[service] = f'set_exit_{getattr(set_res, "returncode", "unknown")}'
            continue
        repaired.append(service)

    return {
        'checked': checked,
        'repaired': repaired,
        'errors': errors,
        'entry_counts': entry_counts,
    }

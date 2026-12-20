"""Background unprivileged Windows supervisor driving ProxyBridgeSvc over Named Pipes."""

import argparse
import ctypes
from ctypes import wintypes
import hashlib
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from common.helper_state import (  # noqa: E402
    StateError,
    file_lock,
    is_reparse_or_symlink,
    secure_directory,
    windows_state_root,
    write_json,
)
from common.proxy_discovery import (  # noqa: E402
    ProxyEndpoint,
    is_tcp_port_open,
    load_custom_proxy_file,
    parse_proxy_spec,
)
from common.win_proxy import (  # noqa: E402
    detect_windows_tun_vpn,
    discover_windows_proxy,
    probe_direct_windows,
    probe_endpoint_windows,
    read_windows_internet_settings,
    repair_windows_proxy_override,
    resolve_windows_powershell_path,
    resolve_windows_schtasks_path,
)
from guard.core import (  # noqa: E402
    GuardError,
    file_stamp,
    sanitize_line,
    write_atomic_text_nofollow,
)
from guard.win_ipc import (  # noqa: E402
    PB_PROTO_VERSION,
    PB_SERVICE_NAME,
    ProxyBridgeIPCError,
    ProxyBridgeServiceClient,
    query_proxybridge_service,
)


TASK_NAME = 'AntigravityGeminiGuard'
MUTEX_NAME = r'Local\AntigravityGeminiGuardSupervisor'

DEFAULT_WINDOWS_PROCESS_NAMES = (
    'Gemini.exe;'
    'GeminiAppLauncher.exe;'
    'Antigravity.exe;'
    'Antigravity IDE.exe;'
    'language_server.exe;'
    'language_server_windows_*.exe;'
    'agy.exe;'
    'cli_windows_*.exe;'
    'agy-desktop-*.exe;'
    '*_mcp_server.exe;'
    r'*\Google\Gemini\*;'
    r'*\Programs\Gemini\*;'
    r'*\Programs\Antigravity\*;'
    r'*\Programs\Antigravity IDE\*;'
    r'*\AppData\Local\Antigravity\*'
)

PROXYBRIDGE_REQUIRED_FILES = (
    'ProxyBridgeSvc.exe',
    'ProxyBridgeCore.dll',
    'WinDivert.dll',
    'WinDivert64.sys',
)

PROXYBRIDGE_SIGNED_BINARIES = (
    'ProxyBridgeSvc.exe',
    'ProxyBridgeCore.dll',
)

PROXYBRIDGE_SIGNER_CN = 'CN=Sourav Kalal'
PROXYBRIDGE_SIGNER_O = 'O=Sourav Kalal'

_TH32CS_SNAPPROCESS = 0x00000002
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_ERROR_ALREADY_EXISTS = 183
_CREATE_NO_WINDOW = 0x08000000


def default_proxybridge_dir() -> Path:
    program_files = os.environ.get('ProgramFiles', r'C:\Program Files')
    return Path(program_files) / 'ProxyBridge'


def runtime_dir_for_root(root: Path) -> Path:
    return Path(root) / 'guard'


def custom_proxy_file(root: Path) -> Path:
    return Path(root) / 'proxy.txt'


def extra_processes_file(root: Path) -> Path:
    return Path(root) / 'extra-processes.txt'


def status_file_path(root: Path) -> Path:
    return Path(root) / 'guard-status.json'


def pid_file_path(root: Path) -> Path:
    return Path(root) / 'guard.pid'


MAX_PROCESS_NAMES_BYTES = 28 * 1024


def load_effective_process_names(
    root: Path,
    base: str = DEFAULT_WINDOWS_PROCESS_NAMES,
    max_bytes: int = MAX_PROCESS_NAMES_BYTES,
) -> str:
    """Combine built-in Gemini/Antigravity process rules with optional user overrides (bounded < PB_STR_MAX)."""
    extra_path = extra_processes_file(root)
    if is_reparse_or_symlink(extra_path) or not extra_path.is_file():
        return base
    extras: List[str] = []
    try:
        for raw_line in extra_path.read_text(encoding='utf-8', errors='replace').splitlines():
            line = raw_line.strip()
            if not line or line.startswith('#'):
                continue
            for token in line.replace(',', ';').split(';'):
                cleaned = token.strip()
                if cleaned:
                    extras.append(cleaned)
    except OSError:
        return base
    if not extras:
        return base
    existing = [p.strip() for p in base.split(';') if p.strip()]
    seen = {p.lower() for p in existing}
    current_bytes = len(';'.join(existing).encode('utf-8'))
    for token in extras:
        if token.lower() in seen:
            continue
        added = len(token.encode('utf-8')) + (1 if existing else 0)
        if current_bytes + added > max_bytes:
            break
        seen.add(token.lower())
        existing.append(token)
        current_bytes += added
    return ';'.join(existing)


def verify_proxybridge_installation(
    install_dir: Optional[Path] = None,
) -> Tuple[bool, str]:
    """Verify ProxyBridge Windows binaries and WinDivert64.sys exist and are not symlinks/junctions."""
    target = default_proxybridge_dir() if install_dir is None else Path(install_dir)
    if is_reparse_or_symlink(target) or not target.is_dir():
        return False, 'missing'
    for fname in PROXYBRIDGE_REQUIRED_FILES:
        item = target / fname
        if is_reparse_or_symlink(item) or not item.is_file():
            return False, f'missing_file:{fname}'
    return True, 'ok'


def _parse_x509_rdns(subject: str) -> Dict[str, List[str]]:
    """Parse X.500 Subject string (e.g. `CN=Sourav Kalal, O=Sourav Kalal, C=IN`) into exact RDN map."""
    rdns: Dict[str, List[str]] = {}
    parts: List[str] = []
    buf: List[str] = []
    in_quotes = False
    escaped = False
    for ch in subject or '':
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == '\\':
            escaped = True
            continue
        if ch == '"':
            in_quotes = not in_quotes
            continue
        if ch == ',' and not in_quotes:
            parts.append(''.join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    if buf:
        parts.append(''.join(buf).strip())

    for part in parts:
        if '=' not in part:
            continue
        key, val = part.split('=', 1)
        k = key.strip().upper()
        v = val.strip()
        if k:
            rdns.setdefault(k, []).append(v)
    return rdns


def _subject_matches_rdn(subject: str, expected_rdn: str) -> bool:
    """Return True only when *subject* contains an exact RDN match (no substring spoofing)."""
    if '=' not in expected_rdn:
        return False
    exp_key, exp_val = expected_rdn.split('=', 1)
    rdns = _parse_x509_rdns(subject)
    return exp_val.strip() in rdns.get(exp_key.strip().upper(), ())


def verify_authenticode_files(
    paths: Sequence[Path],
    expected_cn: str = PROXYBRIDGE_SIGNER_CN,
    expected_org: str = PROXYBRIDGE_SIGNER_O,
    run: Callable = subprocess.run,
) -> Tuple[bool, str, List[Dict[str, str]]]:
    """Verify Windows Authenticode signature and signer Subject across one or more PE files."""
    resolved: List[str] = []
    for raw_p in paths:
        p = Path(raw_p)
        if is_reparse_or_symlink(p) or not p.is_file():
            return False, f'missing_or_reparse:{p.name}', []
        resolved.append(str(p))
    if not resolved:
        return False, 'no_files', []

    ps_script = (
        "$paths = $env:AGG_VERIFY_PATHS_JSON | ConvertFrom-Json; "
        "$items = foreach ($p in $paths) { "
        "$sig = Get-AuthenticodeSignature -LiteralPath $p; "
        "[ordered]@{ "
        "Path = [string]$p; "
        "Status = [string]$sig.Status; "
        "Subject = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Subject } else { '' }; "
        "Thumbprint = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Thumbprint } else { '' } "
        "} }; "
        "@($items) | ConvertTo-Json -Compress"
    )
    env = dict(os.environ)
    env['AGG_VERIFY_PATHS_JSON'] = json.dumps(resolved)
    kwargs: Dict[str, Any] = {
        'capture_output': True,
        'text': True,
        'timeout': 25.0,
        'env': env,
        'check': False,
    }
    if os.name == 'nt':
        kwargs['creationflags'] = _CREATE_NO_WINDOW

    try:
        completed = run(
            [resolve_windows_powershell_path(), '-NoProfile', '-NonInteractive', '-Command', ps_script],
            **kwargs,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f'verify_exec_error:{type(exc).__name__}', []

    if getattr(completed, 'returncode', 1) != 0:
        return False, 'verify_cmd_failed', []

    raw = (getattr(completed, 'stdout', '') or '').strip()
    try:
        parsed = json.loads(raw)
    except ValueError:
        return False, 'verify_parse_error', []

    entries = [parsed] if isinstance(parsed, dict) else list(parsed) if isinstance(parsed, list) else []
    if len(entries) != len(resolved):
        return False, 'verify_count_mismatch', []

    normalized: List[Dict[str, str]] = []
    for item in entries:
        status = str(item.get('Status', ''))
        subject = str(item.get('Subject', ''))
        thumbprint = str(item.get('Thumbprint', ''))
        path_str = str(item.get('Path', ''))
        if status != 'Valid':
            return False, f'signature_invalid:{Path(path_str).name or status}', normalized
        if not _subject_matches_rdn(subject, expected_cn) or not _subject_matches_rdn(subject, expected_org):
            return False, f'signer_mismatch:{Path(path_str).name}', normalized
        normalized.append(
            {
                'path': path_str,
                'status': status,
                'subject': subject,
                'thumbprint': thumbprint,
            }
        )
    return True, 'ok', normalized


def verify_installed_proxybridge_signatures(
    install_dir: Optional[Path] = None,
    run: Callable = subprocess.run,
) -> Tuple[bool, str]:
    """Verify installed ProxyBridgeSvc.exe & ProxyBridgeCore.dll carry valid Sourav Kalal signatures."""
    target = default_proxybridge_dir() if install_dir is None else Path(install_dir)
    ok_files, reason = verify_proxybridge_installation(target)
    if not ok_files:
        return False, reason
    targets = [target / name for name in PROXYBRIDGE_SIGNED_BINARIES]
    sig_ok, sig_reason, _ = verify_authenticode_files(targets, run=run)
    return sig_ok, sig_reason


def detect_installed_windows_apps(
    local_appdata: Optional[Path] = None,
    user_profile: Optional[Path] = None,
) -> Dict[str, bool]:
    """Detect installed official Windows Gemini / Antigravity / Antigravity IDE / CLI clients."""
    local = (
        Path(os.environ.get('LOCALAPPDATA', ''))
        if local_appdata is None
        else Path(local_appdata)
    )
    home = (
        Path(os.environ.get('USERPROFILE', ''))
        if user_profile is None
        else Path(user_profile)
    )

    def any_dir_or_file(candidates: Sequence[Path]) -> bool:
        for path in candidates:
            try:
                if path.exists() and not is_reparse_or_symlink(path):
                    return True
            except OSError:
                continue
        return False

    gemini_present = any_dir_or_file(
        (
            local / 'Google' / 'Gemini',
            local / 'Programs' / 'Gemini',
            local / 'Programs' / 'Gemini' / 'Gemini.exe',
        )
    )
    antigravity_present = any_dir_or_file(
        (
            local / 'Programs' / 'Antigravity',
            local / 'Programs' / 'Antigravity' / 'Antigravity.exe',
            local / 'Programs' / 'antigravity',
            local / 'Antigravity',
        )
    )
    antigravity_ide_present = any_dir_or_file(
        (
            local / 'Programs' / 'Antigravity IDE',
            local / 'Programs' / 'Antigravity IDE' / 'Antigravity IDE.exe',
        )
    )
    antigravity_cli_present = any_dir_or_file(
        (
            home / '.gemini' / 'bin' / 'agy.exe',
            local / 'Microsoft' / 'WinGet' / 'Links' / 'agy.exe',
        )
    ) or bool(shutil.which('agy') or shutil.which('agy.exe'))

    return {
        'gemini': gemini_present,
        'antigravity': antigravity_present,
        'antigravity_ide': antigravity_ide_present,
        'antigravity_cli': antigravity_cli_present,
    }


def list_windows_process_names() -> List[Tuple[int, str]]:
    """Return `(pid, exe_basename)` snapshot via Toolhelp32 without spawning a subprocess."""
    if os.name != 'nt':
        return []

    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ('dwSize', wintypes.DWORD),
            ('cntUsage', wintypes.DWORD),
            ('th32ProcessID', wintypes.DWORD),
            ('th32DefaultHeapID', ctypes.c_void_p),
            ('th32ModuleID', wintypes.DWORD),
            ('cntThreads', wintypes.DWORD),
            ('th32ParentProcessID', wintypes.DWORD),
            ('pcPriClassBase', ctypes.c_long),
            ('dwFlags', wintypes.DWORD),
            ('szExeFile', ctypes.c_wchar * 260),
        ]

    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    k32.Process32FirstW.restype = wintypes.BOOL
    k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    k32.Process32NextW.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    snap = k32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if not snap or snap == _INVALID_HANDLE_VALUE:
        return []
    results: List[Tuple[int, str]] = []
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        if k32.Process32FirstW(snap, ctypes.byref(entry)):
            while True:
                results.append((int(entry.th32ProcessID), str(entry.szExeFile)))
                if not k32.Process32NextW(snap, ctypes.byref(entry)):
                    break
    finally:
        k32.CloseHandle(snap)
    return results


def find_external_proxybridge_windows(
    process_lister: Callable[[], List[Tuple[int, str]]] = list_windows_process_names,
) -> List[Tuple[int, bool]]:
    """Return `[(pid, is_cli), ...]` for external ProxyBridge GUI or CLI processes."""
    found: List[Tuple[int, bool]] = []
    try:
        procs = process_lister()
    except OSError:
        return []
    for pid, exe_name in procs:
        low = (exe_name or '').strip().lower()
        if low == 'proxybridge.exe':
            found.append((pid, False))
        elif low == 'proxybridge_cli.exe':
            found.append((pid, True))
    return found


def _acquire_named_mutex(name: str = MUTEX_NAME) -> Optional[int]:
    """Acquire a per-user Windows Named Mutex; returns handle or None if another instance holds it."""
    if os.name != 'nt':
        return 0
    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    k32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
    k32.CreateMutexW.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    handle = k32.CreateMutexW(None, False, name)
    if not handle:
        return None
    if ctypes.get_last_error() == _ERROR_ALREADY_EXISTS:
        k32.CloseHandle(handle)
        return None
    return int(handle)


def _release_named_mutex(handle: Optional[int]) -> None:
    if os.name != 'nt' or not handle:
        return
    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    try:
        k32.CloseHandle(handle)
    except OSError:
        pass


def _setup_logger(root: Path) -> logging.Logger:
    secure_directory(root)
    log_path = root / 'guard-run.log'
    backup_log = root / 'guard-run.log.1'
    if is_reparse_or_symlink(log_path) or is_reparse_or_symlink(backup_log):
        raise StateError('守护日志文件路径为软链接或重解析点，已拒绝写入。')
    logger = logging.getLogger(f'antigravity_win_guard.{os.getpid()}')
    logger.setLevel(logging.INFO)
    logger.propagate = False
    for existing in list(logger.handlers):
        logger.removeHandler(existing)
        try:
            existing.close()
        except Exception:
            pass
    handler = RotatingFileHandler(
        str(log_path),
        maxBytes=512 * 1024,
        backupCount=1,
        encoding='utf-8',
    )
    handler.setFormatter(logging.Formatter('%(asctime)s [%(levelname)s] %(message)s'))
    logger.addHandler(handler)
    return logger


class WindowsProxyGuardSupervisor:
    """Adaptive unprivileged Windows supervisor driving ProxyBridgeSvc via Named Pipes."""

    def __init__(
        self,
        state_dir: Optional[Path] = None,
        bridge: Optional[ProxyBridgeServiceClient] = None,
        proxybridge_dir: Optional[Path] = None,
        reg_reader: Optional[Callable[[], Dict[str, Any]]] = None,
        reg_writer: Optional[Callable[[str], None]] = None,
        notify_wininet: Optional[Callable[[], bool]] = None,
        route_inspector: Optional[Callable[[], Optional[Tuple[int, str, str]]]] = None,
        service_querier: Callable[[], Tuple[str, int]] = query_proxybridge_service,
        process_lister: Callable[[], List[Tuple[int, str]]] = list_windows_process_names,
        signature_verifier: Optional[Callable[[Path], Tuple[bool, str]]] = None,
        run: Callable = subprocess.run,
        port_checker: Callable[[str, int], bool] = is_tcp_port_open,
        fast_interval: float = 2.0,
        health_interval: float = 30.0,
        bypass_interval: float = 60.0,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        self.root = windows_state_root() if state_dir is None else Path(state_dir)
        secure_directory(self.root)
        self.proxybridge_dir = (
            default_proxybridge_dir() if proxybridge_dir is None else Path(proxybridge_dir)
        )
        self.bridge = (
            ProxyBridgeServiceClient(
                process_names=load_effective_process_names(self.root),
                send_domain_to_proxy=True,
            )
            if bridge is None
            else bridge
        )
        self.reg_reader = reg_reader
        self.reg_writer = reg_writer
        self.notify_wininet = notify_wininet
        self.route_inspector = route_inspector
        self.service_querier = service_querier
        self.process_lister = process_lister
        self.run = run
        self.signature_verifier: Callable[[Path], Tuple[bool, str]] = (
            (lambda d: verify_installed_proxybridge_signatures(d, run=self.run))
            if signature_verifier is None
            else signature_verifier
        )
        self.port_checker = port_checker
        self.fast_interval = fast_interval
        self.health_interval = health_interval
        self.bypass_interval = bypass_interval
        self.logger = _setup_logger(self.root) if logger is None else logger

        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._state = 'starting'
        self._last_error: Optional[str] = None
        self._last_reg_hash = ''
        self._last_custom_stamp = (0, 0)
        self._last_extra_proc_stamp: Optional[Tuple[int, int]] = None
        self._last_health_check = 0.0
        self._last_bypass_check = 0.0
        self._bypass_repaired = False
        self._consecutive_bridge_failures = 0
        self._consecutive_health_failures = 0
        self._backoff_until = 0.0
        self._last_tun_iface: Optional[str] = None
        self._last_tun_probe_iface: Optional[str] = None
        self._last_tun_probe_at: float = 0.0
        self._last_service_state: str = 'unknown'
        self._verified_pb_stamps: Optional[Tuple[Tuple[int, int], ...]] = None
        self._verified_pb_result: Tuple[bool, str] = (False, 'unverified')
        self._last_status_snapshot: Optional[Tuple[Any, ...]] = None
        self._last_status_write_at: float = 0.0
        self._last_wall_time: float = time.time()
        self._had_active_bridge: bool = False

    def request_stop(self) -> None:
        self._stop_event.set()
        self._wake_event.set()

    def request_wake(self) -> None:
        self._wake_event.set()

    def _read_custom(self) -> List[ProxyEndpoint]:
        path = custom_proxy_file(self.root)
        try:
            return load_custom_proxy_file(path)
        except ValueError as exc:
            safe_msg = sanitize_line(str(exc)).replace(str(path), path.name)
            self._last_error = f'invalid_proxy_txt:{safe_msg}'
            self.logger.warning('Ignoring invalid proxy.txt entry: %s', safe_msg)
            return []

    def _write_status(
        self,
        state: str,
        endpoint: Optional[ProxyEndpoint] = None,
        force: bool = False,
    ) -> None:
        self._state = state
        ep_redacted = endpoint.redacted() if endpoint is not None else None
        ep_source = endpoint.source if endpoint is not None else None
        proto = endpoint.protocol_for_proxybridge() if endpoint is not None else None
        snapshot = (
            state,
            ep_redacted,
            ep_source,
            proto,
            self._last_service_state,
            self._last_tun_iface,
            self._bypass_repaired,
            self._last_error,
        )
        now = time.monotonic()
        if (
            not force
            and self._last_status_snapshot == snapshot
            and (now - self._last_status_write_at) < 30.0
        ):
            return
        payload: Dict[str, Any] = {
            'platform': 'windows',
            'updated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            'pid': os.getpid(),
            'state': state,
            'endpoint': ep_redacted,
            'endpoint_source': ep_source,
            'protocol': proto,
            'ipc_protocol_version': PB_PROTO_VERSION,
            'service_status': self._last_service_state,
            'tun_interface': self._last_tun_iface,
            'bypass_repaired': self._bypass_repaired,
            'last_error': sanitize_line(self._last_error) if self._last_error else None,
        }
        try:
            write_json(status_file_path(self.root), payload)
            self._last_status_snapshot = snapshot
            self._last_status_write_at = now
        except (OSError, StateError):
            pass

    def _maybe_repair_bypass(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and (now - self._last_bypass_check) < self.bypass_interval:
            return
        self._last_bypass_check = now
        result = repair_windows_proxy_override(
            reg_reader=self.reg_reader,
            reg_writer=self.reg_writer,
            notify_wininet=self.notify_wininet,
            state_dir=self.root,
        )
        if result.get('repaired'):
            self._bypass_repaired = True
            self.logger.info(
                'Normalized Windows ProxyOverride loopback entries (count=%d)',
                int(result.get('entry_count', 0)),
            )

    def _settings_fingerprint(self, settings: Dict[str, Any]) -> str:
        canonical = json.dumps(
            {
                'ProxyEnable': settings.get('ProxyEnable', 0),
                'ProxyServer': settings.get('ProxyServer', ''),
                'AutoConfigURL': settings.get('AutoConfigURL', ''),
            },
            sort_keys=True,
        )
        return hashlib.sha256(canonical.encode('utf-8', errors='replace')).hexdigest()

    def _verify_proxybridge_trusted(self) -> Tuple[bool, str]:
        pb_ok, pb_reason = verify_proxybridge_installation(self.proxybridge_dir)
        if not pb_ok:
            self._verified_pb_stamps = None
            self._verified_pb_result = (False, pb_reason)
            return False, pb_reason

        stamps = tuple(
            file_stamp(self.proxybridge_dir / fname) for fname in PROXYBRIDGE_SIGNED_BINARIES
        )
        if self._verified_pb_stamps == stamps:
            return self._verified_pb_result

        sig_ok, sig_reason = self.signature_verifier(self.proxybridge_dir)
        self._verified_pb_stamps = stamps
        self._verified_pb_result = (sig_ok, sig_reason)
        return sig_ok, sig_reason

    def step(self) -> str:
        """Execute one supervision pass and return resulting guard state."""
        now = time.monotonic()
        wall_now = time.time()
        woke_from_sleep = (wall_now - self._last_wall_time) > 30.0
        self._last_wall_time = wall_now

        custom_stamp = file_stamp(custom_proxy_file(self.root))
        extra_proc_stamp = file_stamp(extra_processes_file(self.root))
        win_settings = read_windows_internet_settings(reg_reader=self.reg_reader)
        reg_hash = self._settings_fingerprint(win_settings)
        process_rules_changed = (
            self._last_extra_proc_stamp is not None
            and extra_proc_stamp != self._last_extra_proc_stamp
        )
        config_changed = (
            woke_from_sleep
            or custom_stamp != self._last_custom_stamp
            or reg_hash != self._last_reg_hash
            or process_rules_changed
        )
        self._last_custom_stamp = custom_stamp
        self._last_extra_proc_stamp = extra_proc_stamp
        self._last_reg_hash = reg_hash

        if process_rules_changed:
            self.bridge.process_names = load_effective_process_names(self.root)

        self._maybe_repair_bypass(force=config_changed or self._last_bypass_check == 0.0)

        ext_pb = find_external_proxybridge_windows(process_lister=self.process_lister)
        if ext_pb:
            has_gui = any(not is_cli for _, is_cli in ext_pb)
            state_name = 'yielded_to_gui' if has_gui else 'yielded_to_external'
            if self.bridge.is_running():
                self.logger.info('Yielding ProxyBridgeSvc to external instance (%s)', state_name)
                self.bridge.stop()
                self._had_active_bridge = False
            self._last_error = None
            self._write_status(state_name)
            return state_name

        pb_ok, pb_reason = self._verify_proxybridge_trusted()
        if not pb_ok:
            if self.bridge.is_running():
                self.bridge.stop()
                self._had_active_bridge = False
            self._last_error = f'proxybridge:{pb_reason}'
            is_sig_issue = pb_reason.startswith(('signature_', 'signer_', 'verify_'))
            state_label = 'proxybridge_untrusted' if is_sig_issue else 'proxybridge_missing'
            self._write_status(state_label)
            return state_label

        svc_state, _ = self.service_querier()
        self._last_service_state = svc_state
        if svc_state == 'missing':
            if self.bridge.is_running():
                self.bridge.stop()
                self._had_active_bridge = False
            self._last_error = 'service:missing'
            self._write_status('service_missing')
            return 'service_missing'

        tun_iface = detect_windows_tun_vpn(route_inspector=self.route_inspector)
        self._last_tun_iface = tun_iface
        if tun_iface is None:
            self._last_tun_probe_iface = None
            self._last_tun_probe_at = 0.0

        current = self.bridge.endpoint if self.bridge.is_running() else None
        if current is not None:
            port_alive = self.port_checker(current.host, current.port)
            need_health = (now - self._last_health_check) >= self.health_interval
            explicit_source = current.source in (
                'custom',
                'winreg-proxy',
                'winreg-http',
                'winreg-https',
                'winreg-socks',
            )
            should_probe_tun = (
                tun_iface is not None
                and not explicit_source
                and (
                    tun_iface != self._last_tun_probe_iface
                    or (now - self._last_tun_probe_at) >= self.health_interval
                )
            )
            tun_override = False
            if should_probe_tun:
                self._last_tun_probe_iface = tun_iface
                self._last_tun_probe_at = now
                tun_override = probe_direct_windows(
                    run=self.run,
                    abort_check=self._stop_event.is_set,
                )
            if tun_override:
                self.logger.info('TUN VPN active (%s); releasing ProxyBridgeSvc', tun_iface)
                self.bridge.stop()
                self._had_active_bridge = False
                self._last_error = None
                self._write_status('vpn_direct')
                return 'vpn_direct'

            if not port_alive:
                self.logger.info('Proxy port closed (%s); releasing ProxyBridgeSvc', current.redacted())
                self.bridge.stop()
                self._had_active_bridge = False
                current = None
            elif process_rules_changed:
                self.logger.info('Process rule list updated; reloading ProxyBridgeSvc session')
                return self._start_bridge(current)
            elif config_changed or need_health:
                self._last_health_check = now
                if not config_changed:
                    # Sticky health check: keep the endpoint already in use while it still works,
                    # so mixed HTTP/SOCKS5 ports do not flap on a single slow probe.
                    if probe_endpoint_windows(current, run=self.run, abort_check=self._stop_event.is_set):
                        self._consecutive_health_failures = 0
                        self._write_status('active', current)
                        return 'active'
                    self._consecutive_health_failures += 1
                    if self._consecutive_health_failures < 2:
                        self.logger.warning(
                            'Transient proxy health miss for %s (%d/2); rechecking next tick',
                            current.redacted(),
                            self._consecutive_health_failures,
                        )
                        self._last_health_check = now - self.health_interval + self.fast_interval
                        self._write_status('active', current)
                        return 'active'
                custom = self._read_custom()
                discovered, mode = discover_windows_proxy(
                    custom=custom,
                    settings=win_settings,
                    route_inspector=self.route_inspector,
                    run=self.run,
                    port_checker=self.port_checker,
                    abort_check=self._stop_event.is_set,
                )
                if mode == 'vpn_direct' or discovered is None:
                    if mode != 'vpn_direct' and not config_changed and port_alive:
                        self._consecutive_health_failures += 1
                        if self._consecutive_health_failures < 2:
                            self.logger.warning(
                                'Transient proxy health miss for %s (%d/2); rechecking next tick',
                                current.redacted(),
                                self._consecutive_health_failures,
                            )
                            self._last_health_check = now - self.health_interval + self.fast_interval
                            self._write_status('active', current)
                            return 'active'
                    self._consecutive_health_failures = 0
                    self.logger.info('Proxy closed or VPN direct active (%s); stopping ProxyBridgeSvc session', mode)
                    self.bridge.stop()
                    self._had_active_bridge = False
                    self._last_error = None
                    self._write_status('vpn_direct' if mode == 'vpn_direct' else 'no_proxy')
                    return self._state
                self._consecutive_health_failures = 0
                if discovered.signature() != current.signature():
                    self.logger.info(
                        'Proxy endpoint changed %s -> %s; reloading ProxyBridgeSvc session',
                        current.redacted(),
                        discovered.redacted(),
                    )
                    return self._start_bridge(discovered)
                self.bridge.endpoint = discovered
                self._write_status('active', discovered)
                return 'active'
            else:
                self._write_status('active', current)
                return 'active'

        # Bridge dropped unexpectedly (e.g. service restarted or driver unloaded)
        if self._had_active_bridge and not self.bridge.is_running():
            tail = '; '.join(self.bridge.log_tail[-3:])
            self.bridge.stop()
            self._had_active_bridge = False
            self._consecutive_bridge_failures += 1
            delay = min(30.0, 2.0 ** min(4, self._consecutive_bridge_failures))
            self._backoff_until = now + delay
            self._last_error = f'ipc_disconnected:{tail}' if tail else 'ipc_disconnected'
            self.logger.warning(
                'ProxyBridgeSvc session dropped unexpectedly (%s); backing off %.0fs',
                self._last_error,
                delay,
            )

        if not config_changed and now < self._backoff_until:
            self._write_status('backoff')
            return 'backoff'

        custom = self._read_custom()
        discovered, mode = discover_windows_proxy(
            custom=custom,
            settings=win_settings,
            route_inspector=self.route_inspector,
            run=self.run,
            port_checker=self.port_checker,
            abort_check=self._stop_event.is_set,
        )
        self._last_health_check = time.monotonic()

        if mode == 'vpn_direct':
            self._last_error = None
            self._write_status('vpn_direct')
            return 'vpn_direct'
        if discovered is None:
            self._last_error = None
            self._write_status('no_proxy')
            return 'no_proxy'

        return self._start_bridge(discovered)

    def _start_bridge(self, endpoint: ProxyEndpoint) -> str:
        self.logger.info(
            'Connecting ProxyBridgeSvc IPC for %s (%s via %s)',
            endpoint.redacted(),
            endpoint.protocol_for_proxybridge(),
            endpoint.source,
        )
        try:
            self.bridge.start(endpoint, process_names=load_effective_process_names(self.root))
        except ProxyBridgeIPCError as exc:
            self._had_active_bridge = False
            if exc.code == 'service_busy':
                self._last_error = None
                self._write_status('yielded_to_external')
                return 'yielded_to_external'
            self._consecutive_bridge_failures += 1
            delay = min(30.0, 2.0 ** min(4, self._consecutive_bridge_failures))
            self._backoff_until = time.monotonic() + delay
            self._last_error = sanitize_line(str(exc))
            self.logger.warning('ProxyBridgeSvc IPC start failed (%s); backing off %.0fs', self._last_error, delay)
            self._write_status('error')
            return 'error'
        except (GuardError, ValueError) as exc:
            self._had_active_bridge = False
            self._consecutive_bridge_failures += 1
            delay = min(30.0, 2.0 ** min(4, self._consecutive_bridge_failures))
            self._backoff_until = time.monotonic() + delay
            self._last_error = sanitize_line(str(exc))
            self.logger.error('Failed starting ProxyBridgeSvc session: %s', self._last_error)
            self._write_status('error')
            return 'error'

        self._had_active_bridge = True
        self._consecutive_bridge_failures = 0
        self._backoff_until = 0.0
        self._last_error = None
        self._last_health_check = time.monotonic()
        self._last_service_state = 'running'
        self._write_status('active', endpoint)
        return 'active'

    def run_forever(self) -> int:
        secure_directory(self.root)
        mutex = _acquire_named_mutex(MUTEX_NAME)
        if mutex is None:
            self.logger.warning('Another Windows ProxyGuard instance already holds mutex %s; exiting', MUTEX_NAME)
            return 1

        lock_path = self.root / 'guard.lock'
        pid_path = pid_file_path(self.root)
        try:
            with file_lock(lock_path):
                try:
                    write_atomic_text_nofollow(pid_path, f'{os.getpid()}\n')
                except (OSError, GuardError):
                    pass

                def _handle_term(signum, _frame):
                    self.logger.info('Received signal %s; shutting down', signum)
                    self.request_stop()

                old_int = signal.signal(signal.SIGINT, _handle_term)
                old_term = signal.signal(signal.SIGTERM, _handle_term)
                old_break = None
                if hasattr(signal, 'SIGBREAK'):
                    old_break = signal.signal(signal.SIGBREAK, _handle_term)
                try:
                    self.logger.info('Windows ProxyGuard supervisor started (pid=%d)', os.getpid())
                    while not self._stop_event.is_set():
                        step_backoff = 0.0
                        try:
                            self.step()
                        except Exception as exc:
                            self._consecutive_bridge_failures += 1
                            delay = min(30.0, 2.0 ** min(4, self._consecutive_bridge_failures))
                            self._backoff_until = time.monotonic() + delay
                            step_backoff = delay
                            self._last_error = f'step_error:{type(exc).__name__}'
                            self.logger.exception(
                                'Unexpected error in supervisor step; backing off %.0fs',
                                delay,
                            )
                            self._write_status('error')
                        base_wait = (
                            self.fast_interval
                            if self._state == 'active'
                            else max(self.fast_interval, 3.0)
                        )
                        wait_seconds = max(base_wait, step_backoff)
                        self._wake_event.wait(timeout=wait_seconds)
                        self._wake_event.clear()
                finally:
                    signal.signal(signal.SIGINT, old_int)
                    signal.signal(signal.SIGTERM, old_term)
                    if old_break is not None and hasattr(signal, 'SIGBREAK'):
                        signal.signal(signal.SIGBREAK, old_break)
                    self.bridge.stop()
                    self._had_active_bridge = False
                    self._write_status('stopped', force=True)
                    try:
                        pid_path.unlink()
                    except OSError:
                        pass
                    self.logger.info('Windows ProxyGuard supervisor stopped')
        except StateError:
            self.logger.warning('Another Windows ProxyGuard instance holds %s; exiting', lock_path)
            return 1
        finally:
            _release_named_mutex(mutex)
        return 0


def query_scheduled_task_exists(
    task_name: str = TASK_NAME,
    run: Callable = subprocess.run,
) -> bool:
    if os.name != 'nt':
        return False
    kwargs: Dict[str, Any] = {
        'capture_output': True,
        'text': True,
        'timeout': 5.0,
        'check': False,
        'creationflags': _CREATE_NO_WINDOW,
    }
    try:
        res = run([resolve_windows_schtasks_path(), '/Query', '/TN', task_name], **kwargs)
    except (OSError, subprocess.SubprocessError):
        return False
    return getattr(res, 'returncode', 1) == 0


def collect_windows_status(
    state_dir: Optional[Path] = None,
    proxybridge_dir: Optional[Path] = None,
    reg_reader: Optional[Callable[[], Dict[str, Any]]] = None,
    route_inspector: Optional[Callable[[], Optional[Tuple[int, str, str]]]] = None,
    service_querier: Callable[[], Tuple[str, int]] = query_proxybridge_service,
    process_lister: Callable[[], List[Tuple[int, str]]] = list_windows_process_names,
    task_checker: Callable[[], bool] = query_scheduled_task_exists,
) -> Dict[str, Any]:
    """Gather safe, privacy-preserving Windows diagnostic status."""
    root = windows_state_root() if state_dir is None else Path(state_dir)
    pb_ok, pb_reason = verify_proxybridge_installation(proxybridge_dir)
    svc_state, svc_pid = service_querier()
    settings = read_windows_internet_settings(reg_reader=reg_reader)
    tun_iface = detect_windows_tun_vpn(route_inspector=route_inspector)
    ext_pb = find_external_proxybridge_windows(process_lister=process_lister)

    daemon_status: Dict[str, Any] = {}
    st_path = status_file_path(root)
    if st_path.is_file() and not is_reparse_or_symlink(st_path):
        try:
            daemon_status = json.loads(st_path.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            daemon_status = {}

    custom_endpoints: List[str] = []
    try:
        custom_endpoints = [ep.redacted() for ep in load_custom_proxy_file(custom_proxy_file(root))]
    except ValueError:
        custom_endpoints = ['<invalid>']

    return {
        'platform': 'windows',
        'task_name': TASK_NAME,
        'scheduled_task_registered': bool(task_checker()),
        'state_dir': str(root),
        'apps_present': detect_installed_windows_apps(),
        'proxybridge_installed': pb_ok,
        'proxybridge_check': pb_reason,
        'service_name': PB_SERVICE_NAME,
        'service_status': svc_state,
        'service_pid': svc_pid,
        'ipc_protocol_version': PB_PROTO_VERSION,
        'system_proxy_enabled': bool(settings.get('ProxyEnable')),
        'pac_configured': bool((settings.get('AutoConfigURL') or '').strip()),
        'custom_proxy_count': len(custom_endpoints),
        'custom_proxies_redacted': custom_endpoints,
        'tun_interface': tun_iface,
        'external_proxybridge_pids': [{'pid': p, 'is_cli': c} for p, c in ext_pb],
        'daemon_status': daemon_status,
    }


def _cmd_set_proxy(
    root: Path,
    spec: Optional[str],
    clear: bool,
    from_stdin: bool = False,
) -> int:
    secure_directory(root)
    target = custom_proxy_file(root)
    if is_reparse_or_symlink(target):
        raise GuardError(f'拒绝操作软链接或重解析点代理配置文件: {target}')
    if clear:
        try:
            target.unlink()
        except FileNotFoundError:
            pass
        print('已清除自定义代理配置，后台守护将在 2 秒内自动恢复系统代理或本地端口探测。')
    else:
        raw_spec = sys.stdin.read().strip() if from_stdin else (spec or '').strip()
        if not raw_spec:
            raise GuardError('请提供代理地址或端口，例如 7897 或 socks5://127.0.0.1:10808（含账密建议通过 --stdin 传入）')
        endpoint = parse_proxy_spec(raw_spec, allow_auth=True, default_source='custom')
        if endpoint.has_auth and not from_stdin:
            print('提示: 为避免凭据出现在终端历史或进程列表中，下次建议改用 `--stdin` 管道传入。', file=sys.stderr)
        write_atomic_text_nofollow(target, raw_spec + '\n')
        print(f'已保存自定义代理（仅保存在当前用户私有目录，输出与日志已脱敏，2 秒内自动生效）: {endpoint.redacted()}')
    return 0


def _cmd_uninstall(
    root: Path,
    remove_state: bool = False,
    remove_proxybridge: bool = False,
) -> int:
    from windows.win_installer import WindowsInstaller

    WindowsInstaller(state_dir=root).uninstall(
        remove_state=remove_state,
        remove_proxybridge=remove_proxybridge,
    )
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description='Antigravity & Gemini Windows Proxy Guard')
    sub = parser.add_subparsers(dest='command', required=True)

    sub.add_parser('run', help='Run background unprivileged supervisor loop')

    st = sub.add_parser('status', help='Show Windows guard and ProxyBridgeSvc status')
    st.add_argument('--json', action='store_true', dest='as_json')

    sub.add_parser('repair-bypass', help='Normalize Windows ProxyOverride loopback entries')

    sp = sub.add_parser('set-proxy', help='Save or clear custom loopback proxy')
    sp.add_argument('spec', nargs='?')
    sp.add_argument('--clear', action='store_true')
    sp.add_argument('--stdin', action='store_true', dest='from_stdin', help='Read proxy spec from stdin (avoids CLI argv/history exposure)')

    un = sub.add_parser('uninstall', help='Stop guard, remove scheduled task and runtime')
    un.add_argument('--remove-state', action='store_true')
    un.add_argument('--remove-proxybridge', action='store_true')

    args = parser.parse_args(argv)
    root = windows_state_root()

    if args.command == 'run':
        return WindowsProxyGuardSupervisor(state_dir=root).run_forever()

    if args.command == 'status':
        info = collect_windows_status(state_dir=root)
        if args.as_json:
            print(json.dumps(info, ensure_ascii=False, indent=2))
            return 0
        daemon = info.get('daemon_status') or {}
        print(f'计划任务 ({info["task_name"]}): {"已注册" if info["scheduled_task_registered"] else "未注册"}')
        print(f'ProxyBridge 文件: {"完整" if info["proxybridge_installed"] else info["proxybridge_check"]}')
        print(f'ProxyBridgeSvc 服务: {info["service_status"]} (协议 v{info["ipc_protocol_version"]})')
        print(f'当前守护状态: {daemon.get("state", "unknown")}')
        print(f'当前代理: {daemon.get("endpoint") or "无"} (协议: {daemon.get("protocol") or "-"})')
        if info.get('pac_configured') and not info.get('system_proxy_enabled'):
            print('提示: 检测到系统仅配置了 PAC 自动脚本，守护已自动使用常见本地端口嗅探；如代理端口非默认，可用 set-proxy 固定指定。')
        if info.get('tun_interface'):
            print(f'检测到活跃 TUN/VPN 默认路由网卡: {info["tun_interface"]}')
        last_err = daemon.get('last_error')
        if last_err:
            print(f'最近错误: {last_err}')
            if 'engine_start_failed' in str(last_err) or 'WinDivert' in str(last_err):
                print('排障建议: 请检查 Windows Defender 或第三方杀软是否拦截了 C:\\Program Files\\ProxyBridge\\WinDivert64.sys，或是否存在其他 WinDivert 工具冲突。')
            elif 'access_denied' in str(last_err):
                print('排障建议: 当前账户无权访问 ProxyBridgeSvc 管道，请重新运行安装程序或注销重新登录 Windows。')
        return 0

    if args.command == 'repair-bypass':
        res = repair_windows_proxy_override(state_dir=root, force=True)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if not res.get('error') else 1

    if args.command == 'set-proxy':
        return _cmd_set_proxy(root, args.spec, args.clear, from_stdin=args.from_stdin)

    if args.command == 'uninstall':
        return _cmd_uninstall(
            root,
            remove_state=args.remove_state,
            remove_proxybridge=args.remove_proxybridge,
        )

    return 2


if __name__ == '__main__':
    raise SystemExit(main())

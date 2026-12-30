"""Background LaunchAgent supervisor driving ProxyBridge for Antigravity & Gemini."""

import argparse
import collections
import fcntl
import hashlib
import json
import logging
import os
import plistlib
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional, Sequence, Tuple

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from common.helper_state import (  # noqa: E402
    prepare_state_root,
    secure_directory,
    state_root,
    write_json,
)
from common.proxy_discovery import (  # noqa: E402
    ProxyEndpoint,
    detect_tun_vpn,
    discover_proxy,
    is_tcp_port_open,
    load_custom_proxy_file,
    parse_proxy_spec,
    parse_scutil_proxy,
    probe_direct,
    probe_endpoint_via_curl,
    read_scutil_proxy,
    repair_bypass_domains,
)
from guard.core import (  # noqa: E402
    GuardError,
    PROXYBRIDGE_ALLOWED_HOSTS,
    build_https_opener as _core_build_https_opener,
    download_file_with_fallback,
    fetch_bytes_with_fallback,
    sanitize_line as _core_sanitize_line,
    validate_download_url as _core_validate_download_url,
)

LABEL = 'io.github.fengxiaohub.antigravity-proxy-guard'
PROXYBRIDGE_APP = Path('/Applications/ProxyBridge.app')
PROXYBRIDGE_CLI = PROXYBRIDGE_APP / 'Contents/MacOS/ProxyBridge'
PROXYBRIDGE_MANIFEST_URL = 'https://download.interceptsuite.com/proxybridge.json'
PROXYBRIDGE_TEAM_ID = 'L4HJT32Z59'
PROXYBRIDGE_EXTENSION_ID = 'com.interceptsuite.ProxyBridge.extension'
EXTENSION_SETTINGS_URI = 'x-apple.systempreferences:com.apple.LoginItems-Settings.extension'

ALLOWED_DOWNLOAD_HOSTS = PROXYBRIDGE_ALLOWED_HOSTS

DEFAULT_PROCESS_NAMES = (
    'com.google.GeminiMacOS*;'
    'com.google.antigravity*;'
    'Gemini;'
    'Antigravity;'
    'Antigravity Helper*;'
    'language_server*;'
    'agy;'
    'agy-desktop-*;'
    '*_mcp_server;'
    '/Applications/Gemini.app/*;'
    '/Applications/Antigravity.app/*;'
    '*/Gemini.app/*;'
    '*/Antigravity.app/*'
)

GEMINI_APP = Path('/Applications/Gemini.app')
ANTIGRAVITY_APP = Path('/Applications/Antigravity.app')
GOOGLE_TEAM_ID = 'EQHXZ8M8AV'
ANTIGRAVITY_BUNDLE_ID = 'com.google.antigravity'


def runtime_dir_for_home(home: Path) -> Path:
    return state_root(home) / 'guard'


def plist_path_for_home(home: Path, label: str = LABEL) -> Path:
    return home / 'Library/LaunchAgents' / f'{label}.plist'


def custom_proxy_file(home: Path) -> Path:
    return state_root(home) / 'proxy.txt'


def status_file_path(home: Path) -> Path:
    return state_root(home) / 'guard-status.json'


def pid_file_path(home: Path) -> Path:
    return state_root(home) / 'guard.pid'


def skipped_update_file(home: Path) -> Path:
    return state_root(home) / 'skipped-update.json'


def updater_script_path(home: Path) -> Path:
    installed = runtime_dir_for_home(home) / 'updater' / 'updater.py'
    if installed.is_file():
        return installed
    return ROOT_DIR / 'updater' / 'updater.py'


def build_launchagent_plist(
    home: Path,
    runtime_dir: Optional[Path] = None,
    label: str = LABEL,
) -> bytes:
    """Serialize LaunchAgent plist running `proxy_guard.py run` on login."""
    resolved_runtime = runtime_dir_for_home(home) if runtime_dir is None else Path(runtime_dir)
    script = resolved_runtime / 'guard' / 'proxy_guard.py'
    log_path = state_root(home) / 'guard-launchd.log'
    payload = {
        'Label': label,
        'ProgramArguments': ['/usr/bin/python3', '-B', str(script), 'run'],
        'RunAtLoad': True,
        'KeepAlive': True,
        'ProcessType': 'Interactive',
        'StandardOutPath': str(log_path),
        'StandardErrorPath': str(log_path),
        'EnvironmentVariables': {
            'HOME': str(home),
            'PYTHONUNBUFFERED': '1',
        },
    }
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML, sort_keys=True)


def build_pbprofile(
    endpoint: ProxyEndpoint,
    process_names: str = DEFAULT_PROCESS_NAMES,
) -> Dict[str, Any]:
    """Build ProxyBridge CLIProfile JSON structure with localhost bypass enforced."""
    proxy_config: Dict[str, Any] = {
        'id': 'local-proxy',
        'name': f'Local {endpoint.scheme.upper()} Proxy',
        'type': endpoint.scheme,
        'host': endpoint.host,
        'port': endpoint.port,
        'sendDomain': False,
    }
    if endpoint.username is not None:
        proxy_config['username'] = endpoint.username
        proxy_config['password'] = '' if endpoint.password is None else endpoint.password

    return {
        'name': 'Antigravity Proxy Guard',
        'dnsEnabled': False,
        'defaultProxyId': 'local-proxy',
        'proxyConfigs': [proxy_config],
        'proxyRules': [
            {
                'localId': 1,
                'name': 'Antigravity & Gemini Traffic',
                'processNames': process_names,
                'targetHosts': '*',
                'targetPorts': '*',
                'protocol': endpoint.protocol_for_proxybridge(),
                'action': 'local-proxy',
                'enabled': True,
                'includeLocalhost': False,
            }
        ],
    }


def serialize_pbprofile_bytes(
    endpoint: ProxyEndpoint,
    process_names: str = DEFAULT_PROCESS_NAMES,
) -> bytes:
    """Encode CLIProfile JSON bytes for in-memory stdin pipe delivery only."""
    return json.dumps(
        build_pbprofile(endpoint, process_names=process_names),
        ensure_ascii=False,
    ).encode('utf-8')


_CREDENTIAL_URL_RE = re.compile(
    r'((?:https?|socks(?:5h?|4a?)?)://)[^\s"\'<>]+@',
    flags=re.IGNORECASE,
)
_CREDENTIAL_LOOPBACK_SPACE_RE = re.compile(
    r'((?:https?|socks(?:5h?|4a?)?)://)(?:(?!(?:https?|socks(?:5h?|4a?)?)://)[^\r\n])+@'
    r'((?:localhost|127(?:\.\d{1,3}){3}|\[::1\]|::1):\d{1,5}\b)',
    flags=re.IGNORECASE,
)
_CREDENTIAL_JSON_RE = re.compile(
    r'("(?:password|username)"\s*:\s*")((?:\\.|[^"\\])*)(")',
    flags=re.IGNORECASE,
)
_CREDENTIAL_CURL_RE = re.compile(
    r'(proxy-user\s*=\s*")((?:\\.|[^"\\])*)(")',
    flags=re.IGNORECASE,
)


def _sanitize_line(text: str) -> str:
    cleaned = _CREDENTIAL_URL_RE.sub(r'\1***@', text)
    cleaned = _CREDENTIAL_LOOPBACK_SPACE_RE.sub(r'\1***@\2', cleaned)
    cleaned = _CREDENTIAL_JSON_RE.sub(r'\1***\3', cleaned)
    cleaned = _CREDENTIAL_CURL_RE.sub(r'\1***\3', cleaned)
    return cleaned


def _write_atomic_text_nofollow(path: Path, content: str, mode: int = 0o600) -> None:
    """Atomically write *content* to *path* while refusing symlinks on target or parent."""
    if path.parent.is_symlink() or path.is_symlink():
        raise GuardError(f'拒绝写入软链接路径: {path}')
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp_name = tempfile.mkstemp(prefix=f'.{path.name}.', dir=str(path.parent))
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        if path.is_symlink():
            raise GuardError(f'拒绝写入软链接路径: {path}')
        os.replace(tmp_name, str(path))
        dir_fd = os.open(str(path.parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _resolve_bundle_executable_relpath(
    app_path: Path,
    executable_relpath: Optional[str] = None,
) -> Optional[str]:
    if executable_relpath is not None:
        return executable_relpath
    info_plist = app_path / 'Contents/Info.plist'
    if info_plist.is_file() and not info_plist.is_symlink():
        try:
            info_data = plistlib.loads(info_plist.read_bytes())
            exe_name = info_data.get('CFBundleExecutable')
            if isinstance(exe_name, str) and exe_name and '/' not in exe_name and exe_name not in ('.', '..'):
                return f'Contents/MacOS/{exe_name}'
        except (OSError, plistlib.InvalidFileException, ValueError):
            pass
    default_name = 'ProxyBridge' if app_path.name == 'ProxyBridge.app' else (app_path.stem or 'ProxyBridge')
    return f'Contents/MacOS/{default_name}'


def _is_outer_finder_info_only(
    app_path: Path,
    verify_output: str,
    run: Callable = subprocess.run,
) -> bool:
    """Return True only when strict codesign failed solely due to outer com.apple.FinderInfo."""
    if 'resource fork, finder information, or similar detritus not allowed' not in verify_output.lower():
        return False

    try:
        detail = run(
            ['/usr/bin/codesign', '--verify', '--deep', '--strict', '-vv', str(app_path)],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False

    detail_out = '\n'.join(
        part for part in (getattr(detail, 'stdout', ''), getattr(detail, 'stderr', '')) if part
    )
    disallowed = re.findall(
        r'^file with invalid attached data:\s*Disallowed xattr\s+(\S+)\s+found on\s+(.+?)\s*$',
        detail_out,
        flags=re.MULTILINE,
    )
    if len(disallowed) != 1:
        return False
    xattr_name, xattr_target = disallowed[0]
    allowed_targets = {str(app_path), str(app_path.resolve())}
    if xattr_name != 'com.apple.FinderInfo' or xattr_target not in allowed_targets:
        return False

    try:
        deep_only = run(
            ['/usr/bin/codesign', '--verify', '--deep', str(app_path)],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return getattr(deep_only, 'returncode', 1) == 0


def verify_app_signature(
    app_path: Path = PROXYBRIDGE_APP,
    expected_team_id: str = PROXYBRIDGE_TEAM_ID,
    run: Callable = subprocess.run,
    executable_relpath: Optional[str] = None,
) -> Tuple[bool, str]:
    """Verify macOS app bundle presence, strict codesign integrity, and Developer Team ID."""
    if app_path.is_symlink() or not app_path.is_dir():
        return False, 'missing'
    rel_exe = _resolve_bundle_executable_relpath(app_path, executable_relpath)
    if not rel_exe:
        return False, 'missing'
    cli = app_path / rel_exe
    if cli.is_symlink() or not cli.is_file():
        return False, 'missing'

    try:
        verify = run(
            ['/usr/bin/codesign', '--verify', '--deep', '--strict', str(app_path)],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f'verify_error:{type(exc).__name__}'
    if getattr(verify, 'returncode', 1) != 0:
        verify_out = '\n'.join(
            part for part in (getattr(verify, 'stdout', ''), getattr(verify, 'stderr', '')) if part
        )
        # macOS Finder / Time Machine can attach com.apple.FinderInfo on /Applications/*.app;
        # tolerate only that exact outer xattr when deep signature verification still passes.
        if not _is_outer_finder_info_only(app_path, verify_out, run=run):
            return False, 'signature_invalid'

    try:
        info = run(
            ['/usr/bin/codesign', '-dv', '--verbose=2', str(app_path)],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f'inspect_error:{type(exc).__name__}'
    if getattr(info, 'returncode', 1) != 0:
        return False, 'inspect_failed'

    combined = '\n'.join(
        part for part in (getattr(info, 'stdout', ''), getattr(info, 'stderr', '')) if part
    )
    match = re.search(r'^TeamIdentifier=([A-Z0-9]+)$', combined, flags=re.MULTILINE)
    if not match:
        return False, 'team_missing'
    if match.group(1) != expected_team_id:
        return False, f'team_mismatch:{match.group(1)}'
    return True, 'ok'


def check_extension_status(
    extension_id: str = PROXYBRIDGE_EXTENSION_ID,
    run: Callable = subprocess.run,
) -> str:
    """Return ProxyBridge system extension state: enabled, pending_approval, disabled, missing, or unknown."""
    try:
        completed = run(
            ['/usr/bin/systemextensionsctl', 'list'],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return 'unknown'
    if getattr(completed, 'returncode', 1) != 0:
        return 'unknown'
    stdout = getattr(completed, 'stdout', '') or ''
    matched_states: List[str] = []
    for raw_line in stdout.splitlines():
        if extension_id in raw_line:
            lowered = raw_line.lower()
            if '[activated enabled]' in lowered:
                matched_states.append('enabled')
            elif 'waiting' in lowered:
                matched_states.append('pending_approval')
            else:
                matched_states.append('disabled')
    if 'enabled' in matched_states:
        return 'enabled'
    if 'pending_approval' in matched_states:
        return 'pending_approval'
    if matched_states:
        return matched_states[0]
    return 'missing'


def inspect_running_processes(
    own_pid: Optional[int] = None,
    run: Callable = subprocess.run,
) -> Tuple[List[Tuple[int, bool]], bool, bool]:
    """Single `ps` pass returning `(external_proxybridge_pids, antigravity_running, shipit_running)`."""
    try:
        completed = run(
            ['/bin/ps', '-axo', 'pid=,command='],
            capture_output=True,
            text=True,
            timeout=4.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return [], False, False
    if getattr(completed, 'returncode', 1) != 0:
        return [], False, False
    results: List[Tuple[int, bool]] = []
    antigravity_running = False
    shipit_running = False
    cli_suffix = 'ProxyBridge.app/Contents/MacOS/ProxyBridge'
    agy_suffix = 'Antigravity.app/Contents/MacOS/Antigravity'
    for raw_line in (getattr(completed, 'stdout', '') or '').splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) < 2 or not parts[0].isdigit():
            continue
        pid = int(parts[0])
        cmd = parts[1]
        if cli_suffix in cmd:
            if own_pid is None or pid != own_pid:
                is_cli = ' --cli' in cmd or cmd.endswith('--cli')
                results.append((pid, is_cli))
        if agy_suffix in cmd:
            antigravity_running = True
        if 'com.google.antigravity.ShipIt' in cmd or ('Antigravity.app' in cmd and 'ShipIt' in cmd):
            shipit_running = True
    return results, antigravity_running, shipit_running


def find_external_proxybridge_pids(
    own_pid: Optional[int] = None,
    run: Callable = subprocess.run,
) -> List[Tuple[int, bool]]:
    """Return list of `(pid, is_cli)` for other running ProxyBridge app/CLI processes."""
    external_pb, _, _ = inspect_running_processes(own_pid=own_pid, run=run)
    return external_pb


def has_pending_antigravity_update_cache(home: Path) -> bool:
    """Fast filesystem check for staged Antigravity official update files."""
    pending_zip = home / 'Library/Caches/com.google.antigravity/pending/Antigravity.zip'
    if pending_zip.is_file() and not pending_zip.is_symlink():
        return True
    shipit_dir = home / 'Library/Caches/com.google.antigravity.ShipIt'
    if shipit_dir.is_dir() and not shipit_dir.is_symlink():
        try:
            for entry in shipit_dir.iterdir():
                if entry.is_dir() and not entry.is_symlink():
                    if entry.name.endswith('.app'):
                        return True
                    for nested in entry.iterdir():
                        if nested.name == 'Antigravity.app' and nested.is_dir():
                            return True
        except OSError:
            return False
    return False


def is_antigravity_localized(
    app_path: Path = ANTIGRAVITY_APP,
    run: Callable = subprocess.run,
) -> bool:
    """Return True if Antigravity.app exists and its official Google signature was modified (localized)."""
    if not app_path.is_dir() or app_path.is_symlink():
        return False
    info_plist = app_path / 'Contents/Info.plist'
    if not info_plist.is_file() or info_plist.is_symlink():
        return False
    try:
        info_data = plistlib.loads(info_plist.read_bytes())
    except (OSError, plistlib.InvalidFileException, ValueError):
        return False
    if info_data.get('CFBundleIdentifier') != ANTIGRAVITY_BUNDLE_ID:
        return False
    exe_name = info_data.get('CFBundleExecutable') or 'Antigravity'
    if not isinstance(exe_name, str) or not exe_name or '/' in exe_name or exe_name in ('.', '..'):
        return False
    ok, reason = verify_app_signature(
        app_path=app_path,
        expected_team_id=GOOGLE_TEAM_ID,
        run=run,
        executable_relpath=f'Contents/MacOS/{exe_name}',
    )
    if ok:
        return False
    return reason in ('signature_invalid', 'inspect_failed', 'team_missing') or reason.startswith('team_mismatch:')


def read_skipped_update_version(home: Path) -> Optional[str]:
    path = skipped_update_file(home)
    if not path.is_file() or path.is_symlink():
        return None
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
        val = data.get('skipped_version')
        return str(val) if val else None
    except (OSError, ValueError):
        return None


def save_skipped_update_version(home: Path, version_str: str) -> None:
    prepare_state_root(home)
    write_json(skipped_update_file(home), {'skipped_version': version_str})


def run_updater_command(
    home: Path,
    args: Sequence[str],
    run: Callable = subprocess.run,
    timeout: float = 120.0,
) -> str:
    """Invoke bundled `updater/updater.py` safely with `HOME` and `PYTHONPATH` set."""
    script = updater_script_path(home)
    if not script.is_file():
        return 'FAIL 未找到更新脚本，请重新运行安装程序。'
    env = dict(os.environ)
    env['HOME'] = str(home)
    common_dir = runtime_dir_for_home(home) / 'common'
    fallback_common = ROOT_DIR / 'common'
    py_paths = [str(p) for p in (script.parent, common_dir, fallback_common) if p.is_dir()]
    if env.get('PYTHONPATH'):
        py_paths.append(env['PYTHONPATH'])
    env['PYTHONPATH'] = os.pathsep.join(py_paths)
    try:
        completed = run(
            ['/usr/bin/python3', '-B', str(script)] + list(args),
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return f'FAIL 更新后端执行失败：{type(exc).__name__}'
    out = (getattr(completed, 'stdout', '') or '').strip()
    return out.splitlines()[-1] if out else 'FAIL 更新后端未返回结果。'


def prompt_localized_update_dialog(
    before: str,
    after: str,
    run: Callable = subprocess.run,
) -> str:
    """Display non-intrusive native macOS dialog on Antigravity exit; return upgrade|skip|later."""
    script = (
        'on run argv\n'
        '  set msg to item 1 of argv\n'
        '  set res to display dialog msg with title "Antigravity 发现已下载的新版本" '
        'buttons {"跳过此版本", "稍后提醒", "立即安全升级"} '
        'default button "立即安全升级" cancel button "稍后提醒" giving up after 300\n'
        '  if gave up of res then return "later"\n'
        '  return button returned of res\n'
        'end run'
    )
    msg = (
        f'检测到官方新版 Antigravity {after} 已下载完成（当前版本 {before}，已打汉化补丁无法走官方自更新）。\n\n'
        '安全升级将替换为最新官方签名版并自动保留旧版备份（如需中文界面可升级后重打汉化）。是否现在升级？'
    )
    try:
        completed = run(
            ['/usr/bin/osascript', '-e', script, '--', msg],
            capture_output=True,
            text=True,
            timeout=315.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return 'later'
    if getattr(completed, 'returncode', 1) != 0:
        return 'later'
    choice = (getattr(completed, 'stdout', '') or '').strip()
    if choice == '立即安全升级':
        return 'upgrade'
    if choice == '跳过此版本':
        return 'skip'
    return 'later'


def show_update_alert(title: str, message: str, run: Callable = subprocess.run) -> None:
    script = (
        'on run argv\n'
        '  display alert (item 1 of argv) message (item 2 of argv)\n'
        'end run'
    )
    try:
        run(
            ['/usr/bin/osascript', '-e', script, '--', title, message],
            capture_output=True,
            text=True,
            timeout=60.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def maybe_handle_localized_exit_update(
    home: Path,
    app_path: Path = ANTIGRAVITY_APP,
    run: Callable = subprocess.run,
    logger: Optional[logging.Logger] = None,
) -> str:
    """Check & gently prompt localized Antigravity users upon exit when a verified update is staged."""
    if not has_pending_antigravity_update_cache(home):
        return 'no_cache'
    if not is_antigravity_localized(app_path=app_path, run=run):
        return 'official_app'

    check_out = run_updater_command(home, ['check'], run=run)
    parts = check_out.split()
    if len(parts) != 4 or parts[0] != 'READY' or not re.fullmatch(r'[0-9a-f]{32}', parts[3]):
        return 'not_ready'
    before, after, token = parts[1], parts[2], parts[3]
    if read_skipped_update_version(home) == after:
        return 'skipped_before'

    if logger is not None:
        logger.info('Localized Antigravity exited with verified update ready: %s -> %s', before, after)
    choice = prompt_localized_update_dialog(before, after, run=run)
    if choice == 'skip':
        save_skipped_update_version(home, after)
        if logger is not None:
            logger.info('User skipped localized update prompt for version %s', after)
        return 'skipped'
    if choice != 'upgrade':
        return 'later'

    install_out = run_updater_command(home, ['install', token], run=run)
    if install_out.startswith('OK '):
        show_update_alert(
            'Antigravity 已更新完成',
            f'已安全升级到官方版 {after} 并自动重新打开，原版本已保留备份。',
            run=run,
        )
        return 'upgraded'
    if install_out.startswith('WARN '):
        show_update_alert(
            'Antigravity 已更新（请确认启动状态）',
            f'已替换到官方版 {after}，若界面异常可运行 proxy_guard.py rollback 一键恢复旧版。',
            run=run,
        )
        return 'upgraded_warn'
    detail = install_out[5:].strip() if install_out.startswith('FAIL ') else install_out
    show_update_alert('Antigravity 更新未完成', detail or '请稍后重试。', run=run)
    return 'upgrade_failed'


def validate_download_url(url: str) -> str:
    """Verify URL uses HTTPS on an allowlisted ProxyBridge release host."""
    return _core_validate_download_url(url, allowed_hosts=ALLOWED_DOWNLOAD_HOSTS)


def _build_https_opener() -> urllib.request.OpenerDirector:
    return _core_build_https_opener(allowed_hosts=ALLOWED_DOWNLOAD_HOSTS)


def _default_macos_installer_proxy_discoverer(
    home: Optional[Path] = None,
    run: Callable = subprocess.run,
) -> Optional[ProxyEndpoint]:
    """
    Discover an active local loopback proxy on macOS for downloading ProxyBridge.

    Prefers live-verified Tier 1/2/3 proxies via `discover_proxy`. If `discover_proxy` returns
    `none` (e.g., `generate_204` filtered by a rule while GitHub is reachable via system proxy),
    falls back to the first listening loopback endpoint from `proxy.txt` or `scutil --proxy`.
    """
    resolved_home = Path.home() if home is None else Path(home)
    custom: List[ProxyEndpoint] = []
    try:
        custom = load_custom_proxy_file(custom_proxy_file(resolved_home))
    except (OSError, ValueError):
        custom = []

    try:
        ep, mode = discover_proxy(custom=custom, run=run)
    except Exception:
        ep, mode = None, 'none'
    if mode == 'proxy' and ep is not None:
        return ep
    if mode == 'vpn_direct':
        # Global TUN/NIC VPN owns the default route and direct outbound works:
        # prefer urllib direct download instead of routing through a local proxy port.
        return None

    fallback_candidates: List[ProxyEndpoint] = list(custom)
    try:
        fallback_candidates.extend(parse_scutil_proxy(read_scutil_proxy(run=run)))
    except Exception:
        pass
    for candidate in fallback_candidates:
        if is_tcp_port_open(candidate.host, candidate.port, timeout=0.5):
            return candidate
    return None


def fetch_proxybridge_manifest(
    manifest_url: str = PROXYBRIDGE_MANIFEST_URL,
    opener: Optional[Any] = None,
    timeout: float = 15.0,
    proxy_endpoint: Optional[ProxyEndpoint] = None,
    run: Callable = subprocess.run,
    curl_path: Optional[str] = '/usr/bin/curl',
) -> Tuple[str, Optional[str]]:
    """Fetch official ProxyBridge manifest and return validated `(macos_pkg_url, version)`."""
    checked_url = validate_download_url(manifest_url)
    try:
        raw_bytes = fetch_bytes_with_fallback(
            checked_url,
            max_bytes=256 * 1024,
            allowed_hosts=ALLOWED_DOWNLOAD_HOSTS,
            proxy_endpoint=proxy_endpoint,
            opener=opener,
            run=run,
            curl_path=curl_path,
            timeout=timeout,
            user_agent='antigravity-proxy-guard/2.1',
        )
    except GuardError as exc:
        msg = _core_sanitize_line(str(exc))
        if msg.startswith('untrusted download') or msg.startswith('too many redirects'):
            raise
        raise GuardError(f'failed to fetch ProxyBridge manifest: {msg}') from exc

    try:
        data = json.loads(raw_bytes.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GuardError(f'failed to parse ProxyBridge manifest JSON: {exc}') from exc

    macos_info = data.get('macos') if isinstance(data, dict) else None
    if not isinstance(macos_info, dict) or not macos_info.get('download'):
        raise GuardError('ProxyBridge manifest missing macos download URL')
    pkg_url = validate_download_url(str(macos_info['download']))
    version = macos_info.get('version')
    return pkg_url, (str(version) if version is not None else None)


def verify_pkg_signature(
    pkg_path: Path,
    expected_team_id: str = PROXYBRIDGE_TEAM_ID,
    run: Callable = subprocess.run,
) -> None:
    """Verify `.pkg` Developer ID Installer certificate Team ID and Gatekeeper trust."""
    if not pkg_path.is_file():
        raise GuardError(f'missing installer package: {pkg_path}')

    pkgutil_res = run(
        ['/usr/sbin/pkgutil', '--check-signature', str(pkg_path)],
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    if getattr(pkgutil_res, 'returncode', 1) != 0:
        raise GuardError('ProxyBridge package signature verification failed')

    pkgutil_out = '\n'.join(
        part for part in (getattr(pkgutil_res, 'stdout', ''), getattr(pkgutil_res, 'stderr', '')) if part
    )
    expected_token = f'({expected_team_id})'
    if 'Developer ID Installer' not in pkgutil_out or expected_token not in pkgutil_out:
        raise GuardError('ProxyBridge package Developer ID team verification failed')

    spctl_res = run(
        ['/usr/sbin/spctl', '-a', '-vv', '-t', 'install', str(pkg_path)],
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    if getattr(spctl_res, 'returncode', 1) != 0:
        raise GuardError('ProxyBridge package failed spctl assessment')


MAX_PKG_BYTES = 200 * 1024 * 1024
# Hard ceiling for one curl request of the installer package; slow-but-progressing proxies
# must not be cut off by the short per-operation *timeout* (stalls are detected separately).
PKG_DOWNLOAD_MAX_SECONDS = 900.0


def _download_pkg(
    pkg_url: str,
    dest_path: Path,
    opener: Optional[Any] = None,
    timeout: float = 60.0,
    proxy_endpoint: Optional[ProxyEndpoint] = None,
    run: Callable = subprocess.run,
    curl_path: Optional[str] = '/usr/bin/curl',
    max_total_time: float = PKG_DOWNLOAD_MAX_SECONDS,
) -> None:
    checked_url = validate_download_url(pkg_url)
    try:
        download_file_with_fallback(
            checked_url,
            dest_path,
            expected_sha256=None,
            max_bytes=MAX_PKG_BYTES,
            allowed_hosts=ALLOWED_DOWNLOAD_HOSTS,
            proxy_endpoint=proxy_endpoint,
            opener=opener,
            run=run,
            curl_path=curl_path,
            timeout=timeout,
            user_agent='antigravity-proxy-guard/2.1',
            max_total_time=max_total_time,
        )
    except GuardError as exc:
        msg = _core_sanitize_line(str(exc))
        if (
            msg.startswith('untrusted download')
            or msg.startswith('too many redirects')
            or 'exceeds maximum allowed size' in msg
            or msg.startswith('拒绝下载到')
        ):
            raise
        raise GuardError(f'failed to download ProxyBridge package: {msg}') from exc


def _install_pkg(
    pkg_path: Path,
    run: Callable = subprocess.run,
    allow_admin_prompt: bool = True,
) -> None:
    cmd = ['/usr/sbin/installer', '-pkg', str(pkg_path), '-target', '/']
    if os.geteuid() == 0:
        res = run(cmd, capture_output=True, text=True, timeout=120.0, check=False)
        if getattr(res, 'returncode', 1) != 0:
            raise GuardError('ProxyBridge pkg installer exited non-zero')
        return

    res = run(cmd, capture_output=True, text=True, timeout=120.0, check=False)
    if getattr(res, 'returncode', 1) == 0:
        return
    if not allow_admin_prompt:
        raise GuardError('administrator privileges required to install ProxyBridge.pkg')

    quoted = shlex.quote(str(pkg_path))
    script = f'do shell script "/usr/sbin/installer -pkg " & {json.dumps(quoted)} & " -target /" with administrator privileges'
    osa_res = run(
        ['/usr/bin/osascript', '-e', script],
        capture_output=True,
        text=True,
        timeout=180.0,
        check=False,
    )
    if getattr(osa_res, 'returncode', 1) != 0:
        raise GuardError('ProxyBridge installation was cancelled or failed authentication')


def ensure_proxybridge_installed(
    app_path: Path = PROXYBRIDGE_APP,
    run: Callable = subprocess.run,
    opener: Optional[Any] = None,
    allow_download: bool = True,
    allow_admin_prompt: bool = True,
    open_settings_if_pending: bool = False,
    proxy_discoverer: Optional[Callable[..., Optional[ProxyEndpoint]]] = None,
    curl_path: Optional[str] = '/usr/bin/curl',
) -> Dict[str, Any]:
    """Ensure verified ProxyBridge.app exists and report system extension status."""
    ok, sig_reason = verify_app_signature(app_path=app_path, run=run)
    installed_now = False

    if not ok:
        if not allow_download:
            raise GuardError(f'ProxyBridge.app not ready ({sig_reason})')
        proxy_ep: Optional[ProxyEndpoint] = None
        if opener is None:
            discoverer = (
                _default_macos_installer_proxy_discoverer
                if proxy_discoverer is None
                else proxy_discoverer
            )
            try:
                proxy_ep = discoverer(run=run)
            except Exception:
                proxy_ep = None
        pkg_url, version = fetch_proxybridge_manifest(
            opener=opener,
            proxy_endpoint=proxy_ep,
            run=run,
            curl_path=curl_path,
        )
        with tempfile.TemporaryDirectory(prefix='proxybridge-pkg-') as tmpdir:
            pkg_path = Path(tmpdir) / 'ProxyBridge-Installer.pkg'
            _download_pkg(
                pkg_url,
                pkg_path,
                opener=opener,
                proxy_endpoint=proxy_ep,
                run=run,
                curl_path=curl_path,
            )
            verify_pkg_signature(pkg_path, run=run)
            _install_pkg(pkg_path, run=run, allow_admin_prompt=allow_admin_prompt)
        installed_now = True
        ok, sig_reason = verify_app_signature(app_path=app_path, run=run)
        if not ok:
            raise GuardError(f'ProxyBridge.app verification failed after install: {sig_reason}')
    else:
        version = None

    ext_status = check_extension_status(run=run)
    if ext_status == 'missing' and app_path.is_dir() and open_settings_if_pending:
        run(['/usr/bin/open', '-a', str(app_path)], capture_output=True, text=True, timeout=10.0, check=False)
        time.sleep(1.5)
        ext_status = check_extension_status(run=run)

    if ext_status in ('pending_approval', 'missing', 'disabled') and open_settings_if_pending:
        run(
            ['/usr/bin/open', EXTENSION_SETTINGS_URI],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )

    return {
        'app_verified': ok,
        'signature_status': sig_reason,
        'installed_now': installed_now,
        'downloaded_version': version,
        'extension_status': ext_status,
    }


class ProxyBridgeProcess:
    """Manages one foreground `ProxyBridge --cli --profile -` child process."""

    def __init__(
        self,
        cli_path: Path = PROXYBRIDGE_CLI,
        popen: Callable = subprocess.Popen,
        process_names: str = DEFAULT_PROCESS_NAMES,
    ) -> None:
        self.cli_path = Path(cli_path)
        self.popen = popen
        self.process_names = process_names
        self._proc: Optional[Any] = None
        self._endpoint: Optional[ProxyEndpoint] = None
        self._started_at: float = 0.0
        self._stderr_tail: Deque[str] = collections.deque(maxlen=25)
        self._reader: Optional[threading.Thread] = None

    @property
    def pid(self) -> Optional[int]:
        if self._proc is None:
            return None
        return getattr(self._proc, 'pid', None)

    @property
    def endpoint(self) -> Optional[ProxyEndpoint]:
        return self._endpoint

    @endpoint.setter
    def endpoint(self, value: Optional[ProxyEndpoint]) -> None:
        self._endpoint = value

    @property
    def started_at(self) -> float:
        return self._started_at

    @property
    def stderr_tail(self) -> List[str]:
        return list(self._stderr_tail)

    def is_running(self) -> bool:
        if self._proc is None:
            return False
        return self._proc.poll() is None

    def _drain_stderr(self, pipe: Any) -> None:
        if pipe is None:
            return
        try:
            for raw in iter(pipe.readline, b''):
                text = raw.decode('utf-8', errors='replace').strip()
                if text:
                    self._stderr_tail.append(_sanitize_line(text))
        except (OSError, ValueError):
            pass
        finally:
            try:
                pipe.close()
            except OSError:
                pass

    def start(self, endpoint: ProxyEndpoint, startup_grace: float = 0.4) -> bool:
        """Start ProxyBridge with *endpoint* profile delivered solely over stdin."""
        self.stop()
        if not self.cli_path.is_file():
            raise GuardError(f'missing ProxyBridge CLI: {self.cli_path}')

        profile_bytes = serialize_pbprofile_bytes(endpoint, process_names=self.process_names)
        self._stderr_tail.clear()
        proc = self.popen(
            [str(self.cli_path), '--cli', '--profile', '-', '--verbose', '0'],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            close_fds=True,
        )
        try:
            if proc.stdin is not None:
                proc.stdin.write(profile_bytes)
                proc.stdin.flush()
                proc.stdin.close()
        except OSError as exc:
            self._proc = proc
            self.stop()
            raise GuardError(f'failed writing profile to ProxyBridge stdin: {exc}') from exc

        self._proc = proc
        self._endpoint = endpoint
        self._started_at = time.monotonic()

        if getattr(proc, 'stderr', None) is not None:
            self._reader = threading.Thread(
                target=self._drain_stderr,
                args=(proc.stderr,),
                name='proxybridge-stderr-drain',
                daemon=True,
            )
            self._reader.start()

        deadline = time.monotonic() + max(0.0, startup_grace)
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                return False
            time.sleep(0.05)
        return proc.poll() is None

    def stop(self, grace_seconds: float = 6.0) -> None:
        """Stop managed ProxyBridge cleanly via SIGTERM, then SIGKILL if needed."""
        proc = self._proc
        self._proc = None
        self._endpoint = None
        if proc is None:
            return
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=grace_seconds)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass
            except OSError:
                pass
        if self._reader is not None and self._reader.is_alive():
            self._reader.join(timeout=0.5)
        self._reader = None


def _setup_logger(home: Path) -> logging.Logger:
    root = prepare_state_root(home)
    logger = logging.getLogger(f'antigravity_proxy_guard.{os.getpid()}')
    logger.setLevel(logging.INFO)
    logger.propagate = False
    for existing in list(logger.handlers):
        logger.removeHandler(existing)
        try:
            existing.close()
        except Exception:
            pass
    handler = RotatingFileHandler(
        str(root / 'guard-run.log'),
        maxBytes=512 * 1024,
        backupCount=1,
        encoding='utf-8',
    )
    handler.setFormatter(logging.Formatter('%(asctime)s [%(levelname)s] %(message)s'))
    logger.addHandler(handler)
    return logger


def _file_stamp(path: Path) -> Tuple[int, int]:
    try:
        st = path.stat()
        return (int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        return (0, 0)


class ProxyGuardSupervisor:
    """Adaptive foreground supervisor managing ProxyBridge rules on macOS."""

    def __init__(
        self,
        home: Optional[Path] = None,
        bridge: Optional[ProxyBridgeProcess] = None,
        run: Callable = subprocess.run,
        port_checker: Callable[[str, int], bool] = is_tcp_port_open,
        fast_interval: float = 2.0,
        health_interval: float = 30.0,
        bypass_interval: float = 60.0,
        localized_exit_grace: float = 3.0,
        enable_localized_exit_prompt: bool = True,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        self.home = Path(os.environ.get('HOME', '')) if home is None else Path(home)
        prepare_state_root(self.home)
        self.bridge = ProxyBridgeProcess() if bridge is None else bridge
        self.run = run
        self.port_checker = port_checker
        self.fast_interval = fast_interval
        self.health_interval = health_interval
        self.bypass_interval = bypass_interval
        self.localized_exit_grace = localized_exit_grace
        self.enable_localized_exit_prompt = enable_localized_exit_prompt
        self.logger = _setup_logger(self.home) if logger is None else logger
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._state = 'starting'
        self._last_error: Optional[str] = None
        self._last_scutil_hash = ''
        self._last_custom_stamp = (0, 0)
        self._last_health_check = 0.0
        self._last_bypass_check = 0.0
        self._last_app_verify_at = 0.0
        self._bypass_repaired_services: List[str] = []
        self._consecutive_bridge_failures = 0
        self._consecutive_health_failures = 0
        self._backoff_until = 0.0
        self._last_tun_iface: Optional[str] = None
        self._last_ext_status: str = 'unknown'
        self._last_status_snapshot: Optional[Tuple[Any, ...]] = None
        self._last_status_write_at: float = 0.0
        self._last_wall_time: float = time.time()
        self._antigravity_was_running: bool = False
        self._localized_check_after: float = 0.0
        self._localized_prompt_thread: Optional[threading.Thread] = None

    def request_stop(self) -> None:
        self._stop_event.set()
        self._wake_event.set()

    def request_wake(self) -> None:
        self._wake_event.set()

    def _read_custom(self) -> List[ProxyEndpoint]:
        path = custom_proxy_file(self.home)
        try:
            return load_custom_proxy_file(path)
        except ValueError as exc:
            self._last_error = f'invalid_proxy_txt:{exc}'
            self.logger.warning('Ignoring invalid proxy.txt entry: %s', exc)
            return []

    def _write_status(self, state: str, endpoint: Optional[ProxyEndpoint] = None, force: bool = False) -> None:
        self._state = state
        ep_redacted = endpoint.redacted() if endpoint is not None else None
        ep_source = endpoint.source if endpoint is not None else None
        proto = endpoint.protocol_for_proxybridge() if endpoint is not None else None
        pb_pid = self.bridge.pid if self.bridge.is_running() else None
        snapshot = (
            state,
            ep_redacted,
            ep_source,
            proto,
            pb_pid,
            self._last_ext_status,
            self._last_tun_iface,
            tuple(self._bypass_repaired_services),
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
            'updated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            'pid': os.getpid(),
            'state': state,
            'endpoint': ep_redacted,
            'endpoint_source': ep_source,
            'protocol': proto,
            'proxybridge_pid': pb_pid,
            'extension_status': self._last_ext_status,
            'tun_interface': self._last_tun_iface,
            'bypass_repaired_services': list(self._bypass_repaired_services),
            'last_error': self._last_error,
        }
        try:
            write_json(status_file_path(self.home), payload)
            self._last_status_snapshot = snapshot
            self._last_status_write_at = now
        except OSError:
            pass

    def _maybe_repair_bypass(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and (now - self._last_bypass_check) < self.bypass_interval:
            return
        self._last_bypass_check = now
        result = repair_bypass_domains(run=self.run)
        repaired = list(result.get('repaired', []))
        if repaired:
            self._bypass_repaired_services = repaired
            self.logger.info('Normalized proxybypassdomains on services: %s', ', '.join(repaired))

    def _schedule_localized_exit_check(self, now: float, agy_running: bool, shipit_running: bool) -> None:
        if agy_running:
            self._antigravity_was_running = True
            self._localized_check_after = 0.0
            return
        if self._antigravity_was_running:
            self._antigravity_was_running = False
            self._localized_check_after = now + max(0.0, self.localized_exit_grace)
        if (
            self.enable_localized_exit_prompt
            and self._localized_check_after
            and now >= self._localized_check_after
        ):
            self._localized_check_after = 0.0
            if shipit_running:
                return
            if self._localized_prompt_thread is not None and self._localized_prompt_thread.is_alive():
                return
            if not has_pending_antigravity_update_cache(self.home):
                return
            self._localized_prompt_thread = threading.Thread(
                target=maybe_handle_localized_exit_update,
                kwargs={'home': self.home, 'run': self.run, 'logger': self.logger},
                name='localized-update-prompt',
                daemon=True,
            )
            self._localized_prompt_thread.start()

    def step(self) -> str:
        """Execute a single supervision pass and return resulting state."""
        now = time.monotonic()
        wall_now = time.time()
        woke_from_sleep = (wall_now - self._last_wall_time) > 30.0
        self._last_wall_time = wall_now

        custom_stamp = _file_stamp(custom_proxy_file(self.home))
        scutil_text = read_scutil_proxy(run=self.run)
        scutil_hash = hashlib.sha256(scutil_text.encode('utf-8', errors='replace')).hexdigest()
        config_changed = (
            woke_from_sleep
            or custom_stamp != self._last_custom_stamp
            or scutil_hash != self._last_scutil_hash
        )
        self._last_custom_stamp = custom_stamp
        self._last_scutil_hash = scutil_hash

        self._maybe_repair_bypass(force=config_changed or self._last_bypass_check == 0.0)

        ext_pids, agy_running, shipit_running = inspect_running_processes(
            own_pid=self.bridge.pid,
            run=self.run,
        )
        self._schedule_localized_exit_check(now, agy_running, shipit_running)

        if ext_pids:
            has_gui = any(not is_cli for _, is_cli in ext_pids)
            state_name = 'yielded_to_gui' if has_gui else 'yielded_to_external'
            if self.bridge.is_running():
                self.logger.info('Yielding to external ProxyBridge instance (%s)', state_name)
                self.bridge.stop()
            self._last_error = None
            self._write_status(state_name)
            return state_name

        need_app_verify = (
            not self.bridge.is_running()
            or config_changed
            or self._last_app_verify_at == 0.0
            or (now - self._last_app_verify_at) >= self.health_interval
        )
        if need_app_verify:
            app_ok, sig_reason = verify_app_signature(run=self.run)
            if not app_ok:
                self._last_app_verify_at = 0.0
                if self.bridge.is_running():
                    self.bridge.stop()
                self._last_error = f'proxybridge:{sig_reason}'
                self._write_status('proxybridge_missing')
                return 'proxybridge_missing'
            self._last_app_verify_at = now

        self._last_ext_status = check_extension_status(run=self.run)
        if self._last_ext_status != 'enabled':
            if self.bridge.is_running():
                self.bridge.stop()
            self._last_error = f'extension:{self._last_ext_status}'
            self._write_status('extension_pending_approval')
            return 'extension_pending_approval'

        tun_iface = detect_tun_vpn(run=self.run)
        self._last_tun_iface = tun_iface

        current = self.bridge.endpoint if self.bridge.is_running() else None
        if current is not None:
            # Fast teardown when local port drops or non-explicit proxy meets active TUN VPN
            port_alive = self.port_checker(current.host, current.port)
            need_health = (now - self._last_health_check) >= self.health_interval
            explicit_source = current.source in ('custom', 'scutil-http', 'scutil-https', 'scutil-socks')
            tun_override = (
                tun_iface is not None
                and not explicit_source
                and probe_direct(run=self.run)
            )
            if tun_override:
                self.logger.info('TUN VPN active (%s); tearing down ProxyBridge', tun_iface)
                self.bridge.stop()
                self._last_error = None
                self._write_status('vpn_direct')
                return 'vpn_direct'

            if not port_alive:
                self.logger.info('Proxy port closed (%s); tearing down ProxyBridge', current.redacted())
                self.bridge.stop()
                current = None
            elif config_changed or need_health:
                self._last_health_check = now
                if not config_changed:
                    # Sticky health check: keep the endpoint already in use while it still works.
                    # Mixed-port proxies (HTTP + SOCKS5 on one port) otherwise flap between schemes
                    # whenever a single HTTP probe is slow, restarting ProxyBridge each time.
                    if probe_endpoint_via_curl(current, run=self.run):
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
                discovered, mode = discover_proxy(
                    custom=custom,
                    snapshot=scutil_text,
                    run=self.run,
                    port_checker=self.port_checker,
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
                    self.logger.info('Proxy closed or VPN direct active (%s); stopping ProxyBridge', mode)
                    self.bridge.stop()
                    self._last_error = None
                    self._write_status('vpn_direct' if mode == 'vpn_direct' else 'no_proxy')
                    return self._state
                self._consecutive_health_failures = 0
                if discovered.signature() != current.signature():
                    self.logger.info(
                        'Proxy endpoint changed %s -> %s; reloading ProxyBridge',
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

        # Not currently running ProxyBridge
        if self.bridge.pid is not None and not self.bridge.is_running():
            # Bridge died unexpectedly since last step
            tail = '; '.join(self.bridge.stderr_tail[-3:])
            self.bridge.stop()
            self._consecutive_bridge_failures += 1
            delay = min(30.0, 2.0 ** min(4, self._consecutive_bridge_failures))
            self._backoff_until = now + delay
            self._last_error = f'bridge_exited:{tail}' if tail else 'bridge_exited'
            self.logger.warning('ProxyBridge exited unexpectedly (%s); backing off %.0fs', self._last_error, delay)

        if not config_changed and now < self._backoff_until:
            self._write_status('backoff')
            return 'backoff'

        custom = self._read_custom()
        discovered, mode = discover_proxy(
            custom=custom,
            snapshot=scutil_text,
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
            'Starting ProxyBridge for %s (%s via %s)',
            endpoint.redacted(),
            endpoint.protocol_for_proxybridge(),
            endpoint.source,
        )
        try:
            alive = self.bridge.start(endpoint)
        except GuardError as exc:
            self._last_error = str(exc)
            self.logger.error('Failed to start ProxyBridge: %s', exc)
            self._write_status('error')
            return 'error'

        if not alive:
            tail = '; '.join(self.bridge.stderr_tail[-3:])
            self.bridge.stop()
            self._consecutive_bridge_failures += 1
            delay = min(30.0, 2.0 ** min(4, self._consecutive_bridge_failures))
            self._backoff_until = time.monotonic() + delay
            self._last_error = f'bridge_start_failed:{tail}' if tail else 'bridge_start_failed'
            self.logger.warning('ProxyBridge exited immediately: %s', self._last_error)
            self._write_status('error')
            return 'error'

        self._consecutive_bridge_failures = 0
        self._backoff_until = 0.0
        self._last_error = None
        self._last_health_check = time.monotonic()
        self._write_status('active', endpoint)
        return 'active'

    def run_forever(self) -> int:
        prepare_state_root(self.home)
        lock_path = state_root(self.home) / 'guard.lock'
        pid_path = pid_file_path(self.home)
        if lock_path.is_symlink() or pid_path.is_symlink():
            raise GuardError('守护锁或 PID 文件路径为软链接，拒绝启动。')
        lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(lock_fd, 'a+', encoding='utf-8') as lock_fh:
            try:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                self.logger.warning('Another ProxyGuard supervisor holds %s; exiting', lock_path)
                return 1
            try:
                _write_atomic_text_nofollow(pid_path, f'{os.getpid()}\n', mode=0o600)
            except (OSError, GuardError):
                pass

            def _handle_term(signum, _frame):
                self.logger.info('Received signal %s; shutting down', signum)
                self.request_stop()

            def _handle_usr1(_signum, _frame):
                self.request_wake()

            old_term = signal.signal(signal.SIGTERM, _handle_term)
            old_int = signal.signal(signal.SIGINT, _handle_term)
            old_usr1 = signal.signal(signal.SIGUSR1, _handle_usr1)
            try:
                self.logger.info('ProxyGuard supervisor started (pid=%d)', os.getpid())
                while not self._stop_event.is_set():
                    self.step()
                    wait_seconds = self.fast_interval if self._state == 'active' else max(self.fast_interval, 3.0)
                    self._wake_event.wait(timeout=wait_seconds)
                    self._wake_event.clear()
            finally:
                signal.signal(signal.SIGTERM, old_term)
                signal.signal(signal.SIGINT, old_int)
                signal.signal(signal.SIGUSR1, old_usr1)
                self.bridge.stop()
                self._write_status('stopped', force=True)
                try:
                    pid_path.unlink()
                except OSError:
                    pass
                self.logger.info('ProxyGuard supervisor stopped')
        return 0


def _launchd_domain() -> str:
    return f'gui/{os.getuid()}'


def load_launchagent(
    home: Path,
    plist_path: Optional[Path] = None,
    run: Callable = subprocess.run,
) -> None:
    """Write or reload the user LaunchAgent cleanly with `launchctl bootstrap`."""
    target = plist_path_for_home(home) if plist_path is None else Path(plist_path)
    if not target.is_file():
        raise GuardError(f'LaunchAgent plist missing: {target}')
    domain = _launchd_domain()
    run(
        ['/bin/launchctl', 'bootout', domain, str(target)],
        capture_output=True,
        text=True,
        timeout=10.0,
        check=False,
    )
    res = run(
        ['/bin/launchctl', 'bootstrap', domain, str(target)],
        capture_output=True,
        text=True,
        timeout=10.0,
        check=False,
    )
    if getattr(res, 'returncode', 1) != 0:
        err = (getattr(res, 'stderr', '') or '').strip()
        raise GuardError(f'launchctl bootstrap failed: {err or getattr(res, "returncode", 1)}')


def unload_launchagent(
    home: Path,
    plist_path: Optional[Path] = None,
    run: Callable = subprocess.run,
) -> None:
    """Unload LaunchAgent cleanly via `launchctl bootout` if registered."""
    target = plist_path_for_home(home) if plist_path is None else Path(plist_path)
    run(
        ['/bin/launchctl', 'bootout', f'{_launchd_domain()}/{LABEL}'],
        capture_output=True,
        text=True,
        timeout=10.0,
        check=False,
    )
    if target.is_file():
        run(
            ['/bin/launchctl', 'bootout', _launchd_domain(), str(target)],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )


def collect_status(home: Path, run: Callable = subprocess.run) -> Dict[str, Any]:
    """Gather safe, privacy-preserving diagnostic status for CLI & tests."""
    app_ok, sig_reason = verify_app_signature(run=run)
    ext_status = check_extension_status(run=run)
    plist = plist_path_for_home(home)
    launchctl_loaded = False
    try:
        lc = run(
            ['/bin/launchctl', 'print', f'{_launchd_domain()}/{LABEL}'],
            capture_output=True,
            text=True,
            timeout=4.0,
            check=False,
        )
        launchctl_loaded = getattr(lc, 'returncode', 1) == 0
    except (OSError, subprocess.SubprocessError):
        pass

    daemon_status: Dict[str, Any] = {}
    status_path = status_file_path(home)
    if status_path.is_file():
        try:
            daemon_status = json.loads(status_path.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            daemon_status = {}

    custom_endpoints: List[str] = []
    try:
        custom_endpoints = [ep.redacted() for ep in load_custom_proxy_file(custom_proxy_file(home))]
    except ValueError:
        custom_endpoints = ['<invalid>']

    tun_iface = detect_tun_vpn(run=run)
    external_pb = find_external_proxybridge_pids(
        own_pid=daemon_status.get('proxybridge_pid'),
        run=run,
    )

    return {
        'label': LABEL,
        'apps_present': {
            'antigravity': ANTIGRAVITY_APP.is_dir(),
            'gemini': GEMINI_APP.is_dir(),
        },
        'proxybridge_verified': app_ok,
        'proxybridge_signature': sig_reason,
        'extension_status': ext_status,
        'launchagent_plist_exists': plist.is_file(),
        'launchagent_loaded': launchctl_loaded,
        'custom_proxy_count': len(custom_endpoints),
        'custom_proxies_redacted': custom_endpoints,
        'tun_interface': tun_iface,
        'external_proxybridge_pids': [{'pid': p, 'is_cli': c} for p, c in external_pb],
        'daemon_status': daemon_status,
    }


def _verified_running_guard_pid(home: Path, run: Callable = subprocess.run) -> Optional[int]:
    """Return running ProxyGuard supervisor PID only when lock ownership and command identity match."""
    pid_path = pid_file_path(home)
    if pid_path.is_symlink() or not pid_path.is_file():
        return None
    try:
        raw = pid_path.read_text(encoding='ascii').strip()
        pid = int(raw)
    except (OSError, ValueError):
        return None
    if pid <= 1 or pid == os.getpid():
        return None

    lock_path = state_root(home) / 'guard.lock'
    if lock_path.is_symlink():
        return None
    if lock_path.is_file():
        try:
            fd = os.open(str(lock_path), os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            return None
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                pass
            else:
                fcntl.flock(fd, fcntl.LOCK_UN)
                return None
        finally:
            os.close(fd)
    else:
        return None

    try:
        completed = run(
            ['/bin/ps', '-p', str(pid), '-o', 'command='],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if getattr(completed, 'returncode', 1) != 0:
        return None
    cmd_line = (getattr(completed, 'stdout', '') or '').strip()
    if 'proxy_guard.py' not in cmd_line:
        return None
    return pid


def _cmd_set_proxy(home: Path, spec: Optional[str], clear: bool, run: Callable = subprocess.run) -> int:
    prepare_state_root(home)
    target = custom_proxy_file(home)
    if target.is_symlink():
        raise GuardError(f'拒绝操作软链接代理配置文件: {target}')
    if clear:
        try:
            target.unlink()
        except FileNotFoundError:
            pass
        print('已清除自定义代理配置，守护进程将自动恢复系统代理或本地端口发现。')
    else:
        if not spec:
            raise GuardError('请提供代理地址或端口，例如 7897 或 socks5://127.0.0.1:10808')
        endpoint = parse_proxy_spec(spec, allow_auth=True, default_source='custom')
        _write_atomic_text_nofollow(target, spec.strip() + '\n', mode=0o600)
        print(f'已保存自定义代理（凭据已脱敏）: {endpoint.redacted()}')

    pid = _verified_running_guard_pid(home, run=run)
    if pid is not None:
        try:
            os.kill(pid, signal.SIGUSR1)
        except OSError:
            pass
    return 0


def _cmd_uninstall(
    home: Path,
    remove_state: bool = False,
    remove_helpers: bool = False,
    run: Callable = subprocess.run,
) -> int:
    prev_pid = _verified_running_guard_pid(home, run=run)

    unload_launchagent(home, run=run)
    if prev_pid is not None:
        # Re-verify process command line after bootout before sending SIGTERM
        try:
            ps_check = run(
                ['/bin/ps', '-p', str(prev_pid), '-o', 'command='],
                capture_output=True,
                text=True,
                timeout=2.0,
                check=False,
            )
            still_guard = (
                getattr(ps_check, 'returncode', 1) == 0
                and 'proxy_guard.py' in ((getattr(ps_check, 'stdout', '') or '').strip())
            )
        except (OSError, subprocess.SubprocessError):
            still_guard = False
        if still_guard:
            try:
                os.kill(prev_pid, signal.SIGTERM)
            except OSError:
                pass
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline:
                try:
                    os.kill(prev_pid, 0)
                except ProcessLookupError:
                    break
                except OSError:
                    break
                time.sleep(0.1)

    plist = plist_path_for_home(home)
    try:
        plist.unlink()
    except FileNotFoundError:
        pass

    # Clean up any leftover runtime guard / status files while keeping official apps untouched
    runtime = runtime_dir_for_home(home)
    shutil.rmtree(runtime, ignore_errors=True)
    for rel in (
        'guard.pid',
        'guard-status.json',
        'guard.lock',
        'guard-run.log',
        'guard-run.log.1',
        'guard-launchd.log',
        'skipped-update.json',
    ):
        try:
            (state_root(home) / rel).unlink()
        except FileNotFoundError:
            pass

    if remove_helpers:
        user_apps = home / 'Applications'
        for bundle_name in ('agy update.app', 'Antigravity 代理启动.app'):
            candidate = user_apps / bundle_name
            if candidate.exists() and not candidate.is_symlink() and candidate.is_dir():
                shutil.rmtree(candidate, ignore_errors=True)

    if remove_state:
        shutil.rmtree(state_root(home), ignore_errors=True)

    print('已停止并卸载 Antigravity-Gemini-Guard 后台守护。原装 Gemini.app 与 Antigravity.app 未受任何修改。')
    return 0


def _cmd_update(home: Path, auto_confirm: bool = False) -> int:
    check_out = run_updater_command(home, ['check'])
    parts = check_out.split()
    if not parts:
        print('更新检查失败：未收到返回结果。', file=sys.stderr)
        return 1
    kind = parts[0]
    if kind == 'READY' and len(parts) == 4:
        before, after, token = parts[1], parts[2], parts[3]
        if not auto_confirm:
            choice = prompt_localized_update_dialog(before, after)
            if choice == 'skip':
                save_skipped_update_version(home, after)
                print(f'已跳过版本 {after}。')
                return 0
            if choice != 'upgrade':
                print('已取消更新。')
                return 0
        res = run_updater_command(home, ['install', token])
        print(res)
        return 0 if res.startswith(('OK ', 'WARN ')) else 1
    if kind in ('WARN', 'CORRUPT', 'RESTORE_READY') and len(parts) >= 2:
        ver = parts[1]
        print(
            f'检测到版本 {ver} 存在可恢复备份（状态：{kind}）。'
            '如需恢复旧版本，请执行 rollback 子命令。'
        )
        return 0
    print(check_out)
    return 0 if kind in ('NONE', 'SAME', 'OLDER', 'RECOVERED') else 1


def _cmd_rollback(home: Path) -> int:
    last_path = state_root(home) / 'last-update.json'
    if not last_path.is_file():
        print('未找到可恢复的旧版备份记录。', file=sys.stderr)
        return 1
    try:
        token = json.loads(last_path.read_text(encoding='utf-8')).get('token')
    except (OSError, ValueError):
        token = None
    if not token or not re.fullmatch(r'[0-9a-f]{32}', str(token)):
        print('备份记录异常，未执行回滚。', file=sys.stderr)
        return 1
    res = run_updater_command(home, ['rollback', str(token)])
    print(res)
    return 0 if res.startswith(('RESTORED ', 'RESTORED_CLOSED ')) else 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description='Antigravity & Gemini Proxy Guard supervisor')
    sub = parser.add_subparsers(dest='command', required=True)

    sub.add_parser('run', help='Run foreground LaunchAgent supervisor')

    st = sub.add_parser('status', help='Print current guard status')
    st.add_argument('--json', action='store_true', dest='as_json')

    sub.add_parser('repair-bypass', help='Normalize macOS proxybypassdomains')

    pb = sub.add_parser('install-proxybridge', help='Verify or install ProxyBridge.app')
    pb.add_argument('--no-prompt', action='store_true')
    pb.add_argument('--open-settings', action='store_true')

    sp = sub.add_parser('set-proxy', help='Save or clear custom loopback proxy')
    sp.add_argument('spec', nargs='?')
    sp.add_argument('--clear', action='store_true')

    up = sub.add_parser('update', help='Check and apply staged official Antigravity update')
    up.add_argument('--yes', action='store_true', help='Apply staged update without interactive dialog')

    sub.add_parser('rollback', help='Restore previous verified Antigravity backup')

    pl = sub.add_parser('build-plist', help='Write LaunchAgent plist')
    pl.add_argument('--output', type=Path)

    un = sub.add_parser('uninstall', help='Unload LaunchAgent and remove guard runtime')
    un.add_argument('--remove-state', action='store_true')
    un.add_argument('--remove-helpers', action='store_true')

    args = parser.parse_args(argv)
    home = Path(os.environ.get('HOME', ''))

    if args.command == 'run':
        return ProxyGuardSupervisor(home=home).run_forever()

    if args.command == 'status':
        info = collect_status(home)
        if args.as_json:
            print(json.dumps(info, ensure_ascii=False, indent=2))
            return 0
        daemon = info.get('daemon_status') or {}
        print(f'LaunchAgent ({info["label"]}): {"已加载" if info["launchagent_loaded"] else "未加载"}')
        print(f'ProxyBridge.app: {"已签名验证" if info["proxybridge_verified"] else info["proxybridge_signature"]}')
        print(f'系统扩展 ({PROXYBRIDGE_EXTENSION_ID}): {info["extension_status"]}')
        print(f'当前状态: {daemon.get("state", "unknown")}')
        print(f'当前代理: {daemon.get("endpoint") or "无"} (协议: {daemon.get("protocol") or "-"})')
        if info.get('tun_interface'):
            print(f'检测到活跃 TUN/VPN 默认路由网卡: {info["tun_interface"]}')
        if info['apps_present'].get('gemini'):
            print('提示: 早期 Gemini.app（如 1.150.3.1601）内置 Antigravity(CodeMode) 曾出现纯黑灰屏（官方客户端与内置 agy 的 CSRF 握手问题，与代理无关）；若当前版本仍遇到，请直接使用原装 /Applications/Antigravity.app。')
        return 0

    if args.command == 'repair-bypass':
        res = repair_bypass_domains()
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if not res.get('errors') else 1

    if args.command == 'install-proxybridge':
        res = ensure_proxybridge_installed(
            allow_admin_prompt=not args.no_prompt,
            open_settings_if_pending=args.open_settings,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if args.command == 'set-proxy':
        return _cmd_set_proxy(home, args.spec, args.clear)

    if args.command == 'update':
        return _cmd_update(home, auto_confirm=args.yes)

    if args.command == 'rollback':
        return _cmd_rollback(home)

    if args.command == 'build-plist':
        secure_directory(plist_path_for_home(home).parent)
        out_path = plist_path_for_home(home) if args.output is None else args.output
        out_path.write_bytes(build_launchagent_plist(home))
        os.chmod(out_path, 0o644)
        print(str(out_path))
        return 0

    if args.command == 'uninstall':
        return _cmd_uninstall(
            home,
            remove_state=args.remove_state,
            remove_helpers=args.remove_helpers,
        )

    return 2


if __name__ == '__main__':
    raise SystemExit(main())

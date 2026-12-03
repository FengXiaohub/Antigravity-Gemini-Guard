"""Self-contained Windows installer/uninstaller for Antigravity-Gemini-Guard.

Key guarantees:
  - Rejects Windows ARM64 early (upstream WinDivert64.sys only supports Windows x64).
  - Refuses symlinks and NTFS directory junctions / reparse points across all state and target paths.
  - Never modifies official Gemini / Antigravity / Antigravity IDE files or signatures.
  - Verifies official ProxyBridge-Setup-4.3.0.exe AND installed ProxyBridgeSvc.exe / ProxyBridgeCore.dll
    with SHA-256 and Authenticode signer check (`CN=Sourav Kalal`, `O=Sourav Kalal`).
  - Supports downloading ProxyBridge through active local HTTP/SOCKS5/Tier-3 proxies via System32 curl.exe
    with strict HTTPS host allowlist and SHA-256 verification.
  - Requires at most ONE UAC prompt, removes desktop ProxyBridge.lnk while keeping Start Menu access,
    and restores any pre-existing scheduled task if an upgrade/reinstall is interrupted.
"""

import argparse
import contextlib
import hashlib
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from xml.sax.saxutils import escape as xml_escape

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from common.helper_state import (  # noqa: E402
    file_lock,
    is_reparse_or_symlink,
    secure_directory,
    windows_state_root,
)
from common.proxy_discovery import (  # noqa: E402
    ProxyEndpoint,
    load_custom_proxy_file,
)
from common.win_proxy import (  # noqa: E402
    discover_windows_proxy,
    repair_windows_proxy_override,
    resolve_windows_curl_path,
)
from guard.core import (  # noqa: E402
    GuardError,
    PROXYBRIDGE_ALLOWED_HOSTS,
    detach_reparse_point,
    download_file_verified,
    rmtree_no_reparse,
    sha256_file,
    validate_download_url,
    write_atomic_text_nofollow,
)
from guard.win_guard import (  # noqa: E402
    PROXYBRIDGE_SIGNER_CN,
    PROXYBRIDGE_SIGNER_O,
    TASK_NAME,
    custom_proxy_file,
    default_proxybridge_dir,
    detect_installed_windows_apps,
    pid_file_path,
    query_scheduled_task_exists,
    runtime_dir_for_root,
    verify_authenticode_files,
    verify_installed_proxybridge_signatures,
    verify_proxybridge_installation,
)
from guard.win_ipc import (  # noqa: E402
    query_proxybridge_service,
)

try:
    import winreg
except ImportError:
    winreg = None


PROXYBRIDGE_WIN_VERSION = '4.3.0'
PROXYBRIDGE_WIN_URL = (
    'https://github.com/InterceptSuite/ProxyBridge/releases/download/'
    'v4.3.0_Windows/ProxyBridge-Setup-4.3.0.exe'
)
PROXYBRIDGE_WIN_SHA256 = '64992b813e4b406466540f7cc01332ef90ffe3b234719694347175fd85a3f1f9'

EMBEDDED_PYTHON_VERSION = '3.12.10'
EMBEDDED_PYTHON_URL = (
    f'https://www.python.org/ftp/python/{EMBEDDED_PYTHON_VERSION}/'
    f'python-{EMBEDDED_PYTHON_VERSION}-embed-amd64.zip'
)
EMBEDDED_PYTHON_SHA256 = '4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3'

REQUIRED_WINDOWS_SOURCE_FILES: Tuple[str, ...] = (
    'common/__init__.py',
    'common/helper_state.py',
    'common/proxy_discovery.py',
    'common/win_proxy.py',
    'guard/__init__.py',
    'guard/core.py',
    'guard/win_ipc.py',
    'guard/win_guard.py',
    'windows/__init__.py',
    'windows/win_installer.py',
)

_CREATE_NO_WINDOW = 0x08000000


class WindowsInstallError(RuntimeError):
    """Raised when Windows preflight, ProxyBridge setup, or deployment fails."""


def detect_windows_arch(env: Optional[Dict[str, str]] = None, machine: Optional[str] = None) -> str:
    """Return normalized Windows CPU architecture (`amd64`, `arm64`, `x86`, or raw lowercase)."""
    environ = os.environ if env is None else env
    raw = (
        environ.get('PROCESSOR_ARCHITEW6432')
        or environ.get('PROCESSOR_ARCHITECTURE')
        or (platform.machine() if machine is None else machine)
        or ''
    ).strip().lower()
    if raw in ('amd64', 'x86_64', 'x64'):
        return 'amd64'
    if raw in ('arm64', 'aarch64'):
        return 'arm64'
    if raw in ('x86', 'i386', 'i686'):
        return 'x86'
    return raw or 'unknown'


def check_windows_architecture(
    env: Optional[Dict[str, str]] = None,
    machine: Optional[str] = None,
) -> str:
    """Ensure host is Windows x64 (AMD64); reject ARM64 and 32-bit x86 explicitly."""
    arch = detect_windows_arch(env=env, machine=machine)
    if arch == 'arm64':
        raise WindowsInstallError(
            '当前设备为 Windows ARM64 架构。底层 ProxyBridge 依赖的 WinDivert64.sys 内核驱动'
            '目前仅官方支持 Windows x64（AMD64），暂不支持 Windows ARM64，安装已停止。'
        )
    if arch != 'amd64':
        raise WindowsInstallError(
            f'当前系统架构（{arch}）不受支持；本工具仅支持 64 位 Windows 10/11（x64 / AMD64）。'
        )
    return arch


def detect_installed_windows_apps_extended(
    local_appdata: Optional[Path] = None,
    user_profile: Optional[Path] = None,
    uninstall_names: Optional[Sequence[str]] = None,
) -> Dict[str, bool]:
    """Detect Gemini / Antigravity / Antigravity IDE / CLI via default paths and HKCU Uninstall keys."""
    apps = detect_installed_windows_apps(
        local_appdata=local_appdata,
        user_profile=user_profile,
    )
    reg_entries: List[str] = []
    if uninstall_names is not None:
        reg_entries = [str(x).lower() for x in uninstall_names]
    elif winreg is not None:
        subkey = r'Software\Microsoft\Windows\CurrentVersion\Uninstall'
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_READ) as root_key:
                idx = 0
                while True:
                    try:
                        child_name = winreg.EnumKey(root_key, idx)
                        idx += 1
                    except OSError:
                        break
                    reg_entries.append(child_name.lower())
                    try:
                        with winreg.OpenKey(root_key, child_name, 0, winreg.KEY_READ) as ck:
                            disp, _ = winreg.QueryValueEx(ck, 'DisplayName')
                            if disp:
                                reg_entries.append(str(disp).lower())
                    except OSError:
                        pass
        except OSError:
            pass

    for token in reg_entries:
        if token == 'gemini' or 'google gemini' in token:
            apps['gemini'] = True
        if 'antigravity ide' in token or '{aa73b3e3-c6c8-45c8-b1dc-4ae56c751432}_is1' in token:
            apps['antigravity_ide'] = True
        elif 'antigravity' in token or '121a0be4-63bd-531e-acf8-fc3924c7e984' in token:
            apps['antigravity'] = True
    return apps


def verify_authenticode_signature(
    exe_path: Path,
    expected_cn: str = PROXYBRIDGE_SIGNER_CN,
    expected_org: str = PROXYBRIDGE_SIGNER_O,
    run: Callable = subprocess.run,
) -> Dict[str, str]:
    """Verify single PE Authenticode signature and signer Subject via PowerShell."""
    exe_path = Path(exe_path)
    if not exe_path.is_file() or is_reparse_or_symlink(exe_path):
        raise WindowsInstallError(f'安装包文件不存在或路径异常: {exe_path}')

    ok, reason, items = verify_authenticode_files(
        [exe_path],
        expected_cn=expected_cn,
        expected_org=expected_org,
        run=run,
    )
    if not ok or not items:
        if reason.startswith('signature_invalid'):
            raise WindowsInstallError(f'ProxyBridge 安装包 Authenticode 签名无效（{reason}）。')
        if reason.startswith('signer_mismatch'):
            raise WindowsInstallError(f'ProxyBridge 安装包签名者不匹配预期发布者（{reason}）。')
        raise WindowsInstallError(f'无法校验 ProxyBridge 数字签名（{reason}）。')
    return items[0]


def _default_installer_proxy_discoverer(
    state_dir: Optional[Path] = None,
    run: Callable = subprocess.run,
) -> Optional[ProxyEndpoint]:
    root = windows_state_root() if state_dir is None else Path(state_dir)
    custom: List[ProxyEndpoint] = []
    try:
        custom = load_custom_proxy_file(custom_proxy_file(root))
    except ValueError:
        custom = []
    ep, mode = discover_windows_proxy(custom=custom, run=run)
    return ep if mode == 'proxy' else None


def download_asset_with_proxy_fallback(
    url: str,
    dest_path: Path,
    expected_sha256: str,
    max_bytes: int = 50 * 1024 * 1024,
    allowed_hosts=PROXYBRIDGE_ALLOWED_HOSTS,
    proxy_endpoint: Optional[ProxyEndpoint] = None,
    opener: Optional[Any] = None,
    run: Callable = subprocess.run,
    curl_path: Optional[str] = None,
    timeout: float = 90.0,
) -> str:
    """
    Download *url* verifying HTTPS host allowlist and SHA-256.

    When *proxy_endpoint* is active (including SOCKS5 or Tier-3 local proxy without system proxy),
    downloads first via Windows `System32\\curl.exe` with credentials passed solely via stdin `-K -`
    and validates the final effective redirect URL against *allowed_hosts*; falls back cleanly to
    `download_file_verified` if `curl.exe` is unavailable or fails.
    """
    checked_url = validate_download_url(url, allowed_hosts=allowed_hosts)
    dest_path = Path(dest_path)
    if is_reparse_or_symlink(dest_path) or is_reparse_or_symlink(dest_path.parent):
        raise GuardError(f'拒绝下载到软链接或重解析点路径: {dest_path}')

    if opener is None and proxy_endpoint is not None:
        part_path = dest_path.with_name(f'.{dest_path.name}.part')
        if is_reparse_or_symlink(part_path):
            raise GuardError(f'拒绝写入异常临时路径: {part_path}')
        binary = resolve_windows_curl_path() if curl_path is None else curl_path
        cmd: List[str] = [
            binary,
            '-fsSL',
            '--proto',
            '=https',
            '--proto-redir',
            '=https',
            '--max-redirs',
            '5',
            '--connect-timeout',
            '10',
            '--max-time',
            str(int(max(10.0, timeout))),
            '--max-filesize',
            str(int(max_bytes)),
            '--proxy',
            proxy_endpoint.proxy_url_no_auth(),
        ]
        stdin_bytes = proxy_endpoint.curl_config_bytes()
        if stdin_bytes is not None:
            cmd.extend(['-K', '-'])
        cmd.extend(['-o', str(part_path), '-w', '%{url_effective}', checked_url])

        kwargs: Dict[str, Any] = {
            'capture_output': True,
            'timeout': timeout + 10.0,
            'check': False,
        }
        if os.name == 'nt':
            kwargs['creationflags'] = _CREATE_NO_WINDOW
        if stdin_bytes is not None:
            kwargs['input'] = stdin_bytes

        try:
            completed = run(cmd, **kwargs)
            if getattr(completed, 'returncode', 1) == 0 and part_path.is_file() and not is_reparse_or_symlink(part_path):
                raw_out = getattr(completed, 'stdout', b'')
                eff_url = (
                    raw_out.decode('utf-8', errors='replace').strip()
                    if isinstance(raw_out, bytes)
                    else str(raw_out).strip()
                )
                if eff_url:
                    validate_download_url(eff_url, allowed_hosts=allowed_hosts)
                size = part_path.stat().st_size
                if size > max_bytes:
                    raise GuardError('downloaded asset exceeds maximum allowed size')
                actual = sha256_file(part_path).lower()
                if actual != expected_sha256.strip().lower():
                    raise GuardError(f'SHA-256 mismatch: expected {expected_sha256.lower()}, got {actual}')
                os.replace(str(part_path), str(dest_path))
                return actual
        except GuardError:
            with contextlib.suppress(OSError):
                part_path.unlink()
            raise
        except (OSError, subprocess.SubprocessError):
            pass
        finally:
            with contextlib.suppress(OSError):
                if part_path.exists():
                    part_path.unlink()

    return download_file_verified(
        checked_url,
        dest_path,
        expected_sha256=expected_sha256,
        max_bytes=max_bytes,
        allowed_hosts=allowed_hosts,
        opener=opener,
        timeout=timeout,
    )


def _ps_single_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def run_elevated_proxybridge_install(
    setup_exe: Path,
    remove_desktop_shortcut: bool = True,
    user_desktop: Optional[Path] = None,
    run: Callable = subprocess.run,
) -> None:
    """Run ProxyBridge NSIS silent installer `/S` with a single UAC prompt and optional desktop cleanup."""
    setup_exe = Path(setup_exe)
    if not setup_exe.is_file() or is_reparse_or_symlink(setup_exe):
        raise WindowsInstallError(f'未找到已校验的 ProxyBridge 安装包: {setup_exe}')

    desktop_candidates: List[str] = []
    if remove_desktop_shortcut:
        public_dir = os.environ.get('PUBLIC', r'C:\Users\Public')
        desktop_candidates.append(str(Path(public_dir) / 'Desktop' / 'ProxyBridge.lnk'))
        if user_desktop is not None:
            desktop_candidates.append(str(Path(user_desktop) / 'ProxyBridge.lnk'))
        else:
            user_prof = os.environ.get('USERPROFILE', '')
            if user_prof:
                desktop_candidates.append(str(Path(user_prof) / 'Desktop' / 'ProxyBridge.lnk'))

    cleanup_lines = [
        f"Remove-Item -LiteralPath {_ps_single_quote(p)} -Force -ErrorAction SilentlyContinue"
        for p in desktop_candidates
    ]
    inner_lines = [
        "$ErrorActionPreference = 'Stop'",
        f"$p = Start-Process -FilePath {_ps_single_quote(str(setup_exe))} -ArgumentList '/S' -PassThru -Wait",
        "if ($p.ExitCode -ne 0) { exit $p.ExitCode }",
    ]
    inner_lines.extend(cleanup_lines)
    inner_lines.extend(
        [
            "$svc = Get-Service -Name 'ProxyBridgeSvc' -ErrorAction SilentlyContinue",
            "if ($svc -and $svc.Status -ne 'Running') { Start-Service -Name 'ProxyBridgeSvc' -ErrorAction SilentlyContinue }",
            "exit 0",
        ]
    )

    with tempfile.TemporaryDirectory(prefix='agg-pb-uac-') as tmpdir:
        helper_ps1 = Path(tmpdir) / 'install-pb-elevated.ps1'
        helper_ps1.write_text('\r\n'.join(inner_lines) + '\r\n', encoding='utf-8-sig')
        elevate_cmd = (
            "$argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "
            f"{_ps_single_quote(str(helper_ps1))}); "
            "$proc = Start-Process -FilePath 'powershell.exe' -ArgumentList $argList "
            "-Verb RunAs -Wait -PassThru -WindowStyle Hidden; "
            "exit $proc.ExitCode"
        )
        try:
            res = run(
                ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', elevate_cmd],
                capture_output=True,
                text=True,
                timeout=240.0,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise WindowsInstallError(f'拉起 ProxyBridge 管理员安装失败: {type(exc).__name__}') from exc

        if getattr(res, 'returncode', 1) != 0:
            raise WindowsInstallError(
                'ProxyBridge 安装被取消或提权失败（请点击 UAC 弹窗中的“是”以安装 ProxyBridgeSvc 与 WinDivert 驱动）。'
            )


def remove_proxybridge_desktop_shortcuts(
    user_desktop: Optional[Path] = None,
    public_desktop: Optional[Path] = None,
) -> List[str]:
    """Remove leftover `ProxyBridge.lnk` desktop shortcuts while preserving Start Menu entry."""
    removed: List[str] = []
    targets: List[Path] = []
    if user_desktop is not None:
        targets.append(Path(user_desktop) / 'ProxyBridge.lnk')
    elif os.environ.get('USERPROFILE'):
        targets.append(Path(os.environ['USERPROFILE']) / 'Desktop' / 'ProxyBridge.lnk')
    if public_desktop is not None:
        targets.append(Path(public_desktop) / 'ProxyBridge.lnk')
    elif os.environ.get('PUBLIC'):
        targets.append(Path(os.environ['PUBLIC']) / 'Desktop' / 'ProxyBridge.lnk')

    for lnk in targets:
        try:
            if lnk.is_file() and not is_reparse_or_symlink(lnk):
                lnk.unlink()
                removed.append(str(lnk))
        except OSError:
            pass
    return removed


def ensure_proxybridge_windows_installed(
    install_dir: Optional[Path] = None,
    state_dir: Optional[Path] = None,
    allow_download: bool = True,
    remove_desktop_shortcut: bool = True,
    service_querier: Callable[[], Tuple[str, int]] = query_proxybridge_service,
    installed_sig_verifier: Optional[Callable[[Path], Tuple[bool, str]]] = None,
    proxy_discoverer: Optional[Callable[[], Optional[ProxyEndpoint]]] = None,
    run: Callable = subprocess.run,
    opener: Optional[Any] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Dict[str, Any]:
    """Ensure Authenticode-verified ProxyBridge v4.3.0 + ProxyBridgeSvc are installed and running."""
    target_dir = default_proxybridge_dir() if install_dir is None else Path(install_dir)
    sig_check_fn: Callable[[Path], Tuple[bool, str]] = (
        (lambda d: verify_installed_proxybridge_signatures(d, run=run))
        if installed_sig_verifier is None
        else installed_sig_verifier
    )

    pb_ok, pb_reason = verify_proxybridge_installation(target_dir)
    if pb_ok:
        pb_ok, pb_reason = sig_check_fn(target_dir)

    svc_state, _ = service_querier()
    installed_now = False
    signer_info: Optional[Dict[str, str]] = None

    if not pb_ok or svc_state == 'missing':
        if not allow_download:
            raise WindowsInstallError(f'ProxyBridge 尚未就绪或签名未通过校验（{pb_reason}, service={svc_state}）。')

        active_proxy = None
        if opener is None:
            discover_fn = (
                (lambda: _default_installer_proxy_discoverer(state_dir=state_dir, run=run))
                if proxy_discoverer is None
                else proxy_discoverer
            )
            with contextlib.suppress(Exception):
                active_proxy = discover_fn()

        with tempfile.TemporaryDirectory(prefix='proxybridge-win-') as tmpdir:
            setup_exe = Path(tmpdir) / f'ProxyBridge-Setup-{PROXYBRIDGE_WIN_VERSION}.exe'
            try:
                download_asset_with_proxy_fallback(
                    PROXYBRIDGE_WIN_URL,
                    setup_exe,
                    expected_sha256=PROXYBRIDGE_WIN_SHA256,
                    max_bytes=50 * 1024 * 1024,
                    allowed_hosts=PROXYBRIDGE_ALLOWED_HOSTS,
                    proxy_endpoint=active_proxy,
                    opener=opener,
                    run=run,
                    timeout=90.0,
                )
            except GuardError as exc:
                raise WindowsInstallError(f'下载或校验官方 ProxyBridge 安装包失败: {exc}') from exc

            signer_info = verify_authenticode_signature(setup_exe, run=run)
            run_elevated_proxybridge_install(
                setup_exe,
                remove_desktop_shortcut=remove_desktop_shortcut,
                run=run,
            )
        installed_now = True

        for _ in range(30):
            pb_ok, pb_reason = verify_proxybridge_installation(target_dir)
            svc_state, _ = service_querier()
            if pb_ok and svc_state == 'running':
                break
            sleep_fn(0.5)

        if not pb_ok:
            raise WindowsInstallError(f'ProxyBridge 安装后文件检查失败（{pb_reason}）。')
        sig_ok, sig_reason = sig_check_fn(target_dir)
        if not sig_ok:
            raise WindowsInstallError(f'ProxyBridge 安装后二进制签名校验未通过（{sig_reason}）。')
        if svc_state == 'missing':
            raise WindowsInstallError('ProxyBridgeSvc 服务未注册成功，请检查杀软是否拦截安装。')

    if remove_desktop_shortcut:
        remove_proxybridge_desktop_shortcuts()

    return {
        'installed_now': installed_now,
        'version': PROXYBRIDGE_WIN_VERSION,
        'files_ok': pb_ok,
        'signature_status': 'ok',
        'service_status': svc_state,
        'signer': signer_info,
    }


def build_scheduled_task_xml(
    pythonw_exe: Path,
    guard_script: Path,
    working_dir: Optional[Path] = None,
) -> str:
    """Build unprivileged LogonTrigger Task Scheduler XML (zero UAC, runs on battery, auto-restarts)."""
    cmd = xml_escape(str(pythonw_exe))
    args = xml_escape(f'-B "{guard_script}" run')
    workdir = xml_escape(str(guard_script.parent.parent if working_dir is None else working_dir))
    return (
        '<?xml version="1.0" encoding="UTF-16"?>\r\n'
        '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\r\n'
        '  <RegistrationInfo>\r\n'
        '    <Description>Antigravity-Gemini-Guard background proxy supervisor for Gemini &amp; Antigravity</Description>\r\n'
        '  </RegistrationInfo>\r\n'
        '  <Triggers>\r\n'
        '    <LogonTrigger>\r\n'
        '      <Enabled>true</Enabled>\r\n'
        '    </LogonTrigger>\r\n'
        '  </Triggers>\r\n'
        '  <Principals>\r\n'
        '    <Principal id="Author">\r\n'
        '      <LogonType>InteractiveToken</LogonType>\r\n'
        '      <RunLevel>LeastPrivilege</RunLevel>\r\n'
        '    </Principal>\r\n'
        '  </Principals>\r\n'
        '  <Settings>\r\n'
        '    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n'
        '    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n'
        '    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n'
        '    <AllowHardTerminate>true</AllowHardTerminate>\r\n'
        '    <StartWhenAvailable>true</StartWhenAvailable>\r\n'
        '    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n'
        '    <IdleSettings>\r\n'
        '      <StopOnIdleEnd>false</StopOnIdleEnd>\r\n'
        '      <RestartOnIdle>false</RestartOnIdle>\r\n'
        '    </IdleSettings>\r\n'
        '    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n'
        '    <Enabled>true</Enabled>\r\n'
        '    <Hidden>true</Hidden>\r\n'
        '    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n'
        '    <WakeToRun>false</WakeToRun>\r\n'
        '    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n'
        '    <Priority>7</Priority>\r\n'
        '    <RestartOnFailure>\r\n'
        '      <Interval>PT1M</Interval>\r\n'
        '      <Count>3</Count>\r\n'
        '    </RestartOnFailure>\r\n'
        '  </Settings>\r\n'
        '  <Actions Context="Author">\r\n'
        '    <Exec>\r\n'
        f'      <Command>{cmd}</Command>\r\n'
        f'      <Arguments>{args}</Arguments>\r\n'
        f'      <WorkingDirectory>{workdir}</WorkingDirectory>\r\n'
        '    </Exec>\r\n'
        '  </Actions>\r\n'
        '</Task>\r\n'
    )


def resolve_pythonw_executable(
    installed_python_dir: Path,
    current_executable: Optional[Path] = None,
) -> Path:
    """Resolve `pythonw.exe` preferring self-contained embedded runtime over system Python."""
    embedded_w = Path(installed_python_dir) / 'pythonw.exe'
    if embedded_w.is_file() and not is_reparse_or_symlink(embedded_w):
        return embedded_w
    embedded_cli = Path(installed_python_dir) / 'python.exe'
    if embedded_cli.is_file() and not is_reparse_or_symlink(embedded_cli):
        return embedded_cli
    exe = Path(sys.executable) if current_executable is None else Path(current_executable)
    sibling_w = exe.with_name('pythonw.exe')
    if sibling_w.is_file() and not is_reparse_or_symlink(sibling_w):
        return sibling_w
    return exe


def register_scheduled_task(
    task_name: str,
    xml_content: str,
    run: Callable = subprocess.run,
) -> None:
    """Register (or replace) the unprivileged user Scheduled Task from UTF-16LE XML."""
    with tempfile.TemporaryDirectory(prefix='agg-task-') as tmpdir:
        xml_path = Path(tmpdir) / 'task.xml'
        xml_path.write_bytes(xml_content.encode('utf-16'))
        kwargs: Dict[str, Any] = {
            'capture_output': True,
            'text': True,
            'timeout': 20.0,
            'check': False,
        }
        if os.name == 'nt':
            kwargs['creationflags'] = _CREATE_NO_WINDOW
        res = run(
            ['schtasks.exe', '/Create', '/TN', task_name, '/XML', str(xml_path), '/F'],
            **kwargs,
        )
        if getattr(res, 'returncode', 1) != 0:
            err = (getattr(res, 'stderr', '') or getattr(res, 'stdout', '') or '').strip()
            raise WindowsInstallError(f'注册 Windows 计划任务失败: {err or res.returncode}')


def start_scheduled_task(task_name: str = TASK_NAME, run: Callable = subprocess.run) -> None:
    kwargs: Dict[str, Any] = {
        'capture_output': True,
        'text': True,
        'timeout': 15.0,
        'check': False,
    }
    if os.name == 'nt':
        kwargs['creationflags'] = _CREATE_NO_WINDOW
    res = run(['schtasks.exe', '/Run', '/TN', task_name], **kwargs)
    if getattr(res, 'returncode', 1) != 0:
        err = (getattr(res, 'stderr', '') or getattr(res, 'stdout', '') or '').strip()
        raise WindowsInstallError(f'启动 Windows 计划任务失败: {err or res.returncode}')


def stop_and_delete_scheduled_task(
    task_name: str = TASK_NAME,
    delete: bool = True,
    run: Callable = subprocess.run,
) -> None:
    kwargs: Dict[str, Any] = {
        'capture_output': True,
        'text': True,
        'timeout': 15.0,
        'check': False,
    }
    if os.name == 'nt':
        kwargs['creationflags'] = _CREATE_NO_WINDOW
    run(['schtasks.exe', '/End', '/TN', task_name], **kwargs)
    if delete:
        run(['schtasks.exe', '/Delete', '/TN', task_name, '/F'], **kwargs)


def stop_verified_guard_process(state_dir: Path, run: Callable = subprocess.run) -> bool:
    """Stop existing win_guard.py supervisor only when PID is python/pythonw running win_guard.py."""
    pid_path = pid_file_path(state_dir)
    if is_reparse_or_symlink(pid_path) or not pid_path.is_file():
        return False
    try:
        pid = int(pid_path.read_text(encoding='ascii').strip())
    except (OSError, ValueError):
        return False
    if pid <= 0 or pid == os.getpid():
        return False

    ps_script = (
        f"$p = Get-CimInstance Win32_Process -Filter \"ProcessId = {pid}\" -ErrorAction SilentlyContinue; "
        "if ($p -and ($p.Name -ieq 'pythonw.exe' -or $p.Name -ieq 'python.exe') -and $p.CommandLine -like '*win_guard.py*') { "
        "Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue; "
        "Wait-Process -Id $p.ProcessId -Timeout 3 -ErrorAction SilentlyContinue; "
        "Write-Output 'STOPPED' }"
    )
    kwargs: Dict[str, Any] = {
        'capture_output': True,
        'text': True,
        'timeout': 12.0,
        'check': False,
    }
    if os.name == 'nt':
        kwargs['creationflags'] = _CREATE_NO_WINDOW
    try:
        res = run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', ps_script], **kwargs)
        return 'STOPPED' in (getattr(res, 'stdout', '') or '')
    except (OSError, subprocess.SubprocessError):
        return False


def schedule_deferred_directory_removal(
    target_dir: Path,
    popen: Callable = subprocess.Popen,
    os_name: Optional[str] = None,
) -> bool:
    """
    Schedule asynchronous removal of *target_dir* after the current python.exe process exits.

    Passes a raw command string (NOT a list) with the target path stored in an environment
    variable `AGG_DEFERRED_RM_DIR`, avoiding `subprocess.list2cmdline` `\\"` escaping that
    breaks `cmd.exe /d /s /c` internal `rmdir` parsing.
    """
    target_dir = Path(target_dir)
    target_str = str(target_dir)
    if not target_str or '"' in target_str or is_reparse_or_symlink(target_dir):
        return False
    if (os.name if os_name is None else os_name) != 'nt':
        return False
    env = dict(os.environ)
    env['AGG_DEFERRED_RM_DIR'] = target_str
    cmdline = 'cmd.exe /d /s /c "ping 127.0.0.1 -n 3 >nul & rmdir /s /q "%AGG_DEFERRED_RM_DIR%""'
    kwargs: Dict[str, Any] = {
        'cwd': tempfile.gettempdir(),
        'env': env,
        'stdin': subprocess.DEVNULL,
        'stdout': subprocess.DEVNULL,
        'stderr': subprocess.DEVNULL,
        'creationflags': _CREATE_NO_WINDOW,
    }
    try:
        popen(cmdline, **kwargs)
        return True
    except OSError:
        return False


def _dir_digest(path: Path) -> str:
    h = hashlib.sha256()
    for entry in sorted(path.rglob('*')):
        rel = entry.relative_to(path).as_posix()
        h.update((rel + '\0').encode('utf-8'))
        if entry.is_file() and not is_reparse_or_symlink(entry):
            h.update(entry.read_bytes())
    return h.hexdigest()


class WindowsInstaller:
    """Transactional self-contained installer & uninstaller for Windows 10/11 x64."""

    def __init__(
        self,
        state_dir: Optional[Path] = None,
        source: Optional[Path] = None,
        proxybridge_dir: Optional[Path] = None,
        activate_system: bool = True,
        allow_missing_apps: bool = False,
        remove_desktop_shortcut: bool = True,
        ensure_proxybridge: Callable = ensure_proxybridge_windows_installed,
        repair_bypass: Callable = repair_windows_proxy_override,
        detect_apps: Callable = detect_installed_windows_apps_extended,
        arch_checker: Callable = check_windows_architecture,
        task_exists_checker: Optional[Callable[[], bool]] = None,
        deferred_remover: Callable[[Path], bool] = schedule_deferred_directory_removal,
        run: Callable = subprocess.run,
    ) -> None:
        self.root = windows_state_root() if state_dir is None else Path(state_dir)
        self.source = ROOT_DIR if source is None else Path(source)
        self.proxybridge_dir = (
            default_proxybridge_dir() if proxybridge_dir is None else Path(proxybridge_dir)
        )
        self.runtime_target = runtime_dir_for_root(self.root)
        self.embedded_python_target = self.root / 'python'
        self.activate_system = bool(activate_system)
        self.allow_missing_apps = bool(allow_missing_apps)
        self.remove_desktop_shortcut = bool(remove_desktop_shortcut)
        self._ensure_proxybridge = ensure_proxybridge
        self._repair_bypass = repair_bypass
        self._detect_apps = detect_apps
        self._arch_checker = arch_checker
        self.run = run
        self._task_exists = (
            (lambda: query_scheduled_task_exists(TASK_NAME, run=self.run))
            if task_exists_checker is None
            else task_exists_checker
        )
        self._deferred_remover = deferred_remover

    def preflight(self) -> Dict[str, bool]:
        self._arch_checker()
        if (
            is_reparse_or_symlink(self.root)
            or is_reparse_or_symlink(self.runtime_target)
            or is_reparse_or_symlink(self.embedded_python_target)
        ):
            raise WindowsInstallError('本地守护目录路径为软链接或重解析点，已拒绝安装。')
        for rel in REQUIRED_WINDOWS_SOURCE_FILES:
            src = self.source / rel
            if not src.is_file() or is_reparse_or_symlink(src):
                raise WindowsInstallError(f'安装文件不完整（缺少 {rel}），请重新下载完整压缩包。')
            compile(src.read_text(encoding='utf-8'), rel, 'exec')

        apps = self._detect_apps()
        if not self.allow_missing_apps and not any(apps.values()):
            raise WindowsInstallError(
                '未检测到官方 Gemini、Antigravity 或 Antigravity IDE。'
                '请先安装官方客户端，或使用 --allow-missing-apps 强制预装守护。'
            )
        return apps

    def _deploy_embedded_python_if_bundled(self) -> None:
        bundled = self.source / 'runtime-python'
        if not bundled.is_dir() or is_reparse_or_symlink(bundled):
            return
        if not (bundled / 'pythonw.exe').is_file() and not (bundled / 'python.exe').is_file():
            return
        if is_reparse_or_symlink(self.embedded_python_target):
            raise WindowsInstallError('嵌入式 Python 目标目录为软链接或重解析点，已拒绝覆盖。')

        try:
            running_in_target = Path(sys.executable).resolve().is_relative_to(
                self.embedded_python_target.resolve()
            )
        except (OSError, ValueError):
            running_in_target = False
        if running_in_target:
            return

        stage_py = self.root / '.staging-python'
        backup_py = self.root / '.old-python'
        rmtree_no_reparse(stage_py)
        rmtree_no_reparse(backup_py)
        for entry in bundled.rglob('*'):
            if is_reparse_or_symlink(entry):
                raise WindowsInstallError(f'嵌入式 Python 源目录包含异常链接或重解析点: {entry}')
        shutil.copytree(bundled, stage_py, symlinks=True)
        try:
            if self.embedded_python_target.exists():
                os.replace(str(self.embedded_python_target), str(backup_py))
            os.replace(str(stage_py), str(self.embedded_python_target))
        except OSError:
            if backup_py.exists() and not self.embedded_python_target.exists():
                with contextlib.suppress(OSError):
                    os.replace(str(backup_py), str(self.embedded_python_target))
            raise
        finally:
            rmtree_no_reparse(backup_py)
            rmtree_no_reparse(stage_py)

    def _deploy_runtime(self) -> str:
        stage = self.root / '.staging-guard'
        backup = self.root / '.old-guard'
        rmtree_no_reparse(stage)
        rmtree_no_reparse(backup)

        for rel in REQUIRED_WINDOWS_SOURCE_FILES:
            dst = stage / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(str(self.source / rel), str(dst))

        expected_digest = _dir_digest(stage)
        try:
            if self.runtime_target.exists():
                os.replace(str(self.runtime_target), str(backup))
            os.replace(str(stage), str(self.runtime_target))
            if _dir_digest(self.runtime_target) != expected_digest:
                raise WindowsInstallError('运行时部署完整性校验失败。')
        except BaseException:
            rmtree_no_reparse(self.runtime_target)
            if backup.exists():
                with contextlib.suppress(OSError):
                    os.replace(str(backup), str(self.runtime_target))
            raise
        finally:
            rmtree_no_reparse(backup)
            rmtree_no_reparse(stage)
        return expected_digest

    def _write_local_helper_scripts(self, python_cli: Path) -> None:
        guard_py = self.runtime_target / 'guard' / 'win_guard.py'
        status_bat = (
            '@echo off\r\n'
            'chcp 65001 >nul\r\n'
            f'"{python_cli}" -B "{guard_py}" status\r\n'
            'echo.\r\n'
            'pause\r\n'
        )
        # Switch CWD to %TEMP% (without popd) and finish in one in-memory compound line so cmd.exe
        # neither locks %LOCALAPPDATA%\AntigravityGeminiGuard nor re-opens Uninstall-Guard.bat after removal.
        uninstall_bat = (
            '@echo off\r\n'
            'chcp 65001 >nul\r\n'
            'cd /d "%TEMP%"\r\n'
            f'"{python_cli}" -B "{guard_py}" uninstall %* & '
            'if errorlevel 1 (echo. & pause & exit /b 1) else (echo. & pause & exit /b 0)\r\n'
        )
        write_atomic_text_nofollow(self.root / 'Guard-Status.bat', status_bat)
        write_atomic_text_nofollow(self.root / 'Uninstall-Guard.bat', uninstall_bat)

    def install(self) -> Dict[str, Any]:
        apps = self.preflight()
        secure_directory(self.root)

        with file_lock(self.root / 'install.lock'):
            had_existing_task = (
                self.activate_system
                and (self.runtime_target / 'guard' / 'win_guard.py').is_file()
                and bool(self._task_exists())
            )
            stopped_existing = False
            if self.activate_system:
                stop_and_delete_scheduled_task(TASK_NAME, delete=False, run=self.run)
                stopped_existing = True
                if stop_verified_guard_process(self.root, run=self.run):
                    time.sleep(0.3)

            try:
                self._deploy_embedded_python_if_bundled()
                runtime_digest = self._deploy_runtime()

                pythonw = resolve_pythonw_executable(self.embedded_python_target)
                python_cli = (
                    self.embedded_python_target / 'python.exe'
                    if (self.embedded_python_target / 'python.exe').is_file()
                    else Path(sys.executable)
                )
                self._write_local_helper_scripts(python_cli)

                pb_info = None
                bypass_info = None
                if self.activate_system:
                    bypass_info = self._repair_bypass()
                    pb_info = self._ensure_proxybridge(
                        install_dir=self.proxybridge_dir,
                        state_dir=self.root,
                        remove_desktop_shortcut=self.remove_desktop_shortcut,
                        run=self.run,
                    )
                    guard_script = self.runtime_target / 'guard' / 'win_guard.py'
                    xml = build_scheduled_task_xml(
                        pythonw_exe=pythonw,
                        guard_script=guard_script,
                        working_dir=self.runtime_target,
                    )
                    register_scheduled_task(TASK_NAME, xml, run=self.run)
                    start_scheduled_task(TASK_NAME, run=self.run)
            except BaseException:
                if (
                    stopped_existing
                    and had_existing_task
                    and (self.runtime_target / 'guard' / 'win_guard.py').is_file()
                ):
                    with contextlib.suppress(Exception):
                        start_scheduled_task(TASK_NAME, run=self.run)
                raise

        present_names = [
            label
            for key, label in (
                ('gemini', 'Gemini'),
                ('antigravity', 'Antigravity'),
                ('antigravity_ide', 'Antigravity IDE'),
                ('antigravity_cli', 'Antigravity CLI (agy)'),
            )
            if apps.get(key)
        ]
        print('安装完成！已开启「Antigravity-Gemini-Guard」Windows 后台无感代理守护。')
        print('日常无需管理员权限、无黑框窗口、桌面零多余图标，安装完成后可直接删除下载解压目录。')
        if present_names:
            print('现在可直接从开始菜单/任务栏点击原装应用使用：' + '、'.join(present_names))
        if bypass_info and bypass_info.get('repaired'):
            print('已自动规范化 Windows ProxyOverride 本地环回绕过配置（已保留原有企业/内网规则）。')
        if pb_info and pb_info.get('installed_now'):
            print(f'已校验并安装官方 ProxyBridge v{pb_info["version"]}（ProxyBridgeSvc 服务状态：{pb_info["service_status"]}）。')
        print(f'本地运行与状态目录：{self.root}')

        return {
            'runtime_digest': runtime_digest,
            'pythonw': str(pythonw),
            'apps': apps,
            'proxybridge': pb_info,
            'bypass': bypass_info,
        }

    def uninstall(
        self,
        remove_state: bool = False,
        remove_proxybridge: bool = False,
    ) -> None:
        if is_reparse_or_symlink(self.root) or is_reparse_or_symlink(self.runtime_target):
            raise WindowsInstallError('检测到守护目录为软链接或重解析点，已拒绝执行卸载删除。')

        stop_and_delete_scheduled_task(TASK_NAME, delete=True, run=self.run)
        stop_verified_guard_process(self.root, run=self.run)
        time.sleep(0.3)

        rmtree_no_reparse(self.runtime_target)
        for rel in (
            'guard.pid',
            'guard-status.json',
            'guard.lock',
            'guard-run.log',
            'guard-run.log.1',
            'Guard-Status.bat',
        ):
            target_file = self.root / rel
            if not is_reparse_or_symlink(target_file):
                with contextlib.suppress(OSError):
                    target_file.unlink()

        if remove_proxybridge:
            uninst = self.proxybridge_dir / 'uninst.exe'
            if uninst.is_file() and not is_reparse_or_symlink(uninst):
                cmd = (
                    f"$p = Start-Process -FilePath {_ps_single_quote(str(uninst))} "
                    f"-ArgumentList @('/S', {_ps_single_quote('_?=' + str(self.proxybridge_dir))}) "
                    "-Verb RunAs -Wait -PassThru; exit $p.ExitCode"
                )
                self.run(
                    ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', cmd],
                    capture_output=True,
                    text=True,
                    timeout=180.0,
                    check=False,
                )

        if remove_state and self.root.exists():
            try:
                running_inside = Path(sys.executable).resolve().is_relative_to(self.root.resolve())
            except (OSError, ValueError):
                running_inside = False

            if not running_inside:
                rmtree_no_reparse(self.root)
            else:
                for child in list(self.root.iterdir()):
                    if child.name == 'python' and not is_reparse_or_symlink(child):
                        continue
                    if is_reparse_or_symlink(child):
                        detach_reparse_point(child)
                        continue
                    if child.is_dir():
                        rmtree_no_reparse(child)
                    else:
                        with contextlib.suppress(OSError):
                            child.unlink()
                self._deferred_remover(self.root)

        print('已停止并卸载 Antigravity-Gemini-Guard Windows 后台守护。官方 Gemini 与 Antigravity 未受任何修改。')


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description='Antigravity-Gemini-Guard Windows installer')
    sub = parser.add_subparsers(dest='action')

    inst = sub.add_parser('install', help='Install Windows background proxy guard')
    inst.add_argument('--allow-missing-apps', action='store_true')
    inst.add_argument('--keep-desktop-shortcut', action='store_true')

    un = sub.add_parser('uninstall', help='Uninstall Windows background proxy guard')
    un.add_argument('--remove-state', action='store_true')
    un.add_argument('--remove-proxybridge', action='store_true')

    raw_args = list(sys.argv[1:]) if argv is None else list(argv)
    if not raw_args:
        raw_args = ['install']
    args = parser.parse_args(raw_args)
    action = args.action or 'install'

    try:
        if action == 'uninstall':
            WindowsInstaller().uninstall(
                remove_state=getattr(args, 'remove_state', False),
                remove_proxybridge=getattr(args, 'remove_proxybridge', False),
            )
            return 0

        WindowsInstaller(
            allow_missing_apps=getattr(args, 'allow_missing_apps', False),
            remove_desktop_shortcut=not getattr(args, 'keep_desktop_shortcut', False),
        ).install()
        return 0
    except Exception as exc:
        print(f'操作失败：{exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())

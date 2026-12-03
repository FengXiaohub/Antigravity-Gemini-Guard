#!/usr/bin/python3
"""Install Proxy Guard runtime, LaunchAgent, and agy update; never edits Gemini/Antigravity."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import plistlib
import pwd
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from common.helper_state import file_lock, legacy_root, secure_directory, state_root, write_json  # noqa: E402
from common.proxy_discovery import repair_bypass_domains  # noqa: E402
from guard.proxy_guard import (  # noqa: E402
    build_launchagent_plist,
    ensure_proxybridge_installed,
    load_launchagent,
    plist_path_for_home,
    runtime_dir_for_home,
    unload_launchagent,
)

NAMES = ('agy update.app',)
LEGACY_LAUNCHER = 'Antigravity 代理启动.app'

REQUIRED_BASE_FILES = (
    'common/helper_state.py',
    'common/proxy_discovery.py',
    'guard/core.py',
    'guard/proxy_guard.py',
)

REQUIRED_UPDATER_FILES = (
    'updater/install.sh',
    'updater/updater.py',
    'updater/helper.applescript',
    'assets/updater.icns',
)


class InstallError(RuntimeError):
    pass


def digest(path):
    h = hashlib.sha256()
    for entry in sorted(path.rglob('*')):
        h.update((str(entry.relative_to(path)) + '\0' + oct(stat.S_IMODE(entry.lstat().st_mode)) + '\0').encode())
        if entry.is_symlink():
            h.update(os.readlink(str(entry)).encode())
        elif entry.is_file():
            h.update(entry.read_bytes())
    return h.hexdigest()


def rename(source, target):
    os.rename(str(source), str(target))
    for parent in {source.parent, target.parent}:
        fd = os.open(str(parent), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def sync_tree(root):
    # Flush newly built files before recording a durable installation commit.
    entries = [p for p in root.rglob('*') if not p.is_symlink()]
    for path in [p for p in entries if p.is_file()] + sorted(
            [p for p in entries if p.is_dir()], key=lambda p: len(p.parts), reverse=True) + [root]:
        fd = os.open(str(path), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def write_atomic_bytes(path, data, mode=0o644):
    path = Path(path)
    if path.parent.is_symlink() or path.is_symlink():
        raise InstallError('目标配置文件路径是软链接，已拒绝写入。')
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix='.' + path.name + '.', dir=str(path.parent))
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if path.is_symlink():
            raise InstallError('目标配置文件路径是软链接，已拒绝写入。')
        os.replace(tmp_name, str(path))
        dir_fd = os.open(str(path.parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if os.path.exists(tmp_name):
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)


class Installer:
    def __init__(
        self,
        home=None,
        source=None,
        official=None,
        gemini=None,
        activate_system=True,
        install_updater=False,
        ensure_proxybridge=ensure_proxybridge_installed,
        repair_bypass=repair_bypass_domains,
        load_agent=load_launchagent,
        unload_agent=unload_launchagent,
    ):
        self.home = Path(os.environ.get('HOME', '')) if home is None else Path(home)
        self.source = Path(__file__).resolve().parent if source is None else Path(source)
        self.official = Path('/Applications/Antigravity.app') if official is None else Path(official)
        self.gemini = Path('/Applications/Gemini.app') if gemini is None else Path(gemini)
        self.destination = self.home / 'Applications'
        self.root = self.home / 'Library/Application Support/AntigravityHelperInstaller'
        self.journal = self.root / 'install-state.json'
        self.stage = self.root / 'transaction'
        self.runtime_target = runtime_dir_for_home(self.home)
        self.plist_target = plist_path_for_home(self.home)
        self.activate_system = activate_system
        self.install_updater = bool(install_updater)
        self._ensure_proxybridge = ensure_proxybridge
        self._repair_bypass = repair_bypass
        self._load_agent = load_agent
        self._unload_agent = unload_agent

    def target_bundles(self):
        return NAMES if (self.install_updater and self.official.is_dir()) else ()

    def retired_bundle_names(self):
        active = set(self.target_bundles())
        names = [LEGACY_LAUNCHER]
        for name in NAMES:
            if name not in active:
                names.append(name)
        return tuple(names)

    def command(self, args):
        result = subprocess.run(args, capture_output=True, text=True, timeout=120)
        if result.returncode:
            raise InstallError('构建或验证失败，请确认 Apple 命令行工具可用后重试。')
        return result

    def preflight(self):
        actual = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()
        if (os.geteuid() == 0 or not self.home.is_absolute() or self.home == Path('/') or
                self.home.resolve() != actual or self.destination.is_symlink()):
            raise InstallError('请使用当前普通账户安装；用户目录或 Applications 路径异常，未删除原程序。')
        if not self.official.is_dir() and not self.gemini.is_dir():
            raise InstallError('请先从官方渠道把 Antigravity 或 Gemini 安装到“应用程序”文件夹。')

        required = list(REQUIRED_BASE_FILES)
        py_files = list(REQUIRED_BASE_FILES)
        if self.official.is_dir():
            required.append('updater/updater.py')
            py_files.append('updater/updater.py')
            if self.install_updater:
                for name in REQUIRED_UPDATER_FILES:
                    if name not in required:
                        required.append(name)

        for name in required:
            if not (self.source / name).is_file():
                raise InstallError('安装文件不完整，请重新下载整个仓库并解压，原程序未删除。')
        for name in py_files:
            compile((self.source / name).read_text(encoding='utf-8'), name, 'exec')

        if self.destination.exists() and not os.access(str(self.destination), os.W_OK | os.X_OK):
            raise InstallError('当前账户无法写入自己的 Applications 文件夹，未替换原程序。')
        for name in list(NAMES) + [LEGACY_LAUNCHER]:
            if (self.destination / name).is_symlink():
                raise InstallError('现有辅助图标是软链接，未覆盖，请联系维护人员确认原件位置。')
        if (
            self.plist_target.is_symlink()
            or self.plist_target.parent.is_symlink()
            or self.runtime_target.is_symlink()
            or state_root(self.home).is_symlink()
        ):
            raise InstallError('现有守护配置路径是软链接，已停止，请联系维护人员确认。')

    def helpers_idle(self):
        result = self.command(['/bin/ps', '-axo', 'comm='])
        applet = str(self.destination / NAMES[0] / 'Contents/MacOS/applet')
        if applet in result.stdout.splitlines():
            raise InstallError('请先关闭 agy update 的弹窗，再重新安装；正在运行的 Antigravity 不会被关闭。')

    def build_runtime(self, incoming_runtime):
        (incoming_runtime / 'common').mkdir(parents=True, exist_ok=True)
        (incoming_runtime / 'guard').mkdir(parents=True, exist_ok=True)
        for rel in (
            'common/__init__.py',
            'common/helper_state.py',
            'common/proxy_discovery.py',
            'guard/__init__.py',
            'guard/core.py',
            'guard/proxy_guard.py',
        ):
            src = self.source / rel
            if src.is_file():
                dst = incoming_runtime / rel
                shutil.copyfile(str(src), str(dst))
        updater_src = self.source / 'updater/updater.py'
        if updater_src.is_file():
            (incoming_runtime / 'updater').mkdir(parents=True, exist_ok=True)
            shutil.copyfile(str(updater_src), str(incoming_runtime / 'updater/updater.py'))
            helper_src = self.source / 'common/helper_state.py'
            if helper_src.is_file():
                shutil.copyfile(str(helper_src), str(incoming_runtime / 'updater/helper_state.py'))
            (incoming_runtime / 'updater/updater.py').chmod(0o755)
        guard_entry = incoming_runtime / 'guard/proxy_guard.py'
        if guard_entry.is_file():
            guard_entry.chmod(0o755)

    def build(self):
        active_bundles = self.target_bundles()
        incoming = self.stage / 'incoming'
        incoming.mkdir(parents=True, exist_ok=True)
        self.build_runtime(incoming / 'runtime')

        if NAMES[0] in active_bundles:
            updater = incoming / NAMES[0]
            self.command(['/usr/bin/osacompile', '-o', str(updater), str(self.source / 'updater/helper.applescript')])
            for source, target in [
                ('updater/install.sh', updater / 'Contents/Resources/install.sh'),
                ('updater/updater.py', updater / 'Contents/Resources/updater.py'),
                ('assets/updater.icns', updater / 'Contents/Resources/applet.icns'),
                ('common/helper_state.py', updater / 'Contents/Resources/helper_state.py'),
            ]:
                shutil.copyfile(str(self.source / source), str(target))
            (updater / 'Contents/Resources/install.sh').chmod(0o755)
            assets = updater / 'Contents/Resources/Assets.car'
            if assets.exists():
                assets.unlink()
            plist = updater / 'Contents/Info.plist'
            data = plistlib.loads(plist.read_bytes())
            data.pop('CFBundleIconName', None)
            data['CFBundleName'] = 'agy update'
            plist.write_bytes(plistlib.dumps(data))
            self.command(['/usr/bin/codesign', '--force', '--sign', '-', '--identifier', 'agy update', str(updater)])

        self.verify(incoming)

    def verify(self, directory):
        active_bundles = self.target_bundles()
        rt = self.runtime_target if Path(directory) == self.destination else Path(directory) / 'runtime'
        for rel in REQUIRED_BASE_FILES:
            if not (rt / rel).is_file():
                raise InstallError('后台代理守护组件缺失，未确认安装成功。')
        if not os.access(str(rt / 'guard/proxy_guard.py'), os.X_OK):
            raise InstallError('后台代理守护入口权限异常，未确认安装成功。')
        if self.official.is_dir():
            if (
                not (rt / 'updater/updater.py').is_file()
                or not os.access(str(rt / 'updater/updater.py'), os.X_OK)
                or not (rt / 'updater/helper_state.py').is_file()
            ):
                raise InstallError('内嵌安全更新组件缺失，未确认安装成功。')

        if NAMES[0] in active_bundles:
            bundle = directory / NAMES[0]
            data = plistlib.loads((bundle / 'Contents/Info.plist').read_bytes())
            executable = bundle / 'Contents/MacOS' / data['CFBundleExecutable']
            if not executable.is_file() or not os.access(str(executable), os.X_OK):
                raise InstallError('辅助程序入口验证失败，未确认安装成功。')
            if not (bundle / 'Contents/Resources/helper_state.py').is_file():
                raise InstallError('辅助程序组件缺失，未确认安装成功。')
            self.command(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(bundle)])

    def recover(self):
        if self.stage.is_symlink():
            raise InstallError('安装暂存目录异常，已停止；没有删除恢复原件。')
        if not self.journal.exists():
            if self.stage.exists():
                shutil.rmtree(str(self.stage))
            return None
        if self.journal.is_symlink():
            raise InstallError('安装恢复记录异常，已保留原件，请联系维护人员检查。')
        state = json.loads(self.journal.read_text(encoding='utf-8'))
        if 'bundles' not in state or 'runtime' not in state:
            raise InstallError('安装恢复记录不完整，已停止；没有删除恢复原件。')

        committed = state.get('phase') == 'committed'
        bundles = tuple(state.get('bundles', []))
        if committed:
            try:
                self.verify(self.destination)
                if digest(self.runtime_target) != state['runtime']['new_digest']:
                    raise InstallError('守护组件结果与构建原件不一致。')
                for name in bundles:
                    entry = state['entries'][name]
                    if digest(self.destination / name) != entry['new_digest']:
                        raise InstallError('安装结果与构建原件不一致。')
            except Exception:
                committed = False

        if not committed:
            runtime_entry = state['runtime']
            old_rt = self.stage / 'old-runtime'
            if old_rt.exists():
                if self.runtime_target.exists():
                    shutil.rmtree(str(self.runtime_target))
                rename(old_rt, self.runtime_target)
            elif not runtime_entry['existed'] and self.runtime_target.exists():
                shutil.rmtree(str(self.runtime_target))
            if runtime_entry['existed'] and (
                not self.runtime_target.is_dir() or digest(self.runtime_target) != runtime_entry['digest']
            ):
                raise InstallError('原守护组件尚未完全恢复。请重新双击 Install.command；恢复原件已保留。')

            for number, name in enumerate(bundles):
                target = self.destination / name
                old = self.stage / ('old-' + str(number) + '.bundle')
                entry = state['entries'][name]
                if old.exists():
                    if target.exists():
                        shutil.rmtree(str(target))
                    rename(old, target)
                elif not entry['existed'] and target.exists():
                    shutil.rmtree(str(target))
                if entry['existed'] and (not target.is_dir() or digest(target) != entry['digest']):
                    raise InstallError('原辅助程序尚未完全恢复。请重新双击 Install.command；恢复原件已保留。')

            retired_items = state.get('retired_items')
            if retired_items is None:
                single_retired = state.get('retired')
                retired_items = [single_retired] if single_retired else []
            for idx, retired in enumerate(retired_items):
                retired_target = self.destination / retired['name']
                old_retired = self.stage / f'retired-{idx}.bundle'
                if old_retired.exists():
                    if retired_target.exists():
                        shutil.rmtree(str(retired_target))
                    rename(old_retired, retired_target)
                if retired['existed'] and (
                    not retired_target.is_dir() or digest(retired_target) != retired['digest']
                ):
                    raise InstallError('旧版辅助应用尚未完全恢复，已保留恢复原件。')

        self.journal.unlink()
        if self.stage.exists():
            shutil.rmtree(str(self.stage))
        return 'committed' if committed else 'restored'

    def install(self):
        self.preflight()
        secure_directory(self.root)
        active_bundles = self.target_bundles()

        with contextlib.ExitStack() as stack:
            stack.enter_context(file_lock(self.root / 'install.lock'))
            roots = [p for p in (legacy_root(self.home), state_root(self.home)) if p.exists()]
            if not roots:
                roots = [secure_directory(state_root(self.home))]
            for root in roots:
                secure_directory(root)
                for lock in ('update.lock', 'operation.lock'):
                    stack.enter_context(file_lock(root / lock))
            self.helpers_idle()
            had_existing_agent = (
                self.activate_system
                and self.plist_target.is_file()
                and self.runtime_target.is_dir()
            )
            unloaded = False

            def _restore_agent_if_needed():
                if (
                    unloaded
                    and had_existing_agent
                    and self.plist_target.is_file()
                    and self.runtime_target.is_dir()
                ):
                    with contextlib.suppress(Exception):
                        self._load_agent(self.home)

            self.destination.mkdir(exist_ok=True)
            self.recover()
            try:
                self.build()
                sync_tree(self.stage / 'incoming')
                if self.activate_system:
                    self._unload_agent(self.home)
                    unloaded = True
                retired_names = self.retired_bundle_names()
                retired_items = []
                for retired_name in retired_names:
                    retired_target = self.destination / retired_name
                    retired_items.append(
                        dict(
                            name=retired_name,
                            existed=retired_target.exists(),
                            digest=digest(retired_target) if retired_target.exists() else None,
                        )
                    )
                state = dict(
                    phase='prepared',
                    bundles=list(active_bundles),
                    entries={},
                    runtime=dict(
                        existed=self.runtime_target.exists(),
                        digest=digest(self.runtime_target) if self.runtime_target.exists() else None,
                        new_digest=digest(self.stage / 'incoming/runtime'),
                    ),
                    retired_items=retired_items,
                )
                for name in active_bundles:
                    target = self.destination / name
                    state['entries'][name] = dict(
                        existed=target.exists(),
                        digest=digest(target) if target.exists() else None,
                        new_digest=digest(self.stage / 'incoming' / name),
                    )
                write_json(self.journal, state)

                if self.runtime_target.exists():
                    rename(self.runtime_target, self.stage / 'old-runtime')
                rename(self.stage / 'incoming/runtime', self.runtime_target)

                for number, name in enumerate(active_bundles):
                    target = self.destination / name
                    if target.exists():
                        rename(target, self.stage / ('old-' + str(number) + '.bundle'))
                    rename(self.stage / 'incoming' / name, target)

                for idx, retired in enumerate(retired_items):
                    retired_target = self.destination / retired['name']
                    if retired_target.exists():
                        rename(retired_target, self.stage / f'retired-{idx}.bundle')

                self.verify(self.destination)
                state['phase'] = 'committed'
                write_json(self.journal, state)
            except BaseException as exc:
                try:
                    outcome = self.recover()
                except Exception as recovery:
                    raise InstallError('安装失败，自动恢复未完成。请重新双击 Install.command 继续恢复；原件没有主动清除。') from recovery
                _restore_agent_if_needed()
                if outcome == 'committed':
                    raise InstallError('辅助程序已替换并通过验证，但安装收尾出现错误。请重新双击 Install.command 检查。') from exc
                raise InstallError('安装未完成，原来的辅助程序已保留或恢复。请检查安装文件和命令行工具后重试。') from exc
            self.recover()

        plist_bytes = build_launchagent_plist(self.home, runtime_dir=self.runtime_target)
        write_atomic_bytes(self.plist_target, plist_bytes, mode=0o644)

        register = '/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister'
        if Path(register).is_file():
            for name in active_bundles:
                try:
                    self.command([register, '-f', str(self.destination / name)])
                except InstallError:
                    print('提示：安装已完成，图标注册未完成，可从自己的 Applications 文件夹打开。')

        pb_info = None
        bypass_info = None
        if self.activate_system:
            bypass_info = self._repair_bypass()
            try:
                pb_info = self._ensure_proxybridge(open_settings_if_pending=True)
            except Exception as exc:
                if had_existing_agent and self.plist_target.is_file() and self.runtime_target.is_dir():
                    with contextlib.suppress(Exception):
                        self._load_agent(self.home)
                raise InstallError(f'后台文件已安装，但 ProxyBridge 准备未完成：{exc}') from exc
            try:
                self._load_agent(self.home)
            except Exception as exc:
                raise InstallError(f'LaunchAgent 启动失败：{exc}') from exc

        apps = []
        if self.gemini.is_dir():
            apps.append('Gemini.app')
        if self.official.is_dir():
            apps.append('Antigravity.app')
        print('安装完成！已开启「Antigravity-Gemini-Guard」后台无感代理守护（用户目录零多余图标，安装后可安全删除下载文件夹）。')
        print('现在可直接从“应用程序”或启动台点击原装图标使用：' + '、'.join(apps))
        if active_bundles:
            print('已按需安装可选更新助手：{} 中的「agy update」。'.format(self.destination))
        elif self.official.is_dir():
            print('原装 Antigravity 请直接使用官方自带更新；若曾打过静态汉化补丁，退出 Antigravity 时如有官方新版就绪，守护会自动轻提示安全升级。')
        if pb_info and pb_info.get('extension_status') != 'enabled':
            print('重要提示：请在「系统设置 → 通用 → 登录项与扩展 → 网络扩展」中允许 ProxyBridge 扩展启用，启用后守护将自动生效。')
        if bypass_info and bypass_info.get('repaired'):
            print('已规范化以下网络服务的本地环回绕过配置：' + '、'.join(bypass_info['repaired']))


def main(argv=None):
    args = sys.argv[1:] if argv is None else list(argv)
    install_updater = '--with-updater' in args
    unknown = [arg for arg in args if arg != '--with-updater']
    if unknown:
        print('安装失败：不支持的参数 ' + ' '.join(unknown), file=sys.stderr)
        return 2
    try:
        Installer(install_updater=install_updater).install()
        return 0
    except Exception as exc:
        print('安装失败：' + str(exc), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())

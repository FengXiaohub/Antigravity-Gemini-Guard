"""Private, persistent state shared by helper applications across macOS and Windows."""
import contextlib
import json
import os
from pathlib import Path
import stat
import tempfile
from typing import Optional

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None

try:
    import msvcrt
except ImportError:  # POSIX
    msvcrt = None


class StateError(RuntimeError):
    pass


def state_root(home):
    return Path(home) / 'Library/Application Support/AntigravityHelper'


def legacy_root(home):
    return Path(home) / 'Library/Caches/AntigravityHelper'


def windows_state_root(
    local_appdata: Optional[Path] = None,
    home: Optional[Path] = None,
) -> Path:
    """Return private per-user runtime and state root on Windows."""
    if local_appdata is not None:
        base = Path(local_appdata)
    else:
        env_local = os.environ.get('LOCALAPPDATA', '').strip()
        if env_local:
            base = Path(env_local)
        else:
            user_home = Path.home() if home is None else Path(home)
            base = user_home / 'AppData' / 'Local'
    return base / 'AntigravityGeminiGuard'


def _fsync_directory(directory: Path) -> None:
    if os.name == 'nt':
        return
    fd = os.open(str(directory), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def is_reparse_or_symlink(path) -> bool:
    """Return True if *path* is a symbolic link, NTFS junction, or Windows reparse point."""
    p = Path(path)
    if p.is_symlink():
        return True
    is_junc = getattr(p, 'is_junction', None)
    if callable(is_junc):
        try:
            if is_junc():
                return True
        except OSError:
            pass
    if os.name == 'nt':
        try:
            st = p.lstat()
            attrs = getattr(st, 'st_file_attributes', 0)
            reparse_flag = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x0400)
            if attrs & reparse_flag:
                return True
        except OSError:
            pass
    return False


def secure_directory(path):
    path = Path(path)
    if is_reparse_or_symlink(path):
        raise StateError('辅助工具目录是软链接或重解析点，已停止，请联系维护人员检查。')
    if os.name == 'nt':
        path.mkdir(parents=True, exist_ok=True)
        if not path.is_dir() or is_reparse_or_symlink(path):
            raise StateError('辅助工具目录状态异常，已停止。')
        return path
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.stat().st_uid != os.getuid() or not path.is_dir():
        raise StateError('辅助工具目录不属于当前用户，已停止。')
    path.chmod(0o700)
    return path


@contextlib.contextmanager
def file_lock(path):
    path = Path(path)
    if is_reparse_or_symlink(path) or is_reparse_or_symlink(path.parent):
        raise StateError('锁文件路径为软链接或重解析点，已拒绝操作。')
    if os.name == 'nt':
        if msvcrt is None:
            raise StateError('当前 Windows 运行时缺少文件锁支持。')
        flags = os.O_CREAT | os.O_RDWR
        fd = os.open(str(path), flags)
        with os.fdopen(fd, 'a+b') as stream:
            stream.seek(0)
            try:
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as exc:
                raise StateError('另一个启动、更新或安装操作正在进行，请稍后重试。') from exc
            try:
                yield
            finally:
                try:
                    stream.seek(0)
                    msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
        return

    fd = os.open(str(path), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'a') as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise StateError('另一个启动、更新或安装操作正在进行，请稍后重试。') from exc
        yield


def prepare_state_root(home):
    """Move legacy state once, under its original locks; never copy a backup."""
    destination = state_root(home)
    legacy = legacy_root(home)
    if is_reparse_or_symlink(legacy) or is_reparse_or_symlink(destination):
        raise StateError('辅助工具状态目录异常，已停止；没有删除备份。')
    if legacy.exists():
        secure_directory(legacy)
        try:
            with file_lock(legacy / 'update.lock'), file_lock(legacy / 'operation.lock'):
                if destination.exists():
                    secure_directory(destination)
                    # An empty cache left by an old helper is harmless. Never merge journals.
                    if any(p.name not in ('update.lock', 'operation.lock') for p in legacy.iterdir()):
                        raise StateError('发现两处辅助工具状态，请联系维护人员确认；没有合并或删除任何备份。')
                else:
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    if legacy.stat().st_dev != destination.parent.stat().st_dev:
                        raise StateError('旧状态与新位置不在同一磁盘卷，未迁移或删除备份。')
                    os.rename(str(legacy), str(destination))
                    for parent in {legacy.parent, destination.parent}:
                        _fsync_directory(parent)
        except FileNotFoundError:
            # Another helper may have just completed the same locked rename.
            if legacy.exists() or not destination.exists():
                raise
    return secure_directory(destination)


def translate_legacy_path(path, home):
    """Old journal absolute paths remain recoverable after the directory move."""
    path = Path(path)
    try:
        return state_root(home) / path.relative_to(legacy_root(home))
    except ValueError:
        return path


def write_json(path, data):
    path = Path(path)
    if is_reparse_or_symlink(path.parent) or is_reparse_or_symlink(path):
        raise StateError('目标状态路径为软链接或重解析点，已拒绝写入。')
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix='.state-', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(data, stream, ensure_ascii=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        _fsync_directory(path.parent)
    finally:
        if os.path.exists(name):
            os.unlink(name)

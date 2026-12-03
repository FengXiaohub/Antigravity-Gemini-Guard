"""Cross-platform shared guard utilities: redaction, allowlisted downloads, atomic writes."""

import contextlib
import hashlib
import os
from pathlib import Path
import re
import stat
import tempfile
from typing import Any, FrozenSet, List, Optional, Tuple
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from common.helper_state import is_reparse_or_symlink


PROXYBRIDGE_ALLOWED_HOSTS: FrozenSet[str] = frozenset(
    (
        'download.interceptsuite.com',
        'github.com',
        'objects.githubusercontent.com',
        'release-assets.githubusercontent.com',
    )
)

PYTHON_OFFICIAL_HOSTS: FrozenSet[str] = frozenset(('www.python.org',))


class GuardError(Exception):
    """Raised on Proxy Guard setup, IPC, or verification failure."""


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
_CREDENTIAL_BARE_LOOPBACK_RE = re.compile(
    r'(?<![A-Za-z0-9_.:/-])([^\s"\'<>:/@]+:(?!//)[^\s"\'<>]+)@'
    r'((?:localhost|127(?:\.\d{1,3}){3}|\[::1\]|::1):\d{1,5}\b)',
    flags=re.IGNORECASE,
)


def sanitize_line(text: str) -> str:
    """Redact embedded proxy credentials in URLs, bare loopback specs, JSON, or curl snippets."""
    cleaned = _CREDENTIAL_URL_RE.sub(r'\1***@', text)
    cleaned = _CREDENTIAL_LOOPBACK_SPACE_RE.sub(r'\1***@\2', cleaned)
    cleaned = _CREDENTIAL_BARE_LOOPBACK_RE.sub(r'***@\2', cleaned)
    cleaned = _CREDENTIAL_JSON_RE.sub(r'\1***\3', cleaned)
    cleaned = _CREDENTIAL_CURL_RE.sub(r'\1***\3', cleaned)
    return cleaned


def file_stamp(path: Path) -> Tuple[int, int]:
    """Return `(mtime_ns, size)` fingerprint or `(0, 0)` when absent."""
    try:
        st = path.stat()
        return (int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        return (0, 0)


def detach_reparse_point(entry: Path) -> None:
    """Detach a symlink or NTFS junction itself without touching its target; raise if still present."""
    p = Path(entry)
    if os.name == 'nt':
        with contextlib.suppress(OSError):
            os.rmdir(str(p))
        if os.path.lexists(str(p)):
            with contextlib.suppress(OSError):
                p.unlink()
    else:
        with contextlib.suppress(OSError):
            p.unlink()
        if os.path.lexists(str(p)):
            with contextlib.suppress(OSError):
                os.rmdir(str(p))
    if os.path.lexists(str(p)) or is_reparse_or_symlink(p):
        raise GuardError(f'无法安全移除软链接或重解析点目录/文件: {p}')


def rmtree_no_reparse(path: Path) -> None:
    """
    Remove directory tree *path* bottom-up without calling `shutil.rmtree`, guaranteeing
    nested symlinks or NTFS junctions are never traversed on any Python version (3.9+).
    """
    p = Path(path)
    if is_reparse_or_symlink(p):
        raise GuardError(f'拒绝递归删除软链接或重解析点目录: {p}')
    if not os.path.lexists(str(p)):
        return
    if not p.is_dir():
        with contextlib.suppress(OSError):
            p.unlink()
        return

    normal_dirs: List[Path] = []
    for root, dirnames, filenames in os.walk(str(p), topdown=True, followlinks=False):
        root_path = Path(root)
        if is_reparse_or_symlink(root_path):
            dirnames[:] = []
            detach_reparse_point(root_path)
            continue
        normal_dirs.append(root_path)

        for dname in list(dirnames):
            child_dir = root_path / dname
            if is_reparse_or_symlink(child_dir):
                dirnames.remove(dname)
                detach_reparse_point(child_dir)

        for fname in filenames:
            child_file = root_path / fname
            if is_reparse_or_symlink(child_file):
                detach_reparse_point(child_file)
                continue
            try:
                child_file.unlink()
            except PermissionError:
                if not is_reparse_or_symlink(child_file):
                    with contextlib.suppress(OSError):
                        os.chmod(str(child_file), stat.S_IWRITE | stat.S_IREAD)
                        child_file.unlink()
            except FileNotFoundError:
                pass
            except OSError:
                pass

    for d in reversed(normal_dirs):
        if is_reparse_or_symlink(d):
            detach_reparse_point(d)
        else:
            with contextlib.suppress(OSError):
                os.rmdir(str(d))


def write_atomic_text_nofollow(path: Path, content: str, mode: int = 0o600) -> None:
    """Atomically write *content* to *path* while refusing symlinks/junctions on target or parent."""
    path = Path(path)
    if is_reparse_or_symlink(path.parent) or is_reparse_or_symlink(path):
        raise GuardError(f'拒绝写入软链接或重解析点路径: {path}')
    if os.name == 'nt':
        path.parent.mkdir(parents=True, exist_ok=True)
    else:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp_name = tempfile.mkstemp(prefix=f'.{path.name}.', dir=str(path.parent))
    try:
        if os.name != 'nt':
            os.fchmod(fd, mode)
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        if is_reparse_or_symlink(path):
            raise GuardError(f'拒绝写入软链接或重解析点路径: {path}')
        os.replace(tmp_name, str(path))
        if os.name != 'nt':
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


def validate_download_url(
    url: str,
    allowed_hosts: FrozenSet[str] = PROXYBRIDGE_ALLOWED_HOSTS,
) -> str:
    """Verify URL uses HTTPS and belongs to *allowed_hosts*."""
    parsed = urlsplit(url.strip())
    if parsed.scheme.lower() != 'https':
        raise GuardError(f'untrusted download scheme: {parsed.scheme}')
    host = (parsed.hostname or '').lower()
    if host not in allowed_hosts:
        raise GuardError(f'untrusted download host: {host}')
    return url.strip()


def build_https_opener(
    allowed_hosts: FrozenSet[str] = PROXYBRIDGE_ALLOWED_HOSTS,
) -> urllib.request.OpenerDirector:
    """Return a urllib opener that re-validates every HTTP redirect against *allowed_hosts*."""

    class _AllowlistedRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            validate_download_url(newurl, allowed_hosts=allowed_hosts)
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    return urllib.request.build_opener(_AllowlistedRedirectHandler())


def sha256_file(path: Path) -> str:
    """Return lowercase hex SHA-256 digest of *path*."""
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def download_file_verified(
    url: str,
    dest_path: Path,
    expected_sha256: Optional[str] = None,
    max_bytes: int = 200 * 1024 * 1024,
    allowed_hosts: FrozenSet[str] = PROXYBRIDGE_ALLOWED_HOSTS,
    opener: Optional[Any] = None,
    timeout: float = 60.0,
    user_agent: str = 'antigravity-gemini-guard/2.1',
) -> str:
    """Download *url* to *dest_path* under host allowlist, size limit, and optional SHA-256 check."""
    checked_url = validate_download_url(url, allowed_hosts=allowed_hosts)
    dest_path = Path(dest_path)
    if is_reparse_or_symlink(dest_path) or is_reparse_or_symlink(dest_path.parent):
        raise GuardError(f'拒绝下载到软链接或重解析点路径: {dest_path}')
    active_opener = build_https_opener(allowed_hosts=allowed_hosts) if opener is None else opener
    req = urllib.request.Request(checked_url, headers={'User-Agent': user_agent})
    try:
        resp = active_opener.open(req, timeout=timeout)
    except (urllib.error.URLError, OSError) as exc:
        raise GuardError(f'failed to download asset: {exc}') from exc

    digest = hashlib.sha256()
    total = 0
    try:
        with resp, dest_path.open('wb') as out:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise GuardError('downloaded asset exceeds maximum allowed size')
                digest.update(chunk)
                out.write(chunk)
    except Exception:
        try:
            dest_path.unlink()
        except OSError:
            pass
        raise

    actual = digest.hexdigest().lower()
    if expected_sha256 is not None and actual != expected_sha256.strip().lower():
        try:
            dest_path.unlink()
        except OSError:
            pass
        raise GuardError(f'SHA-256 mismatch: expected {expected_sha256.lower()}, got {actual}')
    return actual

"""Cross-platform shared guard utilities: redaction, allowlisted downloads, atomic writes."""

import contextlib
import hashlib
import http.client
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time
from typing import Any, Callable, FrozenSet, List, Optional, Tuple
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlsplit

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


class _DownloadTransportError(GuardError):
    """Transient network/TLS/transport failure eligible for fallback transport."""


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
    """Verify URL uses HTTPS, belongs to *allowed_hosts*, and contains no userinfo or control chars."""
    cleaned = url.strip()
    if not cleaned or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise GuardError('untrusted download URL contains control characters')
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() != 'https':
        raise GuardError(f'untrusted download scheme: {parsed.scheme}')
    if parsed.username is not None or parsed.password is not None:
        raise GuardError('untrusted download URL contains embedded credentials')
    host = (parsed.hostname or '').lower()
    if host not in allowed_hosts:
        raise GuardError(f'untrusted download host: {host}')
    return cleaned


def build_https_opener(
    allowed_hosts: FrozenSet[str] = PROXYBRIDGE_ALLOWED_HOSTS,
    max_redirs: int = 5,
) -> urllib.request.OpenerDirector:
    """Return a urllib opener that re-validates every HTTP redirect against *allowed_hosts*."""

    class _AllowlistedRedirectHandler(urllib.request.HTTPRedirectHandler):
        max_redirections = max_redirs

        def redirect_request(self, req, fp, code, msg, headers, newurl):
            resolved = urljoin(req.full_url, newurl)
            validate_download_url(resolved, allowed_hosts=allowed_hosts)
            return super().redirect_request(req, fp, code, msg, headers, resolved)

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
    except GuardError:
        raise
    except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
        raise _DownloadTransportError(f'failed to download asset: {sanitize_line(str(exc))}') from exc

    try:
        fd, tmp_name = tempfile.mkstemp(prefix=f'.{dest_path.name}.', suffix='.part', dir=str(dest_path.parent))
    except OSError as exc:
        with contextlib.suppress(Exception):
            resp.close()
        raise GuardError(f'failed to create temporary download file: {exc}') from exc
    part_path = Path(tmp_name)
    digest = hashlib.sha256()
    total = 0
    try:
        if os.name != 'nt':
            os.fchmod(fd, 0o600)
        with resp, os.fdopen(fd, 'wb') as out:
            fd = -1
            while True:
                try:
                    chunk = resp.read(65536)
                except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
                    raise _DownloadTransportError(
                        f'failed while reading asset stream: {sanitize_line(str(exc))}'
                    ) from exc
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise GuardError('downloaded asset exceeds maximum allowed size')
                digest.update(chunk)
                out.write(chunk)
        actual = digest.hexdigest().lower()
        if expected_sha256 is not None and actual != expected_sha256.strip().lower():
            raise GuardError(f'SHA-256 mismatch: expected {expected_sha256.lower()}, got {actual}')
        if is_reparse_or_symlink(dest_path) or is_reparse_or_symlink(dest_path.parent):
            raise GuardError(f'拒绝下载到软链接或重解析点路径: {dest_path}')
        os.replace(str(part_path), str(dest_path))
        return actual
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        if part_path.exists() or is_reparse_or_symlink(part_path):
            with contextlib.suppress(OSError):
                part_path.unlink()


def _download_file_via_curl(
    url: str,
    dest_path: Path,
    expected_sha256: Optional[str] = None,
    max_bytes: int = 200 * 1024 * 1024,
    allowed_hosts: FrozenSet[str] = PROXYBRIDGE_ALLOWED_HOSTS,
    proxy_endpoint: Optional[Any] = None,
    run: Callable = subprocess.run,
    curl_path: Optional[str] = None,
    timeout: float = 60.0,
    max_redirs: int = 5,
    user_agent: str = 'antigravity-gemini-guard/2.1',
    creationflags: int = 0,
    max_total_time: Optional[float] = None,
) -> str:
    """
    Download *url* via `curl --http1.1` with hop-by-hop HTTPS allowlist redirect enforcement.

    Redirects are never auto-followed (`-L` is omitted): every 3xx `redirect_url` is validated
    against *allowed_hosts* before issuing the next request. Proxy credentials are delivered
    solely via stdin (`-K -`) and never placed in argv.

    Stalls are detected with `--speed-limit`/`--speed-time` (aborts when throughput stays below
    1 KiB/s for the stall window). *max_total_time* sets the hard per-request ceiling; when
    omitted it defaults to *timeout* (suitable for small metadata fetches). Large installer
    downloads should pass a generous *max_total_time* so slow-but-progressing proxies succeed.
    """
    current_url = validate_download_url(url, allowed_hosts=allowed_hosts)
    dest_path = Path(dest_path)
    if is_reparse_or_symlink(dest_path) or is_reparse_or_symlink(dest_path.parent):
        raise GuardError(f'拒绝下载到软链接或重解析点路径: {dest_path}')

    binary = ('curl.exe' if os.name == 'nt' else '/usr/bin/curl') if curl_path is None else curl_path
    stdin_bytes = proxy_endpoint.curl_config_bytes() if proxy_endpoint is not None else None
    connect_timeout = int(max(5.0, min(15.0, timeout)))
    stall_seconds = int(max(10.0, min(30.0, timeout)))
    total_budget = timeout if max_total_time is None else max(timeout, max_total_time)
    max_time = int(max(10.0, total_budget))
    deadline = time.monotonic() + float(max_time)

    for hop in range(max_redirs + 1):
        current_url = validate_download_url(current_url, allowed_hosts=allowed_hosts)
        remaining = deadline - time.monotonic()
        if hop > 0 and remaining <= 0.0:
            raise _DownloadTransportError('curl total download time budget exhausted across redirects')
        hop_max_time = max_time if hop == 0 else max(1, int(remaining))
        hop_stall = min(stall_seconds, hop_max_time)
        hop_connect = min(connect_timeout, hop_max_time)
        fd, tmp_name = tempfile.mkstemp(prefix=f'.{dest_path.name}.', suffix='.part', dir=str(dest_path.parent))
        part_path = Path(tmp_name)
        try:
            if os.name != 'nt':
                os.fchmod(fd, 0o600)
            os.close(fd)
            fd = -1

            cmd: List[str] = [
                binary,
                '-q',
                '-sS',
                '--http1.1',
                '--proto',
                '=https',
                '--proto-redir',
                '=https',
                '--connect-timeout',
                str(hop_connect),
                '--max-time',
                str(hop_max_time),
                '--speed-limit',
                '1024',
                '--speed-time',
                str(hop_stall),
                '--max-filesize',
                str(int(max_bytes)),
                '--user-agent',
                user_agent,
            ]
            if proxy_endpoint is not None:
                cmd.extend(['--proxy', proxy_endpoint.proxy_url_no_auth()])
            if stdin_bytes is not None:
                cmd.extend(['-K', '-'])
            cmd.extend([
                '-o',
                str(part_path),
                '-w',
                '%{http_code}\n%{redirect_url}\n%{url_effective}',
                '--',
                current_url,
            ])

            kwargs: dict = {
                'capture_output': True,
                'timeout': float(hop_max_time) + 10.0,
                'check': False,
            }
            if creationflags:
                kwargs['creationflags'] = creationflags
            if stdin_bytes is not None:
                kwargs['input'] = stdin_bytes

            try:
                completed = run(cmd, **kwargs)
            except (OSError, subprocess.SubprocessError) as exc:
                raise _DownloadTransportError(
                    f'curl transport error: {sanitize_line(str(exc))}'
                ) from exc

            rc = getattr(completed, 'returncode', 1)
            raw_out = getattr(completed, 'stdout', b'')
            raw_err = getattr(completed, 'stderr', b'')
            out_text = raw_out.decode('utf-8', errors='replace') if isinstance(raw_out, bytes) else str(raw_out)
            err_text = raw_err.decode('utf-8', errors='replace') if isinstance(raw_err, bytes) else str(raw_err)

            if rc == 63:
                raise GuardError('downloaded asset exceeds maximum allowed size')
            if rc != 0:
                detail = sanitize_line(err_text.strip()) or f'exit code {rc}'
                raise _DownloadTransportError(f'curl failed ({rc}): {detail}')

            lines = out_text.replace('\r\n', '\n').split('\n')
            if len(lines) < 3 or not lines[0].strip().isdigit():
                raise _DownloadTransportError('curl returned malformed response metadata')
            http_code = int(lines[0].strip())
            redirect_url = lines[1].strip()
            eff_url = lines[2].strip()

            if http_code in (301, 302, 303, 307, 308):
                if hop >= max_redirs:
                    raise GuardError('too many redirects while downloading asset')
                if not redirect_url:
                    raise _DownloadTransportError(f'HTTP {http_code} redirect missing Location target')
                next_url = urljoin(current_url, redirect_url)
                current_url = validate_download_url(next_url, allowed_hosts=allowed_hosts)
                continue

            if http_code != 200:
                raise _DownloadTransportError(f'unexpected HTTP status {http_code}')

            if not eff_url:
                raise _DownloadTransportError('curl response missing effective URL')
            validate_download_url(eff_url, allowed_hosts=allowed_hosts)

            if not part_path.is_file() or is_reparse_or_symlink(part_path):
                raise _DownloadTransportError('downloaded temporary file missing or invalid')
            if part_path.stat().st_size > max_bytes:
                raise GuardError('downloaded asset exceeds maximum allowed size')

            actual = sha256_file(part_path).lower()
            if expected_sha256 is not None and actual != expected_sha256.strip().lower():
                raise GuardError(f'SHA-256 mismatch: expected {expected_sha256.lower()}, got {actual}')

            if is_reparse_or_symlink(dest_path) or is_reparse_or_symlink(dest_path.parent):
                raise GuardError(f'拒绝下载到软链接或重解析点路径: {dest_path}')
            os.replace(str(part_path), str(dest_path))
            return actual
        finally:
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)
            if part_path.exists() or is_reparse_or_symlink(part_path):
                with contextlib.suppress(OSError):
                    part_path.unlink()

    raise GuardError('too many redirects while downloading asset')


def download_file_with_fallback(
    url: str,
    dest_path: Path,
    expected_sha256: Optional[str] = None,
    max_bytes: int = 200 * 1024 * 1024,
    allowed_hosts: FrozenSet[str] = PROXYBRIDGE_ALLOWED_HOSTS,
    proxy_endpoint: Optional[Any] = None,
    opener: Optional[Any] = None,
    run: Callable = subprocess.run,
    curl_path: Optional[str] = None,
    timeout: float = 60.0,
    max_redirs: int = 5,
    user_agent: str = 'antigravity-gemini-guard/2.1',
    creationflags: int = 0,
    max_total_time: Optional[float] = None,
) -> str:
    """
    Download *url* to *dest_path* enforcing allowlist, size cap, and optional SHA-256.

    *max_total_time* is forwarded to the curl transport as its hard per-request ceiling
    (stalls are still detected after a short low-throughput window); `urllib` keeps its
    per-socket-operation *timeout*.
    - Custom *opener* passed: uses `urllib` directly (deterministic offline tests).
    - Active *proxy_endpoint* discovered: tries `curl --http1.1` (with `-K -` auth & hop-by-hop
      redirect checks) first, falling back to `urllib` only on transient transport errors.
    - No discovered proxy: tries `urllib` first, falling back to `curl --http1.1` on transient
      network/TLS failures (e.g., Python OpenSSL handshake timeouts or HTTP/2 proxy resets).
    Security and integrity errors (`GuardError` subclasses other than transport errors) fail
    closed immediately without fallback.
    """
    checked_url = validate_download_url(url, allowed_hosts=allowed_hosts)
    if opener is not None:
        return download_file_verified(
            checked_url,
            dest_path,
            expected_sha256=expected_sha256,
            max_bytes=max_bytes,
            allowed_hosts=allowed_hosts,
            opener=opener,
            timeout=timeout,
            user_agent=user_agent,
        )

    if proxy_endpoint is not None:
        try:
            return _download_file_via_curl(
                checked_url,
                dest_path,
                expected_sha256=expected_sha256,
                max_bytes=max_bytes,
                allowed_hosts=allowed_hosts,
                proxy_endpoint=proxy_endpoint,
                run=run,
                curl_path=curl_path,
                timeout=timeout,
                max_redirs=max_redirs,
                user_agent=user_agent,
                creationflags=creationflags,
                max_total_time=max_total_time,
            )
        except _DownloadTransportError as curl_exc:
            try:
                return download_file_verified(
                    checked_url,
                    dest_path,
                    expected_sha256=expected_sha256,
                    max_bytes=max_bytes,
                    allowed_hosts=allowed_hosts,
                    timeout=timeout,
                    user_agent=user_agent,
                )
            except _DownloadTransportError as urllib_exc:
                raise GuardError(
                    f'{sanitize_line(str(curl_exc))}; urllib fallback: {sanitize_line(str(urllib_exc))}'
                ) from urllib_exc

    try:
        return download_file_verified(
            checked_url,
            dest_path,
            expected_sha256=expected_sha256,
            max_bytes=max_bytes,
            allowed_hosts=allowed_hosts,
            timeout=timeout,
            user_agent=user_agent,
        )
    except _DownloadTransportError as urllib_exc:
        try:
            return _download_file_via_curl(
                checked_url,
                dest_path,
                expected_sha256=expected_sha256,
                max_bytes=max_bytes,
                allowed_hosts=allowed_hosts,
                proxy_endpoint=None,
                run=run,
                curl_path=curl_path,
                timeout=timeout,
                max_redirs=max_redirs,
                user_agent=user_agent,
                creationflags=creationflags,
                max_total_time=max_total_time,
            )
        except _DownloadTransportError as curl_exc:
            raise GuardError(
                f'{sanitize_line(str(urllib_exc))}; curl fallback: {sanitize_line(str(curl_exc))}'
            ) from curl_exc


def fetch_bytes_with_fallback(
    url: str,
    max_bytes: int = 256 * 1024,
    allowed_hosts: FrozenSet[str] = PROXYBRIDGE_ALLOWED_HOSTS,
    proxy_endpoint: Optional[Any] = None,
    opener: Optional[Any] = None,
    run: Callable = subprocess.run,
    curl_path: Optional[str] = None,
    timeout: float = 15.0,
    max_redirs: int = 5,
    user_agent: str = 'antigravity-gemini-guard/2.1',
    creationflags: int = 0,
) -> bytes:
    """Fetch bounded bytes from *url* using the same allowlist & curl fallback pipeline."""
    with tempfile.TemporaryDirectory(prefix='guard-fetch-') as tmpdir:
        dest = Path(tmpdir) / 'payload'
        download_file_with_fallback(
            url,
            dest,
            expected_sha256=None,
            max_bytes=max_bytes,
            allowed_hosts=allowed_hosts,
            proxy_endpoint=proxy_endpoint,
            opener=opener,
            run=run,
            curl_path=curl_path,
            timeout=timeout,
            max_redirs=max_redirs,
            user_agent=user_agent,
            creationflags=creationflags,
        )
        return dest.read_bytes()

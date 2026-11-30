#!/usr/bin/python3
"""One-shot launcher. Environment changes end at exec and its descendants."""
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
from helper_state import prepare_state_root, state_root, write_json

APP = Path('/Applications/Antigravity.app')
EXEC = APP / 'Contents/MacOS/Antigravity'
BACKEND = APP / 'Contents/Resources/bin/language_server'
ROOT = state_root(Path.home())
LOG = Path.home() / 'Library/Logs/AntigravityHelper.log'
COMMON_PORTS = (7890, 7891, 7892, 7893, 7897, 6152, 6153, 1080, 1087, 10808, 10809, 12000)


class HandledExit(Exception):
    pass


def log(message):
    try:
        LOG.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(LOG), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, 'a') as out:
            out.write(time.strftime('%Y-%m-%d %H:%M:%S') + ' [launcher] ' + message + '\n')
    except OSError:
        pass


def alert(message):
    # Arguments are data, never interpolated into AppleScript source.
    source = '''on run args
        tell current application to activate
        display alert "Antigravity 代理启动" message (item 1 of args) as warning
    end run'''
    subprocess.run(['/usr/bin/osascript', '-e', source, message],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def ask_relaunch():
    source = '''on run
        tell current application to activate
        set choice to display dialog "检测到 Antigravity 已在运行，但无法确认它是由本启动器打开的（例如从原版图标打开，或刚点过右上角官方重启更新）。" & return & return & "若当前连接正常，点「仅激活窗口」即可；若登录或连接失败，可点「退出并带代理重开」（会先正常退出当前窗口，请确认没有进行中的任务）。" buttons {"取消", "退出并带代理重开", "仅激活窗口"} default button "仅激活窗口" cancel button "取消" with icon caution with title "Antigravity 代理启动"
        return button returned of choice
    end run'''
    result = subprocess.run(['/usr/bin/osascript', '-e', source],
                            capture_output=True, text=True)
    return result.stdout.strip() if result.returncode == 0 else '取消'


def ask_proxy_failure(message, has_custom):
    action_button = '修改/清除端口…' if has_custom else '指定本地端口…'
    source = '''on run args
        tell current application to activate
        set choice to display dialog (item 1 of args) buttons {(item 2 of args), "好"} default button "好" with icon caution with title "Antigravity 代理启动"
        return button returned of choice
    end run'''
    result = subprocess.run(['/usr/bin/osascript', '-e', source, message, action_button],
                            capture_output=True, text=True)
    return result.stdout.strip() == action_button if result.returncode == 0 else False


def prompt_custom_proxy(initial):
    source = '''on run args
        tell current application to activate
        set promptText to "输入代理客户端的本机监听端口（如 7890、10808）或本机地址（如 socks5://127.0.0.1:10808）。" & return & "设置后无需开启 macOS 系统代理或 TUN，仅让 Antigravity 走该端口；留空保存则清除自定义设置："
        set answerRecord to display dialog promptText default answer (item 1 of args) buttons {"取消", "保存并重试"} default button "保存并重试" cancel button "取消" with icon note with title "Antigravity 代理启动"
        return text returned of answerRecord
    end run'''
    result = subprocess.run(['/usr/bin/osascript', '-e', source, initial],
                            capture_output=True, text=True)
    return result.stdout.strip() if result.returncode == 0 else None


def processes():
    result = subprocess.run(['/bin/ps', '-axo', 'pid=,comm='],
                            capture_output=True, text=True, timeout=5, check=True)
    rows = []
    for line in result.stdout.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            rows.append((int(parts[0]), parts[1]))
    return rows


def pids(include_backend=False):
    targets = {str(EXEC)}
    if include_backend:
        targets.add(str(BACKEND))
    return [pid for pid, command in processes() if command in targets]


def shipit_active():
    return any(Path(command).name == 'ShipIt' and
               ('Antigravity.app/' in command or 'com.google.antigravity' in command)
               for _, command in processes())


def stop_existing():
    for pid in pids():
        if pid in pids():
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
    deadline = time.monotonic() + 25
    while pids(include_backend=True):
        if time.monotonic() >= deadline:
            raise RuntimeError('Antigravity 未在等待时间内完全退出（可能有未保存内容或进行中的任务）。请先手动按 Command-Q 完全退出后再试。')
        time.sleep(0.4)
    if shipit_active():
        raise RuntimeError('Antigravity 退出后触发了官方后台更新，请等更新完成后再双击本启动器。')


def process_birth(pid):
    env = dict(os.environ, LC_ALL='C')
    result = subprocess.run(['/bin/ps', '-p', str(pid), '-o', 'lstart='],
                            capture_output=True, text=True, timeout=5, env=env)
    return result.stdout.strip() if result.returncode == 0 else ''


def known_session(pid):
    path = ROOT / 'launch-session.json'
    try:
        if path.is_symlink():
            return False
        session = json.loads(path.read_text())
        return (isinstance(session, dict) and session.get('pid') == pid and
                bool(session.get('birth')) and session['birth'] == process_birth(pid))
    except (OSError, ValueError):
        return False


def parse_custom_proxy(raw):
    value = raw.strip()
    if not value:
        return []
    if re.fullmatch(r'\d{1,5}', value):
        port = int(value)
        if 0 < port < 65536:
            return [('http', '127.0.0.1', port), ('socks5h', '127.0.0.1', port)]
    match = re.fullmatch(r'(?:(https?|socks5h?|socks)://)?(127\.0\.0\.1|localhost|\[::1\]|::1):(\d{1,5})/?',
                         value, re.I)
    if match:
        scheme, host, port_text = (match[1] or '').lower(), match[2].lower(), int(match[3])
        if 0 < port_text < 65536 and (scheme or host != '::1'):
            address = '[::1]' if host in ('[::1]', '::1') else '127.0.0.1'
            if not scheme:
                return [('http', address, port_text), ('socks5h', address, port_text)]
            protocol = 'http' if scheme in ('http', 'https') else 'socks5h'
            return [(protocol, address, port_text)]
    raise ValueError('只支持无需认证的本机回环代理端口（如 7890、10808 或 socks5://127.0.0.1:10808），不支持局域网或远程地址。')


def load_custom_proxy(root):
    path = Path(root) / 'proxy.txt'
    if path.is_symlink():
        raise RuntimeError('辅助工具的代理配置文件异常，请联系维护人员检查。')
    if not path.exists():
        return '', []
    raw = path.read_text(encoding='utf-8').strip()
    if not raw:
        return '', []
    return raw, parse_custom_proxy(raw)


def save_custom_proxy(root, raw):
    root = Path(root)
    path = root / 'proxy.txt'
    if path.is_symlink():
        raise RuntimeError('辅助工具的代理配置文件异常，请联系维护人员检查。')
    value = raw.strip()
    if not value:
        if path.exists():
            path.unlink()
        return
    parse_custom_proxy(value)
    temp = root / ('.proxy-' + str(os.getpid()))
    fd = os.open(str(temp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as out:
            out.write(value + '\n')
            out.flush()
            os.fsync(out.fileno())
        os.replace(str(temp), str(path))
    finally:
        if temp.exists():
            temp.unlink()


def candidates(snapshot, custom=()):
    """Preserve custom and enabled local endpoints; a mixed port may offer both protocols."""
    values = list(custom)
    for prefix, protocol in [('HTTP', 'http'), ('HTTPS', 'http'), ('SOCKS', 'socks5h')]:
        enabled = re.search(r'^\s*' + prefix + r'Enable\s*:\s*1\s*$', snapshot, re.M)
        host = re.search(r'^\s*' + prefix + r'Proxy\s*:\s*(\S+)\s*$', snapshot, re.M)
        port = re.search(r'^\s*' + prefix + r'Port\s*:\s*(\d+)\s*$', snapshot, re.M)
        if enabled and host and port and host[1] in ('127.0.0.1', 'localhost', '::1'):
            number = int(port[1])
            if 0 < number < 65536:
                address = '[::1]' if host[1] == '::1' else '127.0.0.1'
                values.append((protocol, address, number))
    for port in COMMON_PORTS:
        values.extend([('http', '127.0.0.1', port), ('socks5h', '127.0.0.1', port)])
    return list(dict.fromkeys(values))


def probe_proxy(snapshot, run=subprocess.run, custom=()):
    responded = []
    probes = {}
    for protocol, host, port in candidates(snapshot, custom):
        endpoint = (host, port)
        if endpoint not in probes:
            address = host.strip('[]')
            try:
                probes[endpoint] = run(['/usr/bin/nc', '-z', '-G', '1', address, str(port)],
                                       capture_output=True, timeout=2).returncode == 0
            except subprocess.TimeoutExpired:
                probes[endpoint] = False
            if probes[endpoint]:
                responded.append('{}:{}'.format(host, port))
        if not probes[endpoint]:
            continue
        # Go accepts socks5; curl's socks5h is used to test proxy-side DNS.
        proxy = '{}://{}:{}'.format(protocol, host, port)
        try:
            result = run(['/usr/bin/curl', '-q', '--silent', '--show-error', '--output', '/dev/null',
                          '--noproxy', '', '--proxy', proxy, '--connect-timeout', '5',
                          '--max-time', '12', '--write-out', '%{http_code}',
                          'https://www.google.com/generate_204'],
                         capture_output=True, text=True, timeout=14)
            if result.returncode == 0 and result.stdout.strip() == '204':
                return proxy.replace('socks5h://', 'socks5://'), responded
        except subprocess.TimeoutExpired:
            pass
    return None, responded


def find_proxy(snapshot, run=subprocess.run):
    proxy, responded = probe_proxy(snapshot, run)
    return proxy, bool(responded)


def resolve_proxy(root):
    while True:
        try:
            custom_raw, custom_entries = load_custom_proxy(root)
        except ValueError:
            custom_raw, custom_entries = (Path(root) / 'proxy.txt').read_text(encoding='utf-8').strip(), []
        snapshot = subprocess.run(['/usr/sbin/scutil', '--proxy'], capture_output=True,
                                  text=True, timeout=5, check=True).stdout
        proxy, responded = probe_proxy(snapshot, custom=custom_entries)
        if proxy is not None:
            return proxy
        prefix = '当前已设置自定义端口（{}）。\n\n'.format(custom_raw) if custom_raw else ''
        if responded:
            shown = '、'.join(responded[:4])
            message = (prefix + '本地端口 ' + shown + ' 有响应，但 Google 连接预检在等待上限内未成功，或没有返回预期结果；'
                       '这不代表所有 Google 服务都不可用。\n\n请确认代理客户端已连接可用节点后重试；若该端口不是你的代理端口，可点下方按钮指定。')
        else:
            message = (prefix + '没有探测到可用的本机代理端口。\n\n请先打开代理客户端并连接节点：可开启「系统代理」（规则模式即可），'
                       '或点下方按钮直接指定代理客户端的本地监听端口（无需开启系统代理或 TUN）。')
        if not ask_proxy_failure(message, bool(custom_raw)):
            log('failed: ' + message.replace('\n', ' '))
            raise HandledExit()
        while True:
            entered = prompt_custom_proxy(custom_raw)
            if entered is None:
                log('cancelled custom proxy prompt')
                raise HandledExit()
            try:
                save_custom_proxy(root, entered)
                log('updated custom proxy setting' if entered.strip() else 'cleared custom proxy setting')
                break
            except ValueError as exc:
                alert(str(exc))


def check_pending_journal(root):
    journal = root / 'transaction.json'
    if journal.exists():
        phase = json.loads(journal.read_text()).get('phase')
        if phase != 'installed':
            raise RuntimeError('上次更新尚未完成。请先双击原来的「agy update」恢复，再打开 Antigravity。')


def main():
    global ROOT
    try:
        ROOT = prepare_state_root(Path.home())
        fd = os.open(str(ROOT / 'operation.lock'), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError('正在检查或安装更新，请等更新窗口结束后再打开。')
            check_pending_journal(ROOT)
            existing = pids()
            restarted = False
            proxy = None
            if existing:
                if all(known_session(pid) for pid in existing):
                    action = '仅激活窗口'
                else:
                    action = ask_relaunch()
                if action == '取消':
                    return 0
                if action == '仅激活窗口':
                    result = subprocess.run(['/usr/bin/open', '-a', str(APP)], capture_output=True, timeout=10)
                    if result.returncode:
                        raise RuntimeError('Antigravity 已在运行，但窗口没有激活。请从 Dock 打开；若一直未响应，请先正常退出再试。')
                    log('activated existing instance')
                    return 0
                if not EXEC.is_file() or not os.access(EXEC, os.X_OK):
                    raise RuntimeError('没有找到可运行的 Antigravity。请先双击「agy update」检查是否需要恢复。')
                if shipit_active():
                    raise RuntimeError('官方更新器正在运行，请等它完成后再试。')
                # Verify a working proxy before closing the user's open window.
                proxy = resolve_proxy(ROOT)
                stop_existing()
                check_pending_journal(ROOT)
                restarted = True
            if not EXEC.is_file() or not os.access(EXEC, os.X_OK):
                raise RuntimeError('没有找到可运行的 Antigravity。请先双击「agy update」检查是否需要恢复。')
            if proxy is None:
                proxy = resolve_proxy(ROOT)
            env = os.environ.copy()
            for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy'):
                env[name] = proxy
            bypass = 'localhost,127.0.0.1,::1,*.local,192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,100.64.0.0/10'
            env['NO_PROXY'] = env['no_proxy'] = bypass
            write_json(ROOT / 'launch-session.json', dict(pid=os.getpid(), birth=process_birth(os.getpid())))
            log(('restarted with proxy ' if restarted else 'proxy precheck passed; using ') + proxy)
            # Python-created descriptors are close-on-exec: no launcher or lock stays resident.
            os.execve(str(EXEC), [str(EXEC)] + sys.argv[1:], env)
    except HandledExit:
        return 1
    except Exception as exc:
        log('failed: ' + (str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__))
        message = str(exc) if isinstance(exc, RuntimeError) else '启动没有完成，请稍后重试。若再次失败，请联系维护人员查看辅助工具日志。'
        alert(message)
        return 1


if __name__ == '__main__':
    sys.exit(main())

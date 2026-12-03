"""Windows ProxyBridgeSvc Named Pipe IPC client (protocol v6, unprivileged, in-memory only).

Implements the official binary wire protocol defined in ProxyBridge's
`Windows/src/service/pb_proto.h` and `Windows/gui/api/pb_ipc.h`:
  - Control pipe: `\\\\.\\pipe\\ProxyBridgeCtl` (request/response, message mode)
  - Event pipe:   `\\\\.\\pipe\\ProxyBridgeEvt` (service -> client events, message mode)
  - Anti-squatting guard: verifies `GetNamedPipeServerProcessId` matches SCM's
    `ProxyBridgeSvc` PID before transmitting any proxy endpoint or credentials.
  - Zero disk writes: proxy address and optional auth stay purely in memory.
  - Automatic teardown: closing the pipe causes `ProxyBridgeSvc` to stop capture
    and unload `ProxyBridgeCore.dll` cleanly, even if our client crashes.
"""

import collections
import ctypes
from ctypes import wintypes
import os
import struct
import threading
import time
from typing import Any, Callable, Deque, List, Optional, Tuple

from common.proxy_discovery import ProxyEndpoint
from guard.core import GuardError, sanitize_line


PB_SERVICE_NAME = 'ProxyBridgeSvc'
PB_PIPE_CTL = r'\\.\pipe\ProxyBridgeCtl'
PB_PIPE_EVT = r'\\.\pipe\ProxyBridgeEvt'
PB_PROTO_VERSION = 6
PB_MSG_MAX = 64 * 1024
PB_STR_MAX = 32 * 1024
PB_NULL_STR = 0xFFFFFFFF

# Protocol opcodes (exact match with pb_proto.h)
PBOP_HELLO = 1
PBOP_ADD_PROXY = 2
PBOP_EDIT_PROXY = 3
PBOP_DELETE_PROXY = 4
PBOP_TEST_PROXY_START = 5
PBOP_ADD_RULE = 6
PBOP_ENABLE_RULE = 7
PBOP_DISABLE_RULE = 8
PBOP_DELETE_RULE = 9
PBOP_EDIT_RULE = 10
PBOP_MOVE_RULE = 11
PBOP_GET_RULE_POS = 12
PBOP_SET_TRAFFIC_LOG = 13
PBOP_CLEAR_CONN_LOGS = 14
PBOP_START = 15
PBOP_STOP = 16
PBOP_SET_ENABLED = 17
PBOP_SET_LOG_ALL = 18
PBOP_GET_FLOWS = 19

# Engine enums (exact match with pb_api.h)
PB_PROXY_HTTP = 0
PB_PROXY_SOCKS5 = 1
PB_ACTION_PROXY = 0
PB_ACTION_DIRECT = 1
PB_ACTION_BLOCK = 2
PB_PROTO_TCP = 0
PB_PROTO_UDP = 1
PB_PROTO_BOTH = 2

# Event opcodes
PBEVT_LOG = 1
PBEVT_CONN = 2
PBEVT_TEST_LINE = 3
PBEVT_TEST_DONE = 4

# Win32 constants
_GENERIC_READ = 0x80000000
_GENERIC_WRITE = 0x40000000
_OPEN_EXISTING = 3
_SECURITY_SQOS_PRESENT = 0x00100000
_SECURITY_IDENTIFICATION = 0x00010000
_PIPE_READMODE_MESSAGE = 0x00000002
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

_ERROR_FILE_NOT_FOUND = 2
_ERROR_ACCESS_DENIED = 5
_ERROR_SERVICE_ALREADY_RUNNING = 1056
_ERROR_SERVICE_DOES_NOT_EXIST = 1060
_ERROR_PIPE_BUSY = 231
_ERROR_NO_DATA = 232
_ERROR_PIPE_NOT_CONNECTED = 233

_SC_MANAGER_CONNECT = 0x0001
_SERVICE_QUERY_STATUS = 0x0004
_SERVICE_START = 0x0010
_SC_STATUS_PROCESS_INFO = 0

_SERVICE_STOPPED = 1
_SERVICE_START_PENDING = 2
_SERVICE_STOP_PENDING = 3
_SERVICE_RUNNING = 4


class ProxyBridgeIPCError(GuardError):
    """Raised when ProxyBridgeSvc IPC fails with a structured reason code."""

    def __init__(self, code: str, message: str = '') -> None:
        self.code = code
        super().__init__(f'{code}: {message}' if message else code)


# ── Binary wire encoders / decoders (platform-independent, fully unit-testable) ──

def encode_u32(value: int) -> bytes:
    if value < 0 or value > 0xFFFFFFFF:
        raise ValueError(f'uint32 out of range: {value}')
    return struct.pack('<I', value)


def encode_pb_str(value: Optional[str]) -> bytes:
    if value is None:
        return struct.pack('<I', PB_NULL_STR)
    raw = value.encode('utf-8')
    if len(raw) > PB_STR_MAX:
        raise ValueError(f'IPC string exceeds PB_STR_MAX ({len(raw)} > {PB_STR_MAX})')
    return struct.pack('<I', len(raw)) + raw


def encode_hello() -> bytes:
    return encode_u32(PBOP_HELLO)


def encode_add_proxy(
    endpoint: ProxyEndpoint,
    send_domain_to_proxy: bool = True,
) -> bytes:
    proxy_type = PB_PROXY_SOCKS5 if endpoint.scheme == 'socks5' else PB_PROXY_HTTP
    user = endpoint.username
    password = '' if (endpoint.username is not None and endpoint.password is None) else endpoint.password
    return b''.join(
        (
            encode_u32(PBOP_ADD_PROXY),
            encode_u32(proxy_type),
            encode_pb_str(endpoint.host),
            encode_u32(endpoint.port),
            encode_pb_str(user),
            encode_pb_str(password),
            encode_u32(1 if send_domain_to_proxy else 0),
        )
    )


def encode_add_rule(
    process_names: str,
    proxy_config_id: int,
    protocol: str,
    target_hosts: str = '*',
    target_ports: str = '*',
    target_domains: str = '*',
    action: int = PB_ACTION_PROXY,
    localhost_via_proxy: bool = False,
) -> bytes:
    proto_upper = protocol.strip().upper()
    if proto_upper == 'UDP':
        proto_val = PB_PROTO_UDP
    elif proto_upper == 'BOTH':
        proto_val = PB_PROTO_BOTH
    else:
        proto_val = PB_PROTO_TCP
    return b''.join(
        (
            encode_u32(PBOP_ADD_RULE),
            encode_pb_str(process_names),
            encode_pb_str(target_hosts),
            encode_pb_str(target_ports),
            encode_pb_str(target_domains),
            encode_u32(proto_val),
            encode_u32(action),
            encode_u32(proxy_config_id),
            encode_u32(1 if localhost_via_proxy else 0),
        )
    )


def encode_set_traffic_log(enabled: bool) -> bytes:
    return encode_u32(PBOP_SET_TRAFFIC_LOG) + encode_u32(1 if enabled else 0)


def encode_set_enabled(enabled: bool) -> bytes:
    return encode_u32(PBOP_SET_ENABLED) + encode_u32(1 if enabled else 0)


def encode_start() -> bytes:
    return encode_u32(PBOP_START)


def encode_stop() -> bytes:
    return encode_u32(PBOP_STOP)


def decode_u32_response(data: bytes) -> int:
    if len(data) < 4:
        raise ProxyBridgeIPCError('malformed_response', f'expected >=4 bytes, got {len(data)}')
    return struct.unpack_from('<I', data, 0)[0]


def decode_event_message(data: bytes) -> Tuple[int, List[Any]]:
    """Decode one `PB_PIPE_EVT` message into `(event_type, fields)`."""
    if len(data) < 4:
        return 0, []
    pos = 0

    def read_u32() -> Optional[int]:
        nonlocal pos
        if pos + 4 > len(data):
            return None
        val = struct.unpack_from('<I', data, pos)[0]
        pos += 4
        return val

    def read_str() -> Optional[str]:
        nonlocal pos
        n = read_u32()
        if n is None:
            return None
        if n == PB_NULL_STR:
            return ''
        if n > PB_STR_MAX or pos + n > len(data):
            return None
        raw = data[pos : pos + n]
        pos += n
        return raw.decode('utf-8', errors='replace')

    evt_type = read_u32()
    if evt_type == PBEVT_LOG:
        msg = read_str()
        return PBEVT_LOG, [msg] if msg is not None else []
    if evt_type == PBEVT_CONN:
        proc = read_str()
        pid = read_u32()
        ip = read_str()
        port = read_u32()
        info = read_str()
        if None in (proc, pid, ip, port, info):
            return PBEVT_CONN, []
        return PBEVT_CONN, [proc, pid, ip, port, info]
    if evt_type == PBEVT_TEST_LINE:
        line = read_str()
        return PBEVT_TEST_LINE, [line] if line is not None else []
    if evt_type == PBEVT_TEST_DONE:
        rc = read_u32()
        return PBEVT_TEST_DONE, [rc] if rc is not None else []
    return int(evt_type or 0), []


# ── Win32 SCM & Named Pipe Transport ──

class _SERVICE_STATUS_PROCESS(ctypes.Structure):
    _fields_ = [
        ('dwServiceType', wintypes.DWORD),
        ('dwCurrentState', wintypes.DWORD),
        ('dwControlsAccepted', wintypes.DWORD),
        ('dwWin32ExitCode', wintypes.DWORD),
        ('dwServiceSpecificExitCode', wintypes.DWORD),
        ('dwCheckPoint', wintypes.DWORD),
        ('dwWaitHint', wintypes.DWORD),
        ('dwProcessId', wintypes.DWORD),
        ('dwServiceFlags', wintypes.DWORD),
    ]


def _win32_apis():
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)

    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE

    kernel32.SetNamedPipeHandleState.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.SetNamedPipeHandleState.restype = wintypes.BOOL

    kernel32.GetNamedPipeServerProcessId.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.ULONG),
    ]
    kernel32.GetNamedPipeServerProcessId.restype = wintypes.BOOL

    kernel32.WriteFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    kernel32.WriteFile.restype = wintypes.BOOL

    kernel32.ReadFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    kernel32.ReadFile.restype = wintypes.BOOL

    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    kernel32.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    kernel32.CancelIoEx.restype = wintypes.BOOL

    advapi32.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    advapi32.OpenSCManagerW.restype = wintypes.HANDLE

    advapi32.OpenServiceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD]
    advapi32.OpenServiceW.restype = wintypes.HANDLE

    advapi32.QueryServiceStatusEx.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.QueryServiceStatusEx.restype = wintypes.BOOL

    advapi32.StartServiceW.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p]
    advapi32.StartServiceW.restype = wintypes.BOOL

    advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
    advapi32.CloseServiceHandle.restype = wintypes.BOOL

    return kernel32, advapi32


def query_proxybridge_service(service_name: str = PB_SERVICE_NAME) -> Tuple[str, int]:
    """Return `(state, pid)` for `ProxyBridgeSvc` via SCM without needing admin rights."""
    if os.name != 'nt':
        return 'unknown', 0
    _, advapi32 = _win32_apis()
    scm = advapi32.OpenSCManagerW(None, None, _SC_MANAGER_CONNECT)
    if not scm:
        return 'unknown', 0
    try:
        svc = advapi32.OpenServiceW(scm, service_name, _SERVICE_QUERY_STATUS)
        if not svc:
            err = ctypes.get_last_error()
            return ('missing', 0) if err == _ERROR_SERVICE_DOES_NOT_EXIST else ('unknown', 0)
        try:
            ssp = _SERVICE_STATUS_PROCESS()
            needed = wintypes.DWORD(0)
            ok = advapi32.QueryServiceStatusEx(
                svc,
                _SC_STATUS_PROCESS_INFO,
                ctypes.byref(ssp),
                ctypes.sizeof(ssp),
                ctypes.byref(needed),
            )
            if not ok:
                return 'unknown', 0
            state_map = {
                _SERVICE_STOPPED: 'stopped',
                _SERVICE_START_PENDING: 'start_pending',
                _SERVICE_STOP_PENDING: 'stop_pending',
                _SERVICE_RUNNING: 'running',
            }
            return state_map.get(int(ssp.dwCurrentState), f'state_{int(ssp.dwCurrentState)}'), int(ssp.dwProcessId)
        finally:
            advapi32.CloseServiceHandle(svc)
    finally:
        advapi32.CloseServiceHandle(scm)


def try_start_proxybridge_service(
    service_name: str = PB_SERVICE_NAME,
    wait_seconds: float = 5.0,
) -> bool:
    """Ask SCM to start `ProxyBridgeSvc` (allowed for interactive users by official installer ACL)."""
    if os.name != 'nt':
        return False
    _, advapi32 = _win32_apis()
    scm = advapi32.OpenSCManagerW(None, None, _SC_MANAGER_CONNECT)
    if not scm:
        return False
    try:
        svc = advapi32.OpenServiceW(scm, service_name, _SERVICE_START | _SERVICE_QUERY_STATUS)
        if not svc:
            return False
        try:
            started = advapi32.StartServiceW(svc, 0, None)
            if not started and ctypes.get_last_error() != _ERROR_SERVICE_ALREADY_RUNNING:
                return False
            deadline = time.monotonic() + max(0.5, wait_seconds)
            ssp = _SERVICE_STATUS_PROCESS()
            needed = wintypes.DWORD(0)
            while time.monotonic() < deadline:
                if advapi32.QueryServiceStatusEx(
                    svc,
                    _SC_STATUS_PROCESS_INFO,
                    ctypes.byref(ssp),
                    ctypes.sizeof(ssp),
                    ctypes.byref(needed),
                ):
                    if int(ssp.dwCurrentState) == _SERVICE_RUNNING and int(ssp.dwProcessId) > 0:
                        return True
                time.sleep(0.1)
            return False
        finally:
            advapi32.CloseServiceHandle(svc)
    finally:
        advapi32.CloseServiceHandle(scm)


class Win32PipeTransport:
    """Low-level Win32 message-mode Named Pipe transport with strict server-PID validation."""

    def __init__(
        self,
        service_name: str = PB_SERVICE_NAME,
        service_querier: Optional[Callable[[str], Tuple[str, int]]] = None,
        service_starter: Optional[Callable[[str], bool]] = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.service_name = service_name
        self._service_querier = (
            query_proxybridge_service if service_querier is None else service_querier
        )
        self._service_starter = (
            try_start_proxybridge_service if service_starter is None else service_starter
        )
        self._sleep = sleep_fn
        self._kernel32: Any = None
        self._ctl_handle: Optional[int] = None
        self._evt_handle: Optional[int] = None

    def _ensure_apis(self) -> Any:
        if os.name != 'nt':
            raise ProxyBridgeIPCError('unsupported_os', 'Windows Named Pipe transport requires Windows')
        if self._kernel32 is None:
            self._kernel32, _ = _win32_apis()
        return self._kernel32

    def _verify_server_pid(self, handle: int) -> bool:
        k32 = self._ensure_apis()
        pipe_pid = wintypes.ULONG(0)
        if not k32.GetNamedPipeServerProcessId(handle, ctypes.byref(pipe_pid)):
            return False
        if int(pipe_pid.value) <= 0:
            return False
        state, svc_pid = self._service_querier(self.service_name)
        return state == 'running' and svc_pid > 0 and int(pipe_pid.value) == svc_pid

    def _open_verified_pipe(self, pipe_name: str, access: int, max_attempts: int = 40) -> int:
        k32 = self._ensure_apis()
        last_err = 0
        for _ in range(max(1, max_attempts)):
            handle = k32.CreateFileW(
                pipe_name,
                access,
                0,
                None,
                _OPEN_EXISTING,
                _SECURITY_SQOS_PRESENT | _SECURITY_IDENTIFICATION,
                None,
            )
            if handle is not None and handle != _INVALID_HANDLE_VALUE:
                if not self._verify_server_pid(handle):
                    k32.CloseHandle(handle)
                    raise ProxyBridgeIPCError(
                        'pipe_server_mismatch',
                        'Named pipe server PID does not match ProxyBridgeSvc; refusing to transmit proxy config',
                    )
                mode = wintypes.DWORD(_PIPE_READMODE_MESSAGE)
                k32.SetNamedPipeHandleState(handle, ctypes.byref(mode), None, None)
                return int(handle)
            last_err = ctypes.get_last_error()
            if last_err == _ERROR_PIPE_BUSY:
                self._sleep(0.1)
                continue
            if last_err in (_ERROR_FILE_NOT_FOUND, _ERROR_PIPE_NOT_CONNECTED, _ERROR_NO_DATA):
                svc_state, _ = self._service_querier(self.service_name)
                if svc_state in ('running', 'start_pending', 'stop_pending'):
                    # ProxyBridgeSvc is active/restarting or tearing down the previous session's
                    # WinDivert handle before calling MakePipe() again; wait briefly and retry.
                    self._sleep(0.1)
                    continue
            break

        if last_err == _ERROR_PIPE_BUSY:
            raise ProxyBridgeIPCError('service_busy', 'ProxyBridgeSvc is currently owned by another client')
        if last_err == _ERROR_ACCESS_DENIED:
            raise ProxyBridgeIPCError(
                'access_denied',
                'Current user is not permitted to access ProxyBridgeSvc pipes (re-run installer or re-login)',
            )
        raise ProxyBridgeIPCError('no_service', f'Cannot open {pipe_name} (win32 error {last_err})')

    def connect(self) -> None:
        self.close()
        try:
            ctl = self._open_verified_pipe(PB_PIPE_CTL, _GENERIC_READ | _GENERIC_WRITE)
        except ProxyBridgeIPCError as exc:
            if exc.code != 'no_service':
                raise
            if not self._service_starter(self.service_name):
                raise
            ctl = self._open_verified_pipe(PB_PIPE_CTL, _GENERIC_READ | _GENERIC_WRITE)

        try:
            evt = self._open_verified_pipe(PB_PIPE_EVT, _GENERIC_READ)
        except Exception:
            self._ensure_apis().CloseHandle(ctl)
            raise

        self._ctl_handle = ctl
        self._evt_handle = evt

    def exchange(self, payload: bytes) -> bytes:
        if self._ctl_handle is None:
            raise ProxyBridgeIPCError('not_connected', 'control pipe is closed')
        k32 = self._ensure_apis()
        written = wintypes.DWORD(0)
        in_buf = ctypes.create_string_buffer(payload, len(payload))
        if not k32.WriteFile(self._ctl_handle, in_buf, len(payload), ctypes.byref(written), None):
            err = ctypes.get_last_error()
            raise ProxyBridgeIPCError('pipe_write_failed', f'win32 error {err}')
        out_buf = ctypes.create_string_buffer(PB_MSG_MAX)
        read_n = wintypes.DWORD(0)
        if not k32.ReadFile(self._ctl_handle, out_buf, PB_MSG_MAX, ctypes.byref(read_n), None):
            err = ctypes.get_last_error()
            raise ProxyBridgeIPCError('pipe_read_failed', f'win32 error {err}')
        return bytes(out_buf.raw[: int(read_n.value)])

    def read_event(self) -> Optional[bytes]:
        handle = self._evt_handle
        if handle is None:
            return None
        k32 = self._ensure_apis()
        out_buf = ctypes.create_string_buffer(PB_MSG_MAX)
        read_n = wintypes.DWORD(0)
        ok = k32.ReadFile(handle, out_buf, PB_MSG_MAX, ctypes.byref(read_n), None)
        if not ok or int(read_n.value) == 0:
            return None
        return bytes(out_buf.raw[: int(read_n.value)])

    def close(self) -> None:
        if self._kernel32 is None:
            self._ctl_handle = None
            self._evt_handle = None
            return
        k32 = self._kernel32
        evt = self._evt_handle
        ctl = self._ctl_handle
        self._evt_handle = None
        self._ctl_handle = None
        if evt is not None:
            try:
                k32.CancelIoEx(evt, None)
            except OSError:
                pass
            try:
                k32.CloseHandle(evt)
            except OSError:
                pass
        if ctl is not None:
            try:
                k32.CloseHandle(ctl)
            except OSError:
                pass


class ProxyBridgeServiceClient:
    """High-level controller driving ProxyBridgeSvc over Named Pipes for Antigravity & Gemini."""

    def __init__(
        self,
        process_names: str,
        transport_factory: Optional[Callable[[], Any]] = None,
        send_domain_to_proxy: bool = True,
    ) -> None:
        self.process_names = process_names
        self._transport_factory = (
            (lambda: Win32PipeTransport(PB_SERVICE_NAME))
            if transport_factory is None
            else transport_factory
        )
        self.send_domain_to_proxy = bool(send_domain_to_proxy)
        self._lock = threading.Lock()
        self._transport: Optional[Any] = None
        self._endpoint: Optional[ProxyEndpoint] = None
        self._connected = False
        self._started_at: float = 0.0
        self._proxy_id: int = 0
        self._rule_id: int = 0
        self._reader: Optional[threading.Thread] = None
        self._log_tail: Deque[str] = collections.deque(maxlen=25)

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
    def log_tail(self) -> List[str]:
        return list(self._log_tail)

    def is_running(self) -> bool:
        with self._lock:
            return self._connected and self._transport is not None

    def _drain_events(self, transport: Any) -> None:
        try:
            while True:
                raw = transport.read_event()
                if raw is None:
                    break
                evt_type, fields = decode_event_message(raw)
                if evt_type == PBEVT_LOG and fields and fields[0]:
                    self._log_tail.append(sanitize_line(str(fields[0])))
        except Exception:
            pass
        finally:
            with self._lock:
                if self._transport is transport:
                    self._connected = False

    def _rpc_u32(self, transport: Any, request: bytes) -> int:
        response = transport.exchange(request)
        return decode_u32_response(response)

    def start(self, endpoint: ProxyEndpoint, process_names: Optional[str] = None) -> bool:
        """Connect to ProxyBridgeSvc, push in-memory proxy & rule, and start interception."""
        self.stop()
        rules_str = self.process_names if process_names is None else process_names
        transport = self._transport_factory()
        self._log_tail.clear()
        try:
            transport.connect()
            ver = self._rpc_u32(transport, encode_hello())
            if ver != PB_PROTO_VERSION:
                raise ProxyBridgeIPCError(
                    'protocol_version_mismatch',
                    f'expected protocol v{PB_PROTO_VERSION}, service returned v{ver}',
                )

            # Disable verbose connection event streaming for privacy & lower overhead
            self._rpc_u32(transport, encode_set_traffic_log(False))

            proxy_id = self._rpc_u32(
                transport,
                encode_add_proxy(endpoint, send_domain_to_proxy=self.send_domain_to_proxy),
            )
            if proxy_id == 0:
                raise ProxyBridgeIPCError('add_proxy_failed', 'ProxyBridgeSvc rejected proxy config')

            rule_id = self._rpc_u32(
                transport,
                encode_add_rule(
                    process_names=rules_str,
                    proxy_config_id=proxy_id,
                    protocol=endpoint.protocol_for_proxybridge(),
                    target_hosts='*',
                    target_ports='*',
                    target_domains='*',
                    action=PB_ACTION_PROXY,
                    localhost_via_proxy=False,
                ),
            )
            if rule_id == 0:
                raise ProxyBridgeIPCError('add_rule_failed', 'ProxyBridgeSvc rejected proxy rule')

            started = self._rpc_u32(transport, encode_start())
            if started == 0:
                raise ProxyBridgeIPCError(
                    'engine_start_failed',
                    'ProxyBridgeSvc failed to start WinDivert capture (check antivirus or conflicting WinDivert drivers)',
                )
        except Exception:
            try:
                transport.close()
            except Exception:
                pass
            raise

        with self._lock:
            self._transport = transport
            self._endpoint = endpoint
            self._proxy_id = proxy_id
            self._rule_id = rule_id
            self._connected = True
            self._started_at = time.monotonic()

        reader = threading.Thread(
            target=self._drain_events,
            args=(transport,),
            name='proxybridge-evt-drain',
            daemon=True,
        )
        self._reader = reader
        reader.start()
        return True

    def stop(self) -> None:
        """Stop ProxyBridge capture cleanly and release the ProxyBridgeSvc session."""
        with self._lock:
            transport = self._transport
            self._transport = None
            self._endpoint = None
            self._connected = False
            self._proxy_id = 0
            self._rule_id = 0
            reader = self._reader
            self._reader = None

        if transport is None:
            return
        try:
            transport.exchange(encode_stop())
        except Exception:
            pass
        try:
            transport.close()
        except Exception:
            pass
        if reader is not None and reader.is_alive():
            reader.join(timeout=1.0)

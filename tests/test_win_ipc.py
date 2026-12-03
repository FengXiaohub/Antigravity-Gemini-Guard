import queue
import struct
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from common import proxy_discovery as pd  # noqa: E402
from guard import win_ipc as ipc  # noqa: E402


class _MockPipeTransport:
    """In-memory mock of Win32PipeTransport verifying every RPC frame."""

    def __init__(
        self,
        proto_version=ipc.PB_PROTO_VERSION,
        connect_error=None,
        start_result=1,
        events=(),
    ):
        self.proto_version = proto_version
        self.connect_error = connect_error
        self.start_result = start_result
        self.connected = False
        self.closed = False
        self.requests = []
        self._events = queue.Queue()
        for evt in events:
            self._events.put(evt)

    def connect(self):
        if self.connect_error is not None:
            raise self.connect_error
        self.connected = True

    def exchange(self, payload: bytes) -> bytes:
        self.requests.append(payload)
        op = struct.unpack_from('<I', payload, 0)[0]
        if op == ipc.PBOP_HELLO:
            return struct.pack('<I', self.proto_version)
        if op == ipc.PBOP_ADD_PROXY:
            return struct.pack('<I', 11)
        if op == ipc.PBOP_ADD_RULE:
            return struct.pack('<I', 22)
        if op == ipc.PBOP_START:
            return struct.pack('<I', self.start_result)
        if op == ipc.PBOP_STOP:
            return struct.pack('<I', 1)
        return struct.pack('<I', 0)

    def read_event(self):
        item = self._events.get()
        return item

    def push_eof(self):
        self._events.put(None)

    def close(self):
        self.closed = True
        self.connected = False
        self._events.put(None)


def _unpack_str(buf: bytes, offset: int):
    length = struct.unpack_from('<I', buf, offset)[0]
    offset += 4
    if length == ipc.PB_NULL_STR:
        return None, offset
    raw = buf[offset : offset + length]
    return raw.decode('utf-8'), offset + length


class WindowsIPCTests(unittest.TestCase):
    def test_wire_encoding_matches_proxybridge_pb_proto_v6(self):
        ep_auth = pd.parse_proxy_spec('socks5://alice:s3cr3t@127.0.0.1:10808')
        raw = ipc.encode_add_proxy(ep_auth, send_domain_to_proxy=True)
        op, ptype = struct.unpack_from('<II', raw, 0)
        self.assertEqual(op, ipc.PBOP_ADD_PROXY)
        self.assertEqual(ptype, ipc.PB_PROXY_SOCKS5)
        host, off = _unpack_str(raw, 8)
        self.assertEqual(host, '127.0.0.1')
        port = struct.unpack_from('<I', raw, off)[0]
        self.assertEqual(port, 10808)
        user, off = _unpack_str(raw, off + 4)
        pw, off = _unpack_str(raw, off)
        send_dom = struct.unpack_from('<I', raw, off)[0]
        self.assertEqual((user, pw, send_dom), ('alice', 's3cr3t', 1))

        # No-auth HTTP proxy encodes NULL strings as 0xFFFFFFFF
        ep_plain = pd.parse_proxy_spec('http://127.0.0.1:7897')
        raw_plain = ipc.encode_add_proxy(ep_plain, send_domain_to_proxy=True)
        _, ptype2 = struct.unpack_from('<II', raw_plain, 0)
        self.assertEqual(ptype2, ipc.PB_PROXY_HTTP)
        _, off2 = _unpack_str(raw_plain, 8)
        user2, off2 = _unpack_str(raw_plain, off2 + 4)
        pw2, _ = _unpack_str(raw_plain, off2)
        self.assertIsNone(user2)
        self.assertIsNone(pw2)

        # Rule encoding enforces localhost_via_proxy=0 and UTF-8 Chinese path support
        rule_raw = ipc.encode_add_rule(
            process_names=r'Gemini.exe;*\用户\Antigravity\*',
            proxy_config_id=11,
            protocol='TCP',
            localhost_via_proxy=False,
        )
        op_r = struct.unpack_from('<I', rule_raw, 0)[0]
        self.assertEqual(op_r, ipc.PBOP_ADD_RULE)
        proc, off = _unpack_str(rule_raw, 4)
        hosts, off = _unpack_str(rule_raw, off)
        ports, off = _unpack_str(rule_raw, off)
        doms, off = _unpack_str(rule_raw, off)
        proto, action, cfg_id, localhost_flag = struct.unpack_from('<IIII', rule_raw, off)
        self.assertEqual(proc, r'Gemini.exe;*\用户\Antigravity\*')
        self.assertEqual((hosts, ports, doms), ('*', '*', '*'))
        self.assertEqual((proto, action, cfg_id, localhost_flag), (ipc.PB_PROTO_TCP, ipc.PB_ACTION_PROXY, 11, 0))

    def test_client_lifecycle_and_event_log_redaction(self):
        log_event = ipc.encode_u32(ipc.PBEVT_LOG) + ipc.encode_pb_str(
            'upstream error socks5://bob:TopSecret99@127.0.0.1:10808 failed'
        )
        transport = _MockPipeTransport(events=[log_event])
        client = ipc.ProxyBridgeServiceClient(
            process_names='Gemini.exe;Antigravity.exe',
            transport_factory=lambda: transport,
        )
        ep = pd.parse_proxy_spec('socks5://bob:TopSecret99@127.0.0.1:10808')
        self.assertTrue(client.start(ep))
        self.assertTrue(client.is_running())

        # Wait briefly for event reader thread to process the log event
        deadline = time.monotonic() + 2.0
        while not client.log_tail and time.monotonic() < deadline:
            time.sleep(0.02)

        self.assertEqual(len(client.log_tail), 1)
        self.assertNotIn('TopSecret99', client.log_tail[0])
        self.assertNotIn('bob', client.log_tail[0])
        self.assertIn('socks5://***@127.0.0.1:10808', client.log_tail[0])

        # Verify sequence of opcodes sent: HELLO -> SET_TRAFFIC_LOG -> ADD_PROXY -> ADD_RULE -> START
        ops = [struct.unpack_from('<I', req, 0)[0] for req in transport.requests]
        self.assertEqual(
            ops,
            [
                ipc.PBOP_HELLO,
                ipc.PBOP_SET_TRAFFIC_LOG,
                ipc.PBOP_ADD_PROXY,
                ipc.PBOP_ADD_RULE,
                ipc.PBOP_START,
            ],
        )

        # Clean stop sends PBOP_STOP and closes pipe
        client.stop()
        self.assertFalse(client.is_running())
        self.assertTrue(transport.closed)
        self.assertEqual(struct.unpack_from('<I', transport.requests[-1], 0)[0], ipc.PBOP_STOP)

    def test_protocol_version_mismatch_aborts_before_sending_credentials(self):
        transport = _MockPipeTransport(proto_version=99)
        client = ipc.ProxyBridgeServiceClient(
            process_names='Gemini.exe',
            transport_factory=lambda: transport,
        )
        ep = pd.parse_proxy_spec('http://alice:NeverSendMe@127.0.0.1:7897')
        with self.assertRaises(ipc.ProxyBridgeIPCError) as ctx:
            client.start(ep)
        self.assertEqual(ctx.exception.code, 'protocol_version_mismatch')
        self.assertTrue(transport.closed)
        # Only PBOP_HELLO was ever transmitted; credentials were never sent!
        self.assertEqual(len(transport.requests), 1)
        self.assertEqual(struct.unpack_from('<I', transport.requests[0], 0)[0], ipc.PBOP_HELLO)
        for req in transport.requests:
            self.assertNotIn(b'NeverSendMe', req)

    def test_pipe_squatting_error_prevents_transmission(self):
        transport = _MockPipeTransport(
            connect_error=ipc.ProxyBridgeIPCError('pipe_server_mismatch', 'rogue server')
        )
        client = ipc.ProxyBridgeServiceClient(
            process_names='Gemini.exe',
            transport_factory=lambda: transport,
        )
        ep = pd.parse_proxy_spec('http://user:SecretPass@127.0.0.1:7897')
        with self.assertRaises(ipc.ProxyBridgeIPCError) as ctx:
            client.start(ep)
        self.assertEqual(ctx.exception.code, 'pipe_server_mismatch')
        self.assertEqual(transport.requests, [])

    def test_event_pipe_eof_marks_session_disconnected(self):
        transport = _MockPipeTransport()
        client = ipc.ProxyBridgeServiceClient(
            process_names='Gemini.exe',
            transport_factory=lambda: transport,
        )
        client.start(pd.parse_proxy_spec('7897'))
        self.assertTrue(client.is_running())
        transport.push_eof()
        deadline = time.monotonic() + 2.0
        while client.is_running() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertFalse(client.is_running())
        client.stop()

    def test_win32_pipe_transport_retries_transient_not_found_when_service_running(self):
        class _FakeKernel32:
            def __init__(self, outcomes, server_pid=4242):
                self.outcomes = list(outcomes)
                self.server_pid = server_pid
                self.last_error = 0
                self.closed = []

            def CreateFileW(self, pipe_name, *_args):
                handle, err = self.outcomes.pop(0)
                self.last_error = err
                return handle

            def GetNamedPipeServerProcessId(self, _handle, pid_ptr):
                pid_ptr._obj.value = self.server_pid
                return 1

            def SetNamedPipeHandleState(self, *_args):
                return 1

            def CancelIoEx(self, *_args):
                return 1

            def CloseHandle(self, handle):
                self.closed.append(handle)
                return 1

        # CTL pipe hits ERROR_FILE_NOT_FOUND(2) and ERROR_PIPE_NOT_CONNECTED(233) while
        # ProxyBridgeSvc tears down WinDivert and recreates pipes, then succeeds; EVT hits 2 once.
        fake_k32 = _FakeKernel32(
            outcomes=[
                (ipc._INVALID_HANDLE_VALUE, 2),
                (ipc._INVALID_HANDLE_VALUE, 233),
                (101, 0),
                (ipc._INVALID_HANDLE_VALUE, 2),
                (102, 0),
            ],
            server_pid=4242,
        )
        sleeps = []
        transport = ipc.Win32PipeTransport(
            service_querier=lambda _name: ('running', 4242),
            service_starter=lambda _name: False,
            sleep_fn=lambda s: sleeps.append(s),
        )
        transport._kernel32 = fake_k32
        with patch.object(ipc.os, 'name', 'nt'), patch.object(
            ipc.ctypes, 'get_last_error', side_effect=lambda: fake_k32.last_error, create=True
        ):
            transport.connect()
            self.assertEqual((transport._ctl_handle, transport._evt_handle), (101, 102))
            self.assertEqual(len(sleeps), 3)
            transport.close()
            self.assertEqual(fake_k32.closed, [102, 101])

    def test_win32_pipe_transport_fails_fast_when_service_missing_and_blocks_pid_mismatch(self):
        class _FakeKernel32:
            def __init__(self, handle, err, server_pid=9999):
                self.handle = handle
                self.err = err
                self.server_pid = server_pid
                self.calls = 0
                self.closed = []

            def CreateFileW(self, *_args):
                self.calls += 1
                return self.handle

            def GetNamedPipeServerProcessId(self, _handle, pid_ptr):
                pid_ptr._obj.value = self.server_pid
                return 1

            def SetNamedPipeHandleState(self, *_args):
                return 1

            def CancelIoEx(self, *_args):
                return 1

            def CloseHandle(self, handle):
                self.closed.append(handle)
                return 1

        # 1. Service missing -> does not spin 40 times on ERROR_FILE_NOT_FOUND(2)
        k32_missing = _FakeKernel32(ipc._INVALID_HANDLE_VALUE, 2)
        t_missing = ipc.Win32PipeTransport(
            service_querier=lambda _name: ('missing', 0),
            service_starter=lambda _name: False,
            sleep_fn=lambda _s: None,
        )
        with patch.object(t_missing, '_ensure_apis', return_value=k32_missing), patch.object(
            ipc.ctypes, 'get_last_error', return_value=2, create=True
        ):
            with self.assertRaises(ipc.ProxyBridgeIPCError) as ctx:
                t_missing.connect()
            self.assertEqual(ctx.exception.code, 'no_service')
            self.assertEqual(k32_missing.calls, 1)

        # 2. Rogue process squatting pipe (PID 9999 != service PID 4242) -> rejected & closed
        k32_rogue = _FakeKernel32(501, 0, server_pid=9999)
        t_rogue = ipc.Win32PipeTransport(
            service_querier=lambda _name: ('running', 4242),
            service_starter=lambda _name: False,
            sleep_fn=lambda _s: None,
        )
        with patch.object(t_rogue, '_ensure_apis', return_value=k32_rogue), patch.object(
            ipc.ctypes, 'get_last_error', return_value=0, create=True
        ):
            with self.assertRaises(ipc.ProxyBridgeIPCError) as ctx2:
                t_rogue.connect()
            self.assertEqual(ctx2.exception.code, 'pipe_server_mismatch')
            self.assertEqual(k32_rogue.closed, [501])


if __name__ == '__main__':
    unittest.main()

import io
import json
import logging
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from common import win_proxy as wp  # noqa: E402
from guard import win_guard as wg  # noqa: E402
from guard import win_ipc as ipc  # noqa: E402


def _cp(args, returncode=0, stdout=b'', stderr=b''):
    return subprocess.CompletedProcess(args, returncode, stdout, stderr)


class _FakeBridgeClient:
    def __init__(self, fail_error=None):
        self.process_names = wg.DEFAULT_WINDOWS_PROCESS_NAMES
        self.endpoint = None
        self.running = False
        self.fail_error = fail_error
        self.starts = []
        self.stops = 0
        self.log_tail = []

    def is_running(self):
        return self.running

    def start(self, endpoint, process_names=None):
        if self.fail_error is not None:
            raise self.fail_error
        self.starts.append((endpoint, process_names))
        self.endpoint = endpoint
        self.running = True
        return True

    def stop(self):
        self.stops += 1
        self.running = False
        self.endpoint = None


def _make_fake_pb_dir(parent: Path) -> Path:
    pb = parent / 'ProxyBridge'
    pb.mkdir(parents=True, exist_ok=True)
    for fname in wg.PROXYBRIDGE_REQUIRED_FILES:
        (pb / fname).write_bytes(b'stub')
    return pb


def _null_logger() -> logging.Logger:
    logger = logging.getLogger('test_win_guard_null')
    logger.handlers = [logging.NullHandler()]
    logger.propagate = False
    return logger


class WindowsGuardSupervisorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / 'AntigravityGeminiGuard'
        self.pb_dir = _make_fake_pb_dir(Path(self.tmp.name))

    def tearDown(self):
        self.tmp.cleanup()

    def test_active_lifecycle_port_change_and_gui_yield(self):
        state = {
            'reg': {'ProxyEnable': 1, 'ProxyServer': '127.0.0.1:7897', 'ProxyOverride': 'localhost;127.*;127.0.0.1;[::1];<local>'},
            'procs': [(100, 'ProxyBridgeSvc.exe'), (200, 'Gemini.exe')],
            'open_ports': {7897},
            'route': (wp.IF_TYPE_ETHERNET_CSMACD, 'Ethernet', 'Realtek PCIe'),
        }
        bridge = _FakeBridgeClient()

        def fake_run(cmd, **kwargs):
            if '--proxy' in cmd:
                target = cmd[cmd.index('--proxy') + 1]
                for p in state['open_ports']:
                    if target.endswith(f':{p}'):
                        return _cp(cmd, 0, b'204', b'')
            return _cp(cmd, 7, b'000', b'')

        sup = wg.WindowsProxyGuardSupervisor(
            state_dir=self.root,
            bridge=bridge,
            proxybridge_dir=self.pb_dir,
            reg_reader=lambda: dict(state['reg']),
            reg_writer=lambda v: state['reg'].__setitem__('ProxyOverride', v),
            notify_wininet=lambda: True,
            route_inspector=lambda: state['route'],
            service_querier=lambda: ('running', 100),
            process_lister=lambda: list(state['procs']),
            signature_verifier=lambda _d: (True, 'ok'),
            run=fake_run,
            port_checker=lambda h, p: p in state['open_ports'],
            logger=_null_logger(),
        )

        # 1. Discovers 7897 and starts IPC session
        self.assertEqual(sup.step(), 'active')
        self.assertEqual(len(bridge.starts), 1)
        self.assertEqual((bridge.endpoint.scheme, bridge.endpoint.port), ('http', 7897))

        # 2. Registry port changes dynamically to SOCKS5 10808 -> reloads seamlessly
        state['reg']['ProxyServer'] = 'socks=127.0.0.1:10808'
        state['open_ports'] = {10808}
        self.assertEqual(sup.step(), 'active')
        self.assertEqual(len(bridge.starts), 2)
        self.assertEqual((bridge.endpoint.scheme, bridge.endpoint.port), ('socks5', 10808))

        # 3. User opens ProxyBridge.exe GUI -> supervisor disconnects & yields
        state['procs'].append((555, 'ProxyBridge.exe'))
        self.assertEqual(sup.step(), 'yielded_to_gui')
        self.assertFalse(bridge.is_running())

        # 4. User closes ProxyBridge.exe GUI -> supervisor automatically resumes
        state['procs'] = [(100, 'ProxyBridgeSvc.exe'), (200, 'Gemini.exe')]
        self.assertEqual(sup.step(), 'active')
        self.assertTrue(bridge.is_running())

    def test_tun_vpn_yields_and_extra_processes_reload(self):
        state = {
            'reg': {'ProxyEnable': 0, 'ProxyServer': '', 'ProxyOverride': 'localhost;127.*;127.0.0.1;[::1];<local>'},
            'route': (wp.IF_TYPE_ETHERNET_CSMACD, 'Ethernet', 'Intel'),
            'open_ports': {7897},
            'direct_ok': False,
        }
        bridge = _FakeBridgeClient()

        def fake_run(cmd, **kwargs):
            if '--noproxy' in cmd:
                return _cp(cmd, 0, b'204', b'') if state['direct_ok'] else _cp(cmd, 7, b'000', b'')
            if '--proxy' in cmd and '7897' in ' '.join(cmd):
                return _cp(cmd, 0, b'204', b'')
            return _cp(cmd, 7, b'000', b'')

        sup = wg.WindowsProxyGuardSupervisor(
            state_dir=self.root,
            bridge=bridge,
            proxybridge_dir=self.pb_dir,
            reg_reader=lambda: dict(state['reg']),
            reg_writer=lambda v: None,
            notify_wininet=lambda: True,
            route_inspector=lambda: state['route'],
            service_querier=lambda: ('running', 100),
            process_lister=lambda: [],
            signature_verifier=lambda _d: (True, 'ok'),
            run=fake_run,
            port_checker=lambda h, p: p in state['open_ports'],
            logger=_null_logger(),
        )

        # Tier 3 finds 7897
        self.assertEqual(sup.step(), 'active')
        self.assertEqual(len(bridge.starts), 1)

        # User creates extra-processes.txt for the first time -> triggers live rule reload!
        wg.extra_processes_file(self.root).write_text('CustomGeminiHelper.exe\n', encoding='utf-8')
        self.assertEqual(sup.step(), 'active')
        self.assertEqual(len(bridge.starts), 2)
        self.assertIn('CustomGeminiHelper.exe', bridge.starts[-1][1])

        # User switches to Wintun global VPN -> supervisor tears down Tier-3 proxy and yields
        state['route'] = (wp.IF_TYPE_PROP_VIRTUAL, 'Clash', 'Wintun Userspace Tunnel')
        state['direct_ok'] = True
        self.assertEqual(sup.step(), 'vpn_direct')
        self.assertFalse(bridge.is_running())

    def test_set_proxy_and_status_redact_credentials(self):
        with patch('builtins.print'):
            self.assertEqual(wg._cmd_set_proxy(self.root, 'socks5://u1:MySecretPw@127.0.0.1:10808', False), 0)
        bridge = _FakeBridgeClient()

        def fake_run(cmd, **kwargs):
            return _cp(cmd, 0, b'204', b'')

        sup = wg.WindowsProxyGuardSupervisor(
            state_dir=self.root,
            bridge=bridge,
            proxybridge_dir=self.pb_dir,
            reg_reader=lambda: {'ProxyEnable': 0, 'ProxyServer': '', 'ProxyOverride': 'localhost;127.*;127.0.0.1;[::1];<local>'},
            reg_writer=lambda v: None,
            notify_wininet=lambda: True,
            route_inspector=lambda: None,
            service_querier=lambda: ('running', 100),
            process_lister=lambda: [],
            signature_verifier=lambda _d: (True, 'ok'),
            run=fake_run,
            port_checker=lambda h, p: p == 10808,
            logger=_null_logger(),
        )
        self.assertEqual(sup.step(), 'active')
        status_text = wg.status_file_path(self.root).read_text(encoding='utf-8')
        self.assertNotIn('MySecretPw', status_text)
        self.assertNotIn('u1', status_text)
        self.assertIn('socks5://***@127.0.0.1:10808', status_text)

        info = wg.collect_windows_status(
            state_dir=self.root,
            proxybridge_dir=self.pb_dir,
            reg_reader=lambda: {'ProxyEnable': 0, 'ProxyServer': '', 'AutoConfigURL': ''},
            route_inspector=lambda: None,
            service_querier=lambda: ('running', 100),
            process_lister=lambda: [],
            task_checker=lambda: True,
        )
        dumped = json.dumps(info)
        self.assertNotIn('MySecretPw', dumped)
        self.assertIn('socks5://***@127.0.0.1:10808', dumped)

        with patch('builtins.print'):
            self.assertEqual(wg._cmd_set_proxy(self.root, None, True), 0)
        self.assertFalse(wg.custom_proxy_file(self.root).exists())

    def test_transient_health_miss_grace_and_port_drop_teardown(self):
        state = {
            'reg': {'ProxyEnable': 1, 'ProxyServer': '127.0.0.1:7897', 'ProxyOverride': 'localhost;127.*;127.0.0.1;[::1];<local>'},
            'port_open': True,
            'probe_ok': True,
        }
        bridge = _FakeBridgeClient()

        sup = wg.WindowsProxyGuardSupervisor(
            state_dir=self.root,
            bridge=bridge,
            proxybridge_dir=self.pb_dir,
            reg_reader=lambda: dict(state['reg']),
            reg_writer=lambda v: None,
            notify_wininet=lambda: True,
            route_inspector=lambda: None,
            service_querier=lambda: ('running', 100),
            process_lister=lambda: [],
            signature_verifier=lambda _d: (True, 'ok'),
            run=lambda cmd, **kw: _cp(cmd, 0, b'204', b'') if state['probe_ok'] else _cp(cmd, 28, b'000', b''),
            port_checker=lambda h, p: state['port_open'] and p == 7897,
            health_interval=0.0,
            fast_interval=0.0,
            logger=_null_logger(),
        )
        self.assertEqual(sup.step(), 'active')

        # 1st transient health miss while port stays open -> stays active (grace)
        state['probe_ok'] = False
        self.assertEqual(sup.step(), 'active')
        self.assertTrue(bridge.is_running())

        # 2nd consecutive health miss -> tears down cleanly
        self.assertEqual(sup.step(), 'no_proxy')
        self.assertFalse(bridge.is_running())

        # Reconnect, then port drops immediately -> fast teardown
        state['probe_ok'] = True
        self.assertEqual(sup.step(), 'active')
        state['port_open'] = False
        self.assertEqual(sup.step(), 'no_proxy')
        self.assertFalse(bridge.is_running())

    def test_single_slow_http_probe_on_mixed_port_does_not_flap_to_socks(self):
        state = {'http_ok': True}
        bridge = _FakeBridgeClient()

        def fake_run(cmd, **kw):
            proxy = cmd[cmd.index('--proxy') + 1] if '--proxy' in cmd else ''
            ok = proxy.startswith('socks5h://') or (proxy.startswith('http://') and state['http_ok'])
            return _cp(cmd, 0, b'204', b'') if ok else _cp(cmd, 28, b'000', b'')

        sup = wg.WindowsProxyGuardSupervisor(
            state_dir=self.root,
            bridge=bridge,
            proxybridge_dir=self.pb_dir,
            reg_reader=lambda: {'ProxyEnable': 1, 'ProxyServer': '127.0.0.1:7897', 'ProxyOverride': 'localhost;127.*;127.0.0.1;[::1];<local>'},
            reg_writer=lambda v: None,
            notify_wininet=lambda: True,
            route_inspector=lambda: None,
            service_querier=lambda: ('running', 100),
            process_lister=lambda: [],
            signature_verifier=lambda _d: (True, 'ok'),
            run=fake_run,
            port_checker=lambda h, p: p == 7897,
            health_interval=0.0,
            fast_interval=0.0,
            logger=_null_logger(),
        )
        self.assertEqual(sup.step(), 'active')
        self.assertEqual(len(bridge.starts), 1)
        # One slow HTTP probe -> grace, no switch to SOCKS5
        state['http_ok'] = False
        self.assertEqual(sup.step(), 'active')
        # HTTP recovers -> stays on the same endpoint without extra restarts
        state['http_ok'] = True
        for _ in range(3):
            self.assertEqual(sup.step(), 'active')
        self.assertEqual(len(bridge.starts), 1)

    def test_service_busy_yields_without_error_state(self):
        bridge = _FakeBridgeClient(fail_error=ipc.ProxyBridgeIPCError('service_busy', 'busy'))
        sup = wg.WindowsProxyGuardSupervisor(
            state_dir=self.root,
            bridge=bridge,
            proxybridge_dir=self.pb_dir,
            reg_reader=lambda: {'ProxyEnable': 1, 'ProxyServer': '127.0.0.1:7897', 'ProxyOverride': 'localhost;127.*;127.0.0.1;[::1];<local>'},
            reg_writer=lambda v: None,
            notify_wininet=lambda: True,
            route_inspector=lambda: None,
            service_querier=lambda: ('running', 100),
            process_lister=lambda: [],
            signature_verifier=lambda _d: (True, 'ok'),
            run=lambda cmd, **kw: _cp(cmd, 0, b'204', b''),
            port_checker=lambda h, p: p == 7897,
            logger=_null_logger(),
        )
        self.assertEqual(sup.step(), 'yielded_to_external')

    def test_untrusted_proxybridge_binary_blocks_ipc_and_caches_by_file_stamp(self):
        sig_state = {'ok': True, 'calls': 0}
        bridge = _FakeBridgeClient()

        def verify_sig(_pb_path):
            sig_state['calls'] += 1
            if sig_state['ok']:
                return True, 'ok'
            return False, 'signature_invalid:ProxyBridgeSvc.exe'

        sup = wg.WindowsProxyGuardSupervisor(
            state_dir=self.root,
            bridge=bridge,
            proxybridge_dir=self.pb_dir,
            reg_reader=lambda: {'ProxyEnable': 1, 'ProxyServer': '127.0.0.1:7897', 'ProxyOverride': 'localhost;127.*;127.0.0.1;[::1];<local>'},
            reg_writer=lambda v: None,
            notify_wininet=lambda: True,
            route_inspector=lambda: None,
            service_querier=lambda: ('running', 100),
            process_lister=lambda: [],
            signature_verifier=verify_sig,
            run=lambda cmd, **kw: _cp(cmd, 0, b'204', b''),
            port_checker=lambda h, p: p == 7897,
            logger=_null_logger(),
        )
        self.assertEqual(sup.step(), 'active')
        self.assertEqual(sig_state['calls'], 1)

        # Subsequent 2s ticks reuse cached result without spawning PowerShell
        self.assertEqual(sup.step(), 'active')
        self.assertEqual(sup.step(), 'active')
        self.assertEqual(sig_state['calls'], 1)

        # Binary modified on disk with untrusted bytes -> re-verifies, tears down session, enters proxybridge_untrusted
        sig_state['ok'] = False
        (self.pb_dir / 'ProxyBridgeSvc.exe').write_bytes(b'tampered-binary-longer-size')
        self.assertEqual(sup.step(), 'proxybridge_untrusted')
        self.assertEqual(sig_state['calls'], 2)
        self.assertFalse(bridge.is_running())

    def test_corporate_tun_without_direct_connectivity_throttles_probe_and_respects_stop(self):
        noproxy_calls = []
        bridge = _FakeBridgeClient()

        def fake_run(cmd, **kwargs):
            if '--noproxy' in cmd:
                noproxy_calls.append(cmd)
                return _cp(cmd, 28, b'000', b'')
            if '--proxy' in cmd:
                return _cp(cmd, 0, b'204', b'')
            return _cp(cmd, 7, b'000', b'')

        sup = wg.WindowsProxyGuardSupervisor(
            state_dir=self.root,
            bridge=bridge,
            proxybridge_dir=self.pb_dir,
            reg_reader=lambda: {'ProxyEnable': 0, 'ProxyServer': '', 'ProxyOverride': 'localhost;127.*;127.0.0.1;[::1];<local>'},
            reg_writer=lambda v: None,
            notify_wininet=lambda: True,
            route_inspector=lambda: (wp.IF_TYPE_PROP_VIRTUAL, 'Cisco AnyConnect', 'Cisco AnyConnect Adapter'),
            service_querier=lambda: ('running', 100),
            process_lister=lambda: [],
            signature_verifier=lambda _d: (True, 'ok'),
            run=fake_run,
            port_checker=lambda h, p: p == 7897,
            health_interval=30.0,
            logger=_null_logger(),
        )
        # Initial discovery runs direct probe (2 endpoints) -> fails -> falls back to Tier-3 7897
        self.assertEqual(sup.step(), 'active')
        initial_calls = len(noproxy_calls)

        # First active tick sees corporate TUN for the first time -> probes once (2 endpoints)
        self.assertEqual(sup.step(), 'active')
        after_first_active = len(noproxy_calls)
        self.assertGreater(after_first_active, initial_calls)

        # Subsequent 2s ticks within health_interval must NOT run --noproxy curl again!
        self.assertEqual(sup.step(), 'active')
        self.assertEqual(sup.step(), 'active')
        self.assertEqual(sup.step(), 'active')
        self.assertEqual(len(noproxy_calls), after_first_active)

        # When stop is requested, both probe_direct_windows AND active health discovery abort with 0 curl calls
        sup.request_stop()
        before_stop_probe = len(noproxy_calls)
        self.assertFalse(wp.probe_direct_windows(run=fake_run, abort_check=sup._stop_event.is_set))
        self.assertEqual(len(noproxy_calls), before_stop_probe)
        sup._last_health_check = -999.0
        sup.step()
        self.assertEqual(len(noproxy_calls), before_stop_probe)


    def test_authenticode_exact_rdn_matching_rejects_impostor_substring(self):
        fake_exe = self.pb_dir / 'ProxyBridgeSvc.exe'

        def make_run(subject):
            def _run(cmd, **kwargs):
                payload = [{
                    'Path': str(fake_exe),
                    'Status': 'Valid',
                    'Subject': subject,
                    'Thumbprint': 'AABBCC',
                }]
                return _cp(cmd, 0, json.dumps(payload), '')
            return _run

        ok_good, reason_good, _ = wg.verify_authenticode_files(
            [fake_exe],
            run=make_run('CN=Sourav Kalal, O=Sourav Kalal, S=Maharashtra, C=IN'),
        )
        self.assertTrue(ok_good, reason_good)

        ok_bad_cn, reason_bad_cn, _ = wg.verify_authenticode_files(
            [fake_exe],
            run=make_run('CN=Sourav Kalal Impostor Ltd, O=Sourav Kalal, C=IN'),
        )
        self.assertFalse(ok_bad_cn)
        self.assertIn('signer_mismatch', reason_bad_cn)

        ok_bad_o, reason_bad_o, _ = wg.verify_authenticode_files(
            [fake_exe],
            run=make_run('CN=Sourav Kalal, O=Fake Sourav Kalal Corp, C=IN'),
        )
        self.assertFalse(ok_bad_o)
        self.assertIn('signer_mismatch', reason_bad_o)

    def test_supervisor_survives_malformed_registry_oversized_extra_procs_and_step_exception(self):
        # 1. Oversized extra-processes.txt (> 40 KiB) is bounded safely under PB_STR_MAX
        self.root.mkdir(parents=True, exist_ok=True)
        extra = wg.extra_processes_file(self.root)
        extra.write_text('\n'.join(f'tool_{i}.exe' for i in range(4000)), encoding='utf-8')
        effective = wg.load_effective_process_names(self.root)
        self.assertLessEqual(len(effective.encode('utf-8')), wg.MAX_PROCESS_NAMES_BYTES)

        # 2. run_forever catches unexpected exceptions in step() without terminating the supervisor
        bridge = _FakeBridgeClient()
        sup = wg.WindowsProxyGuardSupervisor(
            state_dir=self.root,
            bridge=bridge,
            proxybridge_dir=self.pb_dir,
            reg_reader=lambda: {'ProxyEnable': b'\x01\x00\x00\x00', 'ProxyServer': '', 'ProxyOverride': ''},
            reg_writer=lambda v: None,
            notify_wininet=lambda: True,
            route_inspector=lambda: None,
            service_querier=lambda: ('running', 100),
            process_lister=lambda: [],
            signature_verifier=lambda _d: (True, 'ok'),
            run=lambda cmd, **kw: _cp(cmd, 7, b'000', b''),
            port_checker=lambda h, p: False,
            fast_interval=0.01,
            logger=_null_logger(),
        )
        calls = {'n': 0}
        wait_timeouts = []

        def flaky_step():
            calls['n'] += 1
            if calls['n'] <= 2:
                raise RuntimeError('transient boom')
            sup.request_stop()
            return 'no_proxy'

        def fake_wait(timeout=None):
            wait_timeouts.append(timeout)
            return False

        with patch.object(sup, 'step', side_effect=flaky_step), \
                patch.object(sup._wake_event, 'wait', side_effect=fake_wait), \
                patch.object(wg, '_acquire_named_mutex', return_value=1), \
                patch.object(wg, '_release_named_mutex'):
            rc = sup.run_forever()
        self.assertEqual(rc, 0)
        self.assertEqual(calls['n'], 3)
        # Exponential backoff actually governs the loop wait on repeated exceptions
        self.assertGreaterEqual(wait_timeouts[1], 4.0)

        # 3. _setup_logger refuses symlinked guard-run.log
        target = self.root / 'victim.txt'
        target.write_text('keep', encoding='utf-8')
        log_link = self.root / 'guard-run.log'
        if log_link.exists():
            log_link.unlink()
        log_link.symlink_to(target)
        with self.assertRaises(wg.StateError):
            wg._setup_logger(self.root)
        log_link.unlink()

        # 4. set-proxy --stdin reads from stdin cleanly without argv exposure
        with patch.object(sys, 'stdin', io.StringIO('socks5://u:Pass99@127.0.0.1:10808\n')), \
                patch('builtins.print'):
            rc_sp = wg._cmd_set_proxy(self.root, None, clear=False, from_stdin=True)
        self.assertEqual(rc_sp, 0)
        self.assertTrue(wg.custom_proxy_file(self.root).is_file())


if __name__ == '__main__':
    unittest.main()

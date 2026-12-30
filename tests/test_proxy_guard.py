import io
import json
import os
import plistlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from common import proxy_discovery as pd  # noqa: E402
from common.helper_state import state_root  # noqa: E402
from guard import proxy_guard as pg  # noqa: E402


def _cp(args, returncode=0, stdout='', stderr=''):
    return subprocess.CompletedProcess(args, returncode, stdout, stderr)


class _FakePipeProcess:
    """In-memory mock child process simulating ProxyBridge --cli."""

    def __init__(self, pid=4242, exit_code_after_start=None, stderr_lines=()):
        self.pid = pid
        self._exit_code_after_start = exit_code_after_start
        self.terminated = False
        self.killed = False
        self.stdin_chunks = []
        self.stdin_closed = False
        self.returncode = None
        payload = b''.join(
            (line if isinstance(line, bytes) else (line + '\n').encode('utf-8'))
            for line in stderr_lines
        )
        self.stderr = io.BytesIO(payload)
        self._build_stdin()

    def _build_stdin(self):
        parent = self

        class _Stdin:
            def write(self, data):
                parent.stdin_chunks.append(data)
                return len(data)

            def flush(self):
                pass

            def close(self):
                parent.stdin_closed = True

        self.stdin = _Stdin()

    def poll(self):
        if self.returncode is not None:
            return self.returncode
        if self._exit_code_after_start is not None:
            self.returncode = self._exit_code_after_start
        return self.returncode

    def terminate(self):
        self.terminated = True
        self.returncode = 0

    def kill(self):
        self.killed = True
        self.returncode = -9

    def wait(self, timeout=None):
        if self.returncode is None:
            self.returncode = 0
        return self.returncode


class ProxyDiscoveryTests(unittest.TestCase):
    def test_parse_proxy_spec_variants_and_loopback_enforcement(self):
        ep = pd.parse_proxy_spec('7897')
        self.assertEqual((ep.scheme, ep.host, ep.port), ('http', '127.0.0.1', 7897))

        ep_host = pd.parse_proxy_spec('localhost:6152')
        self.assertEqual((ep_host.scheme, ep_host.host, ep_host.port), ('http', '127.0.0.1', 6152))
        self.assertEqual(pg.build_pbprofile(ep_host)['proxyConfigs'][0]['host'], '127.0.0.1')

        # CE-08: localhost custom/scutil proxy must deduplicate cleanly with COMMON_PORTS
        deduped = pd.candidates_from_snapshot(
            '',
            custom=(pd.parse_proxy_spec('localhost:7890'),),
            common_ports=(7890,),
        )
        self.assertEqual([(c.scheme, c.host, c.port) for c in deduped], [
            ('http', '127.0.0.1', 7890),
            ('socks5', '127.0.0.1', 7890),
        ])

        ep_v6 = pd.parse_proxy_spec('socks5h://[::1]:10808')
        self.assertEqual((ep_v6.scheme, ep_v6.host, ep_v6.port), ('socks5', '::1', 10808))
        self.assertEqual(ep_v6.proxy_url_no_auth(), 'socks5h://[::1]:10808')

        ep_auth = pd.parse_proxy_spec('http://alice%40corp:p%23ss@127.0.0.1:7890')
        self.assertEqual(ep_auth.username, 'alice@corp')
        self.assertEqual(ep_auth.password, 'p#ss')
        self.assertNotIn('alice', str(ep_auth))
        self.assertNotIn('p#ss', str(ep_auth))
        self.assertNotIn('p#ss', repr(ep_auth))
        self.assertIn('***@', ep_auth.redacted())

        for bad in (
            '',
            '0',
            '70000',
            'https://127.0.0.1:7890',
            'http://8.8.8.8:7890',
            'http://192.168.1.10:7890',
            'http://example.com:7890',
            'http://127.0.0.1:7890/path',
            'http://user\n:pass@127.0.0.1:7890',
            'http://:onlypass@127.0.0.1:7890',
        ):
            with self.subTest(raw=bad), self.assertRaises(ValueError):
                pd.parse_proxy_spec(bad)

        with self.assertRaises(ValueError):
            pd.parse_proxy_spec('http://user:pw@127.0.0.1:7890', allow_auth=False)

    def test_probe_passes_credentials_only_via_curl_stdin(self):
        recorded = []

        def fake_run(cmd, **kwargs):
            recorded.append((cmd, kwargs))
            return _cp(cmd, 0, b'204', b'')

        ep = pd.parse_proxy_spec('socks5://myuser:supersecret@127.0.0.1:10808')
        self.assertTrue(pd.probe_endpoint_via_curl(ep, run=fake_run))
        self.assertEqual(len(recorded), 1)
        cmd, kwargs = recorded[0]
        joined = ' '.join(cmd)
        self.assertNotIn('myuser', joined)
        self.assertNotIn('supersecret', joined)
        self.assertIn('-K -', joined)
        self.assertEqual(kwargs['input'], b'proxy-user = "myuser:supersecret"\n')

    def test_dynamic_scutil_and_socks_adaptation(self):
        scutil_socks_only = """
        <dictionary> {
          HTTPEnable : 0
          SOCKSEnable : 1
          SOCKSProxy : 127.0.0.1
          SOCKSPort : 51234
        }
        """
        parsed = pd.parse_scutil_proxy(scutil_socks_only)
        self.assertEqual(len(parsed), 1)
        self.assertEqual((parsed[0].scheme, parsed[0].port), ('socks5', 51234))
        self.assertEqual(parsed[0].protocol_for_proxybridge(), 'BOTH')

        # Ensure ExceptionsList nested dictionary does not confuse top-level parsing
        scutil_dynamic_http = """
        <dictionary> {
          ExceptionsList : <array> {
            0 : localhost
            1 : 127.0.0.1
          }
          HTTPEnable : 1
          HTTPPort : 49155
          HTTPProxy : 127.0.0.1
        }
        """
        def fake_run(cmd, **kwargs):
            if cmd[0] == '/sbin/route':
                return _cp(cmd, 0, 'interface: en0\n', '')
            if '--proxy' in cmd and '49155' in ' '.join(cmd):
                return _cp(cmd, 0, b'204', b'')
            return _cp(cmd, 7, b'000', b'')

        ep, mode = pd.discover_proxy(
            snapshot=scutil_dynamic_http,
            run=fake_run,
            port_checker=lambda h, p: p == 49155,
        )
        self.assertEqual(mode, 'proxy')
        self.assertIsNotNone(ep)
        self.assertEqual((ep.scheme, ep.port), ('http', 49155))
        self.assertEqual(ep.protocol_for_proxybridge(), 'TCP')

    def test_tun_vpn_overrides_port_scan_when_scutil_is_off(self):
        scutil_empty = '<dictionary> {\n  HTTPEnable : 0\n  SOCKSEnable : 0\n}\n'

        def fake_run(cmd, **kwargs):
            if cmd[0] == '/sbin/route':
                return _cp(cmd, 0, '   route to: default\n interface: utun4\n', '')
            if '--noproxy' in cmd:
                return _cp(cmd, 0, b'204', b'')
            # Leftover orphan port 7890 would also respond, but TUN must win!
            return _cp(cmd, 0, b'204', b'')

        ep, mode = pd.discover_proxy(
            snapshot=scutil_empty,
            run=fake_run,
            port_checker=lambda h, p: p == 7890,
        )
        self.assertIsNone(ep)
        self.assertEqual(mode, 'vpn_direct')

    def test_bypass_normalization_and_domain_privacy(self):
        broken = [
            '192.168.0.0/16, *.corp.internal',
            '127.0.0.1,localhost; 10.0.0.0/8',
            'localhost',
        ]
        fixed = pd.normalize_bypass_list(broken)
        self.assertEqual(fixed[:4], ['192.168.0.0/16', '*.corp.internal', '127.0.0.1', 'localhost'])
        for req in pd.REQUIRED_BYPASS_DOMAINS:
            self.assertIn(req, fixed)

        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            if '-listallnetworkservices' in cmd:
                return _cp(cmd, 0, 'An asterisk (*) denotes...\nWi-Fi\n*Bluetooth PAN\nEthernet\n', '')
            if '-getproxybypassdomains' in cmd and cmd[2] == 'Wi-Fi':
                return _cp(cmd, 0, '127.0.0.1,localhost\n*.corp.secret.example\n', '')
            if '-getproxybypassdomains' in cmd and cmd[2] == 'Ethernet':
                return _cp(cmd, 0, '\n'.join(pd.REQUIRED_BYPASS_DOMAINS) + '\n', '')
            return _cp(cmd, 0, '', '')

        summary = pd.repair_bypass_domains(run=fake_run)
        self.assertEqual(summary['checked'], ['Wi-Fi', 'Ethernet'])
        self.assertEqual(summary['repaired'], ['Wi-Fi'])
        self.assertNotIn('*Bluetooth PAN', summary['checked'])
        # Confirm secret domain preserved in networksetup write, NEVER logged in summary!
        set_cmds = [c for c in calls if '-setproxybypassdomains' in c]
        self.assertEqual(len(set_cmds), 1)
        self.assertIn('*.corp.secret.example', set_cmds[0])
        self.assertNotIn('corp.secret.example', json.dumps(summary))

    def test_socks_fallback_and_symlink_and_sanitize_and_empty_bypass(self):
        # 1. Port 10808 tries SOCKS5 directly (tier 3) & bare custom HTTP port auto-adapts to SOCKS5
        def socks_only_run(cmd, **kwargs):
            if cmd[0] == '/sbin/route':
                return _cp(cmd, 0, 'interface: en0\n', '')
            if '--proxy' in cmd and cmd[cmd.index('--proxy') + 1].startswith('socks5h://127.0.0.1:10808'):
                return _cp(cmd, 0, b'204', b'')
            return _cp(cmd, 7, b'000', b'')

        ep, mode = pd.discover_proxy(
            custom=(pd.parse_proxy_spec('10808'),),
            snapshot='<dictionary> {\n  HTTPEnable : 0\n}\n',
            run=socks_only_run,
            port_checker=lambda h, p: p == 10808,
        )
        self.assertEqual(mode, 'proxy')
        self.assertIsNotNone(ep)
        self.assertEqual((ep.scheme, ep.port), ('socks5', 10808))
        self.assertEqual(ep.protocol_for_proxybridge(), 'BOTH')

        # 2. Symlink custom proxy.txt rejected & empty bypass sentinel repaired idempotently
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            real = tpath / 'real.txt'
            real.write_text('7897\n')
            sym = tpath / 'proxy.txt'
            os.symlink(real, sym)
            with self.assertRaises(ValueError):
                pd.load_custom_proxy_file(sym)

        self.assertIn('socks5://***@127.0.0.1:1080', pg._sanitize_line('err socks5://u:p@127.0.0.1:1080'))
        self.assertIn('socks://***@127.0.0.1:1080', pg._sanitize_line('err socks://u:p@127.0.0.1:1080'))
        # CE-02: credentials containing '@', '/', spaces, or JSON/curl fields must never leak
        at_line = pg._sanitize_line('error upstream http://alice@corp:SuperSecretAt123@127.0.0.1:7890 failed')
        self.assertNotIn('SuperSecretAt123', at_line)
        self.assertNotIn('alice@corp', at_line)
        self.assertIn('http://***@127.0.0.1:7890', at_line)
        slash_line = pg._sanitize_line('error upstream socks5://bob:Pass/Word99@127.0.0.1:1080 failed')
        self.assertNotIn('Pass/Word99', slash_line)
        self.assertNotIn('bob', slash_line)
        self.assertIn('socks5://***@127.0.0.1:1080', slash_line)
        space_line = pg._sanitize_line('error upstream http://my user:my pass@127.0.0.1:7890 failed')
        self.assertNotIn('my pass', space_line)
        self.assertIn('http://***@127.0.0.1:7890', space_line)
        json_line = pg._sanitize_line('bad profile {"username": "alice", "password": "secret\\"pw"}')
        self.assertNotIn('secret', json_line)
        self.assertNotIn('alice', json_line)
        benign_line = pg._sanitize_line('connected to http://127.0.0.1:7890 (contact admin@example.com)')
        self.assertIn('admin@example.com', benign_line)

        # CE-07: cross-tier deduplication + abort_check early exit on hung upstream proxy
        scutil_12000 = '<dictionary> {\n HTTPEnable : 1\n HTTPProxy : 127.0.0.1\n HTTPPort : 12000\n}\n'
        curl_calls = []

        def hung_run(cmd, **kwargs):
            if cmd[0] == '/sbin/route':
                return _cp(cmd, 0, 'interface: en0\n', '')
            if cmd[0] == '/usr/bin/curl':
                curl_calls.append(cmd)
                return _cp(cmd, 28, b'000', b'')
            return _cp(cmd, 0, '', '')

        ep_none, mode_none = pd.discover_proxy(
            snapshot=scutil_12000,
            run=hung_run,
            port_checker=lambda h, p: p == 12000,
        )
        self.assertIsNone(ep_none)
        self.assertEqual(mode_none, 'none')
        # Port 12000 is in COMMON_PORTS; Tier 3 must NOT re-probe http/socks5 after Tier 2 already did
        self.assertEqual(len(curl_calls), 4)

        aborted_calls = []
        stop_flag = [False]

        def aborting_run(cmd, **kwargs):
            if cmd[0] == '/usr/bin/curl':
                aborted_calls.append(cmd)
                stop_flag[0] = True
                return _cp(cmd, 28, b'000', b'')
            return _cp(cmd, 0, '', '')

        pd.discover_proxy(
            snapshot=scutil_12000,
            run=aborting_run,
            port_checker=lambda h, p: p == 12000,
            abort_check=lambda: stop_flag[0],
        )
        self.assertEqual(len(aborted_calls), 1)

        def empty_bypass_run(cmd, **kwargs):
            if '-listallnetworkservices' in cmd:
                return _cp(cmd, 0, 'Wi-Fi\n', '')
            if '-getproxybypassdomains' in cmd:
                return _cp(cmd, 0, "There aren't any bypass domains set on Wi-Fi.\n", '')
            return _cp(cmd, 0, '', '')

        res = pd.repair_bypass_domains(run=empty_bypass_run)
        self.assertEqual(res['repaired'], ['Wi-Fi'])
        self.assertEqual(res['entry_counts']['Wi-Fi'], len(pd.REQUIRED_BYPASS_DOMAINS))


class ProxyGuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='proxy-guard-test-')
        self.home = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_build_pbprofile_and_stdin_only_delivery(self):
        ep_http = pd.parse_proxy_spec('http://alice_user:s3cr3t_pass@127.0.0.1:7897')
        prof_http = pg.build_pbprofile(ep_http)
        self.assertFalse(prof_http['dnsEnabled'])
        self.assertEqual(prof_http['proxyConfigs'][0]['type'], 'http')
        self.assertFalse(prof_http['proxyConfigs'][0]['sendDomain'])
        self.assertEqual(prof_http['proxyConfigs'][0]['username'], 'alice_user')
        self.assertEqual(prof_http['proxyConfigs'][0]['password'], 's3cr3t_pass')
        rule = prof_http['proxyRules'][0]
        self.assertEqual(rule['protocol'], 'TCP')
        self.assertFalse(rule['includeLocalhost'])
        self.assertIn('Gemini.app', rule['processNames'])
        self.assertIn('Antigravity.app', rule['processNames'])

        ep_socks = pd.parse_proxy_spec('socks5://127.0.0.1:10808')
        prof_socks = pg.build_pbprofile(ep_socks)
        self.assertEqual(prof_socks['proxyRules'][0]['protocol'], 'BOTH')

        fake_proc = _FakePipeProcess()
        spawned_cmds = []

        def fake_popen(cmd, **kwargs):
            spawned_cmds.append((cmd, kwargs))
            return fake_proc

        with tempfile.NamedTemporaryFile() as fake_cli:
            bridge = pg.ProxyBridgeProcess(cli_path=Path(fake_cli.name), popen=fake_popen)
            ok = bridge.start(ep_http, startup_grace=0.05)
            self.assertTrue(ok)
            self.assertTrue(fake_proc.stdin_closed)
            delivered = json.loads(b''.join(fake_proc.stdin_chunks).decode('utf-8'))
            self.assertEqual(delivered['proxyConfigs'][0]['port'], 7897)
            self.assertNotIn('alice_user', ' '.join(spawned_cmds[0][0]))
            self.assertNotIn('s3cr3t_pass', ' '.join(spawned_cmds[0][0]))
            bridge.stop()
            self.assertTrue(fake_proc.terminated)

    def test_supervisor_lifecycle_reload_teardown_and_gui_yield(self):
        state = {
            'port': 7897,
            'port_open': True,
            'tun': None,
            'gui_running': False,
            'ext_status': 'enabled',
        }
        started_bridges = []

        class _MockBridge:
            def __init__(self):
                self.endpoint = None
                self.pid = None
                self.stderr_tail = []
                self._running = False

            def is_running(self):
                return self._running

            def start(self, endpoint, startup_grace=0.4):
                self.endpoint = endpoint
                self.pid = 9000 + len(started_bridges)
                self._running = True
                started_bridges.append(endpoint)
                return True

            def stop(self, grace_seconds=6.0):
                self._running = False
                self.endpoint = None
                self.pid = None

        def fake_run(cmd, **kwargs):
            joined = ' '.join(cmd)
            if cmd[0] == '/bin/ps':
                out = '101 /Applications/Other.app/Other\n'
                if state['gui_running']:
                    out += '777 /Applications/ProxyBridge.app/Contents/MacOS/ProxyBridge\n'
                return _cp(cmd, 0, out, '')
            if cmd[0] == '/usr/bin/codesign':
                return _cp(cmd, 0, 'TeamIdentifier=L4HJT32Z59\n', '')
            if cmd[0] == '/usr/bin/systemextensionsctl':
                line = f'*\t*\tL4HJT32Z59\t{pg.PROXYBRIDGE_EXTENSION_ID} (4.1.3) ProxyBridge [activated enabled]\n'
                if state['ext_status'] != 'enabled':
                    line = f' \t \tL4HJT32Z59\t{pg.PROXYBRIDGE_EXTENSION_ID} (4.1.3) ProxyBridge [waiting for user approval]\n'
                return _cp(cmd, 0, line, '')
            if cmd[0] == '/usr/sbin/networksetup':
                if '-listallnetworkservices' in cmd:
                    return _cp(cmd, 0, 'An asterisk\nWi-Fi\n', '')
                return _cp(cmd, 0, '\n'.join(pd.REQUIRED_BYPASS_DOMAINS) + '\n', '')
            if cmd[0] == '/usr/sbin/scutil':
                if state['port'] and not state['tun']:
                    return _cp(
                        cmd,
                        0,
                        f'<dictionary> {{\n HTTPEnable : 1\n HTTPProxy : 127.0.0.1\n HTTPPort : {state["port"]}\n}}\n',
                        '',
                    )
                return _cp(cmd, 0, '<dictionary> {\n HTTPEnable : 0\n}\n', '')
            if cmd[0] == '/sbin/route':
                iface = state['tun'] or 'en0'
                return _cp(cmd, 0, f'interface: {iface}\n', '')
            if cmd[0] == '/usr/bin/curl':
                if state['tun'] and '--noproxy' in cmd:
                    return _cp(cmd, 0, b'204', b'')
                if state['port'] and str(state['port']) in joined and state['port_open']:
                    return _cp(cmd, 0, b'204', b'')
                return _cp(cmd, 7, b'000', b'')
            return _cp(cmd, 0, '', '')

        bridge = _MockBridge()
        sup = pg.ProxyGuardSupervisor(
            home=self.home,
            bridge=bridge,
            run=fake_run,
            port_checker=lambda h, p: state['port_open'] and p == state['port'],
            fast_interval=0.1,
            health_interval=30.0,
        )

        # 1. Extension pending approval -> must not start bridge
        state['ext_status'] = 'pending_approval'
        with patch.object(pg, 'verify_app_signature', return_value=(True, 'ok')):
            self.assertEqual(sup.step(), 'extension_pending_approval')
            self.assertFalse(bridge.is_running())

            # 2. Extension approved -> starts ProxyBridge on 7897 (and fast steady tick stays active)
            state['ext_status'] = 'enabled'
            self.assertEqual(sup.step(), 'active')
            self.assertEqual(sup.step(), 'active')
            self.assertTrue(bridge.is_running())
            self.assertEqual(bridge.endpoint.port, 7897)

            # 3. Dynamic port change in scutil -> reloads cleanly to 51200
            state['port'] = 51200
            self.assertEqual(sup.step(), 'active')
            self.assertEqual(bridge.endpoint.port, 51200)

            # 4. GUI ProxyBridge.app launched -> yields immediately
            state['gui_running'] = True
            self.assertEqual(sup.step(), 'yielded_to_gui')
            self.assertFalse(bridge.is_running())
            state['gui_running'] = False

            # 5. Resume active on 51200, then switch to NIC/TUN VPN (e.g. LetsVPN / WireGuard)
            self.assertEqual(sup.step(), 'active')
            self.assertTrue(bridge.is_running())
            state['port'] = None
            state['port_open'] = False
            state['tun'] = 'utun5'
            self.assertEqual(sup.step(), 'vpn_direct')
            self.assertFalse(bridge.is_running())

            # 6. Write proxy.txt with auth -> verify status JSON & logs redact password
            state['tun'] = None
            state['port'] = 7890
            state['port_open'] = True
            pg.custom_proxy_file(self.home).write_text('http://user1:topsecretpw@127.0.0.1:7890\n')
            self.assertEqual(sup.step(), 'active')
            status_text = pg.status_file_path(self.home).read_text(encoding='utf-8')
            self.assertIn('***@127.0.0.1:7890', status_text)
            self.assertNotIn('topsecretpw', status_text)
            self.assertNotIn('user1', status_text)
            log_text = (state_root(self.home) / 'guard-run.log').read_text(encoding='utf-8')
            self.assertNotIn('topsecretpw', log_text)
            self.assertNotIn('user1', log_text)

    def test_download_manifest_and_signature_validation_rejects_untrusted_sources(self):
        with self.assertRaises(pg.GuardError):
            pg.validate_download_url('http://download.interceptsuite.com/foo.pkg')
        with self.assertRaises(pg.GuardError):
            pg.validate_download_url('https://evil.example.com/ProxyBridge.pkg')
        with self.assertRaises(pg.GuardError):
            pg.validate_download_url('https://user:pass@github.com/foo.pkg')
        with self.assertRaises(pg.GuardError):
            pg.validate_download_url('https://github.com/foo.pkg\n--insecure')
        pg.validate_download_url(
            'https://github.com/InterceptSuite/ProxyBridge/releases/download/v4.1.3_Macos/ProxyBridge.pkg'
        )

        # Bad team ID in pkgutil rejects package
        with tempfile.NamedTemporaryFile(suffix='.pkg') as tmp_pkg:
            pkg_path = Path(tmp_pkg.name)

            def fake_bad_team(cmd, **kwargs):
                if '--check-signature' in cmd:
                    return _cp(cmd, 0, 'Developer ID Installer: Fake (BADTEAM123)\n', '')
                return _cp(cmd, 0, 'accepted\n', '')

            with self.assertRaisesRegex(pg.GuardError, 'team verification'):
                pg.verify_pkg_signature(pkg_path, run=fake_bad_team)

            def fake_good(cmd, **kwargs):
                if '--check-signature' in cmd:
                    return _cp(cmd, 0, '1. Developer ID Installer: InterceptSuite (L4HJT32Z59)\n', '')
                return _cp(cmd, 0, 'source=Notarized Developer ID\n', '')

            pg.verify_pkg_signature(pkg_path, run=fake_good)

    def test_macos_manifest_and_pkg_download_fallback_to_curl_and_enforce_redirect_allowlist(self):
        manifest_body = json.dumps({
            'macos': {
                'version': '4.1.3',
                'download': 'https://github.com/InterceptSuite/ProxyBridge/releases/download/v4.1.3_Macos/ProxyBridge.pkg',
            }
        }).encode('utf-8')
        pkg_bytes = b'fake-notarized-proxybridge-pkg-bytes'

        # 1. When urllib times out on TLS handshake (no discovered proxy), automatically falls back to /usr/bin/curl --http1.1
        curl_cmds = []

        def fake_curl_direct(cmd, **kwargs):
            curl_cmds.append((cmd, kwargs))
            out_idx = cmd.index('-o') + 1
            url = cmd[-1]
            if url == pg.PROXYBRIDGE_MANIFEST_URL:
                Path(cmd[out_idx]).write_bytes(manifest_body)
                return _cp(cmd, 0, f'200\n\n{url}'.encode('utf-8'), b'')
            if 'github.com' in url:
                return _cp(
                    cmd,
                    0,
                    f'302\nhttps://objects.githubusercontent.com/pkg/ProxyBridge.pkg\n{url}'.encode('utf-8'),
                    b'',
                )
            Path(cmd[out_idx]).write_bytes(pkg_bytes)
            return _cp(cmd, 0, f'200\n\n{url}'.encode('utf-8'), b'')

        with patch('guard.core.download_file_verified', side_effect=pg.download_file_with_fallback.__globals__['_DownloadTransportError']('TLS handshake timed out')):
            pkg_url, version = pg.fetch_proxybridge_manifest(run=fake_curl_direct)
            self.assertEqual(version, '4.1.3')
            self.assertIn('github.com/InterceptSuite/ProxyBridge', pkg_url)

            dest_pkg = self.home / 'ProxyBridge.pkg'
            pg._download_pkg(pkg_url, dest_pkg, run=fake_curl_direct)
            self.assertEqual(dest_pkg.read_bytes(), pkg_bytes)

        self.assertEqual(len(curl_cmds), 3)
        self.assertEqual(curl_cmds[0][0][0], '/usr/bin/curl')
        self.assertEqual(curl_cmds[0][0][1], '-q')
        self.assertIn('--http1.1', curl_cmds[0][0])
        self.assertNotIn('-L', curl_cmds[0][0])

        # 2. Discovered authenticated SOCKS5 proxy uses curl directly with stdin -K - (never in argv)
        auth_ep = pd.parse_proxy_spec('socks5://bob:TopSecret42@127.0.0.1:12000')
        proxy_calls = []

        def fake_curl_proxy(cmd, **kwargs):
            proxy_calls.append((cmd, kwargs))
            out_idx = cmd.index('-o') + 1
            Path(cmd[out_idx]).write_bytes(manifest_body)
            return _cp(cmd, 0, f'200\n\n{cmd[-1]}'.encode('utf-8'), b'')

        pkg_url2, _ = pg.fetch_proxybridge_manifest(proxy_endpoint=auth_ep, run=fake_curl_proxy)
        self.assertIn('ProxyBridge.pkg', pkg_url2)
        cmd0, kw0 = proxy_calls[0]
        self.assertIn('socks5h://127.0.0.1:12000', cmd0)
        self.assertNotIn('bob', ' '.join(cmd0))
        self.assertNotIn('TopSecret42', ' '.join(cmd0))
        self.assertEqual(kw0['input'], b'proxy-user = "bob:TopSecret42"\n')

        # 3. Redirect loop > max_redirs and curl exit 63 (oversize) fail closed without fallback
        def fake_curl_loop(cmd, **kwargs):
            return _cp(cmd, 0, f'302\n{pg.PROXYBRIDGE_MANIFEST_URL}\n{cmd[-1]}'.encode('utf-8'), b'')

        with self.assertRaisesRegex(pg.GuardError, 'too many redirects'):
            pg.fetch_proxybridge_manifest(proxy_endpoint=auth_ep, run=fake_curl_loop)

        def fake_curl_oversize(cmd, **kwargs):
            return _cp(cmd, 63, b'', b'Maximum file size exceeded')

        dest_big = self.home / 'big.pkg'
        with self.assertRaisesRegex(pg.GuardError, 'exceeds maximum allowed size'):
            pg._download_pkg(pkg_url2, dest_big, proxy_endpoint=auth_ep, run=fake_curl_oversize)
        self.assertFalse(dest_big.exists())

        # 4. Error messages sanitize any leaked proxy credentials in curl stderr
        def fake_curl_leak_err(cmd, **kwargs):
            return _cp(cmd, 7, b'', b'Failed to connect to http://bob:TopSecret42@127.0.0.1:12000')

        with patch('guard.core.download_file_verified', side_effect=pg.download_file_with_fallback.__globals__['_DownloadTransportError']('urllib also failed')):
            with self.assertRaises(pg.GuardError) as ctx:
                pg.fetch_proxybridge_manifest(proxy_endpoint=auth_ep, run=fake_curl_leak_err)
        self.assertNotIn('TopSecret42', str(ctx.exception))
        self.assertNotIn('bob', str(ctx.exception))

    def test_macos_installer_proxy_discoverer_respects_vpn_direct_proxy_and_none(self):
        listening = pd.parse_proxy_spec('http://127.0.0.1:7890')
        verified = pd.parse_proxy_spec('socks5://127.0.0.1:7891')

        def discover(result):
            return patch.object(pg, 'discover_proxy', return_value=result)

        common = (
            patch.object(pg, 'load_custom_proxy_file', return_value=[listening]),
            patch.object(pg, 'read_scutil_proxy', return_value=''),
            patch.object(pg, 'is_tcp_port_open', return_value=True),
        )
        for p in common:
            p.start()
        try:
            # Global TUN/NIC VPN with working direct outbound: download directly (urllib first)
            with discover((None, 'vpn_direct')):
                self.assertIsNone(pg._default_macos_installer_proxy_discoverer(home=self.home))
            # Live-verified proxy wins
            with discover((verified, 'proxy')):
                self.assertIs(pg._default_macos_installer_proxy_discoverer(home=self.home), verified)
            # Probes all failed (e.g. generate_204 filtered): fall back to a listening loopback port
            with discover((None, 'none')):
                self.assertIs(pg._default_macos_installer_proxy_discoverer(home=self.home), listening)
            # Discovery crash is treated like 'none', never propagated
            with patch.object(pg, 'discover_proxy', side_effect=RuntimeError('boom')):
                self.assertIs(pg._default_macos_installer_proxy_discoverer(home=self.home), listening)
        finally:
            for p in common:
                p.stop()

        with discover((None, 'none')), \
                patch.object(pg, 'load_custom_proxy_file', return_value=[listening]), \
                patch.object(pg, 'read_scutil_proxy', return_value=''), \
                patch.object(pg, 'is_tcp_port_open', return_value=False):
            self.assertIsNone(pg._default_macos_installer_proxy_discoverer(home=self.home))

    def test_ensure_proxybridge_installed_threads_discovered_proxy_into_downloads(self):
        ep = pd.parse_proxy_spec('socks5://127.0.0.1:7891')
        seen = {}

        def fake_manifest(**kwargs):
            seen['manifest'] = kwargs.get('proxy_endpoint')
            return ('https://github.com/InterceptSuite/ProxyBridge/releases/download/v1/ProxyBridge.pkg', '1')

        def fake_download(pkg_url, pkg_path, **kwargs):
            seen['pkg'] = kwargs.get('proxy_endpoint')

        def run_case(discoverer, opener=None):
            seen.clear()
            with patch.object(pg, 'verify_app_signature', side_effect=[(False, 'missing'), (True, 'ok')]), \
                    patch.object(pg, 'fetch_proxybridge_manifest', side_effect=fake_manifest), \
                    patch.object(pg, '_download_pkg', side_effect=fake_download), \
                    patch.object(pg, 'verify_pkg_signature'), \
                    patch.object(pg, '_install_pkg'), \
                    patch.object(pg, 'check_extension_status', return_value='enabled'):
                result = pg.ensure_proxybridge_installed(
                    proxy_discoverer=discoverer,
                    opener=opener,
                    run=lambda *a, **k: _cp(a[0] if a else [], 0, '', ''),
                )
            self.assertTrue(result['installed_now'])
            return dict(seen)

        got = run_case(lambda run: ep)
        self.assertIs(got['manifest'], ep)
        self.assertIs(got['pkg'], ep)

        def exploding(run):
            raise RuntimeError('discovery failed')

        got = run_case(exploding)
        self.assertIsNone(got['manifest'])
        self.assertIsNone(got['pkg'])

        called = []
        got = run_case(lambda run: called.append(1) or ep, opener=object())
        self.assertEqual(called, [])
        self.assertIsNone(got['manifest'])

    def test_curl_transport_uses_stall_detection_and_generous_pkg_ceiling(self):
        pkg_url = 'https://github.com/InterceptSuite/ProxyBridge/releases/download/v1/ProxyBridge.pkg'
        cmds = []

        def fake_curl(cmd, **kwargs):
            cmds.append((cmd, kwargs))
            Path(cmd[cmd.index('-o') + 1]).write_bytes(b'pkg')
            return _cp(cmd, 0, f'200\n\n{cmd[-1]}'.encode('utf-8'), b'')

        ep = pd.parse_proxy_spec('socks5://127.0.0.1:7891')
        pg._download_pkg(pkg_url, self.home / 'p.pkg', proxy_endpoint=ep, run=fake_curl)
        cmd, kwargs = cmds[-1]
        self.assertEqual(cmd[cmd.index('--max-time') + 1], str(int(pg.PKG_DOWNLOAD_MAX_SECONDS)))
        self.assertEqual(cmd[cmd.index('--speed-limit') + 1], '1024')
        self.assertEqual(cmd[cmd.index('--speed-time') + 1], '30')
        self.assertGreater(kwargs['timeout'], pg.PKG_DOWNLOAD_MAX_SECONDS)

        # Small metadata fetches keep the short ceiling
        manifest = json.dumps({'macos': {'version': '1', 'download': pkg_url}}).encode('utf-8')

        def fake_manifest_curl(cmd, **kwargs):
            cmds.append((cmd, kwargs))
            Path(cmd[cmd.index('-o') + 1]).write_bytes(manifest)
            return _cp(cmd, 0, f'200\n\n{cmd[-1]}'.encode('utf-8'), b'')

        pg.fetch_proxybridge_manifest(proxy_endpoint=ep, run=fake_manifest_curl)
        cmd, _ = cmds[-1]
        self.assertEqual(cmd[cmd.index('--max-time') + 1], '15')
        self.assertEqual(cmd[cmd.index('--speed-time') + 1], '15')

        # No proxy discovered (e.g. TUN direct) + urllib TLS failure -> curl fallback keeps the pkg ceiling
        transport_error = pg.download_file_with_fallback.__globals__['_DownloadTransportError']
        with patch('guard.core.download_file_verified', side_effect=transport_error('TLS handshake timed out')):
            pg._download_pkg(pkg_url, self.home / 'direct.pkg', run=fake_curl)
        cmd, kwargs = cmds[-1]
        self.assertNotIn('--proxy', cmd)
        self.assertEqual(cmd[cmd.index('--max-time') + 1], str(int(pg.PKG_DOWNLOAD_MAX_SECONDS)))
        self.assertGreater(kwargs['timeout'], pg.PKG_DOWNLOAD_MAX_SECONDS)

    def test_urllib_transport_is_atomic_and_classifies_stream_errors(self):
        from guard import core as gc

        class _Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self.close()

        class _Resetting(_Resp):
            def read(self, n=-1):
                raise ConnectionResetError('connection reset by peer')

        class _Opener:
            def __init__(self, resp):
                self.resp = resp

            def open(self, req, timeout=None):
                return self.resp

        url = 'https://github.com/InterceptSuite/ProxyBridge/releases/download/v1/ProxyBridge.pkg'
        work = self.home / 'dl'
        work.mkdir()
        dest = work / 'ProxyBridge.pkg'
        dest.write_bytes(b'previous-good-copy')

        # Mid-stream reset: transient error, previous file untouched, no partial file left
        with self.assertRaises(gc._DownloadTransportError):
            gc.download_file_verified(url, dest, opener=_Opener(_Resetting(b'')))
        self.assertEqual(dest.read_bytes(), b'previous-good-copy')
        self.assertEqual(sorted(p.name for p in work.iterdir()), ['ProxyBridge.pkg'])

        # Oversize: security error (not transient), previous file untouched, no partial file left
        with self.assertRaises(gc.GuardError) as ctx:
            gc.download_file_verified(url, dest, max_bytes=4, opener=_Opener(_Resp(b'x' * 64)))
        self.assertNotIsInstance(ctx.exception, gc._DownloadTransportError)
        self.assertEqual(dest.read_bytes(), b'previous-good-copy')
        self.assertEqual(sorted(p.name for p in work.iterdir()), ['ProxyBridge.pkg'])

        # SHA mismatch: security error, previous file untouched
        with self.assertRaises(gc.GuardError) as ctx:
            gc.download_file_verified(url, dest, expected_sha256='0' * 64, opener=_Opener(_Resp(b'new')))
        self.assertNotIsInstance(ctx.exception, gc._DownloadTransportError)
        self.assertEqual(dest.read_bytes(), b'previous-good-copy')

        # Success replaces atomically
        digest = gc.download_file_verified(url, dest, opener=_Opener(_Resp(b'fresh')))
        self.assertEqual(dest.read_bytes(), b'fresh')
        self.assertEqual(len(digest), 64)
        self.assertEqual(sorted(p.name for p in work.iterdir()), ['ProxyBridge.pkg'])

        # If mkstemp fails, open response handle must still be closed
        tracked_resp = _Resp(b'x')
        with patch.object(gc.tempfile, 'mkstemp', side_effect=OSError('disk full')):
            with self.assertRaises(gc.GuardError):
                gc.download_file_verified(url, dest, opener=_Opener(tracked_resp))
        self.assertTrue(tracked_resp.closed)

        # Multi-hop curl redirects share one global deadline budget
        hop_max_times = []
        clock = iter([100.0, 100.0, 140.0])

        def fake_redirect_curl(cmd, **kwargs):
            hop_max_times.append(int(cmd[cmd.index('--max-time') + 1]))
            if len(hop_max_times) == 1:
                return _cp(cmd, 0, f'302\nhttps://objects.githubusercontent.com/p.pkg\n{cmd[-1]}'.encode('utf-8'), b'')
            Path(cmd[cmd.index('-o') + 1]).write_bytes(b'ok')
            return _cp(cmd, 0, f'200\n\n{cmd[-1]}'.encode('utf-8'), b'')

        with patch.object(gc.time, 'monotonic', side_effect=lambda: next(clock)):
            gc._download_file_via_curl(url, work / 'hop.pkg', timeout=60.0, max_total_time=100.0, run=fake_redirect_curl)
        self.assertEqual(hop_max_times, [100, 60])

    def test_launchagent_plist_and_uninstall_preserve_custom_proxy_unless_requested(self):
        plist_bytes = pg.build_launchagent_plist(self.home)
        parsed = plistlib.loads(plist_bytes)
        self.assertEqual(parsed['Label'], pg.LABEL)
        self.assertTrue(parsed['KeepAlive'])
        self.assertEqual(parsed['EnvironmentVariables']['HOME'], str(self.home))

        rt = pg.runtime_dir_for_home(self.home)
        (rt / 'guard').mkdir(parents=True)
        (rt / 'guard/proxy_guard.py').write_text('# stub\n')
        plist = pg.plist_path_for_home(self.home)
        plist.parent.mkdir(parents=True)
        plist.write_bytes(plist_bytes)
        custom = pg.custom_proxy_file(self.home)
        custom.write_text('7897\n')
        (self.home / 'Applications/agy update.app').mkdir(parents=True)

        with patch('builtins.print'), patch.object(pg, 'unload_launchagent'):
            pg._cmd_uninstall(self.home, remove_state=False, remove_helpers=True)
        self.assertFalse(plist.exists())
        self.assertFalse(rt.exists())
        self.assertFalse((self.home / 'Applications/agy update.app').exists())
        self.assertTrue(custom.exists())

    def test_localized_exit_update_prompt_skips_official_and_handles_localized(self):
        # CE-01: real Antigravity.app bundle has Contents/MacOS/Antigravity (NO ProxyBridge binary!)
        app = self.home / 'Antigravity.app'
        (app / 'Contents/MacOS').mkdir(parents=True)
        (app / 'Contents/Info.plist').write_bytes(
            plistlib.dumps(
                {
                    'CFBundleIdentifier': 'com.google.antigravity',
                    'CFBundleExecutable': 'Antigravity',
                    'CFBundleShortVersionString': '2.36.0',
                }
            )
        )
        (app / 'Contents/MacOS/Antigravity').write_text('#!/bin/sh\n')

        # 1. No cache -> no_cache
        self.assertEqual(pg.maybe_handle_localized_exit_update(self.home, app_path=app), 'no_cache')

        # Create staged ShipIt cache marker
        staged = self.home / 'Library/Caches/com.google.antigravity.ShipIt/Antigravity.app'
        staged.mkdir(parents=True)

        # 2. Intact official Google signature -> verify_app_signature runs real codesign flow & returns official_app
        codesign_calls = []

        def official_signed_run(cmd, **kwargs):
            if cmd[0] == '/usr/bin/codesign':
                codesign_calls.append(cmd)
                if '--verify' in cmd:
                    return _cp(cmd, 0, '', '')
                return _cp(cmd, 0, '', f'Identifier=com.google.antigravity\nTeamIdentifier={pg.GOOGLE_TEAM_ID}\n')
            raise AssertionError(f'Unexpected subprocess call for official app: {cmd}')

        self.assertFalse(pg.is_antigravity_localized(app_path=app, run=official_signed_run))
        self.assertEqual(len(codesign_calls), 2)
        self.assertEqual(
            pg.maybe_handle_localized_exit_update(self.home, app_path=app, run=official_signed_run),
            'official_app',
        )

        # Transient codesign timeout must NOT misclassify official app as localized
        def timeout_run(cmd, **kwargs):
            raise subprocess.TimeoutExpired(cmd, 10.0)

        self.assertFalse(pg.is_antigravity_localized(app_path=app, run=timeout_run))

        # 3. Localized app (broken/ad-hoc signature) -> user clicks skip -> persisted and suppressed on repeat
        token = 'a' * 32

        def fake_skip_run(cmd, **kwargs):
            if cmd[0] == '/usr/bin/codesign':
                return _cp(cmd, 1, '', 'a sealed resource is missing or invalid\n')
            if 'check' in cmd:
                return _cp(cmd, 0, f'READY 2.36.0 2.37.0 {token}\n', '')
            if cmd[0] == '/usr/bin/osascript':
                return _cp(cmd, 0, '跳过此版本\n', '')
            return _cp(cmd, 0, '', '')

        self.assertTrue(pg.is_antigravity_localized(app_path=app, run=fake_skip_run))
        self.assertEqual(
            pg.maybe_handle_localized_exit_update(self.home, app_path=app, run=fake_skip_run),
            'skipped',
        )
        self.assertEqual(pg.read_skipped_update_version(self.home), '2.37.0')
        self.assertEqual(
            pg.maybe_handle_localized_exit_update(self.home, app_path=app, run=fake_skip_run),
            'skipped_before',
        )

        # 4. Newer version arrives -> user clicks upgrade -> runs install with exact token
        install_cmds = []

        def fake_upgrade_run(cmd, **kwargs):
            if cmd[0] == '/usr/bin/codesign':
                return _cp(cmd, 0, '', 'TeamIdentifier=not set\n')
            if 'check' in cmd:
                return _cp(cmd, 0, f'READY 2.36.0 2.38.0 {token}\n', '')
            if 'install' in cmd:
                install_cmds.append(cmd)
                return _cp(cmd, 0, 'OK 2.38.0\n', '')
            if cmd[0] == '/usr/bin/osascript':
                return _cp(cmd, 0, '立即安全升级\n', '')
            return _cp(cmd, 0, '', '')

        self.assertTrue(pg.is_antigravity_localized(app_path=app, run=fake_upgrade_run))
        self.assertEqual(
            pg.maybe_handle_localized_exit_update(self.home, app_path=app, run=fake_upgrade_run),
            'upgraded',
        )
        self.assertEqual(len(install_cmds), 1)
        self.assertEqual(install_cmds[0][-2:], ['install', token])

    def test_set_proxy_symlink_guard_stale_pid_safety_and_restore_ready_cli(self):
        # CE-04: symlink proxy.txt must be refused without touching external target
        victim = self.home / 'external-victim.txt'
        victim.write_text('do-not-overwrite\n', encoding='utf-8')
        proxy_file = pg.custom_proxy_file(self.home)
        proxy_file.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(victim, proxy_file)
        with self.assertRaises(pg.GuardError):
            pg._cmd_set_proxy(self.home, '7897', False)
        self.assertEqual(victim.read_text(encoding='utf-8'), 'do-not-overwrite\n')
        proxy_file.unlink()

        # CE-05: stale guard.pid pointing to an unrelated process must NEVER be killed by SIGUSR1/SIGTERM
        sleeper = subprocess.Popen(['/bin/sleep', '30'])
        try:
            pg.pid_file_path(self.home).write_text(f'{sleeper.pid}\n', encoding='ascii')
            lock_fd = os.open(
                str(state_root(self.home) / 'guard.lock'),
                os.O_CREAT | os.O_RDWR,
                0o600,
            )
            try:
                import fcntl
                # Even if a foreign process holds guard.lock, ps command check must block signaling
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with patch('builtins.print'):
                    self.assertEqual(pg._cmd_set_proxy(self.home, '7897', False), 0)
                self.assertIsNone(sleeper.poll())
                self.assertEqual(pg.custom_proxy_file(self.home).read_text(encoding='utf-8'), '7897\n')

                with patch('builtins.print'), patch.object(pg, 'unload_launchagent'):
                    self.assertEqual(pg._cmd_uninstall(self.home, remove_state=False, remove_helpers=False), 0)
                self.assertIsNone(sleeper.poll())
            finally:
                os.close(lock_fd)
        finally:
            sleeper.terminate()
            sleeper.wait(timeout=5)

        # CE-03: _cmd_update handles RESTORE_READY cleanly with exit 0 and redacts raw token
        secret_token = 'f' * 32
        buf = io.StringIO()
        with patch.object(pg, 'run_updater_command', return_value=f'RESTORE_READY 2.36.0 {secret_token}'), patch(
            'sys.stdout', buf
        ):
            rc = pg._cmd_update(self.home)
        self.assertEqual(rc, 0)
        rendered = buf.getvalue()
        self.assertIn('2.36.0', rendered)
        self.assertIn('RESTORE_READY', rendered)
        self.assertNotIn(secret_token, rendered)

    def test_transient_health_miss_avoids_flapping_and_second_miss_tears_down(self):
        curl_ok = [True]

        class _SimpleBridge:
            def __init__(self):
                self.endpoint = None
                self.pid = None
                self.stderr_tail = []
                self._running = False

            def is_running(self):
                return self._running

            def start(self, endpoint, startup_grace=0.4):
                self.endpoint = endpoint
                self.pid = 7777
                self._running = True
                return True

            def stop(self, grace_seconds=6.0):
                self._running = False
                self.endpoint = None
                self.pid = None

        def fake_run(cmd, **kwargs):
            if cmd[0] == '/bin/ps':
                return _cp(cmd, 0, '101 /Applications/Other.app/Other\n', '')
            if cmd[0] == '/usr/bin/systemextensionsctl':
                return _cp(cmd, 0, f'*\t*\tL4HJT32Z59\t{pg.PROXYBRIDGE_EXTENSION_ID} [activated enabled]\n', '')
            if cmd[0] == '/usr/sbin/networksetup':
                if '-listallnetworkservices' in cmd:
                    return _cp(cmd, 0, 'Wi-Fi\n', '')
                return _cp(cmd, 0, '\n'.join(pd.REQUIRED_BYPASS_DOMAINS) + '\n', '')
            if cmd[0] == '/usr/sbin/scutil':
                return _cp(cmd, 0, '<dictionary> {\n HTTPEnable : 1\n HTTPProxy : 127.0.0.1\n HTTPPort : 7897\n}\n', '')
            if cmd[0] == '/sbin/route':
                return _cp(cmd, 0, 'interface: en0\n', '')
            if cmd[0] == '/usr/bin/curl':
                return _cp(cmd, 0 if curl_ok[0] else 28, b'204' if curl_ok[0] else b'000', b'')
            return _cp(cmd, 0, '', '')

        bridge = _SimpleBridge()
        sup = pg.ProxyGuardSupervisor(
            home=self.home,
            bridge=bridge,
            run=fake_run,
            port_checker=lambda h, p: p == 7897,
            fast_interval=0.1,
            health_interval=0.0,
            enable_localized_exit_prompt=False,
        )
        with patch.object(pg, 'verify_app_signature', return_value=(True, 'ok')):
            self.assertEqual(sup.step(), 'active')
            # First transient probe timeout with open TCP port -> stays active (no flap!)
            curl_ok[0] = False
            self.assertEqual(sup.step(), 'active')
            self.assertTrue(bridge.is_running())
            # Second consecutive miss -> tears down cleanly
            sup._last_health_check = 0.0
            self.assertEqual(sup.step(), 'no_proxy')
            self.assertFalse(bridge.is_running())

    def test_mixed_port_single_slow_http_probe_does_not_flap_to_socks(self):
        http_ok = [True]
        starts = []

        class _CountingBridge:
            def __init__(self):
                self.endpoint = None
                self.pid = None
                self.stderr_tail = []
                self._running = False

            def is_running(self):
                return self._running

            def start(self, endpoint, startup_grace=0.4):
                starts.append(endpoint.scheme)
                self.endpoint = endpoint
                self.pid = 8888
                self._running = True
                return True

            def stop(self, grace_seconds=6.0):
                self._running = False
                self.endpoint = None
                self.pid = None

        scutil = (
            '<dictionary> {\n HTTPEnable : 1\n HTTPProxy : 127.0.0.1\n HTTPPort : 12000\n'
            ' SOCKSEnable : 1\n SOCKSProxy : 127.0.0.1\n SOCKSPort : 12000\n}\n'
        )

        def fake_run(cmd, **kwargs):
            if cmd[0] == '/bin/ps':
                return _cp(cmd, 0, '101 /Applications/Other.app/Other\n', '')
            if cmd[0] == '/usr/bin/systemextensionsctl':
                return _cp(cmd, 0, f'*\t*\tL4HJT32Z59\t{pg.PROXYBRIDGE_EXTENSION_ID} [activated enabled]\n', '')
            if cmd[0] == '/usr/sbin/networksetup':
                if '-listallnetworkservices' in cmd:
                    return _cp(cmd, 0, 'Wi-Fi\n', '')
                return _cp(cmd, 0, '\n'.join(pd.REQUIRED_BYPASS_DOMAINS) + '\n', '')
            if cmd[0] == '/usr/sbin/scutil':
                return _cp(cmd, 0, scutil, '')
            if cmd[0] == '/sbin/route':
                return _cp(cmd, 0, 'interface: en0\n', '')
            if cmd[0] == '/usr/bin/curl':
                proxy = cmd[cmd.index('--proxy') + 1] if '--proxy' in cmd else ''
                ok = proxy.startswith('socks5h://') or (proxy.startswith('http://') and http_ok[0])
                return _cp(cmd, 0 if ok else 28, b'204' if ok else b'000', b'')
            return _cp(cmd, 0, '', '')

        bridge = _CountingBridge()
        sup = pg.ProxyGuardSupervisor(
            home=self.home,
            bridge=bridge,
            run=fake_run,
            port_checker=lambda h, p: p == 12000,
            fast_interval=0.1,
            health_interval=0.0,
            enable_localized_exit_prompt=False,
        )
        with patch.object(pg, 'verify_app_signature', return_value=(True, 'ok')):
            self.assertEqual(sup.step(), 'active')
            self.assertEqual(bridge.endpoint.scheme, 'http')
            # One slow HTTP probe on the mixed port must NOT switch to SOCKS5
            http_ok[0] = False
            self.assertEqual(sup.step(), 'active')
            self.assertEqual(bridge.endpoint.scheme, 'http')
            # HTTP recovers -> keep HTTP, no extra ProxyBridge restarts
            http_ok[0] = True
            for _ in range(3):
                sup._last_health_check = 0.0
                self.assertEqual(sup.step(), 'active')
            self.assertEqual(bridge.endpoint.scheme, 'http')
            self.assertEqual(starts, ['http'])
            # HTTP really broken twice in a row -> re-discovery may legitimately move to SOCKS5
            http_ok[0] = False
            sup._last_health_check = 0.0
            self.assertEqual(sup.step(), 'active')
            sup._last_health_check = 0.0
            self.assertEqual(sup.step(), 'active')
            self.assertEqual(bridge.endpoint.scheme, 'socks5')
            self.assertEqual(starts, ['http', 'socks5'])

    def test_verify_app_signature_tolerates_only_outer_finder_info(self):
        app = self.home / 'ProxyBridge.app'
        (app / 'Contents/MacOS').mkdir(parents=True)
        (app / 'Contents/MacOS/ProxyBridge').write_text('#!/bin/sh\n')
        detritus_msg = f'{app}: resource fork, Finder information, or similar detritus not allowed\n'

        def make_runner(detail_stderr, deep_rc=0, team_id=pg.PROXYBRIDGE_TEAM_ID):
            def _run(cmd, **kwargs):
                if '--strict' in cmd and '-vv' not in cmd:
                    return _cp(cmd, 1, '', detritus_msg)
                if '--strict' in cmd and '-vv' in cmd:
                    return _cp(cmd, 1, '', detail_stderr)
                if '--verify' in cmd:
                    return _cp(cmd, deep_rc, '', '' if deep_rc == 0 else 'invalid signature\n')
                return _cp(cmd, 0, '', f'TeamIdentifier={team_id}\n')
            return _run

        # 1. Outer com.apple.FinderInfo + valid deep signature + matching TeamID -> ok
        ok_detail = f'{detritus_msg}file with invalid attached data: Disallowed xattr com.apple.FinderInfo found on {app}\n'
        self.assertEqual(
            pg.verify_app_signature(app_path=app, run=make_runner(ok_detail)),
            (True, 'ok'),
        )

        # 2. Outer com.apple.ResourceFork -> still rejected
        rf_detail = f'{detritus_msg}file with invalid attached data: Disallowed xattr com.apple.ResourceFork found on {app}\n'
        self.assertEqual(
            pg.verify_app_signature(app_path=app, run=make_runner(rf_detail)),
            (False, 'signature_invalid'),
        )

        # 3. com.apple.FinderInfo on a nested binary -> still rejected
        nested_detail = (
            f'{detritus_msg}file with invalid attached data: '
            f'Disallowed xattr com.apple.FinderInfo found on {app}/Contents/MacOS/ProxyBridge\n'
        )
        self.assertEqual(
            pg.verify_app_signature(app_path=app, run=make_runner(nested_detail)),
            (False, 'signature_invalid'),
        )

        # 4. Outer com.apple.FinderInfo but deep signature fails -> still rejected
        self.assertEqual(
            pg.verify_app_signature(app_path=app, run=make_runner(ok_detail, deep_rc=1)),
            (False, 'signature_invalid'),
        )

        # 5. Outer com.apple.FinderInfo but wrong TeamID -> still rejected
        self.assertEqual(
            pg.verify_app_signature(app_path=app, run=make_runner(ok_detail, team_id='BADTEAM123')),
            (False, 'team_mismatch:BADTEAM123'),
        )

    def test_list_network_services_handles_timeout(self):
        def timeout_run(cmd, **kwargs):
            raise subprocess.TimeoutExpired(cmd, 5.0)

        self.assertEqual(pd.list_network_services(run=timeout_run), [])

    def test_supervisor_throttles_app_signature_verify_while_active(self):
        class _ActiveBridge:
            def __init__(self):
                self.endpoint = None
                self.pid = None

            def is_running(self):
                return self.endpoint is not None

            def start(self, endpoint):
                self.endpoint = endpoint
                self.pid = 4242
                return True

            def stop(self):
                self.endpoint = None
                self.pid = None

        ep = pd.ProxyEndpoint(scheme='http', host='127.0.0.1', port=12000, source='scutil-http')
        sup = pg.ProxyGuardSupervisor(
            home=self.home,
            bridge=_ActiveBridge(),
            port_checker=lambda _h, _p: True,
            health_interval=30.0,
        )
        with patch.object(pg, 'read_scutil_proxy', return_value='HTTPEnable : 1'), \
             patch.object(pg, 'repair_bypass_domains', return_value={'repaired': [], 'errors': {}}), \
             patch.object(pg, 'inspect_running_processes', return_value=([], False, False)), \
             patch.object(pg, 'verify_app_signature', return_value=(True, 'ok')) as mock_verify, \
             patch.object(pg, 'check_extension_status', return_value='enabled'), \
             patch.object(pg, 'detect_tun_vpn', return_value=None), \
             patch.object(pg, 'discover_proxy', return_value=(ep, 'proxy')), \
             patch.object(pg, 'probe_endpoint_via_curl', return_value=True):
            self.assertEqual(sup.step(), 'active')
            self.assertEqual(mock_verify.call_count, 1)
            # Immediate second tick while active & unchanged must reuse recent verification
            self.assertEqual(sup.step(), 'active')
            self.assertEqual(mock_verify.call_count, 1)
            # After health_interval elapses, re-verify
            sup._last_app_verify_at = 0.0
            self.assertEqual(sup.step(), 'active')
            self.assertEqual(mock_verify.call_count, 2)


if __name__ == '__main__':
    unittest.main()

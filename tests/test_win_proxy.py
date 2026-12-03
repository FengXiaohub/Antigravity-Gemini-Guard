import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from common import proxy_discovery as pd  # noqa: E402
from common import win_proxy as wp  # noqa: E402
from guard import core as gc  # noqa: E402


def _cp(args, returncode=0, stdout=b'', stderr=b''):
    return subprocess.CompletedProcess(args, returncode, stdout, stderr)


class WindowsProxyParsingTests(unittest.TestCase):
    def test_parse_unified_and_per_protocol_proxy_server(self):
        self.assertEqual(wp.parse_windows_proxy_server('127.0.0.1:7897', proxy_enable=0), [])

        unified = wp.parse_windows_proxy_server('127.0.0.1:7897', proxy_enable=1)
        self.assertEqual([(e.scheme, e.host, e.port) for e in unified], [('http', '127.0.0.1', 7897)])

        trailing_semi = wp.parse_windows_proxy_server('127.0.0.1:7897;', proxy_enable=1)
        self.assertEqual([(e.scheme, e.host, e.port) for e in trailing_semi], [('http', '127.0.0.1', 7897)])

        socks_u = wp.parse_windows_proxy_server('socks5://[::1]:10808', proxy_enable=1)
        self.assertEqual([(e.scheme, e.host, e.port) for e in socks_u], [('socks5', '::1', 10808)])

        split = wp.parse_windows_proxy_server(
            'http=localhost:7897;https=127.0.0.1:7897;socks=127.0.0.1:7898;ftp=127.0.0.1:2121',
            proxy_enable=1,
        )
        self.assertEqual(
            [(e.scheme, e.host, e.port, e.source) for e in split],
            [
                ('http', '127.0.0.1', 7897, 'winreg-http'),
                ('socks5', '127.0.0.1', 7898, 'winreg-socks'),
            ],
        )

        # Remote / non-loopback proxies must be rejected
        self.assertEqual(wp.parse_windows_proxy_server('192.168.1.20:7897', proxy_enable=1), [])
        self.assertEqual(wp.parse_windows_proxy_server('http=8.8.8.8:8080;socks=10.0.0.1:1080', proxy_enable=1), [])

    def test_normalize_and_repair_proxy_override_preserves_private_domains(self):
        broken = '192.168.*, *.corp.secret.internal，10.0.0.0/8\n<local>;localhost'
        normalized = wp.normalize_windows_proxy_override(broken)
        parts = normalized.split(';')
        self.assertEqual(parts[-1], '<local>')
        self.assertIn('*.corp.secret.internal', parts)
        for req in ('localhost', '127.*', '127.0.0.1', '[::1]', '<local>'):
            self.assertIn(req, parts)

        written = []
        notified = []

        def fake_reader():
            return {
                'ProxyEnable': 1,
                'ProxyServer': '127.0.0.1:7897',
                'ProxyOverride': '*.corp.secret.internal,localhost',
                'AutoConfigURL': '',
            }

        def fake_writer(val):
            written.append(val)

        def fake_notify():
            notified.append(True)
            return True

        res = wp.repair_windows_proxy_override(
            reg_reader=fake_reader,
            reg_writer=fake_writer,
            notify_wininet=fake_notify,
        )
        self.assertTrue(res['repaired'])
        self.assertIsNone(res['error'])
        self.assertEqual(len(written), 1)
        self.assertEqual(len(notified), 1)
        self.assertIn('*.corp.secret.internal', written[0])
        # Never leak private intranet domains into summary or logs
        self.assertNotIn('corp.secret.internal', json.dumps(res))

        # Idempotent on already-normalized value
        res2 = wp.repair_windows_proxy_override(
            reg_reader=lambda: {'ProxyOverride': written[0]},
            reg_writer=fake_writer,
            notify_wininet=fake_notify,
        )
        self.assertFalse(res2['repaired'])
        self.assertEqual(len(written), 1)

    def test_tun_vpn_adapter_classification(self):
        positives = (
            (wp.IF_TYPE_PROP_VIRTUAL, 'Clash', 'Wintun Userspace Tunnel'),
            (wp.IF_TYPE_PROP_VIRTUAL, 'wg0', 'WireGuard Tunnel'),
            (wp.IF_TYPE_ETHERNET_CSMACD, 'TAP-Windows', 'TAP-Windows Adapter V9'),
            (wp.IF_TYPE_PPP, 'Work Dialup', 'WAN Miniport (PPTP)'),
            (wp.IF_TYPE_PROP_VIRTUAL, 'Mihomo', 'sing-box tun'),
            (wp.IF_TYPE_PROP_VIRTUAL, 'LetsVPN', 'LetsVPN Virtual Adapter'),
            (wp.IF_TYPE_TUNNEL, 'Tunnel0', 'OpenVPN Data Channel Offload'),
        )
        for if_type, name, desc in positives:
            with self.subTest(name=name, desc=desc):
                self.assertTrue(wp.is_tun_vpn_adapter(if_type, name, desc))

        negatives = (
            (wp.IF_TYPE_ETHERNET_CSMACD, 'Ethernet', 'Intel(R) I225-V Gigabit Network Connection'),
            (71, 'Wi-Fi', 'Intel(R) Wi-Fi 6E AX211'),
            (wp.IF_TYPE_ETHERNET_CSMACD, 'vEthernet (WSL)', 'Hyper-V Virtual Ethernet Adapter'),
            (wp.IF_TYPE_ETHERNET_CSMACD, 'vEthernet (Default Switch)', 'Hyper-V Virtual Ethernet Adapter'),
            (wp.IF_TYPE_TUNNEL, 'Teredo Tunneling Pseudo-Interface', 'Microsoft Teredo Tunneling Adapter'),
            (wp.IF_TYPE_TUNNEL, 'isatap', 'Microsoft ISATAP Adapter'),
            (wp.IF_TYPE_SOFTWARE_LOOPBACK, 'Loopback Pseudo-Interface 1', 'Software Loopback Interface 1'),
            (wp.IF_TYPE_ETHERNET_CSMACD, 'VMware Network Adapter VMnet8', 'VMware Virtual Ethernet Adapter'),
        )
        for if_type, name, desc in negatives:
            with self.subTest(name=name, desc=desc):
                self.assertFalse(wp.is_tun_vpn_adapter(if_type, name, desc))

    def test_probe_passes_credentials_only_via_stdin_and_uses_nul(self):
        recorded = []

        def fake_run(cmd, **kwargs):
            recorded.append((cmd, kwargs))
            return _cp(cmd, 0, b'204', b'')

        ep = pd.parse_proxy_spec('socks5://winuser:SuperSecret!@127.0.0.1:10808')
        self.assertTrue(wp.probe_endpoint_windows(ep, run=fake_run, curl_path=r'C:\Windows\System32\curl.exe'))
        self.assertEqual(len(recorded), 1)
        cmd, kwargs = recorded[0]
        joined = ' '.join(cmd)
        self.assertIn('NUL', cmd)
        self.assertNotIn('/dev/null', cmd)
        self.assertNotIn('winuser', joined)
        self.assertNotIn('SuperSecret!', joined)
        self.assertIn('-K -', joined)
        self.assertEqual(kwargs['input'], b'proxy-user = "winuser:SuperSecret!"\n')

    def test_discover_priority_tun_yield_and_socks_fallback(self):
        # 1. Registry HTTP port actually speaking SOCKS5 falls back cleanly
        def socks_run(cmd, **kwargs):
            if '--proxy' in cmd and cmd[cmd.index('--proxy') + 1] == 'socks5h://127.0.0.1:51000':
                return _cp(cmd, 0, b'204', b'')
            return _cp(cmd, 7, b'000', b'')

        ep, mode = wp.discover_windows_proxy(
            settings={'ProxyEnable': 1, 'ProxyServer': '127.0.0.1:51000'},
            route_inspector=lambda: (wp.IF_TYPE_ETHERNET_CSMACD, 'Ethernet', 'Realtek PCIe'),
            run=socks_run,
            port_checker=lambda h, p: p == 51000,
            curl_path='curl.exe',
        )
        self.assertEqual(mode, 'proxy')
        self.assertIsNotNone(ep)
        self.assertEqual((ep.scheme, ep.port), ('socks5', 51000))

        # 2. When registry proxy is off and Wintun VPN owns default route + direct works, yield to VPN!
        def vpn_run(cmd, **kwargs):
            if '--noproxy' in cmd:
                return _cp(cmd, 0, b'204', b'')
            return _cp(cmd, 0, b'204', b'')

        ep2, mode2 = wp.discover_windows_proxy(
            settings={'ProxyEnable': 0, 'ProxyServer': ''},
            route_inspector=lambda: (wp.IF_TYPE_PROP_VIRTUAL, 'Clash', 'Wintun Userspace Tunnel'),
            run=vpn_run,
            port_checker=lambda h, p: p == 7897,
            curl_path='curl.exe',
        )
        self.assertIsNone(ep2)
        self.assertEqual(mode2, 'vpn_direct')

        # 3. PAC-only (ProxyEnable=0) falls through to Tier 3 common ports when no TUN VPN
        def tier3_run(cmd, **kwargs):
            if '--proxy' in cmd and cmd[cmd.index('--proxy') + 1] == 'http://127.0.0.1:12334':
                return _cp(cmd, 0, b'204', b'')
            return _cp(cmd, 7, b'000', b'')

        ep3, mode3 = wp.discover_windows_proxy(
            settings={'ProxyEnable': 0, 'ProxyServer': '', 'AutoConfigURL': 'http://127.0.0.1:7890/pac'},
            route_inspector=lambda: (wp.IF_TYPE_ETHERNET_CSMACD, 'Ethernet', 'Intel Ethernet'),
            run=tier3_run,
            port_checker=lambda h, p: p == 12334,
            curl_path='curl.exe',
        )
        self.assertEqual(mode3, 'proxy')
        self.assertEqual((ep3.scheme, ep3.port, ep3.source), ('http', 12334, 'port-scan'))

    def test_bare_loopback_credential_redaction_and_malformed_scheme_rejection(self):
        redacted = gc.sanitize_line('upstream error alice:Secret123@127.0.0.1:7897 timed out')
        self.assertNotIn('alice', redacted)
        self.assertNotIn('Secret123', redacted)
        self.assertIn('***@127.0.0.1:7897', redacted)

        # Password itself containing '@' in bare loopback spec must also be redacted, and stay idempotent
        at_pw = gc.sanitize_line('connect error bob:P@ss@w0rd!@127.0.0.1:10808 failed')
        self.assertNotIn('bob', at_pw)
        self.assertNotIn('P@ss@w0rd!', at_pw)
        self.assertIn('***@127.0.0.1:10808', at_pw)
        already = 'upstream error socks5://***@127.0.0.1:10808 failed'
        self.assertEqual(gc.sanitize_line(already), already)

        with self.assertRaisesRegex(ValueError, 'malformed proxy scheme'):
            pd.parse_proxy_spec('socks5:alice:SecretPw@127.0.0.1:1080')
        with self.assertRaisesRegex(ValueError, 'malformed proxy scheme'):
            pd.parse_proxy_spec('http:127.0.0.1:7897')

    def test_proxy_enable_tolerant_parsing_and_proxyoverride_backup_restore(self):
        import tempfile

        for raw, expected in (
            (1, 1),
            (0, 0),
            (True, 1),
            (b'\x01\x00\x00\x00', 1),
            (b'\x00\x00\x00\x00', 0),
            (b'', 0),
            ('1', 1),
            ('yes', 0),
            ('true', 1),
            (None, 0),
        ):
            parsed = wp.read_windows_internet_settings(reg_reader=lambda v=raw: {'ProxyEnable': v})
            self.assertEqual(parsed['ProxyEnable'], expected, f'raw={raw!r}')

        with tempfile.TemporaryDirectory(prefix='win-po-test-') as td:
            state_dir = Path(td)
            reg_state = {
                'ProxyEnable': 0,
                'ProxyServer': '',
                'ProxyOverride': '*.corp.example',
                'AutoConfigURL': '',
            }
            writes = []

            def writer(val):
                writes.append(val)
                reg_state['ProxyOverride'] = val

            # ProxyEnable=0 and no PAC -> must NOT mutate ProxyOverride
            res_skip = wp.repair_windows_proxy_override(
                reg_reader=lambda: dict(reg_state),
                reg_writer=writer,
                notify_wininet=lambda: True,
                state_dir=state_dir,
            )
            self.assertFalse(res_skip['repaired'])
            self.assertEqual(res_skip.get('skipped_reason'), 'proxy_disabled')
            self.assertEqual(writes, [])

            # Explicit <-loopback> (e.g. Fiddler) -> must NOT override user intent
            reg_state['ProxyEnable'] = 1
            reg_state['ProxyOverride'] = '<-loopback>;*.corp.example'
            res_fiddler = wp.repair_windows_proxy_override(
                reg_reader=lambda: dict(reg_state),
                reg_writer=writer,
                notify_wininet=lambda: True,
                state_dir=state_dir,
            )
            self.assertFalse(res_fiddler['repaired'])
            self.assertEqual(res_fiddler.get('skipped_reason'), 'explicit_no_loopback')
            self.assertEqual(writes, [])

            # Active proxy without <-loopback> -> repairs and backs up original
            reg_state['ProxyOverride'] = '*.corp.example'
            res_ok = wp.repair_windows_proxy_override(
                reg_reader=lambda: dict(reg_state),
                reg_writer=writer,
                notify_wininet=lambda: True,
                state_dir=state_dir,
            )
            self.assertTrue(res_ok['repaired'])
            self.assertTrue(wp.proxy_override_backup_path(state_dir).is_file())

            # Restore when unmodified externally -> restores exact original value
            restored = wp.restore_windows_proxy_override(
                state_dir,
                reg_reader=lambda: dict(reg_state),
                reg_writer=writer,
                notify_wininet=lambda: True,
            )
            self.assertTrue(restored['restored'])
            self.assertEqual(reg_state['ProxyOverride'], '*.corp.example')
            self.assertFalse(wp.proxy_override_backup_path(state_dir).exists())

            # Repair again, then modify externally -> restore must NOT clobber external edit
            wp.repair_windows_proxy_override(
                reg_reader=lambda: dict(reg_state),
                reg_writer=writer,
                notify_wininet=lambda: True,
                state_dir=state_dir,
            )
            reg_state['ProxyOverride'] = '*.user-edited.local;localhost'
            restored2 = wp.restore_windows_proxy_override(
                state_dir,
                reg_reader=lambda: dict(reg_state),
                reg_writer=writer,
                notify_wininet=lambda: True,
            )
            self.assertFalse(restored2['restored'])
            self.assertEqual(restored2['reason'], 'modified_externally')
            self.assertEqual(reg_state['ProxyOverride'], '*.user-edited.local;localhost')

            # External edit followed by second repair must back up the NEW external value (not stale corpA)
            reg_state['ProxyOverride'] = '*.corpA.local'
            wp.repair_windows_proxy_override(
                reg_reader=lambda: dict(reg_state),
                reg_writer=writer,
                notify_wininet=lambda: True,
                state_dir=state_dir,
            )
            reg_state['ProxyOverride'] = '*.corpB.local'
            wp.repair_windows_proxy_override(
                reg_reader=lambda: dict(reg_state),
                reg_writer=writer,
                notify_wininet=lambda: True,
                state_dir=state_dir,
            )
            restored3 = wp.restore_windows_proxy_override(
                state_dir,
                reg_reader=lambda: dict(reg_state),
                reg_writer=writer,
                notify_wininet=lambda: True,
            )
            self.assertTrue(restored3['restored'])
            self.assertEqual(reg_state['ProxyOverride'], '*.corpB.local')

            # Failed registry write must not create a stale backup file
            reg_state['ProxyOverride'] = '*.corpC.local'
            res_fail = wp.repair_windows_proxy_override(
                reg_reader=lambda: dict(reg_state),
                reg_writer=lambda _v: (_ for _ in ()).throw(OSError('access denied')),
                notify_wininet=lambda: True,
                state_dir=state_dir,
            )
            self.assertFalse(res_fail['repaired'])
            self.assertFalse(wp.proxy_override_backup_path(state_dir).exists())

    def test_pppoe_broadband_and_word_boundary_not_misclassified_as_vpn(self):
        self.assertFalse(wp.is_tun_vpn_adapter(wp.IF_TYPE_PPP, '宽带连接', 'WAN Miniport (PPPOE)'))
        self.assertFalse(wp.is_tun_vpn_adapter(wp.IF_TYPE_PPP, 'Broadband Connection', 'PPPoE Adapter'))
        self.assertFalse(wp.is_tun_vpn_adapter(wp.IF_TYPE_ETHERNET_CSMACD, 'Ethernet 2', 'Fortune Networks USB NIC'))
        self.assertTrue(wp.is_tun_vpn_adapter(wp.IF_TYPE_PPP, 'Office', 'WAN Miniport (PPTP)'))
        self.assertTrue(wp.is_tun_vpn_adapter(wp.IF_TYPE_PPP, 'Office', 'WAN Miniport (L2TP)'))
        self.assertTrue(wp.is_tun_vpn_adapter(wp.IF_TYPE_PROP_VIRTUAL, 'tun0', 'Generic Virtual Adapter'))
        self.assertTrue(wp.is_tun_vpn_adapter(wp.IF_TYPE_PROP_VIRTUAL, 'vpn1', 'Generic Virtual Adapter'))
        self.assertTrue(wp.is_tun_vpn_adapter(wp.IF_TYPE_PROP_VIRTUAL, 'utun0', 'Custom tun adapter'))

    @unittest.skipUnless(os.name == 'nt', 'Real Win32 iphlpapi ABI check runs on Windows')
    def test_real_windows_iphlpapi_route_inspection(self):
        info = wp._inspect_windows_default_route_iphlpapi()
        self.assertIsNotNone(info)
        if_type, alias, desc = info
        self.assertIsInstance(if_type, int)
        self.assertGreater(if_type, 0)
        self.assertTrue(alias or desc)


if __name__ == '__main__':
    unittest.main()

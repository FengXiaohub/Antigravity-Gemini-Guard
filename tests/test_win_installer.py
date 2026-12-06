import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
import xml.etree.ElementTree as ET
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from common import helper_state as hs  # noqa: E402
from common import proxy_discovery as pd  # noqa: E402
from guard import core as gc  # noqa: E402
from windows import win_installer as wi  # noqa: E402


def _cp(args, returncode=0, stdout='', stderr=''):
    return subprocess.CompletedProcess(args, returncode, stdout, stderr)


class _FakeResponse:
    def __init__(self, payload: bytes):
        self._buf = io.BytesIO(payload)

    def read(self, n=-1):
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _FakeOpener:
    def __init__(self, payload: bytes):
        self.payload = payload
        self.urls = []

    def open(self, req, timeout=None):
        self.urls.append(req.full_url)
        return _FakeResponse(self.payload)


class WindowsInstallerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.state_dir = self.base / 'AntigravityGeminiGuard'
        self.pb_dir = self.base / 'ProxyBridge'

    def tearDown(self):
        self.tmp.cleanup()

    def test_architecture_preflight_blocks_arm64_and_x86(self):
        self.assertEqual(wi.check_windows_architecture(env={'PROCESSOR_ARCHITECTURE': 'AMD64'}), 'amd64')
        self.assertEqual(
            wi.check_windows_architecture(
                env={'PROCESSOR_ARCHITECTURE': 'x86', 'PROCESSOR_ARCHITEW6432': 'AMD64'}
            ),
            'amd64',
        )
        with self.assertRaisesRegex(wi.WindowsInstallError, 'ARM64'):
            wi.check_windows_architecture(env={'PROCESSOR_ARCHITECTURE': 'ARM64'})
        with self.assertRaisesRegex(wi.WindowsInstallError, 'x64'):
            wi.check_windows_architecture(env={'PROCESSOR_ARCHITECTURE': 'x86'})

    def test_authenticode_signature_validation(self):
        fake_exe = self.base / 'ProxyBridge-Setup-4.4.0.exe'
        fake_exe.write_bytes(b'MZfake')

        ok_json = json.dumps(
            {
                'Path': str(fake_exe),
                'Status': 'Valid',
                'Subject': 'CN=Sourav Kalal, O=Sourav Kalal, S=Maharashtra, C=IN',
                'Thumbprint': 'ABCDEF0123456789',
            }
        )
        info = wi.verify_authenticode_signature(fake_exe, run=lambda cmd, **kw: _cp(cmd, 0, ok_json))
        self.assertEqual(info['status'], 'Valid')

        bad_status = json.dumps({'Path': str(fake_exe), 'Status': 'NotSigned', 'Subject': '', 'Thumbprint': ''})
        with self.assertRaisesRegex(wi.WindowsInstallError, 'Authenticode'):
            wi.verify_authenticode_signature(fake_exe, run=lambda cmd, **kw: _cp(cmd, 0, bad_status))

        bad_signer = json.dumps(
            {
                'Path': str(fake_exe),
                'Status': 'Valid',
                'Subject': 'CN=Other Publisher, O=Evil Corp',
                'Thumbprint': '1234',
            }
        )
        with self.assertRaisesRegex(wi.WindowsInstallError, '签名者不匹配'):
            wi.verify_authenticode_signature(fake_exe, run=lambda cmd, **kw: _cp(cmd, 0, bad_signer))

    def test_download_file_verified_enforces_allowlist_and_sha256(self):
        payload = b'official-proxybridge-binary-bytes'
        expected = hashlib.sha256(payload).hexdigest()
        dest = self.base / 'setup.exe'

        with self.assertRaises(gc.GuardError):
            gc.download_file_verified('http://github.com/a.exe', dest)
        with self.assertRaises(gc.GuardError):
            gc.download_file_verified('https://evil.example.com/a.exe', dest)

        actual = gc.download_file_verified(
            wi.PROXYBRIDGE_WIN_URL,
            dest,
            expected_sha256=expected,
            opener=_FakeOpener(payload),
        )
        self.assertEqual(actual, expected)
        self.assertTrue(dest.is_file())

        dest2 = self.base / 'bad.exe'
        with self.assertRaisesRegex(gc.GuardError, 'SHA-256 mismatch'):
            gc.download_file_verified(
                wi.PROXYBRIDGE_WIN_URL,
                dest2,
                expected_sha256='0' * 64,
                opener=_FakeOpener(payload),
            )
        self.assertFalse(dest2.exists())

    def test_download_asset_with_proxy_fallback_supports_socks5_auth_and_blocks_evil_redirect(self):
        payload = b'proxy-fetched-proxybridge-setup'
        expected = hashlib.sha256(payload).hexdigest()
        dest = self.base / 'ProxyBridge-Setup-4.4.0.exe'
        ep = pd.parse_proxy_spec('socks5://u1:SecretToken99@127.0.0.1:10808')
        recorded = []

        def fake_curl_hop_ok(cmd, **kwargs):
            recorded.append((cmd, kwargs))
            out_idx = cmd.index('-o') + 1
            url_arg = cmd[-1]
            if url_arg == wi.PROXYBRIDGE_WIN_URL:
                return _cp(
                    cmd,
                    0,
                    b'302\nhttps://release-assets.githubusercontent.com/ProxyBridge-Setup-4.4.0.exe\n'
                    + url_arg.encode('utf-8'),
                    b'',
                )
            Path(cmd[out_idx]).write_bytes(payload)
            return _cp(
                cmd,
                0,
                b'200\n\nhttps://release-assets.githubusercontent.com/ProxyBridge-Setup-4.4.0.exe',
                b'',
            )

        got = wi.download_asset_with_proxy_fallback(
            wi.PROXYBRIDGE_WIN_URL,
            dest,
            expected_sha256=expected,
            proxy_endpoint=ep,
            run=fake_curl_hop_ok,
            curl_path=r'C:\Windows\System32\curl.exe',
        )
        self.assertEqual(got, expected)
        self.assertEqual(dest.read_bytes(), payload)
        self.assertEqual(len(recorded), 2)
        cmd, kwargs = recorded[0]
        joined = ' '.join(cmd)
        self.assertEqual(cmd[1], '-q')
        self.assertIn('--http1.1', cmd)
        self.assertNotIn('-L', cmd)
        self.assertNotIn('-fsSL', cmd)
        self.assertIn('socks5h://127.0.0.1:10808', cmd)
        self.assertIn('--proto-redir', cmd)
        self.assertEqual(cmd[cmd.index('--max-time') + 1], '900')
        self.assertEqual(cmd[cmd.index('--speed-limit') + 1], '1024')
        self.assertEqual(cmd[cmd.index('--speed-time') + 1], '30')
        self.assertNotIn('u1', joined)
        self.assertNotIn('SecretToken99', joined)
        self.assertEqual(kwargs['input'], b'proxy-user = "u1:SecretToken99"\n')

        # Intermediate 302 redirect to untrusted host must be blocked BEFORE any second request
        dest_evil = self.base / 'evil.exe'
        evil_calls = []

        def fake_curl_evil_redirect(cmd, **kwargs):
            evil_calls.append(cmd[-1])
            return _cp(
                cmd,
                0,
                b'302\nhttps://evil.example.com/ProxyBridge-Setup-4.4.0.exe\n' + cmd[-1].encode('utf-8'),
                b'',
            )

        with self.assertRaisesRegex(gc.GuardError, 'untrusted download host'):
            wi.download_asset_with_proxy_fallback(
                wi.PROXYBRIDGE_WIN_URL,
                dest_evil,
                expected_sha256=expected,
                proxy_endpoint=ep,
                run=fake_curl_evil_redirect,
                curl_path=r'C:\Windows\System32\curl.exe',
            )
        self.assertEqual(len(evil_calls), 1)
        self.assertFalse(dest_evil.exists())

    def test_scheduled_task_xml_is_valid_unprivileged_and_battery_safe(self):
        xml_str = wi.build_scheduled_task_xml(
            pythonw_exe=Path(r'C:\Users\A & B\AppData\Local\AntigravityGeminiGuard\python\pythonw.exe'),
            guard_script=Path(r'C:\Users\A & B\AppData\Local\AntigravityGeminiGuard\guard\guard\win_guard.py'),
            working_dir=Path(r'C:\Users\A & B\AppData\Local\AntigravityGeminiGuard\guard'),
            user_id='S-1-5-21-100-200-300-1001',
        )
        root = ET.fromstring(xml_str)
        ns = {'t': 'http://schemas.microsoft.com/windows/2004/02/mit/task'}
        self.assertEqual(root.findtext('.//t:RunLevel', namespaces=ns), 'LeastPrivilege')
        self.assertEqual(root.findtext('.//t:DisallowStartIfOnBatteries', namespaces=ns), 'false')
        self.assertEqual(root.findtext('.//t:StopIfGoingOnBatteries', namespaces=ns), 'false')
        self.assertEqual(root.findtext('.//t:ExecutionTimeLimit', namespaces=ns), 'PT0S')
        self.assertEqual(root.findtext('.//t:Hidden', namespaces=ns), 'true')
        self.assertIn('A & B', root.findtext('.//t:Command', namespaces=ns))
        # Both LogonTrigger and Principal must specify <UserId> in valid Task Scheduler XSD order
        logon = root.find('.//t:LogonTrigger', namespaces=ns)
        principal = root.find('.//t:Principal', namespaces=ns)
        self.assertIsNotNone(logon)
        self.assertIsNotNone(principal)
        self.assertEqual(logon.findtext('t:UserId', namespaces=ns), 'S-1-5-21-100-200-300-1001')
        self.assertEqual(principal.findtext('t:UserId', namespaces=ns), 'S-1-5-21-100-200-300-1001')
        logon_tags = [c.tag.split('}')[-1] for c in logon]
        principal_tags = [c.tag.split('}')[-1] for c in principal]
        self.assertLess(logon_tags.index('Enabled'), logon_tags.index('UserId'))
        self.assertLess(principal_tags.index('UserId'), principal_tags.index('LogonType'))
        self.assertLess(principal_tags.index('LogonType'), principal_tags.index('RunLevel'))

    def test_desktop_shortcut_removal_only_removes_proxybridge_lnk(self):
        user_desk = self.base / 'UserDesktop'
        pub_desk = self.base / 'PublicDesktop'
        user_desk.mkdir()
        pub_desk.mkdir()
        (user_desk / 'ProxyBridge.lnk').write_bytes(b'lnk1')
        (user_desk / 'Antigravity.lnk').write_bytes(b'keep')
        (pub_desk / 'ProxyBridge.lnk').write_bytes(b'lnk2')

        removed = wi.remove_proxybridge_desktop_shortcuts(user_desktop=user_desk, public_desktop=pub_desk)
        self.assertEqual(len(removed), 2)
        self.assertFalse((user_desk / 'ProxyBridge.lnk').exists())
        self.assertFalse((pub_desk / 'ProxyBridge.lnk').exists())
        self.assertTrue((user_desk / 'Antigravity.lnk').exists())

    def test_installer_deploys_runtime_embedded_python_and_uninstalls_cleanly(self):
        src = self.base / 'bundle'
        for rel in wi.REQUIRED_WINDOWS_SOURCE_FILES:
            dst = src / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes((REPO / rel).read_bytes())
        (src / 'runtime-python').mkdir()
        (src / 'runtime-python' / 'python.exe').write_bytes(b'py')
        (src / 'runtime-python' / 'pythonw.exe').write_bytes(b'pyw')

        commands = []

        def fake_run(cmd, **kwargs):
            commands.append(cmd)
            return _cp(cmd, 0, '', '')

        installer = wi.WindowsInstaller(
            state_dir=self.state_dir,
            source=src,
            proxybridge_dir=self.pb_dir,
            activate_system=True,
            ensure_proxybridge=lambda **kw: {'installed_now': True, 'version': '4.4.0', 'service_status': 'running'},
            repair_bypass=lambda: {'repaired': True, 'entry_count': 5, 'had_pac': False, 'error': None},
            detect_apps=lambda: {'gemini': True, 'antigravity': True, 'antigravity_ide': False, 'antigravity_cli': False},
            arch_checker=lambda: 'amd64',
            task_exists_checker=lambda: False,
            run=fake_run,
        )
        with patch('builtins.print'):
            result = installer.install()

        self.assertTrue((self.state_dir / 'python' / 'pythonw.exe').is_file())
        self.assertTrue((self.state_dir / 'guard' / 'guard' / 'win_guard.py').is_file())
        self.assertTrue((self.state_dir / 'Guard-Status.bat').is_file())
        self.assertTrue((self.state_dir / 'Uninstall-Guard.bat').is_file())
        uninst_bat = (self.state_dir / 'Uninstall-Guard.bat').read_text(encoding='utf-8')
        self.assertIn('cd /d "%TEMP%"', uninst_bat)
        self.assertNotIn('popd', uninst_bat)
        self.assertTrue(result['pythonw'].endswith('pythonw.exe'))

        flat = [' '.join(str(x) for x in c) for c in commands]
        self.assertTrue(any('/Create' in s and wi.TASK_NAME in s for s in flat))
        self.assertTrue(any('/Run' in s and wi.TASK_NAME in s for s in flat))

        # Preserve proxy.txt on default uninstall, remove on --remove-state
        (self.state_dir / 'proxy.txt').write_text('7897\n', encoding='utf-8')
        with patch('builtins.print'):
            installer.uninstall(remove_state=False)
        self.assertFalse((self.state_dir / 'guard').exists())
        self.assertTrue((self.state_dir / 'proxy.txt').is_file())
        self.assertTrue(any('/Delete' in ' '.join(str(x) for x in c) for c in commands))

        with patch('builtins.print'):
            installer.uninstall(remove_state=True)
        self.assertFalse(self.state_dir.exists())

    def test_uninstall_remove_state_self_hosted_python_schedules_deferred_cleanup(self):
        (self.state_dir / 'python').mkdir(parents=True)
        self_py = self.state_dir / 'python' / 'python.exe'
        self_py.write_bytes(b'py')
        (self.state_dir / 'guard').mkdir(parents=True)
        (self.state_dir / 'Uninstall-Guard.bat').write_text('@echo off\r\n', encoding='utf-8')
        (self.state_dir / 'proxy.txt').write_text('7897\n', encoding='utf-8')

        popen_calls = []

        def fake_popen(cmdline, **kwargs):
            popen_calls.append((cmdline, kwargs))
            return object()

        # Exercise REAL schedule_deferred_directory_removal (not mocked out!)
        installer = wi.WindowsInstaller(
            state_dir=self.state_dir,
            source=REPO,
            proxybridge_dir=self.pb_dir,
            activate_system=False,
            deferred_remover=lambda p: wi.schedule_deferred_directory_removal(
                p, popen=fake_popen, os_name='nt'
            ),
            run=lambda cmd, **kw: _cp(cmd, 0, '', ''),
        )
        with patch.object(sys, 'executable', str(self_py)), patch('builtins.print'):
            installer.uninstall(remove_state=True)

        self.assertFalse((self.state_dir / 'Uninstall-Guard.bat').exists())
        self.assertFalse((self.state_dir / 'proxy.txt').exists())
        self.assertFalse((self.state_dir / 'guard').exists())
        self.assertEqual(len(popen_calls), 1)
        cmdline, kwargs = popen_calls[0]
        # Must pass raw string (NOT list) so subprocess.list2cmdline never injects \" into cmd.exe /c!
        self.assertIsInstance(cmdline, str)
        self.assertNotIn('\\"', cmdline)
        self.assertIn('cmd.exe /d /s /c', cmdline)
        self.assertIn('"%AGG_DEFERRED_RM_DIR%"', cmdline)
        self.assertEqual(kwargs['env']['AGG_DEFERRED_RM_DIR'], str(self.state_dir))

    def test_ntfs_junction_and_nested_reparse_points_are_blocked_and_never_traversed(self):
        import os

        victim = self.base / 'ImportantUserDocs'
        victim.mkdir()
        keep_file = victim / 'important.txt'
        keep_file.write_text('do-not-delete', encoding='utf-8')

        # 1. Root NTFS junction (is_symlink()==False, is_junction()==True) rejected in preflight & uninstall
        junc_root = self.base / 'JunctionRoot'
        junc_root.mkdir()
        with patch.object(
            Path,
            'is_junction',
            new=lambda p: Path(p) == junc_root,
            create=True,
        ):
            self.assertTrue(hs.is_reparse_or_symlink(junc_root))
            installer = wi.WindowsInstaller(
                state_dir=junc_root,
                source=REPO,
                proxybridge_dir=self.pb_dir,
                activate_system=False,
                allow_missing_apps=True,
                detect_apps=lambda: {'gemini': True, 'antigravity': False, 'antigravity_ide': False, 'antigravity_cli': False},
                arch_checker=lambda: 'amd64',
            )
            with self.assertRaisesRegex(wi.WindowsInstallError, '重解析点'):
                installer.preflight()
            with self.assertRaisesRegex(wi.WindowsInstallError, '重解析点'):
                installer.uninstall(remove_state=True)

        # 2. Real nested directory symlink removed via real rmtree_no_reparse WITHOUT touching target
        normal_parent = self.base / 'NormalParentRealLink'
        normal_parent.mkdir(parents=True)
        (normal_parent / 'regular.txt').write_text('delete-me', encoding='utf-8')
        os.symlink(str(victim), str(normal_parent / 'link_to_victim'))
        gc.rmtree_no_reparse(normal_parent)
        self.assertFalse(normal_parent.exists())
        self.assertTrue(keep_file.is_file())

        # 3. Un-detachable (locked /attrib +R) nested NTFS junction raises GuardError and NEVER traverses into target!
        locked_parent = self.base / 'LockedParent'
        locked_junc = locked_parent / 'evil_junction'
        locked_junc.mkdir(parents=True)
        protected_inside = locked_junc / 'would_be_victim.txt'
        protected_inside.write_text('must-survive', encoding='utf-8')

        real_rmdir = os.rmdir
        real_unlink = Path.unlink

        def deny_detach_rmdir(p):
            if Path(p) == locked_junc:
                raise PermissionError('read-only or locked junction')
            return real_rmdir(p)

        def deny_detach_unlink(self_path, *args, **kwargs):
            if Path(self_path) == locked_junc:
                raise PermissionError('read-only or locked junction')
            return real_unlink(self_path, *args, **kwargs)

        with patch.object(
            Path,
            'is_junction',
            new=lambda p: Path(p) == locked_junc,
            create=True,
        ), patch.object(gc.os, 'rmdir', side_effect=deny_detach_rmdir), patch.object(
            Path, 'unlink', deny_detach_unlink
        ):
            with self.assertRaises(gc.GuardError):
                gc.rmtree_no_reparse(locked_parent)

        self.assertTrue(protected_inside.is_file())
        self.assertEqual(protected_inside.read_text(encoding='utf-8'), 'must-survive')

    def test_stop_verified_guard_process_filters_python_and_failed_reinstall_restores_task(self):
        self.state_dir.mkdir(parents=True, exist_ok=True)
        (self.state_dir / 'guard.pid').write_text('98765\n', encoding='ascii')
        ps_cmds = []

        def fake_stop_run(cmd, **kwargs):
            ps_cmds.append(cmd)
            return _cp(cmd, 0, 'STOPPED\n', '')

        self.assertTrue(wi.stop_verified_guard_process(self.state_dir, run=fake_stop_run))
        ps_text = ' '.join(str(x) for x in ps_cmds[0])
        self.assertIn("pythonw.exe", ps_text)
        self.assertIn("python.exe", ps_text)
        self.assertIn("Wait-Process", ps_text)

        # Pre-existing runtime + scheduled task: if reinstall fails (e.g. UAC cancelled), task is restarted!
        existing_guard = self.state_dir / 'guard' / 'guard' / 'win_guard.py'
        existing_guard.parent.mkdir(parents=True, exist_ok=True)
        existing_guard.write_bytes((REPO / 'guard/win_guard.py').read_bytes())

        schtasks_calls = []

        def fake_reinstall_run(cmd, **kwargs):
            schtasks_calls.append([str(x) for x in cmd])
            return _cp(cmd, 0, '', '')

        installer = wi.WindowsInstaller(
            state_dir=self.state_dir,
            source=REPO,
            proxybridge_dir=self.pb_dir,
            activate_system=True,
            ensure_proxybridge=lambda **_kw: (_ for _ in ()).throw(wi.WindowsInstallError('UAC cancelled')),
            repair_bypass=lambda: {'repaired': False, 'entry_count': 5, 'had_pac': False, 'error': None},
            detect_apps=lambda: {'gemini': True, 'antigravity': False, 'antigravity_ide': False, 'antigravity_cli': False},
            arch_checker=lambda: 'amd64',
            task_exists_checker=lambda: True,
            run=fake_reinstall_run,
        )
        with self.assertRaisesRegex(wi.WindowsInstallError, 'UAC cancelled'):
            installer.install()

        joined_calls = [' '.join(c) for c in schtasks_calls]
        self.assertTrue(any('/End' in s and wi.TASK_NAME in s for s in joined_calls))
        # Last schtasks invocation must be /Run restoring the previously registered task!
        self.assertIn('/Run', joined_calls[-1])
        self.assertIn(wi.TASK_NAME, joined_calls[-1])

    def test_windows_script_encodings_and_line_endings(self):
        ps1_bytes = (REPO / 'windows/bootstrap.ps1').read_bytes()
        self.assertTrue(ps1_bytes.startswith(b'\xef\xbb\xbf'), 'bootstrap.ps1 must have UTF-8 BOM for PowerShell 5.1')
        self.assertIn(b'\r\n', ps1_bytes)
        self.assertIn(b'SilentlyContinue', ps1_bytes)
        self.assertIn(b'UTF8Encoding($false)', ps1_bytes)
        self.assertIn(b'BaseStream', ps1_bytes)
        self.assertNotIn(b'StandardInput.WriteLine', ps1_bytes)
        self.assertIn(b'--proto-redir', ps1_bytes)
        self.assertNotIn(b'Remove-Item -LiteralPath', ps1_bytes.split(b'Remove-DirectoryTreeSafe', 1)[-1].replace(b'Remove-Item -LiteralPath $OutFile -Force', b'').replace(b'Remove-Item -LiteralPath $tmpZip -Force', b''))

        for bat_name in ('Install-Windows.bat', 'Uninstall-Windows.bat'):
            bat_bytes = (REPO / bat_name).read_bytes()
            self.assertFalse(bat_bytes.startswith(b'\xef\xbb\xbf'), f'{bat_name} must NOT have UTF-8 BOM')
            self.assertIn(b'\r\n', bat_bytes)
            self.assertIn(b'chcp 65001', bat_bytes)

    def test_ensure_proxybridge_downloads_verifies_and_rejects_unsigned_preexisting_dir(self):
        payload = b'MZ-official-proxybridge-4.4.0'
        expected_sha = hashlib.sha256(payload).hexdigest()
        pb_dir = self.base / 'PBInstalled'
        pb_dir.mkdir(parents=True, exist_ok=True)
        for fname in ('ProxyBridgeSvc.exe', 'ProxyBridgeCore.dll', 'WinDivert.dll', 'WinDivert64.sys'):
            (pb_dir / fname).write_bytes(b'unsigned-preexisting')

        # 1. Unsigned pre-existing directory with allow_download=False MUST be rejected!
        with self.assertRaisesRegex(wi.WindowsInstallError, 'signature_invalid'):
            wi.ensure_proxybridge_windows_installed(
                install_dir=pb_dir,
                allow_download=False,
                remove_desktop_shortcut=False,
                service_querier=lambda: ('running', 4321),
                installed_sig_verifier=lambda _d: (False, 'signature_invalid:ProxyBridgeSvc.exe'),
            )

        # 2. With allow_download=True, unsigned pre-existing dir triggers verified official reinstall!
        def fake_run(cmd, **kwargs):
            joined = ' '.join(str(x) for x in cmd)
            if 'Get-AuthenticodeSignature' in joined:
                req_paths = json.loads(kwargs['env']['AGG_VERIFY_PATHS_JSON'])
                items = []
                for p in req_paths:
                    content = Path(p).read_bytes()
                    is_signed = content != b'unsigned-preexisting'
                    items.append(
                        {
                            'Path': p,
                            'Status': 'Valid' if is_signed else 'NotSigned',
                            'Subject': 'CN=Sourav Kalal, O=Sourav Kalal, S=Maharashtra, C=IN' if is_signed else '',
                            'Thumbprint': 'DEADBEEF' if is_signed else '',
                        }
                    )
                return _cp(cmd, 0, json.dumps(items))
            if '-Verb RunAs' in joined:
                for fname in ('ProxyBridgeSvc.exe', 'ProxyBridgeCore.dll', 'WinDivert.dll', 'WinDivert64.sys'):
                    (pb_dir / fname).write_bytes(b'signed-official-4.4.0')
                return _cp(cmd, 0, '', '')
            return _cp(cmd, 0, '', '')

        with patch.object(wi, 'PROXYBRIDGE_WIN_SHA256', expected_sha):
            res = wi.ensure_proxybridge_windows_installed(
                install_dir=pb_dir,
                allow_download=True,
                remove_desktop_shortcut=False,
                service_querier=lambda: ('running', 4321),
                run=fake_run,
                opener=_FakeOpener(payload),
                sleep_fn=lambda _: None,
            )
        self.assertTrue(res['installed_now'])
        self.assertTrue(res['files_ok'])
        self.assertEqual(res['signature_status'], 'ok')
        self.assertEqual(res['service_status'], 'running')
        self.assertEqual(res['signer']['status'], 'Valid')

    def test_preflight_requires_official_app_unless_override_given(self):
        installer = wi.WindowsInstaller(
            state_dir=self.state_dir,
            source=REPO,
            proxybridge_dir=self.pb_dir,
            activate_system=False,
            allow_missing_apps=False,
            detect_apps=lambda: {'gemini': False, 'antigravity': False, 'antigravity_ide': False, 'antigravity_cli': False},
            arch_checker=lambda: 'amd64',
        )
        with self.assertRaisesRegex(wi.WindowsInstallError, '未检测到官方'):
            installer.preflight()

        installer_allow = wi.WindowsInstaller(
            state_dir=self.state_dir,
            source=REPO,
            proxybridge_dir=self.pb_dir,
            activate_system=False,
            allow_missing_apps=True,
            detect_apps=lambda: {'gemini': False, 'antigravity': False, 'antigravity_ide': False, 'antigravity_cli': False},
            arch_checker=lambda: 'amd64',
        )
        installer_allow.preflight()

    def test_main_parses_sys_argv_when_argv_is_none(self):
        import contextlib

        with patch.object(sys, 'argv', ['win_installer.py', '--help']), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                wi.main()
            self.assertEqual(ctx.exception.code, 0)

        called = []

        def fake_uninstall(self_inst, remove_state=False, remove_proxybridge=False):
            called.append((remove_state, remove_proxybridge))

        with patch.object(sys, 'argv', ['win_installer.py', 'uninstall', '--remove-state', '--remove-proxybridge']):
            with patch.object(wi.WindowsInstaller, 'uninstall', fake_uninstall):
                rc = wi.main()
        self.assertEqual(rc, 0)
        self.assertEqual(called, [(True, True)])

    def test_deploy_runtime_preserves_live_runtime_when_backup_replace_fails(self):
        import os

        existing_guard = self.state_dir / 'guard' / 'guard' / 'win_guard.py'
        existing_guard.parent.mkdir(parents=True, exist_ok=True)
        existing_guard.write_text('# live-previous-version\n', encoding='utf-8')

        installer = wi.WindowsInstaller(
            state_dir=self.state_dir,
            source=REPO,
            proxybridge_dir=self.pb_dir,
            activate_system=False,
            allow_missing_apps=True,
            detect_apps=lambda: {'gemini': True, 'antigravity': False, 'antigravity_ide': False, 'antigravity_cli': False},
            arch_checker=lambda: 'amd64',
        )

        real_replace = os.replace

        def fail_first_replace(src, dst):
            if Path(src) == installer.runtime_target:
                raise PermissionError('sharing violation on live guard dir')
            return real_replace(src, dst)

        with patch.object(wi.os, 'replace', side_effect=fail_first_replace):
            with self.assertRaises(PermissionError):
                installer._deploy_runtime()

        # Live runtime MUST remain intact!
        self.assertTrue(existing_guard.is_file())
        self.assertEqual(existing_guard.read_text(encoding='utf-8'), '# live-previous-version\n')
        self.assertFalse((self.state_dir / '.staging-guard').exists())

    def test_fresh_install_failure_rolls_back_and_uninstall_honors_install_lock(self):
        src = self.base / 'bundle2'
        for rel in wi.REQUIRED_WINDOWS_SOURCE_FILES:
            dst = src / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes((REPO / rel).read_bytes())
        (src / 'runtime-python').mkdir()
        (src / 'runtime-python' / 'python.exe').write_bytes(b'py')
        (src / 'runtime-python' / 'pythonw.exe').write_bytes(b'pyw')

        installer = wi.WindowsInstaller(
            state_dir=self.state_dir,
            source=src,
            proxybridge_dir=self.pb_dir,
            activate_system=True,
            ensure_proxybridge=lambda **_kw: (_ for _ in ()).throw(wi.WindowsInstallError('UAC cancelled')),
            repair_bypass=lambda: {'repaired': False, 'entry_count': 5, 'had_pac': False, 'error': None},
            detect_apps=lambda: {'gemini': True, 'antigravity': False, 'antigravity_ide': False, 'antigravity_cli': False},
            arch_checker=lambda: 'amd64',
            task_exists_checker=lambda: False,
            run=lambda cmd, **kw: _cp(cmd, 0, '', ''),
        )
        with self.assertRaisesRegex(wi.WindowsInstallError, 'UAC cancelled'):
            installer.install()

        # Fresh install rollback must leave no partial runtime, bats, python, or install.lock
        self.assertFalse((self.state_dir / 'guard').exists())
        self.assertFalse((self.state_dir / 'python').exists())
        self.assertFalse((self.state_dir / 'Guard-Status.bat').exists())
        self.assertFalse((self.state_dir / 'Uninstall-Guard.bat').exists())
        self.assertFalse((self.state_dir / 'install.lock').exists())

        # Fresh install failing at start_scheduled_task must also delete the newly created task
        task_cmds = []

        def fake_task_run(cmd, **kw):
            task_cmds.append([str(x) for x in cmd])
            if '/Run' in cmd:
                return _cp(cmd, 1, '', 'start failed')
            return _cp(cmd, 0, '', '')

        installer_start_fail = wi.WindowsInstaller(
            state_dir=self.state_dir,
            source=src,
            proxybridge_dir=self.pb_dir,
            activate_system=True,
            ensure_proxybridge=lambda **_kw: {'installed_now': False, 'version': '4.4.0', 'service_status': 'running'},
            repair_bypass=lambda: {'repaired': False, 'entry_count': 5, 'had_pac': False, 'error': None},
            detect_apps=lambda: {'gemini': True, 'antigravity': False, 'antigravity_ide': False, 'antigravity_cli': False},
            arch_checker=lambda: 'amd64',
            task_exists_checker=lambda: False,
            run=fake_task_run,
        )
        with self.assertRaisesRegex(wi.WindowsInstallError, '启动 Windows 计划任务失败'):
            installer_start_fail.install()
        joined_task_cmds = [' '.join(c) for c in task_cmds]
        self.assertTrue(any('/Create' in s for s in joined_task_cmds))
        self.assertTrue(any('/Delete' in s for s in joined_task_cmds))
        self.assertFalse((self.state_dir / 'guard').exists())

        # Uninstall must refuse to run concurrently while install.lock is held
        self.state_dir.mkdir(parents=True, exist_ok=True)
        with hs.file_lock(self.state_dir / 'install.lock'):
            with self.assertRaises(hs.StateError):
                installer.uninstall(remove_state=False)

        # Uninstall must fail closed if install.lock is a symlink
        lock_target = self.base / 'lock-victim.txt'
        lock_target.write_text('keep', encoding='utf-8')
        lock_link = self.state_dir / 'install.lock'
        if lock_link.exists():
            lock_link.unlink()
        lock_link.symlink_to(lock_target)
        with self.assertRaises(hs.StateError):
            installer.uninstall(remove_state=False)
        lock_link.unlink()
        self.assertEqual(lock_target.read_text(encoding='utf-8'), 'keep')

        # Default uninstall cleans Uninstall-Guard.bat and install.lock while preserving proxy.txt
        (self.state_dir / 'Uninstall-Guard.bat').write_text('@echo off\r\n', encoding='utf-8')
        (self.state_dir / 'proxy.txt').write_text('7897\n', encoding='utf-8')
        with patch('builtins.print'):
            installer.uninstall(remove_state=False)
        self.assertFalse((self.state_dir / 'Uninstall-Guard.bat').exists())
        self.assertFalse((self.state_dir / 'install.lock').exists())
        self.assertTrue((self.state_dir / 'proxy.txt').is_file())

    def test_elevated_proxybridge_uses_encoded_command_and_admin_reverify(self):
        import base64

        spaced_dir = self.base / 'User With Spaces' / "O'Brien"
        spaced_dir.mkdir(parents=True)
        setup_exe = spaced_dir / 'ProxyBridge-Setup-4.4.0.exe'
        setup_exe.write_bytes(b'MZ-fake')

        captured = []
        captured_scripts = []

        def fake_run(cmd, **kwargs):
            captured.append(cmd)
            outer = cmd[-1]
            b64 = outer.split('-EncodedCommand ', 1)[1].split("'", 1)[0]
            loader = base64.b64decode(b64).decode('utf-16-le')
            ps1_path = loader.split("ReadAllBytes('", 1)[1].split("');", 1)[0].replace("''", "'")
            captured_scripts.append(Path(ps1_path).read_bytes())
            return _cp(cmd, 0, '', '')

        wi.run_elevated_proxybridge_install(
            setup_exe,
            expected_sha256='ab' * 32,
            run=fake_run,
        )
        self.assertEqual(len(captured), 1)
        outer_cmd = captured[0][-1]
        self.assertIn('-EncodedCommand ', outer_cmd)
        self.assertNotIn('-File ', outer_cmd)
        self.assertIn('NativeErrorCode -eq 1223', outer_cmd)

        # Compact loader must stay well below Windows ShellExecuteExW ~2,080-char parameter limit
        arg_str = outer_cmd.split("-ArgumentList '", 1)[1].split("'", 1)[0]
        self.assertLess(len(arg_str), 1500, f'ShellExecuteExW arg_str too long: {len(arg_str)}')

        b64_token = outer_cmd.split('-EncodedCommand ', 1)[1].split("'", 1)[0]
        loader_decoded = base64.b64decode(b64_token).decode('utf-16-le')
        script_bytes = captured_scripts[0]
        script_sha = hashlib.sha256(script_bytes).hexdigest().upper()
        self.assertIn(script_sha, loader_decoded)
        self.assertIn('ReadAllBytes', loader_decoded)
        self.assertIn('[scriptblock]::Create', loader_decoded)

        decoded = script_bytes.decode('utf-8')
        self.assertIn('ProgramData', decoded)
        self.assertIn('ReparsePoint', decoded)
        self.assertIn('CreateDirectory($stage, $acl)', decoded)
        self.assertIn('SetAccessRuleProtection($true, $false)', decoded)
        self.assertIn('Get-FileHash', decoded)
        self.assertIn('AB' * 32, decoded)
        self.assertIn('SubjectName.Format($true)', decoded)
        self.assertIn("O''Brien", decoded)

        # Distinct error handling for script tamper (20), SHA mismatch (21), UAC cancel (1223), generic (24)
        with self.assertRaisesRegex(wi.WindowsInstallError, '篡改'):
            wi.run_elevated_proxybridge_install(setup_exe, run=lambda cmd, **kw: _cp(cmd, 20, '', ''))
        with self.assertRaisesRegex(wi.WindowsInstallError, 'SHA-256'):
            wi.run_elevated_proxybridge_install(setup_exe, run=lambda cmd, **kw: _cp(cmd, 21, '', ''))
        with self.assertRaisesRegex(wi.WindowsInstallError, '重解析点'):
            wi.run_elevated_proxybridge_install(setup_exe, run=lambda cmd, **kw: _cp(cmd, 25, '', ''))
        with self.assertRaisesRegex(wi.WindowsInstallError, '取消'):
            wi.run_elevated_proxybridge_install(setup_exe, run=lambda cmd, **kw: _cp(cmd, 1223, '', ''))
        with self.assertRaisesRegex(wi.WindowsInstallError, 'AppLocker blocked'):
            wi.run_elevated_proxybridge_install(setup_exe, run=lambda cmd, **kw: _cp(cmd, 24, '', 'AppLocker blocked'))

    @unittest.skipUnless(os.name == 'nt', 'Real Windows msvcrt lock, SID, and NTFS junction tests run on Windows')
    def test_real_windows_msvcrt_lock_sid_and_ntfs_junction(self):
        # 1. Real Windows user SID resolution
        sid = wi.resolve_current_windows_user_id()
        self.assertTrue(sid.startswith('S-1-5-'), f'unexpected Windows SID: {sid}')

        # 2. Real msvcrt file_lock rejects concurrent lock acquisition from another process
        lock_file = self.base / 'real.lock'
        with hs.file_lock(lock_file):
            probe = subprocess.run(
                [
                    sys.executable,
                    '-B',
                    '-c',
                    (
                        'import sys; from pathlib import Path; '
                        f'sys.path.insert(0, {str(REPO)!r}); '
                        'from common.helper_state import file_lock, StateError; '
                        f'p = Path({str(lock_file)!r})\n'
                        'try:\n'
                        '    with file_lock(p): sys.exit(0)\n'
                        'except StateError: sys.exit(42)\n'
                    ),
                ],
                capture_output=True,
                text=True,
                timeout=15.0,
                check=False,
            )
            self.assertEqual(probe.returncode, 42, probe.stderr)

        # 3. Real NTFS junction (mklink /J) detected and detached without touching victim
        victim = self.base / 'real-victim'
        victim.mkdir()
        keep = victim / 'safe.txt'
        keep.write_text('untouched', encoding='utf-8')
        parent = self.base / 'real-parent'
        parent.mkdir()
        junc = parent / 'junc'
        mk = subprocess.run(
            [wi.resolve_windows_cmd_path(), '/c', 'mklink', '/J', str(junc), str(victim)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(mk.returncode, 0, mk.stderr)
        self.assertTrue(hs.is_reparse_or_symlink(junc))
        gc.rmtree_no_reparse(parent)
        self.assertFalse(parent.exists())
        self.assertTrue(keep.is_file())
        self.assertEqual(keep.read_text(encoding='utf-8'), 'untouched')


if __name__ == '__main__':
    unittest.main()

import importlib.util
import os
import plistlib
from pathlib import Path
import subprocess
import tempfile
import types
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('helper_installer', REPO / 'installer.py')
i = importlib.util.module_from_spec(spec)
spec.loader.exec_module(i)


class FixtureInstaller(i.Installer):
    """Synthetic directories only; never builds, registers or launches a real app."""
    fail_build = False
    fail_final_verify = False

    def preflight(self):
        pass

    def command(self, args):
        return subprocess.CompletedProcess(args, 0, '', '')

    def build(self):
        if self.fail_build:
            raise i.InstallError('injected compiler/signature failure')
        runtime = self.stage / 'incoming/runtime'
        (runtime / 'common').mkdir(parents=True, exist_ok=True)
        (runtime / 'guard').mkdir(parents=True, exist_ok=True)
        for rel in i.REQUIRED_BASE_FILES:
            (runtime / rel).write_text('new runtime ' + rel)
        for name in self.target_bundles():
            directory = self.stage / 'incoming' / name
            directory.mkdir(parents=True)
            (directory / 'payload').write_text('new ' + name)

    def verify(self, directory):
        if directory == self.destination and self.fail_final_verify:
            raise i.InstallError('injected final verification failure')


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='助手安装 空格-')
        self.home = Path(self.temp.name)
        self.official = self.home / 'OfficialAntigravity.app'
        self.official.mkdir()
        self.gemini = self.home / 'OfficialGemini.app'
        self.gemini.mkdir()
        self.bypass_calls = 0
        self.pb_calls = 0
        self.load_calls = 0
        self.unload_calls = 0

        def fake_repair(**_kwargs):
            self.bypass_calls += 1
            return {'checked': ['Wi-Fi'], 'repaired': ['Wi-Fi'], 'errors': {}, 'entry_counts': {'Wi-Fi': 6}}

        def fake_pb(**_kwargs):
            self.pb_calls += 1
            return {'app_verified': True, 'extension_status': 'enabled'}

        def fake_load(_home):
            self.load_calls += 1

        def fake_unload(_home):
            self.unload_calls += 1

        self.installer = FixtureInstaller(
            self.home,
            source=REPO,
            official=self.official,
            gemini=self.gemini,
            activate_system=True,
            install_updater=True,
            ensure_proxybridge=fake_pb,
            repair_bypass=fake_repair,
            load_agent=fake_load,
            unload_agent=fake_unload,
        )
        self.installer.destination.mkdir()
        for name in i.NAMES:
            directory = self.installer.destination / name
            directory.mkdir()
            (directory / 'payload').write_text('original ' + name)
        self.legacy_dir = self.installer.destination / i.LEGACY_LAUNCHER
        self.legacy_dir.mkdir()
        (self.legacy_dir / 'legacy').write_text('original legacy')
        rt = self.installer.runtime_target
        (rt / 'guard').mkdir(parents=True)
        (rt / 'guard/proxy_guard.py').write_text('original runtime')
        self.silent = patch('builtins.print')
        self.silent.start()

    def tearDown(self):
        self.silent.stop()
        self.temp.cleanup()

    def assert_originals(self):
        for name in i.NAMES:
            self.assertEqual((self.installer.destination / name / 'payload').read_text(), 'original ' + name)
        self.assertEqual((self.legacy_dir / 'legacy').read_text(), 'original legacy')
        self.assertEqual((self.installer.runtime_target / 'guard/proxy_guard.py').read_text(), 'original runtime')

    def test_success_replaces_runtime_and_updater_retires_legacy_and_writes_plist(self):
        self.installer.install()
        for name in i.NAMES:
            self.assertEqual((self.installer.destination / name / 'payload').read_text(), 'new ' + name)
        self.assertFalse(self.legacy_dir.exists())
        for rel in i.REQUIRED_BASE_FILES:
            self.assertEqual((self.installer.runtime_target / rel).read_text(), 'new runtime ' + rel)
        self.assertFalse(self.installer.journal.exists())
        self.assertFalse(self.installer.stage.exists())
        self.assertEqual(set(p.name for p in self.installer.destination.iterdir()), set(i.NAMES))
        self.assertTrue(self.installer.plist_target.is_file())
        self.assertEqual(os.stat(self.installer.plist_target).st_mode & 0o777, 0o644)
        plist_data = plistlib.loads(self.installer.plist_target.read_bytes())
        self.assertEqual(plist_data['EnvironmentVariables']['HOME'], str(self.home))
        self.assertIn(str(self.installer.runtime_target / 'guard/proxy_guard.py'), plist_data['ProgramArguments'])
        self.assertEqual(self.unload_calls, 1)
        self.assertEqual(self.bypass_calls, 1)
        self.assertEqual(self.pb_calls, 1)
        self.assertEqual(self.load_calls, 1)

    def test_build_or_sign_failure_preserves_all_originals(self):
        self.installer.fail_build = True
        with self.assertRaises(i.InstallError):
            self.installer.install()
        self.assert_originals()
        self.assertFalse(self.installer.stage.exists())
        self.assertFalse(self.installer.plist_target.exists())

    def test_second_replacement_failure_restores_all_originals(self):
        original = i.rename

        def fail(source, target):
            if source == self.installer.stage / 'incoming' / i.NAMES[0]:
                raise OSError('injected bundle replacement failure')
            return original(source, target)

        with patch.object(i, 'rename', side_effect=fail):
            with self.assertRaises(i.InstallError):
                self.installer.install()
        self.assert_originals()
        self.assertFalse(self.installer.journal.exists())

    def test_final_verify_failure_restores_all_originals_including_retired_legacy(self):
        self.installer.fail_final_verify = True
        with self.assertRaises(i.InstallError):
            self.installer.install()
        self.assert_originals()

    def test_corrupt_committed_result_restores_originals_before_discarding_them(self):
        original = self.installer.recover
        calls = [0]

        def interrupt_cleanup():
            calls[0] += 1
            if calls[0] > 1:
                raise SystemExit('process stopped before committed cleanup')
            return original()

        with patch.object(self.installer, 'recover', side_effect=interrupt_cleanup):
            with self.assertRaises(SystemExit):
                self.installer.install()
        self.assertTrue(self.installer.journal.exists())
        (self.installer.destination / i.NAMES[0] / 'payload').write_text('corrupted after commit')
        self.installer.recover()
        self.assert_originals()

    def test_hard_interruption_after_every_move_is_recoverable(self):
        for cut in range(1, 6):
            with self.subTest(move=cut):
                original = i.rename
                count = [0]

                def fail(source, target):
                    result = original(source, target)
                    count[0] += 1
                    if count[0] == cut:
                        raise SystemExit('simulated hard termination')
                    return result

                original_recover = self.installer.recover
                recover_count = [0]

                def recover():
                    recover_count[0] += 1
                    if recover_count[0] > 1:
                        raise OSError('process already terminated')
                    return original_recover()

                with patch.object(i, 'rename', side_effect=fail), patch.object(self.installer, 'recover', side_effect=recover):
                    with self.assertRaises(i.InstallError):
                        self.installer.install()
                self.assertTrue(self.installer.journal.exists())
                self.installer.recover()
                self.assert_originals()
                self.assertFalse(self.installer.journal.exists())

    def test_failed_recovery_keeps_journal_and_original_for_next_attempt(self):
        original = i.rename

        def fail(source, target):
            if source == self.installer.stage / 'incoming' / i.NAMES[0] or source.name == 'old-0.bundle':
                raise OSError('injected move and recovery failure')
            return original(source, target)

        with patch.object(i, 'rename', side_effect=fail):
            with self.assertRaisesRegex(i.InstallError, '自动恢复未完成'):
                self.installer.install()
        self.assertTrue((self.installer.stage / 'old-0.bundle').is_dir())
        self.assertTrue(self.installer.journal.exists())
        self.installer.recover()
        self.assert_originals()

    def test_default_zero_icon_install_retires_all_helpers_and_restores_on_failure(self):
        # Default install_updater=False leaves ~/Applications with zero extra icons
        failing = FixtureInstaller(
            self.home,
            source=REPO,
            official=self.official,
            gemini=self.gemini,
            activate_system=False,
        )
        failing.fail_final_verify = True
        with self.assertRaises(i.InstallError):
            failing.install()
        # Rollback must restore BOTH retired apps (agy update.app + legacy launcher)
        self.assert_originals()

        zero_icon = FixtureInstaller(
            self.home,
            source=REPO,
            official=self.official,
            gemini=self.gemini,
            activate_system=False,
        )
        zero_icon.install()
        self.assertEqual(list(zero_icon.destination.iterdir()), [])
        self.assertTrue((zero_icon.runtime_target / 'guard/proxy_guard.py').is_file())
        self.assertTrue(zero_icon.plist_target.is_file())

    def test_gemini_only_install_omits_updater_bundle_and_installs_guard(self):
        installer = FixtureInstaller(
            self.home,
            source=REPO,
            official=self.home / 'missing-Antigravity.app',
            gemini=self.gemini,
            activate_system=False,
        )
        # Clean destination bundles first so we verify no agy update.app is created
        for child in list(installer.destination.iterdir()):
            if child.name == i.NAMES[0]:
                import shutil
                shutil.rmtree(child)
        installer.install()
        self.assertFalse((installer.destination / i.NAMES[0]).exists())
        self.assertFalse(self.legacy_dir.exists())
        self.assertTrue((installer.runtime_target / 'guard/proxy_guard.py').is_file())
        self.assertTrue(installer.plist_target.is_file())

    def test_preflight_allows_gemini_only_and_rejects_when_neither_app_exists(self):
        account = types.SimpleNamespace(pw_dir=str(self.home))
        with patch.object(i.pwd, 'getpwuid', return_value=account), patch.object(i.os, 'geteuid', return_value=501):
            gemini_only = i.Installer(
                self.home,
                source=REPO,
                official=self.home / 'no-agy',
                gemini=self.gemini,
                activate_system=False,
            )
            gemini_only.preflight()

            neither = i.Installer(
                self.home,
                source=REPO,
                official=self.home / 'no-agy',
                gemini=self.home / 'no-gemini',
                activate_system=False,
            )
            with self.assertRaisesRegex(i.InstallError, 'Antigravity 或 Gemini'):
                neither.preflight()

    def test_active_operation_prevents_install(self):
        root = i.secure_directory(i.state_root(self.home))
        with i.file_lock(root / 'operation.lock'):
            with self.assertRaises(RuntimeError):
                self.installer.install()
        self.assert_originals()

    def test_missing_source_is_detected_before_replacement(self):
        official = self.home / 'official-placeholder'
        official.mkdir()
        installer = i.Installer(self.home, self.home / 'missing-source', official, self.home / 'no-gemini')
        account = types.SimpleNamespace(pw_dir=str(self.home))
        with patch.object(i.pwd, 'getpwuid', return_value=account), patch.object(i.os, 'geteuid', return_value=501):
            with self.assertRaisesRegex(i.InstallError, '安装文件不完整'):
                installer.preflight()
        self.assert_originals()

    def test_abnormal_home_values_are_rejected(self):
        for home in ('', '/', 'relative', str(self.home / 'wrong-account')):
            with self.subTest(home=home), self.assertRaises(i.InstallError):
                i.Installer(home).preflight()
        self.assert_originals()

    def test_symlink_launchagent_or_state_root_is_rejected(self):
        account = types.SimpleNamespace(pw_dir=str(self.home))
        target_dir = self.home / 'elsewhere'
        target_dir.mkdir()
        self.installer.plist_target.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target_dir, self.installer.plist_target)
        inst = i.Installer(self.home, REPO, self.official, self.gemini)
        with patch.object(i.pwd, 'getpwuid', return_value=account), patch.object(i.os, 'geteuid', return_value=501):
            with self.assertRaisesRegex(i.InstallError, '软链接'):
                inst.preflight()

    def test_reinstall_failure_preserves_or_reloads_existing_launchagent_and_verifies_runtime(self):
        # CE-06a: when an existing LaunchAgent plist is active and build() fails,
        # the running LaunchAgent must not even be unloaded.
        self.installer.plist_target.parent.mkdir(parents=True, exist_ok=True)
        self.installer.plist_target.write_text('<plist/>', encoding='utf-8')
        self.installer.fail_build = True
        with self.assertRaises(i.InstallError):
            self.installer.install()
        self.assertEqual(self.unload_calls, 0)
        self.assertEqual(self.load_calls, 0)
        self.assert_originals()
        self.assertTrue(self.installer.plist_target.is_file())

        # CE-06b: if failure occurs AFTER unload & swap (e.g. final verify failure),
        # rollback restores originals AND reloads the previously active LaunchAgent.
        self.installer.fail_build = False
        self.installer.fail_final_verify = True
        with self.assertRaises(i.InstallError):
            self.installer.install()
        self.assertEqual(self.unload_calls, 1)
        self.assertEqual(self.load_calls, 1)
        self.assert_originals()

        # Real build_runtime + verify must enforce executable guard & bundled updater files
        real_inst = i.Installer(
            self.home,
            source=REPO,
            official=self.official,
            gemini=self.gemini,
            activate_system=False,
        )
        incoming = self.home / 'real-verify-check'
        real_inst.build_runtime(incoming / 'runtime')
        real_inst.verify(incoming)
        (incoming / 'runtime/updater/updater.py').unlink()
        with self.assertRaisesRegex(i.InstallError, '更新组件缺失'):
            real_inst.verify(incoming)

    def test_shell_entry_rejects_empty_home_without_running_python(self):
        for script in ('install.sh', 'uninstall.sh'):
            with self.subTest(script=script):
                result = subprocess.run(
                    ['/bin/sh', str(REPO / script)],
                    env=dict(os.environ, HOME=''),
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('用户目录异常', result.stderr)
        self.assert_originals()


if __name__ == '__main__':
    unittest.main()

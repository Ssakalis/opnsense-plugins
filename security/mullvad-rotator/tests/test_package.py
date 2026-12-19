"""Package hooks on temporary files only, with the host's real advisory locks."""
import configparser
import fcntl
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

PLUGIN = Path(__file__).resolve().parents[1]
SRC = PLUGIN / 'src'
START = SRC / 'etc/rc.syshook.d/start/70-mullvadrotator'


class SchedulerFiles(unittest.TestCase):
    def test_package_identity_matches_install_instructions(self):
        metadata = dict(re.findall(r'^(PLUGIN_\w+)=\s*(.+)$', (PLUGIN / 'Makefile').read_text(), re.M))
        self.assertEqual(metadata['PLUGIN_NAME'], PLUGIN.name)
        self.assertEqual(metadata['PLUGIN_LICENSE'], 'BSD2CLAUSE')
        version = metadata['PLUGIN_VERSION']
        changes = re.findall(r'^## (\d+\.\d+\.\d+) ·', (PLUGIN / 'CHANGELOG.md').read_text(), re.M)
        firmware = re.findall(r'^\d+\.\d+\.\d+$', (PLUGIN / 'pkg-descr').read_text(), re.M)
        self.assertEqual(changes[0], version)
        self.assertEqual(changes[:len(firmware)], firmware)
        for previous in ('0.6.3', '0.6.4', '0.6.5', '0.6.6', '0.6.7', '0.6.8', '0.6.9', '0.6.10', '0.6.11', '0.6.12', '0.6.13', '0.6.14'):
            self.assertIn(previous, firmware[1:])
            self.assertGreater(tuple(map(int, version.split('.'))), tuple(map(int, previous.split('.'))))
        for document in ('README.md', 'README.en.md', 'docs/Build.md'):
            text = (PLUGIN / document).read_text()
            examples = re.findall(r'os-mullvad-rotator-[\d.]+\.pkg', text)
            self.assertEqual(set(examples), {f'os-{PLUGIN.name}-{version}.pkg'}, document)
            if document.startswith('README'):
                helpers = re.findall(r'mullvad-rotator-pq-[\d.]+\.pkg', text)
                self.assertEqual(set(helpers), {f'{PLUGIN.name}-pq-{version}.pkg'}, document)

    def test_acceptance_docs_follow_package_version(self):
        version, = re.findall(r'^PLUGIN_VERSION=\s*(\S+)$', (PLUGIN / 'Makefile').read_text(), re.M)
        reports = re.findall(r'^## (\d+\.\d+\.\d+) ·', (PLUGIN / 'docs/Tests.md').read_text(), re.M)
        plans = re.findall(r'^## Abnahme (\d+\.\d+\.\d+)$', (PLUGIN / 'docs/Lab.md').read_text(), re.M)
        self.assertEqual(reports[0], version)
        self.assertEqual(plans[-1], version)
        for previous in ('0.6.9', '0.6.10', '0.6.11', '0.6.12', '0.6.13', '0.6.14'):
            self.assertIn(previous, reports[1:])
            self.assertIn(previous, plans[:-1])

    def test_one_tick_and_boot_recovery(self):
        jobs = [
            line.split() for file in (SRC / 'etc/cron.d').glob('*')
            for line in file.read_text().splitlines() if line.strip() and not line.startswith('#')
        ]
        self.assertEqual(jobs, [['*'] * 5 + ['root', '/usr/local/sbin/configctl', '-q', 'mullvadrotator', 'tick']])
        self.assertTrue(os.access(START, os.X_OK))
        self.assertIn('exec /usr/local/sbin/configctl -w 10 -q mullvadrotator recover', START.read_text())
        config = configparser.ConfigParser(interpolation=None)
        config.read(SRC / 'opnsense/service/conf/actions.d/actions_mullvadrotator.conf')
        for action in ('tick', 'recover'):
            self.assertEqual(config[action]['allowed_groups'], 'wheel')
            self.assertEqual(config[action]['parameters'], '')
            command = shlex.split(config[action]['command'])
            self.assertEqual(command[-1], action)
            self.assertTrue((SRC / Path(command[-2]).relative_to('/usr/local')).is_file())

    def test_shell_syntax(self):
        for file in [START, PLUGIN / 'tools/build.sh', *PLUGIN.glob('+*')]:
            subprocess.run(['/bin/sh', '-n', str(file)], check=True)


class PackageLifecycle(unittest.TestCase):
    def setUp(self):
        sandbox = tempfile.TemporaryDirectory()
        self.addCleanup(sandbox.cleanup)
        self.root = Path(sandbox.name)
        self.runtime = self.root / 'run'
        self.marker = self.runtime / 'maintenance'
        self.configd = self.root / 'configd'
        self.configd.write_text('#!/bin/sh\necho "$1" >> restarts\n')
        self.configd.chmod(0o700)

    def command(self, name, abi='26.7'):
        # Replace absolute system destinations and FreeBSD ownership checks.
        # Neither pkg nor configd is run on the test host.
        replacements = {
            '/var/run/mullvadrotator': shlex.quote(str(self.runtime)),
            '/conf/mullvadrotator': shlex.quote(str(self.root / 'durable')),
            '/usr/local/etc/rc.d/configd': shlex.quote(str(self.configd)),
            '/usr/local/sbin/opnsense-version -a': 'echo ' + shlex.quote(abi),
            '/usr/local/bin/flock': shlex.quote(shutil.which('flock') or 'flock'),
            'stat -f %u "$runtime"': 'echo 0',
            'install -d -o root -g wheel': 'install -d',
        }
        script = (PLUGIN / name).read_text()
        for source, target in replacements.items():
            script = script.replace(source, target)
        for directory in ('/var/', '/conf/', '/usr/local/'):
            self.assertNotIn(directory, script)
        return ['/bin/sh', '-c', script]

    def hook(self, name):
        subprocess.run(self.command(name), check=True, cwd=self.root, timeout=5)

    def test_install_upgrade_remove(self):
        queued = self.runtime / 'job-obsolete.json'
        slot = self.runtime / 'queue-catalog.json'
        health = self.runtime / 'health.json'
        for phase in ('install', 'upgrade'):
            self.hook('+PRE_INSTALL')
            self.assertTrue(self.marker.is_file())
            self.assertEqual(stat.S_IMODE(self.runtime.stat().st_mode), 0o700)
            if phase == 'upgrade':
                self.assertFalse(queued.exists())
                self.assertFalse(slot.exists())
                self.assertTrue(health.exists())
                self.hook('+PRE_DEINSTALL')
                self.assertTrue(self.marker.is_file())
            self.hook('+POST_INSTALL.post')
            self.assertFalse(self.marker.exists())
            for record in (queued, slot, health):
                record.touch()
        self.hook('+PRE_DEINSTALL')
        self.hook('+POST_DEINSTALL.post')
        self.assertFalse(self.runtime.exists())
        self.assertEqual((self.root / 'restarts').read_text(), 'restart\n')

    def test_refuse_other_abi_and_symlink(self):
        bad = subprocess.run(self.command('+PRE_INSTALL', abi='26.1'), cwd=self.root, capture_output=True)
        self.assertNotEqual(bad.returncode, 0)
        self.assertFalse(self.runtime.exists())
        self.runtime.symlink_to(self.root)
        for name in ('+PRE_INSTALL', '+PRE_DEINSTALL'):
            self.assertNotEqual(subprocess.run(self.command(name), cwd=self.root).returncode, 0)
        self.assertFalse(self.marker.exists())

    def test_upgrade_preserves_client_gate_and_standalone_removal_warns(self):
        marker = self.root / 'durable' / 'gate-profile.json'
        marker.parent.mkdir()
        marker.write_text('pending')
        command = self.command('+PRE_DEINSTALL')
        env = dict(os.environ, PKG_UPGRADE='true')
        self.hook('+PRE_INSTALL')
        subprocess.run(command, cwd=self.root, env=env, check=True, timeout=5)
        self.hook('+POST_INSTALL.post')
        self.assertFalse(self.marker.exists())
        denied = subprocess.run(command, cwd=self.root, env=dict(env, PKG_UPGRADE=''),
                                capture_output=True, timeout=5)
        self.assertNotEqual(denied.returncode, 0)
        self.assertIn(b'client gate', denied.stderr)
        self.assertTrue(self.marker.exists())
        self.assertEqual((marker.parent / 'package-maintenance').read_text(), 'remove\n')
        self.assertEqual(marker.read_text(), 'pending')

    def removal_window(self, existing):
        # test_package replaces every system path before invoking /bin/sh.
        # Neither an actual pkg invocation nor a real service is used.
        with patch.object(sys, 'path', [str(SRC / 'opnsense/scripts/MullvadRotator'), *sys.path]):
            import main
        case = self
        gate = case.root / 'durable' / 'gate-profile.json'
        gate.parent.mkdir(mode=0o700, exist_ok=True)
        gate.write_text('pending')
        if existing:
            case.runtime.mkdir(mode=0o700)
            case.marker.touch()
        event = subprocess.run(case.command('+PRE_DEINSTALL'), cwd=case.root,
                               env=dict(os.environ, PKG_UPGRADE=''), capture_output=True, timeout=5)
        self.assertNotEqual(event.returncode, 0)
        self.assertIn(b'client gate', event.stderr)
        self.assertEqual(gate.read_text(), 'pending')
        # A nonzero hook return may be ignored. Keep the synthetic service
        # disconnected and observe whether a tick reaches it in this interval.
        previous = os.umask(0o077)
        self.addCleanup(os.umask, previous)
        store = main.Store(gate.parent, case.runtime)
        with patch.object(main, 'Store', return_value=store), patch.object(main, 'Service') as service, \
                patch.object(main.signal, 'alarm'), patch.object(main.signal, 'signal'):
            try:
                main.main(['tick'])
            except ValueError as exc:
                self.assertIn(str(exc), ('maintenance', 'busy'))
            service.return_value.tick.assert_not_called()
        if existing:
            self.assertTrue(case.marker.is_file())
        self.assertEqual(gate.read_text(), 'pending')

    def test_K_preexisting_maintenance_stays_blocked(self):
        self.removal_window(True)

    def test_K_fresh_maintenance_blocks_tick_if_removal_continues(self):
        self.removal_window(False)

    def test_prior_maintenance_survives_reboot_and_needs_separate_resolution(self):
        self.removal_window(True)
        import main
        store = main.Store(self.root / 'durable', self.runtime)
        self.assertEqual(self.marker.read_bytes(), b'')
        command = ['resume-package', '0.6.15', '--confirm-aborted']
        resolved = command + ['--confirm-prior-ended']
        with patch.object(main, 'Store', return_value=store), patch.object(main, 'Service') as service, \
                patch.object(main.os, 'geteuid', return_value=0), patch.object(main.subprocess, 'run') as running, \
                patch.object(main.companion, 'identity', return_value=('0.6.15', 'commit', 'tree')), \
                patch.object(main.companion, 'pkg'), patch.object(main.syslog, 'syslog') as audit:
            running.return_value.returncode = 1
            shutil.rmtree(self.runtime)
            self.runtime.mkdir(mode=0o700)
            for args in (['tick'], ['worker'], command):
                with self.assertRaisesRegex(ValueError, 'maintenance'):
                    main.main(args)
            self.marker.write_text('other operation')
            with self.assertRaisesRegex(ValueError, 'maintenance'):
                main.main(resolved)
            self.assertEqual(self.marker.read_text(), 'other operation')
            self.marker.unlink()  # the previous owner has finished independently
            self.assertTrue(main.main(resolved)['ok'])
            audit.assert_called_once()
            service.assert_not_called()
            self.assertEqual((store.durable / 'gate-profile.json').read_text(), 'pending')

    def test_aborted_removal_needs_independent_confirmation_idle_pkg_and_intact_package(self):
        self.removal_window(False)
        import main
        durable = self.root / 'durable'
        store = main.Store(durable, self.runtime)
        marker = durable / 'package-maintenance'
        command = ['resume-package', '0.6.15', '--confirm-aborted']
        previous = os.umask(0o077)
        self.addCleanup(os.umask, previous)
        with patch.object(main, 'Store', return_value=store), patch.object(main, 'Service') as service, \
                patch.object(main.os, 'geteuid', return_value=0) as uid, \
                patch.object(main.subprocess, 'run') as running, patch.object(main.companion, 'pkg') as pkg, \
                patch.object(main.companion, 'identity', return_value=('0.6.15', 'commit', 'tree')) as identity, \
                patch.object(main.syslog, 'syslog') as audit:
            uid.return_value = 1
            with self.assertRaisesRegex(ValueError, 'invalid_action'):
                main.main(command)
            uid.return_value = 0
            with self.assertRaisesRegex(ValueError, 'invalid_action'):
                main.main(command[:-1])
            running.return_value.returncode = 0
            with self.assertRaisesRegex(ValueError, 'busy'):
                main.main(command)
            running.return_value.returncode = 1
            for stale in ('0.6.6', '0.6.7', '0.6.8', '0.6.9', '0.6.10', '0.6.11', '0.6.12', '0.6.13', '0.6.14'):
                with self.subTest(stale=stale), self.assertRaisesRegex(ValueError, 'package_changed'):
                    main.main([command[0], stale, command[2]])
            pkg.side_effect = subprocess.CalledProcessError(1, 'pkg')
            with self.assertRaises(subprocess.CalledProcessError):
                main.main(command)
            pkg.side_effect = None
            self.assertTrue(marker.exists() and self.marker.exists())
            self.marker.unlink()  # simulated loss of volatile state
            with self.assertRaisesRegex(ValueError, 'maintenance'):
                main.main(['tick'])
            with store.lock('install', shared=True), self.assertRaisesRegex(ValueError, 'busy'):
                main.main(command)
            audit.assert_not_called()
            self.assertTrue(main.main(command)['ok'])
            pkg.assert_called_with('check', '-s', 'os-mullvad-rotator')
            service.assert_not_called()
            audit.assert_called_once()
            self.assertFalse(marker.exists() or self.marker.exists())
            self.assertEqual((durable / 'gate-profile.json').read_text(), 'pending')
            with self.assertRaisesRegex(ValueError, 'maintenance'):
                main.main(command)

    def test_replacement_and_failed_post_removal_keep_interlock(self):
        self.hook('+PRE_INSTALL')
        with patch.dict(os.environ, PKG_UPGRADE='true'):
            self.hook('+PRE_DEINSTALL')
            self.hook('+POST_DEINSTALL.post')
        self.assertTrue(self.marker.exists())
        self.hook('+POST_INSTALL.post')
        self.removal_window(False)
        self.configd.write_text('#!/bin/sh\nexit 1\n')
        with self.assertRaises(subprocess.CalledProcessError):
            self.hook('+POST_DEINSTALL.post')
        self.assertTrue(self.marker.exists())
        self.configd.write_text('#!/bin/sh\nexit 0\n')
        self.hook('+POST_DEINSTALL.post')
        self.assertFalse(self.runtime.exists())
        self.assertTrue((self.root / 'durable' / 'gate-profile.json').exists())

    def test_old_upgrade_touch_and_new_upgrade_order(self):
        with patch.dict(os.environ, PKG_UPGRADE='true'):
            self.hook('+PRE_INSTALL')
            self.marker.touch()  # versions through 0.6.6
            self.hook('+POST_INSTALL.post')
            self.assertFalse(self.marker.exists())
            self.hook('+PRE_DEINSTALL')
            self.hook('+PRE_INSTALL')
            self.assertEqual(self.marker.read_text(), 'upgrade\n')
            self.hook('+POST_INSTALL.post')
            self.assertFalse(self.marker.exists())

    def test_reboot_during_removal_and_foreign_marker_before_post(self):
        self.removal_window(False)
        self.marker.unlink()
        self.removal_window(False)
        self.assertEqual(self.marker.read_text(), 'remove\n')
        self.marker.write_text('other operation')
        self.hook('+POST_DEINSTALL.post')
        with self.assertRaises(subprocess.CalledProcessError):
            self.hook('+POST_INSTALL.post')
        self.assertEqual(self.marker.read_text(), 'other operation')
        self.assertEqual((self.root / 'durable/package-maintenance').read_text(), 'remove\n')

    def test_legacy_recovery_journal_survives_package_window_and_can_finish(self):
        import main
        import test_recovery_upgrade
        case = test_recovery_upgrade.ExtraRotation()
        self.addCleanup(case.doCleanups)
        t, f, key, rev = case.legacy(False)
        store = f.service.store
        # Run the real hooks on the store holding the 0.6.5 reassignment.
        self.root = store.durable.parent
        self.runtime = store.run
        self.marker = self.runtime / 'maintenance'
        store.durable = store.durable.rename(self.root / 'durable')
        self.addCleanup(os.umask, os.umask(0o077))
        journal = store.read('journal-' + key)
        with patch.dict(os.environ, PKG_UPGRADE='true'):
            self.hook('+PRE_INSTALL')
            self.hook('+PRE_DEINSTALL')
            with patch.object(main, 'Store', return_value=store), self.assertRaisesRegex(ValueError, 'maintenance'):
                main.main(['recover'])
            self.assertEqual(journal, store.read('journal-' + key))
            self.hook('+POST_INSTALL.post')
        self.assertEqual(journal, store.read('journal-' + key))
        f.service.resume_journal(key, rev)
        self.assertEqual(t.pf.status(None), 'absent')
        self.assertFalse(store.read('journal-' + key))
        self.assertEqual(store.read(key)['good'], f.lab.values)

    def test_worker_respects_package_gate(self):
        with patch.object(sys, 'path', [str(SRC / 'opnsense/scripts/MullvadRotator'), *sys.path]):
            import main
        self.hook('+PRE_INSTALL')
        store = main.Store(self.root / 'durable', self.runtime)
        previous = os.umask(0o077)
        self.addCleanup(os.umask, previous)
        with patch.object(main, 'Store', return_value=store), patch.object(main, 'Service') as service:
            for entry in ('request', 'worker', 'tick', 'recover'):
                with self.assertRaisesRegex(ValueError, 'maintenance'):
                    main.main([entry])
            self.hook('+POST_INSTALL.post')
            with store.lock('install'), self.assertRaisesRegex(ValueError, 'busy'):
                main.main(['tick'])
            service.assert_not_called()

    def test_wait_for_workers_before_file_replacement(self):
        self.runtime.mkdir(mode=0o700)
        for name in ('+PRE_INSTALL', '+PRE_DEINSTALL'):
            self.marker.unlink(missing_ok=True)
            with (self.runtime / 'install.lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_SH)
                with subprocess.Popen(self.command(name), cwd=self.root) as proc:
                    try:
                        deadline = time.monotonic() + 3
                        while not self.marker.exists() and time.monotonic() < deadline:
                            time.sleep(0.01)
                        self.assertTrue(self.marker.exists())
                        with self.assertRaises(subprocess.TimeoutExpired):
                            proc.wait(timeout=0.1)
                    finally:
                        fcntl.flock(lock, fcntl.LOCK_UN)
                    self.assertEqual(proc.wait(timeout=3), 0)


if __name__ == '__main__':
    unittest.main()

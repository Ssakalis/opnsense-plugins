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
        for previous in ('0.6.3', '0.6.4', '0.6.5'):
            self.assertIn(previous, firmware[1:])
            self.assertGreater(tuple(map(int, version.split('.'))), tuple(map(int, previous.split('.'))))
        expected = f'os-{PLUGIN.name}-{version}.pkg'
        for document in ('README.md', 'README.en.md', 'docs/Build.md'):
            examples = re.findall(r'os-mullvad-rotator-[\d.]+\.pkg', (PLUGIN / document).read_text())
            self.assertEqual(set(examples), {expected}, document)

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
        self.assertFalse(self.marker.exists())  # if aborted, allow journal recovery
        self.assertEqual(marker.read_text(), 'pending')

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

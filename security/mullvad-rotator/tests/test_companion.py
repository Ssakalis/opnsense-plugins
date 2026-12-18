"""Exercise the fixed package action without invoking pkg or opening a socket."""
import hashlib
import sys
from types import SimpleNamespace
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from test_engine import ALL, A, PROFILE, Lab, Service, Store, selection
import companion as c


class RootFile(type(Path())):
    """A synthetic root-owned file, keeping real file modes and inode stamps."""
    def lstat(self):
        actual = super().lstat()
        return SimpleNamespace(**{key: 0 if key == 'st_uid' else getattr(actual, key)
                                  for key in dir(actual) if key.startswith('st_')})


class InstallHelper(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = Store(self.root / 'config', self.root / 'run')
        self.jobs, self.calls = [], []
        self.native = Lab()
        self.service = Service(self.store, self.native.native, self.native, spawn=self.jobs.append)
        self.enterContext(patch.object(c.quantum, 'HELPER', RootFile(self.root / c.NAME)))
        self.enterContext(patch.object(c, 'NOTICES', RootFile(self.root / 'NOTICES.txt')))
        self.enterContext(patch.object(c, 'CONFIG', self.root / (c.REPO + '.conf')))
        self.enterContext(patch.object(c, 'KEYS', self.root))
        self.enterContext(patch.object(c.platform, 'system', return_value='FreeBSD'))
        self.enterContext(patch.object(c.platform, 'machine', return_value='amd64'))
        self.enterContext(patch.object(c, 'trusted', side_effect=lambda path, _: path.read_bytes()))
        self.enterContext(patch.object(c, 'pkg', side_effect=self.command))
        self.enterContext(patch.object(sys, 'platform', 'freebsd15'))
        self.enterContext(patch.object(c, 'DURABLE', self.store.durable, create=True))
        self.version = self.enterContext(patch.object(subprocess, 'check_output', return_value=b'mvr-pq-2\n'))
        self.registered = self.corrupt = self.interrupt = False
        self.owner = 'security/' + c.NAME
        self.installed = {}
        self.pem = b'test public key'
        self.key = self.root / (c.REPO + '-' + hashlib.sha256(self.pem).hexdigest() + '.pem')
        self.key.write_bytes(self.pem)
        self.config = ('SsakalisPlugins: {\n  "enabled": true,\n  "mirror_type": "none",\n  "priority": 0,\n'
                       f'  "pubkey": "{self.key}",\n  "signature_type": "pubkey",\n'
                       '  url: "https://example.test/26.7/amd64/development"\n}\n')
        c.CONFIG.write_text(self.config)
        self.overrides = {}

    def command(self, *args, **kwargs):
        self.calls.append(args)
        if 'update' in args or 'fetch' in args:
            repos = args[args.index('-R') + 1]
            self.assertEqual(list(repos.iterdir()), [repos / c.CONFIG.name])
            self.assertEqual((repos.parent / 'key.pem').read_bytes(), self.pem)
            self.assertEqual(args[args.index('-r') + 1], c.REPO)
            if 'fetch' in args:
                files = args[args.index('fetch') + 4]
                self.assertEqual(args[-1], c.NAME)
                (files / 'helper.pkg').write_bytes(b'pkg')
            return ''
        if args[0] == 'which':
            if not self.owner:
                raise subprocess.CalledProcessError(1, args)
            return self.owner
        if args[0] == 'query':
            if args[1] == '-e':
                return c.NAME if self.registered else ''
            archived = args[1] == '-F'
            fmt = args[-1] if archived else args[1]
            if fmt == '%n|%v|%q|%o|%At=%Av':
                def part(key):
                    return (self.command(*args[:-1], key) if archived
                            else self.command('query', key, args[-1]))
                prefix = part('%n|%v|%q|%o')
                return '\n'.join(prefix + '|' + row for row in part('%At=%Av').splitlines())
            if archived and fmt in self.overrides:
                return self.overrides[fmt]
            name = c.NAME if archived else args[-1]
            if not archived and name == c.NAME and fmt in self.installed:
                return self.installed[fmt]
            if fmt == '%Fp|%Fs':
                return '\n'.join(f'{path}|1${hashlib.sha256(data).hexdigest()}'
                                 for path, data in [(c.quantum.HELPER, b'helper'), (c.NOTICES, b'notices')])
            origin = 'opnsense/' if name == c.PARENT else 'security/'
            return {
                '%n|%v|%q|%o': f'{name}|0.5.0|{c.ABI}|{origin}{name}',
                '%At=%Av': f'product_id={name}\nproduct_abi=26.7\nproduct_arch=amd64\nproduct_version=0.5.0\n'
                           f'product_hash={"a"*40}\nproduct_tree={"b"*40}',
                '%#d': '0', '%Fp': f'{c.quantum.HELPER}\n{c.NOTICES}'
            }[fmt]
        self.assertIn(args[0], ('add', 'check'))
        if args[0] == 'add':
            self.registered = True
            c.quantum.HELPER.write_bytes(b'helper')
            c.quantum.HELPER.chmod(0o755)
            c.NOTICES.write_bytes(b'notices')
            if self.interrupt:
                raise SystemExit
        elif self.corrupt:
            raise subprocess.CalledProcessError(1, 'secret')
        return ''

    def test_exact_request_and_no_profile_action(self):
        for bad in (None, {}, {'confirm': 1}, {'confirm': 'true'}, {'confirm': True, 'repo': 'other'}):
            with self.assertRaisesRegex(ValueError, 'invalid_request'):
                self.service.request('installhelper', bad)
        self.assertEqual(self.jobs, [])
        job = self.service.request('installhelper', {'confirm': True})['job']
        self.assertEqual(job, self.service.request('installhelper', {'confirm': True})['job'])
        self.assertEqual(self.jobs, [job])
        with patch.object(self.service, 'native', return_value={'supported': True}) as inv:
            self.service.worker(job)
            inv.assert_called_once_with('inventory')
        self.assertEqual(self.service.job(job)['status'], 'done')
        add, = [a for a in self.calls if a[0] == 'add']
        self.assertEqual(add[1], '-I')
        self.assertFalse(add[2].exists())
        self.assertIn(('check', '-s', c.NAME), self.calls)
        self.assertEqual(self.native.actions, [])

    def test_unavailable_feed_or_foreign_helper_never_invokes_pkg(self):
        self.assertTrue(c.installable())
        self.assertFalse(self.calls)
        for old, new in [('pubkey"', 'badkey"'), ('https:', 'http:'), ('pubkey"', 'none"'),
                         ('"enabled": true', '"enabled": false'), ('amd64/', 'arm64/')]:
            c.CONFIG.write_text(self.config.replace(old, new))
            self.assertFalse(c.installable())
        c.CONFIG.write_text(self.config)
        self.key.write_bytes(b'changed')
        self.assertFalse(c.installable())
        self.key.write_bytes(self.pem)
        c.quantum.HELPER.symlink_to(self.root / 'missing')
        self.assertFalse(c.installable())
        with self.assertRaisesRegex(ValueError, 'quantum_conflict'):
            c.install(self.store)
        self.assertFalse(self.calls)

    def test_wrong_version_commit_dependencies_or_files_never_added(self):
        attrs = self.command('query', '-F', 'file', '%At=%Av')
        for fmt, value in (('%n|%v|%q|%o', 'unexpected'), ('%#d', '1'), ('%Fp', '/bin/sh'),
                           ('%At=%Av', attrs.replace('0.5.0', '0.5.1')),
                           ('%At=%Av', attrs.replace('a'*40, 'b'*40)),
                           ('%At=%Av', attrs.replace('b'*40, 'a'*40))):
            self.overrides = {fmt: value}
            with self.assertRaisesRegex(ValueError, 'quantum_repo'):
                c.install(self.store)
        self.assertFalse(any(args[0] == 'add' for args in self.calls))

    def test_install_failure_is_not_reported_as_success(self):
        self.version.return_value = b'old'
        with self.assertRaisesRegex(ValueError, 'quantum_install'):
            c.install(self.store)
        self.assertEqual(c.status(self.store), 'failed')

    def test_error_before_add_is_not_an_installation(self):
        with patch.object(c, 'pkg', side_effect=subprocess.CalledProcessError(1, 'secret')):
            with self.assertRaisesRegex(ValueError, '^quantum_repo$'):
                c.install(self.store)

    def test_bad_checksum_survives_restart_before_even_version_can_run(self):
        self.corrupt = True
        job = self.service.request('installhelper', {'confirm': True})['job']
        with patch.object(self.service, 'native', return_value={'supported': True}):
            self.service.worker(job)
        self.assertEqual(self.service.job(job)['error'], 'quantum_install')
        self.assertTrue(c.quantum.HELPER.is_file())
        self.store = Store(self.store.durable, self.root / 'boot')
        self.assertFalse(c.quantum.available())
        self.version.assert_not_called()
        self.assertEqual(c.status(self.store), 'failed')
        with self.assertRaisesRegex(ValueError, 'quantum_unavailable'):
            c.quantum.preflight({}, {}, {})
        self.version.assert_not_called()

    def test_installed_is_read_only_until_authorized_recheck(self):
        self.command('add', '-I', 'fixture')
        self.assertEqual(c.status(self.store), 'unverified')
        self.assertFalse(c.quantum.available())
        self.version.assert_not_called()
        self.assertFalse(list(self.store.durable.iterdir()))
        self.assertFalse(any(args[0] == 'check' for args in self.calls))
        c.recheck(self.store)
        self.assertEqual(c.status(self.store), 'verified')
        self.assertTrue(c.quantum.available())
        self.assertEqual(sum(args[0] == 'check' for args in self.calls), 1)
        self.assertEqual(sum(args[0] == 'add' for args in self.calls), 1)
        self.assertFalse(any('fetch' in args for args in self.calls))

    def test_pending_marker_precedes_pkg_and_survives_aborted_install(self):
        self.interrupt = True
        with self.assertRaises(SystemExit):
            c.install(self.store)
        restarted = Store(self.store.durable, self.root / 'boot')
        self.assertEqual(c.status(restarted), 'checking')
        self.assertFalse(c.quantum.available())
        self.version.assert_not_called()
        self.assertFalse(c.installable(restarted))
        c.recheck(restarted)
        self.assertEqual(c.status(restarted), 'verified')
        self.assertEqual(sum(args[0] == 'add' for args in self.calls), 1)

    def test_failed_marker_write_prevents_pkg_add(self):
        with patch.object(self.store, 'write', side_effect=OSError('full')):
            with self.assertRaisesRegex(ValueError, 'quantum_install'):
                c.install(self.store)
        self.assertFalse(any(args[0] == 'add' for args in self.calls))

    def test_exchanged_package_file_and_partial_upgrade_block_execution(self):
        c.install(self.store)
        self.version.reset_mock()
        self.calls.clear()
        before = self.store.path('helper-check', False).read_bytes()
        for _ in range(3):
            self.assertEqual(c.status(self.store), 'verified')
        self.assertFalse(any(args[0] == 'check' for args in self.calls))
        self.assertEqual(before, self.store.path('helper-check', False).read_bytes())
        c.quantum.HELPER.write_bytes(b'changed')
        self.assertEqual(c.status(self.store), 'unverified')
        self.assertFalse(c.quantum.available())
        self.version.assert_not_called()
        self.corrupt = True
        with self.assertRaisesRegex(ValueError, 'quantum_verify'):
            c.recheck(self.store)
        self.assertEqual(c.status(self.store), 'failed')
        self.version.assert_not_called()
        self.corrupt = False
        c.quantum.HELPER.write_bytes(b'helper')
        c.recheck(self.store)
        self.version.reset_mock()
        new = self.command('query', '%At=%Av', c.NAME).replace('a'*40, 'b'*40)
        self.installed['%At=%Av'] = new
        self.assertEqual(c.status(self.store), 'incompatible')
        self.assertFalse(c.quantum.available())
        with self.assertRaisesRegex(ValueError, 'quantum_verify'):
            c.recheck(self.store)
        self.version.assert_not_called()

    def test_invalid_installed_metadata_never_reaches_version(self):
        self.command('add', '-I', 'fixture')
        attrs = self.command('query', '%At=%Av', c.NAME)
        for fmt, value in (('%n|%v|%q|%o', 'unexpected'), ('%#d', '1'), ('%Fp', '/extra'),
                           ('%At=%Av', attrs.replace('0.5.0', '0.5.1')),
                           ('%At=%Av', attrs.replace('b'*40, 'a'*40)),
                           ('%At=%Av', attrs.replace('amd64', 'arm64'))):
            self.installed = {fmt: value}
            with self.assertRaisesRegex(ValueError, 'quantum_verify'):
                c.recheck(self.store)
            self.assertFalse(c.quantum.available())
            self.version.assert_not_called()

    def test_only_unowned_secure_lab_install_is_manual(self):
        self.owner = ''
        self.assertEqual(c.status(self.store), 'missing')
        c.quantum.HELPER.write_bytes(b'manual')
        c.quantum.HELPER.chmod(0o755)
        self.assertEqual(c.status(self.store), 'manual')
        self.assertTrue(c.quantum.available())
        self.version.reset_mock()
        c.quantum.HELPER.chmod(0o777)
        self.assertEqual(c.status(self.store), 'incompatible')
        self.version.assert_not_called()
        c.quantum.HELPER.chmod(0o755)
        self.owner = 'security/other'
        self.assertFalse(c.quantum.available())
        self.version.assert_not_called()
        self.owner = ''
        self.registered = True
        self.assertFalse(c.quantum.available())
        self.version.assert_not_called()

    def test_damaged_receipt_cannot_turn_a_package_into_manual(self):
        c.install(self.store)
        self.version.reset_mock()
        self.store.path('helper-check', False).write_bytes(b'{')
        self.owner = ''
        self.registered = False
        c.NOTICES.unlink()
        self.assertEqual(c.status(self.store), 'failed')
        self.assertFalse(c.quantum.available())
        self.version.assert_not_called()

    def test_incomplete_registration_cannot_be_installed_over(self):
        self.registered = True
        self.assertEqual(c.status(self.store), 'incompatible')
        with self.assertRaisesRegex(ValueError, 'quantum_conflict'):
            c.install(self.store)
        self.assertFalse(any('fetch' in args or 'add' in args for args in self.calls))
        self.version.assert_not_called()

    def test_manual_install_cannot_be_overwritten_by_package_verification(self):
        self.owner = ''
        c.quantum.HELPER.write_bytes(b'manual')
        c.quantum.HELPER.chmod(0o755)
        with self.assertRaisesRegex(ValueError, 'quantum_verify'):
            c.recheck(self.store)
        self.assertFalse(list(self.store.durable.iterdir()))
        self.assertTrue(c.quantum.available())

    def test_explicit_recheck_deduplicates_and_shares_helper_lock(self):
        self.command('add', '-I', 'fixture')
        for bad in (False, None, 1, 'true', 'false'):
            with self.assertRaisesRegex(ValueError, 'invalid_request'):
                self.service.request('installhelper', {'verify_only': bad, 'confirm': True})
        args = {'confirm': True, 'verify_only': True}
        job = self.service.request('installhelper', args)['job']
        self.assertEqual(self.service.request('installhelper', args)['job'], job)
        with self.assertRaisesRegex(ValueError, 'busy'):
            self.service.request('installhelper', {'confirm': True})
        with patch.object(self.service, 'native', return_value={'supported': True}):
            self.service.worker(job)
        self.assertEqual(self.service.job(job)['status'], 'done')
        self.assertEqual(c.status(self.store), 'verified')
        self.assertEqual(sum(args[0] == 'add' for args in self.calls), 1)
        self.assertEqual(sum(args[0] == 'check' for args in self.calls), 1)
        self.assertFalse(any('fetch' in args for args in self.calls))
        self.assertEqual(self.native.actions, [])

    def test_rechecking_a_verified_package_revokes_availability_on_failure(self):
        self.command('add', '-I', 'fixture')
        c.recheck(self.store)
        self.assertTrue(self.service.index()['quantum_available'])
        self.corrupt = True
        self.calls.clear()
        job = self.service.request('installhelper', dict(confirm=True, verify_only=True))['job']
        with patch.object(self.service, 'native', return_value={'supported': True}):
            self.service.worker(job)
        self.assertEqual(self.service.job(job)['error'], 'quantum_verify')
        for _ in range(2):
            status = self.service.index()
            self.assertEqual(status['quantum_helper'], 'failed')
            self.assertFalse(status['quantum_available'])
            self.assertFalse(status['quantum_installable'])
        self.assertEqual(sum(call[0] == 'check' for call in self.calls), 1)
        self.assertFalse(any('fetch' in call or 'add' in call for call in self.calls))
        self.assertEqual(self.native.actions, [])

    def test_replacement_during_check_cannot_run_even_if_pkg_reports_success(self):
        self.command('add', '-I', 'fixture')
        c.quantum.HELPER.write_bytes(b'replaced')
        with self.assertRaisesRegex(ValueError, 'quantum_verify'):
            c.recheck(self.store)
        self.assertEqual(c.status(self.store), 'failed')
        self.version.assert_not_called()

    def test_partial_verification_record_is_not_a_positive_status(self):
        c.install(self.store)
        receipt = self.store.read(c.CHECK)
        del receipt['sha256']
        self.store.write(c.CHECK, receipt)
        self.version.reset_mock()
        self.assertEqual(c.status(self.store), 'failed')
        self.assertFalse(c.quantum.available())
        self.version.assert_not_called()

    def test_concurrent_helper_check_rejects_job_without_touching_trust(self):
        self.command('add', '-I', 'fixture')
        job = self.service.request('installhelper', {'confirm': True, 'verify_only': True})['job']
        with self.store.lock('helper'), patch.object(self.service, 'native', return_value={'supported': True}):
            self.service.worker(job)
        self.assertEqual(self.service.job(job)['error'], 'busy')
        self.assertEqual(c.status(self.store), 'unverified')
        self.version.assert_not_called()
        self.assertFalse(any(args[0] == 'check' for args in self.calls))

    def test_trust_lost_during_negotiation_forbids_kernel_commit(self):
        c.install(self.store)
        profile = dict(PROFILE, multihop=False, quantum=True, outer=4)
        pair = A, A
        target = selection.mapping(ALL, pair, profile)

        def reply(proc, timeout):
            if timeout == 60:
                self.store.write(c.CHECK, {'state': 'failed'})
                return b'ready mvr-pq-2\n'
            return b'{}\n'

        with patch.object(c.quantum, '_line', side_effect=reply), patch.object(subprocess, 'Popen') as start:
            proc = start.return_value
            with self.assertRaisesRegex(ValueError, 'quantum_unavailable'):
                c.quantum.connect(self.store, profile, '10.77.0.2', target, ALL, pair, lambda: None)
            proc.kill.assert_called_once()
            self.assertEqual(proc.stdin.write.call_count, 1)

    def test_replaced_registration_cannot_use_an_old_verified_binary(self):
        c.install(self.store)
        self.version.reset_mock()
        # A package database replacement can leave file dates unchanged.
        self.installed['%Fp|%Fs'] = '/extra|1$' + 'a' * 64
        self.assertFalse(c.quantum.available())
        self.version.assert_not_called()

    def fail_add(self, *, files=(), crash=False):
        def command(*args, **kwargs):
            if args[0] != 'add':
                return self.command(*args, **kwargs)
            self.calls.append(args)
            self.assertEqual(self.store.read(c.CHECK)['state'], 'checking')
            for path in files:
                path.write_bytes(b'unknown')
                path.chmod(0o755)
            if crash:
                raise SystemExit
            raise subprocess.CalledProcessError(1, args)

        with patch.object(c, 'pkg', side_effect=command):
            if crash:
                with self.assertRaises(SystemExit):
                    c.install(self.store)
            else:
                with self.assertRaisesRegex(ValueError, 'quantum_install'):
                    c.install(self.store)
        self.owner = ''
        self.store = Store(self.store.durable, self.root / 'boot')
        self.service.store = self.store

    def test_failed_add_without_registration_requires_a_separate_confirmed_retry(self):
        self.fail_add()
        before = self.store.path(c.CHECK, False).read_bytes()
        inventory = dict(self.native.native('inventory'), supported=True)
        with patch.object(self.service, 'native', side_effect=lambda op: inventory if op == 'inventory'
                          else self.native.native(op)):
            for _ in range(2):
                info = self.service.index()
                self.assertEqual(info['quantum_helper'], 'interrupted')
                self.assertTrue(info['quantum_installable'])
                self.assertFalse(info['quantum_available'])
            job = self.service.request('installhelper', dict(confirm=True, verify_only=True))['job']
            self.service.worker(job)
            self.assertEqual(self.service.job(job)['error'], 'quantum_verify')
            self.assertEqual(before, self.store.path(c.CHECK, False).read_bytes())
            self.assertEqual(sum(call[0] == 'add' for call in self.calls), 1)
            self.version.assert_not_called()
            self.owner = 'security/' + c.NAME
            job = self.service.request('installhelper', dict(confirm=True))['job']
            self.service.worker(job)
            self.assertEqual(self.service.job(job)['status'], 'done')
        self.assertEqual(c.status(self.store), 'verified')
        self.assertEqual(sum(call[0] == 'add' for call in self.calls), 2)
        self.assertEqual(self.version.call_count, 1)
        self.assertEqual(self.native.actions, [])

    def test_interrupted_add_without_files_requires_a_still_trusted_feed(self):
        self.fail_add(crash=True)
        self.assertEqual(c.status(self.store), 'interrupted')
        self.assertFalse(c.quantum.available())
        self.assertTrue(c.installable(self.store))
        self.key.write_bytes(b'changed')
        self.assertFalse(c.installable(self.store))
        with self.assertRaisesRegex(ValueError, 'quantum_repo'):
            c.install(self.store)
        self.assertEqual(sum(call[0] == 'add' for call in self.calls), 1)
        self.assertEqual(self.store.read(c.CHECK)['state'], 'checking')
        self.version.assert_not_called()

    def test_partial_unregistered_install_never_becomes_manual_or_overwritten(self):
        self.fail_add(files=[c.quantum.HELPER], crash=True)
        before = self.store.path(c.CHECK, False).read_bytes()
        self.assertEqual(c.status(self.store), 'incomplete')
        self.assertFalse(c.quantum.available())
        self.assertFalse(c.installable(self.store))
        with self.assertRaisesRegex(ValueError, 'quantum_conflict'):
            c.install(self.store)
        with self.assertRaisesRegex(ValueError, 'quantum_verify'):
            c.recheck(self.store)
        self.assertEqual(before, self.store.path(c.CHECK, False).read_bytes())
        self.assertEqual(c.quantum.HELPER.read_bytes(), b'unknown')
        self.assertEqual(sum(call[0] == 'add' for call in self.calls), 1)
        self.version.assert_not_called()
        # Emulate a separate, operator-reviewed repair from the matching signed package.
        self.owner = 'security/' + c.NAME
        self.command('add', '-I', 'fixture')
        self.assertFalse(c.quantum.available())
        self.version.assert_not_called()
        c.recheck(self.store)
        self.assertEqual(c.status(self.store), 'verified')
        self.assertEqual(self.version.call_count, 1)

    def test_helper_registration_is_rechecked_before_executing_protocol(self):
        self.command('add', '-I', 'fixture')

        def command(*args, **kwargs):
            result = self.command(*args, **kwargs)
            if args[0] == 'check':
                self.installed['%At=%Av'] = self.command('query', '%At=%Av', c.NAME).replace('a'*40, 'b'*40)
            return result

        with patch.object(c, 'pkg', side_effect=command), self.assertRaisesRegex(ValueError, 'quantum_verify'):
            c.recheck(self.store)
        self.version.assert_not_called()
        self.assertFalse(c.quantum.available())
        self.assertEqual(self.store.read(c.CHECK)['state'], 'failed')

    def test_file_appearing_while_writing_marker_blocks_add(self):
        write = self.store.write

        def concurrent(key, payload, *args):
            write(key, payload, *args)
            if key == c.CHECK and payload['state'] == 'checking':
                c.quantum.HELPER.write_bytes(b'unknown')

        with patch.object(self.store, 'write', side_effect=concurrent), self.assertRaisesRegex(ValueError, 'quantum_install'):
            c.install(self.store)
        self.assertEqual(c.quantum.HELPER.read_bytes(), b'unknown')
        self.assertEqual(c.status(self.store), 'incomplete')
        self.assertFalse(any(args[0] == 'add' for args in self.calls))
        self.version.assert_not_called()

    def test_old_ambiguous_marker_cannot_trigger_install_or_execution(self):
        for state in ('failed', 'checking'):
            with self.subTest(state=state):
                self.store.write(c.CHECK, dict(state=state))
                self.assertEqual(c.status(self.store), 'incomplete')
                self.assertFalse(c.installable(self.store))
                with self.assertRaisesRegex(ValueError, 'quantum_repo'):
                    c.install(self.store)
                self.assertFalse(c.quantum.available())
                self.assertEqual(self.store.read(c.CHECK), dict(state=state))
                self.assertFalse(any('fetch' in args or 'add' in args for args in self.calls))
                self.version.assert_not_called()

    def test_known_bad_check_cannot_turn_into_an_install_after_package_removal(self):
        self.command('add', '-I', 'fixture')
        self.corrupt = True
        with self.assertRaisesRegex(ValueError, 'quantum_verify'):
            c.recheck(self.store)
        self.registered = False
        for path in (c.quantum.HELPER, c.NOTICES):
            path.unlink()
        self.assertEqual(c.status(self.store), 'incomplete')
        self.assertFalse(c.installable(self.store))
        self.assertFalse(c.quantum.available())
        with self.assertRaisesRegex(ValueError, 'quantum_repo'):
            c.install(self.store)
        self.assertEqual(sum(call[0] == 'add' for call in self.calls), 1)
        self.version.assert_not_called()

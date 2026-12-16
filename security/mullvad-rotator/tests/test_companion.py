"""Exercise the fixed package action without invoking pkg or opening a socket."""
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from test_engine import Lab, Service, Store
import companion as c


class InstallHelper(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = Store(self.root / 'config', self.root / 'run')
        self.jobs, self.calls = [], []
        self.native = Lab()
        self.service = Service(self.store, self.native.native, self.native, spawn=self.jobs.append)
        self.enterContext(patch.object(c.quantum, 'HELPER', self.root / c.NAME))
        self.enterContext(patch.object(c, 'NOTICES', self.root / 'NOTICES.txt'))
        self.enterContext(patch.object(c, 'CONFIG', self.root / (c.REPO + '.conf')))
        self.enterContext(patch.object(c, 'KEYS', self.root))
        self.enterContext(patch.object(c.platform, 'system', return_value='FreeBSD'))
        self.enterContext(patch.object(c.platform, 'machine', return_value='amd64'))
        self.enterContext(patch.object(c, 'trusted', side_effect=lambda path, _: path.read_bytes()))
        self.enterContext(patch.object(c, 'pkg', side_effect=self.command))
        self.available = self.enterContext(patch.object(c.quantum, 'available', return_value=True))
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
        if args[0] == 'query':
            archived = args[1] == '-F'
            fmt = args[-1] if archived else args[1]
            if archived and fmt in self.overrides:
                return self.overrides[fmt]
            name = c.NAME if archived else args[-1]
            origin = 'opnsense/' if name == c.PARENT else 'security/'
            return {
                '%n|%v|%q|%o': f'{name}|0.5.0|{c.ABI}|{origin}{name}',
                '%At=%Av': f'product_id={name}\nproduct_abi=26.7\nproduct_arch=amd64\nproduct_version=0.5.0\n'
                           f'product_hash={"a"*40}\nproduct_tree={"b"*40}',
                '%#d': '0', '%Fp': f'{c.quantum.HELPER}\n{c.NOTICES}'
            }[fmt]
        self.assertIn(args[0], ('add', 'check'))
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
            c.install()
        self.assertFalse(self.calls)

    def test_wrong_version_commit_dependencies_or_files_never_added(self):
        attrs = self.command('query', '-F', 'file', '%At=%Av')
        for fmt, value in (('%n|%v|%q|%o', 'unexpected'), ('%#d', '1'), ('%Fp', '/bin/sh'),
                           ('%At=%Av', attrs.replace('0.5.0', '0.5.1')),
                           ('%At=%Av', attrs.replace('a'*40, 'b'*40)),
                           ('%At=%Av', attrs.replace('b'*40, 'a'*40))):
            self.overrides = {fmt: value}
            with self.assertRaisesRegex(ValueError, 'quantum_repo'):
                c.install()
        self.assertFalse(any(args[0] == 'add' for args in self.calls))

    def test_install_failure_is_not_reported_as_success(self):
        self.available.return_value = False
        with self.assertRaisesRegex(ValueError, 'quantum_install'):
            c.install()
        with patch.object(c, 'pkg', side_effect=subprocess.CalledProcessError(1, 'secret')):
            with self.assertRaisesRegex(ValueError, '^quantum_repo$'):
                c.install()

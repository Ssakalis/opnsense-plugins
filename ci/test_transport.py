"""No external communication or real SSH credentials."""
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import transport as t


class Transfer(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.src, self.out = self.root / 'src', self.root / 'out'
        self.src.mkdir()
        (self.src / 'release.json').write_bytes(b'{}')
        (self.src / 'os-fixture-1.pkg').write_bytes(b'pkg')
        self.sha = '1' * 40
        self.digest = hashlib.sha256(b'{}').hexdigest()

    def test_artifact_round_trip(self):
        self.assertEqual(t.unpack(t.pack(self.src), self.out), self.digest)
        self.assertEqual(t.pack(self.out), t.pack(self.src))
        with self.assertRaises(FileExistsError):
            t.unpack(t.pack(self.src), self.out)

    def test_invalid_tar_links_paths_duplicates_and_symlinks(self):
        for i, (path, kind) in enumerate([('../x',tarfile.REGTYPE), ('x',tarfile.SYMTYPE),
                                         ('meta',tarfile.LNKTYPE), ('release.json',tarfile.REGTYPE)]):
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode='w') as archive:
                archive.add(self.src / 'release.json', 'release.json')
                entry = tarfile.TarInfo(path)
                entry.type = kind
                entry.size = 1
                archive.addfile(entry, io.BytesIO(b'x'))
            with self.assertRaises((ValueError, FileExistsError)):
                t.unpack(stream.getvalue(), self.root / str(i))
        self.assertFalse((self.root / 'x').exists())
        (self.src / 'meta').symlink_to('release.json')
        with self.assertRaises(ValueError):
            t.pack(self.src)

    def test_forced_ssh_command_separates_keys_and_channels(self):
        good = 'sign stable ' + self.sha + ' ' + self.digest
        self.assertEqual(t.request(good,'sign','stable'), [self.sha,self.digest])
        for bad in (good + ';', good.replace('stable','development'), good.replace('sign','build'),
                    'sign stable ' + self.sha, good.replace('1','X'), good + ' foo'):
            with self.assertRaises(ValueError):
                t.request(bad,'sign','stable')

    def test_native_client_pins_key_and_sends_only_release_data(self):
        with patch.dict(os.environ, NATIVE_HOST='test@fixture.invalid', NATIVE_SSH_KEY='synthetic-key',
                        NATIVE_KNOWN_HOSTS='host-key', GITHUB_OUTPUT=str(self.root/'env')):
            def ssh(argv, input):
                self.assertIn('-oStrictHostKeyChecking=yes', argv)
                self.assertIn('-oForwardAgent=no', argv)
                self.assertNotIn('NATIVE_SSH_KEY',os.environ)
                self.assertEqual(input, t.pack(self.src))
                self.assertNotIn(b'synthetic-key',input)
                self.assertEqual(argv[-1],'sign stable ' + self.sha + ' ' + self.digest)
                return input
            with patch.object(t,'run',side_effect=ssh):
                t.client('sign','stable',self.sha,self.digest,self.src,self.out)
            self.assertEqual((self.root/'env').read_text(), 'digest=' + self.digest + '\n')

    def test_builder_detaches_exact_bundle_without_remote(self):
        def git(*args):
            return subprocess.check_output(['git', '-C', self.src, *args], stderr=subprocess.PIPE)
        git('init','-b','main')
        git('add','.')
        git('-c','user.name=Test','-c','user.email=test@example.invalid','commit','-m','fixture')
        rev = git('rev-parse','HEAD').decode().strip()
        batch = git('bundle','create','-','HEAD')
        self.out.mkdir()
        t.checkout(batch, rev, self.out)
        self.assertEqual((self.out/'source'/'release.json').read_bytes(), b'{}')

    def test_signing_host_pins_program_and_rejects_changed_build_manifest(self):
        data = t.pack(self.src)
        cmd = 'sign stable ' + self.sha + ' '
        def fake_sign(argv):
            self.assertEqual(argv[3:7], [t.PINNED, 'sign', '--channel', 'stable'])
            self.assertEqual(argv[argv.index('--digest') + 1], self.digest)
            self.assertEqual(argv[argv.index('--commit') + 1], self.sha)
            self.assertEqual(t.pack(argv[argv.index('--input') + 1]), data)
            stage = argv[argv.index('--output') + 1]
            stage.mkdir()
            (stage / 'release.json').write_bytes(b'{"signed":true}')
            (stage / 'release.sig').write_bytes(b'fixture')
        with patch.object(t, 'run', side_effect=fake_sign) as runner:
            for trusted in (False, True):
                reply = io.BytesIO()
                with patch.dict(os.environ, SSH_ORIGINAL_COMMAND=cmd + (self.digest if trusted else '0' * 64)), \
                        patch.object(t.sys, 'stdin', SimpleNamespace(buffer=io.BytesIO(data))), \
                        patch.object(t.sys, 'stdout', SimpleNamespace(buffer=reply)):
                    if trusted:
                        t.serve('sign','stable')
                    else:
                        with self.assertRaises(ValueError):
                            t.serve('sign','stable')
                        runner.assert_not_called()
                if trusted:
                    t.unpack(reply.getvalue(),self.out)
                    self.assertEqual((self.out / 'release.sig').read_bytes(),b'fixture')
            runner.assert_called_once()

    def test_origin_requires_separate_trust_and_uses_fixed_root(self):
        cmd = 'promote development ' + self.sha
        data = t.pack(self.src)
        with patch.dict(os.environ, SSH_ORIGINAL_COMMAND=cmd, OPNSENSE_ORIGIN='/srv/dev'), \
                patch.object(t, 'run') as runner:
            for key in ('forbidden',''):
                reply = io.BytesIO()
                with patch.dict(os.environ, REPO_SIGNING_KEY=key), \
                        patch.object(t.sys, 'stdin', SimpleNamespace(buffer=io.BytesIO(data))), \
                        patch.object(t.sys, 'stdout', SimpleNamespace(buffer=reply)):
                    if key:
                        with self.assertRaises(ValueError):
                            t.serve('promote','development')
                        runner.assert_not_called()
                    else:
                        t.serve('promote','development')
                        self.assertEqual(reply.getvalue(), b'promoted\n')
            argv = runner.call_args.args[0]
            self.assertEqual(argv[3:7], [t.PINNED, 'promote', '--channel', 'development'])
            self.assertEqual(argv[-2:], ['--root', Path('/srv/dev')])


if __name__ == '__main__':
    unittest.main()

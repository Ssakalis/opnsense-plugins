"""Offline tests for the GitHub runner's FreeBSD artifact boundary."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import unsigned

r = unsigned.release


class UnsignedPair(unittest.TestCase):
    commit = 'a' * 40
    tree = 'b' * 40

    def target(self, channel='stable', sha=commit, framework=r.FRAMEWORK):
        source = f'{self.commit} {self.tree} 1800000001'
        with patch.object(r, 'run', side_effect=[framework, source, 'PLUGIN_VERSION=\t1.2.3']):
            return unsigned.expected(channel, sha)

    def test_lab_upload_uses_both_verified_filenames_on_the_allowed_push_only(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / '.github/workflows/quantum.yml').read_text()
        branch = "if: github.event_name == 'push' && github.ref == 'refs/heads/test/mullvad-rotator-0.6.7'"
        self.assertEqual(workflow.count(branch), 3)
        for upload in workflow.split(branch)[1:3]:
            self.assertEqual(upload.count('retention-days: 7'), 1)
        self.assertEqual(workflow.count('steps.verify.outputs.version'), 3)
        makefile = (root / r.SOURCE / 'Makefile').read_text()
        source = f'{self.commit} {self.tree} 1800000001'
        with patch.object(r, 'run', side_effect=[source, makefile]):
            target = unsigned.source('stable', self.commit)
        out, digest = self.pair(target)
        unsigned.verify(out, target, digest)
        for package in r.packages(target):
            filename = r.filename(target, package)
            self.assertIn('path: out/' + filename, workflow.replace('${{ steps.verify.outputs.version }}', target['version']))
            self.assertIn('describe_package "' + filename + '"', workflow.replace('$LAB_VERSION', target['version']))

    def test_signing_source_does_not_require_plugins_checkout(self):
        source = f'{self.commit} {self.tree} 1800000001'
        with patch.object(r, 'run', side_effect=[source, 'PLUGIN_VERSION=\t1.2.3']):
            result = unsigned.source('development', self.commit)
        self.assertEqual(result, self.target('development'))

    def test_channel_versions_and_pinned_checkouts(self):
        self.assertEqual(self.target()['version'], '1.2.3')
        self.assertEqual(self.target('development')['version'], '1.2.3.a1800000001')
        for kwargs in ({'channel': 'unknown'}, {'sha': self.tree}, {'framework': self.commit}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.target(**kwargs)

    def pair(self, target):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        out = Path(tmp.name)
        for name in r.packages(target):
            (out / r.filename(target, name)).write_text(name)
        manifest = r.encode(dict(target, files=r.inventory(out)))
        (out / r.META).write_bytes(manifest)
        return out, r.sha(manifest)

    def test_transfer_requires_exact_package_bytes_and_no_extras(self):
        target = self.target('development')
        out, digest = self.pair(target)
        unsigned.verify(out, target, digest)
        with self.assertRaises(ValueError):
            unsigned.verify(out, target, '0' * 64)
        for name in ('private.pem', r.filename(target), r.filename(target, r.PQ)):
            out, digest = self.pair(target)
            (out / name).write_bytes(b'unexpected')
            with self.subTest(name=name), self.assertRaises(ValueError):
                unsigned.verify(out, target, digest)

    def test_intact_but_wrong_release_is_rejected(self):
        target = self.target()
        for change in ({'schema': 1}, {'version': '2.0.0'}, {'tree': self.commit}, {'commit': self.tree}):
            out, digest = self.pair(dict(target, **change))
            with self.subTest(change=change), self.assertRaises(ValueError):
                unsigned.verify(out, target, digest)

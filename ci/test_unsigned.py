"""Offline tests for the GitHub runner's FreeBSD artifact boundary."""
import os
from pathlib import Path
import subprocess
import textwrap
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
        allowed = 'refs/heads/test/mullvad-rotator-0.6.18'
        branch = f"if: github.event_name == 'push' && github.ref == '{allowed}'"
        self.assertEqual(workflow.count(branch), 3)
        steps = workflow.split('      - name: ')[1:]
        lab = [step for step in steps if branch in step]
        self.assertEqual([step.splitlines()[0] for step in lab], [
            'Upload the tested plugin for seven days',
            'Upload the matching optional PQ package for seven days',
            'Verify the two lab downloads against the tested packages'])
        self.assertEqual(workflow.count('permissions:'), 1)
        self.assertIn('permissions:\n  contents: read\n\njobs:', workflow)
        self.assertIn("Upload the unsigned pair for signing\n        if: inputs.channel != ''\n", workflow)
        for step in lab:
            self.assertEqual([line.strip() for line in step.splitlines() if line.strip().startswith('if:')], [branch])
            _, event, _, ref, _ = step.splitlines()[1].split("'")
            for trigger in ('push', 'pull_request', 'workflow_dispatch', 'workflow_call'):
                for source in (allowed, 'refs/heads/test/mullvad-rotator-0.6.8', 'refs/heads/test/mullvad-rotator-0.6.9',
                               'refs/heads/test/mullvad-rotator-0.6.10', 'refs/heads/test/mullvad-rotator-0.6.11',
                               'refs/heads/test/mullvad-rotator-0.6.12', 'refs/heads/test/mullvad-rotator-0.6.13',
                               'refs/heads/test/mullvad-rotator-0.6.14', 'refs/heads/test/mullvad-rotator-0.6.15',
                               'refs/heads/test/mullvad-rotator-0.6.16', 'refs/heads/test/mullvad-rotator-0.6.17',
                               'refs/heads/test/other', 'refs/heads/main',
                               'refs/tags/0.6.9', 'refs/tags/0.6.10', 'refs/tags/0.6.11', 'refs/tags/0.6.12',
                               'refs/tags/0.6.13', 'refs/tags/0.6.14', 'refs/tags/0.6.15', 'refs/tags/0.6.16',
                               'refs/tags/0.6.17', 'refs/tags/0.6.18', 'refs/pull/42/merge'):
                    with self.subTest(step=step.splitlines()[0], event=trigger, ref=source):
                        self.assertEqual((trigger, source) == (event, ref),
                                         trigger == 'push' and source == allowed)
        for upload, name in zip(lab[:2], ('lab_plugin', 'lab_pq')):
            self.assertIn('id: ' + name, upload)
            package = r.PACKAGE if name == 'lab_plugin' else r.PQ
            self.assertIn('path: out/' + package + '-${{ steps.verify.outputs.version }}.pkg', upload)
            self.assertIn('uses: actions/upload-artifact@', upload)
            self.assertEqual(upload.count('retention-days: 7'), 1)
            self.assertIn('if-no-files-found: error', upload)
            self.assertIn('archive: false', upload)
        self.assertIn('PLUGIN_HASH: ${{ steps.lab_plugin.outputs.artifact-digest }}', lab[2])
        self.assertIn('PQ_HASH: ${{ steps.lab_pq.outputs.artifact-digest }}', lab[2])
        self.assertEqual(workflow.count('steps.verify.outputs.version'), 3)
        makefile = (root / r.SOURCE / 'Makefile').read_text()
        source = f'{self.commit} {self.tree} 1800000001'
        with patch.object(r, 'run', side_effect=[source, makefile]):
            target = unsigned.source('stable', self.commit)
        self.assertEqual(allowed, 'refs/heads/test/mullvad-rotator-' + target['version'])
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

    def test_lab_summary_executes_both_digest_checks_offline(self):
        workflow = (Path(__file__).resolve().parents[1] / '.github/workflows/quantum.yml').read_text()
        step = workflow.split('Verify the two lab downloads against the tested packages\n')[1].split('      - name: ')[0]
        script = textwrap.dedent(step.split('run: |\n')[1])
        target = self.target()
        out, digest = self.pair(target)
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / 'out').symlink_to(out, target_is_directory=True)
        plugin, pq = (out / r.filename(target, name) for name in (r.PACKAGE, r.PQ))
        summary = root / 'summary'
        env = dict(os.environ, GITHUB_STEP_SUMMARY=str(summary), GITHUB_SHA=self.commit,
                   PLUGIN_URL='https://example.invalid/plugin', PQ_URL='https://example.invalid/pq',
                   LAB_VERSION=target['version'], PLUGIN_HASH='sha256:' + r.sha(plugin.read_bytes()),
                   PQ_HASH=r.sha(pq.read_bytes()))

        def run(**changes):
            return subprocess.run(['bash', '-e', '-c', script], env=env | changes, cwd=root,
                                  capture_output=True, text=True).returncode

        self.assertEqual(run(), 0)
        for package in (plugin, pq):
            self.assertIn(package.name, summary.read_text())
            self.assertIn(r.sha(package.read_bytes()), summary.read_text())
        for field in ('PLUGIN_HASH', 'PQ_HASH'):
            with self.subTest(field=field):
                self.assertNotEqual(run(**{field: '0' * 64}), 0)
        pq.unlink()
        self.assertNotEqual(run(), 0)
        with self.assertRaises(ValueError):
            unsigned.verify(out, target, digest)
        (out / r.filename(dict(target, version='1.2.2'), r.PQ)).write_bytes(b'old helper')
        with self.assertRaises(ValueError):
            unsigned.verify(out, target, digest)

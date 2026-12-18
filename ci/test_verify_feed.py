"""Verify public-feed policy offline with a temporary RSA key and no native installs."""
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

import verify_feed as feed
import test_github_feed as gh

r = feed.r


class PublishedFeed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cls.site = root / 'site'
        cls.site.mkdir()
        secret, public = root / 'key.pem', cls.site / r.PUB
        cls.secret = secret
        r.run('openssl', 'genrsa', '-out', secret, '3072')
        r.run('openssl', 'rsa', '-in', secret, '-pubout', '-out', public)
        cls.pin = r.sha(public.read_bytes())
        cls.commit = '1' * 40
        cls.target = r.identity('stable', '1.2.3', cls.commit, '2' * 40, companion=True)
        for name in ('meta.conf', 'data.pkg', r.filename(cls.target), r.filename(cls.target, r.PQ)):
            (cls.site / name).write_text(name)
        (cls.site / r.META).write_bytes(r.encode(dict(cls.target, files=r.inventory(cls.site))))
        r.sign_manifest(cls.site, secret)

    def test_history_inventory_is_canonical_complete_and_scoped(self):
        data = {key: '' for key in feed.history_paths()}

        def index(raw):
            with patch.object(feed, 'download', lambda url, path, limit: path.write_bytes(raw)):
                return feed.history_index()

        self.assertEqual(index(r.encode(data)), data)
        first = next(iter(data))
        for bad in [{}, {first: ''}, {**data, '../channel': self.pin}, {**data, first: 'x'},
                    {**data, first: True}, {**data, first: self.pin.upper()}]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                index(r.encode(bad))
        with self.assertRaises(ValueError):
            index(r.encode(data) + b' ')
        with patch.object(r, 'CE', '27.1'):
            self.assertEqual(index(r.encode(data)), data)
            with self.assertRaises(ValueError):
                index(r.encode({'27.1/amd64/' + ch: '' for ch in r.CHANNELS}))

    def snapshot(self, *, channel='stable', commit=None, pin=None, corrupt=None):
        def copy(url, path, limit):
            data = (self.site / path.name).read_bytes()
            path.write_bytes(data + b'!' if path.name == corrupt else data)

        with tempfile.TemporaryDirectory() as tmp, patch.object(feed, 'download', copy), \
                patch.object(r, 'check_package'), patch.object(r, 'check_catalog') as catalog:
            url, target = feed.snapshot(Path(tmp), channel, commit or self.commit, pin or self.pin)
            self.assertEqual(target, self.target)
            self.assertEqual(url, 'https://ssakalis.github.io/opnsense-plugins/26.7/amd64/stable')
            catalog.assert_called_once_with(url, Path(tmp) / r.PUB, channel, target)

    def test_exact_signed_feed(self):
        self.snapshot()

    def test_deployed_comparison_authenticates_the_actual_commit_without_native_pkg(self):
        for damaged in (None, r.META, r.PUB, r.SIG, r.filename(self.target), r.filename(self.target, r.PQ)):
            def copy(url, path, limit):
                path.write_bytes((self.site / path.name).read_bytes() + (b'!' if path.name == damaged else b''))

            with self.subTest(damaged=damaged), tempfile.TemporaryDirectory() as tmp, \
                    patch.object(feed, 'download', copy), patch.object(r, 'check_package') as native:
                if damaged is None:
                    self.assertEqual(feed.signed_snapshot(Path(tmp), 'stable', self.pin),
                                     json.loads((self.site / r.META).read_text()))
                else:
                    with self.assertRaises(ValueError):
                        feed.signed_snapshot(Path(tmp), 'stable', self.pin)
                native.assert_not_called()

    def test_wrong_pins_channel_signature_or_contents(self):
        for case in ({'pin': '0' * 64}, {'commit': '0' * 40}, {'commit': 'off'}, {'channel': 'development'},
                     {'corrupt': r.META}, {'corrupt': 'data.pkg'}, {'corrupt': r.filename(self.target, r.PQ)}):
            with self.subTest(case=case), self.assertRaises(ValueError):
                self.snapshot(**case)

    def test_signed_pages_history_after_disable_reauthenticates_whole_previous_release(self):
        # Reuse the HTTPS/GitHub fixtures. Keep the actual OpenSSL signature
        # and public key validation throughout generation, removal and return.
        original = r.run
        pub = gh.Publishing()
        self.addCleanup(pub.doCleanups)
        pub.setUp()
        self.enterContext(patch.object(r, 'run', original))
        os.environ['OPNSENSE_STABLE_SHA256'] = self.pin
        os.environ['OPNSENSE_PAGES_STABLE'] = self.commit
        previous = shutil.copytree(self.site, pub.root / 'old')
        pub.releases[gh.feed.tag_name('stable', self.commit)] = previous
        pub.trust(previous, initial=True)
        gh.feed.build_pages(pub.root / 'first')
        pub.deploy(pub.root / 'first')
        pub.trust(previous)
        for i in range(2):
            with patch.dict(os.environ, OPNSENSE_PAGES_STABLE='off'):
                out = pub.root / str(i)
                gh.feed.build_pages(out)
                pub.deploy(out)
                self.assertFalse(pub.live)
                self.assertEqual(gh.feed.manifest(pub.history['stable']), gh.feed.manifest(previous))

        def signed(commit, version):
            d = pub.released(version, commit)
            for name in (r.SIG, r.META):
                (d / name).unlink()
            (d / r.PUB).write_bytes((previous / r.PUB).read_bytes())
            target = r.identity('stable', version, commit, 'b'*40, companion=True)
            (d / r.META).write_bytes(r.encode(dict(target, files=r.inventory(d))))
            r.sign_manifest(d, self.secret)
            os.environ['OPNSENSE_PAGES_STABLE'] = commit
            return d

        signed('3'*40, '1.2.2')
        with self.assertRaisesRegex(ValueError, 'strictly newer'):
            gh.feed.pages(pub.site)
        newer = signed('4'*40, '1.2.10')
        for name in (r.SIG, r.META, r.PUB, 'data.pkg', r.filename(self.target, r.PQ)):
            path = previous / name
            data = path.read_bytes()
            path.write_bytes(bytes([data[0] ^ 1]) + data[1:])
            with self.subTest(file=name), self.assertRaises(ValueError):
                gh.feed.pages(pub.site)
            path.write_bytes(data)
        gh.feed.build_pages(pub.root / 'later')
        pub.deploy(pub.root / 'later')
        self.assertEqual(r.inventory(pub.live['stable']), r.inventory(newer))
        self.assertEqual(gh.feed.manifest(pub.history['stable']), gh.feed.manifest(newer))

    def test_only_exact_native_helper_can_be_added(self):
        plugin = self.site / r.filename(self.target)
        helper = self.site / r.filename(self.target, r.PQ)
        app = feed.companion

        def install(store):
            self.assertEqual(store.durable.parent, self.site.parent)
            app.pkg('query', '%v', r.PACKAGE)
            with self.assertRaises(ValueError):
                app.pkg('add', '-I', plugin)
            app.pkg('add', '-I', helper)

        with patch.object(app, 'fetch', return_value=plugin), patch.object(app, 'pkg') as native, \
                patch.object(app, 'install', install), patch.object(app, 'recheck') as recheck, \
                patch.object(app, 'status', return_value='verified') as status:
            feed.install(self.site.parent, self.site, feed.BASE, self.target)
            native.assert_any_call('query', '-F', plugin, '%v')
            native.assert_called_with('add', '-I', helper)
            self.assertEqual(native.call_count, 2)
            recheck.assert_called_once()
            status.assert_called_with(recheck.call_args.args[0], execution=True)
            status.return_value = 'failed'
            with self.assertRaisesRegex(ValueError, 'verification'):
                feed.install(self.site.parent, self.site, feed.BASE, self.target)

"""Verify public-feed policy offline with a temporary RSA key and no native installs."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import verify_feed as feed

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
        r.run('openssl', 'genrsa', '-out', secret, '3072')
        r.run('openssl', 'rsa', '-in', secret, '-pubout', '-out', public)
        cls.pin = r.sha(public.read_bytes())
        cls.commit = '1' * 40
        cls.target = r.identity('stable', '1.2.3', cls.commit, '2' * 40, companion=True)
        for name in ('meta.conf', 'data.pkg', r.filename(cls.target), r.filename(cls.target, r.PQ)):
            (cls.site / name).write_text(name)
        (cls.site / r.META).write_bytes(r.encode(dict(cls.target, files=r.inventory(cls.site))))
        r.sign_manifest(cls.site, secret)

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

    def test_wrong_pins_channel_signature_or_contents(self):
        for case in ({'pin': '0' * 64}, {'commit': '0' * 40}, {'commit': 'off'}, {'channel': 'development'},
                     {'corrupt': r.META}, {'corrupt': 'data.pkg'}, {'corrupt': r.filename(self.target, r.PQ)}):
            with self.subTest(case=case), self.assertRaises(ValueError):
                self.snapshot(**case)

    def test_only_exact_native_helper_can_be_added(self):
        plugin = self.site / r.filename(self.target)
        helper = self.site / r.filename(self.target, r.PQ)
        app = feed.companion

        def install():
            app.pkg('query', '%v', r.PACKAGE)
            with self.assertRaises(ValueError):
                app.pkg('add', '-I', plugin)
            app.pkg('add', '-I', helper)

        with patch.object(app, 'fetch', return_value=plugin), patch.object(app, 'pkg') as native, \
                patch.object(app, 'install', install):
            feed.install(self.site.parent, self.site, feed.BASE, self.target)
            native.assert_any_call('query', '-F', plugin, '%v')
            native.assert_called_with('add', '-I', helper)
            self.assertEqual(native.call_count, 2)

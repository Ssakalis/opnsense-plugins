"""Hosted signing boundary. Synthetic archives, ephemeral key, no external service."""
import base64
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import hosted_sign
import release


class Signing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        key = release.run("openssl", "genrsa", "3072", binary=True)
        cls.secret = base64.b64encode(key)
        with tempfile.TemporaryDirectory() as tmp:
            private = Path(tmp) / "key"
            private.write_bytes(key)
            cls.pin = release.sha(release.run("openssl", "rsa", "-in", private, "-pubout", binary=True))

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        source = self.root / "unsigned"
        source.mkdir()
        target = release.identity("stable", "0.5.0", "a" * 40, "b" * 40, companion=True)
        for name in release.packages(target):
            (source / release.filename(target, name)).write_bytes(b"fixture")
        data = release.encode(dict(target, files=release.inventory(source)))
        (source / release.META).write_bytes(data)
        self.digest = release.sha(data)
        self.enterContext(patch.dict(os.environ, {}, clear=True))

    def test_require_approved_source_and_key_before_native_signing(self):
        with patch.object(release, "sign") as sign:
            for field, value in (("commit", "c" * 40), ("channel", "development"), ("digest", "0" * 64),
                                 ("pin", "1" * 64), ("secret", ""), ("secret", "bad!")):
                args = dict(commit="a" * 40, channel="stable", digest=self.digest, pin=self.pin, secret=self.secret)
                args[field] = value
                with self.subTest(field=field), self.assertRaises(ValueError):
                    hosted_sign.sign(self.root, **args)
            sign.assert_not_called()

    def test_temporary_files_removed_even_if_signer_fails(self):
        paths = []

        def observe(args):
            self.assertEqual(args.input, self.root / "unsigned")
            self.assertEqual(args.output, self.root / "signed")
            paths.extend(release.key_path(name) for name in ("REPO_SIGNING_KEY", "REPO_PUBLIC_KEY"))
            self.assertFalse(any(path.is_relative_to(self.root) for path in paths))
            self.assertEqual(paths[0].stat().st_mode & 0o777, 0o400)
            self.assertEqual(release.sha(paths[1].read_bytes()), self.pin)
            raise ValueError("synthetic failure")

        with patch.object(release, "sign", observe), self.assertRaisesRegex(ValueError, "synthetic failure"):
            hosted_sign.sign(self.root, "stable", "a" * 40, self.digest, self.pin, self.secret)
        self.assertNotIn("REPO_SIGNING_KEY", os.environ)
        self.assertFalse(any(path.exists() for path in paths))

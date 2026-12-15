"""Offline publication checks. All keys and test feeds live in temporary directories."""
# SPDX-License-Identifier: BSD-2-Clause
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import release as repo

COMMIT = "4" * 40
TREE = "2" * 40
PKG = os.environ.get("PKG_TEST_BINARY", repo.PKG)


class Distribution(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.keys = Path(temp.name).resolve()
        cls.secret = cls.keys / "secret.pem"
        cls.public = cls.keys / "public.pem"
        repo.run("openssl", "genrsa", "-out", cls.secret, "3072")
        cls.secret.chmod(0o600)
        repo.run("openssl", "rsa", "-in", cls.secret, "-pubout", "-out", cls.public)

    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        stack.enter_context(patch.dict(os.environ, {"REPO_SIGNING_KEY": str(self.secret),
                                                   "REPO_PUBLIC_KEY": str(self.public)}))
        stack.enter_context(patch.object(repo, "require_platform"))
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.source = self.root / "unsigned"
        self.signed = self.root / "feed"
        self.origin = self.root / "origin"
        self.origin.mkdir()
        self.config = self.root / "SsakalisPlugins.conf"
        self.client_keys = self.root / "keys"
        stack.enter_context(patch.object(repo, "CONFIG", self.config))
        stack.enter_context(patch.object(repo, "KEYS", self.client_keys))

    def feed(self, version="0.3.0", channel="stable"):
        identity = repo.identity(channel, version, COMMIT, TREE)
        self.signed.mkdir()
        for name in (repo.filename(identity), "data.pkg", "meta.conf"):
            (self.signed / name).write_bytes(b"fixture")
        (self.signed / repo.PUB).write_bytes(self.public.read_bytes())
        raw = repo.encode(dict(identity, files=repo.inventory(self.signed)))
        (self.signed / repo.META).write_bytes(raw)
        repo.sign_manifest(self.signed, self.secret)
        return identity

    def validate(self, channel="stable", commit=COMMIT):
        return repo.validate(self.signed, channel, commit, public=self.public)

    def test_signed_inventory_rejects_modified_file_manifest_or_signature(self):
        identity = self.feed()
        self.assertEqual(self.validate(), identity)
        for file in self.signed.iterdir():
            with self.subTest(file.name):
                original = file.read_bytes()
                file.write_bytes(bytes([original[0] ^ 1]) + original[1:])
                with self.assertRaises(ValueError):
                    self.validate()
                file.write_bytes(original)

    def test_rejects_missing_extra_and_linked_files(self):
        self.feed()
        file = self.signed / "unexpected.pkg"
        file.write_bytes(b"skip")
        with self.assertRaises(ValueError):
            self.validate()
        file.unlink()
        file.symlink_to(self.public)
        with self.assertRaises(ValueError):
            self.validate()
        file.unlink()
        (self.signed / "data.pkg").unlink()
        with self.assertRaises(ValueError):
            self.validate()

    def test_rejects_channel_or_commit_mixup(self):
        self.feed("0.3.0.a1780000000", "development")
        self.validate("development")
        with self.assertRaises(ValueError):
            self.validate()
        with self.assertRaises(ValueError):
            self.validate("development", "6" * 40)

    def test_unsigned_requires_pinned_digest(self):
        self.feed()
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            repo.validate(self.signed, "stable", COMMIT, digest="f" * 64)

    def test_rejects_exposed_private_key(self):
        private = self.root / "key"
        private.write_bytes(b"stand-in")
        private.chmod(0o644)
        with patch.dict(os.environ, {"REPO_SIGNING_KEY": str(private)}):
            with self.assertRaisesRegex(ValueError, "0400"):
                repo.key_path("REPO_SIGNING_KEY")

    def test_url_policy(self):
        for url in ("http://example.org", "https://u:p@repo.com", "https://host/?x=1",
                    "https://host/../etc", 'https://host/"', "https://host:99999", "https://host/$ABI"):
            with self.assertRaises(ValueError, msg=url):
                repo.endpoint(url, "stable")
        self.assertEqual(repo.endpoint("https://lab:8443/pkg/", "stable"),
                         "https://lab:8443/pkg/26.7/amd64/stable")

    def enable(self, channel, fingerprint=None):
        repo.main(["enable", "--channel", channel, "--public-key", str(self.public), "--url",
                   "https://packages.example.org/v1", "--fingerprint",
                   fingerprint or repo.sha(self.public.read_bytes())])

    def test_client_switch_is_explicit_and_disable_is_idempotent(self):
        with patch.object(repo, "check_catalog", return_value="0.3.0"):
            self.enable("stable")
            original = self.config.read_bytes()
            self.assertIn(b'"signature_type": "pubkey"', original)
            # CE firmware/hostnames.sh takes the first quoted value on the url: line.
            host_line, = [line for line in original.splitlines() if b'url:' in line]
            self.assertTrue(host_line.split(b'"')[1].startswith(b'https://'))
            self.assertTrue(host_line.split(b'"')[1].endswith(b'/26.7/amd64/stable'))
            self.assertIn(b"/stable", original)
            self.enable("stable")
            self.assertEqual(self.config.read_bytes(), original)
            self.enable("development")
            self.assertIn(b"/development", self.config.read_bytes())
        repo.main(["disable"])
        repo.main(["disable"])
        self.assertFalse(self.config.exists())
        self.assertFalse(self.client_keys.exists() and list(self.client_keys.iterdir()))

    def test_invalid_fingerprint_failed_fetch_and_foreign_config(self):
        with self.assertRaisesRegex(ValueError, "fingerprint"):
            self.enable("stable", "f" * 64)
        with patch.object(repo, "check_catalog", side_effect=ValueError("test")):
            with self.assertRaisesRegex(ValueError, "test"):
                self.enable("stable")
        self.assertFalse(self.config.exists())
        self.assertFalse(list(self.client_keys.iterdir()))
        self.config.write_text("Other: {}")
        with self.assertRaises((ValueError, KeyError)):
            repo.main(["disable"])
        self.assertEqual(self.config.read_text(), "Other: {}")

    def test_failed_publication_preserves_previous_and_newer_switch_is_atomic(self):
        self.feed()
        link = self.origin / repo.CE / repo.ARCH / "stable"
        def publish():
            repo.main(["promote", "--channel", "stable", "--commit", COMMIT, "--input",
                       str(self.signed), "--root", str(self.origin)])

        with patch.object(repo, "check_catalog"), patch.object(repo, "check_package"):
            publish()
            first = link.resolve()
            publish()
            self.assertEqual(first, link.resolve())
            shutil.rmtree(self.signed)
            self.feed("0.2.0")
            real = repo.run
            with patch.object(repo, "run") as run:
                run.side_effect = lambda *a, **k: ">" if a[0] == repo.PKG else real(*a, **k)
                with self.assertRaisesRegex(ValueError, "strictly newer"):
                    publish()
            self.assertEqual(first, link.resolve())
            shutil.rmtree(self.signed)
            self.feed("0.4.0")
            with patch.object(repo, "check_catalog", side_effect=ValueError("unverified")):
                with self.assertRaisesRegex(ValueError, "unverified"):
                    publish()
            self.assertEqual(first, link.resolve())
            with patch.object(repo, "run") as run:
                run.side_effect = lambda *a, **k: "<" if a[0] == repo.PKG else real(*a, **k)
                publish()
            self.assertTrue(first.exists())
            self.assertNotEqual(first, link.resolve())

    @unittest.skipUnless(Path(PKG).is_file(), "Optional pkg binary unavailable")
    def test_real_pkg_catalogue_key_and_client(self):
        """Use actual pkg for this host's ABI. No installs, no remote repositories."""
        with patch.object(repo, "PKG", str(Path(PKG).resolve())):
            self.assertEqual(repo.run(PKG, "version", "-t", "0.3.0.a1780000000", "0.3.0"), "<")
            self.source.mkdir()
            ucl = self.root / "fixture.ucl"
            version = "0.3.0.a1780000000"
            annotations = dict(product_id=repo.PACKAGE, product_version=version, product_abi=repo.CE,
                               product_arch=repo.ARCH, product_hash=COMMIT, product_tree=TREE)
            ucl.write_text(json.dumps(dict(name=repo.PACKAGE, version=version, prefix="/usr/local",
                origin="opnsense/" + repo.PACKAGE, comment="fixture", maintainer="N/A",
                www="https://example.org/", desc="test", annotations=annotations)))
            repo.run(PKG, "create", "-M", ucl, "-o", self.source)
            abi = repo.run(PKG, "query", "-F", next(self.source.glob("*.pkg")), "%q")
            with patch.object(repo, "ABI", abi):
                identity = repo.identity("development", version, COMMIT, TREE)
                raw = repo.encode(dict(identity, files=repo.inventory(self.source)))
                (self.source / repo.META).write_bytes(raw)
                opts = ["--channel", "development", "--commit", COMMIT]
                repo.main(["sign", *opts, "--input", str(self.source), "--output",
                           str(self.signed), "--digest", repo.sha(raw)])
                repo.main(["verify", *opts, "--input", str(self.signed)])
                repo.main(["promote", *opts, "--input", str(self.signed), "--root", str(self.origin)])
                with self.assertRaises(ValueError):
                    repo.check_catalog(self.signed.as_uri(), self.root / "missing-key", "development")
                for name in ("data.pkg", "packagesite.pkg"):
                    if (self.signed / name).exists():
                        (self.signed / name).write_bytes(b"tamper")
                with self.assertRaises(ValueError):
                    repo.check_catalog(self.signed.as_uri(), self.public, "development")


if __name__ == "__main__":
    unittest.main()

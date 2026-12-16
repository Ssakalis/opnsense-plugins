"""Offline GitHub publishing contracts. No keys, releases or network requests."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import github_feed as feed

r = feed.release


class Publishing(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.site = self.root / "pages"
        self.site.mkdir()
        (self.site / "index.html").write_text("docs")
        self.commit = "a" * 40
        self.metadata = {}
        self.stable = self.fixture("stable", "1.2.3")
        self.dev = self.fixture("development", "1.2.4.a1800000000")
        env = patch.dict(os.environ, GITHUB_ACTOR="owner", GITHUB_TRIGGERING_ACTOR="other",
                         GITHUB_REPOSITORY="fixture/plugins", GITHUB_SHA=self.commit,
                         OPNSENSE_PAGES_STABLE=self.commit, OPNSENSE_PAGES_DEVELOPMENT="off",
                         OPNSENSE_STABLE_SHA256=r.sha(b"stable"), OPNSENSE_DEVELOPMENT_SHA256=r.sha(b"development"))
        env.start()
        self.addCleanup(env.stop)
        source = patch.object(feed.unsigned, "source", side_effect=lambda channel, sha: self.metadata[channel])
        source.start()
        self.addCleanup(source.stop)
        os.environ["DIGEST"] = self.digest("development")
        api = patch.object(feed, "gh", side_effect=self.github)
        self.gh = api.start()
        self.addCleanup(api.stop)
        # Exercise the actual manifest and hash validator, substituting only OpenSSL.
        openssl = patch.object(r, "run", side_effect=self.openssl)
        openssl.start()
        self.addCleanup(openssl.stop)

    def digest(self, channel):
        meta = self.metadata[channel]
        files = {r.filename(meta, name): r.sha(channel.encode()) for name in r.packages(meta)}
        return r.sha(r.encode(dict(meta, files=files)))

    def fixture(self, channel, version):
        directory = self.root / channel
        directory.mkdir()
        meta = r.identity(channel, version, self.commit, "b" * 40, companion=True)
        self.metadata[channel] = meta
        for name in (*[r.filename(meta, p) for p in r.packages(meta)], "meta.conf", "data.pkg", r.PUB):
            (directory / name).write_bytes(channel.encode())
        (directory / r.META).write_bytes(r.encode(dict(meta, files=r.inventory(directory))))
        (directory / r.SIG).write_bytes(b"fixture")
        return directory

    def openssl(self, *args, **kwargs):
        self.assertEqual(args[0], "openssl")
        if "-modulus" in args:
            return "Modulus=" + "F" * 768
        if "-pubout" in args:
            return r.read(args[args.index("-in") + 1])
        self.assertEqual(args[1:4], ("dgst", "-sha256", "-verify"))
        r.require(r.read(args[-2]) == b"fixture", "Invalid signature")

    def github(self, *args):
        if args[:2] == ("release", "create"):
            return b""
        self.assertEqual(args[0], "api")
        path = args[1].removeprefix("repos/fixture/plugins/")
        if path.startswith("collaborators/"):
            return b'{"permission":"admin"}'
        if path == "git/ref/heads/main":
            return json.dumps({"object": {"sha": self.commit}})
        if path == "git/refs":
            return b"{}"
        if path.startswith("git/ref/tags/"):
            return json.dumps({"object":{"type":"commit","sha":self.commit}})
        if path.startswith("releases/tags/"):
            self.assets = list((self.dev if "development" in path else self.stable).iterdir())
            return json.dumps({"tag_name":path.split("/")[-1], "draft":False, "assets":[
                dict(id=i,name=file.name,size=file.stat().st_size,state="uploaded")
                for i,file in enumerate(self.assets, 1)]})
        self.assertIn("Accept: application/octet-stream", args)
        return self.assets[int(path.split("/")[-1]) - 1].read_bytes()

    def test_release_creates_fresh_tag_and_uploads_exact_signed_feed(self):
        feed.publish("development", self.dev)
        calls = [c.args for c in self.gh.call_args_list]
        self.assertIn("sha=" + self.commit, calls[-2])
        create = calls[-1]
        self.assertEqual(create[:2], ("release", "create"))
        self.assertIn("ref=refs/tags/" + create[2], calls[-2])
        self.assertIn("--verify-tag", create)
        self.assertIn("--prerelease", create)
        self.assertNotIn("--clobber", create)
        self.assertEqual([arg for arg in create if arg.startswith(str(self.dev))], sorted(map(str, self.dev.iterdir())))

    def test_missing_signature_bad_key_channel_commit_or_assets_create_no_tag(self):
        for variable, value in [("OPNSENSE_STABLE_SHA256", ""), ("OPNSENSE_STABLE_SHA256", r.sha(b"wrong")),
                                ("GITHUB_SHA", "b"*40), ("GITHUB_SHA", "$(echo nope)")]:
            with patch.dict(os.environ, {variable:value}), self.assertRaises(ValueError):
                feed.publish("stable", self.stable)
        with self.assertRaises(ValueError):
            feed.publish("stable", self.dev)
        for name in ["data.pkg", r.SIG]:
            original = (self.stable/name).read_bytes()
            (self.stable/name).write_bytes(b"bad")
            with self.assertRaises(ValueError):
                feed.publish("stable", self.stable)
            (self.stable/name).write_bytes(original)
        (self.stable/r.SIG).unlink()
        with self.assertRaises(ValueError):
            feed.publish("stable", self.stable)
        self.assertTrue(all(c.args[0] == "api" and c.args[1] != "repos/fixture/plugins/git/refs"
                            for c in self.gh.call_args_list))

    def test_both_actors_must_be_admin_and_existing_tag_never_reused(self):
        for actor in ["owner", "other"]:
            self.gh.side_effect = lambda *a: b'{"permission":"write"}' if "/"+actor+"/" in a[1] else self.github(*a)
            with self.assertRaises(ValueError):
                feed.publish("stable", self.stable)
        os.environ["DIGEST"] = self.digest("stable")
        def duplicate(*args):
            if args[1].endswith("/git/refs"):
                raise ValueError("tag exists")
            return self.github(*args)
        self.gh.side_effect = duplicate
        with self.assertRaisesRegex(ValueError, "tag exists"):
            feed.publish("stable", self.stable)
        self.assertTrue(all(c.args[0] == "api" for c in self.gh.call_args_list))

    def test_stable_release_uses_latest_and_only_the_approved_build(self):
        with self.assertRaisesRegex(ValueError, "Package bytes"):
            feed.publish("stable", self.stable)
        os.environ["DIGEST"] = self.digest("stable")
        feed.publish("stable", self.stable)
        create = self.gh.call_args.args
        self.assertIn("--latest=true", create)
        self.assertNotIn("--prerelease", create)

    def test_release_gates_are_fail_closed(self):
        with patch.dict(os.environ, STAGE="github-release", CONFIRM="true", PUBLISH="true", SIGN="true"):
            feed.authorize("stable")
            for key in ["CONFIRM", "SIGN", "PUBLISH", "OPNSENSE_STABLE_SHA256", "STAGE", "GITHUB_SHA"]:
                with self.subTest(key=key), patch.dict(os.environ, {key:""}), self.assertRaises(ValueError):
                    feed.authorize("stable")
            with patch.dict(os.environ, STAGE="build", SIGN="false", CONFIRM="false"):
                feed.authorize("development")

    def test_pages_keeps_docs_and_both_channels(self):
        os.environ["OPNSENSE_PAGES_DEVELOPMENT"] = self.commit
        feed.pages(self.site)
        self.assertEqual((self.site/"index.html").read_text(), "docs")
        for directory in [self.stable, self.dev]:
            self.assertEqual(r.inventory(self.site/r.CE/r.ARCH/directory.name), r.inventory(directory))

    def test_pages_rejects_unset_or_mutable_pins_and_requires_explicit_off(self):
        for unsafe in ["", "latest", "../", "stable", "a" * 39, "a" * 40 + ";"]:
            with patch.dict(os.environ, OPNSENSE_PAGES_STABLE=unsafe), self.assertRaises(ValueError):
                feed.pages(self.site)
        os.environ["OPNSENSE_PAGES_STABLE"] = "off"
        feed.pages(self.site)
        self.gh.assert_not_called()
        self.assertFalse((self.site/r.CE).exists())

    def test_pages_rechecks_signed_assets_before_merging(self):
        os.environ["OPNSENSE_PAGES_DEVELOPMENT"] = self.commit
        (self.dev/r.SIG).write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            feed.pages(self.site)
        self.assertFalse((self.site/r.CE).exists())

    def test_pages_rejects_moved_tag_draft_or_unsafe_asset(self):
        for error in ["moved", "draft", "name", "size", "id"]:
            def altered(*args):
                result = self.github(*args)
                if error == "moved" and "/git/ref/" in args[1]:
                    return json.dumps({"object":{"type":"commit","sha":"b"*40}})
                if "/releases/tags/" in args[1]:
                    info = json.loads(result)
                    if error == "draft":
                        info["draft"] = True
                    elif error != "moved":
                        info["assets"][0][error] = {"name":"../escape", "size":r.MAX_FILE+1, "id":"--help"}[error]
                    return json.dumps(info)
                return result
            self.gh.side_effect = altered
            with self.subTest(error=error), self.assertRaises(ValueError):
                feed.pages(self.site)
            self.assertFalse((self.site/r.CE).exists())
        self.assertFalse(any("/assets/" in call.args[1] for call in self.gh.call_args_list))

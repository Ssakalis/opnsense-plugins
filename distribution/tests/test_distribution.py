"""Offline publication checks. All keys and test feeds live in temporary directories."""
# SPDX-License-Identifier: BSD-2-Clause
import contextlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import release as repo

COMMIT = "4" * 40
TREE = "2" * 40
PKG = os.environ.get("PKG_TEST_BINARY", repo.PKG)
MAKEFILE = Path(__file__).resolve().parents[2] / repo.SOURCE / "Makefile"
VERSION, = re.findall(r"^PLUGIN_VERSION=\s*(\S+)$", MAKEFILE.read_text(), re.M)
# The original synthetic comparisons stay pinned to their historical target.
HISTORICAL_TARGET = "0.6.15"
PREDECESSORS = ("0.6.3", "0.6.4", "0.6.5", "0.6.6", "0.6.7", "0.6.8", "0.6.9", "0.6.10", "0.6.11", "0.6.12", "0.6.13", "0.6.14")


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

    def feed(self, version="0.3.0", channel="stable", companion=False):
        identity = repo.identity(channel, version, COMMIT, TREE, companion=companion)
        self.signed.mkdir()
        for name in (repo.filename(identity), "data.pkg", "meta.conf"):
            (self.signed / name).write_bytes(b"fixture")
        if companion:
            self.pq_archive(self.signed, identity)
        (self.signed / repo.PUB).write_bytes(self.public.read_bytes())
        raw = repo.encode(dict(identity, files=repo.inventory(self.signed)))
        (self.signed / repo.META).write_bytes(raw)
        repo.sign_manifest(self.signed, self.secret)
        return identity

    def pq_archive(self, directory, release, *, uid=65534, owner="root", mode=None,
                   script=False, deps=False, extra=False, libraries=None):
        path = directory / repo.filename(release, repo.PQ)
        manifest = dict(name=repo.PQ, origin="security/" + repo.PQ, abi=repo.ABI, prefix="/usr/local",
                        version=release["version"], annotations=repo.product(release, repo.PQ))
        if libraries is not None:
            manifest["shlibs_required"] = libraries
        with tarfile.open(path, "w:gz") as tar:
            def put(name, data, perm):
                item = tarfile.TarInfo(name)
                item.uname, item.gname = owner, "wheel"
                if name in repo.PQ_FILES:
                    item.uid = item.gid = uid
                item.mode = perm
                item.size = len(data)
                tar.addfile(item, io.BytesIO(data))

            put("+COMPACT_MANIFEST", repo.encode(manifest), 0o644)
            manifest["files"] = {name: dict(uname="root", gname="wheel", perm=f"{perm:04o}")
                                 for name, perm in repo.PQ_FILES.items()}
            if script:
                manifest["scripts"] = {"post-install": "true"}
            if deps:
                manifest["deps"] = {"other": {}}
            put("+MANIFEST", repo.encode(manifest), 0o644)
            for name, perm in repo.PQ_FILES.items():
                put(name, b"fixture", mode or perm)
            if extra:
                put("/usr/local/bin/other", b"fixture", 0o755)
        return path

    def test_pq_archive_rejects_unsafe_payload_and_mismatched_metadata(self):
        release = repo.identity("stable", "0.5.0", COMMIT, TREE, companion=True)
        pkg = self.pq_archive(self.root, release)
        repo.check_pq_archive(pkg, release)
        repo.check_pq_archive(self.pq_archive(self.root, release, uid=0), release)
        for field in ("version", "commit", "tree"):
            with self.subTest(field), self.assertRaises(ValueError):
                repo.check_pq_archive(pkg, dict(release, **{field: "different"}))
        repo.check_pq_archive(self.pq_archive(self.root, release, libraries=["libc.so.7", "libthr.so.3"]), release)
        for bad in (dict(libraries=["libextra.so"]), dict(libraries="libc.so.7"),
                    dict(mode=0o777), dict(script=True), dict(deps=True), dict(extra=True),
                    dict(uid=999), dict(owner="nobody")):
            with self.subTest(bad), self.assertRaises(ValueError):
                repo.check_pq_archive(self.pq_archive(self.root, release, **bad), release)

    def test_previous_helper_under_current_name_rejected(self):
        target = repo.identity("stable", VERSION, COMMIT, TREE, companion=True)
        development = repo.identity("development", VERSION + ".a1780000000", COMMIT, TREE, companion=True)
        helper = self.pq_archive(self.root, development).rename(self.root / repo.filename(target, repo.PQ))
        with self.assertRaises(ValueError):
            repo.check_pq_archive(helper, target)
        for previous, version in (("0.6.7", "0.6.8"), ("0.6.8", "0.6.9"), ("0.6.9", "0.6.10"),
                                  ("0.6.10", "0.6.11"), ("0.6.11", "0.6.12"), ("0.6.12", "0.6.13"),
                                  ("0.6.13", "0.6.14"), ("0.6.14", "0.6.15")):
            with self.subTest(previous=previous, version=version):
                target = repo.identity("stable", version, COMMIT, TREE, companion=True)
                old = repo.identity("stable", previous, COMMIT, TREE, companion=True)
                helper = self.pq_archive(self.root, old).rename(self.root / repo.filename(target, repo.PQ))
                with self.assertRaises(ValueError):
                    repo.check_pq_archive(helper, target)

    def test_two_package_snapshot_is_indivisible(self):
        release = self.feed("0.5.0", companion=True)
        self.assertEqual(self.validate(), release)
        helper = self.signed / repo.filename(release, repo.PQ)
        helper.unlink()
        with self.assertRaisesRegex(ValueError, "Missing package"):
            self.validate()
        (self.signed / "mullvad-rotator-pq-0.4.0.pkg").write_bytes(b"wrong")
        with self.assertRaises(ValueError):
            self.validate()

    def test_catalogue_checks_pair_in_any_order_and_rejects_wrong_provenance(self):
        release = repo.identity("stable", "0.5.0", COMMIT, TREE, companion=True)
        plugin, helper = (repo.info_line(release, name) for name in repo.packages(release))
        annotations = "\n".join(f"{name}|{tag}|{value}" for name in repo.packages(release)
                                for tag, value in repo.product(release, name).items())

        def verify(rows, meta=annotations, expected=None):
            with patch.object(repo, "run", side_effect=["", "\n".join(rows), meta]):
                return repo.check_catalog("file:///lab", self.public, "stable", expected)

        self.assertEqual(verify([plugin]), release["version"])
        self.assertEqual(verify([helper, plugin]), release["version"])
        self.assertEqual(verify([plugin, helper], expected=release), release["version"])
        with self.assertRaises(ValueError):
            verify([plugin], expected=release)
        for bad in ([helper], [helper, helper], [plugin, plugin], [helper, plugin, plugin],
                    [plugin, helper.replace("0.5.0", "0.5.1")], [plugin, helper.replace("security/", "other/")]):
            with self.subTest(bad), self.assertRaises(ValueError):
                verify(bad)
        for field in (COMMIT, TREE):
            with self.assertRaises(ValueError):
                verify([plugin, helper], annotations.replace(field, "a" * 40, 1))

    def test_signing_preserves_both_approved_packages(self):
        release = repo.identity("stable", "0.5.0", COMMIT, TREE, companion=True)
        self.source.mkdir()
        (self.source / repo.filename(release)).write_bytes(b"fixture")
        self.pq_archive(self.source, release)
        raw = repo.encode(dict(release, files=repo.inventory(self.source)))
        (self.source / repo.META).write_bytes(raw)
        real = repo.run

        def pkg(*args, **kwargs):
            if args[0] != repo.PKG:
                return real(*args, **kwargs)
            if args[1] == "repo":
                for name in ("data.pkg", "meta.conf"):
                    (args[2] / name).write_bytes(b"catalogue")
                return ""
            self.assertEqual(args[1:3], ("query", "-F"))
            name, = (n for n in repo.packages(release) if repo.filename(release, n) == args[3].name)
            if args[-1] == "%At=%Av":
                return "\n".join(f"{k}={v}" for k, v in repo.product(release, name).items())
            return repo.info_line(release, name)

        with patch.object(repo, "run", side_effect=pkg), patch.object(repo, "check_catalog") as catalog:
            repo.main(["sign", "--channel", "stable", "--commit", COMMIT, "--digest", repo.sha(raw),
                       "--input", str(self.source), "--output", str(self.signed)])
            self.assertEqual(catalog.call_args.args[-1], release)
        self.assertEqual(self.validate(), release)
        for name in repo.packages(release):
            filename = repo.filename(release, name)
            self.assertEqual((self.source / filename).read_bytes(), (self.signed / filename).read_bytes())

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

    def test_numeric_version_order_and_prereleases_on_hosts_without_pkg(self):
        self.assertLess(repo.version_key(VERSION + ".a1780000000"), repo.version_key(VERSION))
        self.assertEqual(repo.version_key(VERSION.replace(".", ".0", 1)), repo.version_key(VERSION))
        order = ["0.6.4", "0.6.5.a999999999", "0.6.5.a1780000000", "0.6.5.a1780000001", "0.6.5",
                 "0.6.6.a1780000000", "0.6.6", "0.6.7.a1780000000", "0.6.7", "0.6.8.a1780000000", "0.6.8",
                 "0.6.9.a1780000000", "0.6.9", "0.6.10.a1780000000", "0.6.10",
                 "0.6.11.a1780000000", "0.6.11", "0.6.12.a1780000000", "0.6.12",
                 "0.6.13.a1780000000", "0.6.13", "0.6.14.a1780000000", "0.6.14",
                 "0.6.15.a1780000000", "0.6.15",
                 "0.10.0.a1780000000", "0.10.0", "1.0.0"]
        keys = list(map(repo.version_key, order))
        self.assertEqual(keys, sorted(set(keys)))
        self.assertEqual(repo.version_key('0.06.05'), repo.version_key('0.6.5'))
        self.assertEqual(repo.version_key('0.06.09'), repo.version_key('0.6.9'))
        self.assertGreater(repo.version_key('0.6.9'), repo.version_key('0.6.8'))
        self.assertEqual(repo.version_key('0.06.10'), repo.version_key('0.6.10'))
        self.assertGreater(repo.version_key('0.6.10'), repo.version_key('0.6.9'))
        self.assertEqual(repo.version_key('0.06.11'), repo.version_key('0.6.11'))
        self.assertGreater(repo.version_key('0.6.11'), repo.version_key('0.6.10'))
        self.assertEqual(repo.version_key('0.06.12'), repo.version_key('0.6.12'))
        self.assertGreater(repo.version_key('0.6.12'), repo.version_key('0.6.11'))
        self.assertEqual(repo.version_key('0.06.13'), repo.version_key('0.6.13'))
        self.assertGreater(repo.version_key('0.6.13'), repo.version_key('0.6.12'))
        self.assertEqual(repo.version_key('0.06.14'), repo.version_key('0.6.14'))
        self.assertGreater(repo.version_key('0.6.14'), repo.version_key('0.6.13'))
        self.assertEqual(repo.version_key('0.06.15'), repo.version_key('0.6.15'))
        self.assertGreater(repo.version_key('0.6.15'), repo.version_key('0.6.14'))
        for bad in ('', 'latest', '0.6.5.1', '1.2.3.a100', '0.6.5_1', '0.6.5,1', '1.0.0.rc2', '1.2.3\n'):
            with self.subTest(version=bad), self.assertRaises(ValueError):
                repo.version_key(bad)

    def test_retired_framework_only_for_authenticated_history(self):
        old = self.feed("0.6.5", companion=True)
        candidate = "d" * 40
        with patch.object(repo, "FRAMEWORK", candidate), \
                patch.object(repo, "HISTORICAL_FRAMEWORKS", {old["framework"]}, create=True):
            self.assertEqual(repo.validate(self.signed, "stable", COMMIT, public=self.public, history=True), old)
            with self.assertRaises(ValueError):
                repo.validate(self.signed, "stable", COMMIT, public=self.public)
            with patch.object(repo, "HISTORICAL_FRAMEWORKS", {"f" * 40}), self.assertRaises(ValueError):
                repo.validate(self.signed, "stable", COMMIT, public=self.public, history=True)
            with self.assertRaises(ValueError):
                repo.validate(self.signed, "stable", COMMIT, digest=repo.sha(repo.read(self.signed / repo.META)),
                              history=True)
            data = repo.read(self.signed / repo.META)
            link = self.root / "stable"
            self.signed.rename(self.root / ("stable-" + repo.sha(data)))
            link.symlink_to("stable-" + repo.sha(data))
            self.assertEqual(repo.previous(link, "stable", self.public), old)
            with patch.object(repo, "ABI", "FreeBSD:14:amd64"), self.assertRaises(ValueError):
                repo.previous(link, "stable", self.public)
            with patch.object(repo, "CE", "26.1"), self.assertRaises(ValueError):
                repo.previous(link, "stable", self.public)

    def test_lab_matrix_matches_solver_inputs(self):
        lab = (MAKEFILE.parent / "docs/Lab.md").read_text()
        historical = lab.split(f"## Abnahme {HISTORICAL_TARGET}\n", 1)[1].split("\n## ", 1)[0]
        rows = re.findall(r"^\| (\d+\.\d+\.\d+) \| (\d+) \| (\d+) \|$", historical, re.M)
        self.assertEqual(rows, [(v, str(2 * i + 1), str(2 * i + 2)) for i, v in enumerate(PREDECESSORS)])

    def package_plans(self, version, predecessors=()):
        """Exercise the real solver with synthetic, hookless FreeBSD package metadata."""
        target = repo.identity("stable", version, COMMIT, TREE, companion=True)
        catalogue = self.root / version / "catalogue"
        catalogue.mkdir(parents=True)

        def client(folder):
            repos = folder / "repos"
            repos.mkdir()
            (repos / "only.conf").write_bytes(repo.repository(catalogue.as_uri(), self.public))
            conf = folder / "empty.conf"
            conf.write_text("\n")
            return (PKG, "-C", conf, "-R", repos, "-o", "ABI=" + repo.ABI, "-o", "OSVERSION=1501000",
                    "-o", "PKG_DBDIR=" + str(folder), "-o", "PKG_CACHEDIR=" + str(folder),
                    "-o", "INSTALL_AS_USER=yes", "-o", "PKG_ENABLE_PLUGINS=false",
                    "-o", "RUN_SCRIPTS=false", "-o", "PKG_AUDIT=no")

        builder = client(catalogue.parent)

        def build(folder, metadata, name):
            origin = ("security/" if name == repo.PQ else "opnsense/") + name
            source = self.root / "metadata.json"
            source.write_text(json.dumps(dict(name=name, origin=origin, version=metadata["version"],
                abi=repo.ABI, prefix="/usr/local", comment="solver fixture", maintainer="N/A",
                www="https://example.invalid/", desc="test", annotations=repo.product(metadata, name))))
            repo.run(*builder, "create", "-n", "-f", "tgz", "-M", source, "-o", folder)
            path = folder / repo.filename(metadata, name)
            repo.check_identity(path, metadata, name)
            return path

        for name in repo.packages(target):
            build(catalogue, target, name)
        repo.run(*builder, "repo", catalogue, self.secret)
        if not predecessors:
            for names in ((repo.PACKAGE,), repo.packages(target)):
                with self.subTest(fresh=names), tempfile.TemporaryDirectory() as tmp:
                    cmd = client(Path(tmp))
                    # The read-only solver needs an initialized local database.
                    self.assertIn("Installed packages: 0", repo.run(*cmd, "stats", "-l"))
                    repo.run(*cmd, "update", "-f", "-r", repo.NAME)
                    # pkg 2.9 returns a refusal for dry runs without -y.
                    plan = repo.run(*cmd, "install", "-n", "-y", "-U", "-r", repo.NAME, *names)
                    self.assertIn(f"Number of packages to be installed: {len(names)}", plan)
                    for name in names:
                        self.assertIn(f"{name}: {version}", plan)
                    self.assertNotRegex(plan, "REMOVED|UPGRADED|DOWNGRADED")
                    if repo.PQ not in names:
                        self.assertNotIn(repo.PQ, plan)
                    self.assertEqual(repo.run(*cmd, "query", "%n|%v"), "")
        self.assertNotIn(version, PREDECESSORS)
        for previous in (*predecessors, version):
            same_version = previous == version
            self.assertEqual(repo.run(PKG, "version", "-t", previous, version), "=" if same_version else "<")
            old = repo.identity("stable", previous, "1" * 40, "3" * 40, companion=True)
            archives = {name: build(self.root, old, name) for name in repo.packages(old)}
            # An equal version does not prove that the installed commit and tree match.
            mismatch = "annotations mismatch" if same_version else "version or ABI mismatch"
            for name, archive in archives.items():
                with self.assertRaisesRegex(ValueError, mismatch):
                    repo.check_identity(archive, target, name)
            for names in ((repo.PACKAGE,), repo.packages(old)):
                with self.subTest(previous=previous, requested=names), tempfile.TemporaryDirectory() as tmp:
                    cmd = client(Path(tmp))
                    for name in names:
                        with tarfile.open(archives[name], "r:gz") as package:
                            data = json.loads(package.extractfile("+COMPACT_MANIFEST").read())
                        self.assertFalse({"files", "scripts", "directories", "triggers"} & data.keys())
                        manifest = Path(tmp) / (name + ".json")
                        manifest.write_text(json.dumps(data))
                        repo.run(*cmd, "register", "-t", "-M", manifest)
                    installed = sorted(name + "|" + previous for name in names)
                    self.assertEqual(sorted(repo.run(*cmd, "query", "%n|%v").splitlines()), installed)
                    annotations = repo.run(*cmd, "query", "%n|%At=%Av").splitlines()
                    for name in names:
                        for tag, value in repo.product(old, name).items():
                            self.assertIn(f"{name}|{tag}={value}", annotations)
                    repo.run(*cmd, "update", "-f", "-r", repo.NAME)
                    plan = repo.run(*cmd, "upgrade", "-n", "-U", "-r", repo.NAME, *names)
                    if same_version:
                        self.assertIn("up to date", plan)
                        self.assertNotRegex(plan, "UPGRADED| -> ")
                    else:
                        for name in names:
                            self.assertIn(f"{name}: {previous} -> {version}", plan)
                    self.assertNotRegex(plan, "REMOVED|INSTALLED|DOWNGRADED")
                    if repo.PQ not in names:
                        self.assertNotIn(repo.PQ, plan)
                    self.assertEqual(sorted(repo.run(*cmd, "query", "%n|%v").splitlines()), installed)
                    self.assertCountEqual(repo.run(*cmd, "query", "%n|%At=%Av").splitlines(), annotations)

    @unittest.skipUnless(Path(PKG).is_file(), "Optional pkg binary unavailable")
    def test_real_pkg_catalogue_key_and_client(self):
        """Check CE install plans and a host-ABI repository. No install or remote feed."""
        with patch.object(repo, "PKG", str(Path(PKG).resolve())):
            self.package_plans(VERSION)
            self.assertEqual(repo.run(PKG, "version", "-t", VERSION + ".a1780000000", VERSION), "<")
            self.assertEqual(repo.run(PKG, "version", "-t", VERSION.replace(".", ".0", 1), VERSION), "=")
            self.package_plans(HISTORICAL_TARGET, PREDECESSORS)
            self.assertEqual(repo.run(PKG, "version", "-t", "0.3.0.a1780000000", "0.3.0"), "<")
            for left, right in [('0.6.4', '0.6.5.a1780000000'), ('0.6.5.a1780000000', '0.6.5'),
                                ('0.6.5', '0.6.6.a1780000000'), ('0.6.6.a1780000000', '0.6.6'),
                                ('0.6.6', '0.6.7.a1780000000'), ('0.6.7.a1780000000', '0.6.7'),
                                ('0.6.7', '0.6.8.a1780000000'), ('0.6.8.a1780000000', '0.6.8'),
                                ('0.6.8', '0.6.9.a1780000000'), ('0.6.9.a1780000000', '0.6.9'),
                                ('0.6.9', '0.6.10.a1780000000'), ('0.6.10.a1780000000', '0.6.10'),
                                ('0.6.10', '0.6.11.a1780000000'), ('0.6.11.a1780000000', '0.6.11'),
                                ('0.6.11', '0.6.12.a1780000000'), ('0.6.12.a1780000000', '0.6.12'),
                                ('0.6.12', '0.6.13.a1780000000'), ('0.6.13.a1780000000', '0.6.13'),
                                ('0.6.13', '0.6.14.a1780000000'), ('0.6.14.a1780000000', '0.6.14'),
                                ('0.6.14', '0.6.15.a1780000000'), ('0.6.15.a1780000000', '0.6.15'),
                                ('0.6.15', '0.6.14'), ('0.06.15', '0.6.15'),
                                ('0.6.14', '0.6.13'), ('0.06.14', '0.6.14'),
                                ('0.6.13', '0.6.12'), ('0.06.13', '0.6.13'),
                                ('0.6.12', '0.6.11'), ('0.06.12', '0.6.12'),
                                ('0.6.11', '0.6.10'), ('0.06.11', '0.6.11'),
                                ('0.6.10', '0.6.9'), ('0.06.10', '0.6.10'),
                                ('0.6.9', '0.6.8'), ('0.06.09', '0.6.9'),
                                ('0.6.8', '0.6.7'), ('0.06.08', '0.6.8'),
                                ('0.06.07', '0.6.7'), ('0.6.7', '0.6.6'), ('0.6.9', '0.6.10'), ('0.6.05', '0.6.5'),
                                ('0.6.5.a1780000001', '0.6.5.a1780000000')]:
                a, b = repo.version_key(left), repo.version_key(right)
                self.assertEqual(repo.run(PKG, 'version', '-t', left, right), '<' if a < b else '>' if a > b else '=')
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

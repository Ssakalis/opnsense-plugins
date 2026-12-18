"""Offline GitHub publishing contracts. No keys, releases or network requests."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

import github_feed as feed
import verify_feed

r = feed.release
SIGNATURE = b's' * 384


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
        self.releases = {}
        self.live = {}
        self.history = {}
        self.index = None
        self.enterContext(patch.object(verify_feed, 'download', self.https))
        self.stable = self.fixture("stable", "1.2.3")
        self.dev = self.fixture("development", "1.2.4.a1800000000")
        env = patch.dict(os.environ, GITHUB_ACTOR="owner", GITHUB_TRIGGERING_ACTOR="other",
                         GITHUB_REPOSITORY="fixture/plugins", GITHUB_SHA=self.commit,
                         OPNSENSE_PAGES_STABLE=self.commit, OPNSENSE_PAGES_DEVELOPMENT="off",
                         OPNSENSE_STABLE_SHA256=r.sha(b"stable"), OPNSENSE_DEVELOPMENT_SHA256=r.sha(b"development"))
        env.start()
        self.addCleanup(env.stop)
        os.environ.update(GITHUB_RUN_ATTEMPT="1", PRIOR_STABLE="", PRIOR_DEVELOPMENT="")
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

    def fixture(self, channel, version, commit=None):
        directory = self.root / (channel if commit is None else channel + commit)
        directory.mkdir()
        meta = r.identity(channel, version, commit or self.commit, "b" * 40, companion=True)
        if commit is None:
            self.metadata[channel] = meta
        for name in (*[r.filename(meta, p) for p in r.packages(meta)], "meta.conf", "data.pkg", r.PUB):
            (directory / name).write_bytes(channel.encode())
        (directory / r.META).write_bytes(r.encode(dict(meta, files=r.inventory(directory))))
        (directory / r.SIG).write_bytes(SIGNATURE)
        return directory

    def https(self, url, path, limit):
        channel = url.rsplit('/', 1)[1]
        if url == f'{verify_feed.BASE}/feed-history':
            self.assertEqual(path.name, verify_feed.INDEX)
            if not self.index:
                raise HTTPError(url, 404, 'missing file', {}, None)
            path.write_bytes(r.read(self.index, limit))
            return
        if '/feed-history/' in url:
            self.assertEqual(url, f'{verify_feed.BASE}/feed-history/{r.CE}/{r.ARCH}/{channel}')
            if channel not in self.history:
                raise HTTPError(url, 404, 'missing file', {}, None)
            path.write_bytes(r.read(self.history[channel] / path.name, limit))
            return
        self.assertEqual(url, r.endpoint(verify_feed.BASE, channel))
        if channel not in self.live or not (self.live[channel] / path.name).exists():
            raise HTTPError(url, 404, 'missing file', {}, None)
        path.write_bytes(r.read(self.live[channel] / path.name, limit))

    def trust(self, previous, channel="stable", *, initial=False):
        digest = r.sha(r.read(previous / r.META))
        os.environ["PRIOR_" + channel.upper()] = ("init:" if initial else "") + digest

    def deploy(self, output):
        self.index = output / verify_feed.HISTORY / verify_feed.INDEX
        for root, mapping in [(output, self.live), (output / 'feed-history', self.history)]:
            mapping.clear()
            for channel in r.CHANNELS:
                directory = root / r.CE / r.ARCH / channel
                if directory.is_dir():
                    mapping[channel] = directory

    def released(self, version, commit='b'*40, channel='stable'):
        self.releases[feed.tag_name(channel, commit)] = d = self.fixture(channel, version, commit)
        return d

    def openssl(self, *args, **kwargs):
        self.assertEqual(args[0], "openssl")
        if "-modulus" in args:
            return "Modulus=" + "F" * 768
        if "-pubout" in args:
            return r.read(args[args.index("-in") + 1])
        self.assertEqual(args[1:4], ("dgst", "-sha256", "-verify"))
        r.require(r.read(args[-2]) == SIGNATURE, "Invalid signature")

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
        if path.startswith("releases?"):
            return json.dumps([dict(tag_name=tag, id=i, draft=False, published_at="2026-01-01T00:00:00Z")
                               for i, tag in enumerate(self.releases, 1)])
        if path.startswith("git/ref/tags/"):
            return json.dumps({"object":{"type":"commit","sha":path[-40:]}})
        if path.startswith("releases/tags/"):
            source = self.releases.get(path.split("/")[-1], self.dev if "development" in path else self.stable)
            self.assets = list(source.iterdir())
            return json.dumps({"tag_name":path.split("/")[-1], "draft":False, "assets":[
                dict(id=i,name=file.name,size=file.stat().st_size,state="uploaded")
                for i,file in enumerate(self.assets, 1)]})
        self.assertIn("Accept: application/octet-stream", args)
        return self.assets[int(path.split("/")[-1]) - 1].read_bytes()

    def assert_no_upload(self):
        self.assertFalse(any(c.args[0] == 'release' or c.args[1].endswith('/git/refs')
                             for c in self.gh.call_args_list))

    def test_r12_never_used_channel_survives_single_timeout_while_off(self):
        """Ein temporärer Fehler darf keine erfundene Vorveröffentlichung erfordern."""
        pub = self
        pub.trust(pub.stable, initial=True)
        failures = []

        def once(url, path, limit):
            if url.endswith('/development') and not failures:
                failures.append(url)
                raise TimeoutError('Einmaliger Timeout beim deaktivierten Development-Kanal')
            pub.https(url, path, limit)

        first = pub.root / 'stable-only'
        with patch.object(verify_feed, 'download', once):
            try:
                feed.build_pages(first)
            except (TimeoutError, ValueError):
                # Auch ein sauberer Abbruch vor dem Upload genügt. Die
                # Erstveröffentlichung wird dann im nächsten Lauf wiederholt.
                self.assertFalse(first.exists())
        self.assertTrue(failures)
        if not first.exists():
            feed.build_pages(first)
        pub.deploy(first)
        self.assertEqual(set(pub.live), {'stable'})
        pub.trust(pub.stable)
        feed.build_pages(pub.root / 'still-off')
        pub.deploy(pub.root / 'still-off')
        self.assertEqual(set(pub.live), {'stable'})
        os.environ['OPNSENSE_PAGES_DEVELOPMENT'] = pub.commit
        pub.trust(pub.dev, 'development', initial=True)
        try:
            feed.build_pages(pub.root / 'first-development')
        except ValueError as exc:
            self.fail(f'Erste geprüfte Aktivierung von Development scheitert nach Timeout und off. {exc}')
        pub.deploy(pub.root / 'first-development')
        self.assertEqual(set(pub.live), {'stable', 'development'})

    def test_r12_future_ce_change_preserves_deactivated_platform_record(self):
        """Vorsorglicher Migrationstest, 27.1 ist nur eine synthetische Plattform."""
        pub = self
        pub.trust(pub.stable, initial=True)
        feed.build_pages(pub.root / 'first')
        pub.deploy(pub.root / 'first')
        pub.trust(pub.stable)
        os.environ['OPNSENSE_PAGES_STABLE'] = 'off'
        old_site = pub.root / 'disabled'
        feed.build_pages(old_site)
        pub.deploy(old_site)
        record = pub.history['stable'].relative_to(old_site) / r.META
        self.assertEqual((old_site / record).read_bytes(), (pub.stable / r.META).read_bytes())

        def from_site(url, path, limit):
            local = old_site / url.removeprefix(verify_feed.BASE + '/') / path.name
            if not local.is_file():
                raise HTTPError(url, 404, 'missing file', {}, None)
            path.write_bytes(r.read(local, limit))

        new_site = pub.root / 'next-platform'
        with patch.object(r, 'CE', '27.1'), patch.object(verify_feed, 'download', from_site), \
                patch.dict(os.environ, PRIOR_STABLE=''):
            feed.build_pages(new_site)
        self.assertTrue((new_site / record).is_file(),
                        f'Seitenaustausch für synthetische CE 27.1 verwirft {record}')
        self.assertEqual((old_site / record).read_bytes(), (new_site / record).read_bytes())

    def test_timeout_on_either_disabled_side_never_exposes_partial_site(self):
        for disabled, active in [('development', 'stable'), ('stable', 'development')]:
            def timeout(url, path, limit):
                if url.endswith('/' + disabled):
                    raise TimeoutError
                self.https(url, path, limit)

            self.trust(self.stable if active == 'stable' else self.dev, active, initial=True)
            os.environ['OPNSENSE_PAGES_' + active.upper()] = self.commit
            os.environ['OPNSENSE_PAGES_' + disabled.upper()] = 'off'
            os.environ['PRIOR_' + disabled.upper()] = ''
            output = self.root / ('timeout-' + disabled)
            with patch.object(verify_feed, 'download', timeout):
                for _ in range(2):
                    with self.assertRaises(TimeoutError):
                        feed.build_pages(output)
                    self.assertFalse(output.exists())
            feed.build_pages(output)
            self.assertFalse((output / verify_feed.HISTORY / r.CE / r.ARCH / disabled).exists())

    def test_two_retired_channels_active_new_platform_and_return(self):
        self.trust(self.stable, initial=True)
        self.trust(self.dev, 'development', initial=True)
        os.environ['OPNSENSE_PAGES_DEVELOPMENT'] = self.commit
        current = self.root / 'both'
        feed.build_pages(current)
        retired = {f'feed-history/26.7/amd64/{ch}/{r.META}': r.read(d / r.META)
                   for ch, d in [('stable', self.stable), ('development', self.dev)]}

        def https(url, path, limit):
            source = current / url.removeprefix(verify_feed.BASE + '/') / path.name
            if not source.is_file():
                raise HTTPError(url, 404, 'missing', {}, None)
            path.write_bytes(r.read(source, limit))

        with patch.object(verify_feed, 'download', https), patch.object(r, 'HISTORY_PLATFORMS',
                {('26.7', r.ARCH): r.ABI, ('27.1', r.ARCH): r.ABI}):
            with patch.object(r, 'CE', '27.1'):
                commit = 'e' * 40
                new = self.released('2.0.0', commit)
                self.trust(new, initial=True)
                os.environ.update(OPNSENSE_PAGES_STABLE=commit, OPNSENSE_PAGES_DEVELOPMENT='off',
                                  PRIOR_DEVELOPMENT='')
                for name, raw in retired.items():
                    path = current / name
                    for invalid in [None, raw + b'!', r.encode(verify_feed.UNCONFIRMED)]:
                        if invalid is None:
                            path.unlink()
                        else:
                            path.write_bytes(invalid)
                        output = self.root / 'incomplete'
                        with self.assertRaises(ValueError):
                            feed.build_pages(output)
                        self.assertFalse(output.exists())
                        path.write_bytes(raw)
                for name in ['new', 'repeat']:
                    output = self.root / name
                    feed.build_pages(output)
                    self.assertFalse((output / '26.7').exists())
                    self.assertEqual(r.read(output / '27.1/amd64/stable' / r.META), r.read(new / r.META))
                    for file, raw in retired.items():
                        self.assertEqual(r.read(output / file), raw)
                    current = output
                    self.trust(new)
            os.environ['OPNSENSE_PAGES_STABLE'] = self.commit
            self.trust(self.stable)
            self.trust(self.dev, 'development')
            returned = self.root / 'back'
            feed.build_pages(returned)
            self.assertFalse((returned / '27.1').exists())
            self.assertFalse((returned / '26.7/amd64/development').exists())
            self.assertEqual(r.read(returned / 'feed-history/27.1/amd64/stable' / r.META), r.read(new / r.META))
            for file, raw in retired.items():
                self.assertEqual(r.read(returned / file), raw)

    def test_interrupted_docs_build_keeps_output_absent(self):
        self.trust(self.stable, initial=True)
        output = self.root / 'aborted'
        with patch('build.build', side_effect=OSError), self.assertRaises(OSError):
            feed.build_pages(output)
        self.assertFalse(output.exists())

    def test_direct_downgrade_refused(self):
        self.live['stable'] = self.released('1.2.10')
        self.trust(self.live['stable'])
        with self.assertRaisesRegex(ValueError, "strictly newer"):
            feed.pages(self.site)

    def test_deployed_off_is_not_blanket_approval(self):
        p = self
        self.live['stable'] = self.released('1.2.10')
        self.trust(self.live['stable'])
        os.environ['OPNSENSE_PAGES_STABLE'] = 'off'
        self.assertEqual(feed.pages(p.site), {})
        # Use the actual disabled output as history with its trusted prior digest.
        p.deploy(p.site)
        self.assertNotIn('stable', p.live)
        self.assertIn('stable', p.history)
        os.environ['OPNSENSE_PAGES_STABLE'] = p.commit
        with self.assertRaisesRegex(ValueError, 'strictly newer', msg='1.2.3 must not silently replace 1.2.10 after off'):
            feed.pages(p.site)

    def test_current_pages_can_lag_newer_github_release(self):
        p = self
        p.live['stable'] = p.fixture('stable', '1.2.2', 'd' * 40)
        p.trust(p.live['stable'])
        self.assertEqual(feed.pages(p.site)['stable']['version'], '1.2.3')

    def test_release_rejects_older_version_or_equal_version_new_commit(self):
        os.environ['DIGEST'] = self.digest('stable')
        for variant, commit in [('1.2.3', 'b'*40), ('1.2.10', 'c'*40)]:
            self.releases.clear()
            self.released(variant, commit)
            with self.subTest(version=variant), self.assertRaisesRegex(ValueError, 'strictly newer'):
                feed.publish('stable', self.stable)
            self.assert_no_upload()

    def test_release_rejects_history_failure_or_changed_signing_key_before_tag(self):
        os.environ['DIGEST'] = self.digest('stable')
        previous = self.released('1.2.2')
        for filename in (r.SIG, r.PUB, r.META, 'data.pkg'):
            old = (previous / filename).read_bytes()
            (previous / filename).write_bytes(b'changed')
            with self.subTest(file=filename), self.assertRaises(ValueError):
                feed.publish('stable', self.stable)
            (previous / filename).write_bytes(old)
        self.gh.side_effect = lambda *a: (_ for _ in ()).throw(TimeoutError()) if 'releases?' in a[1] else self.github(*a)
        with self.assertRaises(TimeoutError):
            feed.publish('stable', self.stable)
        self.assert_no_upload()

    def test_release_rerun_does_not_overwrite_existing_tag(self):
        os.environ['DIGEST'] = self.digest('stable')
        self.releases[feed.tag_name('stable', self.commit)] = self.stable
        feed.publish('stable', self.stable)
        self.assert_no_upload()

    def test_release_stops_for_competing_publisher(self):
        os.environ['DIGEST'] = self.digest('stable')
        self.released('1.2.2')
        def race(*args):
            response = self.github(*args)
            if 'releases?' in args[1] and len(self.releases) == 1:
                self.released('1.2.4', 'c'*40)
            return response
        self.gh.side_effect = race
        with self.assertRaises(ValueError):
            feed.publish('stable', self.stable)
        self.assert_no_upload()

    def test_release_checks_pages_beyond_first_hundred_and_refuses_changed_asset(self):
        os.environ['DIGEST'] = self.digest('stable')
        self.released('1.2.2')
        revision = iter(('first', 'second'))

        def paged(*args):
            if 'releases?' in args[1]:
                if args[1].endswith('page=1'):
                    return json.dumps([dict(tag_name=f'unrelated-{i}') for i in range(100)])
                rows = json.loads(self.github(*args))
                rows[0]['updated_at'] = next(revision)
                return json.dumps(rows)
            return self.github(*args)

        self.gh.side_effect = paged
        with self.assertRaisesRegex(ValueError, 'history changed'):
            feed.publish('stable', self.stable)
        self.assert_no_upload()

    def test_release_accepts_newer_channel_independently_of_other_channel(self):
        os.environ['DIGEST'] = self.digest('stable')
        self.released('1.2.2')
        self.released('2.3.4.a1800000000', 'c'*40, 'development')
        counts = iter((1, 2))

        def traffic(*args):
            data = self.github(*args)
            if 'releases?' in args[1]:
                rows = json.loads(data)
                rows[0]['assets'] = [dict(id=1, name='data.pkg', download_count=next(counts))]
                return json.dumps(rows)
            return data

        self.gh.side_effect = traffic
        feed.publish('stable', self.stable)
        self.assertIn('--latest=true', self.gh.call_args.args)

    def test_release_ignores_different_signed_platform_only_after_authentication(self):
        os.environ['DIGEST'] = self.digest('stable')
        previous = self.released('9.9.9')
        manifest = json.loads((previous / r.META).read_bytes())
        manifest.update(ce='26.1', abi='FreeBSD:14:aarch64')
        (previous / r.META).write_bytes(r.encode(manifest))
        (previous / r.SIG).write_bytes(b'x' * 384)
        with self.assertRaises(ValueError):
            feed.publish('stable', self.stable)
        self.assert_no_upload()
        (previous / r.SIG).write_bytes(SIGNATURE)
        manifest.update(ce=r.CE, abi='FreeBSD:14:amd64')
        (previous / r.META).write_bytes(r.encode(manifest))
        with self.assertRaises(ValueError):
            feed.publish('stable', self.stable)
        self.assert_no_upload()
        manifest.update(abi='FreeBSD:15:aarch64')
        (previous / r.META).write_bytes(r.encode(manifest))
        feed.publish('stable', self.stable)
        self.assertIn('--latest=true', self.gh.call_args.args)

    def test_combined_site_renders_exact_selected_release_or_disabled(self):
        self.released('1.2.10')
        self.trust(self.stable, initial=True)
        feed.build_pages(self.root / 'bundle')
        self.assertIn('Installable Stable version · 1.2.3', (self.root / 'bundle/en.html').read_text())
        self.assertTrue((self.root / 'bundle' / r.CE / r.ARCH / 'stable' / r.SIG).exists())
        os.environ['OPNSENSE_PAGES_STABLE'] = 'off'
        feed.build_pages(self.root / 'disabled')
        self.assertIn('Stable-Kanal deaktiviert', (self.root / 'disabled/index.html').read_text())
        self.assertFalse((self.root / 'disabled' / r.CE).exists())

    def test_pages_compares_deployed_channel_not_pending_release_and_labels_stable(self):
        self.released('1.2.10')
        self.live['stable'] = self.fixture('stable', '1.2.2', 'c'*40)
        self.trust(self.live['stable'])
        selected = feed.pages(self.site)
        self.assertEqual(selected['stable']['version'], '1.2.3')
        self.assertNotIn('development', selected)
        self.assertFalse(any('releases?' in c.args[1] for c in self.gh.call_args_list))

    def test_pages_rejects_downgrade_and_changed_equal_version_even_in_second_channel(self):
        self.live['stable'] = self.fixture('stable', '1.2.10', 'c'*40)
        self.trust(self.live['stable'])
        with self.assertRaisesRegex(ValueError, 'strictly newer'):
            feed.pages(self.site)
        self.live['stable'] = self.stable
        self.trust(self.stable)
        self.live['development'] = self.fixture('development', '1.2.4.a1800000000', self.commit)
        (self.live['development'] / r.META).unlink()
        (self.live['development'] / r.SIG).unlink()
        (self.live['development'] / 'data.pkg').write_bytes(b'other catalogue')
        data = dict(self.metadata['development'], files=r.inventory(self.live['development']))
        (self.live['development'] / r.META).write_bytes(r.encode(data))
        (self.live['development'] / r.SIG).write_bytes(SIGNATURE)
        self.trust(self.live['development'], 'development')
        with patch.dict(os.environ, OPNSENSE_PAGES_DEVELOPMENT=self.commit), self.assertRaisesRegex(ValueError, 'strictly newer'):
            feed.pages(self.site)
        self.assertFalse((self.site/r.CE).exists())
        self.assertEqual((self.site/'index.html').read_text(), 'docs')

    def test_pages_rejects_broken_current_publication_and_https_outage(self):
        previous = self.released('1.2.2')
        self.trust(previous)
        self.live['stable'] = previous
        for name in (r.PUB, r.META, r.SIG, 'data.pkg'):
            data = (previous / name).read_bytes()
            (previous / name).unlink()
            with self.subTest(file=name), self.assertRaises((HTTPError, ValueError)):
                feed.pages(self.site)
            self.assertFalse((self.site/r.CE).exists())
            (previous / name).write_bytes(data)
        with patch.object(verify_feed, 'download', side_effect=TimeoutError), self.assertRaises(TimeoutError):
            feed.pages(self.site)
        self.assertFalse((self.site/r.CE).exists())
        for code in (301, 403, 429, 500, 503):
            error = HTTPError(verify_feed.BASE, code, 'failed', {}, None)
            with self.subTest(status=code), patch.object(verify_feed, 'download', side_effect=error), \
                    self.assertRaises(HTTPError):
                feed.pages(self.site)
            self.assertFalse((self.site/r.CE).exists())

    def test_pages_recheck_concurrent_advance_before_upload(self):
        old = self.released('1.2.2')
        new = self.released('1.2.4', 'c'*40)
        self.live['stable'] = old
        self.trust(old)
        pending = set(r.inventory(old))
        def update(*args):
            self.https(*args)
            pending.discard(args[1].name)
            if not pending:
                self.live['stable'] = new
        with patch.object(verify_feed, 'download', update), self.assertRaises(ValueError):
            feed.pages(self.site)
        self.assertFalse((self.site/r.CE).exists())

    def test_pages_allows_identical_documentation_rebuild(self):
        self.live['stable'] = self.stable
        self.trust(self.stable)
        feed.pages(self.site)
        self.assertEqual(r.inventory(self.site/r.CE/r.ARCH/'stable'), r.inventory(self.stable))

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
        self.trust(self.stable, initial=True)
        self.trust(self.dev, 'development', initial=True)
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
        self.trust(self.stable, initial=True)
        self.trust(self.dev, 'development', initial=True)
        (self.dev/r.SIG).write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            feed.pages(self.site)
        self.assertFalse((self.site/r.CE).exists())

    def test_pages_rejects_moved_tag_draft_or_unsafe_asset(self):
        self.trust(self.stable, initial=True)
        for error in ["moved", "draft", "name", "size", "id"]:
            def altered(*args):
                result = self.github(*args)
                if error == "moved" and "/git/ref/tags/" in args[1]:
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

    def test_absence_after_off_is_not_blanket_approval(self):
        self.live['stable'] = self.released('1.2.10')
        os.environ['OPNSENSE_PAGES_STABLE'] = 'off'
        self.assertEqual(feed.pages(self.site), {})
        self.live.clear()
        os.environ['OPNSENSE_PAGES_STABLE'] = self.commit
        with self.assertRaises(ValueError, msg='1.2.3 must not silently replace 1.2.10 after off'):
            feed.pages(self.site)

    def test_missing_previous_with_signed_prior_digest_cannot_reset_on_disable(self):
        high = self.released('1.2.10')
        self.trust(high)
        # A GitHub release can exist even though both HTTPS surfaces return 404.
        with self.assertRaisesRegex(ValueError, 'initialization'):
            feed.pages(self.site)
        with patch.dict(os.environ, OPNSENSE_PAGES_STABLE='off'):
            feed.build_pages(self.root / 'absent')
            self.deploy(self.root / 'absent')
        self.assertIn('stable', self.history)
        self.assertEqual(feed.manifest(self.history['stable']), verify_feed.UNCONFIRMED)
        self.trust(self.stable, initial=True)
        with self.assertRaisesRegex(ValueError, 'Unconfirmed'):
            feed.pages(self.site)

    def test_replay_during_deactivation_cannot_replace_reviewed_reference(self):
        self.trust(self.released('1.2.10'))
        replay = self.live['stable'] = self.released('1.2.1', 'c'*40)
        with patch.dict(os.environ, OPNSENSE_PAGES_STABLE='off'):
            feed.build_pages(self.root / 'replay')
            self.deploy(self.root / 'replay')
        self.assertEqual(feed.manifest(self.history['stable']), verify_feed.UNCONFIRMED)
        self.trust(replay)
        with self.assertRaisesRegex(ValueError, 'Unconfirmed'):
            feed.pages(self.site)

    def test_off_twice_preserves_floor_for_both_channels_across_deployments(self):
        newer = self.released('1.2.10')
        self.live.update(stable=newer, development=self.dev)
        self.trust(newer)
        self.trust(self.dev, 'development')
        for index, pin in enumerate((self.commit, 'off', 'off')):
            with patch.dict(os.environ, OPNSENSE_PAGES_STABLE='off', OPNSENSE_PAGES_DEVELOPMENT=pin):
                output = self.root / str(index)
                feed.build_pages(output)
                self.deploy(output)
                self.assertEqual(set(self.live), {'development'} if index == 0 else set())
                self.assertIn('Stable channel disabled', (output / 'en.html').read_text())
                self.assertEqual(set(self.history), set(r.CHANNELS))
                for channel, expected in [('stable', newer), ('development', self.dev)]:
                    self.assertEqual(list(self.history[channel].iterdir()), [self.history[channel] / r.META])
                    self.assertEqual(feed.manifest(self.history[channel]), feed.manifest(expected))
        with self.assertRaisesRegex(ValueError, 'strictly newer'):
            feed.pages(self.site)
        with patch.dict(os.environ):
            self.trust(self.stable, initial=True)
            with self.assertRaises(ValueError):
                feed.pages(self.site)
        self.released('1.2.10', 'c'*40)
        with patch.dict(os.environ, OPNSENSE_PAGES_STABLE='c'*40), self.assertRaisesRegex(ValueError, 'strictly newer'):
            feed.pages(self.site)
        self.released('1.2.11', 'd'*40)
        with patch.dict(os.environ, OPNSENSE_PAGES_STABLE='d'*40):
            feed.build_pages(self.root / 'failed-deployment')
        # A failed deployment has no effect on a retry of the previous version.
        with patch.dict(os.environ, OPNSENSE_PAGES_STABLE='b'*40, OPNSENSE_PAGES_DEVELOPMENT=self.commit):
            feed.build_pages(self.root / 'retry')
            self.deploy(self.root / 'retry')
            self.assertEqual(r.inventory(self.live['stable']), r.inventory(newer))
            self.assertEqual(r.inventory(self.live['development']), r.inventory(self.dev))

    def test_first_activation_needs_fresh_channel_bound_admin_confirmation(self):
        for prior in ('', 'init:' + '0'*64, r.sha(r.read(self.stable/r.META)),
                      'init:' + r.sha(r.read(self.dev/r.META))):
            with patch.dict(os.environ, PRIOR_STABLE=prior), self.assertRaises(ValueError):
                feed.pages(self.site)
        self.trust(self.stable, initial=True)
        with patch.dict(os.environ, GITHUB_RUN_ATTEMPT='2'), self.assertRaises(ValueError):
            feed.pages(self.site)
        self.gh.side_effect = lambda *a: b'{"permission":"write"}' if "/other/" in a[1] else self.github(*a)
        with self.assertRaisesRegex(ValueError, 'administrators'):
            feed.pages(self.site)
        self.gh.side_effect = self.github
        self.assertEqual(feed.pages(self.site)['stable']['version'], '1.2.3')

    def test_replay_key_change_platform_drift_or_interrupted_off_history_stops_activation(self):
        high = self.released('1.2.10')
        self.trust(high)
        stale = self.released('1.2.1', 'c'*40)
        for mapping in (self.live, self.history):
            mapping['stable'] = stale
            with self.assertRaises(ValueError):
                feed.pages(self.site)
            mapping.clear()
        self.history['stable'] = high
        for key in ('OPNSENSE_STABLE_SHA256', 'PRIOR_STABLE'):
            with patch.dict(os.environ, {key: 'd'*64}), self.assertRaises(ValueError):
                feed.pages(self.site)
        original = feed.manifest(high)
        for key, value in (('ce', '26.1'), ('abi', 'FreeBSD:14:amd64'), ('abi', 'FreeBSD:15:arm64')):
            with self.subTest(key=key, value=value):
                (high / r.META).write_bytes(r.encode(dict(original, **{key: value})))
                self.trust(high)
                with self.assertRaises(ValueError):
                    feed.pages(self.site)
        (high / r.META).write_bytes(b'{')
        with self.assertRaises(ValueError):
            feed.pages(self.site)

    def test_missing_live_assets_allow_emergency_off_but_transient_failures_abort(self):
        current = self.live['stable'] = self.released('1.2.10')
        self.trust(current)
        os.environ['OPNSENSE_PAGES_STABLE'] = 'off'
        for name in (r.SIG, r.PUB, 'data.pkg'):
            with self.subTest(missing=name):
                output = self.root / ('off-' + name)
                path = current / name
                original = path.read_bytes()
                path.unlink()
                try:
                    feed.build_pages(output)
                    history = output / verify_feed.HISTORY / r.CE / r.ARCH / 'stable'
                    self.assertEqual(feed.manifest(history), verify_feed.UNCONFIRMED)
                    self.assertFalse((output / r.CE).exists())
                finally:
                    path.write_bytes(original)

        def unavailable(url, path, limit):
            if path.name == r.SIG:
                raise HTTPError(url, 503, 'unavailable', {}, None)
            self.https(url, path, limit)

        with patch.object(verify_feed, 'download', unavailable), self.assertRaises(HTTPError):
            feed.build_pages(self.root / 'outage')
        self.assertFalse((self.root / 'outage').exists())

    def test_broken_feed_can_be_disabled_but_cannot_be_silently_reset(self):
        damaged = self.live['stable'] = self.released('1.2.10')
        (self.live['stable'] / r.SIG).write_bytes(b'x' * 384)
        with patch.dict(os.environ, OPNSENSE_PAGES_STABLE='off'):
            feed.build_pages(self.root / 'emergency')
            self.deploy(self.root / 'emergency')
        self.assertFalse(self.live)
        self.assertTrue(self.history)
        self.trust(self.stable, initial=True)
        with self.assertRaises(ValueError):
            feed.pages(self.site)
        reference = f"restore:{'b'*40}:{r.sha(r.read(damaged/r.META))}:"
        # A reviewed last deployment still needs its valid signature, and
        # explicit recovery never overrides the monotonic version check.
        with patch.dict(os.environ, PRIOR_STABLE=reference + r.sha(r.read(self.stable / r.META))):
            with self.assertRaisesRegex(ValueError, 'Invalid signature'):
                feed.pages(self.site)
            (damaged / r.SIG).write_bytes(SIGNATURE)
            with self.assertRaisesRegex(ValueError, 'strictly newer'):
                feed.pages(self.site)
            newer = self.released('1.2.11', 'd'*40)
            os.environ['OPNSENSE_PAGES_STABLE'] = 'd'*40
            with self.assertRaisesRegex(ValueError, 'Unconfirmed'):
                feed.pages(self.site)
            os.environ['PRIOR_STABLE'] = reference + r.sha(r.read(newer / r.META))
            self.assertEqual(feed.pages(self.site)['stable']['version'], '1.2.11')

    def test_change_in_disabled_channel_history_invalidates_entire_snapshot(self):
        self.trust(self.stable, initial=True)
        self.history['development'] = self.dev
        changed = self.released('1.2.4.a1800000001', 'e'*40, 'development')

        def race(url, path, limit):
            self.https(url, path, limit)
            if '/feed-history/' in url and url.endswith('/development'):
                self.history['development'] = changed

        with patch.object(verify_feed, 'download', race), self.assertRaisesRegex(ValueError, 'changed'):
            feed.pages(self.site)
        self.assertEqual(list(self.site.iterdir()), [self.site / 'index.html'])

    def test_changed_release_before_upload_aborts_both_channels(self):
        self.trust(self.stable, initial=True)
        self.trust(self.dev, 'development', initial=True)
        os.environ['OPNSENSE_PAGES_DEVELOPMENT'] = self.commit

        def race(*args):
            if '/releases/tags/opnsense-development-' in args[1]:
                (self.stable / r.SIG).write_bytes(b'x' * 384)
            return self.github(*args)

        self.gh.side_effect = race
        with self.assertRaisesRegex(ValueError, 'Invalid signature'):
            feed.pages(self.site)
        self.assertEqual(list(self.site.iterdir()), [self.site / 'index.html'])

    def test_historical_framework_rebuild_allowed_only_for_identical_approved_content(self):
        before = self.live['stable'] = self.stable
        self.trust(before)
        old = r.FRAMEWORK
        self.released('1.2.4', 'c'*40)
        with patch.object(r, 'FRAMEWORK', 'f'*40), patch.object(r, 'HISTORICAL_FRAMEWORKS', {old}, create=True):
            with patch.dict(os.environ, OPNSENSE_PAGES_STABLE='c'*40), self.assertRaises(ValueError):
                feed.pages(self.site)
            with patch.object(r, 'HISTORICAL_FRAMEWORKS', {'e'*40}), self.assertRaises(ValueError):
                feed.pages(self.site)
            with self.assertRaises(ValueError):
                feed.verify(self.stable, 'stable', self.commit)
            feed.build_pages(self.root / 'rebuild')
            self.assertEqual(r.inventory(self.root/'rebuild'/r.CE/r.ARCH/'stable'), r.inventory(before))
            self.released('1.2.5', 'd'*40)
            with patch.dict(os.environ, OPNSENSE_PAGES_STABLE='d'*40):
                self.assertEqual(feed.pages(self.site)['stable']['version'], '1.2.5')

"""Measurement, retention and scheduled retry scenarios with synthetic command adapters."""
import base64
from contextlib import nullcontext
import json
from pathlib import Path
import subprocess
import sys
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import test_probes
import catalog
import probes
import profiles
import selection
import test_rotation_retry as retry_fixture


DAY = 86400


class ExtraSelection(unittest.TestCase):
    def fixture(self, cls):
        case = cls()
        self.addCleanup(case.doCleanups)
        case.setUp()
        return case

    def profile(self, countries=28):
        case = test_probes.MeasurementProgress()
        self.addCleanup(case.doCleanups)
        case.setUp()
        if countries != 28:
            # Das Testmodell baut seinen Katalog aus den europäischen Codes.
            with patch.object(selection, 'EUROPE', selection.EUROPE + ['JP', 'ZA', 'AU', 'AR']):
                case.create_pool(countries)
            self.assertEqual(len(case.pool), countries * 10)
            self.assertTrue(case.f.edit(entry_mode='exclude', entry_countries=[])['ok'])
        return case

    def test_r10_scheduled_mixed_errors_across_seeds(self):
        for seed in (2, 8, 21, 76):
            for first_role in (0, 1):
                with self.subTest(seed=seed, first_role=first_role):
                    case = retry_fixture.RotationRetry()
                    self.addCleanup(case.doCleanups)
                    faults = ('tunnel_unresponsive', 'exit_mismatch')
                    a, b, c = case.scheduled_failures(faults[first_role], faults[1 - first_role],
                                                      many_entries=first_role == 0, seed=seed)
                    self.assertNotEqual(a[first_role], b[first_role])
                    self.assertNotEqual(a[first_role], c[first_role])
                    self.assertNotEqual(b[1 - first_role], c[1 - first_role])

    def test_r11_scheduled_active_profile_coverage(self):
        for countries in (24, 25, 30, 50, 28):
            with self.subTest(countries=countries):
                case = self.profile(countries)
                f = case.f
                interval, runs = (7, 52) if countries == 28 else (1, 30)
                f.lab.now = (20770 - interval) * DAY + DAY // 2
                f.activate()
                seen = set()
                for visit in range(runs):
                    if visit % 3 == 0:
                        f.restart()
                        case.pool.reverse()
                    f.lab.now += interval * DAY
                    if visit % 4 == 0:
                        f.setup_review()
                    self.assertTrue(f.act('scheduled')['verified'])
                    calls = case.network.sent()
                    self.assertEqual(len(calls), 24)
                    self.assertEqual(len({c[-1] for c in calls}), 24)
                    self.assertEqual({c[c.index('-c') + 1] for c in calls}, {'3'})
                    seen.update(c[-1] for c in calls)
                self.assertEqual(seen, {r['ipv4_addr_in'] for r in case.pool})

    def test_r11_draft_measure_must_retain_active_reviews_and_history(self):
        for mode in ('preview', 'one_host', 'full_pool'):
            with self.subTest(mode=mode):
                case = self.profile()
                f = case.f
                f.activate()
                f.act('rotate')
                f.lab.now += 2 * DAY
                # Die zusätzliche Länderänderung erzwingt auch im Webinterface
                # einen Entwurf. Allein wäre retention sofort anwendbar.
                original = f.eng().row['active']['entry_countries']
                countries = [cc for cc in original if cc != 'AT']
                hosts = [case.pool[22]['hostname']] if mode == 'one_host' else []
                self.assertTrue(f.edit(retention=1, entry_hosts=hosts, entry_countries=countries)['ok'])
                self.assertIsNone(profiles.settings_change(f.eng().row))
                self.assertEqual(f.eng().row['active']['retention'], 30)
                f.act('audit')
                f.act('preview')
                keys = ('success', 'records', 'history')
                before = [len(f.store.read(f.key)[k]) for k in keys]
                self.assertEqual(before, [2, 2, 2])
                f.act('preview' if mode == 'preview' else 'measure')
                after = [len(f.store.read(f.key)[k]) for k in keys]
                f.restart()
                self.assertTrue(f.edit(retention=30, entry_hosts=[], entry_countries=original)['ok'])
                self.assertEqual(f.eng().row['draft'], f.eng().row['active'])
                try:
                    verified = f.act('scheduled')['verified']
                except ValueError as exc:
                    verified = str(exc)
                self.assertEqual((after, verified), (before, True))

    def test_r11_reused_hostname_does_not_inherit_path_measurement(self):
        case = self.profile()
        f = case.f
        f.activate()
        f.act('rotate')
        previous = selection.identify(case.pool, f.lab.values)[0]
        f.act('rotate')
        self.assertNotEqual(previous, selection.identify(case.pool, f.lab.values)[0])
        self.assertTrue(f.edit(entry_hosts=[previous])['ok'])
        self.assertEqual(f.act('preview')['ranked'][0]['e2e_ms'], 40)
        f.lab.now += 60
        relay = next(r for r in case.pool if r['hostname'] == previous)
        relay.update(ipv4_addr_in='45.142.27.2', pubkey=base64.b64encode(b'2' * 32).decode())
        f.lab.version = 'new'
        case.network.failed.add(relay['ipv4_addr_in'])
        current = f.act('measure')[previous]
        self.assertEqual((current['sent'], current['received'], current['loss']), (3, 0, 100))
        ranked = f.act('preview')['ranked'][0]
        self.assertEqual(ranked['entry_status'], 'no_reply')
        self.assertEqual((ranked['source'], ranked['e2e_ms'], ranked['loss']), ('wan', None, 100))

    def test_wan_worker_checks_the_requested_catalogue_before_probing(self):
        case = self.profile()
        f = case.f
        f.lab.version = original = catalog._version(case.pool)
        request = dict(id=f.key, rev=f.eng().row['rev'], catalog=original)
        job = f.service.request('measure', request)['job']
        # A key-only change after queueing has no visible hostname or address change.
        a, b = case.pool[1:3]
        a['pubkey'], b['pubkey'] = b['pubkey'], a['pubkey']
        f.lab.version = catalog._version(case.pool)
        self.assertNotEqual(original, f.lab.version)
        f.service.worker(job)
        self.assertEqual(f.service.job(job)['error'], 'catalog_changed')
        self.assertFalse(case.network.calls)
        self.assertNotIn('sample_v1', f.store.read(f.key))
        self.assertFalse(f.eng().live.get('entries'))
        # Even within the deduplication window a new catalogue is a distinct job.
        job2 = f.service.request('measure', dict(request, catalog=f.lab.version))['job']
        self.assertNotEqual(job2, job)
        f.service.worker(job2)
        result = f.service.request('job', dict(job=job2))
        self.assertEqual(result['status'], 'done')
        self.assertEqual(set(result['result']), {r['hostname'] for r in probes.sample(case.pool, 0)})
        self.assertEqual(len(case.network.sent()), 24)

    def test_wan_catalogue_binding_is_optional_but_must_be_a_digest(self):
        case = self.profile()
        f = case.f
        request = dict(id=f.key, rev=f.eng().row['rev'])
        for invalid in ('', None, [], 'g' * 64, 'a' * 63):
            with self.assertRaisesRegex(ValueError, 'invalid_request'):
                f.service.request('measure', dict(request, catalog=invalid))
        self.assertFalse(f.jobs)
        job = f.service.request('measure', request)['job']
        f.service.worker(job)
        self.assertEqual(f.service.job(job)['status'], 'done')
        self.assertEqual(len(case.network.sent()), 24)

    def test_r11_fully_skipped_batches_do_not_starve_hosts(self):
        case = self.profile(24)
        f = case.f
        seen = set()
        for week in range(52):
            f.lab.now = (20770 + 7 * week) * DAY
            available = bool(week % 2)
            case.network.inv['interfaces'][1]['enabled'] = available
            results = f.act('measure')
            sent = case.network.sent()
            self.assertEqual(len(sent), 24 if available else 0)
            if not available:
                self.assertEqual({item['probe_status'] for item in results.values()}, {'skipped'})
            seen.update(call[-1] for call in sent)
        self.assertEqual(len(seen), len(case.pool))

    def test_r11_catalogue_change_stops_not_yet_started_probes(self):
        case = self.profile()
        f = case.f
        removed = probes.sample(case.pool, 0)[-1]['ipv4_addr_in']
        original_command = case.network.command
        lock = threading.Lock()
        publication = []
        stale = []

        def command(args, timeout):
            with lock:
                if args[0] == '/sbin/ping' and not publication:
                    # Zum Zeitpunkt der ersten Probe nimmt ein paralleler
                    # Publisher das letzte Relay aus dem Katalog.
                    try:
                        with f.store.lock('publication'):
                            case.pool = [r for r in case.pool if r['ipv4_addr_in'] != removed]
                            f.lab.version = 'updated'
                            publication.append('updated')
                    except ValueError as exc:
                        self.assertEqual(str(exc), 'busy')
                        publication.append('deferred')
                elif f.lab.version == 'updated' and args[-1] == removed:
                    stale.append(args[0])
                return original_command(args, timeout)

        case.network.probes.command = command
        try:
            f.act('measure')
        except ValueError as exc:
            self.assertEqual(str(exc), 'catalog_changed')
        self.assertTrue(publication)
        self.assertNotIn('/sbin/route', stale)
        self.assertNotIn('/sbin/ping', stale)

    def draft_measurement(self, amount):
        case = self.fixture(test_probes.MeasurementProgress)
        f = case.f
        f.activate()
        f.act('rotate')
        f.lab.now += 2 * DAY
        current = selection.identify(case.pool, f.lab.values)
        hosts = [r['hostname'] for r in case.pool if r['hostname'] not in current][:amount]
        self.assertEqual(len(hosts), amount)
        self.assertTrue(f.edit(retention=1, entry_hosts=hosts)['ok'])
        row = f.eng().row
        self.assertEqual((row['active']['retention'], row['draft']['retention']), (30, 1))
        choices = selection.candidates(case.pool, row['draft'], current, planned=True)
        self.assertEqual({r['hostname'] for r in choices}, set(hosts))
        f.act('audit')
        f.act('preview')
        before = f.store.read(f.key)
        keys = ('records', 'success', 'history')
        self.assertTrue(all(before[k] for k in keys))
        result = f.act('measure')
        self.assertEqual(len(result), min(amount, 24))
        self.assertEqual(len(case.network.sent()), min(amount, 24))
        self.assertTrue(set(result).issubset(hosts))
        f.restart()
        after = f.store.read(f.key)
        for key in keys:
            self.assertTrue(after.get(key) == before[key], key + ' im aktiven Profil verändert')

    def test_publisher_can_commit_while_route_or_ping_is_in_flight(self):
        for phase in ('/sbin/route', '/sbin/ping'):
            with self.subTest(publish_during=phase):
                self.publish_while_waiting(phase)

    def publish_while_waiting(self, phase):
        case = self.profile()
        f = case.f
        # A separate publisher replaces the real on-disk generation. The original
        # fixture's in-memory pool and version deliberately never change.
        cache = f.service.cache = catalog.Catalog(f.store.durable)

        def encoded(rows):
            return json.dumps(dict(version=catalog._version(rows), relays=rows, fetched=f.lab.now)).encode()

        catalog._atomic(cache.cache, encoded(case.pool))
        f.act('measure')
        old = [f.store.path(f.key, volatile).read_bytes() for volatile in (False, True)]
        batch = probes.sample(case.pool, 1)
        removed = {batch[0]['hostname'], batch[-1]['hostname']}
        new = [r for r in case.pool if r['hostname'] not in removed]
        launched = []

        def publish():
            script = """
import sys
import catalog
from storage import Store
store = Store(*sys.argv[1:])
with store.lock('publication'):
    catalog._atomic(catalog.Catalog(store.durable).cache, sys.stdin.buffer.read())
"""
            subprocess.run([sys.executable, '-B', '-c', script, f.store.durable, f.store.run],
                           input=encoded(new), cwd=Path(probes.__file__).parent, check=True, timeout=10)

        barrier = threading.Barrier(4, action=publish, timeout=10)
        # Exercise the production Popen path. Only child creation may hold the
        # publication lock. While communicate waits all four workers are in flight.
        class Child(nullcontext):
            returncode = 0

            def __init__(child, args, **kwargs):
                super().__init__()
                with self.assertRaisesRegex(ValueError, 'busy'), f.store.lock('publication'):
                    pass
                child.args = args
                launched.append((args[0], args[-1]))

            def communicate(child, timeout):
                if child.args[0] == phase:
                    barrier.wait()
                return case.network.command(child.args, timeout).encode(), None

            def kill(child):
                pass

        adapter = SimpleNamespace(Popen=Child, DEVNULL=subprocess.DEVNULL, PIPE=subprocess.PIPE,
                                  SubprocessError=subprocess.SubprocessError)
        with patch.object(case.network.probes, 'command', probes._command), patch.object(probes, 'subprocess', adapter):
            with self.assertRaisesRegex(ValueError, 'catalog_changed'):
                f.act('measure')
        expected = [(cmd, r['ipv4_addr_in']) for r in batch[:4] for cmd in ('/sbin/route', '/sbin/ping')
                    if cmd == '/sbin/route' or phase == '/sbin/ping']
        self.assertCountEqual(launched, expected)
        self.assertEqual([f.store.path(f.key, v).read_bytes() for v in (False, True)], old)
        fresh = probes.sample(new, 1)
        self.assertEqual(set(f.act('measure')), {r['hostname'] for r in fresh})
        self.assertEqual({cmd[-1] for cmd in case.network.sent()}, {r['ipv4_addr_in'] for r in fresh})

    def test_draft_smaller_pools_preserve_active_data(self):
        for size in (1, 23, 100):
            with self.subTest(size=size):
                self.draft_measurement(size)

    def test_F_draft_exactly_24_eligible_hosts_preserves_active_data(self):
        self.draft_measurement(24)

    def test_F_draft_exactly_25_eligible_hosts_preserves_active_data(self):
        self.draft_measurement(25)

    def test_I_no_reply_is_still_a_real_measurement(self):
        case = self.fixture(test_probes.MeasurementProgress)
        case.create_pool(24)
        case.network.failed.update(row['ipv4_addr_in'] for row in case.pool)
        seen = set()
        for visit in range(20):
            if visit % 3 == 0:
                case.f.restart()
            case.f.lab.now = (20770 + 7 * visit) * DAY
            result = case.f.act('measure')
            self.assertEqual(len(case.network.sent()), 24)
            self.assertEqual(len(result), 24)
            self.assertEqual({(r['sent'], r['received'], r['loss']) for r in result.values()},
                             {(3, 0, 100)})
            seen.update(result)
        self.assertEqual(len(seen), 240)
        self.assertFalse(case.f.lab.actions)

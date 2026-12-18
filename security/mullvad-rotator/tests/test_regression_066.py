"""End-to-end offline regression scenarios retained from the 0.6.6 review."""
import random
import unittest
from unittest.mock import patch

import test_engine
import test_guard_transaction
import test_protected_operations
import test_reassign
import test_rotation_retry
import test_schedule
import test_selection
import catalog
import test_probes
import selection


class Regression066(unittest.TestCase):
    def fixture(self, cls):
        case = cls()
        self.addCleanup(case.doCleanups)
        case.setUp()
        return case

    def recorded(self, result='leak'):
        t = self.fixture(test_protected_operations.ProtectedOperations)
        t.record('silent', 'A', result)
        t.lab.now += 3600
        t.record('review', 'admin', 'passed')
        self.assertFalse(t.status()['audit']['verified'])
        return t

    def assert_veto(self, t):
        t.lab.actions.clear()
        t.lab.exchanges.clear()
        ui = t.status()['audit']['verified']
        widget = t.dashboard()['can_rotate']
        job = t.job('rotate')
        self.assertEqual((ui, widget, job['status'], t.lab.actions, t.lab.exchanges, t.lab.values == t.before),
                         (False, False, 'error', [], [], True))

    def test_leak_retention_and_boot(self):
        t = self.recorded()
        days = t.service.row(t.key)['active']['retention']
        t.lab.now += days * 86400 - 3600 + 1
        # The fixture creates a private TemporaryDirectory, never /var/run.
        self.assertEqual(t.store.run.parent, t.store.durable.parent)
        self.assertEqual(t.store.run.name, 'run')
        self.assertEqual(t.store.durable.name, 'conf')
        for path in t.store.run.glob('*.json'):
            path.unlink()
        t.service.tick(boot=True)
        self.assert_veto(t)

    def test_leak_history_cap(self):
        t = self.recorded()
        for _ in range(198):
            t.lab.now += 60
            t.record('normal', 'A', 'passed')
        self.assertFalse(t.status()['audit']['verified'], 'before eviction')
        t.lab.now += 60
        t.record('normal', 'A', 'passed')
        self.assert_veto(t)

    def test_clear_and_admin_only_do_not_resolve_failed_client_test(self):
        t = self.recorded('failed')
        t.success('clear')
        t.lab.now += 60
        t.record('review', 'admin', 'passed')
        self.assert_veto(t)

    def test_correct_retest_allows_rotation(self):
        t = self.recorded()
        t.lab.now += 60
        t.record('silent', 'A', 'passed')
        t.record('review', 'admin', 'passed')
        self.assertTrue(t.status()['audit']['verified'])
        self.assertTrue(t.dashboard()['can_rotate'])
        self.assertTrue(t.success('rotate')['verified'])

    def guard_failure(self, failure):
        t = self.fixture(test_guard_transaction.GuardChanges)
        f = t.t
        t.row.update(active=t.row['draft'].copy(), paused=False)
        t.row['active']['notify_channels'] = ['native']
        if failure == 'second':
            f.act('record', record=dict(fingerprint='lab', family=4, result='leak',
                                        scenario='silent', device='A'))
        t.failure = failure
        args = dict(id=f.key, rev=t.row['rev'], enabled=False, plan=None)
        job = f.service.request('guard', args)['job']
        f.service.worker(job)
        self.assertEqual(f.service.job(job).get('error'),
                         'guard_restored' if failure == 'second' else 'guard_unconfirmed')
        return t, f

    def test_restored_guard_does_not_clear_aged_leak(self):
        t, f = self.guard_failure('second')
        self.assertTrue(t.confirmed())
        f.lab.now += 3600
        for family in (4, 6):
            f.act('record', record=dict(fingerprint='lab', family=family, result='passed',
                                        scenario='review', device='admin'))
        self.assertFalse(f.act('audit')['verified'])
        f.lab.now += t.row['active']['retention'] * 86400 - 3600 + 1
        t.restart()
        f.service.tick(boot=True)
        f.service.tick()
        self.assertFalse(f.act('audit')['verified'])

    def test_unconfirmed_guard_restores_native_warning(self):
        t, f = self.guard_failure('partial')
        bell = 'bell-' + f.key + '.json'
        self.assertTrue((f.store.run / bell).is_file())
        t.restart()
        self.assertFalse((f.store.run / bell).exists())
        f.service.tick(boot=True)
        f.service.tick()
        self.assertTrue(f.eng().guard_pending())
        self.assertFalse(f.act('audit')['verified'])
        self.assertTrue((f.store.run / bell).is_file())

    def test_prepared_reassignment_transient_device_loss(self):
        t = self.fixture(test_reassign.Reassignment)
        f = t.start()
        e = f.engine()
        with patch.object(e, 'install_peer', side_effect=test_engine.Crash), self.assertRaises(test_engine.Crash):
            e.run('reassign', t.args)
        f.lab.issues = ['wg_device_missing']
        with self.assertRaisesRegex(ValueError, 'wg_device_missing'):
            f.engine().recover()
        f.lab.issues = []
        f.service.resume_journal(f.key, t.args['rev'])
        self.assertFalse(e.store.read(e.journal))
        self.assertFalse(f.engine().state.get('critical'))
        self.assertEqual(f.lab.values, f.before)
        self.assertEqual(t.request()['status'], 'done')

    def check_reassignment_diagnosis(self, pq):
        t = self.fixture(test_reassign.Reassignment)
        f = t.start(quantum=pq)
        f.lab.fail = ['exit_mismatch']
        self.assertEqual(t.request()['status'], 'error')
        e = f.engine()
        self.assertEqual(e.state['good'], f.before)
        self.assertTrue(e.store.read(e.journal))
        state = f.service.index()['profiles'][0]['state']
        self.assertTrue(state.get('critical'))
        self.assertNotIn('external_change', state.get('issues', []))
        self.assertNotEqual(state.get('reassignment', {}).get('reason'), 'external_change')
        # Test the actual client gate separately using independent PF/WG fixtures.

    def test_own_journal_is_not_external_change(self):
        self.check_reassignment_diagnosis(False)

    def test_own_pq_journal_is_not_external_change(self):
        self.check_reassignment_diagnosis(True)

    def slots(self, late):
        t = self.fixture(test_schedule.Schedule)
        refresh_at, at = ('23:59', '23:59') if late else ('03:45', '04:00')
        t.lab.rows[t.f.key]['active'].update(at=at, refresh_at=refresh_at)
        attempts = []
        for day in range(7, 11):
            minutes = [(day, refresh_at), (day + 1, '00:00')] if late else [
                (day, refresh_at), (day, '03:46'), (day, at), (day, '04:01')]
            for date, clock in minutes:
                t.lab.now = test_schedule.epoch(f'2026-07-{date:02}T{clock}')
                t.service.tick()
                for action in ('refresh', 'scheduled'):
                    for job in t.jobs(action):
                        t.service.worker(job)
                        self.assertEqual(t.service.job(job)['status'], 'done')
                if date == day and clock == at:
                    attempts.append(len(t.lab.attempts))
        self.assertEqual(len(t.fetches), 4)
        self.assertEqual(attempts, [1, 2, 3, 4], 'switch before local midnight')
        self.assertEqual(len(t.lab.attempts), 4)

    def test_daily_last_minute(self):
        self.slots(True)

    def test_daily_separate_slots(self):
        self.slots(False)

    def check_retry(self, count):
        t = self.fixture(test_schedule.Schedule)
        for h in range(1, count + 1):
            t.lab.now = test_schedule.epoch(f'2026-07-07T0{h}:00')
            t.service.request('refresh', {})
            t.worker('refresh')
        t.lab.now = test_schedule.epoch('2026-07-07T03:45')
        t.failure = 'catalog_network'
        t.service.tick()
        t.worker('refresh', t.failure)
        when = t.service.index()['catalog'].get('retry_at')
        self.assertEqual(when, t.lab.now + 300)

    def test_no_manual_refresh(self):
        self.check_retry(0)

    def test_one_success_before_failure(self):
        self.check_retry(1)

    def test_two_successes_before_failure(self):
        self.check_retry(2)

    def test_mixed_exit_and_entry_faults(self):
        t = self.fixture(test_rotation_retry.RotationRetry)
        f = t.start(attempts=3)
        for relay in t.pool:
            relay['active'] = False
        t.pool.extend(catalog.parse([test_selection.row(12, provider='A'),
                                     test_selection.row(13, 'ch', provider='B')]))
        f.lab.version = 'initial'
        f.setup_review()
        self.assertTrue(f.act('activate')['verified'])
        old = f.lab.values.copy()
        f.lab.now += 86400
        f.lab.attempts.clear()
        for relay in t.pool:
            relay['active'] = True
        f.lab.version = 'follow'
        f.lab.measure = lambda p, inv, entries, now: {
            r['hostname']: dict(time=now, ms=10, sent=3, received=3, loss=0, jitter=0)
            for r in entries}
        f.service.kwargs['rng'] = random.Random(2)
        f.lab.fail = ['exit_mismatch', None, 'tunnel_unresponsive', None]
        self.assertTrue(f.act('scheduled')['verified'])
        self.assertEqual(len(f.lab.attempts), 5)
        self.assertEqual(f.lab.attempts[1::2], [old, old])
        first, second, third = [selection.identify(t.pool, v) for v in f.lab.attempts[::2]]
        self.assertNotEqual(first[1], second[1])
        self.assertNotEqual(second[0], third[0])
        self.assertNotEqual(first[1], third[1])

    def check_sample(self, countries, n, interval):
        # Pass dates to the job clock. sample() now takes a visit index.
        t = self.fixture(test_probes.MeasurementProgress)
        t.create_pool(countries)
        self.assertEqual(len(t.pool), countries * 10)
        names = set()
        for i in range(n):
            t.f.lab.now = (20770 + i * interval) * 86400
            if i % 3 == 0:
                t.f.restart()
                t.pool.reverse()
            seen = t.f.act('measure')
            self.assertEqual(len(seen), 24)
            self.assertEqual(len(t.network.sent()), 24)
            self.assertEqual({cmd[cmd.index('-c') + 1] for cmd in t.network.sent()}, {'3'})
            names.update(seen)
        self.assertEqual(names, {r['hostname'] for r in t.pool})
        self.assertEqual(len(names), countries * 10)
        self.assertFalse(t.f.lab.actions)

    def test_daily_measurements(self):
        self.check_sample(30, 30, 1)

    def test_weekly_measurements(self):
        self.check_sample(28, 52, 7)


if __name__ == '__main__':
    unittest.main()

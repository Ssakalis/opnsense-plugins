"""Loss of local acknowledgements must not limit the number of cause changes."""
from contextlib import contextmanager, nullcontext
import unittest
from unittest.mock import patch

import notifications as n
from storage import Store
import test_engine
import test_guard_transaction
import test_notifications


class CauseChain(unittest.TestCase):
    def setUp(self):
        self.f = test_notifications.NotificationFlow()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.e = e = self.f.eng
        e.guard_pending = lambda: False
        e.journal = 'journal-' + e.key
        self.key, self.bell = n._key(e), n._bell(e)
        self.start = self.f.now

    def restart(self):
        self.e.store = Store(self.f.path / 'conf', self.f.path / 'run')

    def warn(self, cause):
        self.e.live['watchdog'] = dict(status='degraded' if cause == 'slow' else 'failed', reason=cause)
        n.dispatch(self.e, 'watchdog')
        self.assertEqual(self.e.store.read(self.key)['problem'], cause)

    @contextmanager
    def unavailable(self, method, name, crash=None):
        call = getattr(self.e.store, method)

        def fault(key, *args, **kwargs):
            if key != name:
                return call(key, *args, **kwargs)
            if crash == 'after':
                call(key, *args, **kwargs)
            if crash:
                raise test_engine.Crash()
            raise PermissionError

        with patch.object(self.e.store, method, fault):
            yield

    def chain(self, announce, lose_ack):
        collect = self.f.native_collector()
        if not announce:
            self.f.p['notify_events'] = ['problem']
        self.warn('timeout')
        self.assertEqual(collect()['mullvadrotator']['statusCode'], 0)
        for i, cause in enumerate(('exit_mismatch', 'wan_down', 'slow')):
            self.f.now += 60
            with self.unavailable('read', self.bell):
                self.warn(cause)
            if i < 2:
                if i == 0 or lose_ack:
                    with self.unavailable('write', self.key):
                        n.reconcile(self.e)
                else:
                    n.reconcile(self.e)
                self.assertEqual(self.e.store.read(self.bell, True)['reason'], cause)
        self.assertEqual(self.e.store.read(self.bell, True)['reason'], 'wan_down')
        self.f.now += 60
        closed = self.f.now
        self.e.live['watchdog'] = dict(status='healthy')
        with self.unavailable('read', self.bell):
            n.dispatch(self.e, 'watchdog')
        self.assertEqual(collect()['mullvadrotator']['statusCode'], 0)
        first = n.status(self.e)
        for _ in range(3):
            self.restart()
            self.f.now += 60
            n.reconcile(self.e)
            status = collect()
            if announce:
                row = status['mullvadrotator']
                self.assertEqual((row['statusCode'], row['timestamp']), (1, closed))
                self.assertEqual(self.e.store.read(self.bell, True)['incident_seconds'], 240)
            else:
                self.assertFalse(status)
                self.assertFalse(self.e.store.read(self.bell, True))
            self.assertNotIn('local_recovery', self.e.store.read(self.key))
            self.assertNotIn('problem', self.e.store.read(self.key))
            self.assertFalse(n.dispatch(self.e, 'watchdog'))
            self.assertEqual(n.status(self.e), first)
            self.assertEqual(self.f.external.call_count, 4 + int(announce))

    def test_notice_after_confirmed_rebuild(self):
        self.chain(True, False)

    def test_silent_after_confirmed_rebuild(self):
        self.chain(False, False)

    def test_notice_after_two_unconfirmed_rebuilds(self):
        self.chain(True, True)

    def test_silent_after_two_unconfirmed_rebuilds(self):
        self.chain(False, True)

    def test_many_causes_and_independent_incidents_keep_bounded_state(self):
        self.warn('timeout')
        for i in range(96):
            # The clock repeats. Losing every acknowledgement must still
            # leave an identifiable warning, including across incidents.
            if i % 2 == 0:
                self.f.now += 1
            if i % 4 == 0:
                self.e.live['watchdog'] = dict(status='healthy')
                with self.unavailable('read', self.bell):
                    n.dispatch(self.e, 'watchdog')
            cause = ('slow', 'exit_mismatch', 'slow', 'timeout')[i % 4]
            with self.unavailable('read', self.bell):
                self.warn(cause)
            if i < 92:
                with self.unavailable('write', self.key):
                    n.reconcile(self.e)
                self.assertEqual(self.e.store.read(self.bell, True)['reason'], cause)
            self.assertLess(self.e.store.path(self.key, False).stat().st_size, 1024)
            self.restart()
        self.f.now += 60
        # The last readable bell is from the preceding independent incident.
        self.e.live['watchdog'] = dict(status='healthy')
        with self.unavailable('read', self.bell):
            n.dispatch(self.e, 'watchdog')
        n.reconcile(self.e)
        self.assertEqual(self.e.store.read(self.bell, True), self.f.external.call_args.args[1])
        self.assertEqual(self.f.external.call_count, 1 + 96 + 24 + 1)

    def test_abrupt_exit_before_and_after_each_profile_write(self):
        for stage in ('problem', 'rebuild', 'recovery', 'retry'):
            for timing in ('before', 'after'):
                with self.subTest(stage=stage, timing=timing):
                    n.clear(self.e)
                    self.f.external.reset_mock()
                    self.e.live['watchdog'] = dict(status='failed', reason='timeout')
                    if stage == 'rebuild':
                        with self.unavailable('write', self.bell):
                            self.warn('timeout')
                    if stage in ('recovery', 'retry'):
                        self.warn('timeout')
                        self.f.now += 60
                        self.e.live['watchdog'] = dict(status='healthy')
                        if stage == 'retry':
                            with self.unavailable('write', self.bell):
                                n.dispatch(self.e, 'watchdog')
                    with self.unavailable('write', self.bell, timing), self.assertRaises(test_engine.Crash):
                        if stage in ('rebuild', 'retry'):
                            n.reconcile(self.e)
                        else:
                            n.dispatch(self.e, 'watchdog')
                    self.restart()
                    for _ in range(2):
                        n.reconcile(self.e)
                        self.assertFalse(n.dispatch(self.e, 'watchdog'))
                    event = 'problem' if stage in ('problem', 'rebuild') else 'recovery'
                    self.assertEqual(self.e.store.read(self.bell, True)['event'], event)
                    self.assertEqual(self.f.external.call_count, dict(problem=0, rebuild=1, recovery=1, retry=2)[stage])

    def test_unrelated_warning_survives_even_the_initial_recovery_attempt(self):
        self.warn('timeout')
        store = self.e.store
        # A newer incident with the same profile, second and reason.
        original = store.read(self.key)
        n.clear(self.e)
        self.warn('timeout')
        newer = store.read(self.bell, True)
        store.write(self.key, original)
        self.e.live['watchdog'] = dict(status='healthy')
        n.dispatch(self.e, 'watchdog')
        n.reconcile(self.e)
        self.assertEqual(store.read(self.bell, True), newer)
        self.assertEqual(self.f.external.call_count, 3)

    def test_external_recovery_during_opt_out_cannot_leave_a_warning_on_reactivation(self):
        collect = self.f.native_collector()
        self.warn('timeout')
        self.f.p['notify_channels'] = ['ntfy']
        with self.unavailable('write', self.bell):
            n.dispatch(self.e, 'notifyapply')
            self.e.live['watchdog'] = dict(status='healthy')
            result = n.dispatch(self.e, 'watchdog')
        self.assertEqual(result['delivered'], ['ntfy'])
        self.assertEqual(collect()['mullvadrotator']['statusCode'], 0)
        self.f.p['notify_channels'] = ['native', 'ntfy']
        n.dispatch(self.e, 'notifyapply')
        for _ in range(3):
            self.restart()
            n.reconcile(self.e)
            self.assertFalse(collect())
            self.assertEqual(n.status(self.e), result)
            self.assertEqual(self.f.external.call_count, 2)

    def test_rebuild_preserves_secondary_notice_without_exporting_internal_fields(self):
        self.warn('timeout')
        before = self.e.store.read(self.bell, True)
        self.f.now += 60
        with self.unavailable('write', self.bell):
            self.warn('slow')
        n.dispatch(self.e, 'notify_test')
        notice = self.f.external.call_args.args[1]
        n.reconcile(self.e)
        current = self.e.store.read(self.bell, True)
        self.assertEqual(current.get('notice'), notice)
        self.assertEqual(current['reason'], 'slow')
        self.assertLess(self.e.store.path(self.bell, True).stat().st_size, 2048)
        self.assertEqual(self.f.external.call_count, 3)
        for call in self.f.external.call_args_list[:2]:
            self.assertEqual(set(call.args[1]), {'reason', 'event', 'profile', 'message', 'time'})
        self.assertEqual(before['profile'], self.e.key[:8])

    def test_allowed_manual_test_survives_cleanup_while_paused(self):
        collect = self.f.native_collector()
        self.warn('timeout')
        self.e.live['watchdog'] = dict(status='healthy')
        with self.unavailable('write', self.bell):
            n.dispatch(self.e, 'watchdog')
        self.e.row['paused'] = True
        self.f.now += 60
        result = n.dispatch(self.e, 'notify_test')
        for _ in range(3):
            n.reconcile(self.e)
            self.assertEqual(self.e.store.read(self.bell, True), self.f.external.call_args.args[1])
            self.assertEqual(collect()['mullvadrotator']['statusCode'], 1)
            self.assertEqual(n.status(self.e), result)
            self.assertEqual(self.f.external.call_count, 3)

    def test_deselecting_only_problems_does_not_cancel_a_selected_recovery(self):
        collect = self.f.native_collector()
        self.warn('timeout')
        self.f.now += 60
        self.e.live['watchdog'] = dict(status='healthy')
        with self.unavailable('write', self.bell):
            first = n.dispatch(self.e, 'watchdog')
        self.f.p['notify_events'] = ['recovery']
        n.dispatch(self.e, 'notifyapply')
        for _ in range(3):
            self.restart()
            n.reconcile(self.e)
            self.assertEqual(self.e.store.read(self.bell, True), self.f.external.call_args.args[1])
            self.assertEqual(collect()['mullvadrotator']['statusCode'], 1)
            self.assertEqual(n.status(self.e), first)
            self.assertEqual(self.f.external.call_count, 2)

    def test_successive_protection_transactions_during_one_storage_failure(self):
        self.successive_guards(False)

    def test_manual_test_between_successive_guard_closure_and_reconciliation(self):
        self.successive_guards(True)

    def first_unconfirmed_guard(self, timeout=False):
        case = test_guard_transaction.GuardChanges()
        case.setUp()
        self.addCleanup(case.doCleanups)
        case.enable_alerts()
        t = case.t
        # PHP evaluates the 24-hour notice lifetime against its wall clock.
        t.lab.now = self.f.now - 7 * 60
        self.e = e = t.eng()
        self.bell = n._bell(e)
        collect = test_notifications.native_collector(self, e)
        if timeout:
            n.dispatch(e, 'watchdog', 'timeout')
            self.assertEqual(t.store.read(self.bell, True)['reason'], 'timeout')
            t.lab.now += 60
        case.failure = 'partial'
        self.assertEqual(case.guard_worker(False)['error'], 'guard_unconfirmed')
        self.assertEqual(t.store.read(self.bell, True)['reason'], 'guard_unconfirmed')
        row = collect()['mullvadrotator']
        self.assertEqual((row['statusCode'], row['timestamp']), (0, t.lab.now))
        return case, collect

    def successive_guards(self, manual):
        case, collect = self.first_unconfirmed_guard()
        t, e = case.t, self.e
        original = e.store.read(self.bell, True)
        with self.unavailable('write', self.bell):
            for _ in range(3):
                t.lab.now += 60
                case.failure = None
                self.assertEqual(case.guard_worker(True)['status'], 'done')
                t.lab.now += 60
                case.failure = 'partial'
                self.assertEqual(case.guard_worker(False)['error'], 'guard_unconfirmed')
            t.lab.now += 60
            case.failure = None
            with self.unavailable('read', self.bell):
                self.assertEqual(case.guard_worker(True)['status'], 'done')
        self.assertEqual(e.store.read(self.bell, True), original)
        self.assertEqual(collect()['mullvadrotator']['statusCode'], 0)
        if manual:
            with t.store.lock(e.key):
                fresh = t.eng()
                t.service.run_profile(fresh, 'notifytest', dict(rev=fresh.row['rev']))
        calls = case.calls.copy()
        for _ in range(3):
            t.lab.now += 60
            t.service.tick()
            if manual:
                self.assertEqual(collect()['mullvadrotator']['statusCode'], 1)
                self.assertEqual(e.store.read(self.bell, True), self.f.external.call_args.args[1])
            else:
                self.assertFalse(collect())
            self.assertFalse(e.store.read(n._closed_guard(e)))
            self.assertNotIn('guard', e.store.read(n._key(e)))
            self.assertEqual(case.calls, calls)
            self.assertEqual(self.f.external.call_count, 4 + int(manual))

    def test_second_guard_with_durable_record(self):
        self.second_guard(False, False)

    def test_second_guard_rebuilt_with_durable_record(self):
        self.second_guard(False, True)

    def test_second_guard_without_durable_record(self):
        self.second_guard(True, False)

    def test_second_guard_rebuilt_without_durable_record(self):
        self.second_guard(True, True)

    def test_second_guard_first_dispatch_after_local_rebuild(self):
        self.second_guard(True, True, retry=True)

    def second_guard(self, lose_record, rebuild, retry=False):
        case, collect = self.first_unconfirmed_guard()
        t, e = case.t, self.e
        record = n._key(e)
        t.lab.now += 60
        case.failure = None
        with self.unavailable('write', self.bell):
            self.assertEqual(case.guard_worker(True)['status'], 'done')
        self.assertEqual(collect()['mullvadrotator']['statusCode'], 0)
        t.lab.now += 60
        case.failure = 'partial'
        with self.unavailable('write', record) if lose_record else nullcontext():
            self.assertEqual(case.guard_worker(False)['error'], 'guard_unconfirmed')
        if rebuild:
            t.service.tick()
            self.assertEqual(t.store.read(self.bell, True)['time'], t.lab.now)
            row = collect()['mullvadrotator']
            self.assertEqual((row['statusCode'], row['timestamp']), (0, t.lab.now))
        attempts = 1 if lose_record else 2
        self.assertEqual(self.f.external.call_count, attempts)
        if retry:
            # The local rebuild cannot consume the first external attempt.
            t.lab.now += 60
            self.assertEqual(case.guard_worker(True)['error'], 'guard_unconfirmed')
            attempts += 1
            self.assertEqual(self.f.external.call_count, attempts)
            sent = self.f.external.call_args.args[1]
            self.assertEqual((sent['reason'], sent['time']), ('guard_unconfirmed', t.lab.now))
            self.assertEqual(n.status(e), dict(event='problem', time=t.lab.now,
                                              delivered=['native', 'ntfy'], failed=[]))
        first = n.status(e)
        t.lab.now += 60
        case.failure = None
        self.assertEqual(case.guard_worker(True)['status'], 'done')
        calls = case.calls.copy()
        for _ in range(3):
            t.lab.now += 60
            t.service.tick()
            self.assertTrue(case.confirmed())
            self.assertFalse(t.eng().guard_pending())
            self.assertEqual(case.calls, calls)
            self.assertEqual(self.f.external.call_count, attempts)
            self.assertEqual(n.status(e), first)
            self.assertNotIn('guard', t.store.read(record))
            self.assertFalse(t.store.read(n._closed_guard(e)))
            self.assertFalse(collect())
            self.assertFalse(t.store.read(self.bell, True))

    def test_guard_then_healthy(self):
        self.guard_then_healthy(False, False)

    def test_guard_then_healthy_after_tick(self):
        self.guard_then_healthy(False, False, tick=True)

    def test_guard_then_healthy_with_failed_recovery(self):
        self.guard_then_healthy(False, True)

    def test_guard_then_healthy_with_failed_recovery_after_tick(self):
        self.guard_then_healthy(False, True, tick=True)

    def test_guard_then_healthy_with_failed_cleanup(self):
        self.guard_then_healthy(True, False)

    def test_guard_then_healthy_with_failed_cleanup_after_tick(self):
        self.guard_then_healthy(True, False, tick=True)

    def test_guard_then_healthy_with_both_writes_failed(self):
        self.guard_then_healthy(True, True)

    def test_guard_then_healthy_with_both_writes_failed_after_tick(self):
        self.guard_then_healthy(True, True, tick=True)

    def guard_then_healthy(self, block_cleanup, block_recovery, tick=False):
        case, collect = self.first_unconfirmed_guard(timeout=True)
        t = case.t
        start = t.lab.now - 60
        t.lab.now += 60
        case.failure = None
        with self.unavailable('write', self.bell) if block_cleanup else nullcontext():
            self.assertEqual(case.guard_worker(True)['status'], 'done')
            calls = case.calls.copy()
            if tick:
                t.lab.now += 30
                t.service.tick()
        self.assertEqual(self.f.external.call_count, 2)
        e = t.eng()
        t.lab.now += 60
        closed = t.lab.now
        e.live['watchdog'] = dict(status='healthy')
        with self.unavailable('write', self.bell) if block_recovery else nullcontext():
            first = n.dispatch(e, 'watchdog')
        self.assertEqual((first['event'], first['time']), ('recovery', closed))
        self.assertIn('ntfy', first['delivered'])
        self.assertEqual('native' in first['delivered'], t.store.read(self.bell, True).get('event') == 'recovery')
        self.assertEqual(first['failed'], [] if 'native' in first['delivered'] else ['native'])
        self.assertEqual(self.f.external.call_count, 3)
        sent = self.f.external.call_args.args[1]
        self.assertEqual((sent['event'], sent['time'], sent['incident_seconds']), ('recovery', closed, closed - start))
        for _ in range(3):
            t.lab.now += 60
            t.service.tick()
            self.assertTrue(case.confirmed())
            self.assertFalse(t.eng().guard_pending())
            self.assertEqual(case.calls, calls)
            self.assertEqual(self.f.external.call_count, 3)
            self.assertEqual(n.status(e), first)
            self.assertEqual(t.store.read(n._key(e)), dict(last=first))
            self.assertFalse(t.store.read(n._closed_guard(e)))
            status = collect()
            self.assertIn('mullvadrotator', status)
            row = status['mullvadrotator']
            self.assertEqual((row['statusCode'], row['timestamp']), (1, closed))
            self.assertEqual(t.store.read(self.bell, True), sent)

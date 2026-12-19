"""Local profile bell when a peer journal or guard takes precedence."""
from contextlib import nullcontext
import time
import unittest
from unittest.mock import patch

import notifications as n
import test_engine
import test_guard_transaction
import test_notifications
import test_reassign


class JournalNotices(unittest.TestCase):
    def setUp(self):
        self.sent = self.enterContext(patch.object(n, '_external', return_value=['ntfy']))
        # PHP expires notices relative to wall time. Start the entire model
        # at that clock so the profile's review and repair deadlines stay valid.
        original = test_engine.Lab.__init__

        def timed(lab):
            original(lab)
            lab.now = int(time.time()) - 600

        self.enterContext(patch.object(test_engine.Lab, '__init__', timed))

    def observe(self, eng):
        self.eng, self.store = eng, eng.store
        self.key, self.bell = n._key(eng), n._bell(eng)
        self.collect = test_notifications.native_collector(self, eng)
        n.dispatch(eng, 'watchdog', 'timeout')
        self.timeout = self.store.read(self.bell, True)
        self.assertEqual(self.timeout['reason'], 'timeout')
        self.assert_status(self.timeout)

    def assert_status(self, expected):
        self.assertEqual(self.store.read(self.bell, True), expected)
        result = self.collect()
        if expected:
            item = result['mullvadrotator']
            code = 0 if expected['event'] == 'problem' else 1
            self.assertEqual((item['statusCode'], item['timestamp']), (code, expected['time']))
        else:
            self.assertFalse(result)

    def start(self, announce=True):
        self.case = test_reassign.Reassignment()
        self.addCleanup(self.case.doCleanups)
        self.f = self.case.start(notify_channels=['native', 'ntfy'],
                                 notify_events=['problem', 'recovery'] if announce else ['problem'])
        self.observe(self.f.engine())

    def unavailable(self, failures):
        write = self.store.write

        def fail(name, data, volatile=False):
            if name == self.bell:
                failures.append(data and data['event'])
                raise PermissionError
            write(name, data, volatile)

        return patch.object(self.store, 'write', fail)

    def journal(self):
        self.f.lab.fail = ['exit_mismatch']
        self.assertEqual(self.case.request()['error'], 'reassign_failed')
        self.assertEqual(self.store.read(self.key)['problem'], 'reassign_failed')
        self.tx = self.f.engine().state['critical_tx']
        self.assertEqual(self.f.engine().read_journal()['next_rev'], self.tx)
        self.last = n.status(self.eng)
        self.assertNotIn('tx', self.sent.call_args.args[1])

    def resume(self):
        self.f.lab.now += 3601
        self.f.service.resume_journal(self.f.key, self.case.args['rev'])
        self.assertEqual(self.f.engine().state['closed']['tx'], self.tx)
        self.assertFalse(self.store.read(self.eng.journal))
        self.actions = self.f.lab.actions.copy()
        self.trace = self.f.gate.trace.copy()
        self.assertEqual(len(self.f.lab.attempts), 1)

    def steady(self, expected, sends, healthy=False, attempts=1):
        for _ in range(3):
            self.f.lab.now += 60
            self.f.service.tick()
            if healthy:
                fresh = self.f.engine()
                fresh.live['watchdog'] = dict(status='healthy')
                self.assertEqual(n.dispatch(fresh, 'watchdog'), {})
            self.assert_status(expected)
            self.assertEqual(self.sent.call_count, sends)
            self.assertEqual(n.status(self.eng), self.last)
            self.assertEqual((self.f.lab.actions, self.f.gate.trace), (self.actions, self.trace))
            self.assertEqual(len(self.f.lab.attempts), attempts)

    def fresh_while_unavailable(self, reason='', announce=True):
        self.start(announce)
        self.f.lab.now += 60
        self.journal()
        failures = []
        with self.unavailable(failures):
            self.resume()
            eng = self.f.engine()
            eng.live['watchdog'] = dict(status='healthy')
            outcome = n.dispatch(eng, 'watchdog', reason)
        if announce or reason:
            self.assertEqual(outcome, dict(event='problem' if reason else 'recovery',
                                           time=self.f.lab.now, delivered=['ntfy'], failed=['native']))
            self.last = outcome
        else:
            self.assertEqual(outcome, {})
        self.assertEqual(self.sent.call_count, 2 + int(announce or bool(reason)))
        self.f.service.tick()
        if reason:
            expected = self.store.read(self.bell, True)
            self.assertEqual((expected['reason'], expected['time']), (reason, self.f.lab.now))
        else:
            expected = self.sent.call_args.args[1] if announce else {}
            if announce:
                self.assertEqual(expected['incident_seconds'], 3661)
        self.assert_status(expected)
        self.steady(expected, self.sent.call_count, healthy=not reason)

    def test_journal_cleanup_cannot_suppress_new_external_recovery(self):
        self.fresh_while_unavailable()

    def test_journal_cleanup_cannot_suppress_new_external_problem(self):
        self.fresh_while_unavailable('exit_mismatch')

    def test_silent_recovery_during_deferred_journal_cleanup(self):
        self.fresh_while_unavailable(announce=False)

    def check_recovered(self, announce, fault):
        self.start(announce)
        self.f.lab.now += 60
        self.eng.live['watchdog'] = dict(status='healthy')
        failures = []
        with self.unavailable(failures) if fault else nullcontext():
            n.dispatch(self.eng, 'watchdog')
            self.assertNotIn('problem', self.store.read(self.key))
            expected = self.sent.call_args.args[1] if fault and announce else {}
            self.journal()
        self.assertEqual(failures, ['recovery' if announce else None, 'problem'] if fault else [])
        if fault:
            self.assert_status(self.timeout)
        else:
            warning = self.store.read(self.bell, True)
            self.assertEqual(warning['reason'], 'reassign_failed')
            self.assert_status(warning)
        self.resume()
        self.assert_status(expected)
        self.assertNotIn('problem', self.store.read(self.key))
        self.assertNotIn('local_recovery', self.store.read(self.key))
        self.steady(expected, 2 + int(announce), healthy=True)

    def test_journal_after_announced_recovery(self):
        self.check_recovered(True, False)

    def test_journal_after_silent_recovery(self):
        self.check_recovered(False, False)

    def test_journal_after_failed_recovery_update(self):
        self.check_recovered(True, True)

    def test_journal_after_failed_recovery_removal(self):
        self.check_recovered(False, True)

    def test_rebuilt_journal_replaces_pending_recovery_before_resume(self):
        self.start()
        self.f.lab.now += 60
        self.eng.live['watchdog'] = dict(status='healthy')
        failures = []
        with self.unavailable(failures):
            n.dispatch(self.eng, 'watchdog')
            self.journal()
            for _ in range(2):
                self.f.service.tick()
                self.assert_status(self.timeout)
        self.assertEqual(failures, ['recovery', 'problem', 'problem', 'problem'])
        self.f.service.tick()
        current = self.store.read(self.bell, True)
        self.assertEqual((current['reason'], current.get('tx')), ('reassign_failed', self.tx))
        self.assert_status(current)
        self.resume()
        self.steady({}, 3, healthy=True)

    def test_open_watchdog_survives_lost_bell_and_repeated_failed_restore(self):
        self.start()
        self.f.lab.now += 60
        self.journal()
        self.store.write(self.bell, None, True)
        self.f.service.tick(boot=True)
        warning = self.store.read(self.bell, True)
        self.assertEqual(warning['reason'], 'reassign_failed')
        self.assert_status(warning)
        failures = []
        with self.unavailable(failures):
            self.resume()
            for _ in range(2):
                self.f.service.tick()
                self.assert_status(warning)
        self.assertEqual(len(failures), 3)
        self.steady(self.timeout, 2)
        record = self.store.read(self.key)
        self.assertEqual((record['problem'], record['problem_at'], record['since']),
                         ('timeout', self.timeout['time'], self.timeout['time']))
        self.assertNotIn('journal', record)

    def test_same_second_warning_for_a_different_transaction_is_preserved(self):
        self.start()
        self.journal()
        newer = dict(self.store.read(self.bell, True), tx='a' * 32)
        self.assertNotEqual(newer['tx'], self.tx)
        self.store.write(self.bell, newer, True)
        self.resume()
        self.steady(newer, 2)

    def test_outage_spanning_two_independent_peer_journals(self):
        self.start()
        self.eng.live['watchdog'] = dict(status='healthy')
        n.dispatch(self.eng, 'watchdog')
        self.journal()
        first = self.tx
        failures = []
        with self.unavailable(failures):
            self.resume()
            # Retire another relay after the first transaction was closed.
            f = self.f
            current = f.engine().state['relay_binding']['names']
            self.case.relays[:] = [r for r in self.case.relays if r['hostname'] != current[0]]
            f.lab.version = 'b' * 64
            f.lab.now += 1800
            choices = [r['hostname'] for r in self.case.relays if r['hostname'] not in (*current, *f.pair)]
            self.case.args.update(entry=choices[0], exit=next(h for h in choices if h[:2] != choices[0][:2]),
                                  catalog=f.lab.version, rev=f.engine().row['rev'])
            self.journal()
            self.assertNotEqual(first, self.tx)
            f.lab.now += 3601
            f.service.resume_journal(f.key, self.case.args['rev'])
        self.assertEqual(self.f.engine().state['closed']['tx'], self.tx)
        remaining = self.store.read(self.bell, True)
        self.assertIn('tx', remaining)
        self.assertEqual(remaining['tx'], first)
        self.actions, self.trace = f.lab.actions.copy(), f.gate.trace.copy()
        self.steady({}, 4, healthy=True, attempts=2)

    def test_journal_close_ack_can_fail_after_deleting_warning(self):
        self.start()
        self.journal()
        write = self.store.write
        missed = []

        def lose_ack(name, data, volatile=False):
            if name == self.key and not data.get('journal'):
                missed.append(name)
                raise OSError
            write(name, data, volatile)

        with patch.object(self.store, 'write', lose_ack):
            self.resume()
        self.assertEqual(missed, [self.key])
        self.assertTrue(self.store.read(self.key)['journal'])
        self.steady(self.timeout, 2)
        self.assertNotIn('journal', self.store.read(self.key))

    def test_different_journal_cause_shares_the_same_transaction(self):
        self.start()
        self.journal()
        eng = self.f.engine()
        eng.state['critical'] = 'gate_states'
        n.reconcile(eng)
        self.assertEqual(self.store.read(self.bell, True)['reason'], 'gate_states')
        self.resume()
        self.steady(self.timeout, 2)

    def test_queued_recovery_after_console_close_is_not_fresh_health_evidence(self):
        self.start()
        self.journal()
        self.resume()
        self.assert_status(self.timeout)
        # A queued worker can find the journal already gone. Its no-op is
        # neither another completed switch nor a verified healthy watchdog.
        with self.store.lock(self.f.key):
            eng = self.f.engine()
            self.f.service.run_profile(eng, 'recover', dict(rev=eng.row['rev']))
        self.steady(self.timeout, 2)
        eng.live['watchdog'] = dict(status='healthy')
        self.assertEqual(n.dispatch(eng, 'watchdog')['event'], 'recovery')
        self.assertEqual(self.sent.call_count, 3)

    def replace_journal(self):
        self.f.lab.now += 3601
        args = (self.f.key, self.case.args['rev'])
        offer = self.f.service.inspect_journal(*args)
        other = self.f.engine().rank(self.case.relays, tuple(offer['failed']), True)[0]
        result = self.f.service.replace_journal(*args, offer['challenge'], offer['catalog'],
                                                dict(entry=other['entry'], exit=other['exit']), confirm=True)
        self.assertTrue(result['verified'])
        self.assertNotEqual(self.f.engine().state['closed']['tx'], self.tx)
        self.actions, self.trace = self.f.lab.actions.copy(), self.f.gate.trace.copy()

    def test_queued_recovery_after_explicit_journal_replacement_is_a_no_op(self):
        self.start()
        self.journal()
        self.replace_journal()
        self.assert_status(self.timeout)
        with self.store.lock(self.f.key):
            eng = self.f.engine()
            self.f.service.run_profile(eng, 'recover', dict(rev=eng.row['rev']))
        self.steady(self.timeout, 2, attempts=2)

    def interrupted_journal(self):
        self.f.lab.fail = ['exit_mismatch']
        with patch.object(n, 'dispatch', side_effect=test_engine.Crash):
            with self.assertRaises(test_engine.Crash):
                self.case.request()
        self.tx = self.f.engine().state['critical_tx']
        self.last = n.status(self.eng)

    def test_rebuilt_after_interruption_before_first_journal_dispatch(self):
        self.start()
        self.interrupted_journal()
        n.reconcile(self.f.engine())
        self.assertEqual(self.store.read(self.bell, True)['reason'], 'reassign_failed')
        self.resume()
        self.steady(self.timeout, 1)

    def check_console_close(self, *, replace, queued):
        for crash in (False, True):
            for rebuild in (False, True):
                with self.subTest(crash=crash, rebuild=rebuild):
                    self.sent.reset_mock()
                    self.start()
                    original = self.collect()
                    if crash:
                        self.interrupted_journal()
                    else:
                        self.journal()
                    if rebuild:
                        n.reconcile(self.f.engine())
                    if rebuild or not crash:
                        warning = self.store.read(self.bell, True)
                        self.assertEqual(warning['reason'], 'reassign_failed')
                        self.assert_status(warning)
                        self.assertNotEqual(self.collect(), original)
                    service = self.f.service
                    with patch.object(service, 'enqueue', wraps=service.enqueue) as jobs:
                        if replace:
                            self.replace_journal()
                        else:
                            self.resume()
                        self.assertFalse(self.store.read(self.eng.journal))
                        if queued:
                            with self.store.lock(self.f.key):
                                eng = self.f.engine()
                                service.run_profile(eng, 'recover', dict(rev=eng.row['rev']))
                        jobs.assert_not_called()
                        self.assertEqual(self.sent.call_count, 1 if crash else 2)
                        self.assertEqual(self.collect(), original)
                        self.steady(self.timeout, 1 if crash else 2, attempts=2 if replace else 1)
                        # The automatic watchdog and catalogue refresh remain enabled.
                        self.assertLessEqual({c.args[0] for c in jobs.call_args_list}, {'watchdog', 'refresh'})
                    self.assertEqual(self.collect(), original)
                    record = self.store.read(self.key)
                    self.assertEqual((record['problem'], record['problem_at']), ('timeout', self.timeout['time']))
                    self.assertNotIn('journal', record)

    def test_console_replacement_restores_watchdog_across_dispatch_interruptions(self):
        self.check_console_close(replace=True, queued=False)

    def test_queued_worker_after_replacement_preserves_interrupted_watchdog(self):
        self.check_console_close(replace=True, queued=True)

    def test_queued_worker_after_resume_preserves_interrupted_watchdog(self):
        self.check_console_close(replace=False, queued=True)

    def check_recovered_before_journal(self, *, replace):
        for crash in (False, True):
            for rebuild in (False, True):
                with self.subTest(crash=crash, rebuild=rebuild):
                    self.sent.reset_mock()
                    self.start()
                    self.f.lab.now += 60
                    self.eng.live['watchdog'] = dict(status='healthy')
                    failures = []
                    with self.unavailable(failures):
                        n.dispatch(self.eng, 'watchdog')
                    self.assertEqual(failures, ['recovery'])
                    recovered = self.sent.call_args.args[1]
                    self.assertEqual((recovered['time'], recovered['incident_seconds']), (self.f.lab.now, 60))
                    self.assert_status(self.timeout)
                    if crash:
                        self.interrupted_journal()
                    else:
                        self.journal()
                    if rebuild:
                        self.f.service.tick()
                    replaced = not crash or rebuild
                    if replaced:
                        warning = self.store.read(self.bell, True)
                        self.assertEqual((warning['reason'], warning['tx']), ('reassign_failed', self.tx))
                        self.assert_status(warning)
                    else:
                        self.assert_status(self.timeout)
                    if replace:
                        self.replace_journal()
                    else:
                        self.resume()
                    # The pending notice belongs only to the original timeout.
                    # Once replaced by the journal, it must never reappear.
                    expected = {} if replaced else recovered
                    self.assertEqual(self.sent.call_count, 2 if crash else 3)
                    self.assert_status(expected)
                    self.steady(expected, 2 if crash else 3, attempts=2 if replace else 1)
                    record = self.store.read(self.key)
                    for field in ('problem', 'journal', 'local_recovery'):
                        self.assertNotIn(field, record)

    def test_resume_only_finishes_recovery_if_timeout_was_still_visible(self):
        self.check_recovered_before_journal(replace=False)

    def test_replacement_only_finishes_recovery_if_timeout_was_still_visible(self):
        self.check_recovered_before_journal(replace=True)

    def test_unbound_old_journal_warning_is_not_evidence_of_a_completed_job(self):
        self.start()
        self.store.write(self.key, None)
        old = dict(self.timeout, reason='reassign_failed')
        self.store.write(self.bell, old, True)
        self.f.service.tick()
        self.assert_status(old)
        self.sent.assert_called_once()

    def test_confirmed_guard_finishes_only_its_own_and_pending_local_work(self):
        case = test_guard_transaction.GuardChanges()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.enable_alerts()
        self.observe(case.t.eng())
        self.eng.live['watchdog'] = dict(status='healthy')
        case.t.lab.now += 60
        failures = []
        with self.unavailable(failures):
            n.dispatch(self.eng, 'watchdog')
            recovered = self.sent.call_args.args[1]
            case.failure = 'partial'
            self.assertEqual(case.guard_worker(False)['error'], 'guard_unconfirmed')
        self.assertEqual(failures, ['recovery', 'problem'])
        self.assert_status(self.timeout)
        case.failure = None
        self.assertEqual(case.guard_worker(True)['status'], 'done')
        self.assert_status(recovered)
        calls = case.calls.copy()
        for _ in range(3):
            case.t.lab.now += 60
            case.t.service.tick()
            self.assert_status(recovered)
            self.assertEqual(case.calls, calls)
            self.assertEqual(self.sent.call_count, 3)

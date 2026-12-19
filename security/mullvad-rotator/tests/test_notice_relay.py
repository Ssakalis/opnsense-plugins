"""Only a confirmed retry for the observed peer may retire its relay warning."""
from contextlib import contextmanager
import copy
import unittest
from unittest.mock import patch
import uuid

import notifications as n
import ownership
import test_engine
import test_notice_journal
import test_notice_legacy


class RelayRetry(unittest.TestCase):
    def setUp(self):
        self.t = t = test_notice_legacy.GateRetry()
        self.addCleanup(t.doCleanups)
        t.setUp()
        t.start('reload')
        self.f = f = t.f
        self.store = t.store
        self.events = ['gate_unconfirmed']
        f.lab.now += 1800
        f.gate.failure = None

    def watch(self, *, tick=False, reason='relay_removed'):
        f = self.f
        if tick:
            f.service.tick()
            job = self.store.read('queue-' + f.key, True)['id']
            self.assertEqual(f.service.job(job)['action'], 'watchdog')
        else:
            job = f.service.enqueue('watchdog', dict(id=f.key, rev=f.engine().row['rev']))
        f.service.worker(job)
        result = f.service.job(job)
        if reason == 'timeout':
            self.assertEqual((result['status'], result['error']), ('error', reason))
        else:
            self.assertEqual((result['status'], result['result']['reason']), ('done', reason))
        self.events.append(reason)
        self.warning(reason, f.lab.now)

    def warning(self, reason, when):
        self.assertEqual(self.store.read(self.t.key)['problem'], reason)
        alert = self.store.read(self.t.bell, True)
        self.assertEqual((alert['reason'], alert['time']), (reason, when))
        row = self.t.collect()['mullvadrotator']
        self.assertEqual((row['statusCode'], row['timestamp']), (0, when))

    @contextmanager
    def unavailable(self, fault):
        operation = 'read' if fault == 'read' else 'write'
        call = getattr(self.store, operation)
        failed = []

        def once(key, *args, **kwargs):
            if key == self.t.key and not failed:
                failed.append(key)
                if fault == 'after_write':
                    call(key, *args, **kwargs)
                raise PermissionError
            return call(key, *args, **kwargs)

        with patch.object(self.store, operation, once):
            yield
        self.assertEqual(failed, [self.t.key])

    def retry(self, mode='pause'):
        f = self.f
        f.lab.now += 1801
        if mode == 'pause':
            f.act('pause')
            self.t.case.args['rev'] = f.engine().row['rev']
        if mode in ('read', 'write', 'after_write'):
            with self.unavailable(mode):
                result = self.t.case.request()
        else:
            result = self.t.case.request()
        self.assertEqual(result['status'], 'done')
        e = f.engine()
        self.assertEqual(e.state['closed']['tx'], e.state['commit'])
        self.assertEqual(e.state['good'], f.lab.values)
        self.assertNotEqual(f.before, f.lab.values)
        self.assertFalse(e.state.get('critical') or f.gate.pending() or self.store.read(e.journal))
        self.assertEqual(e.row['paused'], mode == 'pause')

    def reconcile(self, *, problem=None, recovery=None, keep=None):
        f, t = self.f, self.t
        actions, trace = f.lab.actions.copy(), f.gate.trace.copy()
        prior = n.status(f.engine())
        bell = self.store.read(t.bell, True)
        for delay in [60] * 3 + ([86401] if f.engine().row['paused'] else []):
            f.lab.now += delay
            f.service.tick()
            self.assertEqual((f.lab.actions, f.gate.trace), (actions, trace))
            self.assertEqual(n.status(f.engine()), prior)
            sent = [c.args[1] for c in t.sent.call_args_list]
            self.assertEqual([x.get('reason', x['event']) for x in sent], self.events)
            self.assertFalse(any({'stamp', 'generation', 'tx', 'peer'} & x.keys() for x in sent))
            if problem:
                self.warning(problem, bell['time'])
                self.assertEqual(self.store.read(t.bell, True), bell)
                continue
            self.assertNotIn('problem', self.store.read(t.key))
            self.assertNotIn('local_recovery', self.store.read(t.key))
            if recovery:
                self.assertEqual(self.store.read(t.bell, True), recovery)
                self.assertEqual(t.collect()['mullvadrotator']['statusCode'], 1)
            elif keep:
                self.assertEqual(self.store.read(t.bell, True), keep)
                self.assertEqual(t.collect()['mullvadrotator']['statusCode'], 0)
            else:
                self.assertFalse(t.collect())
                self.assertFalse(self.store.read(t.bell, True))

    def test_no_intervening_watchdog_while_paused(self):
        self.retry()
        self.reconcile()

    def test_no_intervening_watchdog_lost_read(self):
        self.retry('read')
        self.reconcile()

    def test_no_intervening_watchdog_lost_write(self):
        self.retry('write')
        self.reconcile()

    def test_intervening_watchdog_while_paused(self):
        self.watch()
        self.retry()
        self.reconcile()

    def test_paused_gate_failure_keeps_original_relay_identity(self):
        self.watch()
        f = self.f
        f.lab.now += 1801
        f.act('pause')
        self.t.case.args['rev'] = f.engine().row['rev']
        f.gate.failure = 'reload'
        warning = self.store.read(self.t.key)
        self.assertEqual(self.t.case.request()['error'], 'gate_unconfirmed')
        self.assertEqual(self.store.read(self.t.key), warning)
        self.assertNotEqual(f.engine().state['closed']['tx'], warning['abandoned_gate'])
        f.gate.failure = None
        f.lab.now += 1800
        self.assertEqual(self.t.case.request()['status'], 'done')
        self.assertTrue(f.engine().row['paused'])
        self.reconcile()

    def delayed_tick(self):
        for key in ('draft', 'active'):
            self.f.lab.rows[self.f.key][key]['retention'] = 1
        self.retry()
        self.f.lab.now += 86401
        self.assertFalse(self.f.engine().state['history'])
        self.reconcile()

    def test_delayed_first_tick_after_retention(self):
        self.watch()
        self.delayed_tick()

    def test_delayed_first_tick_without_watchdog_after_retention(self):
        self.delayed_tick()

    def test_changed_gate_transaction_does_not_authorize_silent_cleanup(self):
        self.watch()
        state = self.store.read(self.t.key)
        state['abandoned_gate'] = 'f' * 32
        self.store.write(self.t.key, state)
        self.retry()
        self.reconcile(problem='relay_removed')

    def test_relay_identity_change_while_paused(self):
        self.t.case.retired['ipv4_addr_in'] = '1.1.1.1'
        self.t.case.relays.append(self.t.case.retired)
        self.watch(reason='relay_identity_changed')
        self.retry()
        self.reconcile()

    def test_intervening_watchdog_lost_read(self):
        self.watch()
        self.retry('read')
        self.reconcile()

    def test_intervening_watchdog_lost_write(self):
        self.watch()
        self.retry('write')
        self.reconcile()

    def test_tick_queues_watchdog_then_volatile_storage_is_lost(self):
        self.watch(tick=True)
        self.retry()
        self.store.write(self.t.bell, None, True)
        self.store.write(self.f.key, None, True)
        self.f.service.tick(boot=True)
        self.reconcile()

    def test_lost_acknowledgement_does_not_send_recovery(self):
        self.watch()
        self.retry('after_write')
        # The recovery was committed before the write lost its acknowledgement.
        # Only the local bell can be finished, with the original duration.
        self.assertEqual(self.store.read(self.t.key)['local_recovery']['closed'], self.f.lab.now)
        self.reconcile(recovery=dict(event='recovery', time=self.f.lab.now, incident_seconds=3601,
                                     profile=self.f.key[:8],
                                     message='Connection verified again (3601 s since first alert)'))

    def test_ordinary_delivery_announces_recovery_once(self):
        self.watch()
        self.retry('normal')
        self.events.append('recovery')
        self.assertEqual(self.t.sent.call_args.args[1]['incident_seconds'], 3601)
        self.reconcile(recovery=self.t.sent.call_args.args[1])

    def test_second_gate_failure_is_not_a_recovery(self):
        self.watch()
        self.f.lab.now += 1801
        self.f.gate.failure = 'reload'
        self.assertEqual(self.t.case.request()['error'], 'gate_unconfirmed')
        self.assertEqual(self.f.lab.values, self.f.before)
        self.events.append('gate_unconfirmed')
        self.reconcile(problem='gate_unconfirmed')

    def test_duplicate_gate_failure_then_watchdog_and_verified_retry(self):
        self.f.lab.now += 1801
        self.f.gate.failure = 'reload'
        self.assertEqual(self.t.case.request()['error'], 'gate_unconfirmed')
        self.assertEqual(self.store.read(self.t.bell, True), self.t.original)
        self.t.sent.assert_called_once()
        self.f.gate.failure = None
        self.f.lab.now += 1800
        self.watch()
        self.retry()
        self.reconcile()

    def test_restart_after_commit_before_journal_unlink(self):
        self.watch()
        f = self.f
        journal = f.engine().journal
        write = self.store.write

        def interrupt(key, data, volatile=False):
            if key == journal and data is None:
                raise test_engine.Crash()
            write(key, data, volatile)

        with patch.object(self.store, 'write', interrupt), self.assertRaises(test_engine.Crash):
            self.retry()
        actions, trace = f.lab.actions.copy(), f.gate.trace.copy()
        self.store.write('queue-' + f.key, None, True)
        self.store.write(f.key, None, True)
        f.service.tick(boot=True)
        self.assertEqual(self.store.read(self.t.key)['problem'], 'relay_removed')
        job = self.store.read('queue-' + f.key, True)['id']
        self.assertEqual(f.service.job(job)['action'], 'recover')
        f.service.worker(job)
        self.assertEqual(f.service.job(job)['status'], 'done')
        self.assertFalse(self.store.read(journal))
        self.assertEqual((f.lab.actions, f.gate.trace), (actions, trace))
        self.reconcile()

    def held_retry(self):
        self.watch()
        self.f.lab.now += 1801
        self.f.lab.fail = ['exit_mismatch']
        self.assertEqual(self.t.case.request()['error'], 'reassign_failed')
        self.assertTrue(self.f.gate.pending())
        self.events.append('reassign_failed')

    def test_unresolved_journal_precedes_relay(self):
        self.held_retry()
        self.reconcile(problem='reassign_failed')
        self.f.lab.now += 3601
        self.f.service.resume_journal(self.f.key, self.t.case.args['rev'])
        self.reconcile()

    def replace_held(self):
        j = test_notice_journal.JournalNotices()
        j.f, j.case = self.f, self.t.case
        j.tx = self.f.engine().read_journal()['next_rev']
        intermediate = self.f.lab.values.copy()
        j.replace_journal()
        e = self.f.engine()
        self.assertEqual(e.state['closed']['tx'], e.state['commit'])
        self.assertEqual(e.state['good'], self.f.lab.values)
        self.assertNotIn(e.state['good'], (self.f.before, intermediate))
        self.assertFalse(e.state.get('critical') or self.f.gate.pending() or self.store.read(e.journal))

    def test_console_replacement_retires_original_relay_warning(self):
        self.held_retry()
        self.replace_held()
        self.reconcile()

    def test_second_console_replacement_still_retires_original_relay_warning(self):
        self.held_retry()
        self.f.lab.fail = ['exit_mismatch']
        with self.assertRaisesRegex(ValueError, 'reassign_failed'):
            self.replace_held()
        self.assertTrue(self.f.gate.pending())
        self.replace_held()
        self.reconcile()

    def test_resume_restored_console_attempt_retires_original_relay_warning(self):
        self.held_retry()
        f = self.f
        f.lab.fail = ['exit_mismatch']
        with self.assertRaisesRegex(ValueError, 'reassign_failed'):
            self.replace_held()
        child = f.engine().read_journal()
        native = f.service.native

        def interrupt(op, **args):
            if op == 'write':
                raise test_engine.Crash()
            return native(op, **args)

        with patch.object(f.service, 'native', interrupt), self.assertRaises(test_engine.Crash):
            self.replace_held()
        self.assertEqual(f.engine().read_journal()['phase'], 'prepared')
        args = (f.key, self.t.case.args['rev'])
        f.service.resume_journal(*args)
        self.assertEqual(f.engine().read_journal()['next_rev'], child['next_rev'])
        self.assertTrue(f.gate.pending())
        self.warning('reassign_failed', child['time'])
        f.lab.now += 3601
        f.service.resume_journal(*args)
        self.assertEqual(f.engine().state['commit'], child['next_rev'])
        self.assertFalse(f.gate.pending() or self.store.read(f.engine().journal))
        self.reconcile()

    def test_foreign_predecessor_cannot_authorize_console_cleanup(self):
        self.held_retry()
        e = self.f.engine()
        e.state['closed']['peer'] = 'e' * 64
        e.persist()
        self.replace_held()
        self.reconcile(problem='relay_removed')

    def test_unrelated_timeout_survives_silent_retry(self):
        self.watch()
        self.f.lab.now += 60
        self.t.case.relays.append(self.t.case.retired)
        self.f.lab.fail = ['timeout']
        self.watch(reason='timeout')
        self.t.case.relays.remove(self.t.case.retired)
        self.retry()
        self.reconcile(problem='timeout')

    def test_unknown_gate_transaction_preserves_warning(self):
        self.watch()
        state = self.store.read(self.t.key)
        state.pop('abandoned_gate')
        self.store.write(self.t.key, state)
        self.retry()
        self.reconcile(problem='relay_removed')

    def missing_evidence(self, field):
        # A real observation can still be announced when its optional
        # ownership evidence is unavailable to the notification handler.
        with self.store.lock(self.f.key):
            e = self.f.engine()
            result = e.run('watchdog', dict(id=e.key, rev=e.row['rev']))
            self.assertEqual(result['reason'], 'relay_removed')
            e.state.pop(field)
            n.dispatch(e, 'watchdog')
        self.events.append('relay_removed')
        self.warning('relay_removed', self.f.lab.now)
        self.retry()
        self.reconcile(problem='relay_removed')

    def test_missing_good_during_dispatch_preserves_warning(self):
        self.missing_evidence('good')

    def test_missing_binding_during_dispatch_preserves_warning(self):
        self.missing_evidence('relay_binding')

    def test_different_commit_for_same_peer_preserves_warning(self):
        self.watch()
        e = self.f.engine()
        e.state['commit'] = 'b' * 32
        e.state['relay_binding']['scope'] = ownership.scope(e.row, e.p, e.state['good'], e.state['commit'])
        e.persist()
        self.retry()
        self.reconcile(problem='relay_removed')

    def test_changed_target_after_success_preserves_warning(self):
        self.watch()
        self.retry()
        e = self.f.engine()
        e.state['good'] = self.f.before
        e.persist()
        self.reconcile(problem='relay_removed')

    def test_foreign_transaction_same_time_preserves_bell(self):
        self.watch()
        self.retry()
        other = dict(self.store.read(self.t.bell, True), tx='c' * 32)
        self.store.write(self.t.bell, other, True)
        self.reconcile(keep=other)

    def test_same_commit_and_peer_on_another_profile_do_not_own_the_warning(self):
        self.watch()
        self.retry()
        e = self.f.engine()
        other = str(uuid.uuid4())
        row = dict(copy.deepcopy(e.row), id=other)
        row['active']['id'] = row['draft']['id'] = other
        self.f.lab.rows[other] = row
        e.state['relay_binding']['scope'] = ownership.scope(row, row['active'], e.state['good'], e.state['commit'])
        self.store.write(other, e.state)
        warning = self.store.read(self.t.key)
        bell = dict(self.store.read(self.t.bell, True), profile=other[:8])
        self.store.write('notified-' + other, warning)
        self.store.write('bell-' + other, bell, True)
        for _ in range(3):
            self.f.lab.now += 60
            self.f.service.tick()
            self.assertFalse(self.store.read(self.t.bell, True))
            self.assertEqual(self.store.read('notified-' + other), warning)
            self.assertEqual(self.store.read('bell-' + other, True), bell)
            self.assertEqual(self.t.collect()['mullvadrotator']['statusCode'], 0)
        self.assertEqual(self.t.sent.call_count, 2)

    def test_same_cause_for_new_peer_before_first_tick(self):
        self.watch()
        self.retry('read')
        self.t.case.relays[:] = [r for r in self.t.case.relays if r['hostname'] != self.f.target['entry']]
        self.watch()
        self.assertEqual(self.store.read(self.t.key)['since'], self.f.lab.now)
        self.reconcile(problem='relay_removed')

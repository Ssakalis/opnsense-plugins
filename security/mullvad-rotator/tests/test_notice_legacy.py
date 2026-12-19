"""Verify terminal gate attempts and held pre-upgrade transactions through real workers."""
from contextlib import nullcontext
import itertools
import json
from pathlib import Path
import secrets
import unittest
from unittest.mock import patch
import uuid

import notifications as n
import test_engine as lab
import test_notice_journal
import test_notifications
import test_reassign


class GateRetry(unittest.TestCase):
    def setUp(self):
        self.sent = self.enterContext(patch.object(n, '_external', return_value=['ntfy']))
        self.case = test_reassign.Reassignment()
        self.addCleanup(self.case.doCleanups)

    def start(self, failure, announce=True):
        self.f = f = self.case.start(notify_channels=['native', 'ntfy'],
                                     notify_events=['problem', 'recovery'] if announce else ['problem'])
        e = f.engine()
        self.key, self.bell, self.store = n._key(e), n._bell(e), e.store
        self.collect = test_notifications.native_collector(self, e, e.now)
        if failure:
            f.gate.failure = failure
            self.assertEqual(self.case.request()['error'], 'gate_unconfirmed')
            self.assertEqual(f.gate.trace, ['arm', 'release'])
            self.assertFalse(f.lab.actions)
            self.assertEqual(f.lab.values, f.before)
            self.assertFalse(self.store.read(e.journal))
            self.assertFalse(f.gate.pending())
            self.assertFalse(f.engine().state.get('critical'))
            self.assertIn('tx', f.engine().state['closed'])
        else:
            n.dispatch(e, 'watchdog', 'timeout')
        self.original = self.store.read(self.bell, True)
        self.assertEqual(self.original['reason'], 'gate_unconfirmed' if failure else 'timeout')
        self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)
        self.sent.assert_called_once()
        self.assertEqual(set(self.sent.call_args.args[1]), {'time', 'event', 'message', 'reason', 'profile'})

    def retry(self, failure, announce, unavailable=False):
        self.start(failure, announce)
        f = self.f
        f.lab.now += 3601
        f.gate.failure = None
        closed = f.lab.now
        write = self.store.write
        failed = []

        def block(name, data, volatile=False):
            if name == self.bell:
                failed.append(name)
                raise PermissionError
            write(name, data, volatile)

        with patch.object(self.store, 'write', block) if unavailable else nullcontext():
            self.assertEqual(self.case.request()['status'], 'done')
        e = f.engine()
        self.assertNotEqual(f.before, f.lab.values)
        self.assertEqual(e.state['good'], f.lab.values)
        self.assertFalse(self.store.read(e.journal))
        self.assertEqual(f.gate.status(None), 'absent')
        self.assertFalse(e.state.get('critical'))
        self.assertNotIn('problem', self.store.read(self.key))
        first = n.status(e)
        if unavailable:
            self.assertEqual(failed, [self.bell])
            self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)
            self.assertEqual(self.store.read(self.bell, True), self.original)
        if announce:
            self.assertEqual(first, dict(event='recovery', time=closed,
                                         delivered=['ntfy'] if unavailable else ['native', 'ntfy'],
                                         failed=['native'] if unavailable else []))
        actions, trace = f.lab.actions.copy(), f.gate.trace.copy()
        for i in range(4):
            if i:
                f.lab.now += 60
                f.service.tick()
            elif unavailable:
                # A fresh worker has only the durable receipt and the retained bell.
                with self.store.lock(e.key):
                    n.reconcile(f.engine())
            self.assertEqual((f.lab.actions, f.gate.trace), (actions, trace))
            self.assertEqual(n.status(f.engine()), first)
            self.assertEqual([x.args[1]['event'] for x in self.sent.call_args_list],
                             ['problem', 'recovery'] if announce else ['problem'])
            self.assertNotIn('local_recovery', self.store.read(self.key))
            if announce:
                row = self.collect()['mullvadrotator']
                self.assertEqual((row['statusCode'], row['timestamp']), (1, closed))
                self.assertEqual(self.store.read(self.bell, True), self.sent.call_args.args[1])
                self.assertEqual(self.sent.call_args.args[1]['incident_seconds'], 3601)
            else:
                self.assertFalse(self.collect())
                self.assertFalse(self.store.read(self.bell, True))

    def test_timeout_then_verified(self):
        self.retry(None, True)

    def test_timeout_then_verified_silently(self):
        self.retry(None, False)

    def test_reload_aborted_then_verified(self):
        self.retry('reload', True)

    def test_reload_aborted_then_verified_silently(self):
        self.retry('reload', False)

    def test_states_aborted_then_verified(self):
        self.retry('states', True)

    def test_states_aborted_then_verified_silently(self):
        self.retry('states', False)

    def test_deferred_recovery_survives_worker_restart(self):
        self.retry('reload', True, unavailable=True)

    def test_deferred_removal_survives_worker_restart(self):
        self.retry('states', False, unavailable=True)

    def test_second_aborted_attempt_is_not_recovery(self):
        self.start('reload')
        f = self.f
        tx = f.engine().state['closed']['tx']
        f.lab.now += 3601
        # A new client connection has appeared since the original drain.
        f.gate.states.add('A/tcp')
        f.gate.failure = 'states'
        self.assertEqual(self.case.request()['error'], 'gate_unconfirmed')
        self.assertNotEqual(f.engine().state['closed']['tx'], tx)
        self.assertFalse(f.lab.actions)
        self.store.write(self.bell, None, True)
        f.service.tick(boot=True)
        self.assertEqual(self.store.read(self.bell, True), self.original)
        self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)
        self.sent.assert_called_once()

    def test_held_transaction_has_priority_after_aborted_attempt(self):
        self.start('states')
        f = self.f
        f.lab.now += 3601
        f.gate.failure = None
        f.lab.fail = ['exit_mismatch']
        self.assertEqual(self.case.request()['error'], 'reassign_failed')
        e = f.engine()
        self.assertEqual(f.gate.status(None), 'loaded')
        self.assertEqual(e.state['critical_tx'], e.read_journal()['next_rev'])
        actions = f.lab.actions.copy()
        for _ in range(3):
            f.service.tick()
            self.assertEqual(self.store.read(self.bell, True)['tx'], e.state['critical_tx'])
            self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)
            self.assertEqual(f.lab.actions, actions)
        self.assertEqual([x.args[1]['event'] for x in self.sent.call_args_list], ['problem', 'problem'])

    def test_unrelated_gate_at_same_second_survives_success(self):
        self.start('reload')
        self.f.lab.now += 3601
        self.f.gate.failure = None
        newer = dict(self.original, tx='b' * 32)
        self.store.write(self.bell, newer, True)
        self.assertEqual(self.case.request()['status'], 'done')
        for _ in range(3):
            self.f.service.tick()
            self.assertEqual(self.store.read(self.bell, True), newer)
            self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)
        self.assertEqual(self.sent.call_count, 2)

    def test_error_without_abandonment_receipt_does_not_authorize_cleanup(self):
        self.start('reload')
        f = self.f
        n.clear(f.engine())
        n.dispatch(f.engine(), 'reassign', 'gate_unconfirmed')
        unbound = self.store.read(self.bell, True)
        self.assertNotIn('stamp', unbound)
        self.assertNotIn('generation', unbound)
        f.lab.now += 3601
        f.gate.failure = None
        self.assertEqual(self.case.request()['status'], 'done')
        f.service.tick()
        self.assertEqual(self.store.read(self.bell, True), unbound)
        self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)

    def check_closed_retry(self, fault, following=None):
        self.start('reload')
        f = self.f
        f.lab.now += 3601
        f.gate.failure = None
        if fault in ('release', 'exit_mismatch'):
            if fault == 'release':
                f.gate.failure = fault
            else:
                f.lab.fail = [fault]
            self.assertEqual(self.case.request()['status'], 'error')
            self.assertTrue(f.engine().state['critical'])
            self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)
            f.lab.now += 3601
            f.gate.failure = None
            f.service.resume_journal(f.key, self.case.args['rev'])
            sends = 2
        elif fault == 'pause':
            f.act('pause')
            self.case.args['rev'] = f.engine().row['rev']
            self.assertEqual(self.case.request()['status'], 'done')
            self.assertTrue(f.engine().row['paused'])
            sends = 1
        else:
            original = getattr(self.store, fault)
            failed = []

            def unavailable(name, *args, **kwargs):
                if name == self.key and not failed:
                    failed.append(name)
                    raise PermissionError
                return original(name, *args, **kwargs)

            with patch.object(self.store, fault, unavailable):
                self.assertEqual(self.case.request()['status'], 'done')
            self.assertEqual(failed, [self.key])
            sends = 1
        e = f.engine()
        self.assertEqual(e.state['closed']['tx'], e.state['commit'])
        self.assertEqual(e.state['good'], f.lab.values)
        self.assertFalse(f.gate.pending() or self.store.read(e.journal) or e.state.get('critical'))
        actions, trace, last = f.lab.actions.copy(), f.gate.trace.copy(), n.status(e)
        if following == 'rotate':
            def rotate():
                job = f.service.request('rotate', dict(id=f.key, rev=f.engine().row['rev']))['job']
                f.service.worker(job)
                return f.service.job(job)

            f.lab.now += 10
            f.lab.issues = ['admin_disabled']
            self.assertEqual(rotate()['error'], 'admin_disabled')
            f.lab.issues = []
            f.lab.now += 10
            self.assertEqual(rotate()['status'], 'done')
            self.assertEqual(self.sent.call_count, sends + 2)
            self.assertEqual(self.sent.call_args.args[1]['incident_seconds'], 10)
            self.assertEqual(self.store.read(self.bell, True), self.sent.call_args.args[1])
            self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 1)
            return
        if following == 'timeout':
            f.lab.now += 60
            n.dispatch(e, 'watchdog', 'timeout')
            self.assertEqual(self.store.read(self.key)['since'], f.lab.now)
            self.assertEqual(self.collect()['mullvadrotator']['timestamp'], f.lab.now)
            f.lab.now += 60
            e = f.engine()
            e.live['watchdog'] = dict(status='healthy')
            n.dispatch(e, 'watchdog')
            self.assertEqual(self.sent.call_count, sends + 2)
            self.assertEqual(self.sent.call_args.args[1]['incident_seconds'], 60)
            self.assertEqual(self.store.read(self.bell, True), self.sent.call_args.args[1])
            self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 1)
            self.assertEqual((f.lab.actions, f.gate.trace), (actions, trace))
            return
        for _ in range(3):
            f.lab.now += 60
            f.service.tick()
            self.assertFalse(self.collect())
            self.assertFalse(self.store.read(self.bell, True))
            self.assertNotIn('problem', self.store.read(self.key))
            self.assertEqual((f.lab.actions, f.gate.trace), (actions, trace))
            self.assertEqual(n.status(e), last)
            self.assertEqual(self.sent.call_count, sends)

    def test_closed_retry_after_verified_gate_release(self):
        self.check_closed_retry('release')

    def test_closed_retry_after_verified_console_resume(self):
        self.check_closed_retry('exit_mismatch')

    def test_closed_retry_after_unreadable_attempt_marker(self):
        self.check_closed_retry('read')

    def test_closed_retry_after_unwritable_attempt_marker(self):
        self.check_closed_retry('write')

    def test_closed_retry_while_paused(self):
        self.check_closed_retry('pause')

    def test_timeout_before_first_reconcile_after_lost_marker(self):
        self.check_closed_retry('write', following='timeout')

    def test_rotation_before_first_reconcile_after_lost_marker(self):
        self.check_closed_retry('read', following='rotate')


class LegacyJournal(unittest.TestCase):
    def setUp(self):
        old = json.loads(Path(__file__).with_name('journal-0610.json').read_text())
        self.assertEqual(old['commit'], 'd1f4a558f04b28012a53b22a0825f54cf10e961e')
        self.assertIs(old['notified']['journal'], True)
        p = old['profile']
        self.enterContext(patch.dict(lab.PROFILE, p))
        self.enterContext(patch.multiple(lab, SERVER=p['server'], PEER=p['peer'], GATEWAY=p['gateway4']))
        self.j = j = test_notice_journal.JournalNotices()
        self.addCleanup(j.doCleanups)
        j.sent = self.enterContext(patch.object(n, '_external', return_value=['ntfy']))
        j.case = test_reassign.Reassignment()
        self.addCleanup(j.case.doCleanups)
        # Match the original deterministic adapter identities and revisions.
        ids, revs = itertools.count(uuid.UUID(old['id']).int), itertools.count(41)
        with patch.object(uuid, 'uuid4', lambda: uuid.UUID(int=next(ids), version=4)), \
                patch.object(secrets, 'token_hex', lambda size: format(next(revs), '032x')):
            j.f = j.case.start(notify_channels=['native', 'ntfy'])
            j.eng = j.f.engine()
            j.store, j.key, j.bell = j.eng.store, n._key(j.eng), n._bell(j.eng)
            j.journal()
        self.assertEqual(j.store.read(j.eng.journal), old['journal'])
        j.store.write(j.eng.journal, old['journal'])
        j.store.write(j.key, old['notified'])
        j.store.write(j.bell, old['bell'], True)
        j.collect = test_notifications.native_collector(self, j.eng, j.eng.now)
        j.last = old['notified']['last']
        j.assert_status(old['bell'])
        self.assertEqual(j.f.engine().read_journal()['next_rev'], j.tx)

    def finish(self, replace, expected=None):
        j = self.j
        if replace:
            j.replace_journal()
        else:
            j.resume()
        self.assertFalse(j.store.read(j.eng.journal))
        j.assert_status(expected or {})
        j.steady(expected or {}, 1, attempts=2 if replace else 1)
        self.assertNotIn('journal', j.store.read(j.key))
        self.assertNotIn('problem', j.store.read(j.key))

    def reboot(self):
        j = self.j
        j.store.write(j.bell, None, True)
        j.f.service.tick(boot=True)
        warning = j.store.read(j.bell, True)
        self.assertEqual((warning['tx'], warning['time']), (j.tx, j.last['time']))
        j.assert_status(warning)
        self.assertEqual(n.status(j.f.engine()), j.last)
        j.sent.assert_called_once()

    def test_resume_original(self):
        self.finish(False)

    def test_replace_original(self):
        self.finish(True)

    def test_resume_rebuilt(self):
        self.reboot()
        self.finish(False)

    def test_replace_rebuilt(self):
        self.reboot()
        self.finish(True)

    def test_second_boot_is_idempotent(self):
        j = self.j
        self.reboot()
        state, bell = j.store.read(j.key), j.store.read(j.bell, True)
        self.reboot()
        self.assertEqual(j.store.read(j.key), state)
        self.assertEqual(j.store.read(j.bell, True), bell)
        with patch.object(j.store, 'write', wraps=j.store.write) as writes:
            n.reconcile(j.f.engine())
            writes.assert_not_called()
        self.finish(True)

    def test_lost_migration_ack_before_publishing(self):
        j = self.j
        j.store.write(j.bell, None, True)
        write = j.store.write
        saved = []

        def lost(name, data, volatile=False):
            write(name, data, volatile)
            if name == j.key:
                saved.append(name)
                raise PermissionError

        with patch.object(j.store, 'write', lost):
            j.f.service.tick(boot=True)
        self.assertEqual(saved, [j.key])
        self.assertFalse(j.store.read(j.bell, True))
        self.reboot()
        self.finish(True)

    def test_unrelated_journal_stays_visible(self):
        j = self.j
        self.reboot()
        other = dict(j.store.read(j.bell, True), tx='b' * 32)
        j.store.write(j.bell, other, True)
        self.finish(True, other)

    def test_open_watchdog_survives_pending_legacy_cleanup(self):
        j = self.j
        self.reboot()
        failures = []
        with j.unavailable(failures):
            j.replace_journal()
            j.last = n.dispatch(j.f.engine(), 'watchdog', 'timeout')
        self.assertEqual(failures, [None, 'problem'])
        self.assertEqual(j.last['failed'], ['native'])
        j.f.service.tick()
        alert = j.store.read(j.bell, True)
        self.assertEqual((alert['reason'], alert['time']), ('timeout', j.last['time']))
        j.steady(alert, 2, attempts=2)

    def test_migration_must_not_overwrite_foreign_transaction(self):
        j = self.j
        other = dict(j.store.read(j.bell, True), tx='b' * 32)
        j.store.write(j.bell, other, True)
        j.f.service.tick()
        j.assert_status(other)
        self.finish(True, other)

    def failed_console_action(self, rebuild, replace):
        j = self.j
        if rebuild:
            self.reboot()
        j.f.lab.fail = ['exit_mismatch']
        cause = 'reassign_failed' if replace else 'commit_unverified'
        with self.assertRaisesRegex(ValueError, cause):
            if replace:
                j.replace_journal()
            else:
                j.resume()
        eng = j.f.engine()
        job = eng.read_journal()
        tx = job['next_rev']
        self.assertEqual(tx != j.tx, replace)
        self.assertEqual((eng.state['critical_tx'], eng.state['critical']), (tx, cause))
        actions, trace = j.f.lab.actions.copy(), j.f.gate.trace.copy()
        for boot in (True, False, True):
            if boot:
                j.store.write(j.bell, None, True)
            j.f.lab.now += 60
            j.f.service.tick(boot=boot)
            warning = j.store.read(j.bell, True)
            # Keep the existing public vocabulary. The operational reason
            # commit_unverified remains in the validated state above.
            expected = 'reassign_failed' if replace else 'manual_required'
            self.assertEqual((warning.get('tx'), warning.get('reason'), warning.get('time')),
                             (tx, expected, job['time']))
            j.assert_status(warning)
            self.assertEqual((j.f.lab.actions, j.f.gate.trace), (actions, trace))
            self.assertEqual(n.status(j.f.engine()), j.last)
            j.sent.assert_called_once()

    def test_failed_resume_before_migration(self):
        self.failed_console_action(False, False)

    def test_failed_resume_after_migration(self):
        self.failed_console_action(True, False)

    def test_failed_replacement_before_migration(self):
        self.failed_console_action(False, True)

    def test_failed_replacement_after_migration(self):
        self.failed_console_action(True, True)

    def check_replacement_chain(self, rebuild, timeout):
        j = self.j
        if rebuild:
            self.reboot()
        j.f.lab.fail = ['exit_mismatch']
        with self.assertRaisesRegex(ValueError, 'reassign_failed'):
            j.replace_journal()
        j.f.service.tick()
        first = j.store.read(j.bell, True)
        self.assertEqual(first['tx'], j.f.engine().state['critical_tx'])
        self.assertNotEqual(first['tx'], j.tx)
        j.assert_status(first)
        failures = []
        with j.unavailable(failures):
            if timeout:
                j.replace_journal()
                j.last = n.dispatch(j.f.engine(), 'watchdog', 'timeout')
                self.assertEqual(j.last['failed'], ['native'])
            else:
                j.f.lab.fail = ['exit_mismatch']
                with self.assertRaisesRegex(ValueError, 'reassign_failed'):
                    j.replace_journal()
                j.f.service.tick()
        self.assertIn('problem', failures)
        j.assert_status(first)
        j.actions, j.trace = j.f.lab.actions.copy(), j.f.gate.trace.copy()
        j.f.lab.now += 60
        j.f.service.tick()
        current = j.store.read(j.bell, True)
        if timeout:
            self.assertEqual((current['reason'], current['time']), ('timeout', j.last['time']))
            self.assertNotIn('tx', current)
        else:
            job = j.f.engine().read_journal()
            self.assertNotEqual(job['next_rev'], first['tx'])
            self.assertEqual((current['tx'], current['time']), (job['next_rev'], job['time']))
        j.steady(current, 2 if timeout else 1, attempts=3)

    def test_second_failed_replacement_after_lost_write(self):
        self.check_replacement_chain(False, False)

    def test_second_failed_replacement_after_migration_and_lost_write(self):
        self.check_replacement_chain(True, False)

    def test_timeout_after_failed_then_successful_replacement(self):
        self.check_replacement_chain(False, True)

    def test_timeout_after_migration_and_two_replacements(self):
        self.check_replacement_chain(True, True)

    def independent_journal(self, marker):
        j, f = self.j, self.j.f
        first = j.tx
        failures = []
        write = j.store.write

        def partial(name, data, volatile=False):
            if name == j.bell or (marker and name == j.key and not failures):
                failures.append(name)
                raise PermissionError
            write(name, data, volatile)

        with patch.object(j.store, 'write', partial):
            j.resume()
            current = f.engine().state['relay_binding']['names']
            j.case.relays[:] = [r for r in j.case.relays if r['hostname'] != current[0]]
            f.lab.version = 'b' * 64
            f.lab.now += 1800
            choices = [r['hostname'] for r in j.case.relays if r['hostname'] not in (*current, *f.pair)]
            j.case.args.update(entry=choices[0], exit=next(h for h in choices if h[:2] != choices[0][:2]),
                               catalog=f.lab.version, rev=f.engine().row['rev'])
            j.journal()
            self.assertNotEqual(first, j.tx)
            self.assertEqual(j.sent.call_count, 2)
            self.assertEqual(j.last['time'], f.lab.now)
            self.assertEqual(j.last['failed'], ['native'])
            f.lab.now += 3601
            f.service.resume_journal(f.key, j.case.args['rev'])
        self.assertNotIn('tx', j.store.read(j.bell, True))
        j.actions, j.trace = f.lab.actions.copy(), f.gate.trace.copy()
        j.steady({}, 2, healthy=True, attempts=2)

    def test_independent_journal_during_legacy_cleanup(self):
        self.independent_journal(False)

    def test_independent_journal_after_failed_marker_write(self):
        self.independent_journal(True)

    def test_conflicting_transaction_cannot_authorize_rebuild(self):
        j = self.j
        j.store.write(j.bell, None, True)
        e = j.f.engine()
        e.state['critical_tx'] = 'b' * 32
        with j.store.lock(j.f.key):
            n.reconcile(e)
        self.assertFalse(j.store.read(j.bell, True))
        self.assertIs(j.store.read(j.key)['journal'], True)
        self.assertEqual(n.status(e), j.last)
        j.sent.assert_called_once()

"""An active relay can be diagnosed and replaced before the next watchdog tick."""
from contextlib import nullcontext
import unittest
from unittest.mock import patch

import notifications as n
import test_notifications
import test_reassign


class ActiveRelay(unittest.TestCase):
    def start(self, *, changed=False, scheduled=False, removed=True):
        self.case = test_reassign.Reassignment()
        self.addCleanup(self.case.doCleanups)
        self.sent = self.enterContext(patch.object(n, '_external', return_value=['ntfy']))
        self.f = f = self.case.start(remove=removed, schedule=scheduled, refresh_at='23:59',
                                     notify_channels=['native', 'ntfy'], notify_events=['problem', 'recovery'])
        e = f.engine()
        self.collect = test_notifications.native_collector(self, e, e.now)
        self.store, self.key, self.bell = e.store, n._key(e), n._bell(e)
        self.source = e.state['commit']
        self.peer = n.relay_identity(e, e.state['closed'])
        with self.store.lock(f.key):
            n.dispatch(e, 'activate')
        self.assertEqual(self.store.read(self.key)['commit'], self.source)
        self.sent.assert_not_called()
        if changed:
            self.case.retired['ipv4_addr_in'] = '1.1.1.1'
            self.case.relays.append(self.case.retired)
        return f

    def run_job(self, action):
        f = self.f
        if action in ('scheduled', 'watchdog'):
            f.service.tick()
            job = self.store.read('queue-' + f.key, True)['id']
        else:
            args = dict(id=f.key, rev=f.engine().row['rev'])
            if action == 'manual':
                args.update(f.target)
            job = f.service.request(action, args)['job']
        self.assertEqual(f.service.job(job)['action'], action)
        f.service.worker(job)
        return f.service.job(job)

    def diagnose(self, action='rotate', changed=False, watch=False):
        scheduled = action == 'scheduled'
        f = self.start(changed=changed, scheduled=scheduled)
        reason = 'relay_identity_changed' if changed else 'relay_removed'
        f.lab.now += 86400 if scheduled else 60
        result = self.run_job(action)
        self.assertEqual((result['status'], result['error']), ('error', reason))
        self.assertEqual(self.store.read(self.bell, True)['reason'], reason)
        self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)
        offer = f.service.index()['profiles'][0]['state']['reassignment']
        self.assertTrue(offer['allowed'])
        self.assertEqual((offer['reason'], tuple(offer['previous'])), (reason, f.pair))
        self.assertEqual(f.lab.values, f.before)
        self.assertFalse(f.lab.actions or f.gate.pending())
        self.sent.assert_called_once()
        self.assertEqual(self.sent.call_args.args[1]['reason'], reason)
        if watch:
            f.lab.now += 60 if scheduled else 1800
            self.assertEqual(self.run_job('watchdog')['result']['reason'], reason)
        return f

    def pause(self):
        self.f.lab.now += 10
        self.assertEqual(self.run_job('pause')['status'], 'done')
        self.case.args['rev'] = self.f.engine().row['rev']

    def replace(self):
        f = self.f
        self.pause()
        self.assertEqual(self.case.request()['status'], 'done')
        e = f.engine()
        self.assertTrue(e.row['paused'])
        self.assertNotEqual(e.state['commit'], self.source)
        self.assertEqual(e.state['closed']['tx'], e.state['commit'])
        self.assertNotEqual(f.before, f.lab.values)
        self.assertEqual(e.state['good'], f.lab.values)
        self.assertFalse(e.state.get('critical') or f.gate.pending() or self.store.read(e.journal))
        return e

    def reconcile(self, *, keep=False, sends=1):
        f = self.f
        actions, trace = f.lab.actions.copy(), f.gate.trace.copy()
        bell = self.store.read(self.bell, True)
        for delay in (60, 60, 60, 86401):
            f.lab.now += delay
            f.service.tick()
            self.assertEqual((f.lab.actions, f.gate.trace), (actions, trace))
            self.assertEqual(self.sent.call_count, sends)
            self.assertTrue(f.engine().row['paused'])
        if keep:
            self.assertEqual(self.store.read(self.bell, True), bell)
            self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)
        else:
            self.assertFalse(self.collect())
            self.assertFalse(self.store.read(self.bell, True))
            self.assertNotIn('problem', self.store.read(self.key))

    def exercise(self, action, *, changed=False, watch=False):
        self.diagnose(action, changed, watch)
        e = self.replace()
        receipt = e.state['closed']
        self.assertEqual(receipt['replaced']['source'], self.peer)
        self.assertEqual(receipt['replaced']['commit'], self.source)
        self.assertEqual(receipt['replaced']['target'], n.relay_identity(e, receipt))
        self.reconcile()

    def test_control_rotate_removed(self): self.exercise('rotate', watch=True)
    def test_control_rotate_changed(self): self.exercise('rotate', changed=True, watch=True)
    def test_control_restore(self): self.exercise('restore', watch=True)
    def test_control_manual(self): self.exercise('manual', watch=True)
    def test_control_scheduled_removed(self): self.exercise('scheduled', watch=True)
    def test_control_scheduled_changed(self): self.exercise('scheduled', changed=True, watch=True)
    def test_fault_rotate_removed(self): self.exercise('rotate')
    def test_fault_rotate_changed(self): self.exercise('rotate', changed=True)
    def test_fault_restore(self): self.exercise('restore')
    def test_fault_manual(self): self.exercise('manual')
    def test_fault_scheduled_removed(self): self.exercise('scheduled')
    def test_fault_scheduled_changed(self): self.exercise('scheduled', changed=True)

    def test_invalid_manual_target(self):
        f = self.start(removed=False)
        f.target['entry'] = 'missing-server'
        self.assertEqual(self.run_job('manual')['error'], 'unknown_pair')
        self.assertNotIn('relay_warning', self.store.read(self.key))
        self.assertFalse(f.lab.actions)
        self.assertEqual(f.lab.values, f.before)
        self.assertNotIn('reassignment', f.service.index()['profiles'][0]['state'])

    def test_target_error_with_same_code_does_not_authorize_cleanup(self):
        f = self.start(removed=False)
        with patch('engine.manual_target', side_effect=ValueError('relay_removed')):
            self.assertEqual(self.run_job('manual')['error'], 'relay_removed')
        self.assertNotIn('relay_warning', self.store.read(self.key))
        self.assertFalse(f.lab.actions)
        self.case.relays.remove(self.case.retired)
        self.replace()
        self.reconcile(keep=True)

    def test_timeout_after_active_error(self):
        f = self.diagnose()
        self.case.relays.append(self.case.retired)
        f.lab.fail = ['timeout']
        f.lab.now += 1800
        self.assertEqual(self.run_job('watchdog')['error'], 'timeout')
        self.assertEqual(self.store.read(self.bell, True)['reason'], 'timeout')
        self.case.relays.remove(self.case.retired)
        self.replace()
        self.reconcile(keep=True, sends=2)

    def test_aborted_replacement(self):
        f = self.diagnose()
        self.pause()
        f.gate.failure = 'reload'
        self.assertEqual(self.case.request()['error'], 'gate_unconfirmed')
        self.assertEqual(f.lab.values, f.before)
        self.assertFalse(f.lab.actions or f.gate.pending())
        self.reconcile(keep=True)

    def test_foreign_peer(self):
        self.diagnose()
        e = self.replace()
        e.state['closed']['replaced']['source'] = 'a' * 64
        e.persist()
        self.reconcile(keep=True)

    def test_missing_proof(self):
        self.diagnose()
        e = self.replace()
        e.state['closed'].pop('replaced')
        e.persist()
        self.reconcile(keep=True)

    def abort_gate(self):
        self.f.gate.failure = 'reload'
        self.assertEqual(self.case.request()['error'], 'gate_unconfirmed')
        self.f.gate.failure = None
        self.f.lab.now += 3601

    def test_operator_after_aborted_gate(self):
        f = self.start()
        self.abort_gate()
        self.assertEqual(self.run_job('rotate')['error'], 'relay_removed')
        self.assertEqual(self.store.read(self.key)['abandoned_gate'], f.engine().state['closed']['tx'])
        self.replace()
        self.reconcile(sends=2)

    def test_gate_without_matching_transaction(self):
        self.start()
        self.abort_gate()
        state = self.store.read(self.key)
        state['abandoned_gate'] = 'f' * 32
        self.store.write(self.key, state)
        self.assertEqual(self.run_job('rotate')['error'], 'relay_removed')
        self.assertNotIn('relay_warning', self.store.read(self.key))
        self.replace()
        self.reconcile(keep=True, sends=2)

    def test_peer_changes_between_diagnosis_and_notification(self):
        self.start()
        dispatch = n.dispatch

        def other_peer(eng, action, **kwargs):
            eng.state['relay_binding']['names'][0] = 'other-relay'
            return dispatch(eng, action, **kwargs)

        with patch.object(n, 'dispatch', other_peer):
            self.assertEqual(self.run_job('rotate')['error'], 'relay_removed')
        self.assertNotIn('relay_warning', self.store.read(self.key))
        self.replace()
        self.reconcile(keep=True)

    def test_existing_binding_is_not_rewritten_for_target_error(self):
        f = self.diagnose()
        warning = self.store.read(self.key)
        self.case.relays.append(self.case.retired)
        f.lab.now += 60
        with patch('engine.manual_target', side_effect=ValueError('relay_removed')):
            self.assertEqual(self.run_job('manual')['error'], 'relay_removed')
        self.assertEqual(self.store.read(self.key), warning)
        self.case.relays.remove(self.case.retired)
        self.replace()
        self.reconcile()

    def subsequent_failure(self, *, gate=False, first_relay=True, lose_bell=False, foreign=False):
        f = self.start()
        if gate:
            self.abort_gate()
        if first_relay:
            self.assertEqual(self.run_job('rotate')['error'], 'relay_removed')
        f.lab.now += 10
        with patch.object(n, '_notification_state', side_effect=PermissionError):
            self.assertEqual(self.case.request()['status'], 'done')
        self.assertIn('problem', self.store.read(self.key))
        self.case.relays[:] = [r for r in self.case.relays if r['hostname'] != f.target['entry']]
        f.lab.now += 3601
        # The new active peer disappears before the previous warning can be reconciled.
        with patch.object(n, '_notice', side_effect=PermissionError) if lose_bell else nullcontext():
            self.assertEqual(self.run_job('rotate')['error'], 'relay_removed')
        self.assertEqual(self.store.read(self.key)['problem_at'], f.lab.now)
        if foreign:
            alarm = self.store.read(self.bell, True)
            self.assertEqual(alarm['reason'], 'gate_unconfirmed')
            self.store.write(self.bell, dict(alarm, stamp='b' * 64), True)
        self.case.args['entry'] = next(r['hostname'] for r in self.case.relays
                                       if r['hostname'] not in f.pair and not r['errors']
                                       and r['hostname'][:2] != f.target['exit'][:2])
        self.replace()
        self.reconcile(keep=foreign, sends=1 + int(gate) + int(first_relay))

    def test_second_diagnosis_before_reconciliation(self):
        self.subsequent_failure()

    def test_second_diagnosis_after_aborted_gate(self):
        self.subsequent_failure(gate=True)

    def test_second_diagnosis_without_prior_relay(self):
        self.subsequent_failure(gate=True, first_relay=False)

    def test_second_diagnosis_failed_bell_after_aborted_gate(self):
        self.subsequent_failure(gate=True, first_relay=False, lose_bell=True)

    def test_second_diagnosis_protects_foreign_gate_warning(self):
        self.subsequent_failure(gate=True, first_relay=False, lose_bell=True, foreign=True)

"""Offline initial relay replacement after a cron diagnosis, without a prior gate failure."""
from contextlib import nullcontext
import unittest
from unittest.mock import patch

import notifications as n
import selection
import test_notifications
import test_reassign


class FirstReplacement(unittest.TestCase):
    def diagnose(self, reason, *, activate=True, preceding=None, prior_rotation=None):
        case = test_reassign.Reassignment()
        self.addCleanup(case.doCleanups)
        sent = self.enterContext(patch.object(n, '_external', return_value=['ntfy']))
        options = dict(remove=False, multihop=False) if prior_rotation else {}
        f = case.start(notify_channels=['native', 'ntfy'], notify_events=['problem', 'recovery'], **options)
        e = f.engine()
        collect = test_notifications.native_collector(self, e, e.now)
        store, key, bell = e.store, n._key(e), n._bell(e)
        source = e.state['commit']
        # The fixture activates through Engine.run; complete its normal notification step.
        if activate:
            with store.lock(f.key):
                n.dispatch(e, 'activate')
            self.assertEqual(store.read(key)['commit'], source)
        sent.assert_not_called()
        if prior_rotation:
            f.lab.entry_online = f.lab.route = lambda *args: True
            read = store.read

            def unavailable(name, *args, **kwargs):
                if name == key:
                    raise PermissionError
                return read(name, *args, **kwargs)

            with patch.object(store, 'read', unavailable) if prior_rotation == 'missed' else nullcontext():
                f.lab.now += 60
                job = f.service.request('rotate', dict(id=f.key, rev=e.row['rev']))['job']
                f.service.worker(job)
                self.assertEqual(f.service.job(job)['status'], 'done')
            source = f.engine().state['commit']
            self.assertEqual(read(key)['commit'] != source, prior_rotation == 'missed')
            peer = selection.identify(case.relays, f.lab.values)
            self.assertNotEqual(peer, f.pair)
            case.relays[:] = [r for r in case.relays if r['hostname'] != peer[0]]
            case.args['entry'] = next(r['hostname'] for r in case.relays
                                      if r['hostname'] not in f.pair and not r['errors'])
            sent.assert_not_called()
        before = f.lab.actions.copy()
        if not prior_rotation:
            self.assertFalse(before)
        if reason == 'relay_identity_changed':
            case.retired['ipv4_addr_in'] = '1.1.1.1'
            case.relays.append(case.retired)
        if preceding == 'timeout':
            case.relays.append(case.retired)
            f.lab.fail = ['timeout']
            f.lab.now += 1800
            f.service.tick()
            job = store.read('queue-' + f.key, True)['id']
            self.assertEqual(f.service.job(job)['action'], 'watchdog')
            f.service.worker(job)
            self.assertEqual(f.service.job(job)['error'], 'timeout')
            self.assertEqual(store.read(bell, True)['reason'], 'timeout')
            case.relays.remove(case.retired)
        elif preceding:
            f.lab.now += 60
            job = f.service.request(preceding, dict(id=f.key, rev=e.row['rev']))['job']
            f.service.worker(job)
            self.assertEqual(f.service.job(job)['error'], reason)
            self.assertEqual(store.read(bell, True)['reason'], reason)
            sent.assert_called_once()
        f.lab.now += 1800
        f.service.tick()
        job = store.read('queue-' + f.key, True)['id']
        self.assertEqual(f.service.job(job)['action'], 'watchdog')
        f.service.worker(job)
        result = f.service.job(job)
        self.assertEqual((result['status'], result['result']['reason']), ('done', reason))
        self.assertEqual(store.read(bell, True)['reason'], reason)
        self.assertEqual(collect()['mullvadrotator']['statusCode'], 0)
        self.assertEqual(f.lab.actions, before)
        self.assertFalse(f.gate.pending())
        self.case, self.collect, self.sent = case, collect, sent
        self.f, self.store, self.key, self.bell = f, store, key, bell
        self.source = source

    def exercise(self, reason, mode, **options):
        self.diagnose(reason, **options)
        case, collect, sent = self.case, self.collect, self.sent
        f, store, key, bell = self.f, self.store, self.key, self.bell
        if mode != 'same_second':
            f.lab.now += 1801
        paused = mode in ('pause', 'worker', 'same_second')
        if mode == 'pause':
            f.act('pause')
            case.args['rev'] = f.engine().row['rev']
        elif paused:
            job = f.service.request('pause', dict(id=f.key, rev=f.engine().row['rev']))['job']
            f.service.worker(job)
            self.assertEqual(f.service.job(job)['status'], 'done')
            case.args['rev'] = f.engine().row['rev']
        failure = nullcontext()
        if mode in ('read', 'write'):
            call = getattr(store, mode)
            errors = []

            def once(name, *args, **kwargs):
                if name == key and not errors:
                    errors.append(name)
                    raise PermissionError
                return call(name, *args, **kwargs)

            failure = patch.object(store, mode, once)
        with failure:
            self.assertEqual(case.request()['status'], 'done')
        if mode in ('read', 'write'):
            self.assertEqual(errors, [key])
        current = f.engine()
        self.assertEqual(current.row['paused'], paused)
        self.assertNotEqual(current.state['commit'], self.source)
        self.assertEqual(current.state['closed']['tx'], current.state['commit'])
        self.assertNotEqual(f.before, f.lab.values)
        self.assertEqual(current.state['good'], f.lab.values)
        self.assertFalse(current.state.get('critical') or f.gate.pending() or store.read(current.journal))
        receipt = current.state['closed']['replaced']
        self.assertEqual(receipt['commit'], self.source)
        self.assertEqual(receipt['target'], n.relay_identity(current, current.state['closed']))
        self.assertNotEqual(receipt['target'], receipt['source'])
        actions, trace = f.lab.actions.copy(), f.gate.trace.copy()
        for delay in [60, 60, 60] + ([86401] if paused else []):
            f.lab.now += delay
            f.service.tick()
        self.assertEqual((f.lab.actions, f.gate.trace), (actions, trace))
        events = [c.args[1] for c in sent.call_args_list]
        earlier = ['timeout'] if options.get('preceding') == 'timeout' else []
        self.assertEqual([x.get('reason', x['event']) for x in events],
                         earlier + [reason] + (['recovery'] if mode == 'normal' else []))
        if mode == 'normal':
            self.assertEqual(collect()['mullvadrotator']['statusCode'], 1)
            self.assertEqual(store.read(bell, True)['event'], 'recovery')
        else:
            self.assertFalse(collect(), 'Verified first replacement left a warning for the former peer')
            self.assertFalse(store.read(bell, True))
        self.assertNotIn('problem', store.read(key))

    def test_control_removed(self): self.exercise('relay_removed', 'normal')
    def test_control_changed(self): self.exercise('relay_identity_changed', 'normal')
    def test_fault_removed_pause(self): self.exercise('relay_removed', 'pause')
    def test_fault_changed_pause(self): self.exercise('relay_identity_changed', 'pause')
    def test_fault_removed_read(self): self.exercise('relay_removed', 'read')
    def test_fault_changed_read(self): self.exercise('relay_identity_changed', 'read')
    def test_fault_removed_write(self): self.exercise('relay_removed', 'write')
    def test_fault_changed_write(self): self.exercise('relay_identity_changed', 'write')

    def test_worker_pause(self):
        self.exercise('relay_removed', 'worker')

    def test_pause_and_replace_in_diagnostic_second(self):
        self.exercise('relay_identity_changed', 'same_second')

    def test_first_diagnosis_without_activation_notice(self):
        self.exercise('relay_removed', 'pause', activate=False)

    def test_watchdog_confirms_rotation_error_without_resending(self):
        self.exercise('relay_removed', 'worker', preceding='rotate')

    def test_watchdog_confirms_restore_error_without_resending(self):
        self.exercise('relay_removed', 'worker', preceding='restore')

    def test_prior_rotation_recorded(self):
        self.exercise('relay_removed', 'worker', prior_rotation='recorded')

    def test_prior_rotation_missed(self):
        self.exercise('relay_removed', 'worker', prior_rotation='missed')

    def test_prior_rotation_missed_before_manual_failure(self):
        self.exercise('relay_removed', 'worker', prior_rotation='missed', preceding='rotate')

    def test_timeout_before_first_relay_diagnosis(self):
        self.exercise('relay_removed', 'worker', preceding='timeout')

    def test_timeout_without_activation_before_first_relay_diagnosis(self):
        self.exercise('relay_removed', 'worker', preceding='timeout', activate=False)

    def rotate_after_replacement(self, *, blocked=True, foreign=False, rotate=True,
                                 rollback=False, reason='relay_removed'):
        self.diagnose(reason)
        f = self.f
        read = self.store.read

        def unavailable(name, *args, **kwargs):
            if name == self.key:
                raise PermissionError
            return read(name, *args, **kwargs)

        f.lab.now += 1801
        with patch.object(self.store, 'read', unavailable):
            self.assertEqual(self.case.request()['status'], 'done')
        e = f.engine()
        if foreign:
            e.state['closed']['replaced']['target'] = 'd' * 64
            e.persist()
        with patch.object(self.store, 'read', unavailable) if blocked else nullcontext():
            if rotate:
                f.lab.now += 5
                job = f.service.request('rotate', dict(id=f.key, rev=e.row['rev']))['job']
                f.service.worker(job)
                self.assertEqual(f.service.job(job)['status'], 'done')
                self.assertNotEqual(f.engine().state['commit'], e.state['commit'])
            if rollback:
                commit = f.engine().state['commit']
                f.lab.fail = [None, 'timeout'] * 8
                f.lab.now += 5
                job = f.service.request('rotate', dict(id=f.key, rev=f.engine().row['rev']))['job']
                f.service.worker(job)
                self.assertEqual(f.service.job(job)['error'], 'timeout')
                self.assertEqual(f.engine().state['commit'], commit)
                self.assertNotEqual(f.engine().state['closed']['tx'], commit)
        current = f.engine()
        self.assertEqual(current.state['good'], f.lab.values)
        self.assertFalse(current.state.get('critical') or f.gate.pending() or self.store.read(current.journal))
        actions, trace = f.lab.actions.copy(), f.gate.trace.copy()
        for delay in (60, 60, 60, 86401):
            f.lab.now += delay
            f.service.tick()
        self.assertEqual((f.lab.actions, f.gate.trace), (actions, trace))
        if foreign:
            self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)
        else:
            self.assertFalse(self.collect())
            self.assertNotIn('problem', self.store.read(self.key))
        self.sent.assert_called_once()

    def test_rotation_during_outage(self):
        self.rotate_after_replacement()

    def test_rotation_after_outage(self):
        self.rotate_after_replacement(blocked=False)

    def test_rotation_after_unproven_target(self):
        self.rotate_after_replacement(foreign=True)

    def test_verified_rollback_after_reassignment(self):
        self.rotate_after_replacement(rotate=False, rollback=True)

    def test_verified_rollback_after_rotation(self):
        self.rotate_after_replacement(rollback=True)

    def test_verified_rollback_after_changed_identity(self):
        self.rotate_after_replacement(rotate=False, rollback=True, reason='relay_identity_changed')

    def test_verified_rollback_cannot_repair_foreign_proof(self):
        self.rotate_after_replacement(rotate=False, rollback=True, foreign=True)

    def preserve(self, field):
        self.diagnose('relay_removed')
        f = self.f
        f.lab.now += 1801
        f.act('pause')
        self.case.args['rev'] = f.engine().row['rev']
        original = self.store.read(self.bell, True)
        self.assertEqual(self.case.request()['status'], 'done')
        e = f.engine()
        prior = e.state['closed']['replaced']
        if field == 'absent':
            e.state['closed'].pop('replaced')
        elif field == 'stamp':
            state = self.store.read(self.key)
            state.pop('relay_warning', None)
            self.store.write(self.key, state)
        elif field == 'timeout':
            original = dict(original, reason='timeout', stamp='d' * 64)
            self.store.write(self.bell, original, True)
        else:
            prior[field] = 'a' * len(prior[field])
        e.persist()
        actions, trace = f.lab.actions.copy(), f.gate.trace.copy()
        for delta in (60, 60, 60, 86401):
            f.lab.now += delta
            f.service.tick()
            self.assertEqual(self.store.read(self.bell, True), original)
            self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)
        self.assertEqual((f.lab.actions, f.gate.trace), (actions, trace))
        self.sent.assert_called_once()

    def test_other_source(self):
        self.preserve('source')

    def test_other_target(self):
        self.preserve('target')

    def test_other_commit(self):
        self.preserve('commit')

    def test_missing_receipt(self):
        self.preserve('absent')

    def test_missing_stamp(self):
        self.preserve('stamp')

    def test_new_timeout_in_same_second(self):
        self.preserve('timeout')

    def test_new_diagnosis_for_replacement_before_reconcile(self):
        self.diagnose('relay_removed')
        f = self.f
        f.lab.now += 1801
        with patch.object(n, '_notification_state', side_effect=PermissionError):
            self.assertEqual(self.case.request()['status'], 'done')
        self.case.relays[:] = [r for r in self.case.relays if r['hostname'] != f.target['entry']]
        job = f.service.enqueue('watchdog', dict(id=f.key, rev=f.engine().row['rev']))
        f.service.worker(job)
        self.assertEqual(f.service.job(job)['result']['reason'], 'relay_removed')
        self.assertEqual(self.store.read(self.key)['since'], f.lab.now)
        for _ in range(3):
            f.lab.now += 60
            f.service.tick()
        self.assertEqual(self.store.read(self.bell, True)['reason'], 'relay_removed')
        self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)
        self.assertEqual(self.sent.call_count, 2)

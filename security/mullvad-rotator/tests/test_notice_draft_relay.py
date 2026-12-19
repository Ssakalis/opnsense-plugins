"""Apply a previewed draft while the catalogue changes under an active peer."""
from copy import deepcopy
import unittest
from unittest.mock import patch

from test_engine import notifications as n
import test_notice_active_relay


class DraftRelay(unittest.TestCase):
    def setUp(self):
        self.t = t = test_notice_active_relay.ActiveRelay()
        self.addCleanup(t.doCleanups)
        self.f = f = t.start(removed=False)
        f.lab.route = f.lab.entry_online = lambda *args: True
        f.lab.now += 60
        self.active = f.engine().row['active']
        self.save(entry_countries=['AT', 'DE', 'FR'])
        self.assertTrue(t.run_job('preview')['result']['ranked'])
        status = f.service.index()['profiles'][0]['state']
        self.assertTrue(status['audit']['verified'])
        self.assertNotIn('reassignment', status)
        self.assertFalse(status.get('settings_only'))
        self.assertFalse(t.collect())

    def save(self, **changes):
        f = self.f
        profile = dict(self.active, rev=f.engine().row['rev'], **changes)
        self.assertTrue(f.service.request('save', dict(profile=profile))['ok'])
        # Preserve the guard like the native model. The fixture replaces the entire row.
        f.lab.rows[f.key]['guard'] = deepcopy(f.guard)
        self.assertEqual(f.service.index()['profiles'][0]['state']['pending'], bool(changes))
        self.assertEqual(self.t.run_job('audit')['status'], 'done')

    def retire(self, changed=False):
        case = self.t.case
        if changed:
            case.retired['ipv4_addr_in'] = '1.1.1.1'
        else:
            case.relays.remove(case.retired)
        self.f.lab.version = case.args['catalog'] = 'b' * 64
        self.f.lab.now += 15

    def diagnose(self, *, changed=False, watch=False):
        t, f = self.t, self.f
        self.retire(changed)
        reason = 'relay_identity_changed' if changed else 'relay_removed'
        result = t.run_job('activate')
        self.assertEqual((result['status'], result['error']), ('error', reason))
        self.assertEqual(f.engine().row['active'], self.active)
        self.assertEqual(f.lab.values, f.before)
        self.assertFalse(f.lab.actions or f.gate.pending())
        self.assertEqual(t.store.read(t.key)['problem'], reason)
        self.assertEqual(t.store.read(t.bell, True)['reason'], reason)
        self.assertEqual(t.collect()['mullvadrotator']['statusCode'], 0)
        t.sent.assert_called_once()
        self.assertEqual(t.sent.call_args.args[1]['reason'], reason)

        self.save()
        offer = f.service.index()['profiles'][0]['state']['reassignment']
        self.assertTrue(offer['allowed'])
        self.assertEqual((offer['reason'], tuple(offer['previous'])), (reason, f.pair))
        if watch:
            self.assertEqual(t.run_job('watchdog')['result']['reason'], reason)

    def verify_replacement(self, **options):
        self.diagnose(**options)
        t, f = self.t, self.f
        engine = t.replace()
        receipt = engine.state['closed']
        self.assertEqual(receipt['replaced']['source'], t.peer)
        self.assertEqual(receipt['replaced']['commit'], t.source)
        self.assertEqual(receipt['replaced']['target'], n.relay_identity(engine, receipt))
        self.assertEqual(f.lab.actions, ['write', 'repair'])
        f.lab.now += 60
        f.service.tick()
        self.assertNotIn('problem', t.store.read(t.key))
        self.assertFalse(t.store.read(t.bell, True))
        self.assertFalse(t.collect())
        t.reconcile()
        self.assertEqual(f.lab.actions, ['write', 'repair'])

    def test_removed_before_watchdog(self):
        self.verify_replacement()

    def test_identity_changed_before_watchdog(self):
        self.verify_replacement(changed=True)

    def test_removed_with_watchdog(self):
        self.verify_replacement(watch=True)

    def test_identity_changed_with_watchdog(self):
        self.verify_replacement(changed=True, watch=True)

    def expect_open(self, reason='relay_removed', sends=1):
        self.t.reconcile(keep=True, sends=sends)
        self.assertEqual(self.t.store.read(self.t.key)['problem'], reason)
        self.assertEqual(self.t.store.read(self.t.bell, True)['reason'], reason)

    def test_missing_replacement_proof(self):
        self.diagnose()
        engine = self.t.replace()
        engine.state['closed'].pop('replaced')
        engine.persist()
        self.expect_open()

    def test_other_source_peer(self):
        self.diagnose()
        engine = self.t.replace()
        engine.state['closed']['replaced']['source'] = 'a' * 64
        engine.persist()
        self.expect_open()

    def test_other_destination_peer(self):
        self.diagnose()
        engine = self.t.replace()
        engine.state['closed']['replaced']['target'] = 'b' * 64
        engine.persist()
        self.expect_open()

    def test_failed_reassignment(self):
        self.diagnose()
        self.t.pause()
        self.f.gate.failure = 'reload'
        self.assertEqual(self.t.case.request()['error'], 'gate_unconfirmed')
        self.assertFalse(self.f.lab.actions or self.f.gate.pending())
        self.assertEqual(self.f.lab.values, self.f.before)
        self.expect_open()

    def test_new_timeout_survives_reassignment(self):
        self.diagnose()
        case = self.t.case
        case.relays.append(case.retired)
        self.f.lab.fail = ['timeout']
        self.f.lab.now += 1800
        self.assertEqual(self.t.run_job('watchdog')['error'], 'timeout')
        case.relays.remove(case.retired)
        self.t.replace()
        self.expect_open('timeout', sends=2)

    def test_target_failure_with_same_code_has_no_active_peer_proof(self):
        with patch('engine.selection.choose', side_effect=ValueError('relay_removed')) as choose:
            self.assertEqual(self.t.run_job('activate')['error'], 'relay_removed')
        choose.assert_called_once()
        self.assertNotIn('relay_warning', self.t.store.read(self.t.key))
        self.assertFalse(self.f.lab.actions)
        self.retire()
        self.save()
        self.t.replace()
        self.expect_open()

    def test_bell_from_another_generation_is_preserved(self):
        self.diagnose()
        t = self.t
        alarm = t.store.read(t.bell, True)
        alarm['generation'] += 1
        t.store.write(t.bell, alarm, True)
        t.replace()
        t.reconcile(keep=True)
        self.assertNotIn('problem', t.store.read(t.key))

    def reassign_again(self, *, aborts=0):
        # The replacement can itself disappear while notification cleanup is deferred.
        t, f = self.t, self.f
        f.lab.now += 3601
        args, relays = t.case.args, t.case.relays
        relays[:] = [r for r in relays if r['hostname'] != args['entry']]
        args['entry'] = next(r['hostname'] for r in relays if r['hostname'] not in f.pair and not r['errors']
                             and r['hostname'][:2] != args['exit'][:2])
        args['catalog'] = f.lab.version = 'c' * 64
        self.assertTrue(f.service.index()['profiles'][0]['state']['reassignment']['allowed'])
        previous = f.engine().state['commit']
        actions, peer = f.lab.actions.copy(), f.lab.values.copy()
        for _ in range(aborts):
            with patch.object(f.gate, 'failure', 'reload'):
                self.assertEqual(t.case.request()['error'], 'gate_unconfirmed')
            self.assertFalse(f.gate.pending())
            self.assertEqual((f.lab.actions, f.lab.values), (actions, peer))
            self.assertEqual(f.engine().state['commit'], previous)
            f.lab.now += 3601
        self.assertEqual(t.case.request()['status'], 'done')
        engine = f.engine()
        self.assertNotEqual(engine.state['commit'], previous)
        self.assertNotEqual(f.lab.values, peer)
        self.assertEqual(engine.state['good'], f.lab.values)
        self.assertTrue(engine.row['paused'])
        self.assertFalse(f.gate.pending())
        return engine

    def test_second_reassignment_before_first_reconciliation(self):
        self.diagnose()
        self.t.replace()
        self.reassign_again()
        self.t.reconcile()

    def test_unwritten_retry_keeps_first_confirmed_replacement(self):
        self.diagnose()
        self.t.replace()
        self.reassign_again(aborts=1)
        self.t.reconcile()

    def test_repeated_unwritten_retries_keep_first_confirmed_replacement(self):
        self.diagnose(changed=True)
        self.t.replace()
        self.reassign_again(aborts=2)
        self.t.reconcile()

    def test_third_reassignment_with_delayed_cleanup(self):
        self.diagnose(changed=True)
        self.t.replace()
        self.reassign_again()
        self.reassign_again()
        self.t.reconcile()

    def unavailable_bell(self):
        t = self.t
        write = t.store.write

        def blocked(key, *args, **kwargs):
            if key == t.bell:
                raise PermissionError
            return write(key, *args, **kwargs)

        return patch.object(t.store, 'write', blocked)

    def test_failed_local_cleanup_then_second_reassignment(self):
        self.diagnose()
        t = self.t
        t.replace()
        with self.unavailable_bell():
            self.f.service.tick()
        self.assertTrue(t.collect())
        self.reassign_again()
        t.reconcile()

    def test_open_relay_warning_behind_resumed_journal(self):
        self.diagnose(changed=True)
        t, f = self.t, self.f
        t.case.args['rev'] = f.engine().row['rev']
        f.lab.fail = ['exit_mismatch']
        f.lab.now += 10
        self.assertEqual(t.case.request()['error'], 'reassign_failed')
        self.assertEqual(t.store.read(t.key)['journal']['watch']['problem'], 'relay_identity_changed')
        f.lab.now += 3601
        with self.unavailable_bell():
            f.service.resume_journal(f.key, t.case.args['rev'])
        self.assertEqual(f.engine().state['closed']['replaced']['commit'], t.source)
        self.assertFalse(f.gate.pending())
        t.pause()
        self.reassign_again()
        t.reconcile(sends=2)

    def test_unrelated_intermediate_peer_cannot_link_replacements(self):
        self.diagnose()
        first = self.t.replace()
        first.state['closed']['replaced']['target'] = 'c' * 64
        first.persist()
        self.reassign_again()
        self.expect_open()

    def test_previous_warning_already_reconciled(self):
        self.diagnose()
        first = self.t.replace()
        self.f.service.tick()
        self.assertFalse(self.t.collect())
        second = self.reassign_again()
        self.assertEqual(second.state['closed']['replaced']['commit'], first.state['commit'])
        self.t.reconcile()

    def unreadable_at_confirmation(self):
        t = self.t
        read = t.store.read

        def blocked(key, *args, **kwargs):
            if key == t.key:
                raise PermissionError
            return read(key, *args, **kwargs)

        with patch.object(t.store, 'read', blocked):
            return self.reassign_again()

    def test_unreadable_notification_during_next_two_reassignments(self):
        self.diagnose(changed=True)
        self.t.replace()
        self.unreadable_at_confirmation()
        self.unreadable_at_confirmation()
        self.t.reconcile()

    def test_new_relay_warning_unreadable_during_next_reassignment(self):
        self.diagnose()
        t, f = self.t, self.f
        first = t.replace()
        self.assertEqual(t.run_job('resume')['status'], 'done')
        f.lab.now += 3601
        t.case.relays[:] = [r for r in t.case.relays if r['hostname'] != f.target['entry']]
        t.case.args['catalog'] = f.lab.version = 'c' * 64
        self.assertEqual(t.run_job('rotate')['error'], 'relay_removed')
        self.assertEqual(t.store.read(t.key)['commit'], first.state['commit'])
        t.pause()
        self.unreadable_at_confirmation()
        t.reconcile(sends=2)

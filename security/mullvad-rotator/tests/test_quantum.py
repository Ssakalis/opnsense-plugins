"""Synthetic PQ bindings and failure injection. Never open a real tunnel."""
import ipaddress
import json
import os
import random
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_engine import ALL, A, C, BASE, PROFILE, SERVER, PEER, Lab, Crash, lab_identities
from main import Service
from probes import Probes
from quantum import connect
import quantum
import selection
from storage import Store

GUARD = dict(managed={'probe': '10.77.0.2'}, sources=['10.0.0.2'])


class QuantumLab(Lab):
    def __init__(self):
        super().__init__()
        self.running, self.mtu, self.runtime_mtu, self.psk = True, 1280, 1280, False
        self.exchanges = []

    def native(self, op, **args):
        data = super().native(op, **args)
        if op in ('repair', 'apply') and args['profile']['quantum']:
            # Only connect() negotiates a live post-quantum session.
            self.running = False
        if op == 'put':
            self.rows[args['id']]['guard'] = GUARD
        if op in ('inventory', 'check'):
            data['servers'] = [dict(uuid=SERVER, interface='wg7', mtu=self.mtu, runtime_mtu=self.runtime_mtu,
                                    tunneladdress=['10.77.0.2/32'])]
            data['clients'][0].update(tunneladdress=['0.0.0.0/0'], has_psk=self.psk)
        if op == 'mtu':
            assert args['before'] == self.runtime_mtu
            self.runtime_mtu = args['after']
            return dict(ok=True, runtime_mtu=self.runtime_mtu)
        return data

    def audit(self, *args):
        return dict(super().audit(*args), guard_plan=GUARD, sources=['10.0.0.2/32'])

    def connect(self, store, p, source, target, relays, pair, recheck):
        self.exchanges.append(pair)
        recheck()
        self.running = True

    def snapshot(self, p, inv, target):
        if not self.running and not p['quantum'] and target == self.values:
            return dict(matches=True, quantum=False, interface_up=True, tx=0, handshake=0)
        return dict(matches=self.running or not p['quantum'], quantum=p['quantum'] and self.running)


class ProtectedRotation(unittest.TestCase):
    def setUp(self):
        self.enterContext(lab_identities())
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Store(tmp.name + '/conf', tmp.name + '/run')
        self.jobs, self.lab = [], QuantumLab()
        self.service = Service(self.store, self.lab.native, self.lab, self.lab, lambda: self.lab.now,
                               self.jobs.append, audit=self.lab.audit, rng=random.Random(12), alert=lambda *_: None)
        self.key = self.service.save(dict(PROFILE, multihop=True, quantum=True))['id']
        self.enterContext(patch('routing.guard_loaded', return_value=True))
        self.enterContext(patch('quantum.available', return_value=True))
        self.enterContext(patch('quantum.connect', self.lab.connect))
        self.clear = self.enterContext(patch('quantum.clear_session_key'))

    def engine(self):
        return self.service.engine(self.service.row(self.key))

    def act(self, action, **args):
        eng = self.engine()
        return eng.run(action, dict(rev=eng.row['rev'], **args))

    def edit(self, **args):
        row = self.engine().row
        return self.service.save(dict(row['draft'], rev=row['rev'], **args))

    def review(self):
        self.act('audit')
        for family in (4, 6):
            self.act('record', record=dict(fingerprint='lab', family=family, result='passed',
                                           scenario='review', device='admin'))
        return self.act('preview')

    def test_pq_default_strict_and_legacy_preservation(self):
        self.assertIs(self.service.index()['defaults']['quantum'], False)
        for value in (1, 'true', None):
            self.assertIn('quantum', self.edit(quantum=value)['fields'])
        row = self.engine().row
        draft = dict(row['draft'], rev=row['rev'])
        del draft['quantum']
        self.service.save(draft)
        self.assertTrue(self.engine().p['quantum'])

    def test_persisted_placeholder_never_matches_an_ordinary_restore(self):
        for pair in ((A, A), (A, C)):
            p = dict(self.engine().p, multihop=pair[0] != pair[1])
            target = selection.mapping(ALL, pair, p)
            ordinary = dict(p, quantum=False)
            self.assertNotIn(target['pubkey'], {r['pubkey'] for r in ALL})
            self.assertEqual(selection.identify(ALL, target), pair)
            self.assertTrue(selection.managed_allowed(ALL, target, p))
            self.assertFalse(selection.managed_allowed(ALL, target, ordinary))
            self.assertFalse(selection.managed_allowed(ALL, selection.mapping(ALL, pair, ordinary), p))
            changed = [dict(r, pubkey=ALL[1]['pubkey']) if r['hostname'] == A else r for r in ALL]
            with self.assertRaisesRegex(ValueError, 'unknown_peer'):
                selection.identify(changed, target)

    def test_conflicts_before_any_write(self):
        with patch('quantum.available', return_value=False):
            self.assertIn('quantum_unavailable', self.review()['issues'])
            with self.assertRaisesRegex(ValueError, 'quantum_unavailable'):
                self.act('activate')
        self.lab.runtime_mtu = 0
        self.assertIn('quantum_mtu', self.act('preview')['issues'])
        self.lab.runtime_mtu = 1280
        self.assertFalse(self.act('preview')['issues'])
        self.lab.psk = True
        with self.assertRaisesRegex(ValueError, 'quantum_conflict'):
            self.act('activate')
        self.lab.psk = False
        del self.lab.rows[self.key]['guard']
        with self.assertRaisesRegex(ValueError, 'quantum_guard'):
            self.act('activate')
        self.assertEqual(self.lab.actions, [])

    def test_mtu_only_on_apply_and_restore_nondefault_on_single_or_disable(self):
        self.lab.mtu = self.lab.runtime_mtu = 1396
        for change in (dict(multihop=False), dict(quantum=False)):
            self.edit(quantum=True, multihop=True)
            self.assertFalse(self.review()['issues'])
            self.assertEqual(self.lab.runtime_mtu, 1396)
            self.act('activate')
            self.assertEqual(self.lab.runtime_mtu, 1280)
            self.act('rotate')
            self.assertEqual(self.lab.runtime_mtu, 1280)
            self.edit(**change)
            self.review()
            self.assertEqual(self.lab.runtime_mtu, 1280)
            self.act('activate')
            self.assertEqual(self.lab.runtime_mtu, 1396)
            self.assertNotIn('mtu', self.engine().state)
        self.assertEqual(self.lab.mtu, 1396)

    def test_original_mtu_survives_native_reconfigure_and_reboot(self):
        self.lab.mtu = self.lab.runtime_mtu = 1420
        self.review()
        self.act('activate')
        native = self.lab.native

        def reconfigure(op, **args):
            if op in ('repair', 'apply'):
                self.lab.runtime_mtu = self.lab.mtu
            return native(op, **args)

        self.service.native = reconfigure
        self.act('rotate')
        self.assertEqual(self.lab.runtime_mtu, 1280)
        self.lab.runtime_mtu = 1420
        self.lab.running = False
        self.act('rekey')
        self.assertEqual(self.lab.runtime_mtu, 1280)
        self.service.native = native
        self.edit(quantum=False)
        self.review()
        self.act('activate')
        self.assertEqual(self.lab.runtime_mtu, 1420)

    def test_failed_initial_exchange_restores_mtu_and_keeps_marker(self):
        self.lab.mtu = self.lab.runtime_mtu = 1420
        self.review()
        with patch('quantum.connect', side_effect=ValueError('quantum_failed')):
            with self.assertRaisesRegex(ValueError, 'quantum_failed'):
                self.act('activate')
        self.assertEqual(self.lab.runtime_mtu, 1420)
        self.assertEqual(self.lab.actions.count('mtu'), 2)
        self.assertTrue(self.engine().state['quantum_pending'])
        self.assertNotIn('mtu', self.engine().state)
        self.review()
        self.act('activate')
        self.assertEqual(self.lab.runtime_mtu, 1280)

    def test_restore_mtu_after_crash_before_commit_and_after_verified(self):
        self.lab.mtu = self.lab.runtime_mtu = 1420
        self.review()
        self.lab.crash = 'probe'
        with self.assertRaises(Crash):
            self.act('activate')
        self.assertEqual(self.lab.runtime_mtu, 1280)
        self.lab.crash = None
        self.engine().recover()
        self.assertEqual(self.lab.runtime_mtu, 1420)
        self.review()
        self.lab.crash = 'put'
        with self.assertRaises(Crash):
            self.act('activate')
        self.lab.crash = None
        self.engine().recover()
        self.assertEqual(self.lab.runtime_mtu, 1280)
        self.edit(quantum=False)
        self.review()
        self.act('activate')
        self.assertEqual(self.lab.runtime_mtu, 1420)

    def test_mtu_rejects_external_drift_without_overwrite(self):
        self.lab.mtu = self.lab.runtime_mtu = 1420
        self.review()
        self.act('activate')
        self.edit(quantum=False)
        self.lab.runtime_mtu = 1350
        for configured in (1420, 1350):
            self.lab.mtu = configured
            self.assertIn('quantum_mtu', self.review()['issues'])
            with self.assertRaisesRegex(ValueError, 'quantum_mtu'):
                self.act('activate')
            self.assertEqual(self.lab.runtime_mtu, 1350)
        self.assertEqual(self.lab.actions.count('mtu'), 1)

    def test_schedule_edit_preserves_both_hops_session_and_tunnel_mtu(self):
        self.lab.mtu = self.lab.runtime_mtu = 1420
        self.review()
        self.act('activate')
        before = self.engine()
        actions, exchanges = self.lab.actions.copy(), self.lab.exchanges.copy()
        profile = dict(before.p, rev=before.row['rev'], schedule=False)
        self.assertTrue(self.service.request('save', dict(profile=profile, apply_settings=True))['settings_applied'])
        self.assertFalse(self.engine().p['schedule'])
        self.service.tick()
        self.assertFalse(any(self.service.job(job)['action'] != 'refresh' for job in self.jobs))
        self.edit(at='07:15')
        self.assertEqual(self.act('activate'), dict(decision='settings_applied'))
        self.assertEqual(self.lab.exchanges, exchanges)
        self.assertEqual(self.lab.actions, actions)
        self.assertEqual(self.lab.runtime_mtu, 1280)
        self.assertEqual(self.engine().state, before.state)
        self.assertEqual(self.engine().row['guard'], GUARD)
        self.clear.assert_not_called()
        self.store.write(self.key, dict(before.state, quantum_pending=True))
        self.edit(schedule=True)
        self.assertFalse(self.service.index()['profiles'][0]['state']['settings_only'])
        with self.assertRaisesRegex(ValueError, 'quantum_required'):
            self.service.request('save', dict(profile=dict(self.engine().row['draft'], rev=self.engine().row['rev']),
                                              apply_settings=True))
        self.assertFalse(self.engine().p['schedule'])

    def test_rotation_and_failed_replacement_rekey_only_protected_pairs(self):
        self.review()
        self.act('activate')
        self.assertEqual(len(self.lab.exchanges), 1)
        for action in ('baseline', 'release', 'guard'):
            with self.assertRaisesRegex(ValueError, 'quantum_required'):
                self.act(action)
        self.act('rotate')
        previous = self.lab.values
        self.lab.fail = ['exit_mismatch']
        self.edit(attempts=1, entry_countries=['AT', 'CH', 'DE'])
        self.review()
        with self.assertRaisesRegex(ValueError, 'exit_mismatch'):
            self.act('activate')
        self.assertEqual(self.lab.values, previous)
        self.assertEqual(self.lab.exchanges[-1], selection.identify(ALL, previous))
        self.assertTrue(all(selection.managed_allowed(ALL, item, self.engine().p) for item in self.lab.attempts))

    def test_initial_negotiation_failure_cannot_resume_standard_wireguard(self):
        self.review()
        with patch('quantum.connect', side_effect=ValueError('quantum_failed')):
            with self.assertRaisesRegex(ValueError, 'quantum_failed'):
                self.act('activate')
        self.assertTrue(self.engine().state['quantum_pending'])
        self.assertNotEqual(self.lab.values, BASE)
        self.assertNotIn('good', self.engine().state)
        for action in ('rotate', 'resume', 'baseline', 'guard', 'remove'):
            with self.assertRaisesRegex(ValueError, 'quantum_required'):
                self.act(action)
        self.lab.running = False
        self.review()
        self.act('activate')
        self.assertNotIn('quantum_pending', self.engine().state)
        self.assertEqual(self.engine().state['baseline'], BASE)
        self.assertEqual(len(self.lab.exchanges), 1)

    def test_crash_after_write_then_explicit_off_with_helper_missing(self):
        self.review()
        self.lab.crash = 'write'
        with self.assertRaises(Crash):
            self.act('activate')
        self.lab.crash = None
        self.engine().recover()
        self.assertTrue(self.engine().state['quantum_pending'])
        self.assertEqual(self.lab.actions, ['write', 'repair'])
        self.edit(quantum=False)
        self.lab.running = False
        with patch('quantum.available', return_value=False):
            self.review()
            self.act('activate')
        self.assertFalse(self.engine().p['quantum'])
        self.assertTrue(selection.managed_allowed(ALL, self.lab.values, self.engine().p))

    def test_same_exit_downgrade_clears_session_key(self):
        self.edit(entry_hosts=[A], exit_hosts=[C])
        self.review()
        self.act('activate')
        self.assertFalse(self.clear.called)
        self.edit(quantum=False)
        self.review()
        self.act('activate')
        self.clear.assert_called_once()
        self.assertEqual(self.lab.values['pubkey'], ALL[2]['pubkey'])

    def test_failed_disable_from_pending_preserves_barrier(self):
        self.review()
        with patch('quantum.connect', side_effect=ValueError('quantum_failed')):
            with self.assertRaisesRegex(ValueError, 'quantum_failed'):
                self.act('activate')
        marker = self.lab.values
        self.edit(quantum=False, attempts=1)
        self.review()
        self.lab.fail = ['exit_mismatch']
        with self.assertRaisesRegex(ValueError, 'exit_mismatch'):
            self.act('activate')
        self.assertTrue(self.engine().state['quantum_pending'])
        self.assertEqual(self.lab.values, marker)
        self.assertFalse(self.engine().state.get('critical'))

    def test_failed_disable_blocks_before_old_route_can_be_used(self):
        self.edit(outer=6)
        self.review()
        self.act('activate')
        marker = self.lab.values
        self.edit(quantum=False, outer=4)
        self.lab.route = lambda p, inv, target: ipaddress.ip_address(target['serveraddress']).version == p['outer'] == 4
        self.assertNotIn('entry_route', self.review()['issues'])
        self.lab.fail = ['exit_mismatch']
        with self.assertRaisesRegex(ValueError, 'exit_mismatch'):
            self.act('activate')
        self.assertEqual(self.lab.values, marker)
        self.assertTrue(self.engine().p['quantum'])
        self.assertEqual(self.lab.actions[-1], 'repair')
        self.assertFalse(self.engine().state.get('critical'))

    def test_interrupted_disable_restores_marker_without_catalog(self):
        self.lab.mtu = self.lab.runtime_mtu = 1420
        self.review()
        self.act('activate')
        marker = self.lab.values
        self.edit(quantum=False)
        self.review()
        self.lab.crash = 'probe'
        with self.assertRaises(Crash):
            self.act('activate')
        self.lab.crash = None
        self.assertNotEqual(self.lab.values, marker)
        self.assertEqual(self.lab.runtime_mtu, 1420)
        with patch.object(self.lab, 'load', side_effect=ValueError('catalog_missing')):
            self.engine().recover()
        self.assertEqual(self.lab.values, marker)
        self.assertEqual(self.lab.actions[-2:], ['repair', 'mtu'])
        self.assertEqual(self.lab.runtime_mtu, 1280)
        self.assertTrue(self.engine().p['quantum'])

    def test_partial_mtu_write_restores_original_without_connecting(self):
        self.lab.mtu = self.lab.runtime_mtu = 1412
        self.review()
        native = self.lab.native

        def partial(op, **args):
            result = native(op, **args)
            if op == 'mtu' and args['after'] == 1280:
                raise ValueError('quantum_mtu')
            return result

        self.service.native = partial
        with self.assertRaisesRegex(ValueError, 'quantum_mtu'):
            self.act('activate')
        self.assertEqual(self.lab.runtime_mtu, 1412)
        self.assertTrue(self.engine().state['quantum_pending'])
        self.assertFalse(self.lab.exchanges)

    def test_mtu_not_raised_or_rewritten_at_limit(self):
        for value in (1279, 9301):
            self.lab.mtu = self.lab.runtime_mtu = value
            self.assertIn('quantum_mtu', self.review()['issues'])
        self.lab.mtu = 0  # No explicit value in the model, use the actual MTU.
        self.lab.runtime_mtu = 1280
        self.review()
        self.act('activate')
        self.edit(quantum=False)
        self.review()
        self.act('activate')
        self.assertNotIn('mtu', self.lab.actions)
        self.assertEqual(self.lab.runtime_mtu, 1280)

    def test_unset_native_mtu_restores_effective_value_after_rekey(self):
        self.lab.mtu, self.lab.runtime_mtu = 0, 1420
        self.review()
        self.act('activate')
        self.assertEqual(self.lab.runtime_mtu, 1280)
        self.lab.running = False
        self.act('rekey')
        self.assertEqual(self.engine().state['mtu']['original'], 1420)
        self.edit(quantum=False)
        self.review()
        self.act('activate')
        self.assertEqual(self.lab.runtime_mtu, 1420)
        self.assertEqual(self.lab.mtu, 0)

    def test_recover_verified_job_after_restart_requires_fresh_keys(self):
        self.review()
        self.lab.crash = 'put'
        with self.assertRaises(Crash):
            self.act('activate')
        self.lab.crash = None
        self.lab.running = False
        self.engine().recover()
        self.assertEqual(self.lab.exchanges, [self.lab.exchanges[0]] * 2)
        self.assertEqual(self.engine().state['good'], self.lab.values)

    def test_boot_rekey_paused_and_explicit_disable(self):
        self.edit(multihop=False)
        self.review()
        self.act('activate')
        self.assertEqual(self.lab.exchanges[0][0], self.lab.exchanges[0][1])
        self.lab.running = False
        self.service.tick(boot=True)
        job, = self.jobs
        self.assertEqual(self.service.job(job)['action'], 'rekey')
        self.service.worker(job)
        self.assertEqual(self.service.job(job)['status'], 'done')
        self.assertEqual(self.lab.exchanges, [self.lab.exchanges[0]] * 2)
        self.act('pause')
        self.lab.running = False
        self.service.tick(boot=True)
        self.assertEqual(self.jobs, [job])
        self.edit(quantum=False)
        with patch('quantum.available', return_value=False):
            self.review()
            self.act('activate')
        self.assertFalse(self.engine().p['quantum'])
        self.assertEqual(len(self.lab.exchanges), 2)

    def test_retry_recovery_after_outage_revalidates_current_catalog_and_guard(self):
        self.review()
        self.act('activate')
        previous = self.lab.values
        with patch('quantum.connect', side_effect=ValueError('quantum_failed')):
            with self.assertRaisesRegex(ValueError, 'quantum_failed'):
                self.act('rotate')
        self.assertTrue(self.engine().state['critical'])
        with self.assertRaisesRegex(ValueError, 'recovery_required'):
            self.act('activate')
        self.lab.version = 'refresh'
        with patch('routing.guard_loaded', return_value=False):
            with self.assertRaisesRegex(ValueError, 'guard_scope'):
                self.engine().recover()
        self.engine().recover()
        self.assertFalse(self.engine().state.get('critical'))
        self.assertEqual(self.engine().state['managed'], previous)
        self.assertFalse(self.store.path(self.engine().journal, False).exists())

    def test_reject_unverified_exit_closes_new_session_and_stops_retries(self):
        self.review()
        self.lab.fail = ['exit_mismatch']
        self.store.write('pq-' + self.key, dict(stale=True), True)
        with self.assertRaisesRegex(ValueError, 'exit_mismatch'):
            self.act('activate')
        self.assertEqual(self.lab.actions, ['write', 'apply', 'repair'])
        self.assertTrue(self.engine().state['quantum_pending'])
        self.assertEqual(self.store.read('pq-' + self.key, True), {})

    def test_failed_watchdog_helper_does_not_try_another_relay_or_drop_pq(self):
        self.assertTrue(self.edit(watchdog=True, threshold=1)['ok'])
        self.review()
        self.act('activate')
        before = self.lab.values.copy()
        self.lab.now += 600
        self.lab.actions.clear()
        self.lab.fail = ['tunnel_unresponsive', 'tunnel_unresponsive']
        with patch('quantum.connect', side_effect=ValueError('quantum_failed')) as helper:
            with self.assertRaisesRegex(ValueError, 'quantum_failed'):
                self.act('watchdog')
            self.assertEqual(helper.call_count, 1)
        self.assertEqual(self.lab.actions, ['repair', 'repair'])
        self.assertEqual(self.engine().state['backoff']['repairs'], [self.lab.now])
        self.assertEqual(self.lab.values, before)
        self.assertTrue(self.engine().p['quantum'])
        self.assertEqual(self.engine().state['blocked'], {})
        self.assertFalse(self.clear.called)

    def test_rekey_verification_failure_rearms_native_marker(self):
        self.review()
        self.act('activate')
        self.lab.running = False
        self.lab.fail = ['exit_unavailable']
        self.store.write('pq-' + self.key, dict(stale=True), True)
        with self.assertRaisesRegex(ValueError, 'exit_unavailable'):
            self.act('rekey')
        self.assertEqual(self.lab.actions[-1], 'repair')
        self.assertEqual(self.store.read('pq-' + self.key, True), {})
        self.assertFalse(self.engine().state.get('critical'))

    def test_unverified_rollback_also_rearms_before_critical_stop(self):
        self.review()
        self.act('activate')
        self.lab.fail = ['exit_mismatch', 'tunnel_unresponsive']
        with self.assertRaisesRegex(ValueError, 'rollback_unverified'):
            self.act('rotate')
        self.assertEqual(self.lab.actions[-1], 'repair')
        self.assertTrue(self.engine().state['critical'])
        self.engine().recover()
        self.assertFalse(self.engine().state.get('critical'))

    def test_pending_family_change_can_be_reversed_without_previous_route(self):
        self.edit(quantum=False)
        self.review()
        self.act('activate')
        self.lab.route = lambda p, inv, target: ipaddress.ip_address(target['serveraddress']).version == p['outer']
        self.edit(quantum=True, outer=6)
        self.review()
        with patch('quantum.connect', side_effect=ValueError('quantum_failed')):
            with self.assertRaisesRegex(ValueError, 'quantum_failed'):
                self.act('activate')
        self.edit(quantum=False, outer=4)
        self.lab.route = lambda p, inv, target: ':' not in target['serveraddress'] and p['outer'] == 4
        self.assertNotIn('entry_route', self.review()['issues'])
        self.act('activate')
        self.assertNotIn('quantum_pending', self.engine().state)
        self.assertNotIn(':', self.lab.values['serveraddress'])

    def test_pending_single_server_can_reapply_original_policy(self):
        self.edit(quantum=False, multihop=False, entry_hosts=[A])
        self.review()
        self.act('activate')
        self.edit(quantum=True)
        self.review()
        with patch('quantum.connect', side_effect=ValueError('quantum_failed')):
            with self.assertRaisesRegex(ValueError, 'quantum_failed'):
                self.act('activate')
        self.edit(quantum=False)
        self.assertTrue(self.review()['ranked'])
        with patch.object(self.lab, 'measure', return_value={}) as measured:
            self.act('measure')
            self.assertTrue(measured.call_args.args[2])
        self.lab.route = lambda *_: False
        with self.assertRaisesRegex(ValueError, 'entry_route'):
            self.act('activate')
        self.assertTrue(self.engine().state['quantum_pending'])
        self.lab.route = lambda *_: True
        self.act('activate')
        self.assertNotIn('quantum_pending', self.engine().state)

    def test_receipt_requires_same_device_identity_and_transport(self):
        p = self.engine().p
        target = selection.mapping(ALL, (A, C), p)
        host = '127.0.0.1:53201'
        public = ALL[1]['pubkey']
        peer = ALL[2]['pubkey']
        receipt = dict(suite=quantum.SUITE, target=target, multi=True, endpoint=host, local=public, peer=peer, pid=os.getpid())
        inv = self.lab.native('check')
        inv['interfaces'] = [dict(id=p['interface'], device='wg7')]
        answers = {'-u': 'wg7', 'public-key': public, 'endpoints': peer + ' ' + host,
                   'latest-handshakes': peer + ' 20', 'transfer': peer + ' 123 456'}
        probes = Probes(command=lambda argv, timeout: answers[argv[-1]])
        with patch('quantum.RUN', self.store.run):
            self.assertFalse(probes.snapshot(p, inv, target)['matches'])
            legacy = dict(receipt)
            del legacy['suite']
            self.store.write('pq-' + self.key, legacy, True)
            self.assertFalse(probes.snapshot(p, inv, target)['matches'])
            self.store.write('pq-' + self.key, receipt, True)
            self.assertTrue(probes.snapshot(p, inv, target)['quantum'])
            self.assertEqual(probes.snapshot(p, inv, target)['quantum_suite'], quantum.SUITE)
            for key, value in (('local', peer), ('multi', False), ('endpoint', '127.0.0.1:1234'), ('target', BASE)):
                self.store.write('pq-' + self.key, dict(receipt, **{key: value}), True)
                self.assertFalse(probes.snapshot(p, inv, target)['matches'])
        self.assertNotIn(peer, json.dumps(self.service.index()))

    def test_helper_pipe_rechecks_before_kernel_commit(self):
        helper = Path(self.store.run) / 'fake'
        helper.write_text('#!/usr/bin/env python3\nimport json,sys\nr=json.loads(input())\n'
                          'print("ready mvr-pq-2",flush=True)\nassert input()=="commit"\n'
                          'print(json.dumps({"suite":"ML-KEM-1024 + HQC-256","local":r["EntryKey"],"endpoint":r["EntryIP"]+":51820"}))\n')
        helper.chmod(0o700)
        p = dict(self.engine().p, multihop=False)
        pair = A, A
        args = self.store, p, '10.77.0.2', selection.mapping(ALL, pair, p), ALL, pair
        with patch('quantum.HELPER', helper):
            with self.assertRaisesRegex(ValueError, 'changed'):
                connect(*args, recheck=self.fail_guard)
            self.assertEqual(self.store.read('pq-' + self.key, True), {})
            valid = helper.read_text()
            for old, new in (('ready mvr-pq-2', 'ready'), (quantum.SUITE, 'ML-KEM-1024')):
                helper.write_text(valid.replace(old, new))
                with self.assertRaisesRegex(ValueError, 'quantum_failed'):
                    connect(*args, recheck=lambda: None)
                self.assertEqual(self.store.read('pq-' + self.key, True), {})
            helper.write_text(valid)
            connect(*args, recheck=lambda: None)
            receipt = self.store.read('pq-' + self.key, True)
            self.assertEqual(receipt['peer'], ALL[0]['pubkey'])
            self.assertEqual(receipt['suite'], quantum.SUITE)

    def fail_guard(self):
        raise ValueError('changed')


class IncompleteHelper(unittest.TestCase):
    def test_interrupted_install_prevents_boot_rekey_and_watchdog_before_exchange(self):
        real_available = quantum.available
        for state in ('interrupted', 'incomplete', 'unverified', 'failed'):
            with self.subTest(state=state):
                t = ProtectedRotation()
                try:
                    t.setUp()
                    self.assertTrue(t.edit(watchdog=True, threshold=1)['ok'])
                    t.review()
                    t.act('activate')
                    before = t.lab.values.copy()
                    t.lab.now += 600
                    t.lab.actions.clear()
                    t.lab.exchanges.clear()
                    t.lab.running = False
                    with patch.object(quantum, 'available', real_available), \
                            patch('companion.status', return_value=state) as trust, \
                            patch('companion.install') as install, patch('companion.recheck') as verify:
                        t.service.tick(boot=True)
                        job, = t.jobs
                        t.service.worker(job)
                        self.assertEqual(t.service.job(job)['error'], 'quantum_unavailable')
                        t.lab.fail = ['tunnel_unresponsive', 'tunnel_unresponsive']
                        with self.assertRaisesRegex(ValueError, 'quantum_unavailable'):
                            t.act('watchdog')
                        trust.assert_any_call(execution=True)
                        install.assert_not_called()
                        verify.assert_not_called()
                        self.assertTrue(t.engine().p['quantum'])
                        self.assertEqual(t.lab.values, before)
                        self.assertFalse(t.lab.actions + t.lab.exchanges)
                        self.assertFalse(t.engine().state.get('backoff', {}).get('repairs'))
                finally:
                    t.doCleanups()

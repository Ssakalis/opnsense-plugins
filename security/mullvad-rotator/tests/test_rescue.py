"""Outage repair jobs against isolated profile, PF, WireGuard and relay fixtures."""
import copy
import unittest
from unittest.mock import patch

import test_engine as base
import test_quantum as pq
import selection
from filter_fixture import Filter


class Rescue(unittest.TestCase):
    def start(self, quantum=False, multihop=True, **settings):
        self.gate = Filter()
        self.enterContext(patch('engine.ClientGate', return_value=self.gate, create=True))
        fixture = pq.ProtectedRotation() if quantum else base.Transaction()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.lab, self.service, self.key = fixture.lab, fixture.service, fixture.key
        self.engine = fixture.engine if quantum else fixture.eng
        self.act = fixture.act
        self.assertTrue(fixture.edit(ipv6='ipv4_only', multihop=multihop, **settings)['ok'])
        self.guard = dict(copy.deepcopy(pq.GUARD), lan='lan', uplinks=['wan', 'wan2'])
        self.lab.rows[self.key]['guard'] = copy.deepcopy(self.guard)
        self.loaded = self.enterContext(patch('routing.guard_loaded', return_value=True))
        self.service.kwargs['audit'] = lambda p, inv: dict(
            self.lab.audit(p, inv), ipv4_only=True, sources=['10.0.0.2/32'], guard_plan=self.guard)
        self.act('audit')
        self.act('record', record=dict(fingerprint='lab', family=4, result='passed',
                                       scenario='review', device='admin'))
        self.act('preview')
        self.act('activate')
        # Both fixtures use a simplified native profile writer. Pin the exact
        # guard that the real model retains across activation.
        self.lab.rows[self.key]['guard'] = copy.deepcopy(self.guard)
        self.lab.now += 600
        self.before = self.lab.values.copy()
        self.pair = selection.identify(base.ALL, self.before)
        hosts = [r['hostname'] for r in base.ALL if r['hostname'] not in self.pair]
        self.target = dict(entry=hosts[0])
        if multihop:
            self.target['exit'] = next(h for h in hosts if h[:2] != hosts[0][:2])
        self.args = dict(id=self.key, rev=self.engine().row['rev'])
        self.lab.actions.clear()
        self.lab.attempts.clear()
        self.loaded.reset_mock()
        self.checks = []
        self.native_ops = []
        native, check = self.lab.native, self.lab.check

        def guarded_native(op, **args):
            self.native_ops.append(op)
            if op in ('write', 'apply', 'repair', 'mtu'):
                self.assertEqual(self.lab.rows[self.key]['guard'], self.guard)
                self.assertTrue(self.loaded.called)
                self.assertEqual(args['profile']['server'], base.SERVER)
                self.assertEqual(args['profile']['peer'], base.PEER)
            return native(op, **args)

        def probe(p, inv, values, host, before=None, since=None, verify_exit=False):
            self.checks.append((values, verify_exit))
            if self.outcomes:
                status, reason = self.outcomes.pop(0)
                return dict(verified=status == 'healthy', time=self.lab.now, status=status,
                            reason=reason, exit_status='unchecked')
            return check(p, inv, values, host, before, since, verify_exit)

        self.service.native = guarded_native
        self.lab.check = probe
        self.outcomes = [('failed', 'tunnel_unresponsive')] * 2

    def unchanged(self):
        self.assertEqual(self.lab.values, self.before)
        self.assertFalse(self.lab.actions)
        self.assertFalse({'guard', 'reload_guard', 'remove', 'put'} & set(self.native_ops))

    def test_auto_and_explicit_with_and_without_quantum(self):
        for quantum in (True, False):
            for multi in (True, False):
                for chosen in (True, False):
                    with self.subTest(quantum=quantum, multi=multi, chosen=chosen):
                        self.start(quantum=quantum, multihop=multi)
                        params = self.args | (self.target if chosen else {})
                        action = 'manual' if chosen else 'rotate'
                        job = self.service.request(action, params)
                        self.assertEqual(self.service.request(action, params), job)
                        with self.assertRaisesRegex(ValueError, 'busy'):
                            self.service.request('check', self.args)
                        self.service.worker(job['job'])
                        result = self.service.request('job', job)
                        self.assertEqual(result['status'], 'done', result)
                        self.assertEqual(result['result']['decision'], 'rescued')
                        self.assertEqual(self.checks, [(self.before, False)] * 2 + [(self.lab.values, True)])
                        self.assertEqual(self.lab.actions, ['write', 'repair'])
                        self.assertFalse({'guard', 'reload_guard', 'remove', 'put'} & set(self.native_ops))
                        self.assertEqual(self.engine().row['guard'], self.guard)
                        new = selection.identify(base.ALL, self.lab.values)
                        self.assertNotEqual(new, self.pair)
                        if chosen:
                            self.assertEqual(new, (self.target['entry'], self.target.get('exit', self.target['entry'])))
                        else:
                            self.assertTrue(set(new).isdisjoint(self.pair))
                        self.assertEqual(self.lab.values, self.engine().state['good'])
                        self.assertEqual(self.engine().state['history'][-1]['trigger'], 'rescue')
                        if quantum:
                            self.assertEqual(self.lab.exchanges, [self.pair, new])
                        self.doCleanups()

    def test_interface_down_repaired_using_targeted_start(self):
        self.start()
        self.outcomes = [('failed', 'interface_down')] * 2
        self.assertEqual(self.act('rotate')['decision'], 'rescued')
        self.assertEqual(self.lab.actions, ['write', 'repair'])

    def test_healthy_ordinary_rotation_does_not_enter_recovery(self):
        self.start()
        self.lab.rows[self.key].pop('guard')
        self.outcomes = [('healthy', 'ok')]
        # A normal switch may still use manually managed protective rules.
        self.service.native = self.lab.native
        self.act('rotate')
        self.assertEqual(self.lab.actions, ['write', 'apply'])
        self.assertEqual(self.checks, [(self.before, False), (self.lab.values, True)])
        self.assertNotIn('backoff', self.engine().state)

    def test_no_public_override_or_bypass_via_manual_selection(self):
        self.start()
        with self.assertRaisesRegex(ValueError, 'invalid_action'):
            self.service.request('rescue', self.args)
        with self.assertRaisesRegex(ValueError, 'invalid_request'):
            self.service.request('manual', self.args | self.target | dict(force=True))
        with self.assertRaisesRegex(ValueError, 'invalid_request'):
            self.service.request('rotate', self.args | dict(rescue=True))
        self.assertFalse(self.checks)
        self.unchanged()

    def test_initial_inconclusive_probe_does_not_trigger_a_switch(self):
        self.start()
        for reason in ('runtime_peer', 'counter_reset', 'probe_path', 'wan_unknown'):
            self.outcomes = [('unverifiable', reason)]
            expected = 'outage_unconfirmed' if reason in ('runtime_peer', 'counter_reset') else reason
            with self.assertRaisesRegex(ValueError, expected):
                self.act('manual', **self.target)
            self.unchanged()

    def test_no_blind_repair_for_transient_and_ambiguous_checks(self):
        for result in [('healthy', 'ok'), ('degraded', 'icmp_filtered'), ('unverifiable', 'wan_unknown'),
                       ('unverifiable', 'probe_path'), ('unverifiable', 'runtime_peer'),
                       ('failed', 'exit_mismatch'), ('failed', 'exit_unavailable'), ('failed', 'interface_down')]:
            with self.subTest(result=result):
                self.start()
                self.outcomes[-1] = result
                expected = result[1] if result[1] in ('wan_unknown', 'probe_path') else 'outage_unconfirmed'
                with self.assertRaisesRegex(ValueError, expected):
                    self.act('rotate')
                self.unchanged()
                self.doCleanups()

    def test_requires_saved_guard_exact_scope_and_loaded_rules(self):
        self.start()
        row = self.lab.rows[self.key]
        row.pop('guard')
        with self.assertRaisesRegex(ValueError, 'guard_required'):
            self.act('rotate')
        row['guard'] = dict(self.guard, sources=['10.0.0.99'])
        with self.assertRaisesRegex(ValueError, 'guard_scope'):
            self.act('rotate')
        row['guard'] = self.guard
        self.loaded.return_value = False
        with self.assertRaisesRegex(ValueError, 'guard_scope'):
            self.act('rotate')
        self.assertEqual(self.checks, [(self.before, False)])
        self.unchanged()

    def test_pause_pending_draft_admin_disabled_and_review_expired(self):
        self.start()
        row = self.lab.rows[self.key]
        row['paused'] = True
        with self.assertRaisesRegex(ValueError, 'paused'):
            self.act('rotate')
        row['paused'] = False
        row['draft'] = dict(row['draft'], entry_countries=['DE'])
        with self.assertRaisesRegex(ValueError, 'draft_pending'):
            self.act('manual', **self.target)
        row['draft'] = copy.deepcopy(row['active'])
        for code in ('admin_disabled', 'ha_unsupported', 'wg_pending_reload', 'wg_device_missing'):
            self.lab.issues = [code]
            with self.assertRaisesRegex(ValueError, code):
                self.act('rotate')
        self.lab.issues = []
        self.lab.fingerprint = 'different'
        with self.assertRaisesRegex(ValueError, 'manual_review_required'):
            self.act('rotate')
        self.unchanged()

    def test_excluded_target_cannot_fallback_to_random(self):
        self.start(excluded_countries=['CH'])
        with self.assertRaisesRegex(ValueError, 'excluded_country'):
            self.act('manual', entry=base.A, exit=base.C)
        self.unchanged()

    def test_scheduled_rotation_cannot_invoke_manual_recovery(self):
        self.start()
        self.lab.now += 86400
        with self.assertRaisesRegex(ValueError, 'preflight_failed'):
            self.act('scheduled')
        self.assertEqual(self.checks, [(self.before, False)])
        self.unchanged()

    def test_partial_or_malformed_selection_and_same_target_are_rejected(self):
        self.start()
        for args in [{}, dict(exit=base.C), dict(entry=base.A), dict(entry=base.A, exit=''),
                     dict(entry=base.A, exit=['b']), dict(entry='127.0.0.1', exit=base.C),
                     dict(entry=self.pair[0], exit=self.pair[1])]:
            self.outcomes = [('failed', 'tunnel_unresponsive')] * 2
            with self.assertRaisesRegex(ValueError, 'recovery_target'):
                self.act('manual', **args)
        self.assertFalse(self.checks)
        self.unchanged()

    def test_single_hop_rejects_exit_argument_without_running_probes(self):
        self.start(multihop=False)
        with self.assertRaisesRegex(ValueError, 'single_server_required'):
            self.act('manual', entry=base.A, exit=base.C)
        self.assertFalse(self.checks)
        self.unchanged()

    def test_banned_pair_is_not_selected(self):
        self.start()
        eng = self.engine()
        eng.state['blocked']['|'.join(self.target.values())] = self.lab.now + 1800
        eng.persist()
        with self.assertRaisesRegex(ValueError, 'blocked'):
            self.act('manual', **self.target)
        self.unchanged()

    def test_durable_watchdog_repair_limit_and_backoff(self):
        self.start()
        now = self.lab.now
        for error, backoff in [('rescue_limit', dict(repairs=[now - 100, now - 80, now - 20])),
                               ('rescue_cooldown', dict(repairs=[now - 300], resume=now + 600))]:
            eng = self.engine()
            eng.state['backoff'] = backoff
            eng.persist()
            with self.assertRaisesRegex(ValueError, error):
                self.act('rotate')
            self.unchanged()

    def test_duplicate_job_and_locked_profile_never_bypass_serialization(self):
        self.start()
        job = self.service.request('rotate', self.args)
        self.assertEqual(self.service.request('rotate', self.args), job)
        with self.assertRaisesRegex(ValueError, 'busy'):
            self.service.request('manual', self.args | self.target)
        with self.engine().store.lock(self.key):
            self.service.worker(job['job'])
        self.assertEqual(self.service.request('job', job)['error'], 'busy')
        self.unchanged()

    def test_success_also_consumes_watchdog_budget(self):
        self.start(watchdog=True, threshold=1, limit=1)
        self.act('rotate')
        self.assertEqual(self.engine().state['backoff']['repairs'], [self.lab.now])
        self.lab.now += 1300
        self.outcomes = [('failed', 'tunnel_unresponsive')] * 2
        actions = self.lab.actions.copy()
        self.act('watchdog')
        self.assertEqual(self.engine().live['watchdog']['reason'], 'repair_limit')
        with self.assertRaisesRegex(ValueError, 'rescue_limit'):
            self.act('rotate')
        self.assertEqual(actions, self.lab.actions)

    def test_watchdog_requires_saved_guard_on_outage(self):
        self.start(watchdog=True, threshold=1)
        self.lab.rows[self.key].pop('guard')
        with self.assertRaisesRegex(ValueError, 'guard_required'):
            self.act('watchdog')
        watchdog = self.engine().live['watchdog']
        self.assertEqual((watchdog['status'], watchdog['reason']), ('manual', 'guard_required'))
        self.assertFalse(watchdog['repair'])
        self.assertNotIn('backoff', self.engine().state)
        self.unchanged()

    def test_watchdog_different_negative_findings_are_not_confirmation(self):
        self.start(watchdog=True, threshold=1)
        self.outcomes[-1] = ('failed', 'interface_down')
        self.act('watchdog')
        self.assertEqual(self.checks, [(self.before, False)] * 2)
        watchdog = self.engine().live['watchdog']
        self.assertFalse(watchdog['repair'])
        self.assertNotEqual(watchdog['status'], 'repairing')
        self.assertEqual(watchdog['reason'], 'outage_unconfirmed')
        self.assertNotIn('backoff', self.engine().state)
        self.unchanged()

    def test_tick_expires_record_and_cached_approval_without_changing_protection(self):
        self.start(retention=1, schedule=False, watchdog=False)
        store = self.service.store
        self.lab.now = store.read(self.key)['records'][0]['time'] + 86400 - 1
        self.service.tick()
        self.assertTrue(self.service.index()['profiles'][0]['state']['audit']['verified'])
        self.lab.now += 2
        self.service.tick()
        self.assertFalse(store.read(self.key)['records'])
        audit = self.service.index()['profiles'][0]['state']['audit']
        self.assertFalse(audit['verified'])
        self.assertEqual(audit['review'], {'4': ['missing']})
        with self.assertRaisesRegex(ValueError, 'manual_review_required'):
            self.act('rotate')
        self.assertFalse(self.checks)
        self.unchanged()
        self.assertEqual(self.engine().row['guard'], self.guard)

    def test_guard_loss_during_switch_blocks_commit_and_rollback_until_reloaded(self):
        for action, outage in [('rotate', True), ('manual', True), ('watchdog', True),
                               ('rotate', False), ('manual', False), ('scheduled', False)]:
            for step in ('write', 'apply', 'verify'):
                with self.subTest(action=action, outage=outage, step=step):
                    self.start(watchdog=True, threshold=1)
                    if not outage:
                        self.outcomes = [('healthy', 'ok')]
                    if action == 'scheduled':
                        self.lab.now += 86400
                    if action == 'watchdog':
                        # The same-peer restart fails, forcing watchdog replacement.
                        self.lab.fail = ['tunnel_unresponsive']
                    native, check = self.service.native, self.lab.check

                    def lose_after_native(op, **args):
                        result = native(op, **args)
                        if self.lab.values != self.before and (
                                (step == 'write' and op == 'write') or
                                (step == 'apply' and op in ('repair', 'apply'))):
                            self.loaded.return_value = False
                        return result

                    def lose_after_check(*args, **kwargs):
                        result = check(*args, **kwargs)
                        if step == 'verify' and result['verified'] and self.lab.values != self.before:
                            self.loaded.return_value = False
                        return result

                    with patch.object(self.service, 'native', lose_after_native), \
                            patch.object(self.lab, 'check', lose_after_check):
                        with self.assertRaisesRegex(ValueError, 'guard_scope'):
                            self.act(action, **(self.target if action == 'manual' else {}))
                    expected = ['repair', 'write'] if action == 'watchdog' else ['write']
                    if step != 'write':
                        expected.append('repair' if outage and action != 'watchdog' else 'apply')
                    self.assertEqual(self.lab.actions, expected)
                    self.assertNotEqual(self.lab.values, self.before)
                    eng = self.engine()
                    self.assertEqual(eng.state['critical'], 'guard_scope')
                    self.assertEqual(eng.state['good'], self.before)
                    journal = eng.store.read(eng.journal)
                    self.assertEqual(journal['payload']['phase'], 'applied' if step == 'verify' else 'written')
                    self.assertEqual(journal['payload']['target'], self.lab.values)
                    with self.assertRaisesRegex(ValueError, 'guard_scope'):
                        eng.recover()
                    self.assertEqual(eng.store.read(eng.journal), journal)
                    self.assertEqual(self.lab.actions, expected)
                    self.loaded.return_value = True
                    self.engine().recover()
                    self.assertEqual(self.lab.values, self.before)
                    self.assertFalse(eng.store.path(eng.journal, False).exists())
                    self.assertNotIn('critical', self.engine().state)
                    self.assertEqual(self.engine().row['guard'], self.guard)
                    self.assertFalse({'guard', 'reload_guard', 'remove', 'put'} & set(self.native_ops))
                    self.doCleanups()

    def test_repair_and_replacement_share_one_charge(self):
        self.start(watchdog=True, threshold=1, limit=1)
        self.lab.fail = ['tunnel_unresponsive']
        self.act('watchdog')
        self.assertEqual(self.lab.actions, ['repair', 'write', 'apply'])
        self.assertEqual(self.engine().state['backoff']['repairs'], [self.lab.now])

    def test_local_and_unverifiable_errors_do_not_trigger_replacement(self):
        for reason in ('interface_down', 'runtime_peer', 'exit_unavailable', 'quantum_failed'):
            with self.subTest(reason=reason):
                self.start(watchdog=True, threshold=1, quantum=True)
                self.lab.fail = [reason]
                with self.assertRaisesRegex(ValueError, reason):
                    self.act('watchdog')
                self.assertEqual(self.lab.actions, ['repair', 'repair'])
                self.assertEqual(self.engine().state['backoff']['repairs'], [self.lab.now])
                self.assertEqual(self.lab.values, self.before)
                self.doCleanups()

    def test_budget_boundary_after_guard_and_before_first_native_action(self):
        for action in ('watchdog', 'rotate'):
            with self.subTest(action=action):
                self.start(watchdog=True, threshold=1)
                eng = self.engine()
                original = eng.install_peer

                def lose_guard(*args, **kwargs):
                    self.loaded.return_value = False
                    return original(*args, **kwargs)

                with patch.object(eng, 'install_peer', side_effect=lose_guard):
                    with self.assertRaisesRegex(ValueError, 'guard_scope'):
                        eng.run(action, self.args)
                self.unchanged()
                self.assertNotIn('backoff', self.engine().state)
                self.doCleanups()

    def test_crash_after_prepare_before_charge_never_rearms_a_peer(self):
        self.start(watchdog=True, threshold=1, quantum=True)
        eng = self.engine()
        with patch.object(eng, 'install_peer', side_effect=base.Crash):
            with self.assertRaises(base.Crash):
                eng.run('watchdog', self.args)
        self.assertEqual(eng.store.read(eng.journal)['payload']['phase'], 'prepared')
        self.engine().recover()
        self.unchanged()
        self.assertNotIn('backoff', self.engine().state)

    def test_interrupted_native_call_remains_charged_once_after_recovery(self):
        self.start(watchdog=True, threshold=1, limit=1)
        self.lab.crash = 'repair'
        with self.assertRaises(base.Crash):
            self.act('watchdog')
        eng = self.engine()
        self.assertEqual(eng.state['backoff']['repairs'], [self.lab.now])
        journal = eng.store.read(eng.journal)['payload']
        self.assertEqual(journal.get('repair_cycle'), eng.state['repair_cycle'])
        self.lab.crash = None
        self.engine().recover()
        self.outcomes = [('failed', 'tunnel_unresponsive')] * 2
        with self.assertRaisesRegex(ValueError, 'rescue_limit'):
            self.act('rotate')
        self.assertEqual(self.engine().state['backoff']['repairs'], [self.lab.now])
        self.assertEqual(self.lab.actions, ['repair'])

    def test_conflicting_charge_after_interruption_keeps_journal_locked(self):
        self.start(watchdog=True, threshold=1)
        self.lab.crash = 'repair'
        with self.assertRaises(base.Crash):
            self.act('watchdog')
        eng = self.engine()
        eng.state['repair_cycle'] = 'f' * 32
        eng.persist()
        with self.assertRaisesRegex(ValueError, 'invalid_journal'):
            self.engine().recover()
        self.assertEqual(self.lab.actions, ['repair'])
        self.assertTrue(eng.store.path(eng.journal, False).exists())
        self.assertEqual(self.engine().state['backoff']['repairs'], [self.lab.now])

    def test_interrupted_after_write_recovers_with_original_guard(self):
        self.start()
        self.lab.crash = 'write'
        with self.assertRaises(base.Crash):
            self.act('rotate')
        self.assertNotEqual(self.before, self.lab.values)
        with self.assertRaisesRegex(ValueError, 'recovery_required'):
            self.act('rotate')
        self.lab.crash = None
        self.engine().recover()
        self.assertEqual(self.before, self.lab.values)
        self.assertEqual(self.engine().row['guard'], self.guard)
        self.assertFalse({'guard', 'reload_guard', 'remove', 'put'} & set(self.native_ops))
        self.assertFalse(self.engine().store.path(self.engine().journal, False).exists())

    def test_verified_journal_cannot_commit_without_loaded_guard_after_crash(self):
        self.start()
        eng = self.engine()
        with patch.object(eng, 'complete', side_effect=base.Crash):
            with self.assertRaises(base.Crash):
                eng.run('rotate', self.args)
        journal = eng.store.read(eng.journal)
        self.assertEqual(journal['payload']['phase'], 'verified')
        self.loaded.return_value = False
        self.checks.clear()
        with self.assertRaisesRegex(ValueError, 'guard_scope'):
            self.engine().recover()
        self.assertEqual(eng.store.read(eng.journal), journal)
        self.assertEqual(self.engine().state['good'], self.before)
        self.assertFalse(self.checks)
        self.loaded.return_value = True
        self.engine().recover()
        self.assertEqual(self.checks, [(self.lab.values, True)])
        self.assertEqual(self.engine().state['good'], journal['payload']['target'])
        self.assertFalse(eng.store.path(eng.journal, False).exists())
        self.assertEqual(self.lab.actions, ['write', 'repair'])
        self.assertFalse({'guard', 'reload_guard', 'remove', 'put'} & set(self.native_ops))

    def test_mismatch_rolls_back_without_unprotected_fallback(self):
        self.start(quantum=True)
        self.lab.fail = ['exit_mismatch']
        with self.assertRaisesRegex(ValueError, 'exit_mismatch'):
            self.act('manual', **self.target)
        self.assertEqual(self.before, self.lab.values)
        self.assertEqual(self.lab.exchanges[-1], self.pair)
        self.assertEqual(self.engine().row['guard'], self.guard)
        self.assertFalse({'guard', 'reload_guard', 'remove', 'put'} & set(self.native_ops))
        self.assertTrue(all(selection.managed_allowed(base.ALL, item, self.engine().p)
                            for item in self.lab.attempts))

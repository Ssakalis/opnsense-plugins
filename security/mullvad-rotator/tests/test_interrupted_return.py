"""Model persistence, runtime handoff and PF have independent lifetimes."""
from contextlib import contextmanager
import unittest
from unittest.mock import patch

import test_engine as base
import test_rescue
import clientchecks
from test_recovery_upgrade import call_code


class InterruptedReturn(unittest.TestCase):
    @contextmanager
    def interrupted(self, checkpoint='rollback', *, quantum=False, multi=True, activate=False, **case):
        with self.subTest(checkpoint=checkpoint, quantum=quantum, multi=multi, activate=activate, **case):
            f = test_rescue.Rescue()
            self.addCleanup(f.doCleanups)
            f.start(watchdog=True, multihop=multi, quantum=quantum)
            if activate:
                row = f.engine().row
                saved = f.service.save(dict(row['draft'], rev=row['rev'], entry_hosts=[f.target['entry']]))
                self.assertTrue(saved['ok'], saved)
                # The simplified writer replaces the row. The real adapter
                # keeps the pinned guard when a relay allowlist changes.
                f.lab.rows[f.key]['guard'] = f.guard
                f.args['rev'] = f.engine().row['rev']
                f.act('audit')
                f.act('preview')
            self.f = f
            self.lab, self.service, self.args = f.lab, f.service, (f.key, f.args['rev'])
            self.live = f.before.copy()
            self.lab.fail = ['exit_mismatch']
            f.outcomes = [] if activate and quantum else [('healthy', 'ok')]
            eng = f.engine()
            native, snapshot, advance = self.service.native, self.lab.snapshot, eng.stage
            stop = True

            def command(op, **kwargs):
                result = native(op, **kwargs)
                if op in ('repair', 'apply'):
                    self.live = self.lab.values.copy()
                if stop and checkpoint == 'rollback' and op == 'write' and self.lab.values == f.before:
                    raise base.Crash()
                return result

            def stage(job, phase):
                advance(job, phase)
                if phase == checkpoint == 'reverted':
                    raise base.Crash()

            def loaded(p, inv, values):
                if values != self.live:
                    return dict(matches=False)
                return snapshot(p, inv, values)

            self.service.native = eng.native = command
            self.lab.snapshot = loaded
            with patch.object(eng, 'stage', stage), self.assertRaises(base.Crash):
                eng.run('activate' if activate else 'rotate', f.args)
            stop = False
            self.initial = job = eng.read_journal()
            self.assertEqual(job['phase'], checkpoint)
            self.assertEqual(self.lab.actions, ['write', 'apply', 'write'])
            self.assertEqual(self.lab.values, f.before)
            self.assertEqual(self.live, job['target'])
            self.assertNotEqual(self.live, f.before)
            self.assertEqual(f.gate.status(None), 'absent')
            self.budget = f.engine().budget_digest()
            if quantum:
                self.assertEqual(list(self.lab.exchanges[-1]), job['new'])
                self.lab.exchanges.clear()
            f.checks.clear()
            try:
                yield f
            finally:
                self.doCleanups()

    def retire(self, role=0, issue='inactive'):
        f = self.f
        if issue == 'blocked':
            eng = f.engine()
            eng.state['blocked']['|'.join(f.pair)] = self.lab.now + 7200
            eng.persist()
            return
        load = self.lab.load

        def changed(*args, **kwargs):
            cat = load(*args, **kwargs)
            relay, = [r for r in cat['relays'] if r['hostname'] == f.pair[role]]
            if issue == 'inactive':
                relay['active'] = False
            elif issue == 'removed':
                cat['relays'].remove(relay)
            elif issue == 'key':
                relay['pubkey'] = 'synthetic-new-identity'
            elif issue == 'address':
                relay['ipv4_addr_in'] = '192.0.2.242'
            else:
                raise AssertionError(issue)
            cat['version'] = 'b' * 64
            return cat

        self.lab.load = changed

    def assert_pending(self, status='loaded'):
        eng = self.f.engine()
        self.assertEqual(self.lab.actions, ['write', 'apply', 'write'])
        self.assertEqual(getattr(self.lab, 'exchanges', []), [])
        self.assertEqual(self.lab.values, self.f.before)
        self.assertEqual(eng.state['good'], self.f.before)
        self.assertEqual(eng.read_journal()['next_rev'], self.initial['next_rev'])
        self.assertEqual(eng.budget_digest(), self.budget)
        self.assertEqual(self.f.gate.status(None), status)
        self.assertNotIn('release', self.f.gate.trace)

    def hold(self):
        for _ in range(2):
            self.assertNotEqual(call_code(self.f.engine().recover), 'ok')
            self.assert_pending()
        self.assertEqual(self.f.gate.states, {'C/tcp'})
        eng = self.f.engine()
        self.assertEqual(eng.journal_status(eng.inspect())['gate_status'], 'loaded')
        before = eng.store.read(eng.journal), eng.store.read(eng.key), list(self.f.gate.trace)
        offer = self.service.inspect_journal(*self.args)
        self.assertEqual(offer, self.service.inspect_journal(*self.args))
        self.assertEqual(before, (eng.store.read(eng.journal), eng.store.read(eng.key), self.f.gate.trace))
        self.assertEqual(offer['failed'], self.initial['new'])
        self.assertNotIn('pubkey', str(offer))
        return offer

    def assert_closed(self, values):
        eng = self.f.engine()
        self.assertEqual(self.f.gate.status(None), 'absent')
        self.assertEqual(values, self.live)
        self.assertEqual(values, self.lab.values)
        self.assertEqual(values, eng.state['good'])
        self.assertFalse(eng.state.get('critical'))
        self.assertFalse(eng.store.read(eng.journal))
        self.assertEqual(self.f.gate.trace.count('release'), 1)
        before = eng.state.copy(), list(self.lab.actions)
        self.f.engine().recover()
        self.assertEqual(before, (self.f.engine().state, self.lab.actions))

    def test_return_after_lost_reply_and_after_stage(self):
        for checkpoint in ('rollback', 'reverted'):
            for multi, role in ((False, 0), (True, 0), (True, 1)):
                for retire in (True, False):
                    with self.interrupted(checkpoint, multi=multi, role=role, retire=retire) as f:
                        if retire:
                            self.retire(role)
                            self.hold()
                            self.assertEqual(self.live, self.initial['target'])
                        else:
                            f.engine().recover()
                            f.engine().recover()
                            self.assertEqual(self.live, f.before)
                            self.assertEqual(f.checks, [(f.before, True)])
                            self.assertEqual(self.lab.actions, ['write', 'apply', 'write', 'apply'])
                            self.assertEqual(f.gate.status(None), 'absent')
                            self.assertFalse(f.engine().store.read(f.engine().journal))

    def test_blocked_removed_and_changed_identities(self):
        for pq in (False, True):
            for role, issue in ((0, 'blocked'), (0, 'address'), (0, 'removed'), (1, 'removed'),
                                (0, 'key'), (1, 'key'), (1, 'inactive')):
                with self.interrupted(quantum=pq, role=role, issue=issue):
                    self.retire(role, issue)
                    self.hold()

    def test_return_already_active_or_foreign(self):
        for pq in (False, True):
            for foreign in (True, False):
                with self.interrupted(quantum=pq, foreign=foreign) as f:
                    self.live = None if foreign else f.before
                    for _ in range(2):
                        self.assertEqual(call_code(f.engine().recover), 'runtime_peer' if foreign else 'ok')
                    if foreign:
                        self.assert_pending('absent')
                    else:
                        self.assertEqual(f.checks, [(f.before, True)])
                        self.assertFalse(f.engine().store.read(f.engine().journal))
                    self.assertEqual(self.lab.actions, ['write', 'apply', 'write'])
                    self.assertEqual(getattr(self.lab, 'exchanges', []), [])

    def test_unavailable_catalogue_then_resume_eligible_return(self):
        for error in (ValueError('catalog_missing'), ValueError('catalog_stale'), OSError('synthetic')):
            with self.interrupted(error=error) as f:
                with patch.object(self.lab, 'load', side_effect=error):
                    for _ in range(2):
                        with self.assertRaises(ValueError):
                            f.engine().recover()
                        self.assert_pending()
                self.service.resume_journal(*self.args)
                self.assertEqual(f.checks, [(f.before, True)])
                self.assert_closed(f.before)
                self.assertEqual(self.lab.actions, ['write', 'apply', 'write', 'apply'])

    def test_no_peer_or_release_with_changed_evidence(self):
        for wrong in ('revision', 'profile', 'binding', 'fingerprint', 'budget'):
            with self.interrupted(wrong=wrong) as f:
                if wrong == 'revision':
                    self.lab.rev += 1
                elif wrong == 'profile':
                    self.lab.rows[f.key]['active']['instance'] += 1
                elif wrong == 'binding':
                    eng = f.engine()
                    eng.state['relay_binding']['scope'] = 'a' * 64
                    eng.persist()
                elif wrong == 'fingerprint':
                    self.lab.fingerprint = 'different'
                else:
                    eng = f.engine()
                    eng.state['backoff'] = dict(repairs=[self.lab.now])
                    eng.persist()
                for _ in range(2):
                    with self.assertRaises(ValueError):
                        f.engine().recover()
                self.assertTrue(f.engine().store.read(f.engine().journal))
                self.assertEqual(self.lab.actions, ['write', 'apply', 'write'])
                self.assertNotIn('release', f.gate.trace)

    def test_reboot_rechecks_gate_and_states_before_resume(self):
        for failure in ('states', 'reload'):
            with self.interrupted(failure=failure) as f:
                self.retire()
                f.gate.failure = failure
                with self.assertRaisesRegex(ValueError, 'gate_unconfirmed'):
                    f.engine().recover()
                self.assert_pending('unconfirmed')
                f.gate.failure = None
                for path in f.engine().store.run.glob('*.json'):
                    path.unlink()
                with self.assertRaisesRegex(ValueError, 'blocked'):
                    self.service.resume_journal(*self.args)
                self.assert_pending()
                f.gate.loaded = None
                f.gate.states.add('A/tcp')
                with self.assertRaisesRegex(ValueError, 'blocked'):
                    self.service.resume_journal(*self.args)
                self.assert_pending()
                self.lab.now += 3601
                self.service.resume_journal(*self.args)
                self.assert_closed(self.initial['target'])

    def test_partial_new_evidence_is_not_a_legacy_permission(self):
        for field in ('owner', 'fingerprint', 'native_rev', 'relay_binding'):
            with self.interrupted(field=field) as f:
                eng = f.engine()
                job = eng.read_journal()
                del job[field]
                eng.stage(job, job['phase'])
                with self.assertRaisesRegex(ValueError, 'invalid_journal|ownership_unknown'):
                    f.engine().recover()
                self.assertEqual(self.lab.actions, ['write', 'apply', 'write'])
                self.assertTrue(eng.store.read(eng.journal))
                self.assertNotIn('release', f.gate.trace)

    def test_independent_live_target_proof_before_synchronizing_and_opening(self):
        for pq in (False, True):
            with self.interrupted(quantum=pq) as f:
                self.retire()
                self.hold()
                with self.assertRaisesRegex(ValueError, 'blocked'):
                    self.service.resume_journal(*self.args)
                self.lab.now += 3601
                self.lab.fail = ['exit_mismatch']
                with self.assertRaisesRegex(ValueError, 'commit_unverified'):
                    self.service.resume_journal(*self.args)
                self.assert_pending()
                self.lab.fail = [None, 'exit_mismatch']
                with self.assertRaisesRegex(ValueError, 'commit_unverified'):
                    self.service.resume_journal(*self.args)
                self.assertEqual(f.gate.status(None), 'loaded')
                self.assertEqual(self.lab.values, self.initial['target'])
                self.assertEqual(f.engine().state['good'], f.before)
                self.service.resume_journal(*self.args)
                self.assert_closed(self.initial['target'])
                self.assertEqual(f.engine().budget_digest(), self.budget)
                self.assertEqual(self.lab.actions, ['write', 'apply', 'write', 'write'])
                self.assertEqual(getattr(self.lab, 'exchanges', []), [])

    def replace(self, offer):
        f = self.f
        choice = f.engine().rank(self.lab.load(self.lab.now)['relays'], tuple(offer['failed']), True)[0]
        self.lab.entry_online = lambda *a: True
        target = dict(entry=choice['entry'])
        if f.engine().p['multihop']:
            target['exit'] = choice['exit']
        return self.service.replace_journal(*self.args, offer['challenge'], offer['catalog'], target, confirm=True)

    def test_replacement_binds_both_images_and_consumes_child_confirmation(self):
        for pq in (False, True):
            for charged in (False, True):
                with self.interrupted(quantum=pq, charged=charged) as f:
                    self.retire()
                    offer = self.hold()
                    self.live = f.before
                    with self.assertRaisesRegex(ValueError, 'journal_changed|runtime_peer'):
                        self.replace(offer)
                    self.live = self.initial['target']
                    self.assert_pending()
                    native = self.service.native

                    def stop(op, **kwargs):
                        if op == 'write':
                            raise base.Crash()
                        return native(op, **kwargs)

                    with patch.object(self.service, 'native', stop), self.assertRaises(base.Crash):
                        if charged:
                            self.replace(offer)
                        else:
                            with patch('engine.Engine.charge_repair', side_effect=base.Crash):
                                self.replace(offer)
                    self.service.resume_journal(*self.args)
                    self.assertEqual(self.lab.actions, ['write', 'apply', 'write'])
                    self.assertEqual(f.gate.status(None), 'loaded')
                    self.assertEqual(len(f.engine().state.get('backoff', {}).get('repairs', [])), int(charged))
                    with self.assertRaisesRegex(ValueError, 'journal_changed'):
                        self.replace(offer)
                    self.lab.now += 901
                    second = self.service.inspect_journal(*self.args)
                    self.assertTrue(self.replace(second)['verified'])
                    self.assert_closed(self.lab.values)
                    self.assertNotIn(self.live, (self.initial['target'], f.before))
                    self.assertEqual(self.lab.actions, ['write', 'apply', 'write', 'write', 'repair'])
                    self.assertEqual(len(f.engine().state['backoff']['repairs']), 1 + int(charged))

    def test_client_retest_does_not_authorize_an_opening(self):
        with self.interrupted() as f:
            self.retire()
            self.hold()
            eng = f.engine()
            observed = dict(eng.state['records'][0], scenario='silent', device='A', result='leak')
            clientchecks.observe(eng.state, f.key, observed)
            eng.persist()
            self.lab.now += 3601
            with self.assertRaisesRegex(ValueError, 'routing_conflict'):
                self.service.resume_journal(*self.args)
            self.assert_pending()
            self.assertTrue(f.engine().state['client_checks']['open'])

    def test_existing_retest_allows_only_the_additional_block(self):
        with self.interrupted() as f:
            self.retire()
            eng = f.engine()
            observed = dict(eng.state['records'][0], scenario='silent', device='A', result='leak')
            clientchecks.observe(eng.state, f.key, observed)
            eng.persist()
            self.lab.now += 3601
            for _ in range(2):
                with self.assertRaisesRegex(ValueError, 'routing_conflict'):
                    f.engine().recover(console=True)
                self.assert_pending()
                self.assertTrue(f.engine().state['client_checks']['open'])

    def test_sync_model_crash_before_and_after_write_or_before_unlink(self):
        for fault in ('intent', 'reply', 'reply_and_edit', 'release', 'receipt'):
            with self.interrupted(fault=fault) as f:
                self.retire()
                self.hold()
                self.lab.now += 3601
                eng = f.engine()
                native, write = self.service.native, eng.store.write

                def stop(op, **kwargs):
                    if op == 'write':
                        if fault == 'intent':
                            raise base.Crash()
                        result = native(op, **kwargs)
                        if fault.startswith('reply'):
                            raise base.Crash()
                        return result
                    return native(op, **kwargs)

                def crash(name, value, volatile=False):
                    if fault == 'receipt' and name == eng.journal and value is None:
                        raise base.Crash()
                    write(name, value, volatile)

                if fault == 'release':
                    f.gate.failure = 'release'
                with patch.object(self.service, 'native', stop), patch.object(eng.store, 'write', crash), \
                        self.assertRaises(ValueError if fault == 'release' else base.Crash):
                    self.service.resume_journal(*self.args)
                if fault == 'release':
                    self.assertEqual(eng.read_journal()['phase'], 'opening')
                    f.gate.failure = None
                if fault == 'receipt':
                    self.assertEqual(f.engine().state['closed']['tx'], self.initial['next_rev'])
                    self.assertEqual(f.gate.status(None), 'absent')
                else:
                    self.assertEqual(f.gate.status(None), 'loaded')
                    self.assertEqual(f.engine().state['good'], f.before)
                if fault == 'reply_and_edit':
                    self.lab.rev += 1
                    with self.assertRaisesRegex(ValueError, 'revision_conflict'):
                        self.service.resume_journal(*self.args)
                    self.assertEqual(f.gate.status(None), 'loaded')
                    self.assertTrue(eng.store.read(eng.journal))
                else:
                    if fault != 'receipt':
                        self.service.resume_journal(*self.args)
                    for _ in range(2):
                        f.engine().recover()
                    self.assertEqual(self.lab.values, f.engine().state['good'])
                    self.assertEqual(f.gate.status(None), 'absent')
                    self.assertFalse(eng.store.read(eng.journal))
                    self.assertEqual(f.gate.trace.count('release'), 1 + int(fault == 'release'))
                    self.assertEqual(f.engine().state['closed']['tx'], self.initial['next_rev'])
                self.assertEqual(self.lab.actions, ['write', 'apply', 'write', 'write'])
                self.assertEqual(f.engine().budget_digest(), self.budget)

    def test_return_opening_retry_revalidates_eligibility_and_exit(self):
        for pq in (False, True):
            with self.interrupted(quantum=pq) as f:
                f.gate.failure = 'release'
                with self.assertRaisesRegex(ValueError, 'gate_unconfirmed'):
                    f.engine().recover()
                self.assertEqual(f.engine().read_journal()['phase'], 'opening')
                self.assertEqual(self.live, f.before)
                actions = self.lab.actions.copy()
                exchanges = list(getattr(self.lab, 'exchanges', []))
                f.gate.failure = None
                load = self.lab.load
                self.retire()
                with self.assertRaisesRegex(ValueError, 'reassign_failed'):
                    self.service.resume_journal(*self.args)
                self.assertEqual(f.gate.status(None), 'loaded')
                self.lab.load = load
                self.service.resume_journal(*self.args)
                self.assertEqual(self.lab.actions, actions)
                self.assertEqual(getattr(self.lab, 'exchanges', []), exchanges)
                self.assertEqual(f.checks, [(f.before, True)] * 2)
                self.assertEqual(f.gate.status(None), 'absent')
                self.assertFalse(f.engine().store.read(f.engine().journal))

    def test_pq_missing_helper_mtu_drift_and_inert_marker_never_pass(self):
        for fault in ('helper', 'mtu', 'marker', 'entry', 'exit'):
            with self.interrupted(quantum=True, fault=fault) as f:
                self.retire()
                self.hold()
                self.lab.now += 3601
                if fault == 'helper':
                    self.enterContext(patch('quantum.available', return_value=False))
                elif fault == 'mtu':
                    self.lab.runtime_mtu += 1
                elif fault == 'marker':
                    self.lab.running = False
                else:
                    load = self.lab.load

                    def changed(*args, **kwargs):
                        cat = load(*args, **kwargs)
                        name = self.initial['new'][int(fault == 'exit')]
                        for relay in cat['relays']:
                            if relay['hostname'] == name:
                                relay['pubkey'] = 'another-synthetic-identity'
                        return cat

                    self.lab.load = changed
                with self.assertRaisesRegex(ValueError, 'quantum_unavailable|quantum_mtu|runtime_peer|commit_forbidden'):
                    self.service.resume_journal(*self.args)
                self.assert_pending()
                self.assertFalse(f.checks)

    def test_child_write_lost_reply_keeps_b_as_runtime_without_recharging(self):
        for pq in (False, True):
            with self.interrupted(quantum=pq) as f:
                self.retire()
                offer = self.hold()
                self.lab.crash = 'write'
                with self.assertRaises(base.Crash):
                    self.replace(offer)
                self.lab.crash = None
                self.assertEqual(self.live, self.initial['target'])
                self.assertNotEqual(self.lab.values, self.live)
                self.assertEqual(f.gate.status(None), 'loaded')
                with self.assertRaisesRegex(ValueError, 'reassign_failed'):
                    f.engine().recover()
                self.service.resume_journal(*self.args)
                self.assert_closed(self.lab.values)
                self.assertEqual(len(f.engine().state['backoff']['repairs']), 1)
                self.assertEqual(self.lab.actions, ['write', 'apply', 'write', 'write', 'repair'])

    def test_second_replacement_canceled_before_write_restores_first_child(self):
        with self.interrupted() as f:
            self.retire()
            offer = self.hold()
            self.lab.fail = ['exit_mismatch']
            with self.assertRaisesRegex(ValueError, 'reassign_failed'):
                self.replace(offer)
            failed = f.engine().read_journal()
            self.assertEqual(failed['phase'], 'applied')
            self.lab.now += 901
            second = self.service.inspect_journal(*self.args)
            with patch('engine.Engine.charge_repair', side_effect=base.Crash), self.assertRaises(base.Crash):
                self.replace(second)
            self.service.resume_journal(*self.args)
            restored = self.service.inspect_journal(*self.args)
            self.assertEqual(restored['failed'], failed['new'])
            self.assertNotEqual(second['challenge'], restored['challenge'])
            self.assertEqual(f.gate.status(None), 'loaded')
            self.assertEqual(self.live, failed['target'])
            self.lab.now += 3601
            self.service.resume_journal(*self.args)
            self.assert_closed(failed['target'])
            self.assertEqual(self.lab.actions, ['write', 'apply', 'write', 'write', 'repair'])
            self.assertEqual(len(f.engine().state['backoff']['repairs']), 1)

    def test_activation_uses_active_return_and_draft_target_independently(self):
        for checkpoint in ('rollback', 'reverted'):
            for result in ('return', 'resume', 'replace'):
                with self.interrupted(checkpoint, multi=False, activate=True, result=result) as f:
                    old = f.engine().row
                    self.assertNotEqual(old['active'], old['draft'])
                    self.assertEqual(old['draft']['entry_hosts'], [self.initial['new'][0]])
                    if result == 'return':
                        f.gate.failure = 'release'
                        with self.assertRaisesRegex(ValueError, 'gate_unconfirmed'):
                            f.engine().recover()
                        self.assertTrue(f.engine().read_journal()['returning'])
                        self.assertEqual(f.gate.status(None), 'loaded')
                        f.gate.failure = None
                        self.service.resume_journal(*self.args)
                        self.assertEqual(self.live, f.before)
                        self.assertEqual(self.lab.actions, ['write', 'apply', 'write', 'apply'])
                    else:
                        self.retire()
                        offer = self.hold()
                        self.lab.now += 3601
                        if result == 'resume':
                            check = self.lab.check

                            def verify(p, *args, **kwargs):
                                self.assertEqual(p, old['draft'])
                                return check(p, *args, **kwargs)

                            with patch.object(self.lab, 'check', verify):
                                self.service.resume_journal(*self.args)
                            self.assertEqual(f.engine().row['active'], old['draft'])
                            self.assertEqual(self.live, self.initial['target'])
                            self.assertEqual(self.lab.actions, ['write', 'apply', 'write', 'write'])
                        else:
                            with patch('engine.Engine.charge_repair', side_effect=base.Crash), self.assertRaises(base.Crash):
                                self.replace(offer)
                            self.service.resume_journal(*self.args)
                            self.assert_pending()
                            self.replace(self.service.inspect_journal(*self.args))
                            self.assertNotIn(self.live, (self.initial['target'], f.before))
                            self.assertEqual(len(f.engine().state['backoff']['repairs']), 1)
                    if result != 'resume':
                        self.assertEqual(f.engine().row, old)
                    self.assertEqual(f.engine().state['good'], self.live)
                    self.assertEqual(f.gate.status(None), 'absent')
                    self.assertFalse(f.engine().store.read(f.engine().journal))

    def test_activation_rechecks_draft_before_sync_and_after_interrupted_opening(self):
        with self.interrupted(multi=False, activate=True) as f:
            self.retire()
            self.hold()
            self.lab.now += 3601
            row = self.lab.rows[f.key]
            old = row['draft']
            row['draft'] = row['active']
            with self.assertRaisesRegex(ValueError, 'ownership_unknown'):
                self.service.resume_journal(*self.args)
            row['draft'] = old
            self.assert_pending()
            f.gate.failure = 'release'
            with self.assertRaisesRegex(ValueError, 'gate_unconfirmed'):
                self.service.resume_journal(*self.args)
            self.assertEqual(f.engine().read_journal()['phase'], 'opening')
            self.assertEqual(f.gate.status(None), 'loaded')
            self.assertNotEqual(row['active'], old)
            f.gate.failure = None
            self.service.resume_journal(*self.args)
            self.assertEqual(f.engine().row['active'], old)
            self.assertEqual(f.engine().state['good'], self.live)
            self.assertEqual(f.gate.status(None), 'absent')
            self.assertFalse(f.engine().store.read(f.engine().journal))

    def test_retired_saved_child_allows_only_a_bound_replacement(self):
        for pq in (False, True):
            with self.interrupted(quantum=pq) as f:
                self.retire()
                offer = self.hold()
                # Expire B's ban before D, keeping C and D inside one hour.
                self.lab.now += 3000
                self.lab.crash = 'write'
                with self.assertRaises(base.Crash):
                    self.replace(offer)
                self.lab.crash = None
                child = f.engine().read_journal()
                self.assertEqual(child['target'], self.lab.values)
                self.assertEqual(self.live, self.initial['target'])
                with self.assertRaisesRegex(ValueError, 'reassign_failed'):
                    f.engine().recover()
                self.assertEqual(f.engine().read_journal()['phase'], 'written')
                load = self.lab.load

                def retire_child(*args, **kwargs):
                    cat = load(*args, **kwargs)
                    cat['version'] = 'c' * 64
                    for relay in cat['relays']:
                        if relay['hostname'] == child['new'][0]:
                            relay['active'] = False
                    return cat

                self.lab.load = retire_child
                self.lab.now += 901
                with self.assertRaisesRegex(ValueError, 'commit_forbidden'):
                    self.service.resume_journal(*self.args)
                self.assertEqual(f.gate.status(None), 'loaded')
                offer = self.service.inspect_journal(*self.args)
                self.assertEqual(offer['failed'], child['new'])
                self.live = None
                with self.assertRaisesRegex(ValueError, 'runtime_peer'):
                    self.replace(offer)
                self.live = self.initial['target']
                with patch('engine.Engine.charge_repair', side_effect=base.Crash), self.assertRaises(base.Crash):
                    self.replace(offer)
                self.service.resume_journal(*self.args)
                self.assertEqual(f.gate.status(None), 'loaded')
                self.assertEqual(f.engine().read_journal()['next_rev'], child['next_rev'])
                self.assertEqual(self.lab.actions, ['write', 'apply', 'write', 'write'])
                self.assertEqual(len(f.engine().state['backoff']['repairs']), 1)
                second = self.service.inspect_journal(*self.args)
                self.assertNotEqual(second['challenge'], offer['challenge'])
                self.replace(second)
                self.assert_closed(self.lab.values)
                self.assertNotIn(self.live, (f.before, self.initial['target'], child['target']))
                self.assertEqual(self.lab.actions, ['write', 'apply', 'write', 'write', 'write', 'repair'])
                self.assertEqual(f.engine().state['backoff']['repairs'], [self.lab.now - 901, self.lab.now])

    def test_draft_change_during_live_proof_never_authorizes_sync(self):
        for pq in (False, True):
            with self.interrupted(multi=False, activate=True, quantum=pq) as f:
                self.retire()
                self.hold()
                self.lab.now += 3601
                check = self.lab.check
                row = self.lab.rows[f.key]
                draft = row['draft']

                def changed(*args, **kwargs):
                    result = check(*args, **kwargs)
                    row['draft'] = row['active']
                    return result

                with patch.object(self.lab, 'check', changed), self.assertRaisesRegex(ValueError, 'ownership_unknown'):
                    self.service.resume_journal(*self.args)
                row['draft'] = draft
                self.assert_pending()

    def test_reload_during_live_proof_does_not_authorize_model_write(self):
        for fault in ('catalog', 'runtime', 'gate', 'budget'):
            with self.interrupted(fault=fault) as f:
                self.retire()
                self.hold()
                self.lab.now += 3601
                check, load = self.lab.check, self.lab.load

                def changed(*args, **kwargs):
                    result = check(*args, **kwargs)
                    if fault == 'catalog':
                        with self.service.store.lock('publication'):
                            self.lab.load = lambda *a, **k: dict(load(*a, **k), version='c' * 64)
                    elif fault == 'runtime':
                        self.live = None
                    elif fault == 'gate':
                        f.gate.loaded = None
                    else:
                        eng = f.engine()
                        eng.state['backoff'] = dict(repairs=[self.lab.now])
                        eng.persist()
                    return result

                self.lab.check = changed
                with self.assertRaises(ValueError):
                    self.service.resume_journal(*self.args)
                self.assertEqual(self.lab.actions, ['write', 'apply', 'write'])
                self.assertEqual(self.lab.values, f.before)
                self.assertNotIn('release', f.gate.trace)

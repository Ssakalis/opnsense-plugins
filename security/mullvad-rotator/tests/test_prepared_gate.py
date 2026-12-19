"""Restoring an existing hold after a confirmed child stopped before its write."""
from contextlib import contextmanager
import unittest
from unittest.mock import patch

import clientchecks
import test_clientgate as pf
import test_engine as base
import test_interrupted_return as scenario
from test_recovery_upgrade import call_code

# The filter fixture names clients independently of relay roles A, B and C.
SELECTED, CONTROL = 'A/tcp', 'C/tcp'


class PreparedGate(unittest.TestCase):
    @contextmanager
    def stopped(self, charged, pq=False, **case):
        self.t = t = scenario.InterruptedReturn()
        with t.interrupted(quantum=pq, charged=charged, **case) as f:
            self.f, self.gate = f, f.gate
            t.retire()
            self.offer = t.hold()
            self.stop_child(charged)
            yield

    def stop_child(self, charged):
        t = self.t
        native = t.service.native

        def stop(op, **args):
            if op == 'write':
                raise base.Crash()
            return native(op, **args)

        with patch.object(t.service, 'native', stop), self.assertRaises(base.Crash):
            if charged:
                t.replace(self.offer)
            else:
                with patch('engine.Engine.charge_repair', side_effect=base.Crash):
                    t.replace(self.offer)
        e = self.f.engine()
        self.child = e.read_journal()
        self.parent = self.child['parent']
        self.assertEqual(self.child['phase'], 'prepared')
        self.assertEqual(self.child['old'], self.f.before)
        self.assertEqual(self.child['gate'], self.gate.saved)
        self.assertEqual(self.gate.status(None), 'loaded')
        self.budget = e.budget_digest()
        self.charged = charged
        self.assertEqual(e.state['critical_tx'], (self.child if charged else self.parent)['next_rev'])

    def resume(self):
        return call_code(self.t.service.resume_journal, *self.t.args)

    def protected(self, attempts=None):
        e = self.f.engine()
        job = e.read_journal()
        self.assertEqual(job['next_rev'], self.parent['next_rev'])
        self.assertEqual(job['phase'], 'reverted')
        self.assertEqual(job['abandoned_child'], self.child['next_rev'])
        self.assertEqual(e.state['critical_tx'], job['next_rev'])
        self.assertEqual(self.t.lab.actions, ['write', 'apply', 'write'])
        self.assertEqual(getattr(self.t.lab, 'exchanges', []), [])
        self.assertEqual(self.t.lab.values, self.f.before)
        self.assertEqual(self.t.live, self.t.initial['target'])
        self.assertEqual(e.state['good'], self.f.before)
        self.assertEqual(self.gate.saved, self.parent['gate'])
        self.assertEqual(self.gate.states, {CONTROL})
        self.assertEqual(self.gate.status(None), 'loaded')
        self.assertNotIn('release', self.gate.trace)
        self.assertEqual(e.budget_digest(), self.budget)
        self.assertTrue(e.journal_budget(job))
        self.assertEqual(len(e.state.get('backoff', {}).get('repairs', [])),
                         int(self.charged) if attempts is None else attempts)

    def matrix(self, fault):
        for pq in (False, True):
            for charged in (False, True):
                with self.subTest(pq=pq, charged=charged, fault=fault), self.stopped(charged, pq):
                    t, g = self.t, self.gate
                    if fault in ('reload', 'restored'):
                        g.loaded = None
                    if fault in ('states', 'restored'):
                        g.states.add(SELECTED)
                    if fault == 'restored':
                        g.failure = 'reload'
                        self.assertEqual(self.resume(), 'gate_unconfirmed')
                        self.assertEqual(self.f.engine().read_journal(), self.child)
                        g.failure = None
                        g.loaded = g.saved
                        g.states = {CONTROL}
                    offset = len(g.trace)
                    self.assertEqual(self.resume(), 'ok')
                    self.protected()
                    self.assertEqual(self.resume(), 'blocked')
                    self.protected()
                    self.assertEqual(g.trace[offset:], ['arm'] if fault in ('reload', 'states') else [])
                    with patch.object(t.service.store, 'write', side_effect=AssertionError('inspection wrote')):
                        offer = t.service.inspect_journal(*t.args)
                        self.assertEqual(t.service.inspect_journal(*t.args), offer)
                    self.assertNotEqual(offer['challenge'], self.offer['challenge'])
                    with self.assertRaisesRegex(ValueError, 'journal_changed'):
                        t.replace(self.offer)
                    self.protected()

    def test_control_unchanged_filter(self):
        self.matrix('none')

    def test_control_filter_already_recovered(self):
        self.matrix('restored')

    def test_lost_filter_before_child_cancel(self):
        self.matrix('reload')

    def test_matching_state_before_child_cancel(self):
        self.matrix('states')

    def test_journal_charge_before_profile_write_is_still_uncharged(self):
        with self.stopped(False):
            e = self.f.engine()
            write = e.store.write

            def stop(key, value, volatile=False):
                if key == e.key and not volatile:
                    raise base.Crash()
                write(key, value, volatile)

            e.repair_cycle = self.child['repair_cycle']
            with patch.object(e.store, 'write', stop), self.assertRaises(base.Crash):
                e.charge_repair(self.child)
            job = e.read_journal()
            self.assertNotEqual(job['charged_budget'], self.budget)
            self.assertEqual(job['prior_budget'], self.budget)
            self.gate.loaded = None
            self.assertEqual(self.resume(), 'ok')
            self.protected()
            with self.assertRaisesRegex(ValueError, 'journal_changed'):
                self.t.replace(self.offer)

    def test_saved_child_after_lost_reply_and_lost_filter_is_not_canceled(self):
        for pq in (False, True):
            t = scenario.InterruptedReturn()
            with self.subTest(pq=pq), t.interrupted(quantum=pq) as f:
                t.retire()
                offer = t.hold()
                t.lab.crash = 'write'
                with self.assertRaises(base.Crash):
                    t.replace(offer)
                t.lab.crash = None
                child = f.engine().read_journal()
                self.assertEqual(child['phase'], 'prepared')
                self.assertEqual(t.lab.values, child['target'])
                self.assertEqual(t.live, t.initial['target'])
                f.gate.loaded = None
                f.gate.states.add(SELECTED)
                with self.assertRaisesRegex(ValueError, 'reassign_failed'):
                    f.engine().recover()
                resumed = f.engine().read_journal()
                self.assertEqual(resumed['phase'], 'written')
                self.assertEqual(resumed['next_rev'], child['next_rev'])
                self.assertEqual(f.gate.status(None), 'loaded')
                self.assertEqual(f.gate.states, {CONTROL})
                self.assertNotIn('release', f.gate.trace)
                t.service.resume_journal(*t.args)
                t.assert_closed(child['target'])
                self.assertEqual(len(f.engine().state['backoff']['repairs']), 1)
                self.assertEqual(t.lab.actions, ['write', 'apply', 'write', 'write', 'repair'])

    def test_failed_reload_or_state_cleanup_retains_prepared_child(self):
        for fault in ('reload', 'states'):
            for charged in (False, True):
                with self.subTest(fault=fault, charged=charged), self.stopped(charged):
                    self.gate.failure = fault
                    self.gate.loaded = None
                    self.gate.states.add(SELECTED)
                    self.assertEqual(self.resume(), 'gate_unconfirmed')
                    self.assertEqual(self.f.engine().read_journal(), self.child)
                    self.assertEqual(self.gate.saved, self.parent['gate'])
                    self.assertIn(CONTROL, self.gate.states)
                    self.assertEqual(self.f.engine().budget_digest(), self.budget)
                    self.gate.failure = None
                    self.assertEqual(self.resume(), 'ok')
                    self.protected()

    def test_unrelated_or_inconsistent_evidence_never_arms(self):
        for charged in (False, True):
            for fault in ('parent_phase', 'parent_owner', 'child_owner', 'fingerprint', 'marker', 'token',
                          'profile', 'native', 'runtime', 'tx', 'budget', 'parent_budget', 'binding', 'child_binding', 'old'):
                with self.subTest(fault=fault, charged=charged), self.stopped(charged):
                    e = self.f.engine()
                    job = e.read_journal()
                    p = job['parent']
                    self.gate.loaded = None
                    if fault == 'parent_phase':
                        p['phase'] = 'unknown'
                    elif fault == 'parent_owner':
                        p['owner'] = 'f' * 64
                    elif fault == 'child_owner':
                        job['owner'] = 'f' * 64
                    elif fault == 'fingerprint':
                        p['fingerprint'] = 'different'
                    elif fault == 'marker':
                        self.gate.saved = 'c' * 32
                    elif fault == 'token':
                        p['gate'] = 'e' * 32
                    elif fault == 'profile':
                        p['rev'] = 'f' * 32
                    elif fault == 'native':
                        self.t.lab.rev += 1
                    elif fault == 'runtime':
                        self.t.live = None
                    elif fault == 'tx':
                        e.state['critical_tx'] = 'd' * 32
                        e.persist()
                    elif fault == 'budget':
                        job['charged_budget' if charged else 'prior_budget'] = 'f' * 64
                    elif fault == 'parent_budget':
                        p['prior_budget'] = 'f' * 64
                    elif fault == 'binding':
                        p['relay_binding']['scope'] = 'e' * 64
                    elif fault == 'child_binding':
                        job['relay_binding']['scope'] = 'd' * 64
                    elif fault == 'old':
                        p['old'] = p['target']
                    e.stage(job, 'prepared')
                    before = self.gate.trace.copy(), self.gate.saved
                    self.assertNotEqual(self.resume(), 'ok')
                    self.assertEqual(before, (self.gate.trace, self.gate.saved))
                    self.assertEqual(e.store.read(e.journal)['payload'], job)
                    self.assertEqual(self.t.lab.actions, ['write', 'apply', 'write'])

    def test_retest_veto_allows_rearming_but_no_peer_change(self):
        for charged in (False, True):
            with self.subTest(charged=charged), self.stopped(charged):
                e = self.f.engine()
                observed = dict(e.state['records'][0], scenario='silent', device='A', result='leak')
                clientchecks.observe(e.state, e.key, observed)
                e.persist()
                self.gate.loaded = None
                self.assertEqual(self.resume(), 'ok')
                self.protected()
                self.t.lab.now += 3601
                self.assertEqual(self.resume(), 'routing_conflict')
                self.assertTrue(self.f.engine().state['client_checks']['open'])
                self.protected()

    def test_budget_change_during_confirmation_never_restores_stale_parent(self):
        for charged in (False, True):
            with self.subTest(charged=charged), self.stopped(charged):
                check = self.gate.check
                e = self.f.engine()

                def drift(job, inv):
                    check(job, inv)
                    e.state['backoff'] = dict(streak=6)
                    e.persist()

                with patch.object(self.gate, 'check', drift):
                    self.assertEqual(self.resume(), 'invalid_journal')
                self.assertEqual(self.f.engine().state['backoff'], dict(streak=6))
                self.assertEqual(e.read_journal(), self.child)
                self.assertNotIn('release', self.gate.trace)

    def test_change_during_filter_scan_prevents_rearm(self):
        for fault in ('budget', 'peer', 'marker'):
            with self.subTest(fault=fault), self.stopped(True):
                e = self.f.engine()
                before = self.gate.trace.copy()
                status = self.gate.status
                self.gate.loaded = None

                def drift(inv):
                    result = status(inv)
                    if fault == 'budget':
                        e.state['backoff'] = dict(streak=6)
                        e.persist()
                    elif fault == 'peer':
                        self.t.live = None
                    else:
                        self.gate.saved = 'c' * 32
                    return result

                with patch.object(self.gate, 'status', drift):
                    self.assertNotEqual(self.resume(), 'ok')
                self.assertEqual(self.gate.trace, before)
                self.assertEqual(e.read_journal(), self.child)

    def test_after_reload_revalidate_the_runtime_and_active_configuration(self):
        for fault in ('profile', 'peer', 'journal', 'guard', 'revision'):
            with self.subTest(fault=fault), self.stopped(True):
                self.gate.loaded = None
                e = self.f.engine()
                arm = self.gate.arm

                def drift(job, inv):
                    arm(job, inv)
                    if fault == 'peer':
                        self.t.live = None
                    elif fault == 'profile':
                        self.t.lab.rows[e.key]['rev'] = 'f' * 32
                    elif fault == 'journal':
                        e.stage(dict(job, next_rev='f' * 32), 'prepared')
                    elif fault == 'guard':
                        self.t.lab.rows[e.key]['guard']['lan'] = 'other'
                    elif fault == 'revision':
                        self.t.lab.rev += 1

                with patch.object(self.gate, 'arm', drift):
                    self.assertNotEqual(self.resume(), 'ok')
                self.assertEqual(e.store.read(e.journal)['payload']['phase'], 'prepared')
                self.assertNotIn('release', self.gate.trace)
                self.assertEqual(self.t.lab.actions, ['write', 'apply', 'write'])

    def test_restart_across_each_parent_write_keeps_exact_charge(self):
        for charged in (False, True):
            for file in ('profile', 'journal'):
                for after in (False, True):
                    with self.subTest(charged=charged, file=file, after=after), self.stopped(charged):
                        e = self.f.engine()
                        self.gate.loaded = None
                        write = e.store.write

                        def crash(key, value, volatile=False):
                            if not volatile and key == (e.key if file == 'profile' else e.journal):
                                self.assertEqual(self.gate.status(None), 'loaded')
                                if after:
                                    write(key, value)
                                raise base.Crash()
                            write(key, value, volatile)

                        with patch.object(e.store, 'write', crash), self.assertRaises(base.Crash):
                            self.resume()
                        for path in e.store.run.glob('*.json'):
                            path.unlink()
                        self.gate.loaded = None
                        self.gate.states.add(SELECTED)
                        already_restored = file == 'journal' and after
                        self.assertEqual(self.resume(), 'blocked' if already_restored else 'ok')
                        self.protected()
                        self.assertEqual(self.resume(), 'blocked')
                        self.protected()
                        with self.assertRaisesRegex(ValueError, 'journal_changed'):
                            self.t.replace(self.offer)

    def test_aborted_second_child_then_verified_replacement(self):
        for charged in (False, True):
            with self.subTest(charged=charged), self.stopped(charged, pq=True):
                self.gate.loaded = None
                self.assertEqual(self.resume(), 'ok')
                self.protected()
                self.t.lab.now += 901
                self.offer = self.t.service.inspect_journal(*self.t.args)
                self.stop_child(not charged)
                self.gate.states.add(SELECTED)
                self.assertEqual(self.resume(), 'ok')
                self.protected(attempts=1)
                with self.assertRaisesRegex(ValueError, 'journal_changed'):
                    self.t.replace(self.offer)
                self.t.lab.now += 901
                fresh = self.t.service.inspect_journal(*self.t.args)
                self.assertTrue(self.t.replace(fresh)['verified'])
                self.t.assert_closed(self.t.lab.values)
                self.assertEqual(len(self.f.engine().state['backoff']['repairs']), 2)

    def test_rearm_at_marker_reload_and_state_checkpoints(self):
        # Exercise the actual PF parser and durable marker independently of
        # the small recovery adapter above, including the control and probe.
        for point in ('marker', 'reload', 'state'):
            for after in (False, True):
                with self.subTest(point=point, after=after):
                    fixture = pf.ClientGate()
                    self.addCleanup(fixture.doCleanups)
                    fixture.setUp()
                    gate = fixture.gate
                    gate.arm(fixture.job, fixture.inspect())
                    marker = fixture.store.read(gate.key)
                    fixture.f.lines = fixture.original.copy()
                    fixture.states.append(pf.TCP)
                    owner, method = {'marker': (fixture.store, 'write'), 'reload': (gate, 'reload'),
                                     'state': (gate, 'pf')}[point]
                    old = getattr(owner, method)

                    def stop(*args, **kwargs):
                        if point == 'state' and args[:3] != ('-k', 'id', '-k'):
                            return old(*args, **kwargs)
                        if after:
                            old(*args, **kwargs)
                        raise base.Crash()

                    with patch.object(owner, method, stop), self.assertRaises(base.Crash):
                        gate.arm(fixture.job, fixture.inspect())
                    self.assertEqual(fixture.store.read(gate.key), marker)
                    self.assertIn(pf.CONTROL, fixture.states)
                    self.assertIn(pf.PROBE, fixture.states)
                    again = type(gate)(fixture.e, fixture.pf)
                    again.arm(fixture.job, fixture.inspect())
                    self.assertEqual(again.status(None), 'loaded')
                    self.assertEqual(fixture.states, [pf.CONTROL, pf.PROBE])
                    self.assertEqual(fixture.calls.count('0123456789abcdef/5a4b3c2d'), 2)
                    self.assertNotIn('opening', fixture.calls)

"""Client traffic, PF reload, native persistence, runtime and exit are independent."""
import copy
import unittest
from unittest.mock import patch

import test_reassign
import test_engine as base
import test_recovery_binding
import test_rescue
from filter_fixture import Filter


class Holding(unittest.TestCase):
    def fixture(self, cls):
        t = cls()
        self.addCleanup(t.doCleanups)
        t.setUp()
        return t

    def start(self, **kw):
        self.t = self.fixture(test_reassign.Reassignment)
        f = self.t.start(**kw)
        self.pf = Filter()
        self.enterContext(patch('engine.ClientGate', return_value=self.pf))
        return f

    def test_prepared_reassignment_transient_device_loss(self):
        for charged in (False, True):
            with self.subTest(charged=charged):
                f = self.start()
                e = f.engine()
                if charged:
                    native = e.native

                    def crash(op, **kw):
                        if op == 'write':
                            raise base.Crash()
                        return native(op, **kw)

                    e.native = crash
                else:
                    e.install_peer = unittest.mock.Mock(side_effect=base.Crash)
                with self.assertRaises(base.Crash):
                    e.run('reassign', self.t.args)
                f.lab.issues = ['wg_device_missing']
                with self.assertRaisesRegex(ValueError, 'wg_device_missing'):
                    f.engine().recover()
                f.lab.issues = []
                f.service.resume_journal(f.key, self.t.args['rev'])
                self.assertFalse(e.store.read(e.journal))
                self.assertFalse(f.engine().state.get('critical'))
                self.assertEqual(f.lab.values, f.before)
                self.assertEqual(len(f.engine().state.get('backoff', {}).get('repairs', [])), int(charged))
                self.assertEqual(self.pf.status(None), 'absent')
                if charged:
                    f.lab.now += 3601
                self.assertEqual(self.t.request()['status'], 'done')

    def test_own_journal_is_not_external_change(self):
        for pq in (False, True):
            with self.subTest(pq=pq):
                f = self.start(quantum=pq)
                f.lab.fail = ['exit_mismatch']
                self.assertEqual(self.t.request()['status'], 'error')
                self.assertEqual(f.engine().state['good'], f.before)
                self.assertTrue(f.engine().store.read(f.engine().journal))
                state = f.service.index()['profiles'][0]['state']
                self.assertTrue(state.get('critical'))
                self.assertNotIn('external_change', state.get('issues', []))
                self.assertNotEqual(state.get('reassignment', {}).get('reason'), 'external_change')
                self.assertEqual(state.get('gate_status'), 'loaded')
                f.lab.values = dict(f.lab.values, serverport=9999)
                self.assertFalse(f.engine().journal_status(f.engine().inspect())['journal_own'])

    def test_gate_before_change_and_release_after_verification(self):
        for fail in ('states', 'reload', 'release', None):
            with self.subTest(fail=fail):
                f = self.start()
                self.pf.failure = fail
                native = f.service.native

                def checked(op, **kw):
                    if op in ('write', 'repair'):
                        self.pf.trace.append(op)
                        self.assertEqual(self.pf.status(None), 'loaded')
                    return native(op, **kw)

                f.service.native = checked
                result = self.t.request()
                if fail in ('states', 'reload'):
                    self.assertFalse(f.lab.actions)
                    self.assertNotIn('backoff', f.engine().state)
                    self.assertEqual(result['status'], 'error')
                else:
                    self.assertEqual(self.pf.trace, ['arm', 'write', 'repair', 'release'])
                    if fail:
                        self.assertEqual(result['status'], 'error')
                        self.assertEqual(f.engine().state['good'], f.before)
                        self.pf.failure = None
                        f.engine().recover(console=True)
                    else:
                        self.assertEqual(result['status'], 'done', result)
                    self.assertEqual(self.pf.states, {'C/tcp'})
                    self.assertEqual(self.pf.status(None), 'absent')
                    self.assertEqual(f.engine().state['good'], f.lab.values)
                    self.assertEqual(len(f.lab.attempts), 1)

    def test_runtime_lost_after_exit_response_keeps_gate_closed(self):
        for pq in (False, True):
            with self.subTest(pq=pq):
                f = self.start(quantum=pq)
                probe = f.lab.check

                def changed(*args, **kw):
                    result = probe(*args, **kw)
                    if kw.get('verify_exit'):
                        f.lab.snapshot = lambda *_: dict(matches=False)
                    return result

                f.lab.check = changed
                self.assertEqual(self.t.request().get('error'), 'runtime_peer')
                self.assertEqual(self.pf.status(None), 'loaded')
                self.assertNotIn('release', self.pf.trace)
                self.assertEqual(f.engine().state['good'], f.before)
                self.assertEqual(len(f.lab.attempts), 1)

    def test_confirmed_runtime_after_lost_write_reply_and_failed_gate_release(self):
        f = self.start()
        f.lab.crash = 'write'
        with self.assertRaises(base.Crash):
            f.engine().run('reassign', self.t.args)
        f.lab.crash = None
        self.pf.failure = 'release'
        with self.assertRaisesRegex(ValueError, 'gate_unconfirmed'):
            f.engine().recover(console=True)
        self.assertEqual(f.engine().state['good'], f.before)
        self.assertEqual(self.pf.status(None), 'loaded')
        self.pf.failure = None
        f.engine().recover(console=True)
        self.assertEqual(f.engine().state['good'], f.lab.values)
        self.assertEqual(f.lab.actions, ['write'])
        self.assertEqual(len(f.engine().state['backoff']['repairs']), 1)

    def test_orphan_cannot_change_revision_before_review(self):
        f = self.start(remove=False)
        e = f.engine()
        e.state.update(critical='wg_device_missing')
        e.persist()
        with self.assertRaisesRegex(ValueError, 'manual_required'):
            f.service.save(dict(e.row['draft'], **f.args))
        with self.assertRaisesRegex(ValueError, 'manual_required'):
            e.run('guard', dict(f.args, enabled=False))
        self.assertEqual(f.engine().row['rev'], f.args['rev'])
        f.unchanged()

    def test_inactive_without_ban_does_not_restore_forbidden_target(self):
        for pq in (False, True):
            with self.subTest(pq=pq):
                if pq:
                    f = self.fixture(test_recovery_binding.InertPeer).marker()
                else:
                    f = self.fixture(test_rescue.Rescue)
                    f.start(watchdog=True, threshold=1)
                load = f.lab.load

                def inactive(*a, **kw):
                    cat = load(*a, **kw)
                    for relay in cat['relays']:
                        if relay['hostname'] == f.pair[0]:
                            relay['active'] = False
                    return cat

                f.lab.load = inactive
                f.lab.fail = ['tunnel_unresponsive']
                with self.assertRaisesRegex(ValueError, 'reassign_failed'):
                    f.act('watchdog')
                self.assertNotEqual(f.lab.values, f.before)
                self.assertEqual(f.engine().state['good'], f.before)
                self.assertEqual(len(f.lab.attempts), 1)
                self.assertEqual(f.engine().journal_status(f.engine().inspect())['gate_status'], 'loaded')
                f.lab.now += 3601
                f.service.resume_journal(f.key, f.args['rev'])
                self.assertEqual(f.engine().state['good'], f.lab.values)
                self.assertEqual(len(f.lab.attempts), 1)

    def test_confirm_new_target_once_and_stale_challenge(self):
        for pq in (False, True):
            for multi in (False, True):
                with self.subTest(pq=pq, multi=multi):
                    f = self.start(quantum=pq, multihop=multi)
                    f.lab.fail = ['exit_unavailable']
                    self.assertEqual(self.t.request()['error'], 'reassign_failed')
                    e = f.engine()
                    baseline = copy.deepcopy(e.state['baseline'])
                    prior = f.lab.values
                    old = e.store.read(e.journal)
                    choice = e.rank(self.t.relays, tuple(old['payload']['new']), True)[0]
                    target = dict(entry=choice['entry'])
                    if multi:
                        target.update(exit=choice['exit'])

                    def inspect():
                        return f.service.inspect_journal(f.key, f.args['rev'])

                    def replace(offer):
                        return f.service.replace_journal(f.key, f.args['rev'], offer['challenge'],
                                                         offer['catalog'], target, confirm=True)

                    offer = inspect()
                    self.assertNotIn('pubkey', str(offer))
                    with self.assertRaisesRegex(ValueError, 'rescue_cooldown'):
                        replace(offer)
                    f.lab.now += 901
                    f.lab.version = 'b' * 64
                    with self.assertRaisesRegex(ValueError, 'catalog_changed'):
                        replace(offer)
                    offer = inspect()
                    with self.assertRaisesRegex(ValueError, 'journal_changed'):
                        replace(dict(offer, challenge='0'*64))
                    self.pf.loaded = None
                    with self.assertRaisesRegex(ValueError, 'gate_unconfirmed'):
                        replace(offer)
                    self.pf.loaded = self.pf.saved
                    self.assertEqual(prior, f.lab.values)
                    self.assertEqual(e.store.read(e.journal), old)
                    self.assertEqual(len(f.engine().state['backoff']['repairs']), 1)
                    self.assertTrue(replace(offer)['verified'])
                    self.assertEqual(len(f.engine().state['backoff']['repairs']), 2)
                    self.assertEqual(f.engine().state['baseline'], baseline)
                    self.assertEqual(f.engine().state['good'], f.lab.values)
                    self.assertNotEqual(prior, f.lab.values)
                    self.assertFalse(self.pf.loaded)
                    self.assertEqual(len(f.lab.attempts), 2)
                    self.assertFalse(f.engine().state.get('critical'))
                    with self.assertRaises(ValueError):
                        replace(offer)

    def test_orphan_needs_exact_verified_owner(self):
        f = self.start()
        e = f.engine()
        e.state.update(critical='wg_device_missing')
        e.persist()

        def review():
            f.service.review_critical(f.key, f.args['rev'], 'wg_device_missing', confirm=True)

        self.assertEqual(e.journal_status(e.inspect())['critical'], 'orphan_critical')
        f.lab.values = base.BASE.copy()
        with self.assertRaisesRegex(ValueError, 'external_change'):
            review()
        f.lab.values = f.before
        e.state['critical'] = 'external_change'
        e.persist()
        with self.assertRaises(ValueError):
            review()
        e.state['critical'] = 'wg_device_missing'
        e.persist()
        review()
        self.assertFalse(f.engine().state.get('critical'))
        self.assertFalse(f.lab.actions)
        self.assertEqual(self.t.request()['status'], 'done')

    def test_completion_receipt_covers_unlink_and_io_faults(self):
        for fault in ('before_close', 'rename', 'sync', 'before_unlink', 'after_unlink'):
            with self.subTest(fault=fault):
                f = self.start(quantum=True)
                eng = f.engine()
                original = eng.store.write
                old = eng.state['closed']
                interrupted = []

                def fail(key, record, volatile=False):
                    final = key == eng.key and record and record.get('closed') != old and not volatile
                    removal = key == eng.journal and record is None
                    if not interrupted and ((final and fault in ('before_close', 'rename', 'sync'))
                                            or (removal and fault.endswith('unlink'))):
                        interrupted.append(key)
                        if fault == 'after_unlink':
                            original(key, record, volatile)
                        elif fault in ('rename', 'sync'):
                            method = 'os.replace' if fault == 'rename' else 'os.fsync'
                            with patch(method, side_effect=OSError('synthetic')):
                                original(key, record, volatile)
                        raise base.Crash()
                    return original(key, record, volatile)

                with patch.object(eng.store, 'write', fail), self.assertRaises((base.Crash, OSError)):
                    eng.run('reassign', self.t.args)
                self.assertEqual(len(interrupted), 1)
                # The synthetic running peer remains. Losing the queue alone
                # must never cause another exchange, charge, apply or write.
                for path in eng.store.run.glob('*.json'):
                    path.unlink()
                before = (list(f.lab.actions), list(f.lab.exchanges))
                for _ in range(2):
                    f.engine().recover()
                self.assertEqual(before, (f.lab.actions, f.lab.exchanges))
                self.assertEqual(len(f.engine().state['backoff']['repairs']), 1)
                self.assertEqual(f.engine().state['good'], f.lab.values)
                self.assertFalse(f.engine().state.get('critical'))
                self.assertFalse(eng.store.read(eng.journal))
                self.assertTrue(f.act('rotate')['verified'])

    def test_saved_journal_identity_and_revision_are_not_interchangeable(self):
        for change in ('revision', 'device', 'digest', 'runtime'):
            with self.subTest(change=change):
                f = self.start()
                f.lab.fail = ['exit_unavailable']
                self.t.request()
                e = f.engine()
                if change == 'revision':
                    f.lab.rows[f.key]['rev'] = '0'*32
                elif change == 'device':
                    f.lab.rows[f.key]['active']['instance'] += 1
                elif change == 'digest':
                    e.store.write(e.journal, dict(e.store.read(e.journal), digest='0'*64))
                else:
                    f.lab.snapshot = lambda *a: {'matches': False}
                e = f.engine()
                self.assertFalse(e.journal_status(e.inspect())['journal_own'])
                with self.assertRaises(ValueError):
                    e.recover(console=True)
                self.assertEqual(len(f.lab.attempts), 1)
                self.assertEqual(self.pf.status(None), 'loaded')
                self.assertEqual(f.engine().state['good'], f.before)

    def test_predecessor_becomes_inactive_during_probe(self):
        f = self.fixture(test_rescue.Rescue)
        f.start(watchdog=True)
        load, check = f.lab.load, f.lab.check

        def altered(*a, **kw):
            cat = load(*a, **kw)
            cat['version'] = 'b' * 64
            for relay in cat['relays']:
                if relay['hostname'] == f.pair[0]:
                    relay['active'] = False
            return cat

        def probe(*a, **kw):
            if kw.get('verify_exit'):
                f.lab.load = altered
            return check(*a, **kw)

        f.lab.check = probe
        f.lab.fail = ['exit_mismatch']
        with self.assertRaises(ValueError):
            f.act('rotate')
        self.assertEqual(f.gate.status(None), 'loaded')
        self.assertEqual(len(f.lab.attempts), 1)
        self.assertEqual(f.engine().state['good'], f.before)
        self.assertTrue(f.engine().store.read(f.engine().journal))

    def test_refused_exit_stays_banned_while_held(self):
        f = self.start()
        f.lab.fail = ['exit_mismatch']
        self.assertEqual(self.t.request()['error'], 'reassign_failed')
        with self.assertRaisesRegex(ValueError, 'blocked'):
            f.service.resume_journal(f.key, f.args['rev'])
        self.assertEqual(len(f.lab.attempts), 1)
        self.assertEqual(self.pf.status(None), 'loaded')
        f.lab.now += 3601
        f.service.resume_journal(f.key, f.args['rev'])
        self.assertEqual(f.lab.values, f.engine().state['good'])
        self.assertEqual(len(f.lab.attempts), 1)

    def test_guard_receipt_retires_before_peer_recovery_only_for_own_plan(self):
        from guardops import GuardChange
        f = self.start()
        f.lab.fail = ['exit_unavailable']
        self.t.request()
        e = f.engine()
        change = GuardChange(e)
        change.job = dict(id=f.key, before=e.row['rev'], after=e.row['rev'], restore=e.row['rev'],
                          old=f.guard, new=f.guard, final_rev=e.row['rev'], final_plan=f.guard)
        change.stage('confirmed')
        with patch.object(GuardChange, 'verify_owner', return_value=e.inspect()):
            f.service.resume_journal(f.key, f.args['rev'])
        self.assertFalse(change.pending())
        self.assertFalse(e.store.read(e.journal))
        self.assertEqual(len(f.lab.attempts), 1)

    def test_explicit_recovery_of_inert_pq_does_not_spend_twice(self):
        f = self.start(quantum=True)
        f.lab.fail = ['exit_unavailable']
        self.assertEqual(self.t.request()['error'], 'reassign_failed')
        f.lab.running = False
        snapshot = f.lab.snapshot
        f.lab.snapshot = lambda p, i, v: snapshot(p, i, v) if p['quantum'] else dict(
            matches=True, interface_up=True, tx=0, handshake=0)
        f.service.resume_journal(f.key, f.args['rev'])
        self.assertEqual(len(f.lab.attempts), 1)
        self.assertEqual(len(f.engine().state['backoff']['repairs']), 1)
        self.assertEqual(f.lab.values, f.engine().state['good'])
        self.assertEqual(self.pf.status(None), 'absent')

    def test_verified_rollback_never_reapplies_on_finish_failure(self):
        for pq in (False, True):
            with self.subTest(pq=pq):
                f = self.fixture(test_rescue.Rescue)
                f.start(quantum=pq)
                f.lab.fail = ['exit_mismatch']
                e = f.engine()
                with patch.object(e, 'finish_transaction', side_effect=base.Crash), self.assertRaises(base.Crash):
                    e.run('rotate', f.args)
                before = list(f.lab.actions), list(getattr(f.lab, 'exchanges', []))
                f.engine().recover()
                self.assertEqual(before, (f.lab.actions, getattr(f.lab, 'exchanges', [])))
                self.assertEqual(f.before, f.lab.values)
                self.assertFalse(e.store.read(e.journal))

    def test_restored_but_uncommitted_receipt_rechecks_owner_and_runtime(self):
        for fault in ('revision', 'runtime'):
            with self.subTest(fault=fault):
                f = self.fixture(test_rescue.Rescue)
                f.start()
                f.lab.fail = ['exit_mismatch']
                e = f.engine()
                with patch.object(e, 'finish_transaction', side_effect=base.Crash), self.assertRaises(base.Crash):
                    e.run('rotate', f.args)
                before = list(f.lab.actions)
                self.assertEqual(f.lab.values, f.before)
                self.assertTrue(e.journal_status(e.inspect())['journal_own'])
                if fault == 'revision':
                    f.lab.rev += 1
                else:
                    f.lab.snapshot = lambda *_: dict(matches=False)
                self.assertFalse(e.journal_status(e.inspect())['journal_own'])
                with self.assertRaisesRegex(ValueError, 'revision_conflict|runtime_peer'):
                    f.engine().recover()
                self.assertTrue(e.store.read(e.journal))
                self.assertEqual(before, f.lab.actions)

    def test_unavailable_target_after_interrupted_opening_needs_proven_hold_to_replace(self):
        f = self.start()
        self.pf.failure = 'release'
        self.assertEqual(self.t.request()['status'], 'error')
        self.assertEqual(f.engine().read_journal()['phase'], 'opening')
        f.lab.fail = ['tunnel_unresponsive']
        with self.assertRaisesRegex(ValueError, 'commit_unverified'):
            f.service.resume_journal(f.key, f.args['rev'])
        self.pf.failure = None
        f.lab.now += 3601
        offer = f.service.inspect_journal(f.key, f.args['rev'])
        alt = f.engine().rank(self.t.relays, tuple(offer['failed']), True)[0]
        target = dict(entry=alt['entry'], exit=alt['exit'])

        def replace():
            return f.service.replace_journal(f.key, f.args['rev'], offer['challenge'], offer['catalog'],
                                             target, confirm=True)

        self.pf.loaded = None
        with self.assertRaisesRegex(ValueError, 'gate_unconfirmed'):
            replace()
        self.assertEqual(len(f.lab.attempts), 1)
        self.pf.loaded = self.pf.saved
        self.assertTrue(replace()['verified'])
        self.assertEqual(len(f.lab.attempts), 2)
        self.assertEqual(self.pf.status(None), 'absent')

    def test_foreign_critical_or_partial_budget_never_unlocks(self):
        for fault in ('critical', 'backoff', 'repairs'):
            with self.subTest(fault=fault):
                f = self.start()
                f.lab.crash = 'probe'
                with self.assertRaises(base.Crash):
                    self.t.request()
                f.lab.crash = None
                e = f.engine()
                if fault == 'critical':
                    e.state['critical'] = 'external_change'
                elif fault == 'repairs':
                    e.state['backoff']['repairs'].clear()
                else:
                    e.state.pop('backoff')
                e.persist()
                with self.assertRaises(ValueError):
                    e.recover(console=True)
                self.assertEqual(self.pf.status(None), 'loaded')
                self.assertEqual(f.engine().state['good'], f.before)
                self.assertTrue(e.store.read(e.journal))

    def test_native_revision_rechecked_even_if_three_fields_match(self):
        f = self.start()
        f.lab.fail = ['exit_unavailable']
        self.t.request()
        f.lab.rev += 1
        e = f.engine()
        self.assertFalse(e.journal_status(e.inspect())['journal_own'])
        with self.assertRaisesRegex(ValueError, 'revision_conflict'):
            f.service.resume_journal(f.key, f.args['rev'])
        self.assertEqual(self.pf.status(None), 'loaded')
        self.assertEqual(e.state['good'], f.before)

    def test_explicit_alternative_respects_active_scope_with_draft(self):
        f = self.fixture(test_rescue.Rescue)
        f.start(watchdog=True, threshold=1)
        row = f.lab.rows[f.key]
        row['draft'] = dict(row['draft'], notify_channels=['native'])
        draft = copy.deepcopy(row['draft'])
        e = f.engine()
        e.state['blocked']['|'.join(f.pair)] = f.lab.now + 3600
        e.persist()
        f.lab.fail = ['tunnel_unresponsive']
        with self.assertRaisesRegex(ValueError, 'reassign_failed'):
            f.act('watchdog')
        offer = f.service.inspect_journal(f.key, row['rev'])
        f.lab.now += 901
        other = f.engine().rank(base.ALL, tuple(offer['failed']), True)[0]
        f.lab.entry_online = lambda *a: True
        target = dict(entry=other['entry'], exit=other['exit'])
        result = f.service.replace_journal(f.key, row['rev'], offer['challenge'], offer['catalog'], target, confirm=True)
        self.assertTrue(result['verified'])
        self.assertEqual(row['draft'], draft)
        self.assertNotEqual(row['active'], draft)
        self.assertEqual(len(f.engine().state['backoff']['repairs']), 2)

    def test_marker_parking_crash_preserves_bound_choice(self):
        for phase in ('rollback', 'reverted'):
            with self.subTest(phase=phase):
                f = self.fixture(test_recovery_binding.InertPeer).after_failed_rekey()
                f.lab.fail = ['tunnel_unresponsive']
                e = f.engine()
                original = e.stage

                def fail(job, at):
                    original(job, at)
                    if at == phase:
                        raise base.Crash()

                with patch.object(e, 'stage', side_effect=fail), self.assertRaises(base.Crash):
                    e.run('watchdog', f.args)
                f.lab.running = phase != 'reverted'
                calls = list(f.lab.actions)
                with self.assertRaisesRegex(ValueError, 'reassign_failed'):
                    f.engine().recover()
                offer = f.service.inspect_journal(f.key, f.args['rev'])
                self.assertEqual(offer['phase'], 'parked' if phase == 'reverted' else 'applied')
                self.assertEqual(calls, f.lab.actions)
                self.assertEqual(f.gate.status(None), 'loaded')

    def test_alternate_crash_after_charge_before_write_keeps_previous_hold(self):
        f = self.start()
        f.lab.fail = ['exit_unavailable']
        self.t.request()
        offer = f.service.inspect_journal(f.key, f.args['rev'])
        f.lab.now += 901
        other = f.engine().rank(self.t.relays, tuple(offer['failed']), True)[0]
        target = dict(entry=other['entry'], exit=other['exit'])
        native = f.service.native

        def stop(op, **kw):
            if op == 'write':
                raise base.Crash()
            return native(op, **kw)

        with patch.object(f.service, 'native', stop), self.assertRaises(base.Crash):
            f.service.replace_journal(f.key, f.args['rev'], offer['challenge'], offer['catalog'], target, confirm=True)
        f.service.resume_journal(f.key, f.args['rev'])
        second = f.service.inspect_journal(f.key, f.args['rev'])
        self.assertNotEqual(second['challenge'], offer['challenge'])
        self.assertEqual(second['failed'], offer['failed'])
        self.assertEqual(len(f.engine().state['backoff']['repairs']), 2)
        self.assertEqual(self.pf.status(None), 'loaded')
        f.service.resume_journal(f.key, f.args['rev'])
        self.assertFalse(f.engine().state.get('critical'))
        self.assertEqual(f.lab.values, f.engine().state['good'])
        self.assertEqual(len(f.lab.attempts), 1)

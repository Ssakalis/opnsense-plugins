"""Interrupted rollback, recovery under a client gate and original 0.6.5 reassignments."""
from contextlib import contextmanager
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import test_engine as base
import test_clientgate
import test_holding
import test_quantum as pq
import test_rescue
import clientchecks
from engine import digest


def call_code(fn, *args):
    try:
        fn(*args)
        return 'ok'
    except ValueError as exc:
        return str(exc)


class ExtraRotation(unittest.TestCase):
    @contextmanager
    def isolated(self, **kw):
        with self.subTest(**kw):
            try:
                yield
            finally:
                self.doCleanups()

    def holding(self, **kw):
        t = test_holding.Holding()
        self.addCleanup(t.doCleanups)
        return t, t.start(**kw)

    def interrupted(self, phase):
        """Absturz bei zuvor zulässigem Vorgänger, dann neuer Katalog."""
        f = test_rescue.Rescue()
        self.addCleanup(f.doCleanups)
        f.start(watchdog=True)
        f.outcomes = [('healthy', 'ok')]
        f.lab.fail = ['exit_mismatch']
        eng = f.engine()
        original = eng.stage

        def checkpoint(job, at):
            original(job, at)
            if phase == at and phase != 'prepared':
                raise base.Crash()

        if phase == 'prepared':
            # Lokalen Schreibvorgang ausführen, Antwort nicht mehr zustellen.
            f.lab.crash = 'write'
        with patch.object(eng, 'stage', checkpoint), self.assertRaises(base.Crash):
            eng.run('rotate', f.args)
        f.lab.crash = None
        self.assertEqual(eng.read_journal()['phase'], phase)
        self.assertEqual(f.lab.actions, ['write', 'apply'] if phase in ('applied', 'rollback') else ['write'])
        self.assertTrue(f.lab.values != f.before)
        load = f.lab.load

        def inactive(*args, **kw):
            cat = load(*args, **kw)
            cat['version'] = 'b' * 64
            for relay in cat['relays']:
                if relay['hostname'] == f.pair[0]:
                    relay['active'] = False
            return cat

        f.lab.load = inactive
        return f

    def assert_held(self, f):
        before = f.lab.actions.copy()
        result = call_code(f.engine().recover)
        offer = call_code(f.service.inspect_journal, f.key, f.args['rev'])
        self.assertEqual(f.lab.actions, before)
        self.assertTrue(f.engine().state['good'] == f.before)
        self.assertEqual((f.gate.status(None), offer), ('loaded', 'ok'), 'recover ergab ' + result)

    def test_r02_control_written_and_applied(self):
        for phase in ('written', 'applied'):
            with self.isolated(phase=phase):
                self.assert_held(self.interrupted(phase))

    def test_r02_retired_after_lost_write_reply(self):
        self.assert_held(self.interrupted('prepared'))

    def test_r02_retired_before_rollback_write(self):
        self.assert_held(self.interrupted('rollback'))

    def test_r03_interrupted_transition_to_hold_can_be_completed(self):
        f = self.interrupted('applied')
        eng = f.engine()
        # Der Wechsel zur Sperrstrategie ist im Journal gespeichert. Die
        # Sperre selbst konnte vor dem Prozessverlust noch nicht geladen werden.
        with patch.object(eng, 'arm_gate', side_effect=base.Crash), self.assertRaises(base.Crash):
            eng.recover()
        self.assertEqual(f.gate.status(None), 'absent')
        f.lab.fail = ['exit_unavailable']
        call_code(f.engine().recover)
        result = call_code(f.service.resume_journal, f.key, f.args['rev'])
        self.assertEqual(f.lab.actions, ['write', 'apply'])
        self.assertTrue(f.engine().state['good'] == f.before)
        self.assertEqual(f.gate.status(None), 'loaded', 'resume-journal ergab ' + result)

    def test_r03_native_revision_changed_after_regular_apply(self):
        f = test_rescue.Rescue()
        self.addCleanup(f.doCleanups)
        f.start(watchdog=True)
        f.outcomes = [('healthy', 'ok')]
        f.lab.crash = 'probe'
        with self.assertRaises(base.Crash):
            f.engine().run('rotate', f.args)
        f.lab.crash = None
        self.assertEqual(f.lab.actions, ['write', 'apply'])
        self.assertEqual(f.engine().read_journal()['phase'], 'applied')
        # Die native Revision bindet weitere WG- und Routingdaten.
        # Die drei veränderlichen Peer-Werte allein sind unverändert.
        f.lab.rev += 1
        eng = f.engine()
        owned = eng.journal_status(eng.inspect())['journal_own']
        f.lab.actions.clear()
        result = call_code(eng.recover)
        self.assertEqual((owned, result, f.lab.actions, bool(eng.store.read(eng.journal))),
                         (False, 'revision_conflict', [], True))

    def test_r04_prepared_foreign_running_peer_keeps_gate_and_journal(self):
        for quantum in (False, True):
            with self.isolated(quantum=quantum):
                t, f = self.holding(quantum=quantum)
                eng = f.engine()
                with patch.object(eng, 'install_peer', side_effect=base.Crash), self.assertRaises(base.Crash):
                    eng.run('reassign', t.t.args)
                self.assertEqual(t.pf.status(None), 'loaded')
                f.lab.issues = ['wg_device_missing']
                self.assertEqual(call_code(f.engine().recover), 'wg_device_missing')
                f.lab.issues = []
                # Gespeicherte Daten und Revision passen weiterhin. Nur der
                # laufende Peer stimmt mit keiner nachweisbaren Bindung überein.
                f.lab.snapshot = lambda *_: dict(matches=False)
                self.assertFalse(f.engine().journal_status(f.engine().inspect())['journal_own'])
                result = call_code(f.service.resume_journal, f.key, f.args['rev'])
                self.assertFalse(f.lab.actions)
                self.assertEqual((t.pf.status(None), bool(eng.store.read(eng.journal)),
                                  bool(f.engine().state.get('critical'))),
                                 ('loaded', True, True), 'resume-journal ergab ' + result)
                self.assertEqual(result, 'runtime_peer')
                f.lab.snapshot = lambda p, _inv, value: dict(matches=value == f.before, quantum=p['quantum'])
                f.service.resume_journal(f.key, f.args['rev'])
                self.assertEqual(t.pf.status(None), 'absent')
                self.assertFalse(eng.store.read(eng.journal))
                self.assertFalse(eng.store.read(eng.key).get('critical'))
                self.assertFalse(eng.store.read(eng.key).get('backoff'))

    def test_saved_target_requires_owned_live_peer_before_apply(self):
        for quantum in (False, True):
            for live in ('previous', 'target', 'other', 'unreadable'):
                with self.isolated(live=live, quantum=quantum):
                    self.saved_target(quantum, live)

    def test_saved_target_pins_the_revalidated_catalogue_before_peer_repair(self):
        for quantum in (False, True):
            for change in ('before', 'during'):
                with self.isolated(quantum=quantum, change=change):
                    self.saved_target(quantum, 'previous', change)

    def saved_target(self, quantum, live, change=None):
        t, f = self.holding(quantum=quantum)
        running = f.before
        native = f.service.native

        def apply(op, **args):
            nonlocal running
            result = native(op, **args)
            if op == 'repair':
                self.assertEqual(t.pf.status(None), 'loaded')
                with self.assertRaisesRegex(ValueError, 'busy'), f.service.store.lock('publication'):
                    pass
                running = f.lab.values
            return result

        f.service.native = apply
        snap = f.lab.snapshot

        def snapshot(profile, inv, values):
            if running is None:
                return {}
            return snap(profile, inv, values) if values == running else dict(matches=False)

        f.lab.snapshot = snapshot
        f.lab.crash = 'write'
        with self.assertRaises(base.Crash):
            f.engine().run('reassign', t.t.args)
        f.lab.crash = None
        self.assertNotEqual(f.lab.values, running)
        running = dict(previous=f.before, target=f.lab.values, other=base.BASE, unreadable=None)[live]
        with self.assertRaisesRegex(ValueError, 'reassign_failed|runtime_peer'):
            f.engine().recover()
        self.assertEqual(f.lab.actions, ['write'])
        if live in ('other', 'unreadable'):
            for action in (f.service.inspect_journal, f.service.resume_journal):
                with self.assertRaisesRegex(ValueError, 'runtime_peer'):
                    action(f.key, f.args['rev'])
            self.assertEqual(t.pf.status(None), 'loaded')
            self.assertEqual(f.lab.actions, ['write'])
            self.assertEqual(f.engine().state['good'], f.before)
        else:
            exchanges = len(f.lab.exchanges) if quantum else 0
            if change == 'before':
                f.lab.version = 'b' * 64
            if change == 'during':
                route = f.lab.route

                def publish(*args):
                    with f.service.store.lock('publication'):
                        f.lab.version = 'b' * 64
                    return route(*args)

                with patch.object(f.lab, 'route', publish), self.assertRaisesRegex(ValueError, 'catalog_changed'):
                    f.service.resume_journal(f.key, f.args['rev'])
                self.assertEqual(f.lab.actions, ['write'])
                self.assertEqual(t.pf.status(None), 'loaded')
                self.assertEqual(f.engine().read_journal()['phase'], 'written')
            f.service.resume_journal(f.key, f.args['rev'])
            self.assertEqual(f.lab.actions, ['write', 'repair'] if live == 'previous' else ['write'])
            if quantum:
                self.assertEqual(len(f.lab.exchanges), exchanges + int(live == 'previous'))
            self.assertEqual(f.engine().state['good'], running)
            self.assertEqual(t.pf.status(None), 'absent')
            self.assertFalse(f.engine().store.read(f.engine().journal))
            self.assertFalse(f.engine().state.get('critical'))
        self.assertEqual(len(f.engine().state['backoff']['repairs']), 1)

    def test_lost_reply_plus_an_independent_revision_is_not_our_write(self):
        for phase in ('prepared', 'written', 'applied', 'rollback'):
            with self.isolated(phase=phase):
                f = self.interrupted(phase)
                f.lab.rev += 1
                actions = f.lab.actions.copy()
                eng = f.engine()
                self.assertFalse(eng.journal_status(eng.inspect())['journal_own'])
                with self.assertRaisesRegex(ValueError, 'revision_conflict'):
                    eng.recover()
                self.assertEqual(f.lab.actions, actions)
                self.assertEqual(eng.read_journal()['phase'], phase)
                self.assertEqual(f.gate.status(None), 'absent')

    def test_rollback_write_lost_reply_checks_revision_and_never_reapplies_live_peer(self):
        for changed in (False, True):
            with self.isolated(changed=changed):
                f = test_rescue.Rescue()
                self.addCleanup(f.doCleanups)
                f.start(watchdog=True)
                f.outcomes = [('healthy', 'ok')]
                f.lab.fail = ['exit_mismatch']
                native = f.service.native

                def lose_reply(op, **args):
                    result = native(op, **args)
                    if op == 'write' and f.lab.values == f.before:
                        raise base.Crash()
                    return result

                with patch.object(f.service, 'native', lose_reply), self.assertRaises(base.Crash):
                    f.act('rotate')
                self.assertEqual(f.engine().read_journal()['phase'], 'rollback')
                f.lab.snapshot = lambda _p, _i, v: dict(matches=v == f.before)
                if changed:
                    f.lab.rev += 1
                    with self.assertRaisesRegex(ValueError, 'revision_conflict'):
                        f.engine().recover()
                    self.assertTrue(f.engine().state.get('critical'))
                else:
                    f.engine().recover()
                    f.engine().recover()
                    self.assertFalse(f.engine().store.read(f.engine().journal))
                self.assertEqual(f.lab.actions, ['write', 'apply', 'write'])

    def test_interrupted_opening_recloses_before_a_failed_probe(self):
        t, f = self.holding()
        release = t.pf.release

        def lose_reply(job, inv):
            release(job, inv)
            raise base.Crash()

        with patch.object(t.pf, 'release', lose_reply), self.assertRaises(base.Crash):
            t.t.request()
        self.assertEqual(f.engine().read_journal()['phase'], 'opening')
        self.assertEqual(t.pf.status(None), 'absent')
        f.lab.fail = ['exit_unavailable']
        with self.assertRaisesRegex(ValueError, 'commit_unverified'):
            f.engine().recover()
        self.assertEqual(t.pf.status(None), 'loaded')
        self.assertEqual(f.engine().state['good'], f.before)
        f.service.resume_journal(f.key, f.args['rev'])
        self.assertEqual(f.engine().state['good'], f.lab.values)
        self.assertEqual(t.pf.status(None), 'absent')
        self.assertEqual(f.lab.actions, ['write', 'repair'])

    def test_interrupted_hold_resumes_exact_marker_and_remaining_client_states(self):
        for point in ('marker', 'reload', 'state'):
            with self.isolated(point=point):
                f = test_clientgate.ClientGate()
                self.addCleanup(f.doCleanups)
                f.setUp()
                job = dict(f.job, phase='applied')
                reload_gate = f.gate.reload

                def reload(inv, record):
                    if point == 'marker':
                        raise base.Crash()
                    result = reload_gate(inv, record)
                    if point == 'reload':
                        raise base.Crash()
                    return result

                def interrupt(*args):
                    value = f.pf(*args)
                    if point == 'state' and args[0] == '-k':
                        raise base.Crash()
                    return value

                with patch.object(f.gate, 'reload', reload), patch.object(f.gate, 'pf', interrupt), \
                        self.assertRaises(base.Crash):
                    f.gate.arm(job, f.inspect())
                self.assertTrue(f.gate.pending())
                self.assertEqual(f.gate.status(None), 'unconfirmed')
                with self.assertRaisesRegex(ValueError, 'gate_unconfirmed'):
                    f.gate.arm(dict(job, gate='a'*32), f.inspect())
                f.gate.arm(job, f.inspect())
                f.gate.arm(job, f.inspect())
                self.assertEqual(f.gate.status(None), 'loaded')
                self.assertEqual(f.states, [test_clientgate.CONTROL, test_clientgate.PROBE])
                self.assertEqual(len([s for s in f.calls if '/' in s]), 2)

    def test_failed_release_requests_hold_without_asserting_filter_effect(self):
        for fault in ('lost', 'skip', 'foreign'):
            with self.isolated(fault=fault):
                f = test_clientgate.ClientGate()
                self.addCleanup(f.doCleanups)
                f.setUp()
                f.gate.arm(f.job, f.inspect())
                job = dict(f.job, phase='opening')
                before = f.inspect()
                write = f.store.write

                def persist(key, marker):
                    if marker and marker['phase'] == 'opening':
                        if fault == 'foreign':
                            marker = dict(marker, token='b'*32)
                        elif fault == 'skip':
                            f.skip = True
                    write(key, marker)

                f.failure = fault
                with patch.object(f.store, 'write', persist), self.assertRaises(ValueError):
                    f.gate.release(job, before)
                f.gate.retain_hold(job, before)
                saved = f.store.read(f.gate.key)
                if fault == 'foreign':
                    self.assertEqual(saved['token'], 'b'*32)
                else:
                    self.assertEqual(saved['phase'], 'hold')
                self.assertEqual(f.gate.status(None), 'unconfirmed')

    def test_reclose_even_if_the_same_target_is_still_banned(self):
        t, f = self.holding()
        f.lab.fail = ['exit_mismatch']
        self.assertEqual(t.t.request()['error'], 'reassign_failed')
        t.pf.loaded = None
        with self.assertRaisesRegex(ValueError, 'blocked'):
            f.service.resume_journal(f.key, f.args['rev'])
        self.assertEqual(t.pf.status(None), 'loaded')
        self.assertEqual(f.engine().state['good'], f.before)
        self.assertEqual(f.lab.actions, ['write', 'repair'])

    def test_child_crash_before_charge_consumes_its_confirmation(self):
        t, f = self.holding()
        f.lab.fail = ['exit_unavailable']
        self.assertEqual(t.t.request()['error'], 'reassign_failed')
        f.lab.now += 901
        offer = f.service.inspect_journal(f.key, f.args['rev'])
        alt = f.engine().rank(t.t.relays, tuple(offer['failed']), True)[0]
        target = dict(entry=alt['entry'], exit=alt['exit'])

        def replace():
            return f.service.replace_journal(f.key, f.args['rev'], offer['challenge'], offer['catalog'], target,
                                             confirm=True)

        with patch('engine.Engine.charge_repair', side_effect=base.Crash), self.assertRaises(base.Crash):
            replace()
        f.service.resume_journal(f.key, f.args['rev'])
        with self.assertRaisesRegex(ValueError, 'journal_changed'):
            replace()
        self.assertEqual(t.pf.status(None), 'loaded')
        self.assertEqual(f.lab.actions, ['write', 'repair'])
        self.assertEqual(len(f.engine().state['backoff']['repairs']), 1)

    def legacy(self, quantum):
        t, f = self.holding(quantum=quantum)
        eng = f.engine()
        data = json.loads(Path(__file__).with_name('recovery-065.json').read_text())
        self.assertEqual(data['commit'], '0cf0accd75e1bd01a84e1afba276750c680036f9')
        item = data['pair' if quantum else 'plugin']
        f.lab.now = item['time']
        state, journal, row = item['state'], item['journal'], item['row']
        values, revision, relays = item['values'], item['revision'], item['relays']
        key = row['id']
        f.key = key
        f.lab.rows = {key: row}
        f.lab.values, f.lab.rev = values, revision
        eng.store.write(key, state)
        eng.store.write('journal-' + key, journal)
        t.t.relays = relays
        f.lab.route = lambda *_: True
        for module in (base, pq):
            for field in ('server', 'peer'):
                t.enterContext(patch.object(module, field.upper(), row['active'][field]))
        return t, f, key, row['rev']

    def test_r14_control_legacy_first_probe_succeeds(self):
        for quantum in (False, True):
            with self.isolated(quantum=quantum):
                t, f, key, rev = self.legacy(quantum)
                self.assertEqual(call_code(f.service.resume_journal, key, rev), 'ok')
                self.assertEqual(t.pf.status(None), 'absent')
                self.assertTrue(f.service.store.read(key)['good'] == f.lab.values)
                self.assertFalse(f.service.store.read('journal-' + key))

    def test_legacy_recovery_preserves_open_client_veto_until_matching_retest(self):
        for quantum in (False, True):
            for retested in (False, True):
                with self.isolated(quantum=quantum, retested=retested):
                    t, f, key, rev = self.legacy(quantum)
                    eng = f.service.console_engine(key, rev)
                    # Construct two independent historical images. A journal
                    # does not authorize new client observations during recovery.
                    observed = dict(eng.state['records'][0], scenario='silent', device='A', result='leak')
                    clientchecks.observe(eng.state, key, observed)
                    if retested:
                        clientchecks.observe(eng.state, key, dict(observed, result='passed'))
                    eng.persist()
                    journal = eng.store.read(eng.journal)
                    budget = eng.state['backoff']
                    if not retested:
                        with self.assertRaisesRegex(ValueError, 'routing_conflict'):
                            f.service.resume_journal(key, rev)
                        for action in ('audit', 'record'):
                            args = dict(id=key, rev=rev)
                            if action == 'record':
                                args['record'] = dict(fingerprint=observed['fingerprint'], family=4,
                                                      scenario='silent', device='A', result='passed')
                            job = f.service.request(action, args)['job']
                            f.service.worker(job)
                            self.assertEqual(f.service.job(job)['error'], 'recovery_required')
                        self.assertEqual(eng.store.read(eng.journal), journal)
                        self.assertEqual(eng.store.read(key)['backoff'], budget)
                        self.assertTrue(eng.store.read(key)['client_checks']['open'])
                        self.assertFalse(f.lab.actions)
                    else:
                        f.service.resume_journal(key, rev)
                        self.assertFalse(eng.store.read(eng.journal))
                        self.assertEqual(t.pf.status(None), 'absent')
                        self.assertEqual(len(eng.store.read(key)['backoff']['repairs']), 1)

    def test_legacy_closed_receipt_precedes_adoption_after_unlink_crash(self):
        for quantum in (False, True):
            with self.isolated(quantum=quantum):
                t, f, key, rev = self.legacy(quantum)
                store = f.service.store
                journal = 'journal-' + key
                write = store.write

                def interrupt(name, value, volatile=False):
                    if name == journal and value is None:
                        raise base.Crash()
                    write(name, value, volatile)

                with patch.object(store, 'write', interrupt), self.assertRaises(base.Crash):
                    f.service.resume_journal(key, rev)
                state = store.read(key)
                self.assertEqual(state['closed']['tx'], store.read(journal)['payload']['next_rev'])
                self.assertFalse(state.get('critical_tx'))
                self.assertEqual(t.pf.status(None), 'absent')
                actions, exchanges = list(f.lab.actions), list(getattr(f.lab, 'exchanges', []))
                for _ in range(2):
                    f.service.engine(f.service.row(key)).recover()
                    self.assertFalse(store.read(journal))
                    self.assertEqual(store.read(key), state)
                    self.assertEqual(f.lab.actions, actions)
                    self.assertEqual(getattr(f.lab, 'exchanges', []), exchanges)
                    self.assertEqual(t.pf.status(None), 'absent')

    def test_r14_legacy_first_probe_fails_then_service_recovers(self):
        for quantum in (False, True):
            with self.isolated(quantum=quantum):
                t, f, key, rev = self.legacy(quantum)
                f.lab.fail = ['exit_unavailable']
                self.assertEqual(call_code(f.service.resume_journal, key, rev), 'commit_unverified')
                self.assertEqual(t.pf.status(None), 'loaded')
                self.assertFalse(f.lab.fail)
                offer = call_code(f.service.inspect_journal, key, rev)
                result = call_code(f.service.resume_journal, key, rev)
                self.assertEqual((offer, result), ('ok', 'ok'))
                self.assertTrue(f.service.store.read(key)['good'] == f.lab.values)
                self.assertFalse(f.service.store.read('journal-' + key))
                self.assertEqual(t.pf.status(None), 'absent')
                self.assertEqual(len(f.service.store.read(key)['backoff']['repairs']), 1)

    def test_partial_066_adoption_rejects_unrelated_or_inconsistent_evidence(self):
        for fault in ('tx', 'critical', 'history', 'profile', 'digest', 'budget', 'gate', 'owner', 'peer', None):
            with self.isolated(fault=fault):
                t, f, key, rev = self.legacy(False)
                eng = f.service.console_engine(key, rev)
                job = eng.read_journal()
                job.update(owner=digest([eng.p, eng.row['guard']]), gate='d'*32,
                           charged_budget=eng.budget_digest())
                eng.stage(job, 'applied')
                t.pf.arm(job, eng.inspect())
                if fault == 'tx':
                    eng.state['critical_tx'] = 'f'*32
                elif fault == 'critical':
                    eng.state['critical'] = 'external_change'
                elif fault == 'history':
                    eng.state['history'].clear()
                elif fault == 'profile':
                    eng.stage(dict(job, id=base.OTHER), 'applied')
                elif fault == 'digest':
                    eng.store.write(eng.journal, dict(payload=job, digest='0'*64))
                elif fault == 'budget':
                    eng.state['backoff']['resume'] += 1
                elif fault == 'gate':
                    t.pf.saved = t.pf.loaded = 'b'*32
                elif fault == 'owner':
                    eng.stage(dict(job, owner='f'*64), 'applied')
                elif fault == 'peer':
                    f.lab.values = base.BASE.copy()
                eng.persist()
                if fault:
                    before = eng.store.read(eng.journal)
                    with self.assertRaises(ValueError):
                        f.service.resume_journal(key, rev)
                    self.assertEqual(eng.store.read(eng.journal), before)
                    self.assertEqual(t.pf.status(None), 'loaded')
                    self.assertEqual(eng.store.read(key).get('critical_tx'), eng.state.get('critical_tx'))
                else:
                    f.lab.fail = ['exit_unavailable']
                    with self.assertRaisesRegex(ValueError, 'commit_unverified'):
                        f.service.resume_journal(key, rev)
                    self.assertEqual(eng.store.read(key)['critical_tx'], job['next_rev'])
                    self.assertEqual(eng.read_journal()['native_rev'], f.lab.rev)
                    f.service.resume_journal(key, rev)
                    self.assertFalse(eng.store.read(eng.journal))
                    self.assertEqual(t.pf.status(None), 'absent')
                self.assertFalse(f.lab.actions)

    def test_legacy_adoption_restarts_at_durable_boundaries(self):
        for point in ('journal', 'state', 'gate'):
            with self.isolated(point=point):
                t, f, key, rev = self.legacy(True)
                store = f.service.store
                write = store.write

                def stop(record, value, volatile=False):
                    write(record, value, volatile)
                    if not volatile and record == {'journal': 'journal-' + key, 'state': key}.get(point):
                        raise base.Crash()

                def probe(*args, **kw):
                    self.assertEqual(t.pf.status(None), 'loaded')
                    raise base.Crash()

                with patch.object(store, 'write', stop), patch.object(f.lab, 'check', probe), self.assertRaises(base.Crash):
                    f.service.resume_journal(key, rev)
                self.assertTrue(store.read('journal-' + key))
                for path in store.run.glob('*.json'):
                    path.unlink()
                f.service.tick(boot=True)
                f.service.resume_journal(key, rev)
                self.assertEqual(store.read(key)['good'], f.lab.values)
                self.assertFalse(store.read('journal-' + key))
                self.assertEqual(len(store.read(key)['backoff']['repairs']), 1)
                self.assertEqual(t.pf.status(None), 'absent')
                self.assertFalse(f.lab.actions)

    def test_legacy_requires_valid_catalog_and_verified_helper_then_fresh_alternative(self):
        t, f, key, rev = self.legacy(True)
        f.lab.stale = True
        with self.assertRaisesRegex(ValueError, 'catalog_stale'):
            f.service.resume_journal(key, rev)
        f.lab.stale = False
        with patch('quantum.available', return_value=False), self.assertRaisesRegex(ValueError, 'quantum_unavailable'):
            f.service.resume_journal(key, rev)
        f.lab.fail = ['tunnel_unresponsive']
        with self.assertRaisesRegex(ValueError, 'commit_unverified'):
            f.service.resume_journal(key, rev)
        offer = f.service.inspect_journal(key, rev)
        f.lab.now += 901
        replacement = f.service.console_engine(key, rev).rank(t.t.relays, tuple(offer['failed']), True)[0]
        target = dict(entry=replacement['entry'], exit=replacement['exit'])

        def replace(challenge):
            return f.service.replace_journal(key, rev, challenge, offer['catalog'], target, confirm=True)

        with self.assertRaisesRegex(ValueError, 'journal_changed'):
            replace('e'*64)
        self.assertEqual(t.pf.status(None), 'loaded')
        self.assertFalse(f.lab.actions)
        self.assertTrue(replace(offer['challenge'])['verified'])
        self.assertEqual(f.lab.actions, ['write', 'repair'])
        self.assertEqual(t.pf.status(None), 'absent')
        self.assertEqual(len(f.service.store.read(key)['backoff']['repairs']), 2)


if __name__ == '__main__':
    unittest.main(verbosity=2)

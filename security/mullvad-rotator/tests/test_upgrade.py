"""Replay synthetic 0.6.3 through 0.6.8 model data.

upgrade-065.json includes the original guard/peer journals, repair and ban
records, an orphaned error and a paused profile with an unresolved leak.
Run capture_upgrade_065.py from a checkout containing 0cf0acc to reproduce.

upgrade.json was captured with the original test_quantum.ProtectedRotation,
sequential UUIDs and revisions, MTU 1396, 05:15 schedule and threshold 2.
In each mode activate, wait one hour, rotate and inject Crash after write.
Both versions produced identical prepared journals including their digest.
Shared fields are stored once. The empty protection keys added by 0.6.4
are restored below. No historical checkout or package is needed in CI.
"""
from contextlib import contextmanager
import copy
from itertools import product
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import test_engine as base
import test_quantum as pq
import test_protected_operations as protected
from main import Service
import quantum
from storage import Store


VERSIONS = ('0.6.3', '0.6.4', '0.6.5', '0.6.6', '0.6.7', '0.6.8')
SOURCES = {'0.6.5': '0cf0accd75e1bd01a84e1afba276750c680036f9',
           '0.6.6': '8afa16951a4c8998076900d3c541df083ef5b843',
           '0.6.7': 'a73e879f5f9a21056eab851e3f336781156de31d',
           '0.6.8': '22337100b69b54961df3ee69481a62de09cc4bc8'}


def old_snapshot(name, version='0.6.5'):
    fixture = json.loads(Path(__file__).with_name('upgrade-' + version.replace('.', '') + '.json').read_text())
    if fixture['commit'] != SOURCES[version]:
        raise ValueError('Unexpected fixture source')
    return fixture[name]


class Upgrade(unittest.TestCase):
    @contextmanager
    def installation(self, version, mode, *, interrupted=False, paused=False):
        self.enterContext(base.lab_identities())
        if version in SOURCES:
            item = old_snapshot(mode, version)
            fixture = dict(profile=item['active'], guard=item['guard'], state={})
            data = dict(state=item['state'], journal=item['journal-job'])
        else:
            fixture = json.loads(Path(__file__).with_name('upgrade.json').read_text())
            data = fixture[mode]
        job = data['journal']['payload']
        key, paired = job['id'], mode == 'pair'
        profile = dict(fixture['profile'], id=key, quantum=paired)
        lab = pq.QuantumLab()
        lab.rows[key] = dict(id=key, rev=job['rev'], guard=fixture['guard'], paused=paused,
                             active=profile, draft=copy.deepcopy(profile))
        lab.values = copy.deepcopy(job['target' if interrupted else 'old'])
        lab.now, lab.mtu, lab.runtime_mtu = job['time'], 1396, job.get('before_mtu', 1396)
        if version in ('0.6.6', '0.6.7', '0.6.8'):
            lab.rev = job['native_rev']
            if interrupted:
                self.assertEqual(item['values'], job['target'])
                lab.rev = item['revision']
                lab.preimage = (job['native_rev'], job['old'], lab.rev, item['values'])
        state = fixture['state'] | data['state']
        if version == '0.6.4':
            state['protection'] = ''
            for record in state['records']:
                record['protection_id'] = None
        # A different relay pair is still serving a temporary ban.
        state['blocked'].setdefault('gb-xxx-wg-005|fi-xxx-wg-008', lab.now + 600)
        with tempfile.TemporaryDirectory() as root, \
                patch.object(base, 'PEER', profile['peer']), patch.object(base, 'SERVER', profile['server']), \
                patch.object(pq, 'PEER', profile['peer']), patch.object(pq, 'SERVER', profile['server']), \
                patch('routing.guard_loaded', return_value=True), patch('quantum.connect', lab.connect), \
                patch('quantum.clear_session_key'):
            store = Store(root + '/conf', root + '/run')
            if interrupted:
                state['last_run'] = lab.now
                store.write('journal-' + key, data['journal'])
            store.write(key, state)
            service = Service(store, lab.native, lab, lab, lambda: lab.now, self.fail,
                              audit=lab.audit, alert=lambda *_: None)
            yield service, lab, key, job

    def test_passive_open_preserves_active_paused_draft_schedule_approval_and_session(self):
        for version, mode, paused in product(VERSIONS, ('plugin', 'pair'), (True, False)):
            with self.subTest(version=version, mode=mode, paused=paused), \
                    self.installation(version, mode, paused=paused) as (service, lab, key, job):
                if paused:
                    lab.rows[key]['draft']['at'] = '09:00'
                before = copy.deepcopy(lab.rows)
                store = service.store
                if mode == 'pair':
                    receipt = dict(suite=quantum.SUITE, multi=True, target=lab.values,
                                   local=job['old']['pubkey'], pid=123)
                    store.write('pq-' + key, receipt, True)
                state = store.path(key, False).read_bytes()
                with patch('companion.status', return_value='unverified' if mode == 'pair' else 'missing'), \
                        patch('companion.install') as install, patch('companion.recheck') as verify:
                    row, = service.index()['profiles']
                    install.assert_not_called()
                    verify.assert_not_called()
                self.assertEqual(row['paused'], paused)
                self.assertEqual(row['state']['pending'], paused)
                self.assertEqual(row['active']['at'], '05:15')
                self.assertTrue(row['state']['guard_loaded'])
                self.assertTrue(row['state']['audit']['verified'])
                self.assertEqual(row['guard'], before[key]['guard'])
                self.assertEqual(lab.rows, before)
                self.assertEqual(store.path(key, False).read_bytes(), state)
                self.assertEqual(lab.actions + lab.exchanges, [])
                self.assertEqual(lab.values, job['old'])
                service.tick(boot=True)
                self.assertEqual(lab.rows, before)
                self.assertEqual(lab.actions + lab.exchanges, [])
                self.assertEqual(store.read(key)['blocked'], json.loads(state)['blocked'])
                if mode == 'pair':
                    self.assertEqual(store.read(key)['mtu']['original'], 1396)
                    with patch.object(quantum, 'RUN', store.run), patch('quantum.os.kill'):
                        self.assertEqual(quantum.session(row['active'], lab.values,
                                                         lambda *_: receipt['local']), receipt)

    def test_recover_original_unmodified_journal_once_after_volatile_state_loss(self):
        for version, mode in product(VERSIONS, ('plugin', 'pair')):
            with self.subTest(version=version, mode=mode), \
                    self.installation(version, mode, interrupted=True) as (service, lab, key, job), \
                    patch('quantum.available', return_value=mode == 'pair'):
                store = service.store
                before = store.read(key)
                journal = store.path('journal-' + key, False)
                old = journal.read_bytes()
                self.assertEqual(service.index()['profiles'][0]['state']['critical'], 'unfinished_transaction')
                self.assertEqual(old, journal.read_bytes())
                self.assertFalse(lab.actions)
                service.engine(service.row(key)).recover()
                self.assertFalse(journal.exists())
                self.assertEqual(lab.values, job['old'])
                self.assertEqual(lab.attempts, [job['old']])
                self.assertEqual(len(lab.exchanges), int(mode == 'pair'))
                state = store.read(key)
                for field in ('baseline', 'managed', 'good', 'records', 'blocked', 'day', 'mtu'):
                    self.assertEqual(state.get(field), before.get(field), field)
                if version in SOURCES:
                    self.assertEqual(len(state['backoff']['repairs']), 1)
                    self.assertEqual(state['backoff'], before['backoff'])
                    self.assertEqual(state['repair_cycle'], before['repair_cycle'])
                    self.assertEqual(state['relay_binding'], before['relay_binding'])
                actions = lab.actions.copy()
                service.engine(service.row(key)).recover()
                self.assertEqual(lab.actions, actions)
                self.assertEqual(len(lab.exchanges), int(mode == 'pair'))

    def test_unverified_pair_on_boot_blocks_rekey_without_downgrade(self):
        for version in VERSIONS:
            with self.subTest(version=version), self.installation(version, 'pair') as (service, lab, key, job), \
                    patch('quantum.available', return_value=False):
                lab.running = False
                eng = service.engine(service.row(key))
                with self.assertRaisesRegex(ValueError, 'quantum_unavailable'):
                    eng.run('rekey', dict(rev=job['rev']))
                self.assertEqual(lab.actions + lab.exchanges, [])
                self.assertTrue(lab.rows[key]['active']['quantum'])
                self.assertEqual(lab.values, job['old'])
                self.assertEqual(eng.state['mtu']['original'], 1396)

    def test_interrupted_pair_can_resume_after_authorized_helper_verification(self):
        for version in VERSIONS:
            with self.subTest(version=version), \
                    self.installation(version, 'pair', interrupted=True) as (service, lab, key, job):
                with patch('quantum.available', return_value=False):
                    with self.assertRaisesRegex(ValueError, 'quantum_unavailable'):
                        service.engine(service.row(key)).recover()
                    self.assertTrue(service.store.read('journal-' + key))
                    self.assertTrue(service.store.read(key)['critical'])
                    self.assertFalse(lab.exchanges)
                    self.assertEqual(lab.values, job['old'])
                    actions = lab.actions.copy()
                    service.tick(boot=True)
                    self.assertEqual(lab.actions, actions)
                with patch('quantum.available', return_value=True):
                    service.resume_journal(key, service.row(key)['rev'])
                self.assertEqual(lab.attempts, [job['old']])
                self.assertEqual(len(lab.exchanges), 1)
                self.assertFalse(service.store.read('journal-' + key))
                self.assertFalse(service.store.read(key).get('critical'))
                self.assertEqual(service.store.read(key)['mtu']['original'], 1396)


class Original065(unittest.TestCase):
    def replay(self, name, version='0.6.5'):
        saved = old_snapshot(name, version)
        key, active = saved['id'], saved['active']
        for module in (base, pq):
            self.enterContext(patch.object(module, 'PEER', active['peer']))
            self.enterContext(patch.object(module, 'SERVER', active['server']))
        self.enterContext(patch.object(base, 'GATEWAY', active['gateway4']))
        self.enterContext(patch.dict(base.PROFILE, server=active['server'],
                                     peer=active['peer'], gateway4=active['gateway4']))
        root = self.enterContext(tempfile.TemporaryDirectory())
        store = Store(root + '/conf', root + '/run')
        if name == 'negative':
            t = protected.ProtectedOperations()
            self.addCleanup(t.doCleanups)
            t.setUp()
            self.assertEqual(t.key, key)
            service, lab = t.service, t.lab
            service.store = store
            lab.now = saved['state']['records'][1]['time'] + active['retention'] * 86400 + 1
        else:
            self.enterContext(base.lab_identities())
            lab = pq.QuantumLab()
            lab.now = saved['time']
            service = Service(store, lab.native, lab, lab, lambda: lab.now, self.fail,
                              audit=lab.audit, alert=lambda *_: None)
        lab.values = saved['values']
        lab.rows = {key: dict(id=key, active=active, draft=active | saved.get('draft', {}),
                              rev=saved['rev'], guard=saved['guard'], paused=saved['paused'])}
        service.store.write(key, saved['state'])
        if 'guard-job' in saved:
            service.store.write('guard-' + key, saved['guard-job'])
        return service, lab, key

    def read_only(self, service):
        def files():
            return {path: path.read_bytes() for folder in (service.store.durable, service.store.run)
                    for path in folder.glob('*.json')}
        before = files()
        row, = service.index()['profiles']
        service.request('dashboard', {})
        self.assertEqual(files(), before)
        return row

    def test_066_open_and_corrupt_evidence_survive_boot_and_pruning(self):
        for corrupt in (False, True):
            with self.subTest(corrupt=corrupt):
                service, lab, key = self.replay('negative', '0.6.6')
                saved = service.store.read(key)
                self.assertEqual(saved['client_checks']['version'], 1)
                if corrupt:
                    saved['client_checks']['digest'] = '0' * 64
                    service.store.write(key, saved)
                original = copy.deepcopy(lab.rows)
                for boot in range(3):
                    if boot:
                        for path in service.store.run.glob('*.json'):
                            path.unlink()
                        service.tick(boot=True)
                    row = self.read_only(service)
                    review = row['state']['active_review']
                    self.assertFalse(review['verified'])
                    if corrupt:
                        self.assertTrue(review['evidence_invalid'])
                    else:
                        self.assertEqual(review['retests'], [dict(scenario='silent', device='A', family=4)])
                    current = service.store.read(key)
                    self.assertEqual(current['client_checks']['version'], 2 if boot else 1)
                    if boot == 1:
                        migrated = current
                    if boot == 2:
                        self.assertEqual(current, migrated)
                    self.assertEqual(lab.rows, original)
                    self.assertEqual(lab.actions + lab.exchanges, [])
                self.doCleanups()

    def test_066_guard_recovery_and_revocations_survive_two_boots(self):
        service, lab, key = self.replay('guard', '0.6.6')
        journal = service.store.read('guard-' + key)
        for _ in range(2):
            service.tick(boot=True)
            self.assertEqual(self.read_only(service)['state']['guard_status'], 'unconfirmed')
            self.assertEqual(service.store.read('guard-' + key), journal)
            self.assertTrue(all(r['revoked'] for r in service.store.read(key)['records']))
            self.assertEqual(lab.actions + lab.exchanges, [])

    def test_066_held_transaction_preserves_client_veto_counters_and_repair_charge(self):
        for retested in (False, True):
            with self.subTest(retested=retested):
                self.held_066(retested)
                self.doCleanups()

    def held_066(self, retested):
        import test_reassign
        import clientchecks
        t = test_reassign.Reassignment()
        self.addCleanup(t.doCleanups)
        f = t.start()
        saved = old_snapshot('held', '0.6.6')
        key, active, state = saved['id'], saved['active'], saved['state']
        f.lab.now, f.lab.rev, f.lab.values = saved['time'], saved['revision'], saved['values']
        f.lab.rows = {key: dict(id=key, rev=saved['rev'], active=active, draft=copy.deepcopy(active),
                             guard=saved['guard'], paused=False)}
        for module in (base, pq):
            for field in ('peer', 'server'):
                self.enterContext(patch.object(module, field.upper(), active[field]))
        t.relays = saved['relays']
        f.lab.route = lambda *_: True
        store = f.service.store
        state['sample_v1'] = old_snapshot('cursors', '0.6.6')
        journal = saved['journal-job']
        store.write(key, state)
        engine = f.service.engine(f.service.row(key))
        # Construct independent migration fixtures before loading the journal.
        observed = dict(state['records'][0], scenario='silent', device='A', result='leak')
        # A fault on a different effective path also demands a retest
        # on this one, but must survive its successful recovery.
        observed['client_path'] = 'a' * 64
        clientchecks.observe(engine.state, key, observed)
        if retested:
            passed = dict(observed, result='passed')
            del passed['client_path']
            clientchecks.observe(engine.state, key, passed)
        engine.persist()
        store.write('journal-' + key, journal)
        f.gate.arm(journal['payload'], None)
        for _ in range(2):
            f.service.tick(boot=True)
            self.assertEqual(f.gate.status(None), 'loaded')
            self.assertEqual(store.read(key)['critical_tx'], journal['payload']['next_rev'])
            self.assertTrue(store.read(key)['client_checks']['open'])
        if not retested:
            with self.assertRaisesRegex(ValueError, 'routing_conflict'):
                f.service.resume_journal(key, saved['rev'])
            self.assertEqual(f.gate.status(None), 'loaded')
            self.assertFalse(self.read_only(f.service)['state']['active_review']['verified'])
            self.assertTrue(store.read('journal-' + key))
            self.assertFalse(f.lab.actions)
            return
        f.service.resume_journal(key, saved['rev'])
        after = store.read(key)
        self.assertEqual(after['good'], f.lab.values)
        self.assertFalse(store.read('journal-' + key))
        self.assertFalse(after.get('critical'))
        self.assertEqual(after['closed']['tx'], journal['payload']['next_rev'])
        for field in ('sample_v1', 'repair_cycle', 'backoff'):
            self.assertEqual(after[field], state[field])
        self.assertTrue(after['client_checks']['open'])
        self.assertTrue(self.read_only(f.service)['state']['active_review']['verified'])
        self.assertTrue(clientchecks.status(after, observed)['retests'])
        self.assertEqual(f.lab.actions, [])

    def test_expired_leak_before_first_trim_paused_with_draft(self):
        service, lab, key = self.replay('negative')
        original = copy.deepcopy(lab.rows)
        for start in range(3):
            if start:
                service.tick(boot=True)
            row = self.read_only(service)
            self.assertTrue(row['paused'])
            self.assertNotEqual(row['active']['at'], '09:00')
            self.assertEqual(row['draft']['at'], '09:00')
            self.assertTrue(row['state']['guard_loaded'])
            engine = service.engine(service.row(key))
            inv = engine.inspect()
            self.assertFalse(engine.review(engine.audit(engine.p, inv), inv)['verified'])
            self.assertFalse(row['state']['active_review']['verified'])
            self.assertEqual(row['state']['active_review']['retests'],
                             [dict(scenario='silent', device='A', family=4)])
            state = service.store.read(key)
            if start == 0:
                self.assertNotIn('client_checks', state)
                self.assertEqual(len(state['records']), 3)
            elif start == 1:
                self.assertEqual([r['scenario'] for r in state['records']], ['review'])
                self.assertEqual(len(state['client_checks']['open']), 1)
                migrated = state
            else:
                self.assertEqual(state, migrated)
            self.assertEqual(lab.rows, original)
            self.assertEqual(lab.actions + lab.exchanges, [])

    def test_uncertain_guard_keeps_revocation_through_restarts(self):
        service, lab, key = self.replay('guard')
        job = service.store.read('guard-' + key)
        self.assertEqual(job['payload']['phase'], 'uncertain')
        for _ in range(2):
            row = self.read_only(service)
            self.assertEqual(row['state']['critical'], 'guard_unconfirmed')
            self.assertFalse(row['state']['guard_loaded'])
            self.assertEqual(row['state']['guard_status'], 'unconfirmed')
            service.tick(boot=True)
            self.assertEqual(service.store.read('guard-' + key), job)
            state = service.store.read(key)
            self.assertEqual([r.get('revoked') for r in state['records']], [True, True])
            self.assertEqual(state['protection'], '')
            self.assertEqual(lab.actions + lab.exchanges, [])

    def test_orphan_after_old_resume_never_silently_clears(self):
        service, lab, key = self.replay('orphan')
        for _ in range(2):
            self.assertFalse(service.store.read('journal-' + key))
            row = self.read_only(service)
            self.assertEqual(row['state']['critical'], 'orphan_critical')
            self.assertFalse(row['state']['journal_own'])
            service.tick(boot=True)
            self.assertEqual(service.store.read(key)['critical'], 'wg_device_missing')
            self.assertEqual(lab.actions + lab.exchanges, [])

    def test_067_paused_client_veto_survives_separate_draft_and_two_boots(self):
        self.paused_veto('0.6.7')

    def test_068_paused_client_veto_survives_separate_draft_and_two_boots(self):
        self.paused_veto('0.6.8')

    def paused_veto(self, version):
        service, lab, key = self.replay('negative', version)
        item = old_snapshot('negative', version)
        self.assertTrue(item['paused'])
        self.assertNotEqual(item['draft']['at'], item['active']['at'])
        for _ in range(2):
            service.tick(boot=True)
            profile = self.read_only(service)
            self.assertFalse(profile['state']['active_review']['verified'])
            self.assertEqual(profile['state']['active_review']['retests'],
                             [dict(scenario='silent', device='A', family=4)])
            self.assertEqual(service.store.read(key)['client_checks'], item['state']['client_checks'])
            self.assertTrue(lab.rows[key]['paused'])
            self.assertEqual(lab.rows[key]['draft'], item['active'] | item['draft'])
            self.assertEqual(lab.rows[key]['active'], item['active'])
            self.assertFalse(lab.actions + lab.exchanges)

    def test_067_partial_refresh_migration_and_open_warnings(self):
        self.open_warnings('0.6.7')

    def test_068_partial_refresh_migration_and_open_warnings(self):
        self.open_warnings('0.6.8')

    def open_warnings(self, version):
        import catalog

        for copied in (False, True):
            with self.subTest(copied=copied), patch('notifications._external') as sent:
                service, lab, key = self.replay('guard', version)
                item = old_snapshot('guard', version)
                store = service.store
                store.write('notified-' + key, item['notified'])
                service.cache = catalog.Catalog(store.durable)
                service.cache.backoff.write_text(item['retry'])
                if copied:
                    store.write('refresh', item['refresh'])
                    service.cache.backoff.unlink()
                for _ in range(2):
                    for path in store.run.glob('*.json'):
                        path.unlink()
                    service.tick(boot=True)
                    self.assertEqual(service.catalog('Europe/Berlin')[0]['manual_after'], lab.now + 1800)
                    self.assertEqual(store.read('guard-' + key), item['guard-job'])
                    for prefix, field, reason in [('bell-', 'guard', 'guard_unconfirmed'),
                                                  ('bell-catalog-', 'catalog', 'catalog_network')]:
                        bell = store.read(prefix + key, True)
                        self.assertEqual((bell['time'], bell['reason']), (item['notified'][field]['time'], reason))
                    self.assertEqual(store.read('notified-' + key), item['notified'])
                    self.assertTrue(all(r['revoked'] for r in store.read(key)['records']))
                    self.assertFalse(lab.actions + lab.exchanges)
                    sent.assert_not_called()
                self.doCleanups()


class Interrupted067(unittest.TestCase):
    def test_saved_rollback_and_running_target_from_original_workers(self):
        self.interrupted('0.6.7')

    def test_068_saved_rollback_and_running_target_from_original_workers(self):
        self.interrupted('0.6.8')

    def test_068_prepared_child_survives_two_boots_and_interrupted_handover(self):
        for phase, mode in product(('charged', 'unpaid'), ('plugin', 'pair')):
            with self.subTest(phase=phase, mode=mode):
                try:
                    self.replay(old_snapshot(phase, '0.6.8')[mode], retired=True)
                finally:
                    self.doCleanups()

    def interrupted(self, version):
        for phase, mode, retired in product(('rollback', 'reverted'), ('plugin', 'pair'), (True, False)):
            with self.subTest(phase=phase, mode=mode, retired=retired):
                try:
                    self.replay(old_snapshot(phase, version)[mode], retired)
                finally:
                    self.doCleanups()

    def replay(self, saved, retired):
        import test_rescue

        f = test_rescue.Rescue()
        self.addCleanup(f.doCleanups)
        active = saved['active']
        for module in (base, pq):
            for field in ('peer', 'server'):
                self.enterContext(patch.object(module, field.upper(), active[field]))
        self.enterContext(patch.dict(base.PROFILE, server=active['server'], peer=active['peer'],
                                     gateway4=active['gateway4']))
        self.enterContext(patch.object(base, 'GATEWAY', active['gateway4']))
        f.start(watchdog=True, multihop=True, quantum=active['quantum'])
        root = self.enterContext(tempfile.TemporaryDirectory())
        service, lab, key = f.service, f.lab, saved['id']
        f.key = key
        store = service.store = Store(root + '/conf', root + '/run')
        lab.rows = {key: dict(id=key, rev=saved['rev'], active=active, draft=copy.deepcopy(active),
                             guard=saved['guard'], paused=False)}
        lab.values, lab.rev, lab.preimage = saved['values'], saved['revision'], saved['preimage']
        lab.now = saved['time']
        if active['quantum']:
            lab.running, lab.mtu, lab.runtime_mtu = saved['running'], saved['mtu'], saved['runtime_mtu']
            lab.exchanges.clear()
        f.outcomes = []
        runtime = saved['runtime']
        job = saved['journal-job']['payload']
        child = job if 'parent' in job else None
        if child:
            job = child['parent']
            self.assertEqual(child['phase'], 'prepared')
            self.assertEqual(saved['gate'], child['gate'])
            f.gate.saved, f.gate.loaded = saved['gate'], None
        self.assertEqual(saved['actions'], ['write', 'apply', 'write'])
        self.assertEqual((lab.values, runtime), (job['old'], job['target']))
        self.assertNotEqual(lab.values, runtime)
        store.write(key, saved['state'])
        store.write('journal-' + key, saved['journal-job'])
        snapshot, native, load = lab.snapshot, service.native, lab.load

        def observe(profile, inv, values):
            return snapshot(profile, inv, values) if runtime == values else dict(matches=False, quantum=False)

        def apply(op, **kwargs):
            nonlocal runtime
            result = native(op, **kwargs)
            if op in ('apply', 'repair'):
                runtime = lab.values.copy()
            return result

        def catalogue(*args, **kwargs):
            result = load(*args, **kwargs)
            if retired:
                result['version'] = 'b' * 64
                for relay in result['relays']:
                    if relay['hostname'] == job['current'][0 if child else 1]:
                        relay['active'] = False
            return result

        lab.snapshot, service.native, lab.load = observe, apply, catalogue
        queued = []
        service.spawn = queued.append
        for boot in range(2):
            for path in store.run.glob('*.json'):
                path.unlink()
            service.tick(boot=True)
            self.assertEqual(len(queued), 0 if child else int(boot == 0))
            if queued:
                worker = queued.pop()
                service.worker(worker)
                outcome = service.job(worker)
                self.assertEqual(outcome.get('error', ''), 'reassign_failed' if retired else '', outcome)
            self.assertEqual(store.read(key)['good'], saved['state']['good'])
            self.assertEqual(store.read(key).get('backoff'), saved['state'].get('backoff'))
            self.assertEqual(store.read(key)['blocked'], saved['state']['blocked'])
            if child:
                self.assertEqual(store.read('journal-' + key), saved['journal-job'])
                self.assertEqual(store.read(key)['critical_tx'], saved['state']['critical_tx'])
                self.assertEqual((lab.values, runtime), (job['old'], job['target']))
                self.assertFalse(lab.actions + getattr(lab, 'exchanges', []))
            elif retired:
                self.assertEqual(f.gate.status(None), 'loaded')
                self.assertEqual(f.gate.states, {'C/tcp'})
                self.assertEqual(store.read('journal-' + key)['payload']['next_rev'], job['next_rev'])
                self.assertEqual((lab.values, runtime), (job['old'], job['target']))
                self.assertFalse(lab.actions + getattr(lab, 'exchanges', []))
            else:
                self.assertEqual(lab.actions, ['repair', 'apply'] if active['quantum'] else ['apply'])
                self.assertEqual(len(getattr(lab, 'exchanges', [])), int(active['quantum']))
                self.assertEqual(runtime, job['old'])
                self.assertFalse(store.read('journal-' + key))
        if child:
            write = store.write

            def interrupt(name, value, volatile=False):
                write(name, value, volatile)
                if name == key and value.get('critical_tx') == job['next_rev']:
                    self.assertEqual(f.gate.status(None), 'loaded')
                    raise base.Crash()

            args = key, saved['rev']
            with patch.object(store, 'write', interrupt), self.assertRaises(base.Crash):
                service.resume_journal(*args)
            self.assertEqual(store.read('journal-' + key), saved['journal-job'])
            f.gate.loaded = None
            f.gate.states.add('A/tcp')
            service.resume_journal(*args)
            with self.assertRaisesRegex(ValueError, 'blocked'):
                service.resume_journal(*args)
            self.assertEqual(f.gate.status(None), 'loaded')
            self.assertEqual(f.gate.states, {'C/tcp'})
            self.assertEqual(store.read(key)['critical_tx'], job['next_rev'])
            self.assertEqual(store.read(key).get('backoff'), saved['state'].get('backoff'))
            self.assertEqual(store.read('journal-' + key)['payload']['abandoned_child'], child['next_rev'])
            self.assertNotEqual(service.inspect_journal(*args)['challenge'], saved['challenge'])
            self.assertEqual((lab.values, runtime), (job['old'], job['target']))
            self.assertFalse(lab.actions + getattr(lab, 'exchanges', []))
            self.assertNotIn('release', f.gate.trace)
        if retired:
            lab.now = max(saved['state']['blocked'].values()) + 1
            service.resume_journal(key, saved['rev'])
            self.assertEqual(lab.values, runtime)
            self.assertEqual(store.read(key)['good'], job['target'])
            self.assertEqual(store.read(key)['closed']['tx'], job['next_rev'])
            self.assertFalse(store.read('journal-' + key))
            self.assertFalse(store.read(key).get('critical'))
            self.assertTrue(any(values == runtime and verify for values, verify in f.checks))
            self.assertEqual(f.gate.trace.count('release'), 1)
        self.assertEqual(f.gate.status(None), 'absent')

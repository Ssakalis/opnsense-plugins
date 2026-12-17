"""Replay synthetic model data from e6f7135 (0.6.3) and e60c115 (0.6.4).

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
from main import Service
import quantum
from storage import Store


class Upgrade(unittest.TestCase):
    @contextmanager
    def installation(self, version, mode, *, interrupted=False, paused=False):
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
        state = fixture['state'] | data['state']
        if version == '0.6.4':
            state['protection'] = ''
            for record in state['records']:
                record['protection_id'] = None
        # A different relay pair is still serving a temporary ban.
        state['blocked']['gb-xxx-wg-005|fi-xxx-wg-008'] = lab.now + 600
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
        for version, mode, paused in product(('0.6.3', '0.6.4'), ('plugin', 'pair'), (True, False)):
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
        for version, mode in product(('0.6.3', '0.6.4'), ('plugin', 'pair')):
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
                actions = lab.actions.copy()
                service.engine(service.row(key)).recover()
                self.assertEqual(lab.actions, actions)
                self.assertEqual(len(lab.exchanges), int(mode == 'pair'))

    def test_unverified_pair_on_boot_blocks_rekey_without_downgrade(self):
        for version in ('0.6.3', '0.6.4'):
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
        for version in ('0.6.3', '0.6.4'):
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

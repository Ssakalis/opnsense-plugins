"""Only the proven owner may explicitly replace a vanished relay."""
import copy
import unittest
from unittest.mock import patch

import test_engine as base
import test_rescue as rescue
import selection
import routing


class Reassignment(unittest.TestCase):
    def start(self, index=0, remove=True, **opts):
        f = rescue.Rescue()
        self.addCleanup(f.doCleanups)
        f.start(watchdog=True, **opts)
        if opts.get('quantum'):
            self.enterContext(patch('companion.status', return_value='verified'))
        f.outcomes = []
        f.lab.version = 'a' * 64
        self.relays = copy.deepcopy(base.ALL)
        self.retired = next(r for r in self.relays if r['hostname'] == f.pair[index])
        if remove:
            self.relays.remove(self.retired)
        load = f.lab.load

        def catalog(now, **kw):
            return dict(load(now, **kw), relays=copy.deepcopy(self.relays))

        f.lab.load = catalog
        f.lab.entry_online = lambda p, inv, target: target != f.before
        f.lab.route = f.lab.entry_online
        self.args = dict(f.args, **f.target, confirm=True, catalog=f.lab.version)
        self.f = f
        return f

    def request(self):
        service = self.f.service
        job = service.request('reassign', self.args)['job']
        service.worker(job)
        return service.job(job)

    def test_removed_either_hop_with_or_without_quantum(self):
        for index, multi in [(0, False), (0, True), (1, True)]:
            for pq in (False, True):
                with self.subTest(index=index, multi=multi, pq=pq):
                    f = self.start(index, quantum=pq, multihop=multi)
                    status = f.service.index()['profiles'][0]['state']
                    offer = status.get('reassignment', {})
                    self.assertEqual(offer.get('reason'), 'relay_removed', status)
                    self.assertEqual(tuple(offer['previous']), f.pair)
                    self.assertTrue(offer['allowed'])
                    self.assertFalse(status['current_allowed'])
                    self.assertNotIn('pubkey', str(status))
                    for action in ('rotate', 'manual', 'restore'):
                        with self.assertRaisesRegex(ValueError, 'relay_removed'):
                            f.act(action, **f.target)
                    self.assertEqual(f.act('watchdog')['reason'], 'relay_removed')
                    f.unchanged()
                    out = self.request()
                    self.assertEqual(out['status'], 'done', out)
                    pair = (f.target['entry'], f.target.get('exit', f.target['entry']))
                    self.assertEqual(f.lab.values, selection.mapping(self.relays, pair, f.engine().p))
                    self.assertEqual(f.engine().state['good'], f.lab.values)
                    self.assertNotEqual(f.engine().state.get('previous'), f.before)
                    self.assertEqual(len(f.engine().state['backoff']['repairs']), 1)
                    self.assertNotIn('reassignment', f.service.index()['profiles'][0]['state'])
                    self.assertTrue(f.act('rotate')['verified'])
                    if pq:
                        with self.assertRaisesRegex(ValueError, 'quantum_required'):
                            f.act('release')
                    else:
                        f.act('release')
                        self.assertFalse(f.engine().row['active'])

    def test_ownership_outlives_history_without_auto_claim(self):
        for legacy, lost in [(True, False), (True, True), (False, True)]:
            with self.subTest(legacy=legacy, lost=lost):
                f = self.start()
                e = f.engine()
                if legacy:
                    e.state.pop('relay_binding', None)
                    e.state['records'][0]['review_parts'] = dict(review_profile=routing._digest(routing.review_profile(e.p)))
                if lost:
                    e.state.update(success=[], history=[])
                e.persist()
                e.store.write(f.key, None, True)
                result = self.request()
                if legacy and lost:
                    self.assertEqual(result.get('error'), 'ownership_unknown')
                    f.unchanged()
                else:
                    self.assertEqual(result['status'], 'done', result)

    def test_identity_change_and_reuse(self):
        for role, field, value in [(0, 'ipv4_addr_in', '1.1.1.1'), (0, 'pubkey', base.BASE['pubkey']),
                                   (1, 'pubkey', base.BASE['pubkey']), (1, 'multihop_port', 45678)]:
            with self.subTest(role=role, field=field):
                f = self.start(role, remove=False)
                if field == 'pubkey':
                    value = next(r['pubkey'] for r in base.ALL if r['hostname'] != self.retired['hostname'])
                    self.relays[:] = [r for r in self.relays if r['pubkey'] != value]
                self.retired[field] = value
                offer = f.service.index()['profiles'][0]['state']['reassignment']
                self.assertEqual(offer['reason'], 'relay_identity_changed')
                self.args['exit' if role else 'entry'] = self.retired['hostname']
                self.assertEqual(self.request()['error'], 'recovery_target')
                f.unchanged()

    def test_inactive_is_not_removed_and_duplicate_is_ambiguous(self):
        for duplicate in (True, False):
            f = self.start(remove=False)
            if duplicate:
                self.retired['errors'] = ['duplicate_hostname']
            else:
                self.retired['active'] = False
            self.assertEqual(self.request()['error'], 'catalog_ambiguous' if duplicate else 'recovery_target')
            f.unchanged()

    def test_recheck_before_mutation(self):
        for code in ('guard_required', 'catalog_stale', 'catalog_changed', 'runtime_peer', 'entry_route',
                     'wan_unknown', 'external_change', 'ownership_unknown', 'revision_changed', 'recovery_required'):
            with self.subTest(code=code):
                f = self.start()
                job = f.service.request('reassign', self.args)['job']
                if code == 'catalog_stale':
                    f.lab.stale = True
                elif code == 'catalog_changed':
                    f.lab.version = 'b' * 64
                elif code == 'runtime_peer':
                    f.lab.snapshot = lambda *a: {'matches': False}
                elif code == 'entry_route':
                    f.lab.route = lambda *a: False
                elif code == 'wan_unknown':
                    f.lab.entry_online = lambda *a: False
                elif code == 'guard_required':
                    f.lab.rows[f.key].pop('guard')
                elif code == 'external_change':
                    f.lab.values = base.BASE.copy()
                elif code == 'ownership_unknown':
                    f.lab.rows[f.key]['active']['server'] = base.OTHER
                    f.lab.rows[f.key]['draft']['server'] = base.OTHER
                elif code == 'revision_changed':
                    f.lab.rows[f.key]['rev'] = 'b' * 32
                elif code == 'recovery_required':
                    f.engine().store.write(f.engine().journal, {'payload': {}})
                f.service.worker(job)
                self.assertEqual(f.service.job(job).get('error'), code)
                self.assertFalse(f.lab.actions)
                self.assertFalse(f.engine().state.get('backoff', {}).get('repairs'))

    def test_malformed_and_implicit_targets(self):
        f = self.start()
        for bad in (dict(confirm=False), dict(confirm=1), dict(extra=True), dict(entry='invalid/host'),
                    dict(catalog='A'*64), dict(exit=None)):
            with self.assertRaises(ValueError):
                f.service.request('reassign', dict(self.args, **bad))
        f.unchanged()

    def test_failed_exit_never_restores_retired_peer(self):
        f = self.start()
        f.lab.fail = ['exit_mismatch']
        self.assertEqual(self.request()['error'], 'reassign_failed')
        self.assertEqual(len(f.lab.attempts), 1)
        self.assertEqual(f.engine().state['good'], f.before)
        self.assertEqual(f.engine().state['critical'], 'reassign_failed')
        self.assertTrue(f.engine().store.read(f.engine().journal))
        f.service.tick(boot=True)
        self.assertEqual(len(f.lab.attempts), 1)

    def test_crash_and_reverify_without_second_change(self):
        f = self.start()
        f.lab.crash = 'probe'
        with self.assertRaises(base.Crash):
            self.request()
        f.lab.crash = None
        e = f.engine()
        e.store.write(f.key, None, True)
        f.engine().recover()
        self.assertEqual(f.engine().state['good'], f.lab.values)
        self.assertEqual(len(f.lab.attempts), 1)
        self.assertFalse(e.store.read(e.journal))

    def test_explicit_reassignment_preserves_pause(self):
        f = self.start()
        f.act('pause')
        self.args['rev'] = f.engine().row['rev']
        self.assertTrue(f.service.index()['profiles'][0]['state']['reassignment']['allowed'])
        out = self.request()
        self.assertEqual(out['status'], 'done', out)
        self.assertTrue(f.engine().row['paused'])
        f.act('resume')

    def test_attempted_reassignment_can_only_verify_its_own_job(self):
        f = self.start()
        f.lab.fail = ['exit_unavailable']
        self.assertEqual(self.request()['error'], 'reassign_failed')
        with self.assertRaisesRegex(ValueError, 'revision_changed'):
            f.service.resume_journal(f.key, '0' * 32)
        f.service.resume_journal(f.key, self.args['rev'])
        self.assertEqual(f.engine().state['good'], f.lab.values)
        self.assertFalse(f.engine().state.get('critical'))
        self.assertEqual(len(f.lab.attempts), 1)
        with self.assertRaisesRegex(ValueError, 'recovery_required'):
            f.service.resume_journal(f.key, self.args['rev'])

    def test_interrupted_recovery_cannot_adopt_changed_entry_key(self):
        f = self.start()
        f.lab.crash = 'probe'
        with self.assertRaises(base.Crash):
            self.request()
        f.lab.crash = None
        f.lab.version = 'c' * 64
        next(r for r in self.relays if r['hostname'] == f.target['entry'])['pubkey'] = self.retired['pubkey']
        with self.assertRaisesRegex(ValueError, 'commit_forbidden'):
            f.engine().recover()
        self.assertEqual(f.engine().state['good'], f.before)
        self.assertEqual(len(f.lab.attempts), 1)

    def test_console_resume_requires_loaded_target_after_lost_native_reply(self):
        for step in ('write', 'repair'):
            with self.subTest(step=step):
                f = self.start()
                f.lab.crash = step
                with self.assertRaises(base.Crash):
                    self.request()
                f.lab.crash = None
                with self.assertRaisesRegex(ValueError, 'reassign_failed'):
                    f.engine().recover()
                actions = f.lab.actions.copy()
                f.lab.snapshot = lambda *a: {'matches': False}
                with self.assertRaisesRegex(ValueError, 'runtime_peer'):
                    f.service.resume_journal(f.key, self.args['rev'])
                f.lab.snapshot = lambda *a: {'matches': True}
                f.service.resume_journal(f.key, self.args['rev'])
                self.assertEqual(f.lab.actions, actions)
                self.assertEqual(f.engine().state['good'], f.lab.values)

    def test_held_helper_cannot_offer_reassignment_under_pq(self):
        f = self.start(quantum=True)
        for helper in ('checking', 'interrupted', 'incomplete', 'failed'):
            with patch('companion.status', return_value=helper):
                state = f.service.index()['profiles'][0]['state']
                self.assertFalse(state['reassignment']['allowed'])
                self.assertEqual(state['reassignment']['reason'], 'quantum_unavailable')
        f.unchanged()

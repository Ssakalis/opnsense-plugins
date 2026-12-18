"""Read-only dashboard status with command-free, synthetic native fixtures."""
import json
from pathlib import Path
import random
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src/opnsense/scripts/MullvadRotator'))
from main import Service
from storage import Store
from test_engine import A, ALL, Lab, PROFILE
import routing
import selection
from xml.etree import ElementTree


class DashboardLab(Lab):
    def __init__(self):
        super().__init__()
        self.matches = True
        self.alias_kind = 'host'

    def native(self, op, **args):
        reply = super().native(op, **args)
        if op == 'check':
            reply['aliases'] = [dict(name='CLIENTS', type=self.alias_kind, enabled=True)]
        return reply

    def snapshot(self, profile, inv, values):
        return dict(matches=self.matches, handshake=self.now - 40, loaded_endpoint='8.8.8.1:51820',
                    extra='SENSITIVE')

    def check(self, *args, **kwargs):
        raise AssertionError('dashboard refresh must never probe the tunnel')

    def audit(self, profile, inv):
        parts = {k: routing._digest([k, self.fingerprint]) for k in (
            'review_profile', 'review_interfaces', 'review_gateways', 'review_aliases', 'review_config')}
        policy = routing._digest(parts)
        parts.update(review_rules=routing._digest('rules'), review_nat=routing._digest('nat'))
        return dict(fingerprint=routing._digest(parts), review_parts=parts, policy_id=policy,
                    probe_safe=True, errors=False, counters={},
                    sources=['10.0.0.11/32', '10.0.0.12/32', 'fd00::/64'])


class DashboardTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.store = Store(root / 'conf', root / 'run')
        self.lab = DashboardLab()
        self.service = Service(self.store, self.lab.native, self.lab, self.lab, lambda: self.lab.now,
                               lambda *_: self.fail('unexpected job'), audit=self.lab.audit, rng=random.Random(3))
        self.key = self.service.save(dict(PROFILE, multihop=False))['id']
        row = self.lab.rows[self.key]
        row.update(paused=False, active=row['draft'].copy())
        self.report = self.lab.audit(row['active'], {})
        self.state = dict(managed=self.lab.values, records=[
            self.record('review', f, 'admin', 'passed') for f in (4, 6)])
        self.store.write(self.key, self.state)
        self.sample = dict(runtime=dict(loaded_endpoint='8.8.8.1:51820'), time=self.lab.now - 2,
                           loss=0, jitter=1, ms=10, verified=True, status='healthy', extra='SENSITIVE')
        self.store.write(self.key, dict(checks=[self.sample],
                                        confirmed_exit=dict(host='de-xxx-wg-001', time=self.lab.now - 1)), True)

    def record(self, scenario, family, device, result):
        return routing.record(dict(scenario=scenario, family=family, device=device, result=result,
                                   fingerprint=self.report['fingerprint']), self.report, self.lab.now)

    def card(self):
        result = self.service.request('dashboard', {})
        self.assertTrue(result['ok'])
        return result['profiles'][0]

    def test_settings_save_keeps_dashboard_and_scheduler_in_sync(self):
        for schedule in (False, True):
            row = self.service.row(self.key)
            self.service.save(dict(row['draft'], rev=row['rev'], schedule=schedule), apply_settings=True)
            card = self.card()
            self.assertFalse(card['pending'])
            self.assertEqual(card['next_run'], self.service.index()['profiles'][0]['state']['next_run'])
            if schedule:
                self.assertGreater(card['next_run'], self.lab.now)
            else:
                self.assertIsNone(card['next_run'])

    def test_native_widget_metadata_only_needs_status_permission(self):
        root = Path(__file__).resolve().parents[1] / 'src/opnsense/www/js/widgets'
        module = ElementTree.parse(root / 'Metadata/MullvadRotator.xml').find('mullvadrotator')
        self.assertTrue((root / module.findtext('filename')).is_file())
        self.assertEqual([e.text for e in module.findall('./endpoints/endpoint')],
                         ['/api/mullvadrotator/status/dashboard'])

    def test_exhausted_catalogue_has_cause_last_success_and_no_pending_attempt(self):
        now = self.lab.now
        for error in ('catalog_stale','catalog_corrupt','catalog_missing'):
            self.store.write('refresh', dict(status='failed', job=self.key, error='catalog_network',
                                             failures=[now - 1200, now - 900, now], finished=now,
                                             last_success=now - 5 * 86400))
            before = self.store.path('refresh', False).read_bytes()
            with patch.object(self.lab, 'load', side_effect=ValueError(error)):
                card = self.card()
                index = self.service.index()
                for state in (card, index['profiles'][0]['state']):
                    self.assertEqual(state['schedule_status'], 'catalog_exhausted')
                    self.assertEqual(state['schedule_error'], 'catalog_network')
                    self.assertIsNone(state['next_run'])
                self.assertEqual(card['catalog_success'], now - 5 * 86400)
                self.assertTrue(index['catalog']['exhausted'])
                self.assertFalse(card['can_rotate'])
                self.assertEqual(self.store.path('refresh', False).read_bytes(), before)
            self.assertTrue(self.card()['can_rotate'])

    def test_corrupt_retry_is_read_only_for_the_dashboard_and_index(self):
        from catalog import Catalog
        self.service.cache = Catalog(self.store.durable)
        self.service.cache.backoff.write_text('untrusted-content')
        before = {p: p.read_bytes() for d in (self.store.durable, self.store.run) for p in d.iterdir()}
        index = self.service.index()
        card = self.card()
        self.assertEqual(index['catalog']['refresh_error'], 'catalog_retry_invalid')
        self.assertEqual(card['schedule_status'], 'waiting_catalog')
        self.assertFalse(card['can_rotate'])
        self.assertNotIn('untrusted-content', json.dumps([index, card]))
        self.assertEqual(before, {p: p.read_bytes() for d in (self.store.durable, self.store.run) for p in d.iterdir()})

    def test_dashboard_is_passive_and_minimal(self):
        before = {p: p.read_bytes() for d in (self.store.durable, self.store.run) for p in d.iterdir()}
        item = self.card()
        self.assertEqual(item['status'], 'healthy')
        self.assertEqual(item['entry'], item['exit'])
        self.assertEqual(item['confirmed'], self.lab.now - 1)
        self.assertEqual(item['evidence']['hosts4'], 2)
        self.assertEqual(item['evidence']['result'], 'untested')
        self.assertTrue(item['can_rotate'])
        self.assertGreaterEqual(item['next_run'], self.lab.now)
        self.assertNotRegex(json.dumps(item), '10.0.0.1|SENSITIVE|privkey|pubkey|psk|CLIENTS|NEVER')
        self.assertFalse(self.lab.actions)
        self.assertEqual(before, {p: p.read_bytes() for d in (self.store.durable, self.store.run) for p in d.iterdir()})

    def test_mismatch_overrides_older_confirmation(self):
        eng = self.service.engine(self.service.row(self.key))
        eng.result(dict(self.sample, time=self.lab.now, verified=False, status='failed', exit_status='mismatch'))
        card = self.card()
        self.assertNotIn('confirmed',card)
        self.assertTrue(card['exit_mismatch'])
        self.assertNotIn('confirmed_exit',eng.live)

    def test_hybrid_dashboard_requires_current_binding_on_managed_active_peer(self):
        suite = 'ML-KEM-1024 + HQC-256'
        row = self.lab.rows[self.key]
        row['draft']['quantum'] = True
        runtime = dict(matches=True, quantum=True, quantum_suite=suite, loaded_endpoint='8.8.8.1:51820')
        self.store.write(self.key, dict(checks=[dict(self.sample, runtime=runtime)]), True)
        with patch.object(self.lab, 'snapshot', return_value=runtime) as snapshot:
            self.assertNotIn('quantum_suite', self.card())  # Only the draft requested it.
            row['active'] = row['draft'].copy()
            self.lab.values = self.state['managed'] = selection.mapping(ALL, (A, A), row['active'])
            self.store.write(self.key, self.state)
            self.assertEqual(self.card()['quantum_suite'], suite)
            self.store.write(self.key, dict(checks=[self.sample]), True)
            item = self.card()
            self.assertEqual(item['quantum_suite'], suite)
            self.assertTrue(item['stale'])  # A previous check on this endpoint predates hybrid support.
            self.store.write(self.key, dict(checks=[dict(self.sample, runtime=runtime)]), True)
            for change in (dict(matches=False), dict(quantum=False), dict(quantum_suite=None),
                           dict(quantum_suite='ML-KEM-1024'), dict(loaded_endpoint=None)):
                snapshot.return_value = dict(runtime, **change)
                item = self.card()
                self.assertNotIn('quantum_suite', item)
                self.assertNotEqual(item['status'], 'healthy')
            snapshot.return_value = runtime
            self.store.write(self.key, dict(self.state, quantum_pending=True))
            self.assertNotIn('quantum_suite', self.card())
            self.store.write(self.key, dict(self.state, managed={}))
            self.assertNotIn('quantum_suite', self.card())

    def test_pq_recheck_updates_dashboard_and_index_without_changing_the_live_profile(self):
        from test_protected_operations import ProtectedOperations
        lab = ProtectedOperations()
        self.addCleanup(lab.doCleanups)
        lab.setUp()
        runtime = dict(matches=True, quantum=True, quantum_suite='ML-KEM-1024 + HQC-256',
                       loaded_endpoint='8.8.8.1:3015')
        before = lab.service.row(lab.key)
        with patch.object(lab.lab, 'snapshot', return_value=runtime):
            for helper in ('unverified', 'verified', 'checking', 'failed', 'manual', 'incomplete'):
                with self.subTest(helper=helper):
                    lab.helper.return_value = helper
                    allowed = helper in ('verified', 'manual')
                    index = lab.service.index()
                    card = lab.service.request('dashboard', {})['profiles'][0]
                    self.assertEqual(index['quantum_available'], allowed)
                    self.assertEqual(card['can_rotate'], allowed)
                    self.assertEqual(card.get('rotate_block', ''), index['profiles'][0]['state']['actions']['rotate'])
                    self.assertEqual(card['quantum_suite'], runtime['quantum_suite'])
            lab.record('silent', 'A', 'leak')
            for helper in ('unverified', 'verified'):
                lab.helper.return_value = helper
                card = lab.service.request('dashboard', {})['profiles'][0]
                self.assertFalse(card['can_rotate'])
                self.assertEqual(card['rotate_block'], lab.status()['actions']['rotate'])
                self.assertNotEqual(card['rotate_block'], 'quantum_unavailable')
        self.assertEqual(lab.service.row(lab.key), before)
        self.assertFalse(lab.lab.actions)
        self.assertFalse(lab.lab.exchanges)

    def test_dashboard_blocks_pending_draft_and_runtime_conflicts(self):
        self.lab.rows[self.key]['draft']['multihop'] = True
        item = self.card()
        self.assertTrue(item['pending'])
        self.assertEqual(item['rotate_block'], 'draft_pending')
        self.assertFalse(item['multihop'])
        self.assertFalse(item['can_rotate'])
        self.lab.matches = False
        self.assertEqual(self.card()['status'], 'runtime')
        self.lab.issues = ['admin_disabled']
        item = self.card()
        self.assertEqual(item['status'], 'manual')
        self.assertFalse(item['can_check'])

    def test_dashboard_expiry_and_failed_evidence(self):
        self.lab.alias_kind = 'network'
        self.state['records'].append(self.record('silent', 4, 'A', 'leak'))
        self.store.write(self.key, self.state)
        item = self.card()
        self.assertIsNone(item['evidence']['hosts4'])
        self.assertEqual(item['evidence']['result'], 'conflict')
        self.assertFalse(item['can_rotate'])
        self.lab.fingerprint = 'updated'
        self.assertEqual(self.card()['evidence']['result'], 'outdated')

    def test_dashboard_chart_bounds_and_unknowns(self):
        old = dict(self.sample, time=self.lab.now - 86401)
        checks = [self.sample] * 49 + [dict(self.sample, status='failed', verified=False),
                                      dict(self.sample, status='unverifiable', verified=False), old]
        self.store.write(self.key, dict(checks=checks), True)
        item = self.card()
        self.assertEqual(len(item['samples']), 48)
        self.assertEqual([s['passed'] for s in item['samples'][-3:]], [1, 0, None])
        self.assertTrue(item['stale'])
        self.assertEqual(item['status'], 'unverifiable')

    def test_unfinished_guard_change_survives_runtime_reset_and_only_allows_diagnosis(self):
        self.store.write('guard-' + self.key, dict(incomplete=True))
        self.store.write(self.key, None, True)
        item = self.card()
        self.assertFalse(item['can_rotate'])
        self.assertFalse(item['can_check'])
        self.assertEqual(item['rotate_block'], 'guard_unconfirmed')
        self.assertEqual(self.store.read('guard-' + self.key), dict(incomplete=True))

    def test_valid_cached_catalog_after_refresh_error_and_hard_freshness_limit(self):
        self.store.write('refresh', dict(status='failed', error='timeout', finished=self.lab.now,
                                         attempts=[self.lab.now]))
        self.assertTrue(self.card()['can_rotate'])
        for delta in (1, -72 * 3600 - 1):
            cached = dict(self.lab.load(self.lab.now), fetched=self.lab.now + delta)
            with patch.object(self.lab, 'load', return_value=cached):
                self.assertFalse(self.card()['can_rotate'])
                item = self.card()
                self.assertEqual(item['rotate_block'], 'catalog_stale')
                self.assertEqual(item['schedule_status'], 'waiting_catalog')
                self.assertEqual(item['next_run'], self.lab.now + 300)

    def test_dashboard_no_automation_after_critical_record_or_pause(self):
        self.lab.rows[self.key]['paused'] = True
        self.assertFalse(self.card()['can_rotate'])
        self.assertIsNone(self.card()['next_run'])
        self.lab.rows[self.key]['paused'] = False
        self.store.write('journal-' + self.key, dict(incomplete=True))
        self.assertFalse(self.card()['can_check'])
        self.assertFalse(self.card()['can_rotate'])
        self.assertEqual(self.card()['status'], 'manual')

    def test_native_clear_blocks_index_widget_and_worker_without_a_cached_audit(self):
        row = self.service.row(self.key)
        eng = self.service.engine(row)
        eng.run('clear', {'rev': row['rev']})
        self.assertNotIn('audit', self.store.read(self.key, True))
        files = lambda: {p: p.read_bytes() for d in (self.store.durable, self.store.run) for p in d.iterdir()}
        before = files()
        for _ in range(2):
            status = self.service.index()['profiles'][0]['state']
            self.assertEqual(status['actions']['rotate'], 'manual_review_required')
            self.assertEqual(self.card()['rotate_block'], status['actions']['rotate'])
            self.assertFalse(status['active_review']['verified'])
            self.assertEqual(status['actions']['check'], '')
        self.assertEqual(files(), before)
        with self.assertRaisesRegex(ValueError, 'manual_review_required'):
            self.service.engine(row).run('rotate', {'rev': row['rev']})
        self.assertEqual(self.lab.actions, [])

    def test_index_widget_reject_stale_future_or_unknown_session(self):
        for delta in (1, -72 * 3600 - 1):
            cached = dict(self.lab.load(self.lab.now), fetched=self.lab.now + delta)
            with patch.object(self.lab, 'load', return_value=cached):
                self.assertEqual(self.service.index()['profiles'][0]['state']['actions']['rotate'], 'catalog_stale')
                self.assertEqual(self.card()['rotate_block'], 'catalog_stale')
        with patch.object(self.lab, 'snapshot', return_value={}):
            self.assertEqual(self.service.index()['profiles'][0]['state']['actions']['rotate'], 'runtime_peer')
            self.assertEqual(self.card()['rotate_block'], 'runtime_peer')

    def test_persistent_retest_required_after_raw_leak_expires_on_native_policy(self):
        old = dict(self.record('silent', 4, 'C', 'leak'), time=self.lab.now - 366 * 86400)
        self.state['records'].insert(0, old)
        self.store.write(self.key, self.state)
        before = self.store.path(self.key, False).read_bytes()
        card = self.card()
        self.assertFalse(card['can_rotate'])
        self.assertEqual(card['evidence']['result'], 'conflict')
        self.assertEqual(self.store.path(self.key, False).read_bytes(), before)
        self.assertNotIn('client_checks', json.dumps(card))

    def test_native_banned_origin_requires_guard_before_any_transfer(self):
        pair = selection.identify(ALL, self.lab.values)
        self.store.write(self.key, dict(self.state, blocked={'|'.join(pair): self.lab.now + 1800}))
        actions = self.service.index()['profiles'][0]['state']['actions']
        self.assertEqual(actions['rotate'], 'guard_required')
        self.assertEqual(actions['manual'], 'guard_required')
        self.assertEqual(actions['check'], '')
        self.assertFalse(self.card()['can_rotate'])
        self.assertEqual(self.card()['rotate_block'], 'guard_required')
        self.assertFalse(self.lab.actions)

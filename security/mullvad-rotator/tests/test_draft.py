"""The notification-only draft is never implicit consent to change live settings."""
import unittest
from unittest.mock import Mock, patch

import test_probes
import test_rescue
import profiles


class DraftMeasurements(unittest.TestCase):
    def profile(self):
        case = test_probes.MeasurementProgress()
        self.addCleanup(case.doCleanups)
        case.setUp()
        return case

    def test_measure_progress_merges_newer_volatile_and_durable_state(self):
        case = self.profile()
        f = case.f
        f.activate()
        f.lab.now += 2 * 86400
        self.assertTrue(f.edit(retention=1, excluded_countries=['AT'])['ok'])

        def finish(*args):
            samples = case.measure(*args)
            # Simulate another completed write between measurement and persistence.
            f.store.write(f.key, dict(f.store.read(f.key), backoff={'repairs': [f.lab.now]}))
            live = f.store.read(f.key, True)
            live['watchdog'] = dict(status='healthy', changed=f.lab.now)
            f.store.write(f.key, live, True)
            return samples

        f.lab.measure = finish
        f.act('measure')
        self.assertEqual(f.store.read(f.key)['backoff']['repairs'], [f.lab.now])
        self.assertEqual(f.store.read(f.key, True).get('watchdog'), dict(status='healthy', changed=f.lab.now))

    def test_unactivated_paused_and_longer_drafts_preserve_every_other_state_field(self):
        for mode, retention in (('new', 1), ('paused', 1), ('open', 1), ('active', 60)):
            with self.subTest(mode=mode):
                case = self.profile()
                f = case.f
                if mode != 'new':
                    f.activate()
                    f.act('rotate')
                if mode == 'open':
                    f.act('record', record=dict(fingerprint='lab', family=4, result='failed',
                                                scenario='down', device='A'))
                    self.assertTrue(f.store.read(f.key)['client_checks']['open'])
                if mode == 'paused':
                    f.act('pause')
                f.lab.now += 2 * 86400
                state = f.store.read(f.key)
                host = case.pool[2]['hostname']
                state.update(blocked={f'{host}|{host}': f.lab.now + 600}, backoff={'repairs': [f.lab.now]})
                f.store.write(f.key, state)
                self.assertTrue(f.edit(retention=retention, excluded_countries=['AT'])['ok'])
                before = f.store.read(f.key)
                before.pop('sample_v1', None)
                row = f.eng().row
                peer = f.lab.values.copy()
                actions = f.lab.actions.copy()
                for action in ('preview', 'audit', 'measure'):
                    result = f.act(action)
                    after = f.store.read(f.key)
                    counters = after.pop('sample_v1', None)
                    self.assertEqual(before, after)
                    self.assertEqual(f.eng().row, row)
                    self.assertEqual(f.lab.values, peer)
                    self.assertEqual(f.lab.actions, actions)
                    self.assertFalse(f.store.path(f.eng().journal, False).exists())
                    if action == 'measure':
                        self.assertEqual(len(result), 24)
                        self.assertTrue(counters)

    def test_draft_audit_migration_and_new_record_keep_active_retention(self):
        from test_protected_operations import ProtectedOperations
        for action in ('record', 'audit'):
            with self.subTest(action=action):
                case = ProtectedOperations()
                self.addCleanup(case.doCleanups)
                case.setUp()
                case.success('rotate')
                case.lab.now += 2 * 86400
                row = case.service.row(case.key)
                case.service.save(dict(row['draft'], rev=row['rev'], retention=1, excluded_countries=['AT']))
                before = case.store.read(case.key)
                if action == 'audit':
                    case.legacy('0.6.2')
                    legacy = case.store.read(case.key)
                    case.store.write(case.key, dict(legacy, success=before['success'], history=before['history']))
                    case.success('audit')
                else:
                    case.record('silent', 'A', 'passed')
                after = case.store.read(case.key)
                self.assertEqual(len(after['records']), len(before['records']) + int(action == 'record'))
                for field in ('success', 'history'):
                    self.assertTrue(before[field])
                    self.assertEqual(after[field], before[field])
                self.assertEqual(case.service.row(case.key)['active']['retention'], 30)
                case.doCleanups()

    def test_explicitly_applied_retention_still_prunes_history(self):
        f = self.profile().f
        f.activate()
        f.act('rotate')
        f.lab.now += 2 * 86400
        self.assertTrue(f.store.read(f.key)['success'])
        self.assertTrue(f.save_settings(retention=1)['ok'])
        self.assertEqual(f.eng().row['active']['retention'], 1)
        f.service.tick()
        for key in ('success', 'records', 'history'):
            self.assertFalse(f.store.read(f.key)[key])


class PendingNotifications(unittest.TestCase):
    def setUp(self):
        self.fixture = fx = test_rescue.Rescue()
        self.addCleanup(fx.doCleanups)
        fx.start(watchdog=True, threshold=1)
        self.row = fx.lab.rows[fx.key]
        self.row['draft'] = dict(self.row['active'], notify_channels=['native'])
        self.assertEqual(profiles.settings_change(self.row), 'notifications_only')

    def test_healthy_rotation_preserves_pending_notifications(self):
        fx = self.fixture
        fx.outcomes.clear()
        fx.act('rotate')
        self.assertNotEqual(fx.lab.values, fx.before)
        self.assertEqual(self.row['active']['notify_channels'], [])
        self.assertEqual(self.row['draft']['notify_channels'], ['native'])
        self.assertNotIn('backoff', fx.engine().state)

    def test_rotate_outage_does_not_consume_budget_or_apply_draft(self):
        fx = self.fixture
        with self.assertRaisesRegex(ValueError, 'draft_pending'):
            fx.act('rotate')
        fx.unchanged()
        self.assertNotIn('backoff', fx.engine().state)
        self.assertEqual(self.row['active']['notify_channels'], [])
        self.assertEqual(self.row['draft']['notify_channels'], ['native'])

    def test_watchdog_probe_uses_active_profile_and_explicit_apply_does_not_switch(self):
        fx = self.fixture
        seen = []
        check = fx.lab.check

        def probe(profile, *args, **kwargs):
            seen.append(profile['notify_channels'])
            return check(profile, *args, **kwargs)

        fx.lab.check = probe
        fx.outcomes.clear()
        fx.act('watchdog')
        self.assertEqual(seen, [[]])
        fx.unchanged()
        self.assertEqual(fx.act('activate')['decision'], 'notifications_applied')
        self.assertEqual(fx.lab.rows[fx.key]['active']['notify_channels'], ['native'])
        self.assertEqual(fx.lab.values, fx.before)
        self.assertFalse(fx.lab.actions)

    def test_read_only_permissions_distinguish_watchdog_and_manual_rescue(self):
        fx = self.fixture
        runtime = dict(matches=True, interface_up=True, loaded_endpoint='8.8.8.2:3001')
        with patch.object(fx.lab, 'snapshot', return_value=runtime), \
                patch.dict(fx.service.kwargs, audit=Mock(wraps=fx.service.kwargs['audit'])):
            state = fx.service.index()['profiles'][0]['state']
            self.assertEqual(fx.service.kwargs['audit'].call_count, 1)
            self.assertEqual(state['actions']['rotate'], '')
            self.assertEqual(state['actions']['repair'], 'draft_pending')
            self.assertEqual(state['actions']['watchdog'], '')
            self.assertEqual(state['actions']['check'], '')
            self.assertEqual(state['actions']['manual'], 'draft_pending')
            self.assertEqual(state['actions']['restore'], 'restore_forbidden')
            self.assertEqual(fx.service.request('dashboard', {})['profiles'][0]['rotate_block'], 'draft_pending')
        self.assertFalse(fx.checks)
        fx.unchanged()

    def test_positive_draft_cannot_override_missing_active_protection(self):
        fx = self.fixture
        self.row['draft'] = dict(self.row['active'], source_alias='ANOTHER')
        audit = fx.service.kwargs['audit']

        def policy(p, inv):
            return dict(audit(p, inv), probe_safe=p['source_alias'] == 'ANOTHER')

        with patch.dict(fx.service.kwargs, audit=policy):
            state = fx.service.index()['profiles'][0]['state']
            self.assertTrue(state['audit']['verified'])
            self.assertFalse(state['active_review']['verified'])
            self.assertEqual(state['actions']['rotate'], 'probe_path')
            with self.assertRaisesRegex(ValueError, 'probe_path'):
                fx.act('rotate')
        fx.unchanged()

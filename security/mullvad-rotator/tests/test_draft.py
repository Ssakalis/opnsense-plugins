"""The notification-only draft is never implicit consent to change live settings."""
import unittest

import profiles
import test_rescue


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

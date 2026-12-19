"""An interval edit moves the next watchdog probe, never the repair budget."""
import unittest
from unittest.mock import patch

import test_engine


class WatchdogInterval(unittest.TestCase):
    def setUp(self):
        self.f = f = test_engine.Transaction()
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.lab = f.lab
        self.service = f.service
        self.service.monotonic = lambda: self.lab.now

    def start(self, interval, *, enabled=True, **settings):
        self.assertTrue(self.f.edit(schedule=False, watchdog=enabled, interval=interval,
                                    refresh_at='23:00', **settings)['ok'])
        self.f.activate()

    def status(self):
        return self.service.request('index', {})['profiles'][0]['state'].get('watchdog', {})

    def cycle(self, error=None):
        self.service.tick()
        self.service.tick()
        self.assertEqual(len(self.f.jobs), 1)
        job = self.f.jobs.pop()
        self.assertEqual(self.service.job(job)['action'], 'watchdog')
        self.service.worker(job)
        result = self.service.job(job)
        self.assertEqual(result['status'], 'error' if error else 'done', result)
        self.assertEqual(result.get('error'), error)
        self.service.tick()
        self.assertEqual(self.f.jobs, [])

    def save(self, **changes):
        before = self.lab.actions.copy()
        guard = self.lab.rows[self.f.key].get('guard')
        self.assertTrue(self.f.save_settings(**changes)['settings_applied'])
        # The model keeps its independent guard field on put. Lab replaces the row.
        if guard:
            self.lab.rows[self.f.key]['guard'] = guard
        self.assertEqual(self.lab.actions, before)
        self.assertEqual(self.f.jobs, [])

    def change(self, old, new, elapsed=0, *, draft=False):
        self.start(old)
        self.cycle()
        now = self.lab.now
        self.assertEqual(self.status()['next_check'], now + 60 * old)
        self.lab.now += elapsed
        if draft:
            self.f.edit(interval=new)
            self.assertEqual(self.status()['next_check'], now + 60 * old)
            self.assertEqual(self.f.act('activate')['decision'], 'settings_applied')
        else:
            self.save(**(dict(interval=new) if old != new else dict(target_ms=51)))
        due = now + 60 * new
        self.assertEqual(self.status()['next_check'], due)
        self.assertEqual(self.f.store.read(self.f.key, True)['watchdog']['next_check'], due)
        if due > self.lab.now:
            self.lab.now = due - 1
            self.service.tick()
            self.assertEqual(self.f.jobs, [])
            self.lab.now = due
        self.cycle()
        self.assertEqual(self.status()['status'], 'healthy')
        self.assertEqual(self.status()['next_check'], self.lab.now + 60 * new)

    def test_shorten_from_sixty_to_one_minute(self):
        self.change(60, 1)

    def test_unrelated_setting_keeps_one_minute(self):
        self.change(1, 1, 20)

    def test_extend_from_one_to_sixty_minutes(self):
        self.change(1, 60, 30)

    def test_shorter_interval_already_elapsed(self):
        self.change(60, 1, 90)

    def test_draft_does_not_change_timer_until_applied(self):
        self.change(10, 2, 45, draft=True)

    def test_no_previous_check_is_due_on_next_tick(self):
        self.start(60)
        self.save(interval=1)
        self.assertNotIn('next_check', self.status())
        self.cycle()

    def test_disabled_has_no_deadline(self):
        self.start(60, enabled=False)
        self.save(interval=1)
        self.lab.now += 60
        self.service.tick()
        self.assertEqual(self.f.jobs, [])
        self.assertEqual(self.status(), {'status': 'paused'})

    def test_paused_stays_paused(self):
        self.start(60)
        self.cycle()
        self.f.act('pause')
        self.save(interval=1)
        self.lab.now += 120
        self.service.tick()
        self.assertEqual(self.f.jobs, [])
        self.assertEqual(self.status(), {'status': 'paused'})
        self.f.act('resume')
        self.cycle()

    def test_clock_moves_back_before_edit(self):
        self.start(60)
        self.cycle()
        self.lab.now -= 30
        self.save(interval=1)
        self.assertNotIn('next_check', self.status())
        self.cycle()
        self.assertEqual(self.status()['next_check'], self.lab.now + 60)

    def test_failed_probe_and_repeated_edits_keep_original_time(self):
        self.start(60)
        self.lab.fail = ['timeout']
        self.cycle('timeout')
        started = self.lab.now
        for minutes in (1, 45, 10):
            self.lab.now += 15
            self.save(interval=minutes)
            self.assertEqual(self.status()['next_check'], started + 60 * minutes)
            self.assertEqual(self.status()['reason'], 'timeout')
        self.lab.now = started + 600
        self.cycle()
        self.assertEqual(self.status()['status'], 'healthy')

    def test_manual_check_cannot_move_watchdog_deadline(self):
        self.start(60)
        self.cycle()
        expected = self.lab.now + 120
        self.lab.now += 30
        self.f.act('check')
        self.save(interval=2)
        self.assertEqual(self.status()['next_check'], expected)

    def test_crash_after_native_interval_commit(self):
        self.start(1)
        self.cycle()
        self.lab.crash = 'put'
        with self.assertRaises(test_engine.Crash):
            self.f.save_settings(interval=60)
        self.lab.crash = None
        self.assertEqual(self.f.eng().p['interval'], 60)
        self.assertEqual(self.status()['next_check'], self.lab.now + 3600)
        self.lab.now += 60
        self.service.tick()
        self.assertEqual(self.f.jobs, [])

    def test_failure_count_and_notification_survive_edit(self):
        self.start(60, notify_channels=['native'])
        self.lab.now += 180
        self.lab.fail = ['tunnel_unresponsive'] * 2
        self.cycle()
        notice = 'notified-' + self.f.key
        prior = self.f.store.read(notice)
        self.assertTrue(prior)
        self.assertEqual(self.status()['failures'], 1)
        self.save(interval=1)
        self.assertEqual(self.status()['failures'], 1)
        self.assertEqual(self.f.store.read(notice), prior)
        self.lab.now += 60
        self.cycle()
        self.assertEqual(self.status()['failures'], 2)

    def test_grace_period_is_not_restarted_or_removed(self):
        self.start(60, grace=120)
        self.lab.fail = ['tunnel_unresponsive'] * 3
        self.cycle()
        self.assertEqual(self.status()['reason'], 'grace')
        self.lab.now += 30
        self.save(interval=1)
        self.lab.now += 30
        self.cycle()
        self.assertEqual(self.status()['reason'], 'grace')
        self.lab.now += 60
        self.cycle()
        self.assertEqual(self.status()['failures'], 1)

    def test_repair_budget_and_resume_deadline_unchanged(self):
        self.start(60, threshold=1)
        self.f.install_guard()
        self.lab.now += 600
        self.lab.fail = ['tunnel_unresponsive'] * 2
        self.cycle()
        budget = self.f.eng().state['backoff']
        self.assertEqual(budget['repairs'], [self.lab.now])
        actions = self.lab.actions.copy()
        self.save(interval=1)
        self.lab.now += 180
        self.lab.fail = ['tunnel_unresponsive']
        self.cycle()
        self.assertEqual(self.status()['reason'], 'repair_cooldown')
        self.assertEqual(self.f.eng().state['backoff'], budget)
        self.assertEqual(self.lab.actions, actions)

    def test_shortening_must_not_retry_a_blocked_repair_early(self):
        self.start(60, threshold=1)
        self.f.install_guard()
        self.lab.now += 600
        self.lab.fail = ['tunnel_unresponsive'] * 5
        with patch('engine.Engine.rotate', side_effect=ValueError('blocked')) as rotate:
            self.cycle('blocked')
            self.assertEqual(rotate.call_count, 1)
            retry = self.lab.now + 3600
            self.assertEqual(self.status()['retry_after'], retry)
            self.save(interval=1)
            self.lab.now += 60
            self.cycle()
            self.assertEqual(self.status()['retry_after'], retry)
            self.assertEqual(rotate.call_count, 1)
            self.lab.now = retry
            self.cycle('blocked')
            self.assertEqual(rotate.call_count, 2)

    def blocked_after_repair(self):
        # A failed repair consumes budget. With just one eligible pair there
        # is no alternate target, so the longer selection wait also applies.
        self.start(60, threshold=1, entry_hosts=[test_engine.B], exit_hosts=[test_engine.C])
        self.f.install_guard()
        self.lab.now += 600
        self.lab.fail = ['tunnel_unresponsive'] * 3
        self.cycle('blocked')
        self.assertEqual(self.lab.actions.count('repair'), 1)
        self.assertEqual(self.status()['retry_after'], self.lab.now + 3600)
        self.save(interval=1)

    def test_shortening_during_overlapping_repair_waits(self):
        self.blocked_after_repair()
        started = self.lab.now
        for offset, reason in ((-1, 'grace'), (60, 'grace'), (120, 'repair_cooldown'), (840, 'wan_down'),
                               (900, 'blocked'), (3540, 'blocked')):
            self.lab.now = started + offset
            self.lab.issues = ['wan_down'] if reason == 'wan_down' else []
            self.lab.fail = ['tunnel_unresponsive'] * 3
            self.cycle()
            self.assertEqual(self.status()['reason'], reason)
            self.assertEqual(self.status().get('retry_after'), started + 3600)
            self.assertEqual(self.f.eng().state['backoff']['repairs'], [started])
            self.assertEqual(self.lab.actions.count('repair'), 1)
        self.lab.now = started + 3600
        self.lab.fail = ['tunnel_unresponsive'] * 3
        self.cycle('blocked')
        self.assertEqual(self.lab.actions.count('repair'), 2)

    def test_temporary_relay_diagnosis_keeps_selection_wait(self):
        self.blocked_after_repair()
        start = self.lab.now
        entry = self.f.eng().state['relay_binding']['names'][0]
        for offset, reason in ((720, 'relay_removed'), (780, 'relay_identity_changed')):
            catalog = self.lab.load(start)
            relay = next(r for r in catalog['relays'] if r['hostname'] == entry)
            if reason == 'relay_removed':
                catalog['relays'].remove(relay)
            else:
                relay['ipv4_addr_in'] = '192.0.2.200'
            self.lab.now = start + offset
            with patch.object(self.lab, 'load', return_value=catalog):
                self.cycle()
            self.assertEqual(self.status()['reason'], reason)
            self.assertEqual(self.status().get('retry_after'), start + 3600)
        self.lab.now = start + 900
        self.lab.fail = ['tunnel_unresponsive'] * 3
        self.cycle()
        self.assertEqual(self.status()['reason'], 'blocked')
        self.assertEqual(self.lab.actions.count('repair'), 1)

    def test_healthy_cycle_clears_selection_wait(self):
        self.blocked_after_repair()
        self.lab.now += 60
        self.cycle()
        self.assertEqual(self.status()['status'], 'healthy')
        self.assertNotIn('retry_after', self.status())
        self.assertNotIn('retry_reason', self.status())

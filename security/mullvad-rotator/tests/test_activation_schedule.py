"""Activation must not replay a time that passed before this plan took effect."""
import unittest
from unittest.mock import patch

import test_engine as tx
import selection
from test_schedule import epoch


class ActivationSchedule(unittest.TestCase):
    def setUp(self):
        self.f = f = tx.Transaction()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.lab = f.lab
        f.service.monotonic = lambda: self.lab.now
        self.assertEqual(self.lab.now, epoch('2026-06-27T20:00'))

    def restart(self):
        self.f.restart()
        self.f.service.monotonic = lambda: self.lab.now

    def next_run(self):
        return self.f.service.request('index', {})['profiles'][0]['state']['next_run']

    def activate(self, error=None):
        f = self.f
        f.setup_review()
        job = f.service.request('activate', dict(id=f.key, rev=f.eng().row['rev']))['job']
        self.assertEqual(f.jobs.pop(), job)
        f.service.worker(job)
        result = f.service.job(job)
        self.assertEqual((result['status'], result.get('error')), ('error' if error else 'done', error))

    def start(self, *, multi=True, existing=True, **settings):
        f = self.f
        self.assertTrue(f.edit(multihop=multi, **settings)['ok'])
        if existing:
            pair = tuple(tx.ALL[i]['hostname'] for i in ((1, 2) if multi else (6, 6)))
            self.lab.values = selection.mapping(tx.ALL, pair, f.eng().p)
        original = self.lab.values.copy()
        self.activate()
        self.assertEqual(original == self.lab.values, existing)
        self.assertFalse(f.eng().row['paused'])
        if existing:
            state = f.store.read(f.key)
            self.assertFalse(state.get('day'))
            self.assertFalse(state.get('last_success'))
            self.assertFalse(state.get('success'))
            self.assertFalse(self.lab.actions)

    def tick(self, *, boot=False):
        f = self.f
        f.service.tick(boot=boot)
        actions = []
        while f.jobs:
            self.assertLess(len(actions), 5)
            job = f.jobs.pop(0)
            actions.append(f.service.job(job)['action'])
            f.service.worker(job)
            result = f.service.job(job)
            self.assertEqual(result['status'], 'done', result)
        return actions

    def check_first_tick(self, delay, *extra):
        before = self.lab.values.copy(), self.lab.actions.copy()
        due = self.next_run()
        actions = self.tick()
        self.assertEqual((due - self.lab.now, actions), (delay, ['refresh', *extra]))
        self.assertEqual((self.lab.values, self.lab.actions), before)
        self.assertEqual(self.next_run(), due)
        self.assertEqual(self.tick(), [])

    def test_existing_multihop_pair_waits_until_tomorrow(self):
        self.start(at='04:00')
        self.check_first_tick(28800)
        self.lab.now = epoch('2026-06-28T03:59')
        self.assertEqual(self.tick(), ['refresh'])
        self.lab.now += 60
        self.assertEqual(self.tick(), ['scheduled'])
        self.assertEqual(self.tick(), [])
        self.assertEqual(self.lab.actions, ['write', 'apply'])
        self.assertEqual(self.f.eng().state['day'], '2026-06-28')

    def test_existing_single_hop_after_restart(self):
        self.start(multi=False, at='04:00')
        self.restart()
        self.check_first_tick(28800)

    def test_changed_pair_counts_as_real_switch(self):
        self.start(existing=False, at='04:00')
        state = self.f.eng().state
        self.assertEqual((state['day'], state['last_success'], len(state['success'])),
                         ('2026-06-27', self.lab.now, 1))
        self.check_first_tick(28800)
        self.assertTrue(self.f.save_settings(at='21:00')['settings_applied'])
        self.assertEqual(self.next_run(), epoch('2026-06-28T21:00'))

    def test_future_slot_runs_today(self):
        self.start(at='21:00')
        self.check_first_tick(3600)
        self.lab.now += 3600
        self.assertEqual(self.tick(), ['scheduled'])
        self.assertEqual(self.lab.actions, ['write', 'apply'])

    def test_direct_edit_skips_only_the_past_slot(self):
        self.start(at='21:00')
        self.assertTrue(self.f.save_settings(at='04:00')['settings_applied'])
        self.check_first_tick(28800)

    def test_direct_edit_crosses_slot_while_loading_firewall_timezone(self):
        self.lab.now = epoch('2026-06-27T03:59:59')
        self.start(at='21:00')

        def delayed(op, **args):
            if op == 'inventory':
                self.lab.now += 2
            return self.lab.native(op, **args)

        with patch.object(self.f.service, 'native', delayed):
            self.assertTrue(self.f.save_settings(at='04:00')['settings_applied'])
        self.assertEqual(self.lab.now, epoch('2026-06-27T04:00:01'))
        self.check_first_tick(86399)

    def test_skipped_slot_does_not_consume_future_slot_on_same_day(self):
        self.start(at='04:00')
        self.check_first_tick(28800)
        self.assertTrue(self.f.save_settings(at='21:00')['settings_applied'])
        self.lab.now += 3600
        self.assertEqual(self.tick(), ['scheduled'])
        self.assertEqual(self.f.eng().state['last_success'], self.lab.now)

    def test_boundary_and_watchdog(self):
        self.start(at='20:00', watchdog=True)
        self.check_first_tick(86400, 'watchdog')

    def test_excluded_weekend(self):
        self.start(at='04:00', days=[1, 2, 3, 4, 5])
        self.check_first_tick(28800 + 86400)

    def test_full_draft_with_new_schedule_and_same_peer(self):
        self.start(at='21:00')
        old = self.lab.values.copy()
        self.assertTrue(self.f.edit(entry_countries=['FI', 'DE'], at='04:00')['ok'])
        self.activate()
        self.assertEqual(self.lab.values, old)
        self.assertEqual(self.f.eng().p['at'], '04:00')
        self.check_first_tick(28800)

    def test_reapplying_same_schedule_keeps_active_catchup(self):
        self.start(at='21:00')
        old = self.lab.values.copy()
        self.lab.now += 3660
        self.assertTrue(self.f.edit(entry_countries=['FI', 'DE'])['ok'])
        self.activate()
        self.assertEqual(self.lab.values, old)
        self.assertEqual(self.next_run(), self.lab.now)
        self.assertEqual(self.tick(), ['refresh', 'scheduled'])

    def open_weekend(self, days):
        self.start(at='21:00', days=days)
        self.check_first_tick(3600)
        self.restart()
        self.lab.now = epoch('2026-06-27T21:01')
        self.assertEqual(self.next_run(), self.lab.now)

    def rotate_once(self, day):
        before = self.lab.values.copy()
        state = self.f.service.request('index', {})['profiles'][0]['state']
        self.assertEqual((state['next_run'], state.get('schedule_status')), (self.lab.now, 'ready'))
        self.assertEqual(self.tick(), ['scheduled'])
        self.assertEqual(self.tick(), [])
        self.assertEqual(self.lab.actions, ['write', 'apply'])
        self.assertNotEqual(self.lab.values, before)
        state = self.f.store.read(self.f.key)
        self.assertEqual((state['day'], state['last_success'], len(state['success'])), (day, self.lab.now, 1))

    def test_weekend_catchup_survives_reordered_settings(self):
        self.open_weekend([6, 7])
        self.assertTrue(self.f.save_settings(days=[7, 6], target_ms=51)['settings_applied'])
        self.assertEqual(self.f.eng().p['target_ms'], 51)
        self.rotate_once('2026-06-27')

    def test_unsorted_weekend_catchup_survives_full_draft(self):
        self.open_weekend([7, 6])
        original = self.lab.values.copy()
        self.assertTrue(self.f.edit(days=[6, 7], entry_countries=['FI', 'DE'])['ok'])
        self.assertEqual(self.next_run(), self.lab.now)
        self.activate()
        self.assertEqual(self.f.eng().p['entry_countries'], ['FI', 'DE'])
        self.assertEqual(self.lab.values, original)
        self.assertFalse(self.lab.actions)
        self.rotate_once('2026-06-27')

    def test_reordered_skipped_slot_stays_skipped_across_restart(self):
        self.start(at='04:00', days=[7, 6])
        self.assertTrue(self.f.save_settings(days=[6, 7])['settings_applied'])
        self.restart()
        self.assertEqual(self.tick(boot=True), [])
        self.check_first_tick(28800)
        self.assertFalse(self.f.eng().state.get('day'))

    def test_malformed_skip_date_cannot_hide_open_rotation(self):
        self.open_weekend([6, 7])
        engine = self.f.eng()
        for day in ('2026-06-99', 20260627, True, None, '2026-W26-6'):
            engine.state['skip_slots'] = [dict(day=day, at='21:00', days=[6, 7]),
                                          dict(day=day, at='21:00', days=[7, 6])]
            engine.persist()
            state = self.f.service.request('index', {})['profiles'][0]['state']
            self.assertEqual(state.get('next_run'), self.lab.now, day)
        self.rotate_once('2026-06-27')

    def test_reorder_after_clock_rollback_keeps_original_skip(self):
        self.start(at='19:30', days=[6, 7])
        # Before 19:30 the save cannot create a fresh skip to mask a lost one.
        self.lab.now = epoch('2026-06-27T19:29')
        self.assertTrue(self.f.save_settings(days=[7, 6])['settings_applied'])
        self.restart()
        self.lab.now = epoch('2026-06-27T19:31')
        self.check_first_tick(86340)

    def test_switch_to_sunday_cancels_open_saturday(self):
        self.open_weekend([6, 7])
        self.assertTrue(self.f.edit(days=[7], entry_countries=['FI', 'DE'])['ok'])
        self.activate()
        self.assertEqual(self.next_run(), epoch('2026-06-28T21:00'))
        self.assertEqual(self.tick(), [])
        self.assertFalse(self.lab.actions)

    def test_adding_friday_is_a_new_plan_even_when_saturday_stays_selected(self):
        self.open_weekend([6, 7])
        self.assertTrue(self.f.save_settings(days=[7, 6, 5])['settings_applied'])
        self.assertEqual(self.next_run(), epoch('2026-06-28T21:00'))
        self.assertEqual(self.tick(), [])
        self.assertFalse(self.lab.actions)

    def test_reordered_days_with_later_hour_moves_open_slot(self):
        self.open_weekend([6, 7])
        self.assertTrue(self.f.save_settings(days=[7, 6], at='22:00')['settings_applied'])
        self.assertEqual(self.next_run(), epoch('2026-06-27T22:00'))
        self.assertEqual(self.tick(), [])
        self.lab.now = epoch('2026-06-27T22:00')
        self.rotate_once('2026-06-27')

    def test_reenabling_reordered_weekend_skips_past_slot(self):
        self.open_weekend([6, 7])
        self.assertTrue(self.f.save_settings(schedule=False)['settings_applied'])
        self.assertTrue(self.f.save_settings(schedule=True, days=[7, 6])['settings_applied'])
        self.assertEqual(self.next_run(), epoch('2026-06-28T21:00'))
        self.assertEqual(self.tick(), [])
        self.assertFalse(self.lab.actions)

    def test_reordered_catchup_after_spring_gap(self):
        self.lab.now = epoch('2026-03-29T01:58')
        self.start(at='02:30', refresh_at='01:45', days=[7, 1])
        self.check_first_tick(120)
        self.restart()
        self.lab.now = epoch('2026-03-29T03:01')
        self.assertTrue(self.f.save_settings(days=[1, 7])['settings_applied'])
        self.rotate_once('2026-03-29')

    def test_reordered_catchup_during_second_autumn_hour(self):
        self.lab.now = epoch('2026-10-25T02:05')
        self.start(at='02:30', refresh_at='01:45', days=[1, 7])
        self.check_first_tick(1500)
        self.lab.now = epoch('2026-10-25T02:05', fold=1)
        self.assertTrue(self.f.save_settings(days=[7, 1])['settings_applied'])
        self.rotate_once('2026-10-25')
        self.lab.now = epoch('2026-10-25T02:30', fold=1)
        self.assertEqual(self.next_run(), epoch('2026-10-26T02:30'))
        self.assertEqual(self.tick(), [])

    def test_rolled_back_draft_preserves_original_schedule(self):
        self.start(at='21:00')
        f = self.f
        original = f.eng().row['active']
        self.assertTrue(f.edit(entry_countries=['FI', 'DE'], at='04:00')['ok'])
        self.lab.fail = ['exit_unavailable']
        self.activate(error='exit_unavailable')
        self.assertEqual(f.eng().row['active'], original)
        self.assertFalse(f.eng().state.get('skip_slots'))
        self.assertTrue(f.service.save(dict(original, rev=f.eng().row['rev']))['ok'])
        self.check_first_tick(3600)

    def recover_adoption(self, at, delay):
        # Power loss after the model changes but before state and receipt commit.
        self.assertTrue(self.f.edit(at=at)['ok'])
        pair = tuple(tx.ALL[i]['hostname'] for i in (1, 2))
        self.lab.values = selection.mapping(tx.ALL, pair, self.f.eng().p)
        self.lab.crash = 'put'
        with self.assertRaises(tx.Crash):
            self.activate()
        self.lab.crash = None
        self.lab.now += delay
        self.restart()
        self.assertEqual(self.tick(boot=True), ['recover'])
        self.assertFalse(self.f.store.read(self.f.eng().journal))
        self.assertFalse(self.f.eng().state.get('last_success'))

    def test_recovery_after_model_write_preserves_skipped_slot(self):
        self.recover_adoption('04:00', 60)
        self.check_first_tick(28800 - 60)

    def test_recovery_does_not_consume_newly_due_slot(self):
        self.recover_adoption('21:00', 3660)
        self.assertEqual(self.next_run(), self.lab.now)
        self.assertEqual(self.tick(), ['refresh', 'scheduled'])

    def test_recovery_does_not_consume_next_morning(self):
        self.recover_adoption('04:00', 28860)
        self.assertEqual(self.next_run(), self.lab.now)
        self.assertEqual(self.tick(), ['refresh', 'scheduled'])

    def test_multiple_nights_with_country_filter_and_late_restart(self):
        self.lab.now = epoch('2026-10-23T20:00')
        self.start(existing=False, at='02:30', refresh_at='01:45', excluded_countries=['DE'])
        for day, clock in [(24, '02:30'), (25, '02:30'), (26, '03:05')]:
            before = self.lab.values.copy()
            self.lab.now = epoch(f'2026-10-{day}T{clock}')
            if day == 26:
                self.restart()
                self.assertEqual(self.tick(boot=True), [])
            self.assertEqual(self.tick(), ['refresh', 'scheduled'])
            self.assertNotEqual(self.lab.values, before)
            pair = selection.identify(tx.ALL, self.lab.values)
            self.assertTrue(all(not host.startswith('de-') for host in pair))
            self.assertEqual(self.f.eng().state['day'], f'2026-10-{day}')
            if day == 25:
                self.lab.now = epoch('2026-10-25T02:30', fold=1)
            self.assertEqual(self.tick(), [])

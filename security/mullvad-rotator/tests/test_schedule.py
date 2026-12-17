"""Calendar and catalogue race tests with independent workers and an injected clock."""
import copy
from datetime import datetime
import os
import unittest
from unittest.mock import patch
import uuid
from zoneinfo import ZoneInfo

import test_engine as tx
import catalog
import health
from main import TIMEOUT
from test_selection import Reply, Transport


TZ = 'Europe/Berlin'


def epoch(value, fold=0):
    return int(datetime.fromisoformat(value).replace(tzinfo=ZoneInfo(TZ), fold=fold).timestamp())


class Schedule(unittest.TestCase):
    def setUp(self):
        f = self.f = tx.Transaction()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.lab = lab = f.lab
        self.service = f.service
        self.fetches = []
        self.failure = ''
        self.fetched = lab.now

        def load(now, allow_stale=False):
            if not allow_stale and not 0 <= now - self.fetched <= catalog.MAX_AGE:
                raise ValueError('catalog_stale')
            return dict(version=lab.version, relays=copy.deepcopy(tx.ALL), fetched=self.fetched, rejected=0)

        def refresh(now):
            self.fetches.append(now)
            if self.failure:
                raise ValueError(self.failure)
            self.fetched = now
            lab.version = 'fresh' + str(now)
            return lab.load(now)

        lab.load = load
        lab.refresh = refresh
        f.activate()
        lab.actions.clear()
        lab.attempts.clear()
        self.old = f.eng().state['day']
        lab.now += 4 * 86400

    def jobs(self, action):
        return [j for j in self.f.jobs if self.f.store.read('job-' + j, True).get('action') == action
                and self.service.job(j)['status'] == 'queued']

    def worker(self, action, error=''):
        jobs = self.jobs(action)
        self.assertEqual(len(jobs), 1, (action, self.f.jobs))
        self.service.worker(jobs[0])
        result = self.service.job(jobs[0])
        self.assertEqual(result.get('error', ''), error, result)
        self.assertEqual(result['status'], 'error' if error else 'done')
        return jobs[0]

    def restart(self):
        self.f.jobs.clear()
        self.f.restart()
        self.service = self.f.service

    def status(self):
        return self.service.index()['profiles'][0]['state']

    def test_outage_and_both_job_orders_allow_one_switch(self):
        self.service.tick()
        # Simulate the worst ordering on versions which offer both jobs.
        for job in self.jobs('scheduled'):
            self.service.worker(job)
        self.worker('refresh')
        self.service.tick()
        for job in self.jobs('scheduled'):
            self.service.worker(job)
        self.assertEqual(len(self.lab.attempts), 1)
        self.service.tick()
        self.restart()
        self.service.tick()
        self.assertFalse(self.f.jobs)
        self.assertEqual(len(self.fetches), 1)
        self.assertEqual(self.f.eng().state['day'], health.day(self.lab.now, TZ))

    def test_queued_refresh_blocks_only_rotation_and_profiles_share_it(self):
        active = self.lab.rows[self.f.key]['active']
        active.update(at='04:00', refresh_at='04:00', watchdog=True)
        other = copy.deepcopy(self.lab.rows[self.f.key])
        key = str(uuid.uuid4())
        other.update(id=key)
        for policy in (other['active'], other['draft']):
            policy.update(id=key, refresh_at='05:15', at='22:00', watchdog=False,
                          server=str(uuid.uuid4()), peer=str(uuid.uuid4()), instance=9)
        self.lab.rows[key] = other
        self.service.kwargs['audit'] = lambda p, inv: (self.lab.audit(p, inv) if p['id'] == self.f.key
                                                     else dict(sources=['10.0.0.4/32']))
        self.service.tick()
        self.service.tick()
        self.assertEqual(len(self.jobs('refresh')), 1)
        self.assertEqual(self.service.request('refresh', {})['job'], self.jobs('refresh')[0])
        self.assertFalse(self.jobs('scheduled'))
        self.assertEqual(self.status()['schedule_status'], 'waiting_catalog')
        self.assertEqual(self.service.index()['catalog']['refresh_status'], 'queued')
        self.assertEqual(self.service.index()['catalog']['last_success'], self.fetched)
        self.worker('watchdog')
        self.assertFalse(self.lab.actions)
        self.worker('refresh')
        self.service.tick()
        self.worker('scheduled')
        self.assertEqual(len(self.fetches), 1)
        self.assertEqual(len(self.lab.attempts), 1)
        self.assertEqual(self.service.index()['catalog']['last_success'], self.lab.now)
        active['watchdog'] = False
        self.f.jobs.clear()
        self.lab.now += 7200
        self.service.tick()
        self.assertFalse(self.jobs('refresh'))
        self.assertEqual(self.service.job(self.jobs('scheduled')[0])['args']['id'], key)

    def test_valid_cache_survives_failed_fetch(self):
        self.fetched = self.lab.now - catalog.MAX_AGE
        self.failure = 'catalog_network'
        self.service.tick()
        self.assertFalse(self.jobs('scheduled'))
        self.worker('refresh', self.failure)
        self.service.tick()
        self.worker('scheduled')
        self.assertEqual(len(self.lab.attempts), 1)
        self.assertEqual(self.service.index()['catalog']['refresh_status'], 'failed')

    def test_failed_refresh_backoff_exhaustion_and_manual_success(self):
        self.failure = 'catalog_http'
        for delay in (300, 900, None):
            self.service.tick()
            self.worker('refresh', self.failure)
            self.assertFalse(self.jobs('scheduled'))
            self.assertEqual(self.status()['schedule_status'], 'waiting_catalog')
            self.assertEqual(self.f.eng().state['day'], self.old)
            self.restart()
            self.lab.now += (delay or 1800) - 1
            self.service.tick()
            self.assertFalse(self.f.jobs)
            self.lab.now += 1
        self.failure = ''
        self.service.request('refresh', {})
        self.worker('refresh')
        self.service.tick()
        self.worker('scheduled')
        self.assertEqual(len(self.fetches), 4)
        self.assertEqual(len(self.lab.attempts), 1)

    def test_abandoned_fetch_expires_without_a_late_worker_racing_the_new_job(self):
        self.service.tick()
        old = self.jobs('refresh')[0]
        self.lab.now += TIMEOUT + 61
        self.service.tick()
        with self.assertRaisesRegex(ValueError, 'job_state'):
            self.service.worker(old)
        self.lab.now += 300
        self.service.tick()
        self.assertEqual(len(self.jobs('refresh')), 1)
        self.worker('refresh')
        self.service.tick()
        self.worker('scheduled')
        self.assertEqual(len(self.lab.attempts), 1)

    def test_refresh_starts_after_scheduled_enqueue(self):
        self.service.tick()
        self.worker('refresh')
        self.service.tick()
        self.lab.now += 5
        self.service.request('refresh', {})
        with patch('main.notify') as alert, patch('notifications.dispatch') as send:
            self.worker('scheduled', 'catalog_waiting')
            alert.assert_not_called()
            send.assert_not_called()
        self.assertFalse(self.lab.actions)
        self.assertEqual(self.f.eng().state['day'], self.old)
        self.worker('refresh')
        self.lab.now += 60
        self.service.tick()
        self.worker('scheduled')
        self.assertEqual(len(self.lab.attempts), 1)

    def test_running_fetch_does_not_hold_publication_and_keeps_health_slot(self):
        self.lab.rows[self.f.key]['active']['watchdog'] = True
        real = self.lab.refresh

        def refresh(now):
            with self.f.store.lock('publication', shared=True):
                self.service.tick()
                self.assertEqual(self.service.index()['catalog']['refresh_status'], 'running')
                self.assertFalse(self.jobs('scheduled'))
                self.assertEqual(len(self.jobs('watchdog')), 1)
            return real(now)
        self.lab.refresh = refresh
        self.service.tick()
        self.worker('refresh')

    def test_temporary_preflight_costs_no_day_and_retry_survives_reboot(self):
        self.service.tick()
        self.worker('refresh')
        self.service.tick()
        self.lab.routed = False
        self.worker('scheduled', 'entry_route')
        self.assertEqual(self.f.eng().state['day'], self.old)
        self.assertEqual(self.status()['retry_at'], self.lab.now + 300)
        self.assertFalse(self.lab.actions)
        self.restart()
        self.lab.now += 299
        self.service.tick()
        self.assertFalse(self.f.jobs)
        self.lab.now += 1
        self.lab.routed = True
        self.service.tick()
        self.worker('scheduled')
        self.assertEqual(len(self.lab.attempts), 1)

    def test_preflight_has_a_daily_bound_and_does_not_suppress_watchdog(self):
        self.lab.rows[self.f.key]['active']['watchdog'] = True
        self.service.tick()
        self.worker('refresh')
        for job in self.jobs('watchdog'):
            self.service.worker(job)
        self.lab.routed = False
        for delay in (300, 900, 900):
            self.service.tick()
            self.worker('scheduled', 'entry_route')
            self.lab.now += delay
        self.service.tick()
        self.assertFalse(self.jobs('scheduled'))
        self.assertEqual(self.status()['schedule_status'], 'stopped')
        self.assertEqual(len(self.jobs('watchdog')), 1)
        self.assertEqual(self.f.eng().state['day'], self.old)

    def test_no_new_calendar_entry_before_first_possible_write(self):
        self.service.tick()
        self.worker('refresh')
        self.service.tick()
        def fail(*args):
            raise tx.Crash()
        self.lab.measure = fail
        with self.assertRaises(tx.Crash):
            self.worker('scheduled')
        self.restart()
        self.assertEqual(self.f.eng().state['day'], self.old)
        self.service.tick()
        self.assertFalse(self.jobs('scheduled'))
        self.lab.now += 300
        self.service.tick()
        self.assertEqual(len(self.jobs('scheduled')), 1)

    def test_first_native_attempt_reserves_date_even_if_worker_is_lost(self):
        self.service.tick()
        self.worker('refresh')
        self.service.tick()
        real = self.service.native

        def lost(op, **args):
            if op == 'write':
                self.assertEqual(self.f.store.read(self.f.key)['day'], health.day(self.lab.now, TZ))
                raise tx.Crash()
            return real(op, **args)

        self.service.native = lost
        with self.assertRaises(tx.Crash):
            self.worker('scheduled')
        self.restart()
        self.service.tick(boot=True)
        self.worker('recover')
        self.service.tick()
        self.assertFalse(self.jobs('scheduled'))
        self.assertFalse(self.lab.attempts)

    def test_failed_mutation_does_not_reopen_the_day(self):
        self.service.tick()
        self.worker('refresh')
        self.service.tick()
        self.lab.fail = ['exit_unavailable']
        self.worker('scheduled', 'exit_unavailable')
        self.assertEqual(len(self.lab.attempts), 2)
        self.restart()
        self.service.tick()
        self.assertFalse(self.f.jobs)

    def test_two_candidates_same_job_share_one_day(self):
        self.service.tick()
        self.worker('refresh')
        self.service.tick()
        self.lab.fail = ['tunnel_unresponsive', None, None]
        self.worker('scheduled')
        self.assertEqual(len(self.lab.attempts), 3)
        self.assertEqual(self.f.eng().state['day'], health.day(self.lab.now, TZ))
        self.service.tick()
        self.assertFalse(self.jobs('scheduled'))

    def test_old_queued_day_cannot_trigger_a_different_date(self):
        p = self.lab.rows[self.f.key]['active']
        p.update(at='00:00')
        self.lab.now = epoch('2026-07-07T23:59')
        self.service.tick()
        self.worker('refresh')
        self.service.tick()
        self.lab.now += 61
        self.worker('scheduled', 'slot_expired')
        self.assertEqual(self.f.eng().state['day'], self.old)
        self.assertFalse(self.lab.attempts)

    def test_dst_spring_delay_and_autumn_repeated_hour(self):
        p = self.lab.rows[self.f.key]['active']
        p.update(at='02:37', refresh_at='02:37')
        for date, due in [('2026-10-25', '02:37'), ('2027-03-28', '03:00')]:
            self.lab.now = epoch(date + 'T' + due) - 1
            self.fetched = self.lab.now
            self.f.setup_review()
            self.service.tick()
            self.assertFalse(self.jobs('scheduled'))
            self.lab.now += 1
            self.service.tick()
            self.worker('refresh')
            self.service.tick()
            self.worker('scheduled')
            self.assertEqual(self.f.eng().state['day'], date)
            self.lab.now += 3600
            self.service.tick()
            self.assertFalse(self.jobs('scheduled'))
            self.assertFalse(self.jobs('refresh'))
            self.lab.now -= 3601
            self.service.tick()
            self.assertFalse(self.jobs('scheduled'))
            self.assertFalse(self.jobs('refresh'))

    def test_rate_limit_uses_real_retry_header_across_restart(self):
        transport = Transport()
        cache = catalog.Catalog(self.f.store.durable, transport)
        response = Reply(status=429)
        response.headers['Retry-After'] = '610'
        transport.response = response
        self.service.cache = cache
        self.service.tick()
        self.worker('refresh', 'catalog_rate_limit')
        self.assertEqual(self.status()['retry_at'], self.lab.now + 610)
        self.restart()
        self.service.cache = cache
        self.lab.now += 609
        self.service.tick()
        self.assertFalse(self.f.jobs)
        self.lab.now += 1
        self.service.tick()
        self.assertEqual(len(self.jobs('refresh')), 1)
        self.assertFalse(self.jobs('scheduled'))

    def test_inconclusive_path_before_any_mutation_gets_another_chance(self):
        self.service.tick()
        self.worker('refresh')
        self.service.tick()
        self.lab.bad_path = True
        self.worker('scheduled', 'preflight_failed')
        self.assertEqual(self.f.eng().state['day'], self.old)
        self.assertEqual(self.status()['schedule_status'], 'retry')
        self.lab.bad_path = False
        self.lab.now += 300
        self.service.tick()
        self.worker('scheduled')
        self.assertEqual(len(self.lab.attempts), 1)

    def test_manual_refresh_during_measurement_prevents_stale_write(self):
        self.service.tick()
        self.worker('refresh')
        self.service.tick()
        self.lab.now += 5

        def measure(*args):
            self.service.request('refresh', {})
            return {}

        self.lab.measure = measure
        self.worker('scheduled', 'catalog_waiting')
        self.assertFalse(self.lab.actions)
        self.assertEqual(self.f.eng().state['day'], self.old)
        self.worker('refresh')
        self.lab.measure = lambda *args: {}
        self.lab.now += 60
        self.service.tick()
        self.worker('scheduled')
        self.assertEqual(len(self.lab.attempts), 1)

    def test_future_or_expired_cache_cannot_use_an_old_calendar_marker(self):
        self.f.store.write('calendar', {self.f.key: health.day(self.lab.now, TZ)})
        self.fetched = self.lab.now + 3600
        self.failure = 'catalog_http'
        self.service.tick()
        self.worker('refresh', self.failure)
        self.service.tick()
        self.assertFalse(self.jobs('scheduled'))
        self.assertEqual(self.status()['schedule_status'], 'waiting_catalog')
        self.assertFalse(self.lab.attempts)
        self.fetched = self.lab.now - catalog.MAX_AGE - 1
        self.service.tick()
        self.assertFalse(self.jobs('scheduled'))
        self.failure = ''
        self.lab.now += 300
        self.service.tick()
        self.worker('refresh')
        self.service.tick()
        self.worker('scheduled')

    def test_restart_after_native_write_rolls_back_without_second_day_job(self):
        self.service.tick()
        self.worker('refresh')
        self.service.tick()
        old = self.lab.values.copy()
        self.lab.crash = 'write'
        with self.assertRaises(tx.Crash):
            self.worker('scheduled')
        self.lab.crash = None
        self.assertNotEqual(self.lab.values, old)
        self.restart()
        self.service.tick(boot=True)
        self.worker('recover')
        self.assertEqual(self.lab.values, old)
        self.assertEqual(self.f.eng().state['day'], health.day(self.lab.now, TZ))
        self.service.tick()
        self.assertFalse(self.jobs('scheduled'))
        self.assertEqual(len(self.lab.attempts), 2)

    def test_rate_limit_blocks_manual_requests_on_following_date(self):
        self.lab.now = epoch('2026-07-07T23:59')
        transport = Transport()
        cache = catalog.Catalog(self.f.store.durable, transport)
        response = Reply(status=429)
        response.headers['Retry-After'] = '610'
        transport.response = response
        self.service.cache = cache
        self.service.tick()
        self.worker('refresh', 'catalog_rate_limit')
        self.lab.now += 120
        self.restart()
        self.service.cache = cache
        with self.assertRaisesRegex(ValueError, 'catalog_rate_limit'):
            self.service.request('refresh', {})
        self.service.tick()
        self.assertEqual(self.service.index()['catalog']['retry_at'], self.lab.now + 490)
        self.assertFalse(self.f.jobs)

    def test_calendar_retains_daily_refresh_after_an_early_manual_fetch(self):
        self.lab.now = epoch('2026-07-07T01:00')
        self.service.request('refresh', {})
        self.worker('refresh')
        self.lab.now = epoch('2026-07-07T03:45')
        self.service.tick()
        self.worker('refresh')
        self.assertFalse(self.jobs('scheduled'))
        self.lab.now = epoch('2026-07-07T04:00')
        self.service.tick()
        self.worker('scheduled')
        self.assertEqual(len(self.fetches), 2)

    def test_failed_calendar_store_preserves_day_and_guarded_worker(self):
        self.service.tick()
        self.worker('refresh')
        self.service.tick()
        original = self.f.store.write

        def no_space(key, data, *args, **kwargs):
            if key == self.f.key and data.get('day') == health.day(self.lab.now, TZ):
                raise OSError('disk')
            return original(key, data, *args, **kwargs)

        with patch.object(self.f.store, 'write', no_space):
            self.worker('scheduled', 'internal_error')
        self.assertFalse(self.lab.attempts)
        self.assertEqual(self.f.eng().state['day'], self.old)

    def test_missing_refresh_worker_and_read_only_status(self):
        self.service.tick()
        before = self.f.store.read('refresh')
        self.restart()
        self.assertEqual(self.service.index()['catalog']['refresh_status'], 'failed')
        self.assertEqual(self.f.store.read('refresh'), before)
        self.service.tick()
        self.assertEqual(self.f.store.read('refresh')['error'], 'timeout')
        self.lab.now += 300
        self.service.tick()
        self.worker('refresh')
        self.service.tick()
        self.worker('scheduled')

    def test_staleness_does_not_hide_the_refresh_error(self):
        self.failure = 'catalog_http'
        self.service.tick()
        self.worker('refresh', self.failure)
        meta = self.service.index()['catalog']
        self.assertEqual(meta['error'], 'catalog_stale')
        self.assertEqual(meta['refresh_error'], self.failure)

    def test_file_timestamps_do_not_erase_a_live_catalogue_job(self):
        self.service.tick()
        job = self.jobs('refresh')[0]
        path = self.f.store.path('job-' + job, True)
        earlier = self.lab.now - 7200
        os.utime(path, (earlier, earlier))
        self.service.tick()
        self.assertEqual(self.jobs('refresh'), [job])
        self.worker('refresh')
        self.service.tick()
        self.worker('scheduled')
        self.assertEqual(len(self.lab.attempts), 1)

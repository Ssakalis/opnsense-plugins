"""Calendar and catalogue race tests with independent workers and an injected clock."""
import copy
from contextlib import contextmanager
from datetime import datetime
from email.utils import formatdate
import errno
from io import BytesIO
import os
import tempfile
import time
import unittest
from unittest.mock import call, patch
from urllib.error import HTTPError
import uuid
from zoneinfo import ZoneInfo

import test_engine as tx
import catalog
import health
from main import Service, TIMEOUT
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

    def test_idle_tick_without_profile_records_reads_one_list(self):
        self.lab.now = epoch('2026-07-07T01:00')
        self.lab.rows[self.f.key]['active'].update(at='09:00', refresh_at='04:00', watchdog=False)
        for volatile in (False, True):
            self.f.store.write(self.f.key, None, volatile)
        with patch.object(self.service, 'native', wraps=self.lab.native) as native:
            self.service.tick()
            native.assert_called_once_with('list')
        self.assertFalse(self.f.jobs)

    def test_idle_tick_reads_only_profiles_and_rechecks_local_time_next_tick(self):
        self.lab.now = epoch('2026-07-07T05:00')  # 03:00 UTC
        self.lab.rows[self.f.key]['active'].update(at='09:00', refresh_at='04:00', watchdog=False)
        self.lab.timezone = 'UTC'
        with patch.object(self.service, 'native', wraps=self.lab.native) as native:
            self.service.tick()
            # Existing profile state requires the second read under the profile lock.
            self.assertEqual(native.call_args_list, [call('list'), call('list')])
            self.assertFalse(self.f.jobs)
            native.reset_mock()
            self.lab.timezone = TZ
            self.service.tick()
            self.assertEqual(native.call_args_list, [call('list'), call('list')])
            self.assertEqual(len(self.jobs('refresh')), 1)

    def test_refresh_worker_rechecks_schedule_from_fresh_profile_lists(self):
        self.lab.now = epoch('2026-07-07T05:00')
        self.lab.rows[self.f.key]['active'].update(at='04:00', refresh_at='04:00', watchdog=False)
        self.service.tick()
        self.lab.timezone = 'UTC'
        with patch.object(self.service, 'native', wraps=self.lab.native) as native:
            self.worker('refresh')
            self.assertEqual(native.call_args_list, [call('list'), call('list')])
        self.assertFalse(self.jobs('scheduled'))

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
                                                     else dict(self.lab.audit(p, inv), sources=['10.0.0.4/32']))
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
            self.assertEqual(self.status()['schedule_status'], 'waiting_catalog' if delay else 'catalog_exhausted')
            if not delay:
                self.assertEqual(self.status()['schedule_error'], self.failure)
                self.assertIsNone(self.status()['next_run'])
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
        self.service.monotonic = lambda: self.lab.now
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

    def weekend_failure(self, days):
        self.lab.now = epoch('2026-07-04T20:00')
        self.assertTrue(self.f.save_settings(at='21:00', days=days)['settings_applied'])
        self.service.tick()
        self.worker('refresh')
        self.lab.now += 3600
        self.lab.routed = False
        self.service.tick()
        self.worker('scheduled', 'entry_route')
        self.assertEqual(self.f.eng().state['day'], self.old)
        self.assertFalse(self.lab.actions)
        return self.lab.now

    def assert_retry(self, count, due):
        state = self.status()
        self.assertEqual((state.get('retry_at'), state['next_run']), (due, due))
        self.assertEqual((state['schedule_status'], state['schedule_error']), ('retry', 'entry_route'))
        self.assertEqual(self.f.eng().state['schedule_retry']['count'], count)
        self.lab.now = due - 1
        self.service.tick()
        self.assertFalse(self.jobs('scheduled'))
        self.lab.now = due
        self.service.tick()
        self.service.tick()

    def test_weekend_retry_survives_reordered_settings_and_restart(self):
        start = self.weekend_failure([6, 7])
        self.lab.now += 60
        self.assertTrue(self.f.save_settings(days=[7, 6], target_ms=51)['settings_applied'])
        self.assertEqual(self.f.eng().p['days'], [7, 6])
        self.restart()
        self.assert_retry(1, start + 300)
        self.lab.routed = True
        self.worker('scheduled')
        self.service.tick()
        self.assertFalse(self.jobs('scheduled'))
        self.assertEqual(self.lab.actions, ['write', 'apply'])
        state = self.f.eng().state
        self.assertEqual((state['day'], state['last_success']), ('2026-07-04', start + 300))
        self.assertNotIn('schedule_retry', state)

    def test_reordering_during_second_wait_and_after_stop(self):
        start = self.weekend_failure([7, 6])
        self.assert_retry(1, start + 300)
        self.worker('scheduled', 'entry_route')
        self.lab.now += 60
        self.assertTrue(self.f.save_settings(days=[6, 7])['settings_applied'])
        self.assert_retry(2, start + 1200)
        self.worker('scheduled', 'entry_route')
        self.lab.now += 60
        self.assertTrue(self.f.save_settings(days=[7, 6])['settings_applied'])
        self.restart()
        state = self.status()
        self.assertEqual((state['schedule_status'], state['schedule_error']), ('stopped', 'entry_route'))
        self.assertEqual(state['next_run'], epoch('2026-07-05T21:00'))
        retry = self.f.eng().state['schedule_retry']
        self.assertEqual((retry['count'], retry['retry_at']), (3, None))
        self.lab.now += 3600
        self.service.tick()
        self.assertFalse(self.jobs('scheduled') or self.lab.actions)
        self.assertEqual(self.f.eng().state['day'], self.old)

    def test_incomplete_retry_cannot_claim_a_reordered_slot(self):
        start = self.weekend_failure([7, 6])
        self.lab.now += 60
        self.assertTrue(self.f.save_settings(days=[6, 7])['settings_applied'])
        engine = self.f.eng()
        retry = engine.state['schedule_retry']
        for field in ('retry_at', 'error', 'count'):
            broken = retry.copy()
            del broken[field]
            engine.state['schedule_retry'] = broken
            engine.persist()
            state = self.status()
            self.assertEqual((state['next_run'], state.get('schedule_status')), (self.lab.now, 'ready'))
            self.assertEqual(self.f.store.read(self.f.key)['schedule_retry'], broken)
        self.lab.now = start + 300
        self.service.tick()
        self.worker('scheduled', 'entry_route')
        self.assertEqual(self.f.eng().state['schedule_retry']['count'], 1)
        self.assertFalse(self.lab.actions)

    def test_malformed_retry_cannot_postpone_or_stop_the_rotation(self):
        self.weekend_failure([6, 7])
        engine = self.f.eng()
        retry = engine.state['schedule_retry']
        for change in (dict(retry_at=False), dict(retry_at='tomorrow'), dict(count=True),
                       dict(count=0), dict(count=4), dict(error=[])):
            engine.state['schedule_retry'] = dict(retry, **change)
            engine.persist()
            self.assertEqual(self.status().get('schedule_status'), 'ready', change)
        self.assertFalse(self.lab.actions)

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

    def limited_request(self, *, header='7200', exception=False, latency=0):
        self.lab.now = epoch('2026-07-07T04:00')
        cache = self.watchdog_cache()
        cache.publish = self.service.publish_refresh
        headers = {'Retry-After': header}
        response = Reply(status=429)
        response.headers = headers
        cache.opener.response = HTTPError(catalog.URL, 429, '', headers, BytesIO()) if exception else response
        send = cache.opener.open

        def delayed(*args, **kwargs):
            self.lab.now += latency
            return send(*args, **kwargs)

        cache.opener.open = delayed
        return cache, self.service.request('refresh', {})['job']

    def next_service(self, cache):
        # A new worker shares the runtime directory. A reboot would remove it.
        self.service = Service(self.f.store, backend=self.lab.native, probes=self.lab, clock=lambda: self.lab.now,
                               spawn=self.f.jobs.append, audit=self.lab.audit)
        self.service.cache.opener = cache.opener

    def check_429_wait(self, cache, deadline, manual):
        self.lab.now += 60
        self.service.tick()
        self.assertEqual(len(self.jobs('watchdog')), 1)
        self.assertEqual(self.service.index()['catalog']['manual_after'], deadline)
        if manual:
            with self.assertRaisesRegex(ValueError, 'catalog_rate_limit'):
                self.service.request('refresh', {})
        else:
            self.lab.now += 900
            self.service.tick()
        self.assertFalse(self.jobs('refresh'))
        self.assertEqual(cache.opener.calls, 1)
        self.assertFalse(cache.cache.exists())
        self.assertIsNone(self.service.index()['catalog']['last_success'])

    def test_normal_after_429(self):
        for manual in (False, True):
            with self.subTest(manual=manual):
                if manual:
                    self.setUp()
                cache, job = self.limited_request()
                self.worker('refresh', 'catalog_rate_limit')
                self.check_429_wait(cache, self.lab.now + 7200, manual)

    @contextmanager
    def durable_outage(self, error):
        write = self.f.store.write

        def full(key, value, *args):
            if key == 'refresh' and value.get('status') == 'failed':
                raise OSError(error, 'durable write unavailable')
            write(key, value, *args)

        with patch.object(self.f.store, 'write', full), patch('main.notify'), \
                patch('catalog._atomic', side_effect=OSError(error, 'retry unavailable')):
            yield

    def test_full_durable_volume_during_429(self):
        for manual in (False, True):
            for error in (errno.EROFS, errno.ENOSPC):
                with self.subTest(manual=manual, error=error):
                    self.setUp()
                    cache, job = self.limited_request(exception=manual, latency=8)
                    deadline = self.lab.now + 8 + 7200
                    with self.durable_outage(error):
                        self.worker('refresh', 'internal_error')
                    self.assertFalse(cache.backoff.exists())
                    self.assertEqual(self.f.store.read('refresh')['status'], 'running')
                    self.next_service(cache)
                    self.check_429_wait(cache, deadline, manual)
                    self.assertEqual(self.f.store.read('refresh')['backoff'], deadline)
                    self.restart()
                    self.service.cache = catalog.Catalog(self.f.store.durable, cache.opener,
                                                         publish=self.service.publish_refresh)
                    self.lab.now = deadline - 1
                    self.service.tick(boot=True)
                    with self.assertRaisesRegex(ValueError, 'catalog_rate_limit'):
                        self.service.request('refresh', {})
                    self.assertFalse(self.jobs('refresh'))
                    self.lab.now = deadline
                    self.service.tick()
                    self.service.tick()
                    queued = self.service.request('refresh', {})['job']
                    self.lab.now += 1
                    self.service.tick()
                    self.assertEqual(self.jobs('refresh'), [queued])
                    cache.opener.response = Reply()
                    self.worker('refresh')
                    self.assertEqual(cache.opener.calls, 2)

    def test_one_transient_lease_read_failure_after_429(self):
        for key in ('refresh', 'queue-catalog'):
            for exception in (False, True):
                with self.subTest(key=key, exception=exception):
                    self.setUp()
                    cache, job = self.limited_request(exception=exception, latency=8)
                    deadline = self.lab.now + 8 + 7200
                    read = self.f.store.read
                    missed = []

                    def transient(name, *args):
                        if name == key and cache.opener.calls and not missed:
                            missed.append(name)
                            self.lab.now += 15
                            raise OSError(errno.EIO, 'metadata unavailable')
                        return read(name, *args)

                    with patch.object(self.f.store, 'read', transient):
                        self.worker('refresh', 'catalog_rate_limit')
                    self.assertEqual(missed, [key])
                    self.assertEqual(self.f.store.read('refresh')['backoff'], deadline)
                    self.check_429_wait(cache, deadline, True)

    def test_429_cannot_outlive_a_reassigned_catalogue_slot(self):
        for status, bound in ((200, False), (429, False), (200, True), (429, True)):
            with self.subTest(status=status, bound=bound):
                self.setUp()
                cache = self.watchdog_cache()
                if bound:
                    cache.publish = self.service.publish_refresh
                job = self.service.request('refresh', {})['job']
                slot = self.f.store.read('queue-catalog', True)
                replacement = dict(slot, id=str(uuid.uuid4()))

                def reassigned(*args, **kwargs):
                    self.f.store.write('queue-catalog', replacement, True)
                    return Reply(status=status)

                cache.opener.open = reassigned
                self.worker('refresh', 'job_state')
                self.assertEqual(self.f.store.read('queue-catalog', True), replacement)
                marker = self.f.store.read('refresh')
                self.assertEqual((marker['status'], marker['job']), ('running', job))
                self.assertFalse(cache.backoff.exists() or cache.cache.exists())
                self.assertFalse(list(self.f.store.run.glob('retry-*')))

    def test_429_after_each_publication_or_transfer_crash(self):
        for stop in ('retry', 'volatile', 'completion', 'handoff', 'unlink'):
            with self.subTest(stop=stop):
                self.setUp()
                cache, job = self.limited_request()
                deadline = self.lab.now + 7200
                store, key = self.f.store, 'retry-' + job
                atomic, write = catalog._atomic, store.write

                def publish(path, data):
                    if stop == 'retry':
                        atomic(path, data)
                        raise tx.Crash()
                    raise OSError(errno.ENOSPC, 'retry unavailable')

                def interrupt(name, value, *args):
                    write(name, value, *args)
                    if name == key and value and stop == 'volatile':
                        raise tx.Crash()
                    if name == 'refresh' and value['status'] == 'failed' and stop in ('completion', 'handoff'):
                        raise tx.Crash()
                    if name == key and value is None and stop == 'unlink':
                        raise tx.Crash()

                if stop == 'handoff':
                    with self.durable_outage(errno.ENOSPC):
                        self.worker('refresh', 'internal_error')
                    with patch.object(store, 'write', interrupt), self.assertRaises(tx.Crash):
                        self.service.tick()
                else:
                    with patch('catalog._atomic', publish), patch.object(store, 'write', interrupt), \
                            self.assertRaises(tx.Crash):
                        self.service.worker(job)
                store.write('job-' + job, None, True)
                self.next_service(cache)
                self.lab.now += 60
                if stop not in ('retry', 'unlink'):
                    self.assertEqual(store.read(key, True), dict(job=job, backoff=deadline))
                    self.assertEqual(store.path(key, True).stat().st_mode & 0o777, 0o600)
                with patch.object(store, 'write', side_effect=AssertionError('status wrote a file')):
                    meta = self.service.index()['catalog']
                    self.assertEqual((meta['manual_after'], meta['retry_at']), (deadline, deadline))
                self.service.tick()
                self.assertFalse(store.path(key, True).exists())
                marker = store.read('refresh')
                self.assertEqual((marker['status'], marker['backoff'], len(marker['failures'])),
                                 ('failed', deadline, 1))
                self.service.tick()
                self.assertEqual(store.read('refresh'), marker)
                self.assertEqual(len(self.jobs('watchdog')), 1)
                self.assertFalse(self.jobs('refresh'))
                self.assertEqual(cache.opener.calls, 1)

    def test_later_deadline_survives_reconciliation_and_cleanup(self):
        for source in ('file', 'marker', 'pending'):
            with self.subTest(source=source):
                self.setUp()
                cache, job = self.limited_request()
                store, key = self.f.store, 'retry-' + job
                deadline = self.lab.now + 7200
                later = deadline + 1800
                with self.durable_outage(errno.EROFS):
                    self.worker('refresh', 'internal_error')
                if source == 'file':
                    cache.backoff.write_text(str(later))
                elif source == 'marker':
                    store.write('refresh', dict(store.read('refresh'), backoff=later))
                with self.marker_failure(errno.ENOSPC), patch('main.notify'):
                    self.service.tick()
                    self.assertEqual(store.read(key, True)['backoff'], deadline)
                    self.assertEqual(self.service.index()['catalog']['manual_after'],
                                     deadline if source == 'pending' else later)
                write = store.write

                def extended(name, value, *args):
                    write(name, value, *args)
                    if name == 'refresh' and source == 'pending':
                        write(key, dict(job=job, backoff=later), True)

                with patch.object(store, 'write', extended):
                    self.service.tick()
                if source == 'pending':
                    self.assertEqual(store.read(key, True)['backoff'], later)
                self.lab.now = deadline
                with self.assertRaisesRegex(ValueError, 'catalog_rate_limit'):
                    self.service.request('refresh', {})
                self.assertEqual(store.read('refresh')['backoff'], later)
                self.assertFalse(store.path(key, True).exists())
                self.assertEqual(cache.opener.calls, 1)

    def test_429_repeated_metadata_io_holds_request_until_same_lease_readable(self):
        for key in ('refresh', 'queue-catalog'):
            with self.subTest(key=key):
                self.setUp()
                cache, job = self.limited_request()
                store, read = self.f.store, self.f.store.read
                deadline = self.lab.now + 7200
                missed = []

                def transient(name, *args):
                    if name == key and cache.opener.calls:
                        missed.append(name)
                        raise OSError(errno.EIO, 'metadata unavailable')
                    return read(name, *args)

                with patch.object(store, 'read', transient), patch('main.notify'):
                    self.worker('refresh', 'internal_error')
                    self.assertLessEqual(len(missed), 5)
                    self.service.tick()
                    self.assertFalse(self.jobs('refresh'))
                    self.assertEqual(len(self.jobs('watchdog')), 1)
                self.assertEqual(store.read('refresh')['status'], 'running')
                self.assertFalse(cache.backoff.exists())
                self.next_service(cache)
                self.check_429_wait(cache, deadline, False)
                self.assertEqual(store.read('refresh')['backoff'], deadline)

    def test_429_unreadable_runtime_receipt_must_not_block_durable_storage(self):
        for longer in (False, True):
            with self.subTest(longer=longer):
                self.setUp()
                cache, job = self.limited_request()
                store, key = self.f.store, 'retry-' + job
                read = store.read
                deadline = self.lab.now + 7200
                missed = []

                def unavailable(name, *args):
                    if name == key and cache.opener.calls:
                        if longer and not missed:
                            store.write(key, dict(job=job, backoff=deadline + 600), True)
                        missed.append(read('refresh')['status'])
                        raise OSError(errno.EIO, 'runtime unavailable')
                    return read(name, *args)

                with patch.object(store, 'read', unavailable):
                    self.worker('refresh', 'catalog_rate_limit')
                    # Publication and two completion reads precede the durable
                    # transition. Only after_refresh reads the failed job.
                    self.assertEqual(missed, ['running'] * 3 + ['failed'])
                    self.assertEqual(read('refresh')['backoff'], deadline)
                    self.service.tick()
                    self.assertFalse(self.jobs('refresh'))
                if longer:
                    self.assertEqual(read(key, True)['backoff'], deadline + 600)
                    deadline += 600
                self.next_service(cache)
                self.check_429_wait(cache, deadline, True)
                self.assertEqual(read('refresh')['backoff'], deadline)

    def test_429_runtime_read_retry_when_both_durable_writes_fail(self):
        for fault in (1, 2):
            with self.subTest(fault=fault):
                self.setUp()
                cache, job = self.limited_request(exception=True)
                store, key = self.f.store, 'retry-' + job
                read = store.read
                deadline = self.lab.now + 7200
                attempts = []

                def transient(name, *args):
                    if name == key and cache.opener.calls:
                        attempts.append(name)
                        if len(attempts) == fault:
                            raise OSError(errno.EIO, 'runtime unavailable')
                    return read(name, *args)

                with self.durable_outage(errno.ENOSPC), patch.object(store, 'read', transient):
                    self.worker('refresh', 'internal_error')
                self.assertGreaterEqual(len(attempts), fault)
                self.assertEqual(read(key, True)['backoff'], deadline)
                self.next_service(cache)
                self.check_429_wait(cache, deadline, True)
                self.assertEqual(read('refresh')['backoff'], deadline)

    def test_transient_lease_io_then_different_owner_cannot_publish_429(self):
        cache, job = self.limited_request()
        store, read = self.f.store, self.f.store.read
        replacement = dict(job=str(uuid.uuid4()), status='running')
        missed = []

        def replaced(name, *args):
            if name == 'refresh' and cache.opener.calls and not missed:
                missed.append(name)
                store.write('refresh', replacement)
                raise OSError(errno.EIO, 'metadata unavailable')
            return read(name, *args)

        with patch.object(store, 'read', replaced):
            self.worker('refresh', 'job_state')
        self.assertEqual(missed, ['refresh'])
        self.assertEqual(store.read('refresh'), replacement)
        self.assertFalse(list(store.run.glob('retry-*')) or cache.backoff.exists())
        self.assertEqual(cache.opener.calls, 1)

    def test_pending_deadline_rechecked_immediately_before_transport(self):
        for source in ('pending', 'marker'):
            with self.subTest(source=source):
                self.setUp()
                cache, job = self.limited_request()
                deadline = self.lab.now + 1800
                store, read = self.f.store, cache.retry_after
                added = []

                def renewed(now):
                    result = read(now)
                    if not added:
                        added.append(source)
                        if source == 'pending':
                            store.write('retry-' + job, dict(job=job, backoff=deadline), True)
                        else:
                            store.write('refresh', dict(store.read('refresh'), backoff=deadline))
                    return result

                with patch.object(cache, 'retry_after', renewed):
                    self.worker('refresh', 'catalog_rate_limit')
                self.assertEqual(added, [source])
                self.assertEqual(cache.opener.calls, 0)
                self.assertEqual(store.read('refresh')['backoff'], deadline)
                self.assertEqual(self.service.index()['catalog']['manual_after'], deadline)

    def test_pending_deadline_is_scoped_validated_and_not_a_permission_to_fetch(self):
        cache, job = self.limited_request()
        store, key = self.f.store, 'retry-' + job
        other = str(uuid.uuid4())
        until = self.lab.now + 7200
        with self.durable_outage(errno.EROFS):
            self.worker('refresh', 'internal_error')
        other_limit = dict(job=other, backoff=until + 900)
        store.write('retry-' + other, other_limit, True)
        for malformed in ({}, dict(job=other, backoff=until), dict(job=job, backoff=True),
                          dict(job=job, backoff=self.lab.now + catalog.MAX_RETRY + 1)):
            with self.subTest(malformed=malformed):
                store.write(key, malformed, True)
                self.service.tick()
                self.assertEqual(self.service.index()['catalog']['refresh_error'], 'corrupt_record')
                self.assertEqual(len(self.jobs('watchdog')), 1)
                with self.assertRaisesRegex(ValueError, 'corrupt_record'):
                    self.service.request('refresh', {})
                self.assertEqual(store.read(key, True), malformed)
                self.assertEqual(cache.opener.calls, 1)
        store.write(key, dict(job=job, backoff=until), True)
        self.service.tick()
        self.assertEqual(store.read('refresh')['backoff'], until)
        self.assertEqual(store.read('retry-' + other, True), other_limit)

    def test_429_lost_runtime_before_handoff_does_not_invent_a_deadline(self):
        cache, job = self.limited_request()
        with self.durable_outage(errno.ENOSPC):
            self.worker('refresh', 'internal_error')
            self.service.tick()
            self.assertFalse(self.jobs('refresh'))
            self.assertEqual(self.service.index()['catalog']['manual_after'], self.lab.now + 7200)
        self.restart()
        self.service.cache = catalog.Catalog(self.f.store.durable, cache.opener)
        self.service.tick(boot=True)
        self.service.tick()
        meta = self.service.index()['catalog']
        self.assertNotIn('manual_after', meta)
        self.assertEqual((meta['refresh_error'], meta['retry_at']), ('timeout', self.lab.now + 300))
        self.assertEqual(self.f.store.read('refresh')['job'], job)
        self.assertEqual(len(self.jobs('watchdog')), 1)
        self.assertFalse(self.jobs('refresh'))
        self.assertEqual(cache.opener.calls, 1)

    def test_429_new_worker_can_use_the_cache_after_the_original_lease_ends(self):
        cache, job = self.limited_request()
        self.worker('refresh', 'catalog_rate_limit')
        self.next_service(cache)
        self.service.cache = cache
        self.lab.now += 7200
        self.assertNotEqual(self.service.request('refresh', {})['job'], job)
        cache.opener.response = Reply()
        self.worker('refresh')
        self.assertEqual(cache.opener.calls, 2)
        self.assertEqual(cache.load(self.lab.now)['fetched'], self.lab.now)

    def absolute_429(self, header):
        for zone in ('UTC', TZ):
            with self.subTest(zone=zone):
                try:
                    with patch.dict(os.environ, {'TZ': zone}):
                        time.tzset()
                        self.setUp()
                        cache, job = self.limited_request(header=header)
                        deadline = self.lab.now + 21600
                        self.worker('refresh', 'catalog_rate_limit')
                        self.lab.now = deadline - 1
                        self.service.tick()
                        self.assertEqual((self.service.index()['catalog']['manual_after'] - deadline,
                                          len(self.jobs('refresh'))), (0, 0))
                        self.assertEqual(cache.opener.calls, 1)
                finally:
                    time.tzset()

    def test_standard_http_date(self):
        self.absolute_429('Tue, 07 Jul 2026 08:00:00 GMT')

    def test_asctime_http_date(self):
        self.absolute_429('Tue Jul  7 08:00:00 2026')

    def test_429_http_dates_and_seconds_do_not_depend_on_process_timezone(self):
        for zone in ('UTC', TZ):
            try:
                with patch.dict(os.environ, {'TZ': zone}):
                    time.tzset()
                    for day, date, old in (
                            ('2026-07-07', 'Tue Jul  7 08:00:00 2026', 'Tuesday, 07-Jul-26 08:00:00 GMT'),
                            ('2026-01-17', 'Sat Jan 17 08:00:00 2026', 'Saturday, 17-Jan-26 08:00:00 GMT'),
                            ('2026-03-29', 'Sun Mar 29 08:00:00 2026', 'Sunday, 29-Mar-26 08:00:00 GMT'),
                            ('2026-10-25', 'Sun Oct 25 08:00:00 2026', 'Sunday, 25-Oct-26 08:00:00 GMT')):
                        deadline = int(datetime.fromisoformat(day + 'T08:00:00+00:00').timestamp())
                        for header in (formatdate(deadline, usegmt=True), old, date, '28800'):
                            for latency in (0, 8):
                                for exception in (False, True):
                                    with self.subTest(zone=zone, header=header, latency=latency, err=exception):
                                        with tempfile.TemporaryDirectory() as directory:
                                            cache = catalog.Catalog(directory, Transport(),
                                                                    clock=lambda: deadline - 28800 + latency)
                                            reply = Reply(status=429)
                                            reply.headers['Retry-After'] = header
                                            cache.opener.response = (HTTPError(catalog.URL, 429, '', reply.headers,
                                                                              BytesIO()) if exception else reply)
                                            with self.assertRaises(catalog.RateLimit) as cm:
                                                cache.refresh(deadline - 28800)
                                            expected = deadline + (latency if header.isnumeric() else 0)
                                            self.assertEqual(cm.exception.deadline, expected)
                                            self.assertEqual(cache.retry_after(deadline), expected)
                                            self.assertEqual(cache.opener.calls, 1)
            finally:
                time.tzset()

    def test_429_invalid_dates_do_not_gain_an_implicit_timezone(self):
        now = epoch('2026-07-07T04:00')
        malformed = ('07 Jul 2026 08:00:00', 'Tue, 07 Jul 2026 08:00:00', 'Tue Jul 7 08:00:00 2026',
                     'Tue Jul  7 08:00 2026', 'Foo Jul  7 08:00:00 2026', 'Tue Jul  7 08:00:00 2026 trailing',
                     'Tue, 07 Jul 2026 08:00:00 XYZ', 'Tue Jul 33 08:00:00 2026',
                     'Tue, 07 Jul 2026 08:00:00 GMT trailing', 'Foo, 07 Jul 2026 08:00:00 GMT',
                     '07 Jul 2026 08:00:00 GMT', 'Tue, 07 Jul 2026 08:00:00 +0260')
        for header in malformed:
            with self.subTest(header=header):
                self.assertEqual(catalog._delay({'Retry-After': header}, now), now + 900)
        offset = 'Tue, 07 Jul 2026 10:00:00 +0200'
        self.assertEqual(catalog._delay({'Retry-After': offset}, now), now + 21600)

    def test_rate_limit_at_receipt_and_exact_day_boundary_after_boot(self):
        for exception in (False, True):
            for latency in (0, 8):
                for absolute in (False, True):
                    with self.subTest(exception=exception, latency=latency, absolute=absolute):
                        if exception or latency or absolute:
                            self.setUp()
                        self.lab.now = epoch('2026-07-07T04:00')
                        deadline = self.lab.now + 172800 + (0 if absolute else latency)
                        header = formatdate(deadline, usegmt=True) if absolute else '172800'
                        transport = Transport()
                        cache = catalog.Catalog(self.f.store.durable, transport, publish=self.service.publish_refresh)
                        self.service.cache = cache
                        response = Reply(status=429)
                        response.headers['Retry-After'] = header
                        if exception:
                            response = HTTPError(catalog.URL, 429, '', response.headers, BytesIO())
                        transport.response = response
                        send = transport.open

                        def delayed(*args, **kwargs):
                            self.lab.now += latency
                            return send(*args, **kwargs)

                        transport.open = delayed
                        self.service.tick()
                        self.worker('refresh', 'catalog_rate_limit')
                        shown = self.service.index()['catalog']
                        stored = self.f.store.read('refresh')['backoff']
                        self.assertEqual(self.status()['schedule_status'], 'catalog_exhausted')
                        self.assertFalse(cache.cache.exists() or shown['last_success'])
                        self.restart()
                        self.service.cache = cache
                        cache.publish = self.service.publish_refresh
                        self.lab.now += 86400
                        self.service.tick(boot=True)
                        self.service.tick()
                        self.assertEqual(self.status()['schedule_status'], 'catalog_exhausted')
                        self.lab.now = deadline - 1
                        self.service.tick()
                        early = len(self.jobs('refresh'))
                        with self.assertRaisesRegex(ValueError, 'catalog_rate_limit'):
                            self.service.request('refresh', {})
                        self.lab.now = deadline
                        self.service.tick()
                        self.service.tick()
                        self.assertEqual((shown['manual_after'] - deadline, early, len(self.jobs('refresh'))),
                                         (0, 0, 1))
                        self.assertEqual(cache.backoff.read_text(), str(deadline))
                        self.assertEqual(stored, deadline)
                        self.assertEqual(transport.calls, 1)

    def test_rate_limit_before_publication_wait_with_concurrent_longer_deadline(self):
        for concurrent in ('none', 'file', 'marker'):
            with self.subTest(concurrent=concurrent):
                if concurrent != 'none':
                    self.setUp()
                transport = Transport()
                transport.response = Reply()
                cache = catalog.Catalog(self.f.store.durable, transport)
                self.service.cache = cache
                cache.refresh(self.lab.now - 30)
                before = cache.cache.read_bytes()
                start = self.lab.now
                transport.response = Reply(status=429)
                transport.response.headers['Retry-After'] = '610'

                @contextmanager
                def delayed_publication():
                    self.lab.now += 90
                    if concurrent == 'file':
                        cache.backoff.write_text(str(start + 1800))
                    elif concurrent == 'marker':
                        marker = self.f.store.read('refresh')
                        self.f.store.write('refresh', dict(marker, backoff=start + 1800))
                    with self.service.publish_refresh() as state:
                        yield state

                cache.publish = delayed_publication
                self.service.tick()
                self.worker('refresh', 'catalog_rate_limit')
                deadline = start + (610 if concurrent == 'none' else 1800)
                self.assertEqual(cache.cache.read_bytes(), before)
                meta = self.service.index()['catalog']
                self.assertEqual(meta['last_success'], start - 30)
                self.assertEqual(meta['manual_after'], deadline)
                self.assertEqual(self.f.store.read('refresh')['backoff'], deadline)
                self.assertEqual(cache.backoff.read_text(), str(deadline))
                self.assertEqual(transport.calls, 2)
                self.assertEqual(len(self.jobs('scheduled')), 1)

    def test_rate_limit_header_bounds_and_manual_wait(self):
        now = self.lab.now
        cases = [(None, 900), ('invalid', 900), ('-1', 900), ('+12', 900), ('1_0', 900),
                 ('９９', 900), (' 061 ', 61), ('0', 60), ('59', 60), ('60', 60), ('61', 61),
                 (formatdate(now - 1, usegmt=True), 60), (formatdate(now + 20, usegmt=True), 60),
                 (str(catalog.MAX_RETRY), catalog.MAX_RETRY), (str(catalog.MAX_RETRY + 1), 900),
                 ('9' * 5000, 900)]
        for header, seconds in cases:
            with self.subTest(header=(header or '')[:20]):
                if header is not None:
                    self.setUp()
                transport = Transport()
                transport.response = Reply(status=429)
                if header is not None:
                    transport.response.headers['Retry-After'] = header
                self.service.cache = cache = catalog.Catalog(self.f.store.durable, transport)
                self.service.tick()
                self.worker('refresh', 'catalog_rate_limit')
                deadline = now + seconds
                self.assertEqual(cache.retry_after(now), deadline)
                self.assertEqual(self.service.index()['catalog']['manual_after'], deadline)
                self.lab.now = deadline - 1
                with self.assertRaisesRegex(ValueError, 'catalog_rate_limit'):
                    self.service.request('refresh', {})
                self.assertFalse(self.jobs('refresh'))
                self.lab.now = deadline
                self.assertEqual(self.service.request('refresh', {})['job'], self.jobs('refresh')[0])
                self.assertEqual(transport.calls, 1)

    def test_rate_limit_keeps_long_delay_if_retry_file_cannot_be_published(self):
        for failure in ('unreadable', 'corrupt', 'full'):
            with self.subTest(failure=failure):
                if failure != 'unreadable':
                    self.setUp()
                transport = Transport()
                cache = catalog.Catalog(self.f.store.durable, transport, publish=self.service.publish_refresh)
                self.service.cache = cache
                transport.response = Reply(status=429)
                transport.response.headers['Retry-After'] = '7200'
                self.service.tick()
                send = transport.open

                def changed(*args, **kwargs):
                    if failure == 'unreadable':
                        cache.backoff.mkdir()
                    elif failure == 'corrupt':
                        cache.backoff.write_text('broken')
                    return send(*args, **kwargs)

                transport.open = changed
                with patch('catalog._atomic', side_effect=OSError(errno.ENOSPC, 'full')) as write:
                    self.worker('refresh', 'catalog_rate_limit')
                    self.assertEqual(write.call_count, int(failure == 'full'))
                deadline = self.lab.now + 7200
                self.assertEqual(self.f.store.read('refresh')['backoff'], deadline)
                self.restart()
                self.service.cache = cache
                self.lab.now += 1800
                self.service.tick()
                self.assertEqual(self.service.index()['catalog']['manual_after'], deadline)
                self.assertFalse(self.jobs('refresh'))
                self.assertEqual(transport.calls, 1)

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

    def check_slots(self, late):
        refresh_at, at = ('23:59', '23:59') if late else ('03:45', '04:00')
        self.lab.rows[self.f.key]['active'].update(at=at, refresh_at=refresh_at)
        attempts = []
        for day in range(7, 11):
            minutes = [(day, refresh_at), (day + 1, '00:00')] if late else [
                (day, refresh_at), (day, '03:46'), (day, at), (day, '04:01')]
            for date, clock in minutes:
                self.lab.now = epoch(f'2026-07-{date:02}T{clock}')
                self.service.tick()
                for action in ('refresh', 'scheduled'):
                    for job in self.jobs(action):
                        self.service.worker(job)
                        self.assertEqual(self.service.job(job)['status'], 'done')
                if date == day and clock == at:
                    attempts.append(len(self.lab.attempts))
                    self.assertEqual(self.f.eng().state['day'], health.day(self.lab.now, TZ))
        self.assertEqual(len(self.fetches), 4)
        self.assertEqual(attempts, [1, 2, 3, 4], 'switch before local midnight')
        self.assertEqual(len(self.lab.attempts), 4)

    def test_daily_last_minute(self):
        self.check_slots(True)

    def test_daily_separate_slots(self):
        self.check_slots(False)

    def late(self, at='23:59', **kwargs):
        self.lab.rows[self.f.key]['active'].update(at=at, refresh_at='23:59', **kwargs)
        self.lab.now = epoch('2026-07-07T23:59')
        self.service.tick()
        job = self.jobs('refresh')[0]
        self.assertEqual(self.service.request('refresh', {})['job'], job)
        self.assertFalse(self.jobs('scheduled'))

    def test_last_second_and_first_second_after_refresh(self):
        for elapsed in (1, 59, 61):
            with self.subTest(elapsed=elapsed):
                if elapsed != 1:
                    self.setUp()
                self.late()
                self.lab.now += elapsed
                self.worker('refresh')
                if elapsed < 60:
                    self.worker('scheduled')
                    self.assertEqual(len(self.lab.attempts), 1)
                    self.assertEqual(self.f.eng().state['day'], '2026-07-07')
                else:
                    self.assertFalse(self.jobs('scheduled'))
                    self.assertFalse(self.lab.actions)
                    self.assertEqual(self.f.eng().state['day'], self.old)
                    self.lab.now = epoch('2026-07-08T23:59')
                    self.service.tick()
                    self.worker('refresh')
                    self.worker('scheduled')
                    self.assertEqual(self.f.eng().state['day'], '2026-07-08')
                self.assertEqual(len(self.lab.attempts), 1)

    def test_new_midnight_slot_is_eligible_even_when_yesterday_expired(self):
        self.late('00:00')
        self.lab.now += 61
        self.worker('refresh')
        self.worker('scheduled')
        self.assertEqual(self.f.eng().state['day'], '2026-07-08')

    def test_recheck_pause_weekday_and_edited_slot_when_fetch_finishes(self):
        for changes in (dict(paused=True), dict(active=dict(self.f.eng().p, days=[1])),
                        dict(active=dict(self.f.eng().p, schedule=False)),
                        dict(active=dict(self.f.eng().p, at='23:59', days=[3]))):
            with self.subTest(changes=changes):
                self.setUp()
                self.late()
                self.lab.rows[self.f.key].update(changes)
                self.worker('refresh')
                self.assertFalse(self.jobs('scheduled'))
                self.assertFalse(self.lab.actions)

    def test_slow_measurement_cannot_reserve_expired_day(self):
        self.late()
        self.worker('refresh')

        def measure(*args):
            self.lab.now += 61
            return {}
        self.lab.measure = measure
        self.worker('scheduled', 'slot_expired')
        self.assertFalse(self.lab.actions)
        self.assertEqual(self.f.eng().state['day'], self.old)

    def test_summary_or_watchdog_and_refresh_can_finish_either_way(self):
        for task in ('summary', 'watchdog'):
            for first in ('refresh', task):
                with self.subTest(task=task, first=first):
                    self.setUp()
                    self.late(notify_channels=['native'], notify_summary='daily' if task == 'summary' else 'off',
                              watchdog=task == 'watchdog')
                    self.worker(first)
                    self.worker(task if first == 'refresh' else 'refresh')
                    self.worker('scheduled')
                    self.assertEqual(len(self.lab.attempts), 1)

    def check_retry(self, count, earlier=0):
        for h in range(1, count + 1):
            self.lab.now = epoch(f'2026-07-07T0{h}:00')
            self.service.request('refresh', {})
            self.worker('refresh')
        self.lab.now = epoch('2026-07-07T03:45')
        self.failure = 'catalog_network'
        for delay in (300, 900, None):
            self.service.tick()
            self.worker('refresh', self.failure)
            self.restart()
            when = self.service.index()['catalog'].get('retry_at')
            self.assertEqual(when, self.lab.now + delay if delay else None)
            self.lab.now += (delay or 1800) - 1
            self.service.tick()
            self.assertFalse(self.jobs('refresh'))
            self.lab.now += 1
        self.assertEqual(len(self.fetches), earlier + count + 3)

    def test_no_manual_refresh(self):
        self.check_retry(0)

    def test_one_success_before_failure(self):
        self.check_retry(1)

    def test_two_successes_before_failure(self):
        self.check_retry(2)

    def test_queued_worker_timeout_independent_of_backward_clock(self):
        self.service.monotonic = lambda: 5
        self.service.tick()
        old = self.jobs('refresh')[0]
        self.lab.now -= 1800
        self.service.monotonic = lambda: 5 + TIMEOUT + 61
        self.service.tick()
        marker = self.service.index()['catalog']
        self.assertEqual(marker['refresh_status'], 'failed')
        self.assertEqual(marker['retry_at'], self.lab.now + 300)
        self.lab.now += 300
        self.service.tick()
        self.worker('refresh')
        self.worker('scheduled')
        snapshot = self.f.store.read('refresh')
        with self.assertRaisesRegex(ValueError, 'job_state'):
            self.service.worker(old)
        self.assertEqual(self.f.store.read('refresh'), snapshot)
        self.assertEqual(len(self.fetches), 1)

    def test_abandoned_running_worker_and_future_wallclock(self):
        self.service.tick()
        old = self.jobs('refresh')[0]
        with patch.object(self.lab, 'refresh', side_effect=tx.Crash), self.assertRaises(tx.Crash):
            self.service.worker(old)
        self.lab.now -= 600
        self.service.tick()
        self.assertEqual(self.service.index()['catalog']['refresh_error'], 'timeout')
        self.lab.now += 300
        self.service.tick()
        self.worker('refresh')
        with self.assertRaisesRegex(ValueError, 'job_state'):
            self.service.worker(old)
        self.assertEqual(len(self.fetches), 1)

    def test_live_worker_retains_lease_even_if_clock_and_mtime_disagree(self):
        self.service.tick()
        job = self.jobs('refresh')[0]
        original = self.lab.refresh
        def delayed(now):
            path = self.f.store.path('job-' + job, True)
            self.lab.now += 7200
            self.service.monotonic = lambda: 999999999
            os.utime(path, (now - 7200, now - 7200))
            self.service.tick()
            self.assertEqual(self.service.index()['catalog']['refresh_status'], 'running')
            self.assertEqual(self.service.request('refresh', {})['job'], job)
            self.assertFalse(self.jobs('refresh'))
            return original(now)
        self.lab.refresh = delayed
        self.worker('refresh')
        self.assertEqual(len(self.fetches), 1)
        self.assertEqual(self.service.index()['catalog']['refresh_status'], 'success')

    def test_terminal_catalog_problem_once_per_profile_then_manual_recovery(self):
        for two_channels in (False, True):
            with self.subTest(two_channels=two_channels):
                if two_channels:
                    self.setUp()
                self.lab.rows[self.f.key]['active'].update(notify_channels=['native', 'ntfy'])
                other = copy.deepcopy(self.lab.rows[self.f.key])
                key = str(uuid.uuid4())
                other.update(id=key)
                for policy in (other['active'], other['draft']):
                    policy.update(id=key, server=str(uuid.uuid4()), peer=str(uuid.uuid4()), instance=9)
                if not two_channels:
                    other['active']['notify_channels'] = []
                self.lab.rows[key] = other
                self.failure = 'catalog_network'
                with patch('notifications._external',return_value=['ntfy']) as send:
                    for delay in (300, 900, 0):
                        self.service.tick()
                        self.worker('refresh', self.failure)
                        self.lab.now += delay
                    keys = [key, self.f.key] if two_channels else [self.f.key]
                    self.assertEqual(len(self.jobs('catalog_warning')), len(keys))
                    self.service.tick()
                    for job in self.jobs('catalog_warning'):
                        self.service.worker(job)
                        self.assertEqual(self.service.job(job)['status'], 'done')
                    self.assertCountEqual([c.args[1]['profile'] for c in send.call_args_list], [k[:8] for k in keys])
                    for call in send.call_args_list:
                        self.assertEqual(call.args[1]['reason'], 'catalog_network')
                    for _ in range(2):
                        self.restart()
                        self.service.tick(boot=True)
                        self.service.tick()
                        self.assertFalse(self.f.jobs)
                        for k in keys:
                            self.assertEqual(self.f.store.read('bell-catalog-' + k, True)['reason'], self.failure)
                    self.assertEqual(send.call_count, len(keys))
                    self.failure = ''
                    self.service.request('refresh', {})
                    self.worker('refresh')
                    self.assertEqual(len(self.jobs('scheduled')), 2)
                    for k in keys:
                        self.assertFalse(self.f.store.read('bell-catalog-' + k, True))
                        self.assertFalse(self.f.store.read('notified-' + k).get('catalog'))
                    self.assertFalse(self.service.index()['catalog']['exhausted'])
                    self.assertFalse(self.lab.actions)

    def test_legacy_attempts_are_bounded_and_gets_do_not_migrate(self):
        now = self.lab.now
        original = dict(job=str(uuid.uuid4()), status='failed', finished=now,
                        last_success=now - 300, attempts=[now - 600, now - 300, now], error='catalog_network')
        self.f.store.write('refresh', original)
        self.assertEqual(self.service.index()['catalog']['retry_at'], now + 300)
        self.assertEqual(self.f.store.read('refresh'), original)
        self.failure = 'catalog_network'
        for delay in (300, 900):
            self.lab.now += delay
            self.service.tick()
            self.worker('refresh', self.failure)
            self.restart()
        self.assertTrue(self.service.index()['catalog']['exhausted'])
        self.assertNotIn('attempts', self.f.store.read('refresh'))
        self.assertEqual(len(self.f.store.read('refresh')['failures']), 3)

    def test_failed_series_resets_and_daily_fetch_after_early_recovery(self):
        self.lab.now = epoch('2026-07-07T01:00')
        self.failure = 'catalog_network'
        self.service.request('refresh', {})
        self.worker('refresh', self.failure)
        self.lab.now += 60
        self.failure = ''
        self.service.request('refresh', {})
        self.worker('refresh')
        self.restart()
        self.check_retry(0, earlier=2)

    def test_timezone_changed_during_measurement_prevents_write(self):
        self.late()
        self.worker('refresh')
        native = self.lab.native
        zone = TZ
        def clock_zone(op, **kwargs):
            data = native(op, **kwargs)
            if op in ('check', 'inventory'):
                data['timezone'] = zone
            return data

        self.service.native = clock_zone
        def change(*args):
            nonlocal zone
            zone = 'UTC'
            return {}
        self.lab.measure = change
        self.worker('scheduled', 'slot_expired')
        self.assertFalse(self.lab.actions)
        self.assertEqual(self.f.eng().state['day'], self.old)

    def test_another_refresh_while_same_second_rotation_deferred(self):
        self.lab.now = epoch('2026-07-07T23:59')
        self.lab.rows[self.f.key]['active'].update(at='23:59', refresh_at='03:45')
        self.fetched = epoch('2026-07-07T10:00')
        self.f.store.write('refresh', dict(status='success', job=str(uuid.uuid4()), last_success=self.fetched))
        self.service.tick()
        self.service.request('refresh', {})
        self.worker('scheduled', 'catalog_waiting')
        self.worker('refresh')
        self.worker('scheduled')
        self.assertEqual(len(self.lab.attempts), 1)

    def test_lost_429_marker_keeps_persisted_header_without_a_new_request(self):
        cache = catalog.Catalog(self.f.store.durable, Transport())
        self.service.cache = cache
        self.service.tick()
        old = self.jobs('refresh')[0]
        def late(now):
            cache.backoff.write_text(str(now + 3660))
            raise tx.Crash()
        with patch.object(cache, 'refresh', side_effect=late), self.assertRaises(tx.Crash):
            self.service.worker(old)
        self.restart()
        self.service.cache = cache
        self.lab.now += 300
        self.service.tick()
        self.assertFalse(self.jobs('refresh'))
        with self.assertRaisesRegex(ValueError, 'catalog_rate_limit'):
            self.service.request('refresh', {})
        self.assertEqual(self.service.index()['catalog']['manual_after'], self.lab.now + 3360)

    def test_interrupted_preflight_cannot_leave_running_status_after_backward_jump(self):
        self.service.monotonic = lambda: 10
        self.service.tick()
        self.worker('refresh')
        with patch.object(self.lab, 'measure', side_effect=tx.Crash), self.assertRaises(tx.Crash):
            self.worker('scheduled')
        self.assertEqual(self.status()['schedule_status'], 'running')
        self.lab.now -= 600
        self.service.monotonic = lambda: TIMEOUT + 80
        self.assertNotEqual(self.status()['schedule_status'], 'running')
        self.assertFalse(self.lab.actions)

    def test_released_fetch_cannot_publish_cache_backoff_budget_or_schedule(self):
        from main import Service
        for status in (200, 429):
            with self.subTest(status=status):
                if status == 429:
                    self.setUp()
                service = Service(self.f.store, backend=self.lab.native, probes=self.lab, clock=lambda: self.lab.now,
                                  spawn=self.f.jobs.append, audit=self.lab.audit)
                transport = Transport()
                service.cache.opener = transport
                original = self.f.store
                newer = dict(status='success', job=str(uuid.uuid4()), failures=[], last_success=self.lab.now)
                def stale_response(request, timeout):
                    # Administrative state replacement while HTTP is in flight.
                    original.write('refresh', newer)
                    return Reply(status=status)
                transport.open = stale_response
                job = service.request('refresh', {})['job']
                service.worker(job)
                self.assertEqual(service.job(job)['error'], 'job_state')
                self.assertEqual(original.read('refresh'), newer)
                self.assertFalse(service.cache.cache.exists())
                self.assertFalse(service.cache.backoff.exists())
                self.assertEqual(self.f.jobs, [job])

    def test_owner_can_publish_429_then_verified_cache_via_worker(self):
        from main import Service
        service = Service(self.f.store, backend=self.lab.native, probes=self.lab, clock=lambda: self.lab.now,
                          spawn=self.f.jobs.append, audit=self.lab.audit)
        transport = Transport()
        service.cache.opener = transport
        transport.response = Reply(status=429)
        transport.response.headers['Retry-After'] = '611'
        service.tick()
        job = self.jobs('refresh')[0]
        service.worker(job)
        self.assertEqual(service.job(job)['error'], 'catalog_rate_limit')
        self.assertEqual(service.cache.retry_after(), self.lab.now + 611)
        self.assertEqual(service.refresh_state(TZ)['retry_at'], self.lab.now + 611)
        self.assertFalse(service.cache.cache.exists())
        self.lab.now += 611
        transport.response = Reply()
        service.tick()
        job = self.jobs('refresh')[0]
        service.worker(job)
        self.assertEqual(service.job(job)['status'], 'done')
        self.assertEqual(service.cache.load(self.lab.now)['version'], service.job(job)['result']['version'])
        self.assertEqual(service.refresh_state(TZ)['failures'], [])
        self.assertEqual(len(self.jobs('scheduled')), 1)

    def test_r05_recent_manual_success_cannot_consume_last_minute(self):
        for seconds_before in range(6):
            with self.subTest(seconds_before=seconds_before):
                if seconds_before:
                    self.setUp()
                for section in ('active', 'draft'):
                    self.lab.rows[self.f.key][section].update(at='23:59', refresh_at='23:59')
                self.lab.now = epoch('2026-07-07T23:59') - seconds_before
                self.service.request('refresh', {})
                self.worker('refresh')
                if seconds_before:
                    self.assertFalse(self.jobs('scheduled'), 'Wechsel vor dem Termin')
                self.lab.now += seconds_before
                self.service.tick()
                self.service.tick()
                for action in ('refresh', 'scheduled'):
                    for job in self.jobs(action):
                        self.service.worker(job)
                        self.assertEqual(self.service.job(job)['status'], 'done')
                self.assertEqual(len(self.fetches), 2 if seconds_before else 1)
                self.lab.now += 60
                self.service.tick()
                self.assertEqual((len(self.lab.attempts), self.f.eng().state['day']), (1, '2026-07-07'))
                self.assertFalse(self.jobs('scheduled'), 'Vortag darf nicht nachgeholt werden')

    def test_r06_rate_limit_covers_an_entire_following_day(self):
        for section in ('active', 'draft'):
            self.lab.rows[self.f.key][section].update(at='04:00', refresh_at='03:45', notify_channels=['native'])
        self.lab.now = epoch('2026-07-07T04:00')
        transport = Transport()
        transport.response = Reply(status=429)
        transport.response.headers['Retry-After'] = '172800'
        cache = catalog.Catalog(self.f.store.durable, transport)
        self.service.cache = cache
        self.service.tick()
        self.worker('refresh', 'catalog_rate_limit')
        self.assertEqual(self.status()['schedule_status'], 'catalog_exhausted')
        self.worker('catalog_warning')
        self.lab.now += 86400
        self.restart()
        self.service.cache = cache
        self.service.tick(boot=True)
        self.service.tick()
        self.assertFalse(self.jobs('refresh'))
        with self.assertRaisesRegex(ValueError, 'catalog_rate_limit'):
            self.service.request('refresh', {})
        self.assertEqual(self.service.index()['catalog']['manual_after'], self.lab.now + 86400)
        self.assertEqual((self.status()['schedule_status'], len(self.jobs('catalog_warning'))),
                         ('catalog_exhausted', 1), 'Auch am 8. Juli ist kein Abruf möglich')
        self.worker('catalog_warning')
        self.service.tick()
        self.assertFalse(self.jobs('catalog_warning'))
        self.lab.now += 86400
        self.service.tick()
        self.assertEqual(len(self.jobs('refresh')), 1)
        transport.response = Reply()
        self.worker('refresh')
        self.assertEqual(transport.calls, 2)
        self.assertFalse(self.f.store.read('bell-catalog-' + self.f.key, True))
        self.assertFalse(self.f.store.read('notified-' + self.f.key).get('catalog'))
        self.assertEqual(len(self.jobs('scheduled')), 1)

    def test_r06_unreadable_retry_timestamp_must_not_disable_unrelated_watchdogs(self):
        first = self.lab.rows[self.f.key]
        for section in ('active', 'draft'):
            first[section].update(at='04:00', refresh_at='03:45', watchdog=True)
        other = copy.deepcopy(first)
        key = str(uuid.uuid4())
        other.update(id=key)
        for policy in (other['active'], other['draft']):
            policy.update(id=key, server=str(uuid.uuid4()), peer=str(uuid.uuid4()), instance=9,
                          schedule=False, watchdog=True)
        self.lab.rows[key] = other
        self.lab.now = epoch('2026-07-07T04:00')
        cache = catalog.Catalog(self.f.store.durable, Transport())
        self.service.cache = cache
        cache.backoff.write_text('broken')
        errors = []
        for read in (self.service.tick, self.service.index):
            try:
                read()
            except ValueError as exc:
                errors.append((read.__name__, str(exc)))
        self.assertEqual(len(self.service.index()['profiles']), 2)
        self.assertEqual(self.service.index()['catalog']['refresh_error'], 'catalog_retry_invalid')
        self.assertFalse(self.jobs('refresh'))
        self.assertEqual((errors, len(self.jobs('watchdog'))), ([], 2),
                         'Der Katalog darf die Statusabfrage und die Watchdogs beider Profile nicht blockieren')

    def test_E_bad_retry_keeps_status_readable_and_read_only(self):
        cache = catalog.Catalog(self.f.store.durable, Transport())
        self.service.cache = cache
        for raw in (b'', b' ', b'not-a-time', bytes([255, 254]), b'-1', b'0' * 8192, b'9999999999'):
            with self.subTest(size=len(raw), data=raw[:12]):
                cache.backoff.write_bytes(raw)
                before = self.f.store.read(self.f.key)
                try:
                    result = self.service.index()
                except (ValueError, OSError, OverflowError) as err:
                    self.fail('Statusabfrage abgebrochen mit ' + type(err).__name__)
                self.assertEqual(result['catalog']['refresh_error'], 'catalog_retry_invalid')
                self.assertEqual(len(result['profiles']), 1)
                self.assertEqual(self.f.store.read(self.f.key), before)
                self.assertEqual(cache.backoff.read_bytes(), raw)
        valid = self.lab.now + 1800
        cache.backoff.write_text(str(valid))
        self.assertEqual(self.service.index()['catalog']['manual_after'], valid)
        self.assertEqual(cache.backoff.read_text(), str(valid))
        self.assertFalse(self.f.store.read('refresh'))

    def test_retry_repair_waits_across_reboot_and_uses_one_real_worker(self):
        transport = Transport()
        transport.response = Reply()
        cache = catalog.Catalog(self.f.store.durable, transport, publish=self.service.publish_refresh)
        self.service.cache = cache
        cache.backoff.write_text('broken')
        self.service.tick()
        deadline = self.lab.now + 900
        self.assertEqual(self.service.index()['catalog']['manual_after'], deadline)
        self.assertEqual(cache.backoff.read_text(), 'broken')
        self.restart()
        self.service.cache = cache
        cache.publish = self.service.publish_refresh
        self.lab.now = deadline - 1
        self.service.tick()
        with self.assertRaisesRegex(ValueError, 'catalog_retry_invalid'):
            self.service.request('refresh', {})
        self.assertFalse(self.f.jobs)
        self.lab.now += 1
        self.service.tick()
        self.service.tick()
        self.assertEqual(self.service.request('refresh', {})['job'], self.jobs('refresh')[0])
        self.assertEqual(transport.calls, 0)
        self.worker('refresh')
        self.assertEqual(transport.calls, 1)
        self.assertEqual(cache.retry_after(), 0)
        self.assertNotIn('repair_at', self.f.store.read('refresh'))
        self.assertEqual(self.service.index()['catalog']['refresh_error'], '')
        self.assertEqual(len(self.jobs('scheduled')), 1)

    def test_unwritable_repair_marker_still_permits_local_watchdog(self):
        self.lab.rows[self.f.key]['active'].update(watchdog=True)
        cache = catalog.Catalog(self.f.store.durable, Transport())
        self.service.cache = cache
        cache.backoff.write_text('broken')
        write = self.f.store.write

        def pressure(key, data, *args):
            if key == 'refresh':
                raise OSError
            write(key, data, *args)

        with patch.object(self.f.store, 'write', pressure):
            self.service.tick()
            self.lab.now += 901
            self.service.tick()
        self.assertEqual(len(self.jobs('watchdog')), 1)
        self.assertFalse(self.jobs('refresh'))
        self.assertFalse(self.f.store.read('refresh'))
        self.assertEqual(cache.backoff.read_text(), 'broken')

    def marker_failure(self, error):
        write = self.f.store.write

        def pressure(key, data, *args, **kwargs):
            if key == 'refresh':
                raise OSError(error, 'private storage details')
            write(key, data, *args, **kwargs)

        return patch.object(self.f.store, 'write', pressure)

    def watchdog_cache(self):
        self.lab.rows[self.f.key]['active'].update(watchdog=True, schedule=False)
        self.service.cache = catalog.Catalog(self.f.store.durable, Transport())
        return self.service.cache

    def test_E_persisting_a_valid_deadline_must_not_lose_watchdog(self):
        cache = self.watchdog_cache()
        deadline = self.lab.now + 1800
        cache.backoff.write_text(str(deadline))
        with self.marker_failure(errno.EROFS), patch('main.notify') as alert:
            self.service.tick()
            self.assertEqual(self.service.index()['catalog']['manual_after'], deadline)
            self.assertFalse(self.f.store.read('refresh'))
            self.assertEqual(len(self.jobs('watchdog')), 1)
            alert.assert_called_once()
            self.assertNotIn('private storage', str(alert.call_args))
        self.service.tick()
        self.assertEqual(self.f.store.read('refresh')['backoff'], deadline)
        self.assertEqual(len(self.jobs('watchdog')), 1)
        self.assertFalse(self.jobs('refresh'))
        self.assertEqual(cache.opener.calls, 0)
        self.assertEqual(cache.backoff.read_text(), str(deadline))
        self.assertEqual(self.f.eng().state['day'], self.old)

    def test_longer_persisted_deadline_survives_restart_with_watchdog(self):
        cache = self.watchdog_cache()
        deadline = self.lab.now + 1800
        cache.backoff.write_text(str(deadline))
        self.service.tick()
        self.assertEqual(len(self.jobs('watchdog')), 1)
        self.assertFalse(self.jobs('refresh'))
        self.restart()
        self.service.cache = cache
        cache.backoff.write_text(str(deadline - 600))
        self.lab.now = deadline - 300
        self.service.tick(boot=True)
        self.service.tick()
        self.assertEqual(self.service.index()['catalog']['manual_after'], deadline)
        with self.assertRaisesRegex(ValueError, 'catalog_rate_limit'):
            self.service.request('refresh', {})
        self.assertFalse(self.jobs('refresh'))
        self.assertEqual(len(self.jobs('watchdog')), 1)
        self.assertEqual(cache.opener.calls, 0)
        self.assertEqual(cache.backoff.read_text(), str(deadline - 600))

    def test_full_marker_preserves_independent_queues_and_manual_limit(self):
        cache = self.watchdog_cache()
        deadline = self.lab.now + 1800
        cache.backoff.write_text(str(deadline))
        keys = [self.f.key]
        for n in range(3):
            row = copy.deepcopy(self.lab.rows[self.f.key])
            key = str(uuid.uuid4())
            keys.append(key)
            row.update(id=key, paused=n == 2)
            for p in (row['active'], row['draft']):
                p.update(id=key, server=str(uuid.uuid4()), peer=str(uuid.uuid4()), instance=9+n)
            self.lab.rows[key] = row
        active = keys[2]
        job = self.service.enqueue('check', dict(id=active, rev=self.lab.rows[active]['rev']))
        self.f.store.write('job-' + job, dict(self.service.job(job), status='running'), True)
        with self.marker_failure(errno.ENOSPC), patch('main.notify') as alert:
            for _ in range(3):
                self.service.tick()
                with self.assertRaisesRegex(ValueError, 'catalog_rate_limit'):
                    self.service.request('refresh', {})
                self.lab.now += 60
            alert.assert_called_once()
            self.assertFalse(self.f.store.read('refresh'))
        self.service.tick()
        self.assertEqual(self.f.store.read('refresh')['backoff'], deadline)
        self.assertEqual(self.service.job(job)['status'], 'running')
        self.assertCountEqual([self.service.job(j)['args']['id'] for j in self.jobs('watchdog')], keys[:2])
        self.assertEqual(len(self.f.jobs), 3)
        self.assertEqual(cache.opener.calls, 0)
        self.assertFalse(self.lab.actions)

    def test_cannot_queue_refresh_without_marker_or_fabricate_job_on_full_store(self):
        for full in (False, True):
            with self.subTest(full=full):
                if full:
                    self.setUp()
                cache = self.watchdog_cache()
                failure = (patch.object(self.f.store, 'write', side_effect=OSError(errno.ENOSPC, 'full'))
                           if full else self.marker_failure(errno.EROFS))
                with failure, patch('main.notify') as alert:
                    self.service.tick()
                    self.assertFalse(self.jobs('refresh'))
                    self.assertEqual(len(self.f.jobs), 0 if full else 1)
                    self.assertEqual(len(self.jobs('watchdog')), 0 if full else 1)
                    self.assertFalse(self.f.store.read('refresh'))
                    self.assertFalse(cache.backoff.exists())
                    self.assertEqual(cache.opener.calls, 0)
                    alert.assert_called()
                self.service.tick()
                self.service.tick()
                cache.opener.response = Reply()
                self.worker('refresh')
                self.assertEqual(cache.opener.calls, 1)
                self.assertEqual(self.f.store.read('refresh')['status'], 'success')

    def test_interrupted_lease_is_reconciled_once_when_marker_recovers(self):
        cache = self.watchdog_cache()
        cache.backoff.write_text(str(self.lab.now + 1800))
        prior = dict(status='running', job=str(uuid.uuid4()), failures=[self.lab.now - 10])
        self.f.store.write('refresh', prior)
        with self.marker_failure(errno.EROFS), patch('main.notify') as alert:
            for _ in range(2):
                self.service.tick()
                self.lab.now += 60
            alert.assert_called_once()
            self.assertEqual(self.f.store.read('refresh'), prior)
            self.assertFalse(self.jobs('refresh'))
            self.assertEqual(len(self.jobs('watchdog')), 1)
        self.service.tick()
        self.service.tick()
        marker = self.f.store.read('refresh')
        self.assertEqual(marker['status'], 'failed')
        self.assertEqual(marker['failures'], prior['failures'] + [self.lab.now])
        self.assertEqual(cache.opener.calls, 0)

    def test_unknown_refresh_owner_defers_catalogue_and_keeps_watchdog(self):
        cache = self.watchdog_cache()
        prior = dict(status='running', job=str(uuid.uuid4()), failures=[])
        self.f.store.write('refresh', prior)
        with patch.object(self.service, 'refresh_owned', side_effect=PermissionError), patch('main.notify'):
            self.service.tick()
            self.assertEqual(len(self.jobs('watchdog')), 1)
            self.assertFalse(self.jobs('refresh'))
            with self.assertRaises(PermissionError):
                self.service.request('refresh', {})
            self.assertEqual(self.f.store.read('refresh'), prior)
        self.service.tick()
        self.assertEqual(self.f.store.read('refresh')['error'], 'timeout')
        self.assertEqual(cache.opener.calls, 0)

    def test_corrupt_refresh_record_defers_fetch_and_keeps_watchdog_and_status(self):
        for raw in ('broken', '{"status":"queued"}', '{"status":"running","job":"invalid"}',
                    '{"status":"unknown"}', '{"job":"missing-status"}', '{"status":"failed"}',
                    '{"status":"failed","finished":1,"failures":[null]}',
                    '{"status":"failed","finished":1,"retry_at":"untrusted"}',
                    '{"status":"queued","backoff":' + str(self.lab.now + 1800) + '}',
                    '{"status":"success","last_success":true}', '{"attempts":"invalid"}'):
            with self.subTest(raw=raw):
                if raw != 'broken':
                    self.setUp()
                cache = self.watchdog_cache()
                path = self.f.store.path('refresh', False)
                path.write_text(raw)
                self.service.tick()
                self.service.tick()
                self.assertEqual(len(self.jobs('watchdog')), 1)
                self.assertFalse(self.jobs('refresh') or self.jobs('scheduled'))
                with self.assertRaisesRegex(ValueError, 'corrupt_record'):
                    self.service.request('refresh', {})
                deadline = self.lab.now + 1800
                retry = deadline - 600 if 'backoff' in raw else deadline
                cache.backoff.write_text(str(retry))
                with patch.object(self.f.store, 'write', side_effect=AssertionError('status wrote a record')):
                    for meta in (self.service.index()['catalog'], self.service.request('catalog', {})):
                        self.assertEqual(meta['refresh_error'], 'corrupt_record')
                        self.assertEqual(meta['manual_after'], deadline)
                self.service.tick()
                self.assertEqual(path.read_text(), raw)
                self.assertEqual(cache.backoff.read_text(), str(retry))
                self.assertEqual(cache.opener.calls, 0)
                self.assertFalse(self.lab.actions)
                # Restore a known 0.6.7 deadline-only record. A missing job
                # is normal for this record and the first due tick must work.
                self.f.store.write('refresh', dict(backoff=deadline))
                self.lab.now = deadline
                self.service.tick()
                self.assertEqual(len(self.jobs('refresh')), 1)

    def test_corrupt_lease_rejects_duplicate_request_and_already_queued_worker(self):
        cache = self.watchdog_cache()
        cache.opener.response = Reply()
        job = self.service.request('refresh', {})['job']
        bad = dict(status='queued', job=job, failures='damaged')
        self.f.store.write('refresh', bad)
        with self.assertRaisesRegex(ValueError, 'corrupt_record'):
            self.service.request('refresh', {})
        self.worker('refresh', 'corrupt_record')
        self.assertEqual(cache.opener.calls, 0)
        self.assertFalse(cache.cache.exists())
        self.assertEqual(self.f.store.read('refresh'), bad)

    def test_damaged_refresh_job_is_not_proof_of_a_lost_worker(self):
        cache = self.watchdog_cache()
        job = self.service.request('refresh', {})['job']
        marker = self.f.store.read('refresh')
        path = self.f.store.path('job-' + job, True)
        for raw in ('broken', '{}', '{"refresh":true}', '{"status":"queued"}', '{"status":"unknown"}',
                    '{"status":"queued","created":1}'):
            with self.subTest(raw=raw):
                path.write_text(raw)
                os.utime(path, (self.lab.now - 7200,) * 2)
                self.service.tick()
                self.assertEqual(self.f.store.read('refresh'), marker)
                self.assertEqual(self.service.index()['catalog']['refresh_error'], 'corrupt_record')
                self.assertEqual([self.service.job(j)['action'] for j in self.f.jobs if j != job], ['watchdog'])
                self.assertEqual(path.read_text(), raw)
                self.assertEqual(cache.opener.calls, 0)

    def test_removed_retry_file_can_leave_an_empty_legacy_refresh_record(self):
        cache = self.watchdog_cache()
        self.lab.now = epoch('2026-07-07T03:00')
        cache.backoff.write_text('broken')
        self.service.tick()
        self.assertIn('repair_at', self.f.store.read('refresh'))
        cache.backoff.unlink()
        self.service.tick()
        self.assertTrue(self.f.store.path('refresh', False).exists())
        self.assertEqual(self.f.store.read('refresh'), {})
        self.assertEqual(self.service.index()['catalog']['refresh_status'], 'idle')
        self.lab.now += 3600
        self.service.tick()
        self.assertEqual(len(self.jobs('refresh')), 1)
        cache.opener.response = Reply()
        self.worker('refresh')
        self.assertEqual(cache.opener.calls, 1)

    def test_corrupt_catalog_queue_slot_keeps_independent_watchdog(self):
        cache = self.watchdog_cache()
        slot = self.f.store.path('queue-catalog', True)
        for raw in ('{"signature":"missing-job"}', '{"id":"invalid"}', '{}'):
            with self.subTest(raw=raw):
                slot.write_text(raw)
                self.service.tick()
                with self.assertRaisesRegex(ValueError, 'corrupt_record'):
                    self.service.request('refresh', {})
                self.assertEqual(slot.read_text(), raw)
                self.assertEqual(self.service.index()['catalog']['refresh_error'], 'corrupt_record')
                self.assertFalse(self.f.store.read('refresh'))
                self.assertEqual(len(self.jobs('watchdog')), 1)
                self.assertFalse(self.jobs('refresh'))
                self.assertEqual(cache.opener.calls, 0)

    def test_bad_finished_job_does_not_break_duplicate_checks_or_watchdog(self):
        cache = self.watchdog_cache()
        cache.opener.response = Reply()
        self.service.request('refresh', {})
        job = self.worker('refresh')
        previous = self.service.job(job)
        self.lab.now += 86400
        marker = self.f.store.read('refresh')
        for changes in ({}, {'created': None}, {'status': 'error', 'created': self.lab.now, 'error': []}):
            with self.subTest(changes=changes):
                bad = dict(previous)
                bad.pop('created')
                bad.update(changes)
                self.f.store.write('job-' + job, bad, True)
                os.utime(self.f.store.path('job-' + job, True), (self.lab.now - 7200,) * 2)
                self.service.tick()
                with self.assertRaisesRegex(ValueError, 'corrupt_record'):
                    self.service.request('refresh', {})
                self.assertEqual(self.f.store.read('refresh'), marker)
                self.assertEqual(len(self.jobs('watchdog')), 1)
                self.assertEqual(cache.opener.calls, 1)

    def test_manual_429_completion_lost_before_reconciliation_keeps_watchdog_and_deadline(self):
        cache = self.watchdog_cache()
        cache.publish = self.service.publish_refresh
        cache.opener.response = Reply(status=429)
        cache.opener.response.headers['Retry-After'] = '1800'
        deadline = self.lab.now + 1800
        self.service.request('refresh', {})
        write = self.f.store.write

        def pressure(key, data, *args):
            if key == 'refresh' and data['status'] == 'failed':
                raise OSError(errno.ENOSPC, 'full')
            write(key, data, *args)

        with patch.object(self.f.store, 'write', pressure), patch('main.notify') as alert:
            self.worker('refresh', 'internal_error')
            self.lab.now += 60
            self.service.tick()
            with self.assertRaisesRegex(ValueError, 'catalog_rate_limit'):
                self.service.request('refresh', {})
            self.assertEqual(self.f.store.read('refresh')['status'], 'running')
            self.assertEqual(self.service.index()['catalog']['manual_after'], deadline)
            self.assertEqual(len(self.jobs('watchdog')), 1)
            alert.assert_called_once()
        self.service.tick()
        self.service.tick()
        marker = self.f.store.read('refresh')
        self.assertEqual(marker['status'], 'failed')
        self.assertEqual(marker['failures'], [self.lab.now])
        self.assertEqual(marker['backoff'], deadline)
        self.assertEqual(cache.backoff.read_text(), str(deadline))
        self.assertFalse(self.jobs('refresh'))
        self.assertEqual(cache.opener.calls, 1)

    def test_worker_must_recheck_longer_marker_even_after_retry_file_changes(self):
        cache = self.watchdog_cache()
        cache.opener.response = Reply()
        self.service.request('refresh', {})
        deadline = self.lab.now + 1800
        cache.backoff.write_text(str(deadline))
        self.service.tick()
        cache.backoff.write_text(str(self.lab.now - 1))
        self.worker('refresh', 'catalog_rate_limit')
        self.assertEqual(cache.opener.calls, 0)
        self.assertEqual(self.service.index()['catalog']['manual_after'], deadline)
        self.assertEqual(self.f.store.read('refresh')['backoff'], deadline)
        self.assertEqual(cache.backoff.read_text(), str(self.lab.now - 1))
        self.assertEqual(len(self.jobs('watchdog')), 1)

    def test_retry_replaced_during_read_is_never_an_expired_approval(self):
        cache = catalog.Catalog(self.f.store.durable, Transport())
        self.service.cache = cache
        cache.backoff.write_text(str(self.lab.now - 1))
        later = self.lab.now + 1800
        lstat = type(cache.backoff).lstat

        def replaced(path):
            if path == cache.backoff:
                catalog._atomic(path, str(later).encode())
            return lstat(path)

        with patch.object(type(cache.backoff), 'lstat', replaced):
            self.assertIsNone(cache.retry_after(self.lab.now))
        self.assertEqual(self.service.index()['catalog']['manual_after'], later)
        self.assertFalse(self.f.store.read('refresh'))

    def test_retry_repair_honors_persisted_limit_and_concurrent_replacement(self):
        transport = Transport()
        cache = catalog.Catalog(self.f.store.durable, transport, publish=self.service.publish_refresh)
        self.service.cache = cache
        deadline = self.lab.now + 3600
        cache.backoff.write_text(str(deadline))
        self.service.tick()
        cache.backoff.write_text('broken')
        self.service.tick()
        self.lab.now += 901
        self.service.tick()
        self.assertEqual(self.service.index()['catalog']['manual_after'], deadline)
        self.assertFalse(self.f.jobs)
        self.lab.now = deadline
        self.service.tick()
        new = deadline + 1200
        read = cache._read_retry

        def replaced(now):
            value = read(now)
            if value is None:
                catalog._atomic(cache.backoff, str(new).encode())
            return value

        with patch.object(cache, '_read_retry', replaced):
            self.worker('refresh', 'catalog_rate_limit')
        self.assertEqual(transport.calls, 0)
        self.assertEqual(cache.backoff.read_text(), str(new))
        self.assertEqual(self.service.index()['catalog']['manual_after'], new)
        self.assertFalse(self.jobs('scheduled'))

    def test_repair_rechecks_persisted_limit_under_publication_lock(self):
        cache = self.watchdog_cache()
        cache.opener.response = Reply()
        cache.backoff.write_text('broken')
        self.service.tick()
        self.lab.now += catalog.RETRY_RECOVERY
        self.service.tick()
        deadline = self.lab.now + 1800

        @contextmanager
        def renewed():
            marker = self.f.store.read('refresh')
            self.f.store.write('refresh', dict(marker, backoff=deadline))
            with self.service.publish_refresh() as state:
                yield state

        cache.publish = renewed
        self.worker('refresh', 'catalog_rate_limit')
        self.assertEqual(cache.opener.calls, 0)
        self.assertEqual(cache.backoff.read_text(), 'broken')
        self.assertEqual(self.service.index()['catalog']['manual_after'], deadline)

    def test_retry_repair_cannot_replace_unreadable_data_or_spin_after_error(self):
        transport = Transport()
        cache = catalog.Catalog(self.f.store.durable, transport)
        self.service.cache = cache
        cache.backoff.write_text('unreadable')
        with patch.object(cache, '_read_retry', side_effect=PermissionError):
            self.service.tick()
            self.lab.now += 900
            self.service.tick()
            self.worker('refresh', 'catalog_retry_invalid')
            self.service.tick()
            self.lab.now += 301
            self.service.tick()
            self.assertFalse(self.jobs('refresh'))
            with self.assertRaisesRegex(ValueError, 'catalog_retry_invalid'):
                self.service.request('refresh', {})
            self.assertEqual(transport.calls, 0)
        self.assertEqual(cache.backoff.read_text(), 'unreadable')
        earlier = self.lab.now + 61
        cache.backoff.write_text(str(earlier))
        self.assertEqual(self.service.index()['catalog']['manual_after'], earlier)
        self.lab.now = earlier
        transport.response = Reply(status=500)
        self.service.tick()
        self.worker('refresh', 'catalog_http')
        self.assertEqual(transport.calls, 1)

    def test_corrupt_retry_leaves_validated_cache_and_todays_rotation_available(self):
        transport = Transport()
        transport.response = Reply()
        cache = catalog.Catalog(self.f.store.durable, transport)
        self.service.cache = cache
        cache.refresh(self.lab.now - 60)
        cache.backoff.write_bytes(b'\xff')
        self.service.tick()
        self.assertFalse(self.jobs('refresh'))
        self.worker('scheduled')
        self.assertEqual(len(self.lab.attempts), 1)
        self.assertEqual(transport.calls, 1)
        self.assertEqual(cache.backoff.read_bytes(), b'\xff')

    def test_local_day_exhaustion_at_exact_midnight_for_23_and_25_hours(self):
        for day, after, duration in (('2027-03-28', '2027-03-29', 23), ('2026-10-25', '2026-10-26', 25)):
            with self.subTest(day=day):
                if duration == 25:
                    self.setUp()
                self.lab.now = epoch(day + 'T00:00')
                self.lab.rows[self.f.key]['active'].update(at='00:00', refresh_at='00:00',
                                                          notify_channels=['native'])
                transport = Transport()
                transport.response = Reply(status=429)
                end = epoch(after + 'T00:00')
                self.assertEqual(end - self.lab.now, duration * 3600)
                transport.response.headers['Retry-After'] = formatdate(end, usegmt=True)
                self.service.cache = catalog.Catalog(self.f.store.durable, transport)
                self.service.tick()
                self.worker('refresh', 'catalog_rate_limit')
                self.assertEqual(self.status()['schedule_status'], 'catalog_exhausted')
                self.worker('catalog_warning')
                self.lab.now = end - 1
                self.service.tick()
                self.assertFalse(self.jobs('refresh') or self.jobs('catalog_warning'))
                self.lab.now = end
                self.service.tick()
                self.assertEqual(len(self.jobs('refresh')), 1)
                self.assertEqual(transport.calls, 1)

    def test_completed_failure_at_last_minute_uses_good_cache_only(self):
        for usable in (False, True):
            with self.subTest(usable=usable):
                if usable:
                    self.setUp()
                self.lab.rows[self.f.key]['active'].update(at='23:59', refresh_at='23:59',
                                                          notify_channels=['native'])
                self.lab.now = epoch('2026-07-07T23:59') - 1
                if usable:
                    self.fetched = self.lab.now - 3600
                self.failure = 'catalog_http'
                job = self.service.request('refresh', {})['job']
                self.worker('refresh', self.failure)
                self.assertEqual(self.service.request('refresh', {})['job'], job)
                self.lab.now += 1
                self.service.tick()
                self.service.tick()
                self.assertFalse(self.jobs('refresh'))
                self.worker('scheduled' if usable else 'catalog_warning')
                self.assertEqual(len(self.lab.attempts), int(usable))
                self.assertEqual(len(self.fetches), 1)
                self.assertEqual(self.f.eng().state['day'], '2026-07-07' if usable else self.old)

    def test_concurrent_manual_completion_is_rechecked_before_midnight(self):
        self.lab.rows[self.f.key]['active'].update(at='23:59', refresh_at='23:59')
        self.lab.now = epoch('2026-07-07T23:59')
        enqueue = self.service.enqueue

        def competing(action, args, **kwargs):
            if action == 'refresh' and 'expected_refresh' in kwargs:
                # Lose the manual worker's post-commit callback. The tick
                # must recognize a finished lease and use the fresh data.
                enqueue('refresh', {})
                with patch.object(self.service, 'after_refresh'):
                    self.worker('refresh')
            return enqueue(action, args, **kwargs)

        with patch.object(self.service, 'enqueue', competing):
            self.service.tick()
        self.worker('scheduled')
        self.assertEqual(len(self.fetches), 1)
        self.assertEqual(len(self.lab.attempts), 1)
        self.assertEqual(self.f.eng().state['day'], '2026-07-07')

    def test_G1_completed_refresh_four_seconds_earlier_one_run_after_restart(self):
        for part in ('active', 'draft'):
            self.lab.rows[self.f.key][part].update(at='23:59', refresh_at='23:59')
        self.lab.now = epoch('2026-07-07T23:59') - 4
        self.service.request('refresh', {})
        self.worker('refresh')
        self.assertFalse(self.jobs('scheduled'))
        self.lab.now += 4
        self.service.tick()
        self.service.tick()
        for kind in ('refresh', 'scheduled'):
            for job in self.jobs(kind):
                self.service.worker(job)
                self.assertEqual(self.service.job(job)['status'], 'done')
        self.assertEqual(len(self.lab.attempts), 1)
        self.assertEqual(self.f.eng().state['day'], '2026-07-07')
        self.restart()
        self.service.tick(boot=True)
        self.service.tick()
        self.assertFalse(self.jobs('scheduled'))
        self.lab.now += 60
        self.service.tick()
        self.assertFalse(self.jobs('scheduled'))
        self.assertEqual(len(self.lab.attempts), 1)

"""Worker results and scheduling with a faulty volatile alarm cache."""
import unittest
from unittest.mock import call, patch

import health
import notifications
import test_engine
import test_notifications
import test_schedule


class WorkerAlert(unittest.TestCase):
    def setUp(self):
        self.s = s = test_schedule.Schedule()
        self.addCleanup(s.doCleanups)
        s.setUp()
        self.f, self.lab = s.f, s.lab
        s.fetched = self.lab.now
        s.service.monotonic = lambda: self.lab.now
        self.profile = self.lab.rows[self.f.key]['active']
        self.profile.update(schedule=False, watchdog=True, interval=1, refresh_at='23:59',
                            notify_channels=['native', 'ntfy'])
        self.key = 'alert-' + self.f.key
        self.sent = self.enterContext(patch.object(notifications, '_external', return_value=['ntfy']))
        self.log = self.enterContext(patch('main.notify'))
        self.probe = self.enterContext(patch.object(self.lab, 'check', wraps=self.lab.check))

    def fail_cache(self, fault):
        store = self.f.store
        if fault == 'corrupt':
            store.path(self.key, True).write_text('{')
            return
        store.write(self.key, {'code': 'catalog_stale'}, True)
        if not fault:
            return
        operation = 'read' if fault == 'read' else 'write'
        original = getattr(store, operation)
        self.failures = 0

        def fail(name, *args, **kwargs):
            if name == self.key and (fault != 'once' or not self.failures):
                self.failures += 1
                if fault == 'after':
                    original(name, *args, **kwargs)
                raise OSError('private alarm details')
            return original(name, *args, **kwargs)

        self.enterContext(patch.object(store, operation, fail))

    def events(self):
        return [c.args[1]['event'] for c in self.sent.call_args_list]

    def exercise(self, action, timeout, fault=None):
        s = self.s
        watch = action == 'watchdog'
        self.profile.update(schedule=not watch, watchdog=watch)
        read = self.f.store.read
        self.fail_cache(fault)
        if timeout:
            self.lab.fail = ['timeout']
        s.service.tick()
        job = s.worker(action, 'timeout' if timeout else '')
        info = s.service.job(job)
        if timeout:
            self.assertNotIn('result', info)
            self.assertEqual(info['progress'], 5 if watch else 50)
        else:
            self.assertEqual(info['progress'], 100)
            self.assertTrue(info['result']['verified'])
            self.assertEqual(info['result']['time'], self.lab.now)
        expected = [call(self.f.key, 'timeout')] if timeout and not watch else []
        if fault:
            expected.append(call(self.f.key, 'alert_cache_failed'))
        self.assertEqual(self.log.call_args_list, expected)
        self.assertEqual(self.events(), ['problem'] if timeout else [])
        if fault not in ('once', 'write'):
            self.assertEqual(read(self.key, True), {'code': 'timeout'} if timeout else {})

        if watch:
            state = self.f.eng().live['watchdog']
            self.assertEqual(state['reason'], 'timeout' if timeout else 'ok')
            self.assertEqual(state['next_check'], self.lab.now + 60)
            self.probe.assert_called_once()
            self.lab.now += 59
            s.service.tick()
            self.assertFalse(s.jobs(action))
            self.lab.now += 1
            s.service.tick()
            following = s.worker(action)
            self.assertNotEqual(job, following)
            self.assertEqual(s.service.job(following)['result']['time'], self.lab.now)
            self.assertEqual(self.f.eng().live['watchdog']['next_check'], self.lab.now + 60)
            self.assertEqual(self.probe.call_count, 2)
            self.assertFalse(self.lab.attempts or self.lab.actions)
            self.assertEqual(self.events(), ['problem', 'recovery'] if timeout else [])
            if fault == 'write':
                self.assertEqual(self.failures, 2)
                self.assertEqual(self.log.call_count, 2)
        else:
            self.assertEqual(self.f.eng().state['day'], health.day(self.lab.now, test_schedule.TZ))
            for _ in range(11):
                self.lab.now += 60
                s.service.tick()
                self.assertFalse(s.jobs(action))
            self.assertEqual(len(self.lab.attempts), 2 if timeout else 1)
            self.assertEqual(self.lab.actions, ['write', 'apply'] * (2 if timeout else 1))
            self.assertEqual(self.probe.call_count, 3 if timeout else 2)
            self.assertEqual(self.events(), ['problem'] if timeout else [])
        self.assertEqual(s.service.job(job), info)

    def test_watchdog_success(self):
        self.exercise('watchdog', False)

    def test_watchdog_timeout(self):
        self.exercise('watchdog', True)

    def test_rotation_success(self):
        self.exercise('scheduled', False)

    def test_rotation_timeout(self):
        self.exercise('scheduled', True)

    def test_watchdog_timeout_malformed_json(self):
        self.exercise('watchdog', True, 'corrupt')

    def test_watchdog_timeout_write_once(self):
        self.exercise('watchdog', True, 'once')

    def test_watchdog_success_unlink_once(self):
        self.exercise('watchdog', False, 'once')

    def test_watchdog_success_unlink_repeatedly(self):
        self.exercise('watchdog', False, 'write')

    def test_rotation_success_unlink_once(self):
        self.exercise('scheduled', False, 'once')

    def test_rotation_timeout_malformed_json(self):
        self.exercise('scheduled', True, 'corrupt')

    def test_rotation_timeout_unreadable_alarm(self):
        self.exercise('scheduled', True, 'read')

    def test_timeout_after_alarm_write(self):
        self.exercise('watchdog', True, 'after')

    def test_php_warning_and_recovery_with_persistent_cache_failure(self):
        collect = test_notifications.native_collector(self, self.f.eng(), lambda: self.lab.now)
        self.fail_cache('write')
        self.lab.fail = ['timeout']
        for error, code in [('timeout', 0), ('', 1)]:
            self.s.service.tick()
            self.s.worker('watchdog', error)
            notice = collect()['mullvadrotator']
            self.assertEqual((notice['statusCode'], notice['timestamp']), (code, self.lab.now))
            self.lab.now += 60
        self.assertEqual(self.events(), ['problem', 'recovery'])

    def test_identical_rotation_failure_logged_once_with_missing_initial_alarm(self):
        self.profile.update(schedule=True, watchdog=False)
        self.lab.routed = False
        for delay in (0, 300):
            self.lab.now += delay
            self.s.service.tick()
            self.s.worker('scheduled', 'entry_route')
            self.assertEqual(self.f.store.read(self.key, True), {'code': 'entry_route'})
        self.log.assert_called_once_with(self.f.key, 'entry_route')
        self.assertEqual(self.events(), ['problem'])
        self.assertFalse(self.lab.actions)

    def recover(self, timeout):
        self.profile.update(schedule=True, watchdog=False)
        s = self.s
        s.service.tick()
        self.lab.crash = 'write'
        with self.assertRaises(test_engine.Crash):
            s.worker('scheduled')
        self.lab.crash = None
        s.restart()
        s.service.monotonic = lambda: self.lab.now
        self.fail_cache('write')
        if timeout:
            self.lab.fail = ['timeout']
        s.service.tick(boot=True)
        job = s.worker('recover', 'timeout' if timeout else '')
        if not timeout:
            self.assertEqual(s.service.job(job)['result'], {})
        self.lab.now += 60
        s.service.tick()
        self.assertFalse(s.jobs('recover') or s.jobs('scheduled'))
        self.assertEqual(self.lab.actions, ['write', 'write', 'apply'])
        self.assertEqual(self.probe.call_count, 2)
        self.assertEqual(self.events(), ['problem'] if timeout else [])

    def test_recovery_success_when_unlink_fails(self):
        self.recover(False)

    def test_recovery_timeout_when_alarm_write_fails(self):
        self.recover(True)

    def test_running_worker_owns_slot_through_second_600_and_rejects_duplicate(self):
        service = self.s.service
        service.tick()
        job, = self.s.jobs('watchdog')
        args = service.job(job)['args']
        start = self.lab.now

        def during_probe(*a, **kwargs):
            for delay in (60, 600):
                self.lab.now = start + delay
                self.assertEqual(service.job(job)['status'], 'running')
                self.assertEqual(service.enqueue('watchdog', args), job)
                with self.assertRaisesRegex(ValueError, 'busy'):
                    service.enqueue('check', args)
                with self.assertRaisesRegex(ValueError, 'job_state'):
                    service.worker(job)
            return self.probe(*a, **kwargs)

        with patch.object(self.lab, 'check', during_probe):
            self.s.worker('watchdog')
        with self.assertRaisesRegex(ValueError, 'job_state'):
            service.worker(job)
        self.assertEqual(service.job(job)['status'], 'done')
        self.probe.assert_called_once()
        self.assertEqual(self.f.jobs, [job])

    def test_cache_precedes_slot_release_and_summary_handoff_survives_failure(self):
        self.profile.update(notify_summary='daily')
        s = self.s
        s.service.tick()
        job, = s.jobs('watchdog')
        write = self.f.store.write
        order = []

        def observe(name, value, volatile=False):
            if name == self.key:
                order.append(s.service.job(job)['status'])
                raise OSError
            write(name, value, volatile)

        with patch.object(self.f.store, 'write', observe):
            s.worker('watchdog')
        self.assertEqual(order, ['running'])
        s.worker('summary')
        self.assertEqual(self.events(), ['summary'])
        self.probe.assert_called_once()

    def test_deferred_rotation_leaves_cache_until_refresh_handoff(self):
        self.profile.update(schedule=True, watchdog=False)
        self.fail_cache(None)
        s = self.s
        s.service.tick()
        s.service.request('refresh', {})
        s.worker('scheduled', 'catalog_waiting')
        self.log.assert_not_called()
        self.sent.assert_not_called()
        self.assertEqual(self.f.store.read(self.key, True), {'code': 'catalog_stale'})
        s.worker('refresh')
        s.worker('scheduled')
        self.assertFalse(self.f.store.read(self.key, True))
        self.assertEqual(len(self.lab.attempts), 1)

    def test_corrupt_job_cannot_be_claimed(self):
        self.s.service.tick()
        job, = self.s.jobs('watchdog')
        path = self.f.store.path('job-' + job, True)
        path.write_text('{')
        with self.assertRaisesRegex(ValueError, 'corrupt_record'):
            self.s.service.worker(job)
        self.assertEqual(path.read_text(), '{')
        self.probe.assert_not_called()

    def bad_profile(self, args):
        service = self.s.service
        self.fail_cache(None)
        service.tick()
        job, = self.s.jobs('watchdog')
        self.f.store.write('job-' + job, dict(service.job(job), args=args), True)
        self.profile['notify_summary'] = 'daily'
        service.worker(job)
        result = service.job(job)
        self.assertEqual((result['status'], result['error']), ('error', 'invalid_id'))
        self.assertFalse(self.s.jobs('summary'))
        self.assertEqual(self.f.store.read(self.key, True), {'code': 'catalog_stale'})
        self.probe.assert_not_called()
        self.log.assert_not_called()

    def test_missing_profile_cannot_offer_a_slot_to_all_profiles(self):
        self.bad_profile({})

    def test_invalid_profile_cannot_write_or_log_an_alarm(self):
        self.bad_profile({'id': 'private details'})

    def test_removal_succeeds_even_if_volatile_alarm_cannot_be_unlinked(self):
        self.f.act('release')
        self.fail_cache('write')
        self.s.service.kwargs['alert'] = self.log
        self.s.service.request('remove', dict(id=self.f.key, rev=self.f.eng().row['rev']))
        self.s.worker('remove')
        self.assertNotIn(self.f.key, self.lab.rows)
        self.assertFalse(self.f.store.read(self.f.key))
        self.log.assert_called_once_with(self.f.key, 'alert_cache_failed')

    def test_failed_terminal_job_write_remains_visible(self):
        s = self.s
        s.service.tick()
        job, = s.jobs('watchdog')
        write = self.f.store.write

        def fail(name, value, volatile=False):
            if name == self.key:
                raise OSError('alarm storage')
            if name == 'job-' + job and value['status'] in ('done', 'error'):
                raise OSError('job storage')
            write(name, value, volatile)

        with patch.object(self.f.store, 'write', fail), self.assertRaisesRegex(OSError, 'job storage'):
            s.service.worker(job)
        self.assertEqual(s.service.job(job)['status'], 'running')
        self.probe.assert_called_once()

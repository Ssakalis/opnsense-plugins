"""Only a definitive local process creation failure may release a reservation."""
from contextlib import contextmanager, nullcontext
import copy
import errno
import unittest
from unittest.mock import patch
import uuid

import main
import notifications
import test_engine
import test_schedule


class WorkerLaunch(unittest.TestCase):
    def setUp(self):
        self.s = s = test_schedule.Schedule()
        self.addCleanup(s.doCleanups)
        s.setUp()
        self.f, self.lab = s.f, s.lab
        s.fetched = self.lab.now
        s.service.monotonic = lambda: self.lab.now
        row = self.lab.rows[self.f.key]
        self.args = dict(id=self.f.key, rev=row['rev'])
        self.profile = row['active']
        self.profile.update(schedule=False, watchdog=True, interval=1, refresh_at='23:59',
                            notify_channels=['native', 'ntfy'], notify_summary='off')
        self.sent = self.enterContext(patch.object(notifications, '_external', return_value=['ntfy']))
        self.log = self.enterContext(patch('main.notify'))
        self.probe = self.enterContext(patch.object(self.lab, 'check', wraps=self.lab.check))
        self.failed = []

    @contextmanager
    def reject(self, before=None, count=1):
        # Exercise the production launch boundary. Unaffected child processes
        # wait in the same list as the fixture's intentionally delayed workers.
        service = self.s.service
        remaining = count

        def popen(argv, **kwargs):
            nonlocal remaining
            job = argv[-1]
            if not remaining:
                self.f.jobs.append(job)
                return
            remaining -= 1
            self.failed.append((job, service.job(job)['action']))
            if before:
                before(job)
            raise BlockingIOError(errno.EAGAIN, 'private process details')

        with patch.object(service, 'spawn', main.launch), patch.object(main.subprocess, 'Popen', popen):
            yield

    def assert_failed(self, job):
        service = self.s.service
        self.assertEqual(service.request('job', dict(job=job)),
                         dict(ok=True, status='error', progress=0, error='worker_start_failed'))
        with self.assertRaisesRegex(ValueError, 'job_state'):
            service.worker(job)

    def exercise(self, action, failed):
        s, lab = self.s, self.lab
        if action in ('scheduled', 'recover'):
            self.profile.update(schedule=True, watchdog=False)
        elif action == 'refresh':
            self.profile.update(refresh_at='00:00', watchdog=False)
            s.fetched = 0
        elif action == 'summary':
            self.profile['notify_summary'] = 'daily'
            self.f.eng().watch(dict(status='healthy', reason='ok', next_check=lab.now + 60))
        if action == 'recover':
            s.service.tick()
            lab.crash = 'write'
            with self.assertRaises(test_engine.Crash):
                s.worker('scheduled')
            lab.crash = None
            s.restart()
            s.service.monotonic = lambda: lab.now
            self.assertTrue(self.f.store.read(self.f.eng().journal))
        service, start = s.service, lab.now
        before = lab.actions.copy()
        with self.reject() if failed else nullcontext():
            service.tick(boot=action == 'recover')
        self.assertEqual(lab.actions, before)
        if failed:
            (first, attempted), = self.failed
            self.assertEqual(attempted, action)
            self.assert_failed(first)
            self.sent.assert_not_called()
        else:
            first, = s.jobs(action)
            if action == 'summary':
                s.worker('summary')
        self.assertEqual(service.job(first)['created'], start)
        if action == 'recover':
            self.assertTrue(self.f.store.read(self.f.eng().journal))
        lab.now += 60
        service.tick()
        if action == 'refresh' and failed:
            state = service.refresh_state(test_schedule.TZ)
            self.assertEqual((state['job'], state['status'], state['error'], state['retry_at']),
                             (first, 'failed', 'worker_start_failed', start + 300))
            self.assertFalse(s.fetches or s.jobs('refresh'))
            return
        after = 'watchdog' if action == 'summary' else action
        job, = s.jobs(after)
        if failed or action == 'summary':
            self.assertNotEqual(job, first)
            self.assertEqual(service.job(job)['created'], start + 60)
        else:
            self.assertEqual(job, first)
        s.worker(after)
        self.assertEqual(service.job(job)['status'], 'done')
        self.assertEqual(lab.now, start + 60)
        if after == 'watchdog':
            self.assertEqual(self.f.eng().live['watchdog']['next_check'], lab.now + 60)
            self.probe.assert_called_once()
            self.assertEqual(lab.actions, before)
        elif after == 'scheduled':
            self.assertEqual(len(lab.attempts), 1)
            self.assertEqual(lab.actions, ['write', 'apply'])
            self.assertEqual(self.probe.call_count, 2)
        elif after == 'recover':
            self.assertEqual(lab.actions, ['write', 'write', 'apply'])
            self.assertFalse(self.f.store.read(self.f.eng().journal))
            self.assertEqual(self.probe.call_count, 2)
        else:
            self.assertEqual(s.fetches, [start + 60])
            self.probe.assert_not_called()
        if failed:
            self.assert_failed(first)

    def test_fault_watchdog(self):
        self.exercise('watchdog', True)

    def test_control_watchdog(self):
        self.exercise('watchdog', False)

    def test_fault_summary(self):
        self.exercise('summary', True)

    def test_control_summary(self):
        self.exercise('summary', False)

    def test_fault_scheduled(self):
        self.exercise('scheduled', True)

    def test_control_scheduled(self):
        self.exercise('scheduled', False)

    def test_fault_recover(self):
        self.exercise('recover', True)

    def test_control_recover(self):
        self.exercise('recover', False)

    def test_fault_refresh(self):
        self.exercise('refresh', True)

    def test_control_refresh(self):
        self.exercise('refresh', False)

    def second_profile(self):
        second = copy.deepcopy(self.lab.rows[self.f.key])
        key = str(uuid.uuid4())
        second['id'] = key
        for p in (second['active'], second['draft']):
            p.update(id=key, server=str(uuid.uuid4()), peer=str(uuid.uuid4()), instance=9)
        self.lab.rows[key] = second
        return key

    def test_two_profiles_first_failure_only(self):
        key = self.second_profile()
        with self.reject():
            self.s.service.tick()
        (failed, _), = self.failed
        self.assert_failed(failed)
        queued, = self.s.jobs('watchdog')
        self.assertEqual(self.s.service.job(queued)['args']['id'], key)
        self.lab.now += 60
        self.s.service.tick()
        self.assertEqual(len(self.s.jobs('watchdog')), 2)
        self.assertEqual(self.s.service.job(self.f.jobs[-1])['args']['id'], self.f.key)

    def test_failed_recovery_status_write_does_not_starve_other_profile(self):
        self.profile.update(schedule=True, watchdog=False)
        self.s.service.tick()
        self.lab.crash = 'write'
        with self.assertRaises(test_engine.Crash):
            self.s.worker('scheduled')
        self.lab.crash = None
        self.s.restart()
        self.s.service.monotonic = lambda: self.lab.now
        key = self.second_profile()
        self.lab.rows[key]['active'].update(schedule=False, watchdog=True)
        write = self.f.store.write

        def fail(name, data, volatile=False):
            if name.startswith('job-') and data.get('status') == 'error':
                raise OSError('terminal storage')
            write(name, data, volatile)

        with self.reject(), patch.object(self.f.store, 'write', fail):
            self.s.service.tick()
        self.log.assert_any_call(self.f.key, 'schedule_recheck_failed')
        (job, action), = self.failed
        self.assertEqual((action, self.s.service.job(job)['status']), ('recover', 'queued'))
        self.assertTrue(self.f.store.read(self.f.eng().journal))
        queued, = self.s.jobs('watchdog')
        self.assertEqual(self.s.service.job(queued)['args']['id'], key)
        self.assertEqual(self.lab.actions, ['write'])

    def test_two_failed_starts_then_one_check(self):
        with self.reject(count=2):
            for _ in range(2):
                self.s.service.tick()
                self.lab.now += 60
        self.assertEqual(len(self.failed), 2)
        for job, _ in self.failed:
            self.assert_failed(job)
        self.s.service.tick()
        self.s.worker('watchdog')
        self.probe.assert_called_once()
        self.assertFalse(self.lab.actions)

    def test_manual_double_click_reuses_error_then_permits_retry(self):
        service = self.s.service
        with self.reject():
            job = service.request('check', self.args)['job']
            self.assertEqual(service.request('check', self.args)['job'], job)
            self.assert_failed(job)
        self.lab.now += 4
        retry = service.request('check', self.args)['job']
        self.assertNotEqual(retry, job)
        self.s.worker('check')
        self.probe.assert_called_once()
        self.assert_failed(job)

    def test_helper_install_and_recheck_never_started(self):
        for args in (dict(confirm=True), dict(confirm=True, verify_only=True)):
            with self.reject(), patch('companion.install') as install, patch('companion.recheck') as recheck:
                job = self.s.service.request('installhelper', args)['job']
                self.assert_failed(job)
                install.assert_not_called()
                recheck.assert_not_called()
        self.assertFalse(self.f.jobs)

    def test_terminal_result_from_other_worker_wins(self):
        with self.reject(self.s.service.worker):
            job = self.s.service.request('check', self.args)['job']
        self.assertEqual(self.s.service.job(job)['status'], 'done')
        self.probe.assert_called_once()

    def test_running_worker_keeps_reservation_through_second_600(self):
        service = self.s.service
        start = self.lab.now

        def claim(job):
            info = service.job(job)
            info.update(status='running', progress=5)
            self.f.store.write('job-' + job, info, True)

        with self.reject(claim):
            job = service.request('check', self.args)['job']
        for delay in (1, 60, 599, 600):
            self.lab.now = start + delay
            self.assertEqual(service.job(job)['status'], 'running')
            self.assertEqual(service.request('check', self.args)['job'], job)
            with self.assertRaisesRegex(ValueError, 'busy'):
                service.enqueue('watchdog', self.args)
        self.lab.now += 1
        self.assertEqual(service.job(job)['error'], 'timeout')
        self.assertNotEqual(service.request('check', self.args)['job'], job)

    def test_uncertain_launch_does_not_authorize_another_worker(self):
        service = self.s.service
        with patch.object(service, 'spawn', main.launch), \
                patch.object(main.subprocess, 'Popen', side_effect=TimeoutError), self.assertRaises(TimeoutError):
            service.request('check', self.args)
        job = self.f.store.read('queue-' + self.f.key, True)['id']
        self.lab.now += 600
        self.assertEqual(service.request('check', self.args)['job'], job)
        self.assertFalse(self.f.jobs)
        service.worker(job)
        self.probe.assert_called_once()

    def test_newer_slot_wins(self):
        slot = 'queue-' + self.f.key
        newer = dict(id=str(uuid.uuid4()), signature='a' * 64)

        def replace(job):
            self.f.store.write(slot, newer, True)

        with self.reject(replace):
            old = self.s.service.enqueue('check', self.args)
        self.assertEqual(self.f.store.read(slot, True), newer)
        self.assertEqual(self.s.service.job(old)['status'], 'queued')

    def test_terminal_write_error_visible_before_or_after_replace(self):
        write = self.f.store.write
        for after in (False, True):
            def fail(key, data, volatile=False):
                if key.startswith('job-') and data.get('status') == 'error':
                    if after:
                        write(key, data, volatile)
                    raise OSError('terminal storage')
                write(key, data, volatile)

            with self.reject(), patch.object(self.f.store, 'write', fail), \
                    self.assertRaisesRegex(OSError, 'terminal storage'):
                self.s.service.request('check', self.args)
            job = self.failed[-1][0]
            self.assertEqual(self.s.service.job(job)['status'], 'error' if after else 'queued')
            self.lab.now += 601

    def test_refresh_failure_budget_survives_restart_and_manual_retry(self):
        self.profile.update(watchdog=False, refresh_at='00:00')
        for n, delay in enumerate((300, 900, None), 1):
            with self.reject():
                self.s.service.tick()
            self.s.restart()
            self.s.service.monotonic = lambda: self.lab.now
            state = self.s.service.refresh_state(test_schedule.TZ)
            self.assertEqual(len(state['failures']), n)
            self.assertEqual(state['retry_at'], self.lab.now + delay if delay else None)
            self.lab.now += (delay or 1800) - 1
            self.s.service.tick()
            self.assertFalse(self.f.jobs)
            self.lab.now += 1
        self.s.service.request('refresh', {})
        self.s.worker('refresh')
        self.assertEqual(self.s.fetches, [self.lab.now])

    def test_retry_after_during_rejected_start_remains_a_lower_bound(self):
        until = self.lab.now + 900
        self.lab.retry_after = lambda now: 0

        def limit(job):
            self.lab.retry_after = lambda now: until

        with self.reject(limit):
            job = self.s.service.request('refresh', {})['job']
        self.assert_failed(job)
        self.lab.retry_after = lambda now: 0
        self.lab.now += 300
        self.assertEqual(self.s.service.refresh_state(test_schedule.TZ)['retry_at'], until)
        with self.assertRaisesRegex(ValueError, 'catalog_rate_limit'):
            self.s.service.request('refresh', {})
        self.lab.now = until
        self.s.service.request('refresh', {})
        self.s.worker('refresh')
        self.assertEqual(self.s.fetches, [until])

    def test_unrelated_catalogue_owner_is_never_reconciled(self):
        for marker in (dict(status='queued', job=str(uuid.uuid4())), dict(status='running')):
            def replace(job):
                marker.setdefault('job', job)
                self.f.store.write('refresh', marker)

            with self.reject(replace):
                self.s.service.request('refresh', {})
            self.assertEqual(self.f.store.read('refresh'), marker)
            self.f.store.write('refresh', None)
            self.s.restart()

    def test_catalogue_lease_write_failure_before_or_after_replace_counts_once(self):
        self.profile.update(watchdog=False, refresh_at='00:00')
        write = self.f.store.write
        failures = []
        for after in (False, True):
            def fail(name, value, volatile=False):
                if name == 'refresh' and value.get('status') == 'failed':
                    if after:
                        write(name, value, volatile)
                    raise OSError('catalogue storage')
                write(name, value, volatile)

            with self.reject(), patch.object(self.f.store, 'write', fail):
                self.s.service.tick()
            self.assert_failed(self.failed[-1][0])
            self.log.assert_any_call('catalog', 'refresh_write_failed')
            self.s.service.tick()
            failures.append(self.lab.now)
            state = self.f.store.read('refresh')
            self.assertEqual(state['job'], self.failed[-1][0])
            self.assertEqual(state['error'], 'worker_start_failed')
            self.assertEqual(state['failures'], failures)
            self.lab.now += 300
        self.assertFalse(self.f.jobs or self.s.fetches)

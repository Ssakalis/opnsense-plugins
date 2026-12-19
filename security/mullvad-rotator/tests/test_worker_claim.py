"""Only an acknowledged queue claim may run a job."""
from contextlib import contextmanager
import errno
import os
from pathlib import Path
import unittest
from unittest.mock import patch
import uuid

import test_engine
import test_schedule
import test_worker_launch


class WorkerClaim(unittest.TestCase):
    def setUp(self):
        self.launch = h = test_worker_launch.WorkerLaunch()
        self.addCleanup(h.doCleanups)
        h.setUp()
        self.s, self.lab, self.f = h.s, h.lab, h.f
        self.service = h.s.service
        self.store = self.f.store
        self.slot = 'queue-' + self.f.key

    @contextmanager
    def fault(self, key, *, after=False, change=None, forever=False):
        """Fail at the atomic replacement of one exact record."""
        path = self.store.path(key, key != 'refresh')
        replace = os.replace
        hits = []

        def intercept(source, dest):
            if Path(dest) != path or (hits and not forever):
                return replace(source, dest)
            hits.append(key)
            if after:
                replace(source, dest)
            if change:
                change()
            raise OSError(errno.EIO, 'private storage details')

        with patch.object(os, 'replace', intercept):
            yield
        self.assertTrue(hits)
        if not forever:
            self.assertEqual(len(hits), 1)

    def prepare(self, action):
        self.launch.profile.update(schedule=action in ('scheduled', 'recover'), watchdog=action == 'watchdog',
                                   refresh_at='00:00' if action == 'refresh' else '23:59')
        if action == 'refresh':
            self.s.fetched = 0
        if action == 'recover':
            self.service.tick()
            self.lab.crash = 'write'
            with self.assertRaises(test_engine.Crash):
                self.s.worker('scheduled')
            self.lab.crash = None
            self.s.restart()
            self.store, self.service = self.f.store, self.s.service
            self.service.monotonic = lambda: self.lab.now
            self.assertTrue(self.store.read(self.f.eng().journal))

    def exercise(self, action, point, *, after=False):
        self.prepare(action)
        start = self.lab.now
        before = self.lab.actions.copy()
        if point == 'slot':
            slot = 'queue-catalog' if action == 'refresh' else self.slot
            with self.fault(slot, after=after):
                self.service.tick(boot=action == 'recover')
            if not after:
                self.assertFalse(self.f.jobs)
                if action == 'refresh':
                    first = self.store.read('refresh')['job']
                else:
                    path, = self.store.run.glob('job-*.json')
                    first = path.stem[4:]
        else:
            self.service.tick(boot=action == 'recover')
            first, = self.s.jobs(action)
            if point == 'claim':
                with self.fault('job-' + first, after=after):
                    self.service.worker(first)
            if point == 'pending':
                self.lab.now += 60
                self.service.tick()
                self.assertEqual(self.f.jobs, [first])
                self.assertEqual(self.s.jobs(action), [first])
        if point in ('claim', 'slot') and not after:
            self.assertEqual(self.lab.actions, before)
            self.launch.sent.assert_not_called()
            self.assertFalse(self.s.fetches)
            self.launch.assert_failed(first)
            if action == 'recover':
                self.assertTrue(self.store.read(self.f.eng().journal))
            if action == 'refresh':
                state = self.service.refresh_state(test_schedule.TZ)
                self.assertEqual((state['job'], state['failures'], state['retry_at']), (first, [start], start + 300))
            for elapsed in range(60, 301 if action == 'refresh' else 61, 60):
                self.lab.now = start + elapsed
                self.service.tick()
                if action == 'refresh' and elapsed < 300:
                    self.assertFalse(self.s.jobs('refresh'))
            next_job, = self.s.jobs(action)
            self.assertNotEqual(first, next_job)
            self.assertEqual(self.service.job(next_job)['created'], self.lab.now)
        if point == 'claim' and after:
            self.assertEqual(self.service.job(first)['status'], 'done')
            self.assertEqual(self.f.jobs, [first])
        else:
            self.s.worker(action)
        if action == 'watchdog':
            self.assertEqual(self.f.eng().live['watchdog']['next_check'], self.lab.now + 60)
            self.launch.probe.assert_called_once()
            self.assertEqual(self.lab.actions, before)
        elif action == 'scheduled':
            self.assertEqual(len(self.lab.attempts), 1)
            self.assertEqual(self.lab.actions, ['write', 'apply'])
            self.assertEqual(self.launch.probe.call_count, 2)
        elif action == 'recover':
            self.assertFalse(self.store.read(self.f.eng().journal))
            self.assertEqual(self.lab.actions, ['write', 'write', 'apply'])
            self.assertEqual(self.launch.probe.call_count, 2)
        else:
            self.assertEqual(self.s.fetches, [self.lab.now])
            self.launch.probe.assert_not_called()

    def test_control_pending(self):
        self.exercise('watchdog', 'pending')

    def test_control_watchdog_slot(self):
        self.exercise('watchdog', 'slot')

    def test_control_scheduled_slot(self):
        self.exercise('scheduled', 'slot')

    def test_control_recover_slot(self):
        self.exercise('recover', 'slot')

    def test_control_refresh(self):
        self.exercise('refresh', 'normal')

    def test_fault_watchdog_claim(self):
        self.exercise('watchdog', 'claim')

    def test_fault_scheduled_claim(self):
        self.exercise('scheduled', 'claim')

    def test_fault_recover_claim(self):
        self.exercise('recover', 'claim')

    def test_fault_refresh_claim(self):
        self.exercise('refresh', 'claim')

    def test_fault_refresh_slot(self):
        self.exercise('refresh', 'slot')

    def test_lost_claim_ack_rotation(self):
        self.exercise('scheduled', 'claim', after=True)

    def test_lost_claim_ack_recovery(self):
        self.exercise('recover', 'claim', after=True)

    def test_lost_claim_ack_refresh(self):
        self.exercise('refresh', 'claim', after=True)

    def test_lost_slot_ack_refresh(self):
        self.exercise('refresh', 'slot', after=True)

    def test_manual_double_click_reuses_failed_claim(self):
        job = self.service.request('check', self.launch.args)['job']
        with self.fault('job-' + job):
            self.service.worker(job)
        self.launch.assert_failed(job)
        self.assertEqual(self.service.request('check', self.launch.args)['job'], job)
        self.assertEqual(self.f.jobs, [job])
        self.lab.now += 4
        self.service.request('check', self.launch.args)
        self.s.worker('check')
        self.launch.probe.assert_called_once()

    def test_lost_ack_keeps_running_slot_through_second_600(self):
        job = self.service.request('check', self.launch.args)['job']
        probe = self.launch.probe

        def check(*args, **kwargs):
            self.lab.now += 600
            self.assertEqual(self.service.job(job)['status'], 'running')
            self.assertEqual(self.service.request('check', self.launch.args)['job'], job)
            with self.assertRaisesRegex(ValueError, 'job_state'):
                self.service.worker(job)
            return probe(*args, **kwargs)

        with patch.object(self.lab, 'check', check), self.fault('job-' + job, after=True):
            self.s.worker('check')
        probe.assert_called_once()
        self.assertEqual(self.f.jobs, [job])

    def test_persistent_failure_does_not_run_or_release_uncertain_job(self):
        self.service.tick()
        job, = self.s.jobs('watchdog')
        with self.fault('job-' + job, forever=True), self.assertRaises(OSError):
            self.service.worker(job)
        self.launch.log.assert_any_call(self.f.key, 'worker_start_failed')
        self.assertNotIn('private storage', str(self.launch.log.call_args_list))
        self.assertEqual(self.service.job(job)['status'], 'queued')
        self.lab.now += 600
        self.service.tick()
        self.assertEqual(self.f.jobs, [job])
        self.launch.probe.assert_not_called()
        self.lab.now += 60
        self.service.tick()
        self.s.worker('watchdog')
        self.launch.probe.assert_called_once()

    def test_failed_claim_does_not_starve_a_second_profile(self):
        second = self.launch.second_profile()
        self.service.tick()
        first, other = self.s.jobs('watchdog')
        self.assertEqual(self.service.job(other)['args']['id'], second)
        with self.fault('job-' + first):
            self.service.worker(first)
        self.launch.assert_failed(first)
        self.lab.now += 60
        self.service.tick()
        self.assertEqual(len(self.f.jobs), 3)
        self.assertEqual(self.service.job(other)['status'], 'queued')
        self.assertEqual(self.service.job(self.f.jobs[-1])['args']['id'], self.f.key)
        self.service.worker(self.f.jobs[-1])
        self.launch.probe.assert_called_once()

    def test_newer_slot_before_claim_keeps_its_owner(self):
        self.service.tick()
        job, = self.s.jobs('watchdog')
        owner = dict(self.store.read(self.slot, True), id=str(uuid.uuid4()))
        self.store.write(self.slot, owner, True)
        with self.assertRaisesRegex(ValueError, 'job_state'):
            self.service.worker(job)
        self.assertEqual(self.store.read(self.slot, True), owner)
        self.launch.probe.assert_not_called()

    def test_changed_request_before_claim_is_not_executed(self):
        self.service.tick()
        job, = self.s.jobs('watchdog')
        changed = dict(self.service.job(job), action='check')
        self.store.write('job-' + job, changed, True)
        with self.assertRaisesRegex(ValueError, 'job_state'):
            self.service.worker(job)
        self.assertEqual(self.service.job(job), changed)
        self.launch.probe.assert_not_called()

    def preflight_read(self, *, slot, persistent=False):
        self.service.tick()
        job, = self.s.jobs('watchdog')
        target = self.slot if slot else 'job-' + job
        read = self.store.read
        faults = []

        def unavailable(name, *args):
            if name == target and (not faults or persistent):
                faults.append(name)
                raise OSError(errno.EIO, 'private storage details')
            return read(name, *args)

        with patch.object(self.store, 'read', unavailable):
            if persistent:
                with self.assertRaises(OSError):
                    self.service.worker(job)
            else:
                self.service.worker(job)
        if persistent:
            self.assertEqual(len(faults), 2)
            self.launch.log.assert_any_call('queue', 'worker_start_failed')
            self.assertEqual(self.service.job(job)['status'], 'queued')
            self.launch.probe.assert_not_called()
        else:
            self.assertEqual(faults, [target])
            self.assertEqual(self.service.job(job)['status'], 'done')
            self.launch.probe.assert_called_once()

    def test_transient_job_read_before_claim(self):
        self.preflight_read(slot=False)

    def test_transient_slot_read_before_claim(self):
        self.preflight_read(slot=True)

    def test_persistent_slot_read_before_claim(self):
        self.preflight_read(slot=True, persistent=True)

    def test_newer_slot_during_failed_claim_is_preserved(self):
        self.service.tick()
        job, = self.s.jobs('watchdog')
        newer = dict(self.store.read(self.slot, True), id=str(uuid.uuid4()))
        with self.fault('job-' + job, change=lambda: self.store.write(self.slot, newer, True)), \
                self.assertRaises((OSError, ValueError)):
            self.service.worker(job)
        self.assertEqual(self.store.read(self.slot, True), newer)
        self.assertEqual(self.service.job(job)['status'], 'queued')
        self.launch.probe.assert_not_called()

    def test_newer_state_during_lost_ack_is_preserved(self):
        self.service.tick()
        job, = self.s.jobs('watchdog')
        newer = dict(created=self.lab.now, status='done', progress=100, result={'ok': True})
        key = 'job-' + job
        with self.fault(key, after=True, change=lambda: self.store.write(key, newer, True)), \
                self.assertRaises((OSError, ValueError)):
            self.service.worker(job)
        self.assertEqual(self.service.job(job), newer)
        self.launch.probe.assert_not_called()

    def test_missing_job_after_failed_claim_is_not_recreated(self):
        self.service.tick()
        job, = self.s.jobs('watchdog')
        key = 'job-' + job
        with self.fault(key, change=lambda: self.store.write(key, None, True)), \
                self.assertRaises((OSError, ValueError)):
            self.service.worker(job)
        self.assertFalse(self.store.path(key, True).exists())
        self.launch.probe.assert_not_called()

    def test_failed_claim_and_failed_verification_preserve_reservation(self):
        self.service.tick()
        job, = self.s.jobs('watchdog')
        key = 'job-' + job
        read = self.store.read

        def unavailable(name, *args):
            if name == key:
                raise PermissionError
            return read(name, *args)

        def fail_read():
            self.enterContext(patch.object(self.store, 'read', unavailable))

        with self.fault(key, change=fail_read), self.assertRaises(PermissionError):
            self.service.worker(job)
        self.assertEqual(read(key, True)['status'], 'queued')
        self.launch.probe.assert_not_called()

    def test_refresh_job_not_published(self):
        self.catalogue_record('job', after=False)

    def test_refresh_job_published_before_lost_ack(self):
        self.catalogue_record('job', after=True)

    def test_refresh_lease_published_before_lost_ack(self):
        self.catalogue_record('refresh', after=True)

    def catalogue_record(self, point, after):
        self.prepare('refresh')
        job = str(uuid.uuid4())
        key = 'job-' + job if point == 'job' else 'refresh'
        start = self.lab.now
        with patch.object(uuid, 'uuid4', return_value=job), self.fault(key, after=after):
            self.service.tick()
        self.assertFalse(self.s.fetches or self.f.jobs)
        self.assertFalse(self.store.read('queue-catalog', True))
        state = self.service.refresh_state(test_schedule.TZ)
        self.assertEqual((state['job'], state['status'], state['failures'], state['retry_at']),
                         (job, 'failed', [start], start + 300))
        self.assertEqual(state['error'], 'worker_start_failed')
        for _ in range(4):
            self.lab.now += 60
            self.service.tick()
            self.assertFalse(self.f.jobs)
        self.lab.now += 60
        self.service.tick()
        self.s.worker('refresh')
        self.assertEqual(self.s.fetches, [start + 300])

    def test_refresh_claim_keeps_retry_after_and_daily_budget(self):
        self.prepare('refresh')
        start = self.lab.now
        until = start + 1200
        self.service.tick()
        job, = self.s.jobs('refresh')

        def limit():
            self.lab.retry_after = lambda now: until

        with self.fault('job-' + job, change=limit):
            self.service.worker(job)
        self.lab.retry_after = lambda now: 0
        self.lab.now += 300
        self.service.tick()
        self.assertFalse(self.s.jobs('refresh'))
        with self.assertRaisesRegex(ValueError, 'catalog_rate_limit'):
            self.service.request('refresh', {})
        self.lab.now = until
        for failures in ([start, until], [start, until, until + 900]):
            with self.fault('queue-catalog', forever=True):
                self.service.tick()
            state = self.service.refresh_state(test_schedule.TZ)
            self.assertEqual(state['failures'], failures)
            self.lab.now += 900
        self.assertTrue(state['exhausted'])
        self.service.tick()
        self.assertFalse(self.s.jobs('refresh') or self.s.fetches)

    def test_lost_terminal_ack_does_not_repeat_rotation(self):
        self.prepare('scheduled')
        self.service.tick()
        job, = self.s.jobs('scheduled')
        write = self.store.write

        def lost(key, value, *args):
            write(key, value, *args)
            if key == 'job-' + job and value['status'] == 'done':
                raise OSError(errno.EIO, 'response lost')

        with patch.object(self.store, 'write', lost), self.assertRaises(OSError):
            self.service.worker(job)
        self.assertEqual(self.service.job(job)['status'], 'done')
        self.lab.now += 60
        self.service.tick()
        self.assertEqual(self.f.jobs, [job])
        self.assertEqual(self.lab.actions, ['write', 'apply'])
        self.assertEqual(len(self.lab.attempts), 1)

"""Offline cron and worker ordering when a notice cannot be recorded."""
import copy
import unittest
from unittest.mock import patch
import uuid

import notifications
import test_notifications
import test_schedule


class NoticeScheduler(unittest.TestCase):
    def setUp(self):
        self.s = s = test_schedule.Schedule()
        self.addCleanup(s.doCleanups)
        s.setUp()
        self.f, self.lab = s.f, s.lab
        self.row = self.lab.rows[self.f.key]
        self.profile = self.row['active']
        self.profile.update(notify_channels=['native', 'ntfy'])
        self.receipt = 'notified-' + self.f.key
        self.sent = self.enterContext(patch.object(notifications, '_external', return_value=['ntfy']))

    def exhaust_catalogue(self):
        s = self.s
        s.failure = 'catalog_network'
        for delay in (300, 900, 0):
            s.service.tick()
            s.worker('refresh', s.failure)
            self.lab.now += delay
        self.assertTrue(s.service.index()['catalog']['exhausted'])
        self.assertEqual(len(s.jobs('catalog_warning')), 1)

    def digest(self):
        self.s.fetched = self.lab.now
        self.profile.update(schedule=False, notify_summary='daily', refresh_at='23:59')

    def unavailable(self, operation):
        store = self.f.store
        original = getattr(store, operation)

        def faulty(name, *args, **kwargs):
            if name == self.receipt:
                raise PermissionError
            return original(name, *args, **kwargs)

        return patch.object(store, operation, faulty)

    def check_worker(self):
        s = self.s
        self.assertFalse(s.jobs('scheduled') or s.jobs('summary') or s.jobs('catalog_warning'))
        self.assertEqual(len(s.jobs('watchdog')), 1)
        with patch.object(self.lab, 'check', wraps=self.lab.check) as probe:
            job = s.worker('watchdog')
        probe.assert_called_once()
        self.assertEqual(s.service.job(job)['result']['time'], self.lab.now)
        watch = self.f.eng().live['watchdog']
        self.assertEqual(watch['next_check'], self.lab.now + self.profile['interval'] * 60)
        self.assertFalse(self.lab.actions or self.lab.attempts)
        return watch

    def run_notice(self, action, fault=None):
        s = self.s
        if action == 'catalog_warning':
            self.exhaust_catalogue()
        else:
            self.digest()
            s.service.tick()
        self.profile.update(watchdog=True)
        if fault == 'corrupt':
            self.f.store.path(self.receipt, False).write_text('{')
        elif fault:
            self.enterContext(self.unavailable(fault))
        s.worker(action)
        self.lab.now += 60
        s.service.tick()
        self.assertEqual(self.check_worker()['status'], 'healthy')
        self.assertEqual(self.sent.call_count, int(not fault))
        if fault == 'corrupt':
            self.assertEqual(self.f.store.path(self.receipt, False).read_text(), '{')

    def test_catalogue_sent_once_then_health(self):
        self.run_notice('catalog_warning')
        collect = test_notifications.native_collector(self, self.f.eng())
        self.assertEqual(collect()['mullvadrotator']['statusCode'], 0)

    def test_catalogue_unreadable(self):
        self.run_notice('catalog_warning', 'read')

    def test_catalogue_corrupt(self):
        self.run_notice('catalog_warning', 'corrupt')

    def test_catalogue_unwritable(self):
        self.run_notice('catalog_warning', 'write')

    def test_digest_sent_once_then_health(self):
        self.run_notice('summary')

    def test_digest_unwritable(self):
        self.run_notice('summary', 'write')

    def test_incomplete_catalogue_receipt_is_not_a_new_incident(self):
        self.exhaust_catalogue()
        incomplete = dict(catalog={'reason': 'catalog_network'})
        self.f.store.write(self.receipt, incomplete)
        self.s.worker('catalog_warning')
        self.lab.now += 60
        self.s.service.tick()
        self.assertFalse(self.s.jobs('catalog_warning'))
        self.assertEqual(self.f.store.read(self.receipt), incomplete)
        self.sent.assert_not_called()

    def test_invalid_digest_receipt_is_not_zero(self):
        self.digest()
        self.f.store.write(self.receipt, dict(summary=True))
        self.s.service.tick()
        self.assertFalse(self.s.jobs('summary'))
        self.assertIs(self.f.store.read(self.receipt)['summary'], True)

    def test_digest_survives_unknown_refresh_lease(self):
        self.digest()
        self.profile.update(watchdog=True, interval=1)
        self.f.store.path('refresh', False).write_text('{')
        self.s.service.tick()
        self.check_worker()
        self.s.worker('summary')
        self.sent.assert_called_once()
        self.assertFalse(self.s.jobs('refresh') or self.s.jobs('scheduled'))
        self.assertEqual(self.f.store.path('refresh', False).read_text(), '{')

    def test_digest_finishing_after_last_minute_refresh_preserves_catalogue_notice(self):
        s = self.s
        s.failure = 'catalog_network'
        s.late(notify_summary='daily')
        s.worker('refresh', s.failure)
        s.worker('summary')
        s.worker('catalog_warning')
        self.assertEqual([call.args[1]['event'] for call in self.sent.call_args_list], ['summary', 'problem'])
        self.assertFalse(s.jobs('catalog_warning') or s.jobs('summary') or self.lab.actions)

    def test_blocked_digest_worker_rechecks_pending_setup(self):
        self.digest()
        self.s.service.tick()
        eng = self.f.eng()
        eng.state['quantum_pending'] = True
        eng.persist()
        self.s.worker('summary')
        self.sent.assert_not_called()

    def test_lost_receipt_confirmation_cannot_replay_after_restart(self):
        self.digest()
        self.s.service.tick()
        write = self.f.store.write

        def lost(name, data, volatile=False):
            write(name, data, volatile)
            if name == self.receipt:
                raise OSError

        with patch.object(self.f.store, 'write', lost):
            self.s.worker('summary')
        self.s.restart()
        self.profile.update(watchdog=True, interval=1)
        self.s.service.tick()
        self.check_worker()
        self.assertIn('summary', self.f.store.read(self.receipt))
        self.assertFalse(self.s.jobs('summary'))
        self.sent.assert_not_called()

    def test_restored_catalogue_cancels_pending_notice_and_allows_only_the_due_rotation(self):
        self.exhaust_catalogue()
        with self.unavailable('write'):
            self.s.worker('catalog_warning')
        self.s.restart()
        self.profile.update(watchdog=True, interval=1)
        self.s.service.tick()
        self.check_worker()
        self.s.fetched = self.lab.now
        self.s.worker('catalog_warning')
        self.sent.assert_not_called()
        self.assertEqual(len(self.s.jobs('scheduled')), 1)
        self.assertFalse(self.s.jobs('watchdog') or self.lab.actions)

    def test_slow_catalogue_worker_cannot_requeue_itself(self):
        self.exhaust_catalogue()
        self.lab.now += 5  # the duplicate-click window has already closed
        with self.unavailable('write'):
            self.s.worker('catalog_warning')
            self.assertFalse(self.s.jobs('catalog_warning'))
        self.s.service.tick()
        self.s.worker('catalog_warning')
        self.sent.assert_called_once()

    def test_minute_interval_reboot_and_next_day_after_persistent_write_failure(self):
        s = self.s
        self.lab.now = test_schedule.epoch('2026-07-01T08:00')
        self.digest()
        self.profile.update(watchdog=True, interval=1)
        for _ in range(2):
            with self.unavailable('write'):
                for _ in range(3):
                    s.service.tick()
                    self.check_worker()
                    s.worker('summary')
                    self.assertFalse(s.jobs('summary') or s.jobs('watchdog'))
                    self.lab.now += 60
                self.sent.assert_not_called()
            s.restart()
            s.service.tick(boot=True)
            self.assertFalse(self.f.jobs)
        self.lab.now += 86400
        s.service.tick()
        self.check_worker()
        s.worker('summary')
        self.sent.assert_called_once()
        self.assertEqual(self.sent.call_args.args[1]['end'], test_schedule.epoch('2026-07-02T08:00'))
        s.restart()
        s.service.tick()
        self.check_worker()
        self.assertFalse(s.jobs('summary'))
        self.sent.assert_called_once()

    def test_failed_external_attempt_is_not_replayed(self):
        self.digest()
        self.profile.update(watchdog=True, interval=1)
        self.sent.side_effect = TimeoutError
        self.s.service.tick()
        self.check_worker()
        self.s.worker('summary')
        self.s.restart()
        self.lab.now += 60
        self.s.service.tick()
        self.check_worker()
        self.assertFalse(self.s.jobs('summary'))
        self.assertEqual(notifications.status(self.f.eng())['failed'], ['ntfy'])
        self.sent.assert_called_once()

    def test_persistent_rate_limit_grace_and_concurrent_due_notices(self):
        s = self.s
        self.profile.update(watchdog=True, interval=1, threshold=1, notify_summary='daily')
        deadline = self.lab.now + 86400
        self.f.store.write('refresh', dict(backoff=deadline))
        eng = self.f.eng()
        eng.state.update(changed=self.lab.now)
        eng.persist()
        self.lab.fail = ['tunnel_unresponsive']
        s.service.tick()
        self.assertEqual(self.check_worker()['reason'], 'grace')
        self.assertFalse(self.f.eng().state.get('backoff', {}).get('repairs'))
        s.worker('catalog_warning')
        s.worker('summary')
        self.assertEqual([call.args[1]['event'] for call in self.sent.call_args_list], ['problem', 'summary'])
        self.assertEqual(s.service.index()['catalog']['manual_after'], deadline)
        self.assertFalse(s.jobs('refresh') or s.jobs('scheduled') or self.lab.actions)

    def test_unavailable_catalogue_receipt_is_local_to_one_profile(self):
        self.exhaust_catalogue()
        self.profile.update(watchdog=True)
        s = self.s
        with self.unavailable('read'):
            s.worker('catalog_warning')
            other, peer = str(uuid.uuid4()), str(uuid.uuid4())
            second = copy.deepcopy(self.row)
            second['id'] = other
            server = str(uuid.uuid4())
            for policy in (second['active'], second['draft']):
                policy.update(id=other, server=server, peer=peer, instance=9, schedule=False,
                              watchdog=True, notify_summary='daily', notify_channels=['native', 'ntfy'])
            self.lab.rows[other] = second
            self.f.store.write(other, dict(managed=self.lab.values))

            def native(op, **args):
                result = self.lab.native(op, **args)
                if op == 'check' and args['profile']['id'] == other:
                    result['clients'][0]['uuid'] = peer
                return result

            s.service.native = native
            self.lab.now += 60
            s.service.tick()
            jobs = s.jobs('watchdog')
            self.assertCountEqual([s.service.job(j)['args']['id'] for j in jobs], [self.f.key, other])
            for job in jobs:
                s.service.worker(job)
                self.assertEqual(s.service.job(job)['result']['status'], 'healthy')
            s.worker('summary')
            self.sent.assert_called_once()
            self.assertEqual(self.sent.call_args.args[1]['profile'], other[:8])
            self.assertFalse(s.jobs('catalog_warning') or self.lab.actions)

    def test_paused_locked_and_pending_profiles_do_not_run_early(self):
        s = self.s
        self.digest()
        self.profile.update(watchdog=True)
        with self.f.store.lock(self.f.key):
            s.service.tick()
        self.row['paused'] = True
        s.service.tick()
        self.row['paused'] = False
        self.f.store.write('guard-' + self.f.key, {'phase': 'uncertain'})
        s.service.tick()
        self.assertFalse(self.f.jobs)
        self.f.store.write('guard-' + self.f.key, None)
        s.service.tick()
        s.service.tick()
        self.check_worker()
        self.lab.now += 60
        s.service.tick()
        self.assertFalse(s.jobs('watchdog'))
        self.row['rev'] = uuid.uuid4().hex
        s.worker('summary', 'revision_changed')
        self.sent.assert_not_called()
        s.service.tick()
        s.worker('summary')
        self.sent.assert_called_once()
        self.f.store.write('journal-' + self.f.key, {'phase': 'prepared'})
        self.lab.now += 300
        s.service.tick()
        self.assertEqual(len(s.jobs('recover')), 1)
        self.assertFalse(s.jobs('watchdog') or s.jobs('summary'))

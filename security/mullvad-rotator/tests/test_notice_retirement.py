"""Profile retirement and alert opt-out with real, isolated Store instances."""
import copy
from pathlib import Path
import time
import unittest
from unittest.mock import patch
import uuid

import notifications as n
import test_engine as tx
import test_notifications


class NoticeRetirement(unittest.TestCase):
    def setUp(self):
        self.f = f = tx.Transaction()
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.lab.now = int(time.time())
        f.edit(schedule=False, watchdog=False, notify_channels=['native', 'ntfy'])
        f.activate()
        self.eng = f.eng()
        self.bell, self.catalog = n._bell(self.eng), n._catalog_bell(self.eng)
        self.key = n._key(self.eng)
        self.sent = self.enterContext(patch.object(n, '_external', return_value=['ntfy']))

    def act(self, action):
        with self.f.store.lock(self.f.key):
            eng = self.f.eng()
            return self.f.service.run_profile(eng, action, dict(rev=eng.row['rev']))

    def tick(self, elapsed=60):
        self.f.lab.now += elapsed
        self.f.service.tick()

    def check_due_watchdog(self, active, fault):
        f = self.f
        f.lab.rows[f.key]['active']['watchdog'] = True
        if active:
            n.dispatch(self.eng, 'watchdog', 'timeout')
        stat, path, errors = Path.stat, f.store.path(self.bell, True), []

        def lookup(file, *args, **kwargs):
            if file == path and fault and not errors:
                errors.append(file)
                raise PermissionError
            return stat(file, *args, **kwargs)

        with patch.object(f.service, 'enqueue', wraps=f.service.enqueue) as calls, patch.object(Path, 'stat', lookup):
            self.tick()
        self.assertEqual(errors, [path] if fault else [])
        self.assertEqual([call.args[0] for call in calls.call_args_list], ['refresh', 'watchdog'])
        self.assertEqual(self.sent.call_count, int(active))
        self.assertEqual(bool(f.store.read(self.bell, True)), active)

    def test_due_watchdog_with_no_bell(self):
        self.check_due_watchdog(False, False)

    def test_due_watchdog_with_active_bell(self):
        self.check_due_watchdog(True, False)

    def test_due_watchdog_with_missing_bell_lookup_error(self):
        self.check_due_watchdog(False, True)

    def test_due_watchdog_with_active_bell_lookup_error(self):
        self.check_due_watchdog(True, True)

    def block(self, *files):
        write = self.f.store.write
        self.attempted = []

        def fault(name, data, volatile=False):
            if name in files and data is None:
                self.attempted.append(name)
                raise PermissionError
            write(name, data, volatile)

        return patch.object(self.f.store, 'write', fault)

    def verify_retirement(self, mode, fault):
        collect = test_notifications.native_collector(self, self.eng)
        f = self.f
        if mode == 'catalog':
            f.lab.stale = True
            n.dispatch(self.eng, 'catalog_warning', 'catalog_network')
            target = self.catalog
        else:
            n.dispatch(self.eng, 'watchdog', 'timeout')
            target = self.bell
        self.assertEqual(collect()['mullvadrotator']['statusCode'], 0)
        changes = {'off': dict(notify_channels=[]), 'external': dict(notify_channels=['ntfy']),
                   'catalog': dict(notify_channels=[]), 'events': dict(notify_events=['recovery'])}
        if mode in changes:
            f.edit(**changes[mode])
        with self.block(*([target] if fault else [])):
            result = self.act('activate' if mode in changes else mode)
        self.assertEqual(self.attempted, [target] if fault else [])
        if mode in changes:
            self.assertEqual(result['decision'], 'notifications_applied')
            for name, value in changes[mode].items():
                self.assertEqual(f.eng().row['active'][name], value)
        if mode in ('release', 'baseline'):
            self.assertIsNone(f.eng().row['active'])
        if fault:
            self.assertEqual(collect()['mullvadrotator']['statusCode'], 0)
        else:
            self.assertFalse(collect())
        actions = f.lab.actions.copy()
        for elapsed in (60, 60, 60, 86401):
            self.tick(elapsed)
            self.assertFalse(collect())
            self.assertFalse(f.store.path(target, True).exists())
            self.sent.assert_called_once()
            self.assertEqual(f.lab.actions, actions)
        marker = f.store.read(self.key)
        if mode in ('external', 'events'):
            self.assertEqual(marker['problem'], 'timeout')
            self.assertEqual(marker['last']['delivered'], ['native', 'ntfy'])
            n.dispatch(f.eng(), 'watchdog', 'timeout')
            self.sent.assert_called_once()
        else:
            self.assertFalse(marker)

    def test_disable_channels(self):
        self.verify_retirement('off', False)

    def test_disable_channels_retries_unlink(self):
        self.verify_retirement('off', True)

    def test_disable_catalog(self):
        self.verify_retirement('catalog', False)

    def test_disable_catalog_retries_unlink(self):
        self.verify_retirement('catalog', True)

    def test_keep_only_external(self):
        self.verify_retirement('external', False)

    def test_keep_only_external_retries_unlink(self):
        self.verify_retirement('external', True)

    def test_deselect_problems(self):
        self.verify_retirement('events', False)

    def test_deselect_problems_retries_unlink(self):
        self.verify_retirement('events', True)

    def test_clear_history(self):
        self.verify_retirement('clear', False)

    def test_clear_history_retries_unlink(self):
        self.verify_retirement('clear', True)

    def test_return_to_baseline(self):
        self.verify_retirement('baseline', False)

    def test_return_to_baseline_retries_unlink(self):
        self.verify_retirement('baseline', True)

    def test_release(self):
        self.verify_retirement('release', False)

    def test_release_retries_unlink(self):
        self.verify_retirement('release', True)

    def test_active_history_reset_survives_exit_before_any_notification_step(self):
        n.dispatch(self.eng, 'watchdog', 'timeout')
        f = self.f
        with patch.object(n, 'dispatch', side_effect=tx.Crash), self.assertRaises(tx.Crash):
            self.act('clear')
        self.assertFalse(f.store.read(f.key)['history'])
        self.assertTrue(f.store.read(self.bell, True))
        self.tick()
        self.assertFalse(f.store.read(self.bell, True))
        self.assertFalse(f.store.read(self.key))
        self.sent.assert_called_once()

    def test_durable_opt_out_survives_worker_exit_after_model_put(self):
        n.dispatch(self.eng, 'watchdog', 'timeout')
        self.f.edit(notify_channels=['ntfy'])
        self.f.lab.crash = 'put'
        with patch.object(n, 'dispatch', side_effect=tx.Crash), self.assertRaises(tx.Crash):
            self.act('activate')
        self.f.lab.crash = None
        self.assertEqual(self.f.eng().p['notify_channels'], ['ntfy'])
        self.assertTrue(self.f.store.read(self.bell, True))
        self.tick()
        self.assertFalse(self.f.store.read(self.bell, True))
        self.assertEqual(self.f.store.read(self.key)['problem'], 'timeout')
        self.sent.assert_called_once()

    def test_two_bells_are_independent_across_failures_and_boot(self):
        f = self.f
        f.lab.stale = True
        n.dispatch(self.eng, 'watchdog', 'timeout')
        n.dispatch(self.eng, 'catalog_warning', 'catalog_network')
        f.edit(notify_channels=[])
        with self.block(self.bell):
            self.act('activate')
            self.assertTrue(f.store.read(self.bell, True))
            self.assertFalse(f.store.read(self.catalog, True))
            self.tick()
        with self.block(self.catalog):
            self.tick()
        self.assertFalse(f.store.read(self.bell, True))
        f.restart()
        with patch.object(f.store, 'write', wraps=f.store.write) as writes:
            f.service.tick(boot=True)
            self.tick()
            self.assertFalse([c for c in writes.call_args_list if c.args[0] in (self.key, self.bell, self.catalog)])
        self.assertEqual(self.sent.call_count, 2)

    def test_clear_ack_loss_and_new_warning_in_same_second(self):
        f = self.f
        n.dispatch(self.eng, 'watchdog', 'timeout')
        write = f.store.write
        lost = []

        def no_ack(name, data, volatile=False):
            if name == f.key and not f.store.path(self.bell, True).exists():
                lost.append(name)
                raise PermissionError
            write(name, data, volatile)

        with patch.object(f.store, 'write', no_ack):
            self.act('clear')
            self.assertFalse(f.store.read(self.bell, True))
            n.dispatch(f.eng(), 'watchdog', 'timeout')
            newer = f.store.read(self.bell, True)
        self.assertTrue(lost)
        self.assertEqual(newer['time'], f.lab.now)
        self.tick()
        self.assertEqual(f.store.read(self.bell, True), newer)
        self.assertEqual(f.store.read(self.key)['problem'], 'timeout')
        self.assertEqual(self.sent.call_count, 2)

    def test_same_second_reenable_with_stale_scheduler_snapshot(self):
        f = self.f
        n.dispatch(self.eng, 'watchdog', 'timeout')
        f.edit(notify_channels=[])
        with self.block(self.bell):
            self.act('activate')
        disabled = f.service.rows()
        f.edit(notify_channels=['native', 'ntfy'])
        self.act('activate')
        n.dispatch(f.eng(), 'watchdog', 'wan_down')
        current = f.store.read(self.bell, True)
        self.assertEqual((current['reason'], current['time']), ('wan_down', f.lab.now))
        rows = f.service.rows
        with patch.object(f.service, 'rows', side_effect=[disabled, rows()]):
            self.tick()
        self.tick()
        self.assertEqual(f.store.read(self.bell, True), current)
        self.assertEqual(self.sent.call_count, 2)

    def test_scheduler_snapshot_before_opt_out_must_not_rebuild_either_bell(self):
        f = self.f
        f.lab.stale = True
        n.dispatch(self.eng, 'watchdog', 'timeout')
        n.dispatch(self.eng, 'catalog_warning', 'catalog_network')
        enabled = f.service.rows()
        f.edit(notify_channels=['ntfy'])
        self.act('activate')
        self.assertFalse(f.store.read(self.bell, True))
        self.assertFalse(f.store.read(self.catalog, True))
        with patch.object(f.service, 'rows', side_effect=[enabled, f.service.rows()]):
            self.tick()
        self.assertFalse(f.store.read(self.bell, True))
        self.assertFalse(f.store.read(self.catalog, True))
        self.assertEqual(f.store.read(self.key)['problem'], 'timeout')
        self.assertEqual(f.store.read(self.key)['catalog']['reason'], 'catalog_network')
        self.assertEqual(self.sent.call_count, 2)

    def test_paused_cleanup_is_confined_to_its_own_profile(self):
        f = self.f
        n.dispatch(self.eng, 'watchdog', 'timeout')
        second = str(uuid.uuid4())
        row = copy.deepcopy(self.eng.row)
        server, peer = str(uuid.uuid4()), str(uuid.uuid4())
        row['id'] = second
        for profile in (row['draft'], row['active']):
            profile.update(id=second, server=server, peer=peer, source_alias='OTHER')
        f.lab.rows[second] = row
        other = f.service.engine(row)
        n.dispatch(other, 'watchdog', 'wan_down')
        visible = f.store.read(n._bell(other), True)
        f.edit(notify_channels=['ntfy'])
        with self.block(self.bell):
            self.act('activate')
            self.act('pause')
        with f.store.lock(f.key):
            self.tick()
            self.assertTrue(f.store.read(self.bell, True))
        self.tick()
        self.assertFalse(f.store.read(self.bell, True))
        self.assertEqual(f.store.read(n._bell(other), True), visible)
        self.assertEqual(self.sent.call_count, 2)

    def test_removal_worker_exit_after_model_deletion(self):
        f = self.f
        n.dispatch(self.eng, 'watchdog', 'timeout')
        with self.block(self.bell):
            self.act('release')
            f.lab.crash = 'remove'
            with patch.object(n, 'dispatch', side_effect=tx.Crash), self.assertRaises(tx.Crash):
                self.act('remove')
        self.assertFalse(f.service.rows())
        with patch.object(f.service, 'rows', side_effect=ValueError('invalid_model')):
            with self.assertRaisesRegex(ValueError, 'invalid_model'):
                self.tick()
        self.assertTrue(f.store.read(self.bell, True))
        with f.store.lock(f.key):
            self.tick()
            self.assertTrue(f.store.read(self.bell, True))
        self.tick()
        self.assertFalse(f.store.read(self.bell, True))
        self.sent.assert_called_once()

    def test_remove_after_failed_release_cleanup_no_remaining_profiles(self):
        f = self.f
        n.dispatch(self.eng, 'watchdog', 'timeout')
        orphan = 'bell-' + str(uuid.uuid4())
        f.store.write(orphan, f.store.read(self.bell, True), True)
        with self.block(self.bell):
            self.act('release')
            self.act('remove')
        self.assertFalse(f.service.rows())
        self.tick()
        self.assertFalse(f.store.read(self.bell, True))
        self.assertTrue(f.store.read(orphan, True))
        self.sent.assert_called_once()

    def test_disabled_problems_still_allow_new_test_notices(self):
        f = self.f
        f.edit(notify_events=['recovery'])
        self.act('activate')
        self.act('notifytest')
        notice = f.store.read(self.bell, True)
        self.assertEqual(notice['event'], 'test')
        self.tick()
        self.assertEqual(f.store.read(self.bell, True), notice)
        self.sent.assert_called_once()

    def test_quick_reactivation_does_not_revive_disabled_alerts(self):
        f = self.f
        n.dispatch(self.eng, 'watchdog', 'timeout')
        f.edit(notify_channels=[])
        with self.block(self.bell, self.key):
            self.act('activate')
            f.edit(notify_channels=['native', 'ntfy'])
            self.act('activate')
        self.tick()
        self.assertFalse(f.store.read(self.bell, True))
        self.assertFalse(f.store.read(self.key))
        self.sent.assert_called_once()

    def test_clear_while_notified_cannot_be_removed_does_not_rebuild(self):
        f = self.f
        n.dispatch(self.eng, 'watchdog', 'timeout')
        with self.block(self.key):
            self.act('clear')
            self.tick()
            self.assertTrue(f.store.read(self.key))
            self.assertFalse(n.status(f.eng()))
            self.assertFalse(f.store.read(self.bell, True))
        self.tick()
        self.assertFalse(f.store.read(self.key))
        self.assertFalse(f.store.read(self.bell, True))
        self.sent.assert_called_once()

    def test_incomplete_model_recheck_cannot_authorize_opt_out(self):
        f = self.f
        n.dispatch(self.eng, 'watchdog', 'timeout')
        stale = f.service.rows()
        stale[f.key]['active']['notify_channels'] = []
        with patch.object(f.service, 'rows', side_effect=[stale, PermissionError()]):
            self.tick()
        self.assertEqual(f.store.read(self.bell, True)['reason'], 'timeout')
        self.assertEqual(f.store.read(self.key)['problem'], 'timeout')
        self.sent.assert_called_once()

    def test_inaccessible_old_record_cannot_suppress_new_catalog_or_summary(self):
        f = self.f
        f.lab.now = 1782583200
        f.edit(notify_summary='daily')
        self.act('activate')
        n.dispatch(f.eng(), 'catalog_warning', 'catalog_network')
        n.dispatch(f.eng(), 'summary')
        day = f.store.read(self.key)['catalog']['day']
        self.assertFalse(n.catalog_due(f.eng(), day))
        self.assertFalse(n.due(f.eng(), 'UTC'))
        with self.block(self.key):
            self.act('clear')
            self.assertTrue(n.catalog_due(f.eng(), day))
            self.assertTrue(n.due(f.eng(), 'UTC'))
        self.assertEqual(self.sent.call_count, 2)

    def test_alternating_failures_leave_only_the_unfinished_bell(self):
        f = self.f
        f.lab.stale = True
        n.dispatch(self.eng, 'watchdog', 'timeout')
        n.dispatch(self.eng, 'catalog_warning', 'catalog_network')
        with self.block(self.bell, self.catalog):
            self.act('clear')
            self.assertCountEqual(self.attempted, [self.bell, self.catalog])
        with self.block(self.catalog):
            self.tick()
            self.assertFalse(f.store.read(self.bell, True))
            self.assertTrue(f.store.read(self.catalog, True))
        with self.block(self.bell):
            self.tick()
            self.assertFalse(self.attempted)
            self.assertFalse(f.store.read(self.catalog, True))
        self.assertEqual(self.sent.call_count, 2)

    def test_pending_history_reset_does_not_hide_an_intervening_test(self):
        f = self.f
        n.dispatch(self.eng, 'watchdog', 'timeout')
        with self.block(self.bell):
            self.act('clear')
            self.act('notifytest')
        self.tick()
        self.assertEqual(f.store.read(self.bell, True)['event'], 'test')
        self.assertEqual(f.store.read(self.key)['last']['event'], 'test')
        self.assertEqual(self.sent.call_count, 2)

    def test_failed_history_commit_keeps_incident_intact(self):
        f = self.f
        n.dispatch(self.eng, 'watchdog', 'timeout')
        write = f.store.write

        def fail(name, data, volatile=False):
            if name == f.key and not volatile:
                raise PermissionError
            write(name, data, volatile)

        with patch.object(f.store, 'write', fail), self.assertRaises(PermissionError):
            self.act('clear')
        self.tick()
        self.assertEqual(f.store.read(self.bell, True)['reason'], 'timeout')
        self.assertEqual(f.store.read(self.key)['problem'], 'timeout')
        self.sent.assert_called_once()

    def test_metadata_failure_when_preparing_history_reset(self):
        f = self.f
        f.lab.stale = True
        n.dispatch(self.eng, 'watchdog', 'timeout')
        n.dispatch(self.eng, 'catalog_warning', 'catalog_network')
        paths = {f.store.path(self.key, False), f.store.path(self.bell, True), f.store.path(self.catalog, True)}
        original = Path.lstat

        def once(path):
            if path in paths:
                paths.remove(path)
                raise PermissionError
            return original(path)

        with patch.object(Path, 'lstat', once), self.block(self.bell, self.catalog):
            self.act('clear')
        self.assertFalse(paths)
        self.tick()
        self.assertFalse(f.store.read(self.key))
        self.assertFalse(f.store.read(self.bell, True))
        self.assertFalse(f.store.read(self.catalog, True))
        self.assertEqual(self.sent.call_count, 2)

"""Identity failures during history reset and successive confirmed filter changes."""
from contextlib import contextmanager, nullcontext
import copy
import os
from pathlib import Path
import unittest
from unittest.mock import patch
import uuid

from guardops import checksum
import notifications as n
from storage import Store
import test_notice_chain
import test_notice_retirement
import test_notifications


class HistoryReset(unittest.TestCase):
    def setUp(self):
        self.ctx = ctx = test_notice_retirement.NoticeRetirement()
        ctx.setUp()
        self.addCleanup(ctx.doCleanups)
        self.collect = test_notifications.native_collector(self, ctx.eng)
        self.f = f = ctx.f
        f.lab.stale = True
        n.dispatch(ctx.eng, 'watchdog', 'timeout')
        n.dispatch(ctx.eng, 'catalog_warning', 'catalog_network')
        receipt = dict(id=f.key, restore='a' * 32, time=f.lab.now, closed=f.lab.now)
        f.store.write(n._closed_guard(ctx.eng), dict(payload=receipt, digest=checksum(receipt)))
        self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)

    @contextmanager
    def inaccessible(self, name, permanent=False):
        path = self.f.store.path(name, name.startswith(('bell-', 'rebuilt-guard-')))
        lstat, open_file = Path.lstat, os.open
        failed = []

        def stat(target):
            if target == path and (permanent or not failed):
                failed.append('stat')
                raise PermissionError
            return lstat(target)

        def fallback(target, *args, **kwargs):
            if target == path and (permanent or failed == ['stat']):
                failed.append('open')
                raise PermissionError
            return open_file(target, *args, **kwargs)

        with patch.object(Path, 'lstat', stat), patch.object(os, 'open', fallback):
            yield
        self.assertEqual(failed[:2], ['stat', 'open'])

    def reset(self, name):
        actions = self.f.lab.actions.copy()
        with self.inaccessible(name):
            self.ctx.act('clear')
        self.assertFalse(self.f.store.read(self.f.key)['history'])
        self.assertFalse(self.f.store.read(n._closed_guard(self.ctx.eng)))
        for elapsed in (60, 60, 60, 86401):
            self.ctx.tick(elapsed)
            self.assertFalse(self.collect())
        self.assertFalse(self.f.store.read(self.ctx.key))
        self.assertNotIn('notice_reset', self.f.store.read(self.f.key))
        self.assertEqual(self.ctx.sent.call_count, 2)
        self.assertEqual(self.f.lab.actions, actions)

    def test_profile_bell(self):
        self.reset(self.ctx.bell)

    def test_catalog_bell(self):
        self.reset(self.ctx.catalog)

    def test_durable_record(self):
        self.reset(self.ctx.key)

    def test_guard_receipt(self):
        self.reset(n._closed_guard(self.ctx.eng))

    def test_rebuilt_guard_identity(self):
        key = 'rebuilt-guard-' + self.f.key
        self.f.store.write(key, dict(stamp='a' * 64), True)
        self.reset(key)
        self.assertFalse(self.f.store.read(key, True))

    def test_persistent_failure_aborts_before_commit(self):
        f, ctx = self.f, self.ctx
        records = ((f.key, False), (f.key, True)) + n._files(f.key)
        before = [f.store.read(*file) for file in records]
        warning = self.collect()
        self.assertTrue(before[0]['history'])
        for name, _ in n._files(f.key):
            with self.subTest(name=name), self.inaccessible(name, permanent=True):
                with self.assertRaises(OSError):
                    ctx.act('clear')
                self.assertEqual([f.store.read(*file) for file in records], before)
        self.assertEqual(self.collect(), warning)
        self.assertEqual(ctx.sent.call_count, 2)

    def test_unknown_after_commit_cannot_republish_old_warnings(self):
        f, ctx = self.f, self.ctx
        with ctx.block(ctx.key):
            ctx.act('clear')
        with self.inaccessible(ctx.key, permanent=True):
            ctx.tick()
            self.assertFalse(self.collect())
            self.assertFalse(n.status(f.eng()))
        ctx.tick()
        self.assertFalse(self.collect())
        self.assertFalse(f.store.read(ctx.key))
        self.assertEqual(ctx.sent.call_count, 2)

    def test_repeated_clear_with_new_incident_before_retry_and_unrelated_profile(self):
        f, ctx = self.f, self.ctx
        row = copy.deepcopy(ctx.eng.row)
        row['id'], server, peer = (str(uuid.uuid4()) for _ in range(3))
        for profile in (row['draft'], row['active']):
            profile.update(id=row['id'], server=server, peer=peer, source_alias='OTHER')
        f.lab.rows[row['id']] = row
        other = f.service.engine(row)
        with f.store.lock(other.key):
            n.dispatch(other, 'watchdog', 'wan_down')
        unrelated = f.store.read(n._bell(other), True)
        with ctx.block(ctx.bell):
            ctx.act('clear')
            self.assertFalse(f.store.read(ctx.catalog, True))
            self.assertFalse(f.store.read(ctx.key))
            with self.inaccessible(ctx.bell):
                ctx.act('clear')
            n.dispatch(f.eng(), 'watchdog', 'timeout')
            latest = f.store.read(ctx.bell, True)
        ctx.tick()
        self.assertEqual(f.store.read(ctx.bell, True), latest)
        self.assertEqual(f.store.read(n._bell(other), True), unrelated)
        self.assertNotIn('notice_reset', f.eng().state)
        self.assertEqual(ctx.sent.call_count, 4)


class GuardCleanup(unittest.TestCase):
    def setUp(self):
        self.ctx = test_notice_chain.CauseChain()
        self.ctx.setUp()
        self.addCleanup(self.ctx.doCleanups)

    def first(self, timeout, blocked=None, reboot=False):
        ctx = self.ctx
        self.case, self.collect = ctx.first_unconfirmed_guard(timeout=timeout)
        self.t = t = self.case.t
        self.bell, self.record, self.receipt = ctx.bell, n._key(ctx.e), n._closed_guard(ctx.e)
        self.initial = t.store.read(self.bell, True)
        self.started = self.initial['time'] - 60
        if reboot:
            original = t.store.read(self.record)
            version = n._version(t.store, self.bell, True)
            self.case.restart()
            ctx.e = t.eng()
            t.service.tick(boot=True)
            self.assertEqual(t.store.read(self.record), original)
            self.assertEqual(t.store.read(self.bell, True), self.initial)
            self.assertNotEqual(n._version(t.store, self.bell, True), version)
            proof = 'rebuilt-guard-' + t.key
            observed = n._version(t.store, self.bell, True)
            guard = original['guard']
            binding = checksum([t.key, guard['tx'], guard['time'], observed])
            self.assertEqual(t.store.read(proof, True), dict(stamp=binding))
            unchanged = n._version(t.store, proof, True)
            t.service.tick()
            self.assertEqual(n._version(t.store, proof, True), unchanged)
        t.lab.now += 30
        self.case.failure = None
        extra = {'state': self.record, 'receipt': self.receipt}.get(blocked)
        with ctx.unavailable('write', self.bell), ctx.unavailable('write', extra) if extra else nullcontext():
            self.assertEqual(self.case.guard_worker(True)['status'], 'done')
        self.assertEqual(bool(t.store.read(self.receipt)), blocked != 'receipt')
        self.assertTrue(self.case.confirmed())

    def successive(self, timeout, count=2, secondary=None, blocked=None, reboot=False, unreadable=False):
        self.first(timeout, blocked=blocked, reboot=reboot)
        ctx, t, case = self.ctx, self.t, self.case
        for i in range(1, count):
            with ctx.unavailable('read', self.receipt), ctx.unavailable('read' if i % 2 else 'write', self.bell):
                t.lab.now += 30
                case.failure = 'partial'
                self.assertEqual(case.guard_worker(False)['error'], 'guard_unconfirmed')
                t.lab.now += 30
                case.failure = None
                with ctx.unavailable('read', self.record) if unreadable else nullcontext():
                    self.assertEqual(case.guard_worker(True)['status'], 'done')
            self.assertTrue(case.confirmed())
            self.assertFalse(t.eng().guard_pending())
            self.assertEqual(t.store.read(self.bell, True), self.initial)
            self.assertLess(t.store.path(self.record, False).stat().st_size, 1024)
        calls = case.calls.copy()
        if secondary:
            with t.store.lock(t.key):
                eng = t.eng()
                if secondary == 'summary':
                    eng.row['active']['notify_summary'] = 'daily'
                    zone = 'UTC' if t.lab.now % 86400 >= 8 * 3600 else 'Asia/Tokyo'
                    n.dispatch(eng, 'summary', zone=zone)
                else:
                    t.service.run_profile(eng, 'notifytest', dict(rev=eng.row['rev']))
            notice = ctx.f.external.call_args.args[1]
            self.assertEqual(notice['event'], secondary)
        status = n.status(t.eng())
        # Reopen the store as a fresh worker, preserving the volatile directory.
        t.service.store = t.store = Store(t.store.durable, t.store.run)
        for _ in range(3):
            t.lab.now += 60
            t.service.tick()
        self.assertEqual(case.calls, calls)
        self.assertEqual(ctx.f.external.call_count, count + int(timeout) + int(bool(secondary)))
        self.assertEqual(n.status(t.eng()), status)
        self.assertNotIn('guard', t.store.read(self.record))
        self.assertFalse(t.store.read(self.receipt))
        self.assertFalse(t.store.read('rebuilt-guard-' + t.key, True))
        bell = t.store.read(self.bell, True)
        if timeout:
            self.assertEqual((bell.get('reason'), bell.get('time')), ('timeout', self.started))
            row = self.collect()['mullvadrotator']
            self.assertEqual((row['statusCode'], row['timestamp']), (0, self.started))
            if secondary:
                self.assertEqual(bell['notice'], notice)
        elif secondary:
            self.assertEqual(bell, notice)
            self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 1)
        else:
            self.assertFalse(bell)
            self.assertFalse(self.collect())

    def test_unreadable_previous_receipt(self):
        self.successive(False)

    def test_unreadable_previous_receipt_with_timeout(self):
        self.successive(True)

    def test_unreadable_receipt_after_first_state_write_failure(self):
        self.successive(True, blocked='state')

    def test_unreadable_receipt_after_first_state_write_failure_without_timeout(self):
        self.successive(False, blocked='state')

    def test_rebuilt_guard_with_unreadable_receipt_after_state_failure(self):
        self.successive(False, blocked='state', reboot=True)

    def test_rebuilt_guard_with_unreadable_receipt_after_state_failure_and_timeout(self):
        self.successive(True, blocked='state', reboot=True)

    def test_rebuilt_guard_preserves_one_unread_receipt_across_five_transactions(self):
        self.successive(True, count=5, blocked='state', reboot=True)

    def test_published_guard_after_second_confirmation_cannot_read_state(self):
        self.successive(False, blocked='state', unreadable=True)

    def test_published_guard_restores_timeout_after_second_confirmation_cannot_read_state(self):
        self.successive(True, blocked='state', unreadable=True)

    def test_rebuilt_guard_after_second_confirmation_cannot_read_state(self):
        self.successive(False, blocked='state', reboot=True, unreadable=True)

    def test_rebuilt_guard_restores_timeout_after_second_confirmation_cannot_read_state(self):
        self.successive(True, blocked='state', reboot=True, unreadable=True)

    def test_rebuilt_guard_identity_rejects_replaced_file_with_same_contents(self):
        self.first(False, blocked='state', reboot=True)
        t, case = self.t, self.case
        t.store.write(self.bell, self.initial, True)
        replacement = n._version(t.store, self.bell, True)
        with self.ctx.unavailable('read', self.receipt), self.ctx.unavailable('read', self.bell):
            t.lab.now += 30
            case.failure = 'partial'
            self.assertEqual(case.guard_worker(False)['error'], 'guard_unconfirmed')
            t.lab.now += 30
            case.failure = None
            self.assertEqual(case.guard_worker(True)['status'], 'done')
        calls = case.calls.copy()
        for _ in range(3):
            t.service.tick()
            self.assertEqual(n._version(t.store, self.bell, True), replacement)
            self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)
        self.assertEqual(case.calls, calls)
        self.assertEqual(self.ctx.f.external.call_count, 2)

    def test_manual_notice_after_repeated_failures(self):
        self.successive(False, 4, 'test')

    def test_summary_after_repeated_failures(self):
        self.successive(True, 5, 'summary')

    def test_replaced_guard_warning_in_same_second_survives_old_receipt(self):
        self.first(False)
        self.t.store.write(self.bell, self.initial, True)
        self.t.service.tick()
        self.assertEqual(self.t.store.read(self.bell, True), self.initial)
        self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)
        self.ctx.f.external.assert_called_once()

    def test_manual_notice_during_interrupted_confirmation_write(self):
        self.first(False, blocked='state')
        with self.t.store.lock(self.t.key):
            eng = self.t.eng()
            self.t.service.run_profile(eng, 'notifytest', dict(rev=eng.row['rev']))
        self.t.service.tick()
        self.assertEqual(self.t.store.read(self.bell, True), self.ctx.f.external.call_args.args[1])
        self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 1)
        self.assertEqual(self.ctx.f.external.call_count, 2)

    def test_guard_receipt_write_fails_after_confirmed_identity(self):
        self.first(True, blocked='receipt')
        calls = self.case.calls.copy()
        for _ in range(3):
            self.t.service.tick()
        bell = self.t.store.read(self.bell, True)
        self.assertEqual((bell.get('reason'), bell.get('time')), ('timeout', self.started))
        self.assertEqual(self.collect()['mullvadrotator']['timestamp'], self.started)
        self.assertEqual(self.case.calls, calls)
        self.assertEqual(self.ctx.f.external.call_count, 2)

    def test_foreign_or_invalid_receipt_cannot_authorize_fallback(self):
        self.first(False, blocked='receipt')
        t = self.t
        state = t.store.read(self.record)
        backup = state['guard']['receipt']
        for field, value in (('id', str(uuid.uuid4())), ('restore', 'a' * 32)):
            payload = dict(backup['payload'], **{field: value})
            t.store.write(self.receipt, dict(payload=payload, digest=checksum(payload)))
            for _ in range(2):
                t.service.tick()
                self.assertEqual(t.store.read(self.bell, True), self.initial)
        t.store.write(self.receipt, None)
        backup['digest'] = 'invalid'
        t.store.write(self.record, state)
        t.service.tick()
        self.assertEqual(t.store.read(self.bell, True), self.initial)
        self.ctx.f.external.assert_called_once()

    def test_failed_replacement_of_previous_receipt(self):
        self.first(False)
        t, case = self.t, self.case
        old = t.store.read(self.receipt)
        with self.ctx.unavailable('read', self.bell), self.ctx.unavailable('write', self.receipt):
            t.lab.now += 30
            case.failure = 'partial'
            self.assertEqual(case.guard_worker(False)['error'], 'guard_unconfirmed')
            t.lab.now += 30
            case.failure = None
            self.assertEqual(case.guard_worker(True)['status'], 'done')
        self.assertEqual(t.store.read(self.receipt), old)
        backup = t.store.read(self.record)['guard']['receipt']
        self.assertEqual(backup['payload'].get('replaced'), n._version(t.store, self.receipt, False))
        self.assertEqual(backup['digest'], checksum(backup['payload']))
        for _ in range(3):
            t.service.tick()
        self.assertFalse(t.store.read(self.receipt))
        self.assertFalse(self.collect())
        self.assertEqual(self.ctx.f.external.call_count, 2)

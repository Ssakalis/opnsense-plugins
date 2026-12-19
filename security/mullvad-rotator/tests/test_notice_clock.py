"""The guard event and confirmed receipt can straddle a wall clock correction."""
from contextlib import nullcontext
import unittest
from unittest.mock import patch

from guardops import checksum
import notifications as n
import test_guard_transaction
import test_notice_chain


class GuardClock(unittest.TestCase):
    def confirm(self, watch=False, *, rollback=True, lost=True, backup=False, lag=0):
        self.ctx = ctx = test_notice_chain.CauseChain()
        self.addCleanup(ctx.doCleanups)
        ctx.setUp()
        native = test_guard_transaction.GuardChanges.native

        def delayed(case, op, **args):
            if op == 'reload_guard' and not case.row['guard']:
                case.t.lab.now += lag
            return native(case, op, **args)

        with patch.object(test_guard_transaction.GuardChanges, 'native', delayed):
            self.case, self.collect = ctx.first_unconfirmed_guard(timeout=watch)
        self.t = t = self.case.t
        self.key, self.receipt = n._key(ctx.e), n._closed_guard(ctx.e)
        self.original = t.store.read(ctx.bell, True)
        self.start = t.store.read('guard-' + t.key)['payload']['time']
        self.assertEqual(self.original['time'], self.start + lag)
        if rollback:
            t.lab.now = self.start - 1
        self.case.failure = None
        with ctx.unavailable('write', ctx.bell) if lost else nullcontext(), \
                ctx.unavailable('write', self.receipt) if backup else nullcontext():
            self.assertEqual(self.case.guard_worker(True)['status'], 'done')
        self.assertTrue(self.case.confirmed())
        self.assertFalse(t.eng().guard_pending())
        self.calls = self.case.calls.copy()
        self.count = 1 + int(watch)
        self.status = n.status(t.eng())
        if lost:
            self.assertEqual(t.store.read(ctx.bell, True), self.original)
            if backup:
                self.assertFalse(t.store.read(self.receipt))
                return t.store.read(self.key)['guard']['receipt']
            return t.store.read(self.receipt)

    def verify(self, watch=False):
        t = self.t
        for delta in (60, 60, 60, 86401):
            t.lab.now += delta
            t.service.tick()
            self.assertTrue(self.case.confirmed())
            self.assertFalse(t.eng().guard_pending())
            self.assertEqual(self.case.calls, self.calls)
            self.assertEqual(self.ctx.f.external.call_count, self.count)
            self.assertEqual(n.status(t.eng()), self.status)
            bell = t.store.read(self.ctx.bell, True)
            if watch:
                self.assertEqual((bell.get('reason'), bell.get('time')), ('timeout', self.start - 60))
                row = self.collect()['mullvadrotator']
                self.assertEqual((row['statusCode'], row['timestamp']), (0, self.start - 60))
            else:
                self.assertFalse(self.collect(), bell)
                self.assertFalse(bell)
            self.assertNotIn('guard', t.store.read(self.key))
            self.assertFalse(t.store.read(self.receipt))

    def test_same_second(self):
        self.confirm(rollback=False)
        self.verify()

    def test_same_second_timeout(self):
        self.confirm(True, rollback=False)
        self.verify(True)

    def test_rollback(self):
        self.confirm(lost=False)
        self.verify()

    def test_rollback_timeout(self):
        self.confirm(True, lost=False)
        self.verify(True)

    def test_rollback_with_deferred_clear(self):
        self.confirm()
        self.verify()

    def test_rollback_with_deferred_timeout(self):
        self.confirm(True)
        self.verify(True)

    def test_new_receipt_waits_for_wall_clock(self):
        record = self.confirm()
        self.assertEqual(record['digest'], checksum(record['payload']))
        self.assertEqual(record['payload']['time'], self.start)
        self.assertEqual(record['payload']['closed'], self.start)
        self.t.service.tick()
        self.assertEqual(self.t.store.read(self.ctx.bell, True), self.original)
        self.verify()

    def test_backup_survives_restart(self):
        record = self.confirm(True, backup=True)
        self.assertEqual(record['digest'], checksum(record['payload']))
        self.assertEqual(record['payload']['closed'], self.start)
        self.case.restart()
        self.t.lab.now += 1
        self.t.service.tick(boot=True)
        self.verify(True)

    def legacy(self, *, backup=False, corrupt=False, later=False, lag=0, **changes):
        record = self.confirm(True, backup=backup, lag=lag)
        job = record['payload']
        job['closed'] = self.start + 1 if later else self.start - 1
        job.update(changes)
        if not corrupt:
            record['digest'] = checksum(job)
        if backup:
            state = self.t.store.read(self.key)
            state['guard']['receipt'] = record
            self.t.store.write(self.key, state)
        else:
            self.t.store.write(self.receipt, record)

    def test_proven_old_receipt(self):
        self.legacy()
        self.verify(True)

    def test_proven_old_backup(self):
        self.legacy(backup=True)
        self.verify(True)

    def test_old_receipt_after_noninstantaneous_reload(self):
        self.legacy(lag=5)
        self.t.lab.now = self.start
        self.t.service.tick()
        self.assertEqual(self.t.store.read(self.ctx.bell, True), self.original)
        self.verify(True)

    def test_old_backup_after_noninstantaneous_reload(self):
        self.legacy(backup=True, lag=5)
        self.verify(True)

    def preserved(self):
        self.t.lab.now += 86401
        self.t.service.tick()
        self.assertEqual(self.t.store.read(self.ctx.bell, True), self.original)
        self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)
        self.assertEqual(self.case.calls, self.calls)
        self.assertEqual(self.ctx.f.external.call_count, self.count)

    def test_old_receipt_requires_bound_file(self):
        self.legacy()
        state = self.t.store.read(self.key)
        state['guard'].pop('deferred')
        self.t.store.write(self.key, state)
        self.preserved()

    def test_old_receipt_cannot_clear_replaced_file(self):
        self.legacy()
        self.t.store.write(self.ctx.bell, self.original, True)
        self.preserved()

    def test_damaged_checksum(self):
        self.legacy(corrupt=True)
        self.preserved()

    def test_later_foreign_receipt(self):
        self.legacy(later=True, restore='f' * 32)
        self.preserved()

    def test_other_profile(self):
        self.legacy(id='other')
        self.preserved()

    def test_second_uncertain_guard_has_priority(self):
        old = self.confirm()
        t = self.t
        t.lab.now += 60
        self.case.failure = 'partial'
        self.assertEqual(self.case.guard_worker(False)['error'], 'guard_unconfirmed')
        self.assertNotEqual(t.store.read(self.key)['guard']['tx'], old['payload']['restore'])
        t.store.write(self.receipt, old)
        calls = self.case.calls.copy()
        t.service.tick()
        self.assertTrue(t.eng().guard_pending())
        self.assertEqual(t.store.read(self.ctx.bell, True)['time'], t.lab.now)
        self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)
        self.assertEqual(self.case.calls, calls)
        self.case.failure = None
        self.assertEqual(self.case.guard_worker(True)['status'], 'done')
        self.calls = self.case.calls.copy()
        self.count += 1
        self.status = n.status(t.eng())
        self.verify()

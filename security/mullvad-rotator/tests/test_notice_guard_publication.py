"""A local guard publication and the external delivery result have separate lifetimes."""
from contextlib import nullcontext
import os
import unittest
from unittest.mock import patch

import notifications as n
from storage import Store
import test_engine
import test_guard_transaction
import test_notice_chain
import test_notifications


class GuardPublication(unittest.TestCase):
    def setUp(self):
        self.ctx = ctx = test_notice_chain.CauseChain()
        self.addCleanup(ctx.doCleanups)
        ctx.setUp()
        self.case = case = test_guard_transaction.GuardChanges()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.enable_alerts()
        self.t = t = case.t
        t.lab.now = ctx.f.now - 420
        ctx.e = t.eng()
        self.bell, self.record = n._bell(ctx.e), n._key(ctx.e)
        self.collect = test_notifications.native_collector(self, ctx.e)

    def publish(self):
        self.case.failure = 'partial'
        self.assertEqual(self.case.guard_worker(False)['error'], 'guard_unconfirmed')
        self.assertTrue(self.t.eng().guard_pending())

    def confirm(self):
        self.case.failure = None
        self.t.lab.now += 60
        self.assertEqual(self.case.guard_worker(True)['status'], 'done')
        self.assertTrue(self.case.confirmed())
        self.assertFalse(self.t.eng().guard_pending())

    def exercise(self, watch=False, *, first='deferred', ack='lost', replace=False,
                 local=True, same_time=False, followup=False):
        t, ctx = self.t, self.ctx
        if ack == 'crash':
            t.service.monotonic = lambda: t.lab.now
        timeout = t.lab.now
        if watch:
            n.dispatch(ctx.e, 'watchdog', 'timeout')
            self.assertEqual(t.store.read(self.bell, True)['reason'], 'timeout')
            t.lab.now += 60
        previous = t.lab.now
        if first:
            self.publish()
            self.assertEqual(self.collect()['mullvadrotator']['timestamp'], previous)
            with ctx.unavailable('write', self.bell) if first == 'deferred' else nullcontext():
                self.confirm()
            old = t.store.read(self.bell, True)
            self.assertEqual(old.get('reason'), 'guard_unconfirmed' if first == 'deferred'
                             else 'timeout' if watch else None)
        t.lab.now = previous if same_time else t.lab.now + 60
        expected = 1 + int(bool(first)) + int(watch)
        write = t.store.write
        failures = []

        def intercept(name, data, *args, **kwargs):
            if name == self.bell and not local:
                raise PermissionError
            if (name == self.record and ack and not failures and
                    ctx.f.external.call_count == expected):
                failures.append(name)
                if ack == 'crash':
                    raise test_engine.Crash()
                if ack == 'after':
                    write(name, data, *args, **kwargs)
                raise OSError('delivery result unavailable')
            write(name, data, *args, **kwargs)

        with patch.object(t.store, 'write', intercept):
            if ack == 'crash':
                with self.assertRaises(test_engine.Crash):
                    self.publish()
                self.assertTrue(t.eng().guard_pending())
            else:
                self.publish()
        self.assertEqual(len(failures), int(bool(ack)))
        self.assertEqual(ctx.f.external.call_count, expected)
        state = t.store.read(self.record)
        if ack in ('crash', 'lost'):
            self.assertNotIn('last', state)
        current = t.store.read(self.bell, True)
        when = t.lab.now if local else previous
        self.assertEqual((current['reason'], current['time']), ('guard_unconfirmed', when))
        self.assertEqual(self.collect()['mullvadrotator']['timestamp'], when)
        if replace:
            before = n._version(t.store, self.bell, True)
            t.store.write(self.bell, current, True)
            version = n._version(t.store, self.bell, True)
            self.assertNotEqual(before, version)
        if ack == 'crash':
            t.lab.now += 660
            t.store = t.service.store = Store(t.store.durable, t.store.run)
        if followup:
            with ctx.unavailable('read', self.record):
                self.confirm()
            self.assertEqual(t.store.read(self.bell, True), current)
            t.lab.now = when if same_time else t.lab.now + 60
            with ctx.unavailable('write', self.bell):
                self.publish()
            expected += 1
        self.confirm()
        actions = self.case.calls.copy()
        for delta in (60, 60, 60, 86401):
            t.lab.now += delta
            t.service.tick()
        self.assertEqual(self.case.calls, actions)
        self.assertTrue(self.case.confirmed())
        self.assertFalse(t.eng().guard_pending())
        self.assertEqual(ctx.f.external.call_count, expected)
        self.assertNotIn('guard', t.store.read(self.record))
        shown, bell = self.collect(), t.store.read(self.bell, True)
        if replace:
            self.assertEqual(bell, current)
            self.assertEqual(n._version(t.store, self.bell, True), version)
            self.assertEqual(shown['mullvadrotator']['timestamp'], when)
        elif watch:
            self.assertEqual((bell.get('reason'), bell.get('time')), ('timeout', timeout), shown)
            self.assertEqual(shown['mullvadrotator']['timestamp'], timeout)
        else:
            self.assertFalse(shown, bell)
            self.assertFalse(bell)

    def test_control_first_retires(self):
        self.exercise(first='retired')

    def test_control_first_retires_timeout(self):
        self.exercise(True, first='retired')

    def test_control_acknowledged(self):
        self.exercise(ack=None)

    def test_control_acknowledged_timeout(self):
        self.exercise(True, ack=None)

    def test_deferred_then_ack_lost(self):
        self.exercise()

    def test_deferred_then_ack_lost_timeout(self):
        self.exercise(True)

    def test_ack_lost_after_replace(self):
        self.exercise(True, ack='after')

    def test_crash_before_ack(self):
        self.exercise(True, ack='crash')

    def test_replaced_after_crash(self):
        self.exercise(ack='crash', replace=True)

    def test_later_file_with_identical_data(self):
        self.exercise(True, replace=True)

    def test_first_publication_without_predecessor(self):
        self.exercise(first=None)

    def test_first_publication_replaced_before_ack_recovery(self):
        self.exercise(first=None, replace=True)

    def test_failed_publication_preserves_predecessor(self):
        self.exercise(True, local=False)

    def test_repeated_timestamp(self):
        self.exercise(True, same_time=True)

    def test_followup_with_unreadable_confirmation(self):
        self.exercise(followup=True)

    def test_followup_preserves_replacement_after_lost_ack(self):
        self.exercise(replace=True, followup=True)

    def test_followup_preserves_first_replacement(self):
        self.exercise(first=None, ack=None, replace=True, followup=True)

    def test_followup_preserves_replacement_in_same_second(self):
        self.exercise(first=None, ack=None, replace=True, followup=True, same_time=True)

    def unpublished(self, operation, *, delay=0, deferred=False):
        t = self.t
        self.publish()
        when = t.lab.now
        alarm = t.store.read(self.bell, True)
        t.store.write(self.bell, alarm, True)
        version = n._version(t.store, self.bell, True)
        self.confirm()
        self.assertNotIn('guard', t.store.read(self.record))
        self.assertEqual(n._version(t.store, self.bell, True), version)
        t.lab.now = when + delay
        with self.ctx.unavailable(operation, self.record):
            self.publish()
        self.assertNotIn('guard', t.store.read(self.record))
        with self.ctx.unavailable('read', self.bell) if deferred else nullcontext():
            self.confirm()
        calls = self.case.calls.copy()
        for delta in (60, 60, 60, 86401):
            t.lab.now += delta
            t.service.tick()
        self.assertEqual(self.case.calls, calls)
        self.ctx.f.external.assert_called_once()
        self.assertEqual(t.store.read(self.bell, True), alarm)
        self.assertEqual(n._version(t.store, self.bell, True), version)
        self.assertEqual(self.collect()['mullvadrotator']['timestamp'], when)

    def test_unpublished_guard_at_different_time(self):
        self.unpublished('read', delay=30)

    def test_unpublished_guard_in_same_second(self):
        self.unpublished('read')

    def test_unwritten_guard_record_in_same_second(self):
        self.unpublished('write')

    def test_unpublished_guard_in_same_second_with_deferred_confirmation(self):
        self.unpublished('read', deferred=True)

    def interrupt_publication(self, *, first=False, before=False, lost=False, replaced=False, rebuild=False):
        t = self.t
        t.service.monotonic = lambda: t.lab.now
        if not first:
            self.publish()
            with self.ctx.unavailable('write', self.bell):
                self.confirm()
            t.lab.now += 60
        if rebuild:
            self.publish()
            t.store.write(self.bell, None, True)
        calls = self.ctx.f.external.call_count
        replace = os.replace
        target = t.store.path(self.bell, True)

        def interrupt(source, dest):
            if dest != target:
                return replace(source, dest)
            if not before:
                replace(source, dest)
            if lost:
                raise OSError('lost acknowledgement after rename')
            raise test_engine.Crash()

        with patch.object(os, 'replace', interrupt):
            if lost:
                self.publish()
            else:
                with self.assertRaises(test_engine.Crash):
                    if rebuild:
                        t.service.tick(boot=True)
                    else:
                        self.publish()
        self.assertEqual(self.ctx.f.external.call_count, calls + int(lost))
        current = t.store.read(self.bell, True)
        self.assertEqual(current['reason'], 'guard_unconfirmed')
        self.assertEqual(current['time'], t.lab.now - (120 if before else 0))
        if replaced:
            original = n._version(t.store, self.bell, True)
            t.store.write(self.bell, current, True)
            newer = n._version(t.store, self.bell, True)
            self.assertNotEqual(newer, original)
        t.lab.now += 661
        t.store = t.service.store = Store(t.store.durable, t.store.run)
        self.confirm()
        actions = self.case.calls.copy()
        for delta in (60, 60, 60, 86401):
            t.lab.now += delta
            t.service.tick()
        self.assertEqual(self.case.calls, actions)
        self.assertEqual(self.ctx.f.external.call_count, calls + int(lost))
        self.assertNotIn('guard', t.store.read(self.record))
        self.assertFalse(t.store.read('rebuilt-guard-' + t.key, True))
        if replaced:
            self.assertEqual(t.store.read(self.bell, True), current)
            self.assertEqual(n._version(t.store, self.bell, True), newer)
            self.assertEqual(self.collect()['mullvadrotator']['timestamp'], current['time'])
        else:
            self.assertFalse(self.collect())
            self.assertFalse(t.store.read(self.bell, True))

    def test_crash_before_rename_keeps_predecessor_bound(self):
        self.interrupt_publication(before=True)

    def test_crash_at_first_rename(self):
        self.interrupt_publication(first=True)

    def test_crash_at_second_rename(self):
        self.interrupt_publication()

    def test_first_rename_loses_ack(self):
        self.interrupt_publication(first=True, lost=True)

    def test_second_rename_loses_ack(self):
        self.interrupt_publication(lost=True)

    def test_replacement_after_first_rename_crash(self):
        self.interrupt_publication(first=True, replaced=True)

    def test_replacement_after_second_rename_crash(self):
        self.interrupt_publication(replaced=True)

    def test_crash_at_rebuild_rename(self):
        self.interrupt_publication(first=True, rebuild=True)

    def test_replacement_after_rebuild_rename_crash(self):
        self.interrupt_publication(first=True, rebuild=True, replaced=True)

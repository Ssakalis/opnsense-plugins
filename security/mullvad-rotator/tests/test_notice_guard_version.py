"""Offline delayed guard cleanup with an unavailable file identity.

The replacement is the fixture used in the plugin's
test_replaced_guard_warning_in_same_second_survives_old_receipt.
The local alert has the same payload but a different file version.
"""
from contextlib import contextmanager, nullcontext
import errno
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import test_engine
import test_notice_chain as chain
import notifications as n


@contextmanager
def unavailable_file(path):
    stat, open_file = Path.stat, os.open

    def lookup(name, *args, **kwargs):
        if name == path:
            raise OSError(errno.EIO, 'temporary metadata failure')
        return stat(name, *args, **kwargs)

    def descriptor(name, *args, **kwargs):
        if name == path:
            raise OSError(errno.EIO, 'temporary file failure')
        return open_file(name, *args, **kwargs)

    with patch.object(Path, 'stat', lookup), patch.object(os, 'open', descriptor):
        yield


class GuardFileVersion(unittest.TestCase):
    def exercise(self, watch, *, lost=True, replaced=True, rebuild=False, backup=False, unbound=False):
        ctx = chain.CauseChain()
        self.addCleanup(ctx.doCleanups)
        ctx.setUp()
        case, collect = ctx.first_unconfirmed_guard(timeout=watch)
        t = case.t
        original = t.store.read(ctx.bell, True)
        if rebuild:
            t.store.write(ctx.bell, None, True)
            t.service.tick(boot=True)
            self.assertEqual(t.store.read(ctx.bell, True), original)
            self.assertIn('stamp', t.store.read('rebuilt-guard-' + t.key, True))
        if unbound:
            state = t.store.read(n._key(ctx.e))
            state['guard'].pop('prior')
            t.store.write(n._key(ctx.e), state)
        before = n._version(t.store, ctx.bell, True)
        self.assertEqual(original['reason'], 'guard_unconfirmed')
        self.assertEqual(collect()['mullvadrotator']['timestamp'], original['time'])
        # Compare normal progression against the corrected fixture clock.
        t.lab.now += -1 if watch else 30
        case.failure = None
        receipt = n._closed_guard(ctx.e)
        blocked = ctx.unavailable('write', receipt) if backup else nullcontext()
        with blocked, ctx.unavailable('read', ctx.bell), unavailable_file(t.store.path(ctx.bell, True) if lost else None):
            self.assertEqual(case.guard_worker(True)['status'], 'done')
        self.assertTrue(case.confirmed())
        self.assertFalse(t.eng().guard_pending())
        self.assertEqual(t.store.read(ctx.bell, True), original)
        if replaced:
            t.store.write(ctx.bell, original, True)
        current = n._version(t.store, ctx.bell, True)
        self.assertEqual(current != before, replaced)
        calls, status = case.calls.copy(), n.status(t.eng())
        for delta in (60, 60, 60, 86401):
            t.lab.now += delta
            t.service.tick()
        self.assertTrue(case.confirmed())
        self.assertFalse(t.eng().guard_pending())
        self.assertEqual(case.calls, calls)
        self.assertEqual(ctx.f.external.call_count, 1 + int(watch))
        self.assertEqual(n.status(t.eng()), status)
        shown, bell = collect(), t.store.read(ctx.bell, True)
        if replaced or unbound:
            self.assertEqual(bell, original, shown)
            self.assertEqual(n._version(t.store, ctx.bell, True), current)
            self.assertEqual(shown['mullvadrotator']['timestamp'], original['time'])
        elif watch:
            self.assertEqual((bell.get('reason'), bell.get('time')), ('timeout', original['time'] - 60))
            self.assertEqual(shown['mullvadrotator']['timestamp'], original['time'] - 60)
        else:
            self.assertFalse(bell)
            self.assertFalse(shown)

    def test_control_original(self): self.exercise(False, replaced=False)
    def test_control_original_rollback(self): self.exercise(True, replaced=False)
    def test_control_bound_replacement(self): self.exercise(False, lost=False)
    def test_control_bound_replacement_rollback(self): self.exercise(True, lost=False)
    def test_fault_replacement(self): self.exercise(False)
    def test_fault_replacement_rollback(self): self.exercise(True)

    def test_backup_rejects_replacement(self):
        self.exercise(True, backup=True)

    def test_backup_restores_timeout(self):
        self.exercise(True, backup=True, replaced=False)

    def test_unbound_original_is_preserved(self):
        self.exercise(False, unbound=True, replaced=False)

    def test_rebuilt_original(self):
        self.exercise(True, rebuild=True, replaced=False)

    def test_replacement_after_rebuild(self):
        self.exercise(True, rebuild=True)

    def followup(self, *, replaced=False, blocked=False, interrupted=False, uncertain=False, intervening=False):
        ctx = chain.CauseChain()
        self.addCleanup(ctx.doCleanups)
        ctx.setUp()
        case, collect = ctx.first_unconfirmed_guard(timeout=True)
        t = case.t
        original = t.store.read(ctx.bell, True)
        before = n._version(t.store, ctx.bell, True)
        case.failure = None
        with ctx.unavailable('read', ctx.bell), unavailable_file(t.store.path(ctx.bell, True)):
            self.assertEqual(case.guard_worker(True)['status'], 'done')
        self.assertFalse(t.eng().guard_pending())
        if replaced:
            t.store.write(ctx.bell, original, True)
            version = n._version(t.store, ctx.bell, True)
            self.assertNotEqual(version, before)
            case.failure = 'partial'
            with ctx.unavailable('read', ctx.bell):
                self.assertEqual(case.guard_worker(False)['error'], 'guard_unconfirmed')
            self.assertEqual(n._version(t.store, ctx.bell, True), version)
            case.failure = None
            with ctx.unavailable('read', ctx.bell) if blocked else nullcontext():
                self.assertEqual(case.guard_worker(True)['status'], 'done')
        elif interrupted:
            t.lab.now += 5
            write = t.store.write

            def crash(name, data, *args, **kwargs):
                if name == 'guard-' + t.key and data is None:
                    raise test_engine.Crash()
                write(name, data, *args, **kwargs)

            with patch.object(t.store, 'write', crash), self.assertRaises(test_engine.Crash):
                case.guard_worker(False)
            self.assertTrue(t.eng().guard_interrupted())
            t.lab.now += 601
            monotonic = t.service.monotonic
            t.service.monotonic = lambda: monotonic() + 601
            if intervening:
                job = t.service.request('rotate', dict(id=t.key, rev=t.eng().row['rev']))['job']
                t.service.worker(job)
                self.assertEqual(t.service.job(job)['error'], 'guard_unconfirmed')
                self.assertEqual(t.store.read(ctx.bell, True)['time'], t.lab.now)
            t.lab.now += 59
            if uncertain:
                case.failure = 'unreadable'
            with ctx.unavailable('read', n._key(ctx.e)) if blocked else nullcontext():
                t.service.tick()
                job = t.store.read('queue-' + t.key, True)['id']
                self.assertEqual(t.service.job(job)['action'], 'guard_recover')
                t.service.worker(job)
            if uncertain:
                self.assertEqual(t.service.job(job)['error'], 'guard_unconfirmed')
                self.assertTrue(t.eng().guard_pending())
                self.assertEqual(t.store.read(ctx.bell, True)['time'], t.lab.now)
                case.failure = None
                self.assertEqual(case.guard_worker(True)['status'], 'done')
            else:
                self.assertEqual(t.service.job(job)['status'], 'done')
        else:
            t.lab.now += 5
            with ctx.unavailable('read', n._key(ctx.e)) if blocked else nullcontext():
                self.assertEqual(case.guard_worker(False)['status'], 'done')
        self.assertFalse(t.eng().guard_pending())
        calls = case.calls.copy()
        for delay in (60, 60, 60, 86401):
            t.lab.now += delay
            t.service.tick()
        bell = t.store.read(ctx.bell, True)
        if replaced:
            self.assertEqual(bell, original)
            self.assertEqual(n._version(t.store, ctx.bell, True), version)
        else:
            self.assertEqual((bell.get('reason'), bell.get('time')), ('timeout', original['time'] - 60))
        self.assertEqual(collect()['mullvadrotator']['timestamp'], bell['time'])
        self.assertEqual(case.calls, calls)
        self.assertEqual(ctx.f.external.call_count, 2 + int(replaced or uncertain or intervening))

    def test_unrelated_confirmation_preserves_pending_receipt(self):
        self.followup()

    def test_unrelated_confirmation_while_record_unreadable(self):
        self.followup(blocked=True)

    def test_interrupted_confirmation(self):
        self.followup(interrupted=True)

    def test_interrupted_confirmation_while_record_unreadable(self):
        self.followup(interrupted=True, blocked=True)

    def test_interrupted_confirmation_needs_new_verification(self):
        self.followup(interrupted=True, uncertain=True)

    def test_interrupted_confirmation_with_intervening_rotate(self):
        self.followup(interrupted=True, intervening=True)

    def test_intervening_rotate_then_lost_notice_access(self):
        self.followup(interrupted=True, intervening=True, blocked=True)

    def test_replacement_before_second_failed_publication(self):
        self.followup(replaced=True)

    def test_replacement_before_second_deferred_close(self):
        self.followup(replaced=True, blocked=True)

    def test_restart_after_confirmation(self):
        ctx = chain.CauseChain()
        self.addCleanup(ctx.doCleanups)
        ctx.setUp()
        case, collect = ctx.first_unconfirmed_guard(timeout=True)
        t = case.t
        when = t.lab.now - 60
        case.failure = None
        with ctx.unavailable('read', ctx.bell), unavailable_file(t.store.path(ctx.bell, True)):
            self.assertEqual(case.guard_worker(True)['status'], 'done')
        case.restart()
        calls = case.calls.copy()
        t.lab.now += 60
        t.service.tick(boot=True)
        self.assertEqual(t.store.read(ctx.bell, True)['reason'], 'timeout')
        self.assertEqual(collect()['mullvadrotator']['timestamp'], when)
        self.assertEqual(ctx.f.external.call_count, 2)
        self.assertEqual(case.calls, calls)

    def test_second_transaction_before_retry(self):
        ctx = chain.CauseChain()
        self.addCleanup(ctx.doCleanups)
        ctx.setUp()
        case, collect = ctx.first_unconfirmed_guard()
        t = case.t
        old = t.store.read(n._key(ctx.e))['guard']['tx']
        case.failure = None
        with ctx.unavailable('read', ctx.bell), unavailable_file(t.store.path(ctx.bell, True)):
            self.assertEqual(case.guard_worker(True)['status'], 'done')
        case.failure = 'partial'
        self.assertEqual(case.guard_worker(False)['error'], 'guard_unconfirmed')
        self.assertNotEqual(t.store.read(n._key(ctx.e))['guard']['tx'], old)
        self.assertEqual(collect()['mullvadrotator']['statusCode'], 0)
        case.failure = None
        with ctx.unavailable('read', ctx.bell), unavailable_file(t.store.path(ctx.bell, True)):
            self.assertEqual(case.guard_worker(True)['status'], 'done')
        calls = case.calls.copy()
        for _ in range(3):
            t.lab.now += 60
            t.service.tick()
        self.assertFalse(collect())
        self.assertFalse(t.store.read(ctx.bell, True))
        self.assertEqual(ctx.f.external.call_count, 2)
        self.assertEqual(case.calls, calls)

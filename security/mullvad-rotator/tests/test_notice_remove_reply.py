"""An uncertain remove reply must never turn a pending clear into a new profile file."""
from contextlib import nullcontext
import copy
import subprocess
import unittest
from unittest.mock import patch
import uuid

import notifications
import test_notice_retirement
import test_notifications


class RemovalAfterClear(unittest.TestCase):
    def setUp(self):
        self.ctx = ctx = test_notice_retirement.NoticeRetirement()
        self.addCleanup(ctx.doCleanups)
        ctx.setUp()
        self.f = f = ctx.f
        self.collect = test_notifications.native_collector(self, ctx.eng, lambda: f.lab.now)
        self.receipt = 'remove-notices-' + f.key
        self.paths = ((ctx.bell, True), (ctx.key, False), (f.key, True),
                      ('alert-' + f.key, True), (self.receipt, False), (f.key, False))
        f.edit(watchdog=True, interval=1)
        self.worker('activate')
        f.lab.fail = ['timeout']
        self.worker('watchdog', 'timeout')
        self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)
        self.removals = []

    def worker(self, action, error=None):
        f = self.f
        args = dict(id=f.key, rev=f.eng().row['rev'])
        job = (f.service.enqueue(action, args) if action == 'watchdog'
               else f.service.request(action, args)['job'])
        f.service.worker(job)
        outcome = f.service.job(job)
        self.assertEqual(outcome['status'], 'error' if error else 'done', outcome)
        self.assertEqual(outcome.get('error'), error, outcome)

    def prepare(self, pending=True):
        f = self.f
        with self.ctx.block(self.ctx.bell) if pending else nullcontext():
            self.worker('release')
            self.released = f.service.rows()[f.key]
            self.assertFalse(self.released['active'])
            self.worker('clear')
        state = f.store.read(f.key)
        self.assertFalse(state['history'])
        self.assertEqual('notice_reset' in state, pending)
        self.actions = f.lab.actions.copy()
        self.version = notifications._version(f.store, f.key, False)

    def remove(self, *, lost=True, rejected=False, unreadable=False, after=None):
        f = self.f
        native = f.service.native

        def respond(op, **kwargs):
            if op == 'list' and self.removals and unreadable:
                raise ValueError('invalid_model')
            if op != 'remove':
                return native(op, **kwargs)
            self.removals.append(kwargs['id'])
            if rejected:
                raise ValueError('revision_changed')
            result = native(op, **kwargs)
            self.assertNotIn(f.key, f.lab.rows)
            if after:
                after()
            if lost:
                raise subprocess.TimeoutExpired('profiles.php', 40)
            return result

        with patch.object(f.service, 'native', respond):
            self.worker('remove', 'revision_changed' if rejected else 'timeout' if lost else None)
        self.assertEqual(self.removals, [f.key])
        self.assertEqual(f.lab.actions, self.actions)
        self.ctx.sent.assert_called_once()

    def verify(self, *, reboot=False, keep=None):
        f = self.f
        if reboot:
            f.restart()
            f.service.tick(boot=True)
        for delay in (60, 60, 60, 86401):
            self.ctx.tick(delay)
            self.assertNotIn(f.key, f.service.rows())
            for path in self.paths:
                self.assertEqual(f.store.path(*path).exists(), path == keep, path)
        self.assertFalse(self.collect())
        self.assertEqual(f.lab.actions, self.actions)
        self.ctx.sent.assert_called_once()

    def test_control_clear_pending(self):
        self.prepare()
        self.remove(lost=False)
        self.verify()

    def test_control_reply_lost(self):
        self.prepare(pending=False)
        self.remove()
        self.verify()

    def test_pending_and_lost_reply(self):
        self.prepare()
        self.remove()
        self.verify()

    def test_pending_and_lost_reply_then_boot(self):
        self.prepare()
        self.remove()
        self.verify(reboot=True)

    def test_unreadable_model_then_boot(self):
        self.prepare()
        self.remove(unreadable=True)
        f = self.f
        self.assertEqual(notifications._version(f.store, f.key, False), self.version)
        self.assertTrue(f.store.read(self.receipt))
        self.assertTrue(self.collect())
        self.verify(reboot=True)

    def test_rejected_before_commit(self):
        self.prepare()
        self.remove(rejected=True)
        f = self.f
        self.assertEqual(f.service.rows()[f.key], self.released)
        self.assertEqual(notifications._version(f.store, f.key, False), self.version)
        f.service.finish_removed_notices()
        self.assertFalse(f.store.read(self.receipt))
        self.assertTrue(f.store.read(f.key))
        self.assertTrue(self.collect())

    def test_restored_row_preserves_records(self):
        self.prepare()
        f = self.f
        restored = dict(self.released, rev=uuid.uuid4().hex)
        self.remove(after=lambda: f.lab.rows.update({f.key: restored}))
        f.service.finish_removed_notices()
        self.assertEqual(f.service.rows()[f.key], restored)
        self.assertEqual(notifications._version(f.store, f.key, False), self.version)
        self.assertFalse(f.store.read(self.receipt))
        self.assertTrue(self.collect())

    def test_atomically_replaced_profile_is_not_ours(self):
        self.prepare()
        f = self.f
        replacement = dict(f.store.read(f.key), history=[{'time': f.lab.now}])
        self.remove(after=lambda: f.store.write(f.key, replacement))
        self.verify(keep=(f.key, False))
        self.assertEqual(f.store.read(f.key), replacement)

    def test_missing_receipt_cannot_remove_a_new_bell(self):
        self.prepare()
        f = self.f
        replacement = dict(f.store.read(self.ctx.bell, True), time=f.lab.now + 1)

        def replace():
            f.store.write(self.receipt, None)
            f.store.write(self.ctx.bell, replacement, True)

        self.remove(after=replace)
        f.service.finish_removed_notices()
        self.assertEqual(f.store.read(self.ctx.bell, True), replacement)
        self.assertEqual(notifications._version(f.store, f.key, False), self.version)

    def during_tick(self, *, unreadable=False, active=False, expired=False, runtime=False):
        f = self.f
        if not active:
            self.prepare()
        finish = f.service.finish_removed_notices
        replacement = {}

        def interleave():
            # The scheduler has its list but does not yet hold the profile lock.
            if active:
                self.prepare()
            if expired:
                # Even ordinary retention must not prune a different owner's file.
                field = 'checks' if runtime else 'history'
                replacement[field] = [{'time': f.lab.now - 365 * 86400}]
            else:
                replacement.update(f.store.read(f.key), history=[{'time': f.lab.now}])
            self.remove(unreadable=unreadable, after=lambda: f.store.write(f.key, replacement, runtime))
            finish()

        with patch.object(f.service, 'finish_removed_notices', interleave):
            self.ctx.tick()
        self.assertFalse(f.service.rows())
        self.assertFalse(f.store.read(self.receipt))
        self.assertEqual(f.store.read(f.key, runtime), replacement)
        self.verify(keep=(f.key, runtime))

    def test_tick_started_before_removal(self):
        self.during_tick()

    def test_tick_started_before_release(self):
        self.during_tick(active=True)

    def test_tick_completes_removal_after_unreadable_model(self):
        self.during_tick(unreadable=True)

    def test_tick_does_not_prune_replaced_history(self):
        self.during_tick(active=True, expired=True)

    def test_tick_does_not_prune_replaced_runtime(self):
        self.during_tick(expired=True, runtime=True)

    def test_second_profile_is_untouched(self):
        self.prepare()
        f = self.f
        row = copy.deepcopy(self.released)
        key = row['id'] = str(uuid.uuid4())
        row['draft'].update(id=key, server=str(uuid.uuid4()), peer=str(uuid.uuid4()), source_alias='OTHER')
        f.lab.rows[key] = row
        other = {'history': [{'time': f.lab.now}]}
        f.store.write(key, other)
        with f.store.lock(key):
            self.remove()
            self.verify()
        self.assertEqual(f.service.rows()[key], row)
        self.assertEqual(f.store.read(key), other)

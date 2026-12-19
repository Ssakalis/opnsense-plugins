"""Retiring notices before the last model row or the disabled policy disappears."""
from contextlib import contextmanager, nullcontext
import copy
import errno
import os
from pathlib import Path
import unittest
from unittest.mock import patch
import uuid

import notifications as n
from storage import Store
import test_notice_retirement
import test_notifications


@contextmanager
def inaccessible(victim):
    """Only this file's metadata and contents are unavailable."""
    seen = set()

    def block(method):
        def read(path, *args, **kwargs):
            if path == victim:
                seen.add(method.__name__)
                raise OSError(errno.EIO, 'transient I/O')
            return method(path, *args, **kwargs)
        return read

    with (patch.object(Path, 'stat', block(Path.stat)), patch.object(Path, 'lstat', block(Path.lstat)),
          patch.object(Path, 'open', block(Path.open)), patch.object(os, 'open', block(os.open))):
        yield seen


class NoticeReenable(unittest.TestCase):
    def setUp(self):
        self.ctx = ctx = test_notice_retirement.NoticeRetirement()
        self.addCleanup(ctx.doCleanups)
        ctx.setUp()
        self.f = f = ctx.f
        self.request = 'remove-notices-' + f.key
        self.collect = test_notifications.native_collector(self, ctx.eng, lambda: f.lab.now)
        with f.store.lock(f.key):
            n.dispatch(f.eng(), 'watchdog', 'timeout')
        self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)

    def worker(self, action, error=None):
        f = self.f
        job = f.service.enqueue(action, dict(id=f.key, rev=f.eng().row['rev']))
        f.service.worker(job)
        info = f.service.job(job)
        self.assertEqual(info['status'], 'error' if error else 'done', info)
        self.assertEqual(info.get('error'), error)
        return info.get('result')

    def check_clean(self):
        # Reopen the store as a fresh worker without losing the volatile bell.
        f, ctx = self.f, self.ctx
        f.store = f.service.store = Store(f.store.durable, f.store.run)
        actions = f.lab.actions.copy()
        for elapsed in (60, 60, 60, 86401):
            ctx.tick(elapsed)
            self.assertFalse(self.collect())
            self.assertFalse(f.store.path(self.request, False).exists())
            self.assertNotIn('notice_reset', f.store.read(f.key))
            for file in n._files(f.key):
                self.assertFalse(f.store.path(*file).exists(), file)
            self.assertEqual(f.lab.actions, actions)
            ctx.sent.assert_called_once()

    def remove(self, fault):
        f, ctx = self.f, self.ctx
        with inaccessible(f.store.path(ctx.bell, True)) if fault else nullcontext() as seen:
            self.worker('release')
            self.worker('remove')
        self.assertFalse(f.service.rows())
        if fault:
            self.assertTrue({'lstat', 'open'} <= seen)
            self.assertEqual(f.store.read(self.request).get('id'), f.key)
            self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)
        self.check_clean()

    def test_remove_last_profile(self):
        self.remove(False)

    def test_remove_last_profile_with_inaccessible_bell(self):
        self.remove(True)

    def disable(self, pending_catalog=False):
        f, ctx = self.f, self.ctx
        f.edit(notify_channels=[])
        with inaccessible(f.store.path(ctx.key, False)) as seen:
            self.assertEqual(self.worker('activate')['decision'], 'notifications_applied')
        self.assertTrue({'lstat', 'open'} <= seen)
        if pending_catalog:
            self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)
            self.assertFalse(f.store.read(ctx.bell, True))
        else:
            self.assertFalse(self.collect())
        self.assertEqual(f.store.read(ctx.key)['problem'], 'timeout')
        f.edit(notify_channels=['native', 'ntfy'])

    def reenable(self, fault):
        self.disable()
        f = self.f
        with inaccessible(f.store.path(self.ctx.key, False)) if fault else nullcontext():
            self.assertEqual(self.worker('activate')['decision'], 'notifications_applied')
        self.assertEqual(f.eng().p['notify_channels'], ['native', 'ntfy'])
        f.restart()
        f.service.tick(boot=True)
        self.check_clean()

    def test_reenable_after_lookup_recovers(self):
        self.reenable(False)

    def test_reenable_before_lookup_recovers(self):
        self.reenable(True)

    def test_no_identity_and_no_unlink_keeps_policy_disabled_until_retry(self):
        self.disable()
        f, ctx = self.f, self.ctx
        with inaccessible(f.store.path(ctx.key, False)), ctx.block(ctx.key):
            self.worker('activate', 'internal_error')
        self.assertEqual(f.eng().p['notify_channels'], [])
        self.assertEqual(f.store.read(ctx.key)['problem'], 'timeout')
        f.lab.now += 5
        self.assertEqual(self.worker('activate')['decision'], 'notifications_applied')
        self.check_clean()

    def test_new_same_second_incident_and_catalog_before_previous_ack(self):
        f, ctx = self.f, self.ctx
        f.lab.stale = True
        with f.store.lock(f.key):
            n.dispatch(f.eng(), 'catalog_warning', 'catalog_network')
        with ctx.block(ctx.catalog):
            self.disable(pending_catalog=True)
            with inaccessible(f.store.path(ctx.key, False)):
                self.assertEqual(self.worker('activate')['decision'], 'notifications_applied')
            self.assertIn('notice_reset', f.store.read(f.key))
            with f.store.lock(f.key):
                n.dispatch(f.eng(), 'watchdog', 'timeout')
                n.dispatch(f.eng(), 'catalog_warning', 'catalog_network')
            current = [f.store.read(key, True) for key in (ctx.bell, ctx.catalog)]
        self.assertEqual([bell['reason'] for bell in current], ['timeout', 'catalog_network'])
        self.assertEqual([bell['time'] for bell in current], [f.lab.now] * 2)
        for _ in range(3):
            ctx.tick()
            self.assertNotIn('notice_reset', f.store.read(f.key))
            self.assertEqual([f.store.read(key, True) for key in (ctx.bell, ctx.catalog)], current)
            self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)
            self.assertEqual(ctx.sent.call_count, 4)

    def test_no_model_confirmation_defers_removal(self):
        f, ctx = self.f, self.ctx
        with ctx.block(ctx.bell):
            self.worker('release')
        native = f.service.native

        def unavailable(op, **args):
            if op == 'list' and not f.lab.rows:
                raise ValueError('invalid_model')
            return native(op, **args)

        with patch.object(f.service, 'native', unavailable):
            self.worker('remove')
            f.service.finish_removed_notices()
        self.assertFalse(f.service.rows())
        with f.store.lock(f.key):
            ctx.tick()
        self.assertEqual(f.store.read(self.request).get('id'), f.key)
        self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)
        self.check_clean()

    def test_failed_remove_does_not_authorize_cleanup(self):
        f, ctx = self.f, self.ctx
        with ctx.block(ctx.bell):
            self.worker('release')
        native = f.service.native

        def reject(op, **args):
            if op == 'remove':
                raise ValueError('revision_changed')
            return native(op, **args)

        with patch.object(f.service, 'native', reject):
            self.worker('remove', 'revision_changed')
        self.assertIn(f.key, f.service.rows())
        f.service.finish_removed_notices()
        self.assertFalse(f.store.read(self.request))
        self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)
        self.check_clean()

    def test_restored_row_and_unrelated_catalog_survive_old_request(self):
        f, ctx = self.f, self.ctx
        restored = f.eng().row
        other = copy.deepcopy(restored)
        other['id'], server, peer = (str(uuid.uuid4()) for _ in range(3))
        for profile in (other['draft'], other['active']):
            profile.update(id=other['id'], server=server, peer=peer, source_alias='OTHER')
        with ctx.block(ctx.bell):
            self.worker('release')
        f.lab.rows[other['id']] = other
        with f.store.lock(other['id']):
            eng = f.service.engine(other)
            n.dispatch(eng, 'catalog_warning', 'catalog_network')
        catalog = f.store.read(n._catalog_bell(eng), True)
        with ctx.block(ctx.bell):
            self.worker('remove')
        self.assertTrue(f.store.read(self.request))
        f.lab.stale = True
        f.lab.rows[f.key] = dict(restored, rev=uuid.uuid4().hex)
        with f.store.lock(f.key):
            n.dispatch(f.eng(), 'watchdog', 'wan_down')
        current = f.store.read(ctx.bell, True)
        self.assertEqual(current['reason'], 'wan_down')
        for _ in range(3):
            ctx.tick()
            self.assertFalse(f.store.read(self.request))
            self.assertEqual(f.store.read(ctx.bell, True), current)
            self.assertEqual(f.store.read(n._catalog_bell(eng), True), catalog)
            self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)
            self.assertEqual(ctx.sent.call_count, 3)

    def failed_intent(self, action, after):
        f, ctx = self.f, self.ctx
        if action == 'activate':
            self.disable()
        with ctx.block(ctx.key if action == 'activate' else ctx.bell):
            if action == 'remove':
                self.worker('release')
            write = f.store.write

            def fail(key, value, volatile=False):
                if not volatile and key == (self.request if action == 'remove' else f.key):
                    if after:
                        write(key, value, volatile)
                    raise PermissionError
                write(key, value, volatile)

            with patch.object(f.store, 'write', fail):
                self.worker(action, 'internal_error')
        self.assertIn(f.key, f.service.rows())
        if action == 'activate':
            self.assertEqual(f.eng().p['notify_channels'], [])
        self.check_clean()

    def test_removal_intent_write_failed(self):
        self.failed_intent('remove', False)

    def test_removal_intent_ack_lost(self):
        self.failed_intent('remove', True)

    def test_reenable_intent_write_failed(self):
        self.failed_intent('activate', False)

    def test_reenable_intent_ack_lost(self):
        self.failed_intent('activate', True)

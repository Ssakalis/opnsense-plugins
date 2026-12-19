"""Profile removal after the native change, including the last row and a reboot."""
import copy
import unittest
from unittest.mock import patch
import uuid

import notifications
from storage import Store
import test_engine
import test_notice_reenable
import test_notice_retirement
import test_notifications


class RemovedProfileData(unittest.TestCase):
    def setUp(self):
        self.ctx = ctx = test_notice_retirement.NoticeRetirement()
        self.addCleanup(ctx.doCleanups)
        ctx.setUp()
        self.f = f = ctx.f
        self.receipt = 'remove-notices-' + f.key
        self.paths = {'durable': (f.key, False), 'runtime': (f.key, True), 'alarm': ('alert-' + f.key, True)}
        f.edit(watchdog=True, interval=1)
        self.worker('activate')
        f.lab.fail = ['timeout']
        self.worker('watchdog', 'timeout')
        self.collect = test_notifications.native_collector(self, ctx.eng, lambda: f.lab.now)
        self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)
        self.worker('release')
        self.assertFalse(self.collect())
        self.released = f.service.rows()[f.key]
        self.assertFalse(self.released['active'])
        self.before = self.records()
        self.assertTrue(self.before['durable']['history'])
        self.assertTrue(self.before['runtime']['watchdog'])
        self.assertEqual(self.before['alarm'], {'code': 'timeout'})
        self.actions = f.lab.actions.copy()
        self.native = self.enterContext(patch.object(f.service, 'native', wraps=f.service.native))

    def worker(self, action, error=None):
        f = self.f
        job = f.service.enqueue(action, dict(id=f.key, rev=f.eng().row['rev']))
        f.service.worker(job)
        result = f.service.job(job)
        self.assertEqual(result['status'], 'error' if error else 'done', result)
        self.assertEqual(result.get('error'), error)
        return job

    def records(self):
        store = self.f.store
        return {name: store.read(*path) for name, path in self.paths.items() if store.path(*path).exists()}

    def crash(self):
        f = self.f
        with (patch.object(f.lab, 'crash', 'remove'),
              patch.object(notifications, 'dispatch', side_effect=test_engine.Crash),
              self.assertRaises(test_engine.Crash)):
            self.worker('remove')
        self.assertFalse(f.service.rows())
        self.assertEqual(self.records(), self.before)
        self.assertEqual(f.store.read(self.receipt).get('id'), f.key)

    def verify(self, remaining=None, restored=False):
        f = self.f
        f.store = f.service.store = Store(f.store.durable, f.store.run)
        for delay in (60, 60, 60, 86401):
            self.ctx.tick(delay)
            self.assertEqual(f.key in f.service.rows(), restored)
            self.assertFalse(f.store.path(self.receipt, False).exists())
            self.assertEqual(self.records(), remaining or {})
            self.assertEqual(f.lab.actions, self.actions)
            self.ctx.sent.assert_called_once()
        operations = [c.args[0] for c in self.native.call_args_list if c.args[0] not in ('list', 'inventory')]
        self.assertEqual(operations, ['remove'])
        self.assertFalse(self.collect())

    def test_completed_remove_preserves_queryable_job(self):
        f = self.f
        job = self.worker('remove')
        self.assertFalse(self.records())
        self.assertFalse(f.store.path(self.receipt, False).exists())
        self.ctx.tick()
        self.assertEqual(f.service.request('job', {'job': job})['status'], 'done')
        self.verify()

    def test_exit_after_model_commit(self):
        self.crash()
        self.verify()

    def test_restored_uuid_with_new_revision(self):
        self.crash()
        self.f.lab.rows[self.f.key] = dict(self.released, rev=uuid.uuid4().hex)
        self.verify(self.before, restored=True)

    def unlink_error(self, target, *, after=False, repeat=False):
        f = self.f
        write = f.store.write
        attempts = []

        def error(name, value, volatile=False):
            if value is None and (name, volatile) == self.paths[target] and (repeat or not attempts):
                attempts.append(name)
                if after:
                    write(name, value, volatile)
                raise PermissionError
            write(name, value, volatile)

        with patch.object(f.store, 'write', error):
            job = self.worker('remove')
            self.assertFalse(f.service.rows())
            for n in range(4 if repeat else 1):
                if n:
                    self.ctx.tick()
                self.assertEqual(len(attempts), n + 1)
                self.assertEqual(self.records(), {} if after else {target: self.before[target]})
                self.assertEqual(f.store.read(self.receipt).get('id'), f.key)
                self.assertEqual(f.service.job(job)['status'], 'done')
        self.verify()

    def test_durable_unlink(self):
        self.unlink_error('durable')

    def test_runtime_unlink(self):
        self.unlink_error('runtime')

    def test_alarm_unlink(self):
        self.unlink_error('alarm')

    def test_repeated_durable_failure_does_not_block_runtime_files(self):
        self.unlink_error('durable', repeat=True)

    def test_durable_unlink_ack_lost(self):
        self.unlink_error('durable', after=True)

    def test_boot_with_empty_runtime(self):
        self.crash()
        f = self.f
        f.restart()
        self.assertEqual(self.records(), {'durable': self.before['durable']})
        f.service.tick(boot=True)
        self.assertFalse(self.records())
        self.assertFalse(f.store.read(self.receipt))
        self.verify()

    def test_model_unreadable_on_worker_and_retry_then_locked(self):
        f = self.f
        native = f.lab.native

        def unavailable(op, **args):
            if op == 'list' and not f.lab.rows:
                raise ValueError('invalid_model')
            return native(op, **args)

        self.native.side_effect = unavailable
        self.worker('remove')
        f.service.finish_removed_notices()
        self.native.side_effect = None
        with f.store.lock(f.key):
            self.ctx.tick()
        self.assertEqual(self.records(), self.before)
        self.assertEqual(f.store.read(self.receipt).get('id'), f.key)
        self.verify()

    def test_failed_model_change_does_not_authorize_later_cleanup(self):
        f = self.f

        def reject(op, **args):
            if op == 'remove':
                raise ValueError('revision_changed')
            return f.lab.native(op, **args)

        self.native.side_effect = reject
        self.worker('remove', 'revision_changed')
        self.native.side_effect = None
        f.service.finish_removed_notices()
        self.assertFalse(f.store.path(self.receipt, False).exists())
        self.assertEqual(f.service.rows()[f.key], self.released)
        del f.lab.rows[f.key]
        self.verify(self.before)

    def test_lost_receipt_ack_cannot_delete_new_records(self):
        f = self.f
        with self.ctx.block(self.receipt):
            self.worker('remove')
        self.assertFalse(self.records())
        self.assertEqual(f.store.read(self.receipt).get('id'), f.key)
        # Replacing a file with the same bytes in the same model second still
        # creates a new file. Neither these records nor a new bell are ours.
        for name, (key, volatile) in self.paths.items():
            f.store.write(key, self.before[name], volatile)
        f.store.write(self.ctx.bell, dict(time=f.lab.now, event='problem', reason='timeout'), True)
        f.service.finish_removed_notices()
        self.assertTrue(f.store.path(self.ctx.bell, True).exists())
        self.assertEqual(self.collect()['mullvadrotator']['statusCode'], 0)
        f.store.write(self.ctx.bell, None, True)
        self.verify(self.before)

    def test_replaced_runtime_survives_while_old_durable_and_alarm_are_removed(self):
        self.crash()
        f = self.f
        f.store.write(f.key, self.before['runtime'], True)
        self.verify({'runtime': self.before['runtime']})

    def test_no_cleanup_under_a_later_recovery_journal(self):
        self.crash()
        f = self.f
        for prefix in ('journal-', 'gate-', 'guard-'):
            name = prefix + f.key
            f.store.write(name, {'pending': True})
            self.ctx.tick()
            self.assertEqual(f.store.read(name), {'pending': True})
            self.assertEqual(self.records(), self.before)
            self.assertTrue(f.store.read(self.receipt))
            f.store.write(name, None)
        self.verify()

    def test_second_profile_and_unrelated_files_survive(self):
        self.crash()
        f = self.f
        other = copy.deepcopy(self.released)
        key = other['id'] = str(uuid.uuid4())
        other['draft'].update(id=key, server=str(uuid.uuid4()), peer=str(uuid.uuid4()), source_alias='OTHER')
        f.lab.rows[key] = other
        backup = f.store.durable / 'config.xml.bak'
        backup.write_bytes(b'backup')
        for name, (path, volatile) in self.paths.items():
            f.store.write(path.replace(f.key, key), self.before[name], volatile)
        with f.store.lock(key):
            self.ctx.tick()
        self.assertFalse(self.records())
        self.assertFalse(f.store.read(self.receipt))
        self.assertEqual(f.service.rows()[key], other)
        for name, (path, volatile) in self.paths.items():
            self.assertEqual(f.store.read(path.replace(f.key, key), volatile), self.before[name])
        self.assertEqual(backup.read_bytes(), b'backup')
        self.assertEqual(f.lab.actions, self.actions)
        self.ctx.sent.assert_called_once()

    def test_missing_alarm_is_not_authority_to_delete_later_alarm(self):
        f = self.f
        f.store.write('alert-' + f.key, None, True)
        with self.ctx.block(self.receipt):
            self.worker('remove')
        self.assertTrue(f.store.read(self.receipt))
        f.store.write('alert-' + f.key, self.before['alarm'], True)
        self.verify({'alarm': self.before['alarm']})

    def test_inaccessible_alarm_replacement_after_model_commit(self):
        f = self.f
        path = f.store.path(*self.paths['alarm'])
        with test_notice_reenable.inaccessible(path) as seen:
            self.worker('remove')
        self.assertTrue({'lstat', 'open'} <= seen)
        self.assertEqual(self.records(), {'alarm': self.before['alarm']})
        self.assertTrue(f.store.read(self.receipt))
        f.store.write('alert-' + f.key, self.before['alarm'], True)
        self.verify({'alarm': self.before['alarm']})

    def legacy_receipt(self, age):
        f = self.f
        f.store.write(self.receipt, dict(id=f.key, rev=self.released['rev']))
        del f.lab.rows[f.key]
        bell = dict(time=f.lab.now, event='problem', reason='timeout')
        f.store.write(self.ctx.bell, bell, True)
        version = notifications._version
        _, created = version(f.store, self.receipt, False)

        def observed(store, name, volatile):
            # Two file writes may share a filesystem tick in CI.
            current = version(store, name, volatile)
            if name == self.ctx.bell and current:
                current[1] = created - age
            return current

        with patch.object(notifications, '_version', observed):
            self.ctx.tick()
        self.assertEqual(f.store.read(self.ctx.bell, True), {} if age > 0 else bell)
        self.assertFalse(f.store.read(self.receipt))
        self.assertEqual(self.records(), self.before)

    def test_old_notice_only_receipt_does_not_authorize_data_deletion(self):
        self.legacy_receipt(1)

    def test_legacy_receipt_does_not_own_a_newer_bell(self):
        self.legacy_receipt(-1)

    def test_legacy_receipt_does_not_own_an_ambiguous_bell(self):
        self.legacy_receipt(0)

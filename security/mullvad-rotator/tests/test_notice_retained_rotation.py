"""A verified rotation may overtake cleanup of a retained 0.6.11 warning."""
from contextlib import contextmanager, nullcontext
import unittest
from unittest.mock import patch

import notifications as n
import test_engine
import test_notice_retained


class RotationAfterRecovery(unittest.TestCase):
    def setUp(self):
        self.prior = prior = test_notice_retained.RetainedNotice()
        self.addCleanup(prior.doCleanups)
        prior.setUp()
        self.j = prior.j
        self.f = self.j.f

    @contextmanager
    def unavailable(self, fault):
        j = self.j
        target = j.bell if fault == 'bell' else j.key
        operation = 'read' if fault == 'read' else 'write'
        original = getattr(j.store, operation)
        faults = []

        def blocked(name, *args, **kwargs):
            if name == target:
                faults.append(name)
                raise PermissionError
            return original(name, *args, **kwargs)

        with patch.object(j.store, operation, blocked):
            yield faults

    def verified(self):
        j, f = self.j, self.f
        state = f.engine().state
        self.assertEqual(state['commit'], state['closed']['tx'])
        self.assertFalse(state.get('critical') or state.get('critical_tx') or f.gate.pending())
        self.assertFalse(j.store.read(j.eng.journal))
        self.assertEqual(state['good'], f.lab.values)
        return state['commit']

    def rotate(self):
        f = self.f
        before = self.verified()
        peer = f.lab.values.copy()
        f.lab.now += 5
        job = f.service.request('rotate', dict(id=f.key, rev=f.engine().row['rev']))['job']
        f.service.worker(job)
        outcome = f.service.job(job)
        self.assertEqual(outcome['status'], 'done', outcome)
        self.assertTrue(outcome['result']['verified'])
        self.assertNotEqual(f.lab.values, peer)
        self.assertNotEqual(self.verified(), before)

    def settle(self, expected=None, *, sends=1):
        j, f = self.j, self.f
        commit = self.verified()
        j.actions, j.trace = f.lab.actions.copy(), f.gate.trace.copy()
        j.steady(expected or {}, sends, attempts=len(f.lab.attempts))
        self.assertEqual(self.verified(), commit)
        if sends == 1:
            j.sent.assert_called_once()
            self.assertNotIn('problem', j.store.read(j.key))
        self.assertEqual(n.status(f.engine()), j.last)
        self.assertNotIn('local_journal', j.store.read(j.key))
        self.assertNotIn('journal', j.store.read(j.key))
        self.assertNotIn('pending_notice_owners', f.engine().state)

    def exercise(self, replace, fault, through_rotation=True, rotations=1):
        j = self.j
        with self.unavailable(fault) as failures:
            if replace:
                j.replace_journal()
            else:
                j.resume()
        self.assertTrue(failures)
        self.assertEqual(self.verified() != j.tx, replace)
        j.assert_status(self.prior.original)
        owners = self.f.engine().state.get('pending_notice_owners', [])
        self.assertLessEqual(len(owners), 2)
        with self.unavailable(fault) if through_rotation else nullcontext():
            for _ in range(rotations):
                self.rotate()
                if through_rotation:
                    self.assertEqual(self.f.engine().state.get('pending_notice_owners', []), owners)
        self.assertEqual(len(self.f.lab.attempts), 1 + int(replace) + rotations)
        if through_rotation:
            j.assert_status(self.prior.original)
        self.settle()

    def test_control_resume_read(self):
        self.exercise(False, 'read', False)

    def test_control_resume_write(self):
        self.exercise(False, 'write', False)

    def test_control_replace_read(self):
        self.exercise(True, 'read', False)

    def test_control_replace_write(self):
        self.exercise(True, 'write', False)

    def test_control_replace_bell(self):
        self.exercise(True, 'bell')

    def test_fault_resume_read(self):
        self.exercise(False, 'read')

    def test_fault_resume_write(self):
        self.exercise(False, 'write')

    def test_fault_replace_read(self):
        self.exercise(True, 'read')

    def test_fault_replace_write(self):
        self.exercise(True, 'write')

    def test_fault_resume_bell(self):
        self.exercise(False, 'bell')

    def test_resume_then_three_rotations(self):
        self.exercise(False, 'write', rotations=3)

    def test_replace_then_three_rotations(self):
        self.exercise(True, 'read', rotations=3)

    def test_foreign_tx_same_time_and_reason(self):
        j = self.j
        other = dict(self.prior.original, tx='b' * 32)
        j.store.write(j.bell, other, True)
        with self.unavailable('read'):
            j.replace_journal()
            self.rotate()
        self.settle(other)

    def test_foreign_tx_with_storage_back_before_rotation(self):
        j = self.j
        with self.unavailable('write'):
            j.resume()
        other = dict(self.prior.original, tx='b' * 32)
        j.store.write(j.bell, other, True)
        self.rotate()
        self.settle(other)

    def test_selected_rotation_cannot_displace_foreign_warning(self):
        j, f = self.j, self.f
        with self.unavailable('read'):
            j.replace_journal()
        other = dict(self.prior.original, tx='b' * 32)
        j.store.write(j.bell, other, True)
        f.lab.rows[f.key]['active']['notify_events'].append('rotation')
        self.rotate()
        j.last = n.status(f.engine())
        self.assertEqual(j.last, dict(event='rotation', time=f.lab.now, delivered=['ntfy'], failed=['native']))
        self.settle(other, sends=2)

    def test_silent_rotation_preserves_newer_test_notice(self):
        j = self.j
        with self.unavailable('read'):
            j.replace_journal()
        j.last = n.dispatch(self.f.engine(), 'notify_test')
        secondary = j.store.read(j.bell, True)['notice']
        self.assertEqual(secondary['event'], 'test')
        self.rotate()
        self.settle(secondary, sends=2)

    def test_rotation_after_upgrade_with_0613_replacement_receipt(self):
        j, f = self.j, self.f
        with self.unavailable('read'):
            j.replace_journal()
            # 0.6.13 stored the held parent ID only in the terminal receipt.
            state = j.store.read(f.key)
            state.pop('pending_notice_owners', None)
            state['closed']['notice_owners'] = [j.tx]
            j.store.write(f.key, state)
            self.rotate()
        self.settle()

    def test_subsequent_rollback_keeps_the_first_verified_owner(self):
        j, f = self.j, self.f
        with self.unavailable('read'):
            j.resume()
            self.rotate()
            commit = self.verified()
            f.lab.fail = [None, 'timeout'] * 8
            f.lab.now += 5
            job = f.service.request('rotate', dict(id=f.key, rev=f.engine().row['rev']))['job']
            f.service.worker(job)
        self.assertEqual(f.service.job(job)['error'], 'timeout')
        state = f.engine().state
        self.assertEqual(state['commit'], commit)
        self.assertNotEqual(state['closed']['tx'], commit)
        self.assertEqual(state['good'], f.lab.values)
        self.assertFalse(state.get('critical') or f.gate.pending() or j.store.read(j.eng.journal))
        j.actions, j.trace = f.lab.actions.copy(), f.gate.trace.copy()
        j.steady({}, 1, attempts=len(f.lab.attempts))

    def test_independent_problem_while_bell_unwritable(self):
        j = self.j
        with self.unavailable('bell'):
            j.resume()
            self.rotate()
            j.last = n.dispatch(self.f.engine(), 'watchdog', 'timeout')
        self.assertEqual(j.last['failed'], ['native'])
        j.assert_status(self.prior.original)
        self.f.service.tick()
        newer = j.store.read(j.bell, True)
        self.assertEqual((newer['reason'], newer['time']), ('timeout', j.last['time']))
        self.settle(newer, sends=2)

    def test_interrupted_recovery_before_unlink(self):
        j, f = self.j, self.f
        write = j.store.write

        def interrupted(name, data, volatile=False):
            if name == j.eng.journal and data is None:
                raise test_engine.Crash()
            write(name, data, volatile)

        with patch.object(j.store, 'write', interrupted), self.assertRaises(test_engine.Crash):
            j.resume()
        eng = f.engine()
        self.assertEqual(eng.state['commit'], eng.read_journal()['next_rev'])
        actions, trace = f.lab.actions.copy(), f.gate.trace.copy()
        with self.unavailable('read'):
            with j.store.lock(f.key):
                f.service.run_profile(eng, 'recover', dict(rev=eng.row['rev']))
            self.assertEqual((f.lab.actions, f.gate.trace), (actions, trace))
            self.rotate()
        self.settle()

    def test_lost_ack_after_retiring_boolean(self):
        j = self.j
        write = j.store.write

        def interrupted(name, data, volatile=False):
            write(name, data, volatile)
            if name == j.key:
                raise test_engine.Crash()

        with patch.object(j.store, 'write', interrupted), self.assertRaises(test_engine.Crash):
            j.resume()
        self.assertNotIn('journal', j.store.read(j.key))
        j.assert_status(self.prior.original)
        with self.unavailable('bell'):
            self.rotate()
        self.settle()

    def interrupt_ack(self, after):
        j, f = self.j, self.f
        with self.unavailable('read'):
            j.resume()
            self.rotate()
        original = j.store.read(f.key)
        write = j.store.write

        def interrupted(name, data, volatile=False):
            if name == f.key and not volatile and 'pending_notice_owners' not in data:
                if after:
                    write(name, data, volatile)
                raise test_engine.Crash()
            write(name, data, volatile)

        with patch.object(j.store, 'write', interrupted), self.assertRaises(test_engine.Crash):
            f.service.tick()
        j.assert_status({})
        self.assertEqual(original.pop('pending_notice_owners'), [j.tx])
        self.assertEqual('pending_notice_owners' in j.store.read(f.key), not after)
        self.settle()
        self.assertEqual(j.store.read(f.key), original)

    def test_interrupted_before_cleanup_ack(self):
        self.interrupt_ack(False)

    def test_interrupted_after_cleanup_ack(self):
        self.interrupt_ack(True)

    def test_failed_replacement_then_resume_child(self):
        j = self.j
        self.f.lab.fail = ['exit_mismatch']
        with self.assertRaisesRegex(ValueError, 'reassign_failed'):
            j.replace_journal()
        child = self.f.engine().read_journal()['next_rev']
        j.store.write(j.bell, dict(self.prior.original, tx=child), True)
        with self.unavailable('read'):
            self.f.lab.now += 3601
            self.f.service.resume_journal(self.f.key, j.case.args['rev'])
            self.assertEqual(self.verified(), child)
            self.rotate()
        self.settle()

    def test_failed_resume_then_replace_with_changed_reason(self):
        j = self.j
        self.f.lab.fail = ['exit_mismatch']
        with self.assertRaisesRegex(ValueError, 'commit_unverified'):
            j.resume()
        j.store.write(j.key, dict(j.store.read(j.key), local_journal=self.prior.data['local']))
        j.store.write(j.bell, self.prior.data['changed'], True)
        with self.unavailable('write'):
            j.replace_journal()
            self.rotate()
        self.settle()

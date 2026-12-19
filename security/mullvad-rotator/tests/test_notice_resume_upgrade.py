"""A direct 0.6.13 console resume can precede the first post-upgrade tick."""
from contextlib import nullcontext
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import notifications as n
import test_notice_retained_rotation


class ResumeUpgrade(unittest.TestCase):
    def setUp(self):
        self.x = x = test_notice_retained_rotation.RotationAfterRecovery()
        self.addCleanup(x.doCleanups)
        x.setUp()
        self.j, self.f = x.j, x.f
        self.data = json.loads(Path(__file__).with_name('resume-0613.json').read_text())
        self.assertEqual(self.data['commit'], 'cee5ba81247c39fc8d02e6cf01f4f38b50ed7eae')

    def restore(self, fault):
        j, f = self.j, self.f
        record = j.store.read(j.key)
        self.assertIs(record['journal'], True)
        with self.x.unavailable(fault) as failures:
            j.resume()
        self.assertTrue(failures)
        self.assertEqual(self.x.verified(), j.tx)
        # Reuse the original 0.6.10 and 0.6.11 records. Only the terminal
        # receipt and (on a failed unlink) the local marker come from 0.6.13.
        state = j.store.read(f.key)
        self.assertEqual(self.data['closed']['tx'], j.tx)
        state['closed'] = self.data['closed']
        state.pop('pending_notice_owners', None)
        j.store.write(f.key, state)
        if fault == 'bell':
            record = dict(last=j.last, commit=j.tx, local_journal=self.data['local'])
        j.store.write(j.key, record)
        j.assert_status(self.x.prior.original)
        self.assertEqual(n.status(f.engine()), j.last)

    def exercise(self, fault, *, available=False, early=False, rotations=1, foreign=False):
        self.restore(fault)
        x, f, j = self.x, self.f, self.j
        alarm = x.prior.original
        if foreign:
            alarm = dict(alarm, tx='b' * 32)
            j.store.write(j.bell, alarm, True)
        f.lab.now += 60
        with nullcontext() if available else x.unavailable(fault):
            if not early:
                f.service.tick(boot=True)
                j.assert_status({} if available and not foreign else alarm)
            for _ in range(rotations):
                x.rotate()
                self.assertLessEqual(len(f.engine().state.get('pending_notice_owners', [])), 2)
        self.assertEqual(len(f.lab.attempts), rotations + 1)
        if not available or foreign:
            j.assert_status(alarm)
        x.settle(alarm if foreign else {})

    def test_control_read(self):
        self.exercise('read', available=True)

    def test_control_write(self):
        self.exercise('write', available=True)

    def test_control_bell(self):
        self.exercise('bell', available=True)

    def test_foreign_tx_same_time_and_reason(self):
        self.exercise('read', foreign=True)

    def test_foreign_tx_local_marker(self):
        self.exercise('bell', foreign=True)

    def test_fault_read(self):
        self.exercise('read')

    def test_fault_write(self):
        self.exercise('write')

    def test_fault_bell(self):
        self.exercise('bell')

    def test_read_recovers_before_first_tick(self):
        self.exercise('read', available=True, early=True)

    def test_write_recovers_before_first_tick(self):
        self.exercise('write', available=True, early=True)

    def test_bell_recovers_before_first_tick(self):
        self.exercise('bell', available=True, early=True)

    def test_second_rotation(self):
        self.exercise('write', rotations=2)

    def test_second_rotation_local_marker(self):
        self.exercise('bell', rotations=2)

    def test_empty_runtime_after_reboot(self):
        self.restore('bell')
        for path in self.j.store.run.iterdir():
            path.unlink()
        self.f.lab.now += 60
        self.f.service.tick(boot=True)
        self.j.assert_status({})
        self.x.rotate()
        self.x.settle()

    def test_local_marker_cannot_claim_different_timestamp(self):
        self.restore('bell')
        other = dict(self.x.prior.original, time=self.f.lab.now)
        self.j.store.write(self.j.bell, other, True)
        self.x.rotate()
        self.x.settle(other)

    def test_no_reassignment_proof(self):
        self.restore('read')
        state = self.j.store.read(self.f.key)
        state['closed'].pop('replaced')
        self.j.store.write(self.f.key, state)
        with self.x.unavailable('read'):
            self.x.rotate()
        self.x.settle(self.x.prior.original)

    def test_wrong_predecessor_target(self):
        self.restore('write')
        state = self.j.store.read(self.f.key)
        state['closed']['replaced']['target'] = 'f' * 64
        self.j.store.write(self.f.key, state)
        with self.x.unavailable('write'):
            self.x.rotate()
        self.x.settle(self.x.prior.original)

    def test_intervening_timeout(self):
        self.restore('bell')
        with self.x.unavailable('bell'):
            self.x.rotate()
            self.j.last = n.dispatch(self.f.engine(), 'watchdog', 'timeout')
        self.j.assert_status(self.x.prior.original)
        self.f.service.tick()
        newer = self.j.store.read(self.j.bell, True)
        self.assertEqual((newer['reason'], newer['time']), ('timeout', self.j.last['time']))
        self.x.settle(newer, sends=2)

    def test_release_after_direct_resume(self):
        self.restore('bell')
        f = self.f
        job = f.service.request('release', dict(id=f.key, rev=f.engine().row['rev']))['job']
        f.service.worker(job)
        self.assertEqual(f.service.job(job)['status'], 'done')
        self.assertFalse(f.engine().row['active'])
        self.assertFalse(self.j.store.read(self.j.eng.journal))
        self.j.assert_status({})
        self.j.sent.assert_called_once()

    def test_unrelated_rotation_with_same_timestamp(self):
        self.restore('read')
        x, f, j = self.x, self.f, self.j
        old = j.store.read(j.key)
        f.service.tick(boot=True)
        j.assert_status({})
        f.lab.now -= 5
        x.rotate()
        unrelated = x.verified()
        # A regular rotation carries the prior relay proof, even in the same
        # second. A retained 0.6.13 bell must belong to the actual reassign.
        alarm = dict(x.prior.original, tx=unrelated)
        j.store.write(j.bell, alarm, True)
        j.store.write(j.key, old)
        with x.unavailable('read'):
            x.rotate()
        x.settle(alarm)

    def test_retention_can_expire_before_rotation(self):
        self.restore('read')
        state = self.j.store.read(self.f.key)
        state['history'] = []
        self.j.store.write(self.f.key, state)
        with self.x.unavailable('read'):
            self.x.rotate()
        self.x.settle()

    def test_bell_unreadable_during_handoff(self):
        self.restore('read')
        j = self.j
        original = j.store.read

        def unavailable(name, *args, **kwargs):
            if name in (j.key, j.bell):
                raise PermissionError
            return original(name, *args, **kwargs)

        with patch.object(j.store, 'read', unavailable):
            self.x.rotate()
        j.assert_status(self.x.prior.original)
        self.x.settle()

    def test_ordinary_rotation_does_not_retain_a_retired_owner(self):
        self.restore('read')
        self.f.service.tick(boot=True)
        self.j.assert_status({})
        self.x.rotate()
        self.assertNotIn('pending_notice_owners', self.f.engine().state)
        self.x.settle()

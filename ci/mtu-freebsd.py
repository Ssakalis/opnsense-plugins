"""Exercise the rotation engine against a real wg device in a disposable VNET jail.

The OPNsense model, probes and Mullvad relays are fixtures. MTU reads and
writes go through the FreeBSD kernel, including the rollback path.
"""
import os
from pathlib import Path
import re
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'security/mullvad-rotator/tests'))
from test_quantum import ProtectedRotation


def ifconfig(*args):
    return subprocess.check_output(['/sbin/ifconfig', *args], text=True, timeout=5).strip()


def mtu():
    return int(re.search(r'\bmtu (\d+)\b', ifconfig('wg7')).group(1))


class KernelMTU(ProtectedRotation):
    def native(self, op, **args):
        if op in ('inventory', 'check', 'mtu'):
            self.lab.runtime_mtu = mtu()
        result = self.lab.native(op, **args)
        if op == 'repair':
            # Simulate the targeted wg_start action on this jail's wg7 only.
            self.assertEqual(args['profile']['instance'], 7)
            ifconfig('wg7', 'up')
        if op == 'mtu':
            self.assertEqual(args['profile']['instance'], 7)
            self.assertEqual(mtu(), args['before'])
            ifconfig('wg7', 'mtu', str(args['after']))
            self.assertEqual(mtu(), args['after'])
        return result

    def test_runtime_mtu(self):
        self.assertEqual(ifconfig('-l'), 'lo0')
        ifconfig('wg', 'create', 'name', 'wg7')
        self.addCleanup(ifconfig, 'wg7', 'destroy')
        ifconfig('wg7', 'mtu', '1420', 'up')
        self.lab.mtu = self.lab.runtime_mtu = 1420
        self.service.native = self.native
        self.review()
        self.assertEqual(mtu(), 1420)
        self.act('activate')
        self.assertEqual(mtu(), 1280)
        self.act('rotate')
        self.assertEqual(mtu(), 1280)

        # Observe a real down/up transition. The PF plan and peer are fixtures.
        original = self.lab.check
        failures = []

        def detect_down(*args, **kwargs):
            if 'wg7' not in ifconfig('-l', '-u').split():
                failures.append(True)
                return dict(verified=False, time=self.lab.now, status='failed',
                            reason='interface_down', exit_status='unchecked')
            return original(*args, **kwargs)

        self.lab.now += 600
        self.lab.check = detect_down
        before = self.engine().row['guard']
        ifconfig('wg7', 'down')
        self.assertEqual(self.act('rotate')['decision'], 'rescued')
        self.assertEqual(len(failures), 2)
        self.assertIn('wg7', ifconfig('-l', '-u').split())
        self.assertEqual(self.engine().row['guard'], before)
        self.assertEqual(mtu(), 1280)
        self.lab.check = original

        # A fresh native start reapplies the configured MTU and loses the session.
        ifconfig('wg7', 'mtu', '1420')
        self.lab.running = False
        self.service.tick(boot=True)
        job, = self.jobs
        self.service.worker(job)
        self.assertEqual(self.service.job(job)['status'], 'done')
        self.assertEqual(mtu(), 1280)

        # A native configure can leave the effective MTU in place.
        for changes, expected in ((dict(multihop=False), 1420), (dict(multihop=True), 1280),
                                  (dict(quantum=False), 1420)):
            self.assertTrue(self.edit(**changes)['ok'])
            self.review()
            self.act('activate')
            self.assertEqual(mtu(), expected)

        self.assertTrue(self.edit(quantum=True, attempts=1)['ok'])
        self.review()
        writes = self.lab.actions.count('mtu')
        self.lab.fail = ['exit_mismatch']
        with self.assertRaisesRegex(ValueError, 'exit_mismatch'):
            self.act('activate')
        self.assertEqual(self.lab.actions.count('mtu'), writes + 2)
        self.assertEqual(mtu(), 1420)


if __name__ == '__main__':
    if (sys.argv[1:] != ['--disposable-guest'] or not sys.platform.startswith('freebsd') or os.geteuid() != 0
            or subprocess.check_output(['/sbin/sysctl', '-n', 'security.jail.jailed']).strip() != b'1'
            or subprocess.check_output(['/sbin/sysctl', '-n', 'kern.vm_guest']).strip() == b'none'):
        sys.exit('Requires a root shell in a disposable FreeBSD VNET jail')
    result = unittest.TextTestRunner(verbosity=2).run(KernelMTU('test_runtime_mtu'))
    sys.exit(not result.wasSuccessful())

"""Consume original d1f4a55 records without loading the old workers or touching a live system."""
import json
from pathlib import Path
from unittest.mock import patch
import unittest

import notifications as n
import test_notifications


class NoticeUpgrade(unittest.TestCase):
    def replay(self, name):
        data = json.loads(Path(__file__).with_name('upgrade-0610.json').read_text())
        self.assertEqual(data['commit'], 'd1f4a558f04b28012a53b22a0825f54cf10e961e')
        item = data[name]
        f = test_notifications.NotificationFlow()
        f.setUp()
        self.addCleanup(f.doCleanups)
        eng = f.eng
        eng.key = item['id']
        eng.journal = 'journal-' + eng.key
        eng.guard_pending = lambda: False
        f.now = item['now'] + 60
        eng.store.write(n._key(eng), item['notified'])
        if item['bell']:
            eng.store.write(n._bell(eng), item['bell'], True)
        if item['receipt']:
            eng.store.write(n._closed_guard(eng), item['receipt'])
        return f, item

    def test_existing_records_reconcile_once(self):
        for name in ('open', 'pending', 'prior', 'guard', 'missing'):
            with self.subTest(name=name):
                f, item = self.replay(name)
                e = f.eng
                with e.store.lock(e.key):
                    n.reconcile(e)
                    with patch.object(e.store, 'write', wraps=e.store.write) as writes:
                        n.reconcile(e)
                        writes.assert_not_called()
                bell = e.store.read(n._bell(e), True)
                state = e.store.read(n._key(e))
                self.assertEqual(n.status(e), item['notified']['last'])
                self.assertFalse(e.store.read(n._closed_guard(e)))
                self.assertNotIn('guard', state)
                self.assertNotIn('local_recovery', state)
                self.assertNotIn('prior_warnings', state)
                if name in ('pending', 'prior'):
                    self.assertNotIn('problem', state)
                    self.assertEqual((bell['event'], bell['time'], bell['incident_seconds']),
                                     ('recovery', item['now'], 120 if name == 'prior' else 60))
                else:
                    cause = 'tunnel_unresponsive' if name == 'guard' else 'timeout'
                    self.assertEqual((bell['event'], bell['time'], bell['reason']),
                                     ('problem', item['notified']['problem_at'], cause))
                    self.assertEqual(state['problem'], cause)
                f.external.assert_not_called()

    def test_old_warning_without_a_receipt_never_proves_recovery(self):
        f, item = self.replay('open')
        e = f.eng
        e.store.write(n._key(e), None)
        f.now += 86401
        for _ in range(2):
            n.reconcile(e)
            self.assertEqual(e.store.read(n._bell(e), True), item['bell'])
        f.external.assert_not_called()

    def test_first_cause_change_preserves_exact_unreplaced_legacy_warning(self):
        f, item = self.replay('open')
        e = f.eng
        write = e.store.write

        def unavailable(key, *args):
            if key == n._bell(e):
                raise OSError
            write(key, *args)

        with patch.object(e.store, 'write', unavailable):
            for reason in ('wan_down', 'slow', 'exit_mismatch'):
                n.dispatch(e, 'watchdog', reason)
                f.now += 60
            e.live['watchdog'] = dict(status='healthy')
            n.dispatch(e, 'watchdog')
        self.assertEqual(e.store.read(n._bell(e), True), item['bell'])
        for _ in range(2):
            n.reconcile(e)
            self.assertEqual(e.store.read(n._bell(e), True), f.external.call_args.args[1])
            self.assertEqual(f.external.call_count, 4)

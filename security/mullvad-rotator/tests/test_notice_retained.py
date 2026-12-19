"""An old held journal and a rebuilt 0.6.11 bell can survive together."""
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import notifications as n
import test_engine
import test_notice_legacy


class RetainedNotice(unittest.TestCase):
    def setUp(self):
        self.old = test_notice_legacy.LegacyJournal()
        self.addCleanup(self.old.doCleanups)
        self.old.setUp()
        self.j = j = self.old.j
        self.data = data = json.loads(Path(__file__).with_name('retained-0611.json').read_text())
        self.assertEqual(data['commit'], '795da9e5b7e0d6c461274b6af8376c6b58153c37')
        self.assertEqual(data['source'], 'd1f4a558f04b28012a53b22a0825f54cf10e961e')
        self.assertIs(j.store.read(j.key)['journal'], True)
        self.original = data['bell']
        self.assertEqual(self.original, dict(j.store.read(j.bell, True), tx=j.tx))
        j.store.write(j.bell, self.original, True)
        j.assert_status(self.original)

    def test_resume_before_tick(self):
        self.old.finish(False)

    def test_resume_after_tick(self):
        self.j.f.service.tick()
        self.old.finish(False)

    def test_replace_before_tick(self):
        self.old.finish(True)

    def test_replace_after_tick(self):
        self.j.f.service.tick()
        self.old.finish(True)

    def test_foreign_tx_same_time_and_reason(self):
        other = dict(self.original, tx='b' * 32)
        self.j.store.write(self.j.bell, other, True)
        self.old.finish(True, other)

    def test_missing_volatile_bell(self):
        self.j.store.write(self.j.bell, None, True)
        self.old.finish(True)

    def test_rejected_console_confirmation_and_challenge(self):
        j = self.j
        args = (j.f.key, j.case.args['rev'])
        offer = j.f.service.inspect_journal(*args)
        for confirm, error in ((False, 'invalid_request'), (True, 'journal_changed')):
            with self.assertRaisesRegex(ValueError, error):
                j.f.service.replace_journal(*args, 'wrong', offer['catalog'], {}, confirm=confirm)
            self.assertEqual(j.f.engine().read_journal()['next_rev'], j.tx)
            self.assertIs(j.store.read(j.key)['journal'], True)
            j.assert_status(self.original)
            self.assertEqual(n.status(j.f.engine()), j.last)
            j.sent.assert_called_once()

    def test_failed_replacement_rebuilds_child(self):
        j = self.j
        j.f.lab.fail = ['exit_mismatch']
        with self.assertRaisesRegex(ValueError, 'reassign_failed'):
            j.replace_journal()
        j.assert_status(self.original)
        child = j.f.engine().read_journal()
        self.assertNotEqual(child['next_rev'], j.tx)
        j.f.service.tick()
        current = j.store.read(j.bell, True)
        self.assertEqual((current['tx'], current['time']), (child['next_rev'], child['time']))
        j.assert_status(current)
        self.assertEqual(n.status(j.f.engine()), j.last)
        j.sent.assert_called_once()
        j.replace_journal()
        j.steady({}, 1, attempts=3)

    def test_failed_attempt_then_success_before_tick(self):
        j = self.j
        j.f.lab.fail = ['exit_mismatch']
        with self.assertRaisesRegex(ValueError, 'reassign_failed'):
            j.replace_journal()
        j.assert_status(self.original)
        j.replace_journal()
        j.steady({}, 1, attempts=3)

    def failed_while_offline(self, operation, *, tick=False, foreign=False, through_success=False):
        j = self.j
        original = getattr(j.store, operation)
        alert = self.original
        if foreign:
            alert = dict(alert, tx='f' * 32)
            j.store.write(j.bell, alert, True)

        def offline(key, *args, **kwargs):
            if key == j.key:
                raise PermissionError
            return original(key, *args, **kwargs)

        with patch.object(j.store, operation, offline):
            j.f.lab.fail = ['exit_mismatch']
            with self.assertRaisesRegex(ValueError, 'reassign_failed'):
                j.replace_journal()
            j.assert_status(alert)
            child = j.f.engine().read_journal()
            self.assertEqual(child['parent']['next_rev'], j.tx)
            if through_success:
                j.replace_journal()
        if tick:
            j.f.lab.now += 60
            j.f.service.tick()
            if foreign:
                j.assert_status(alert)
            else:
                warning = j.store.read(j.bell, True)
                self.assertEqual((warning['tx'], warning['time']), (child['next_rev'], child['time']))
                j.assert_status(warning)
        if not through_success:
            j.replace_journal()
        self.assertFalse(j.store.read(j.eng.journal))
        j.steady(alert if foreign else {}, 1, attempts=3)
        self.assertNotIn('problem', j.store.read(j.key))

    def test_failed_attempt_with_unreadable_marker_then_replace(self):
        self.failed_while_offline('read')

    def test_failed_attempt_with_unwritable_marker_then_tick_and_replace(self):
        self.failed_while_offline('write', tick=True)

    def test_marker_unavailable_across_failed_and_successful_replacements(self):
        self.failed_while_offline('read', through_success=True)

    def test_failed_attempt_with_foreign_retained_bell(self):
        self.failed_while_offline('write', tick=True, foreign=True)

    def cancel_retry(self, blocked):
        j = self.j
        j.f.lab.fail = ['exit_mismatch']
        with self.assertRaisesRegex(ValueError, 'reassign_failed'):
            j.replace_journal()
        child = j.f.engine().read_journal()
        native = j.f.service.native

        def interrupt(op, **args):
            if op == 'write':
                raise test_engine.Crash()
            return native(op, **args)

        with patch.object(j.f.service, 'native', interrupt), self.assertRaises(test_engine.Crash):
            j.replace_journal()
        self.assertEqual(j.f.engine().read_journal()['phase'], 'prepared')
        args = (j.f.key, j.case.args['rev'])
        j.assert_status(self.original)
        if blocked:
            failures = []
            with j.unavailable(failures):
                j.f.service.resume_journal(*args)
            self.assertEqual(failures, ['problem'])
            j.assert_status(self.original)
        else:
            j.f.service.resume_journal(*args)
            state = j.store.read(j.key)
            self.assertIsInstance(state['journal'], dict)
            stamp = n._stamp(j.f.engine(), state['journal']['lineage'], child['next_rev'],
                             self.original['reason'], child['time'])
            j.assert_status(dict(self.original, tx=child['next_rev'], time=child['time'], stamp=stamp))
        self.assertEqual(j.f.engine().read_journal()['next_rev'], child['next_rev'])
        self.assertEqual(n.status(j.f.engine()), j.last)
        j.f.lab.now += 3601
        j.f.service.resume_journal(*args)
        self.assertFalse(j.store.read(j.eng.journal))
        self.assertEqual(j.f.engine().state['commit'], child['next_rev'])
        j.actions, j.trace = j.f.lab.actions.copy(), j.f.gate.trace.copy()
        j.steady({}, 1, attempts=2)

    def test_cancel_unwritten_retry_then_resume_previous_attempt(self):
        self.cancel_retry(False)

    def test_cancel_unwritten_retry_with_inaccessible_bell(self):
        self.cancel_retry(True)

    def retained_child(self, repeat):
        j = self.j
        j.f.lab.fail = ['exit_mismatch']
        with self.assertRaisesRegex(ValueError, 'reassign_failed'):
            j.replace_journal()
        child = j.f.engine().read_journal()
        self.assertEqual(child['parent']['next_rev'], j.tx)
        # 0.6.11 also rebuilt the current child with the original alert time.
        warning = dict(self.original, tx=child['next_rev'])
        j.store.write(j.bell, warning, True)
        self.assertIs(j.store.read(j.key)['journal'], True)
        if repeat:
            j.f.lab.fail = ['exit_mismatch']
            with self.assertRaisesRegex(ValueError, 'reassign_failed'):
                j.replace_journal()
        j.assert_status(warning)
        j.replace_journal()
        self.assertFalse(j.store.read(j.eng.journal))
        j.steady({}, 1, attempts=4 if repeat else 3)

    def test_retained_child_before_first_tick(self):
        self.retained_child(False)

    def test_retained_child_across_additional_failed_replacement(self):
        self.retained_child(True)

    def changed_reason(self, *, foreign=False, blocked=False):
        j = self.j
        j.f.lab.fail = ['exit_mismatch']
        with self.assertRaisesRegex(ValueError, 'commit_unverified'):
            j.resume()
        state = j.store.read(j.key)
        self.assertIs(state['journal'], True)
        self.assertEqual(state['problem'], 'reassign_failed')
        warning = self.data['changed']
        self.assertEqual((warning['tx'], warning['reason']), (j.tx, 'manual_required'))
        if foreign:
            warning = dict(warning, tx='f' * 32)
        j.store.write(j.key, dict(state, local_journal=self.data['local']))
        j.store.write(j.bell, warning, True)
        j.assert_status(warning)
        if not blocked:
            self.old.finish(True, warning if foreign else None)
            return
        failures = []
        with j.unavailable(failures):
            j.replace_journal()
        self.assertEqual(failures, [None])
        j.assert_status(warning)
        j.steady({}, 1, attempts=2)

    def test_retained_changed_reason(self):
        self.changed_reason()

    def test_retained_changed_reason_with_lost_unlink(self):
        self.changed_reason(blocked=True)

    def test_retained_changed_reason_foreign_tx(self):
        self.changed_reason(foreign=True)

    def deferred(self, operation, *, bell=False, crash=False):
        j = self.j
        original = getattr(j.store, operation)
        faults = []

        def blocked(key, *args, **kwargs):
            if key == (j.bell if bell else j.key):
                faults.append(key)
                if crash:
                    original(key, *args, **kwargs)
                    raise test_engine.Crash()
                raise PermissionError
            return original(key, *args, **kwargs)

        with patch.object(j.store, operation, blocked):
            if crash:
                with self.assertRaises(test_engine.Crash):
                    j.replace_journal()
                j.actions, j.trace = j.f.lab.actions.copy(), j.f.gate.trace.copy()
            else:
                j.replace_journal()
        self.assertTrue(faults)
        self.assertFalse(j.store.read(j.eng.journal))
        self.assertEqual(j.f.engine().state['closed']['tx'], j.f.engine().state['commit'])
        if not crash:
            j.assert_status(self.original)
        j.steady({}, 1, attempts=2)
        self.assertNotIn('problem', j.store.read(j.key))
        self.assertNotIn('local_journal', j.store.read(j.key))

    def test_notified_unreadable(self):
        self.deferred('read')

    def test_notified_unwritable(self):
        self.deferred('write')

    def test_bell_unwritable(self):
        self.deferred('write', bell=True)

    def test_crash_after_bell_unlink(self):
        self.deferred('write', bell=True, crash=True)

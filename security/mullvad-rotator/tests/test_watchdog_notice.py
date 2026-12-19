"""Crash boundaries for local recovery of the profile bell. No network access."""
import unittest
from unittest.mock import patch

import notifications as n
from storage import Store
import test_engine
import test_notifications


class RecoveryBell(unittest.TestCase):
    def incident(self, announce=True, reason='timeout'):
        self.f = f = test_notifications.NotificationFlow()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.eng = eng = f.eng
        eng.guard_pending = lambda: False
        eng.journal = 'journal-' + eng.key
        self.key, self.bell = n._key(eng), n._bell(eng)
        if not announce:
            f.p['notify_events'] = ['problem']
        eng.live['watchdog'] = dict(status='failed', reason=reason)
        n.dispatch(eng, 'watchdog')
        self.warning = eng.store.read(self.bell, True)
        f.now += 60
        eng.live['watchdog'] = dict(status='healthy')
        self.closed = f.now

    def interrupt(self, error=OSError, after=False):
        write = self.eng.store.write

        def fail(name, data, volatile=False):
            if name == self.bell:
                if after:
                    write(name, data, volatile)
                raise error()
            write(name, data, volatile)

        with patch.object(self.eng.store, 'write', fail):
            if error is test_engine.Crash:
                with self.assertRaises(error):
                    n.dispatch(self.eng, 'watchdog')
            else:
                n.dispatch(self.eng, 'watchdog')
        self.assertNotIn('problem', self.eng.store.read(self.key))

    def restart(self):
        self.eng.store = Store(self.f.path / 'conf', self.f.path / 'run')
        self.f.now += 60

    def test_crash_either_side_of_local_write_never_replays_external_delivery(self):
        for announce in (False, True):
            for after in (False, True):
                with self.subTest(announce=announce, after=after):
                    self.incident(announce)
                    self.interrupt(test_engine.Crash, after)
                    self.restart()
                    for _ in range(3):
                        n.reconcile(self.eng)
                        self.assertEqual(n.dispatch(self.eng, 'watchdog'), {})
                    current = self.eng.store.read(self.bell, True)
                    if announce:
                        self.assertEqual(current['event'], 'recovery')
                        self.assertEqual((current['time'], current['incident_seconds']), (self.closed, 60))
                    else:
                        self.assertFalse(current)
                    self.assertNotIn('local_recovery', self.eng.store.read(self.key))
                    self.f.external.assert_called_once()

    def test_repeated_local_errors_then_failure_acknowledging_the_cleanup(self):
        for announce in (False, True):
            with self.subTest(announce=announce):
                self.incident(announce)
                self.interrupt()
                self.restart()
                original = n.status(self.eng)
                store = self.eng.store
                with patch.object(store, 'write', side_effect=PermissionError):
                    for _ in range(3):
                        n.reconcile(self.eng)
                        self.assertEqual(store.read(self.bell, True), self.warning)
                write = store.write

                def unavailable(name, data, volatile=False):
                    if name == self.key:
                        raise OSError
                    write(name, data, volatile)

                with patch.object(store, 'write', unavailable):
                    n.reconcile(self.eng)
                current = store.read(self.bell, True)
                self.assertEqual(current, self.f.external.call_args.args[1] if announce else {})
                self.assertIn('local_recovery', store.read(self.key))
                with patch.object(store, 'write', wraps=write) as writes:
                    n.reconcile(self.eng)
                    n.reconcile(self.eng)
                    self.assertEqual([call.args[0] for call in writes.call_args_list], [self.key])
                self.assertEqual(n.status(self.eng), original)
                self.assertEqual(self.f.external.call_count, 1 + int(announce))

    def test_new_problem_in_the_same_second_supersedes_pending_recovery(self):
        for reason in ('timeout', 'exit_mismatch'):
            with self.subTest(reason=reason):
                self.incident()
                self.interrupt()
                self.eng.live['watchdog'] = dict(status='failed', reason=reason)
                n.dispatch(self.eng, 'watchdog')
                current = self.eng.store.read(self.bell, True)
                self.assertEqual((current['reason'], current['time']), (reason, self.closed))
                self.restart()
                n.reconcile(self.eng)
                self.assertEqual(self.eng.store.read(self.bell, True), current)
                self.assertNotIn('local_recovery', self.eng.store.read(self.key))
                self.assertEqual(self.f.external.call_count, 3)

    def check_causes(self, announce, *, separate=False, same_second=False):
        self.incident(announce)
        if same_second:
            self.f.now = self.warning['time']
        write = self.eng.store.write

        def unavailable(name, data, volatile=False):
            if name == self.bell:
                raise OSError
            write(name, data, volatile)

        with patch.object(self.eng.store, 'write', unavailable):
            if separate:
                n.dispatch(self.eng, 'watchdog')
                self.assertNotIn('problem', self.eng.store.read(self.key))
                self.f.now += 60
                n.reconcile(self.eng)
            n.dispatch(self.eng, 'watchdog', 'exit_mismatch')
            self.assertEqual(self.eng.store.read(self.key)['problem'], 'exit_mismatch')
            self.f.now += 60
            n.reconcile(self.eng)
            n.dispatch(self.eng, 'watchdog')
        closed = self.f.now
        self.assertEqual(self.eng.store.read(self.bell, True), self.warning)
        for _ in range(3):
            self.restart()
            n.reconcile(self.eng)
            self.assertEqual(n.dispatch(self.eng, 'watchdog'), {})
            current = self.eng.store.read(self.bell, True)
            if announce:
                self.assertEqual(current, self.f.external.call_args.args[1])
                self.assertEqual((current['event'], current['time'], current['incident_seconds']),
                                 ('recovery', closed, 60 if separate or same_second else 120))
            else:
                self.assertFalse(current)
            self.assertNotIn('local_recovery', self.eng.store.read(self.key))
            self.assertEqual(self.f.external.call_count, 2 + int(announce) * (1 + int(separate)))

    def test_cause_change_and_recovery_during_the_same_outage(self):
        for announce in (False, True):
            with self.subTest(announce=announce):
                self.check_causes(announce)

    def test_cause_change_with_identical_timestamp(self):
        for announce in (False, True):
            with self.subTest(announce=announce):
                self.check_causes(announce, same_second=True)

    def test_storage_outage_spanning_two_independent_incidents(self):
        for announce in (False, True):
            with self.subTest(announce=announce):
                self.check_causes(announce, separate=True)

    def test_only_the_actual_predecessor_of_a_failed_replacement_is_cleared(self):
        for rebuilt in (None, 'reconcile', 'deduplicate', 'ack_failed', 'ack_and_read_failed'):
            with self.subTest(rebuilt=rebuilt):
                self.incident()
                self.interrupt()
                self.restart()
                store = self.eng.store
                write = store.write

                def unavailable(name, data, volatile=False):
                    if name == self.bell:
                        raise OSError
                    write(name, data, volatile)

                with patch.object(store, 'write', unavailable):
                    n.dispatch(self.eng, 'watchdog', 'exit_mismatch')
                if rebuilt == 'reconcile':
                    n.reconcile(self.eng)
                elif rebuilt == 'deduplicate':
                    n.dispatch(self.eng, 'watchdog', 'exit_mismatch')
                elif rebuilt in ('ack_failed', 'ack_and_read_failed'):
                    def lose_ack(name, data, volatile=False):
                        if name == self.key:
                            raise OSError
                        write(name, data, volatile)

                    with patch.object(store, 'write', lose_ack):
                        n.reconcile(self.eng)
                if rebuilt:
                    self.assertEqual(store.read(self.bell, True)['reason'], 'exit_mismatch')
                    self.assertEqual('prior_warnings' in store.read(self.key), rebuilt.startswith('ack_'))
                self.f.now += 60
                read = store.read

                def unreadable(name, volatile=False):
                    if name == self.bell and rebuilt in ('reconcile', 'deduplicate', 'ack_and_read_failed'):
                        raise OSError
                    return read(name, volatile)

                with patch.object(store, 'write', unavailable), patch.object(store, 'read', unreadable):
                    n.dispatch(self.eng, 'watchdog', 'wan_down')
                    n.dispatch(self.eng, 'watchdog')
                if not rebuilt:
                    # The time lies inside the incident, but the cause never occurred.
                    unrelated = dict(self.warning, reason='inert_peer', time=self.f.now - 30)
                    store.write(self.bell, unrelated, True)
                self.restart()
                n.reconcile(self.eng)
                expected = self.f.external.call_args.args[1] if rebuilt else unrelated
                self.assertEqual(store.read(self.bell, True), expected)
                self.assertEqual(self.f.external.call_count, 5)

    def test_normalized_watchdog_failure_can_be_cleared(self):
        for announce in (False, True):
            with self.subTest(announce=announce):
                self.incident(announce, 'internal_error')
                self.assertEqual(self.warning['reason'], 'operation_failed')
                self.interrupt()
                self.restart()
                n.reconcile(self.eng)
                self.assertEqual(self.eng.store.read(self.bell, True),
                                 self.f.external.call_args.args[1] if announce else {})
                self.assertNotIn('local_recovery', self.eng.store.read(self.key))
                self.assertEqual(self.f.external.call_count, 1 + int(announce))

    def test_retry_requires_own_receipt_and_never_ages_out_open_problems(self):
        self.incident()
        self.interrupt()
        store = self.eng.store
        state = store.read(self.key)
        for invalid in (dict(id='other'), dict(reason='guard_unconfirmed'), dict(closed=True)):
            with self.subTest(invalid=invalid):
                store.write(self.key, dict(state, local_recovery=state['local_recovery'] | invalid))
                n.reconcile(self.eng)
                self.assertEqual(store.read(self.bell, True), self.warning)
        state.pop('local_recovery')
        store.write(self.key, state)
        self.f.now += 2 * 86400
        n.reconcile(self.eng)
        self.assertEqual(store.read(self.bell, True), self.warning)
        self.assertEqual(self.f.external.call_count, 2)

    def test_profile_tick_and_boot_reconcile_without_running_another_watchdog(self):
        for boot in (True, False):
            with self.subTest(boot=boot):
                case = test_engine.Transaction()
                self.addCleanup(case.doCleanups)
                case.setUp()
                row = case.lab.rows[case.key]
                row.update(active=dict(row['draft'], notify_channels=['native', 'ntfy'],
                                       schedule=False, watchdog=False), paused=False)
                self.eng = eng = case.eng()
                self.bell, self.key = n._bell(eng), n._key(eng)
                with patch.object(n, '_external', return_value=['ntfy']) as sent:
                    n.dispatch(eng, 'watchdog', 'timeout')
                    case.lab.now += 60
                    eng.live['watchdog'] = dict(status='healthy')
                    self.interrupt()
                    result = n.status(eng)
                    if boot:
                        case.restart()
                    for i in range(3):
                        case.lab.now += 60
                        case.service.tick(boot=boot and i == 0)
                        self.assertNotIn('local_recovery', case.store.read(self.key))
                        self.assertEqual(case.store.read(self.bell, True), {} if boot else sent.call_args.args[1])
                        self.assertEqual(n.status(case.eng()), result)
                    self.assertEqual(sent.call_count, 2)

    def test_retry_ignores_unrelated_profile_bells_and_catalogue(self):
        for reason in ('guard_unconfirmed', 'gate_states', 'exit_mismatch', 'timeout'):
            with self.subTest(reason=reason):
                self.incident()
                self.interrupt()
                store = self.eng.store
                current = dict(self.warning, reason=reason, time=self.closed + 1)
                store.write(self.bell, current, True)
                other = dict(self.warning, reason='catalog_network')
                store.write(n._catalog_bell(self.eng), other, True)
                self.restart()
                n.reconcile(self.eng)
                self.assertEqual(store.read(self.bell, True), current)
                self.assertEqual(store.read(n._catalog_bell(self.eng), True), other)
                self.assertEqual(self.f.external.call_count, 2)

    def test_newer_test_notice_is_visible_when_the_old_warning_is_removed(self):
        for announce in (False, True):
            with self.subTest(announce=announce):
                self.incident(announce)
                self.interrupt()
                self.f.now += 10
                n.dispatch(self.eng, 'notify_test')
                notice = self.f.external.call_args.args[1]
                self.assertEqual(notice['event'], 'test')
                self.restart()
                n.reconcile(self.eng)
                self.assertEqual(self.eng.store.read(self.bell, True), notice)
                self.assertEqual(n.status(self.eng)['event'], 'test')
                self.assertEqual(self.f.external.call_count, 2 + int(announce))

    def test_opt_out_or_pause_during_cleanup_does_not_create_a_recovery(self):
        for mode in ('paused', 'external', 'deselected'):
            with self.subTest(mode=mode):
                self.incident()
                self.interrupt()
                if mode == 'paused':
                    self.eng.row['paused'] = True
                elif mode == 'external':
                    self.f.p['notify_channels'] = ['ntfy']
                else:
                    self.f.p['notify_events'] = ['problem']
                n.reconcile(self.eng)
                self.assertFalse(self.eng.store.read(self.bell, True))
                self.assertNotIn('local_recovery', self.eng.store.read(self.key))
                self.assertEqual(self.f.external.call_count, 2)

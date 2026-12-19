"""Notification checks with local fixtures only. No token, socket or appliance required."""
import datetime
import errno
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src/opnsense/scripts/MullvadRotator'))
import notifications as n
from storage import Store

DEST = dict(host='events.example.org', address='93.184.216.34', path='/message', token='EXAMPLE_TOKEN')
ZONE = 'Europe/Berlin'


def native_collector(case, eng, clock=None):
    if not (os.environ.get('OPNSENSE_CORE') and shutil.which('php')):
        case.skipTest('requires core checkout and PHP')
    source = Path(os.environ['OPNSENSE_CORE']) / 'src/opnsense/mvc/app/library/OPNsense/System'
    work = tempfile.TemporaryDirectory()
    case.addCleanup(work.cleanup)
    target = Path(work.name) / 'System'
    status = target / 'Status'
    status.mkdir(parents=True)
    for file in ('AbstractStatus.php', 'SystemStatusCode.php', 'SystemStatus.php'):
        shutil.copyfile(source / file, target / file)
    cls = ROOT / 'src/opnsense/mvc/app/library/OPNsense/System/Status/MullvadRotatorStatus.php'
    (status / cls.name).write_text(cls.read_text().replace('/var/run/mullvadrotator', str(eng.store.run)))
    script = r"""
    require 'AbstractStatus.php';
    require 'SystemStatusCode.php';
    require 'SystemStatus.php';
    require 'Status/MullvadRotatorStatus.php';
    echo json_encode((new \OPNsense\System\SystemStatus())->collectStatus());
    """
    if clock:
        script = r"""
        namespace OPNsense\System\Status;
        function time() { return (int)$GLOBALS['argv'][1]; }
        """ + script

    def collect():
        args = [str(clock())] if clock else []
        result = subprocess.run(['php', '-r', script, *args], capture_output=True, check=True, cwd=target)
        return json.loads(result.stdout)
    return collect


class NotificationFlow(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name)
        self.p = n.DEFAULTS | dict(notify_channels=['native', 'ntfy'], name='PRIVATE_PROFILE_NAME')
        self.now = int(time.time())
        self.eng = SimpleNamespace(row=dict(active=self.p, draft={}, paused=False),
                                   live={}, state={}, key=str(uuid.uuid4()), now=lambda: self.now,
                                   store=Store(self.path / 'conf', self.path / 'run'))
        self.external = self.enterContext(patch.object(n, '_external', return_value=['ntfy']))
        self.log = self.enterContext(patch.object(n.syslog, 'syslog'))

    def check_initial(self, guard, local_fault=False, external_fault=False):
        from test_guard_transaction import GuardChanges

        case = GuardChanges()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.enable_alerts()
        t = case.t
        key = ('bell-' if guard else 'bell-catalog-') + t.key
        reason = 'guard_unconfirmed' if guard else 'catalog_network'
        initial = t.lab.now
        hits = []
        write = t.store.write

        def once(name, data, *args):
            if local_fault and name == key and not hits:
                hits.append(name)
                raise OSError('private notice details')
            write(name, data, *args)

        self.external.reset_mock()
        self.external.side_effect = TimeoutError('private message') if external_fault else None
        with patch.object(t.store, 'write', once):
            if guard:
                case.failure = 'partial'
                self.assertEqual(case.guard_worker(False)['error'], reason)
            else:
                n.dispatch(t.eng(), 'catalog_warning', reason)
        self.assertEqual(len(hits), int(local_fault))
        self.external.assert_called_once()
        channels, message = self.external.call_args.args
        self.assertEqual(channels, ['ntfy'])
        self.assertEqual(message, dict(event='problem', time=initial, reason=reason,
                                       profile=t.key[:8], message='Attention required (' + reason + ')'))
        failed = (['native'] if local_fault else []) + (['ntfy'] if external_fault else [])
        status = dict(event='problem', time=initial, failed=failed,
                      delivered=[x for x in ('native', 'ntfy') if x not in failed])
        self.assertEqual(n.status(t.eng()), status)
        self.assertEqual(bool(t.store.read(key, True)), not local_fault)
        with patch.object(t.lab, 'load', side_effect=ValueError('catalog_missing')):
            for boot in (False, True):
                if boot:
                    case.restart()
                for i in range(2):
                    t.lab.now += 60
                    t.service.tick(boot=boot and not i)
                    self.assertEqual(t.store.read(key, True), message)
                    self.assertEqual(n.status(t.eng()), status)
                    self.external.assert_called_once()
        self.assertNotIn('private', str(self.log.call_args_list))

    def test_control_guard(self):
        self.check_initial(True)

    def test_control_catalog(self):
        self.check_initial(False)

    def test_guard_lost_initial_native_write(self):
        self.check_initial(True, local_fault=True)

    def test_catalog_lost_initial_native_write(self):
        self.check_initial(False, local_fault=True)

    def test_external_only_failure_and_simultaneous_channel_failures(self):
        for guard in (True, False):
            for native in (True, False):
                with self.subTest(guard=guard, native=native):
                    self.check_initial(guard, native, True)

    def test_delivery_attempts_match_requested_channels_and_selection(self):
        self.p['notify_channels'] = ['native']
        self.assertEqual(n.dispatch(self.eng, 'watchdog', 'timeout')['delivered'], ['native'])
        self.external.assert_not_called()
        self.p['notify_channels'] = ['ntfy']
        self.assertEqual(n.dispatch(self.eng, 'catalog_warning', 'catalog_network')['delivered'], ['ntfy'])
        self.external.assert_called_once()
        self.assertFalse(self.eng.store.read(n._catalog_bell(self.eng), True))
        self.p.update(notify_events=[], notify_channels=['native', 'ntfy'])
        self.assertEqual(n.dispatch(self.eng, 'watchdog', 'wan_down'), {})
        self.external.assert_called_once()
        self.assertNotIn('native', n.status(self.eng)['failed'])
        self.eng.row['paused'] = True
        self.assertFalse(n.dispatch(self.eng, 'watchdog', 'failed'))
        self.external.assert_called_once()

    def test_test_and_summary_delivery_preserve_priority_when_native_fails(self):
        self.p['notify_summary'] = 'daily'
        self.now = int(datetime.datetime(2027, 3, 28, 8, tzinfo=ZoneInfo(ZONE)).timestamp())
        n.dispatch(self.eng, 'watchdog', 'timeout')
        bell = n._bell(self.eng)
        original = self.eng.store.read(bell, True)
        write = self.eng.store.write

        def readonly(name, *args):
            if name == bell:
                raise PermissionError
            return write(name, *args)

        for action in ('notify_test', 'summary'):
            with self.subTest(action=action), patch.object(self.eng.store, 'write', readonly):
                self.external.reset_mock()
                result = n.dispatch(self.eng, action, zone=ZONE)
                self.assertEqual(result['delivered'], ['ntfy'])
                self.assertEqual(result['failed'], ['native'])
                self.assertEqual(result, n.status(self.eng))
                self.assertEqual(self.eng.store.read(bell, True), original)
                self.external.assert_called_once()

    def test_incident_write_and_result_write_failures_are_distinct(self):
        from test_engine import Crash

        for fault in ('mark', 'marked', 'sent', 'result'):
            with self.subTest(fault=fault):
                n.clear(self.eng)
                self.external.reset_mock()
                self.eng.guard_pending = lambda: False
                self.eng.journal = 'journal-' + self.eng.key
                self.eng.catalog = SimpleNamespace(load=lambda now: (_ for _ in ()).throw(ValueError()))
                write = self.eng.store.write

                def interrupt(key, data, *args):
                    if key == n._key(self.eng):
                        if fault == 'mark':
                            raise PermissionError
                        if 'last' in data:
                            if fault == 'sent':
                                raise Crash()
                            if fault == 'result':
                                raise OSError
                    write(key, data, *args)
                    if key == n._key(self.eng) and fault == 'marked':
                        raise Crash()

                with patch.object(self.eng.store, 'write', interrupt):
                    if fault in ('marked', 'sent'):
                        with self.assertRaises(Crash):
                            n.dispatch(self.eng, 'catalog_warning', 'catalog_network')
                    else:
                        self.assertFalse(n.dispatch(self.eng, 'catalog_warning', 'catalog_network'))
                self.assertEqual(self.external.call_count, int(fault in ('sent', 'result')))
                self.assertFalse(n.status(self.eng))
                for _ in range(2):
                    n.reconcile(self.eng)
                self.assertEqual(bool(self.eng.store.read(n._catalog_bell(self.eng), True)), fault != 'mark')
                self.assertEqual(self.external.call_count, int(fault in ('sent', 'result')))

    def test_missing_manual_result_reports_failure_and_retains_cooldown(self):
        write = self.eng.store.write

        def lose_result(key, data, *args):
            if key == n._key(self.eng) and 'last' in data:
                raise OSError
            write(key, data, *args)

        with patch.object(self.eng.store, 'write', lose_result), self.assertRaisesRegex(ValueError, 'notify_failed'):
            n.dispatch(self.eng, 'notify_test')
        self.assertFalse(n.status(self.eng))
        with self.assertRaisesRegex(ValueError, 'notify_cooldown'):
            n.dispatch(self.eng, 'notify_test')
        self.external.assert_called_once()

    def test_failed_local_change_replaces_only_the_previous_ordinary_problem(self):
        self.eng.guard_pending = lambda: False
        self.eng.journal = 'journal-' + self.eng.key
        bell = n._bell(self.eng)
        store = self.eng.store
        write = store.write

        def unavailable(name, *args):
            if name == bell:
                raise OSError
            write(name, *args)

        n.dispatch(self.eng, 'watchdog', 'tunnel_unresponsive')
        previous = store.read(bell, True)
        self.now += 60
        with patch.object(store, 'write', unavailable):
            status = n.dispatch(self.eng, 'watchdog', 'exit_mismatch')
        self.assertEqual(status['failed'], ['native'])
        self.assertEqual(status['delivered'], ['ntfy'])
        self.assertEqual(store.read(bell, True), previous)
        for reason in ('guard_unconfirmed', 'gate_states', 'tunnel_unresponsive'):
            with self.subTest(reason=reason):
                old = dict(previous, reason=reason)
                write(bell, old, True)
                for _ in range(3):
                    self.now += 60
                    n.reconcile(self.eng)
                    expected = old
                    if reason == 'tunnel_unresponsive':
                        from guardops import checksum
                        external = self.external.call_args.args[1]
                        self.assertEqual(set(external), {'profile', 'message', 'time', 'event', 'reason'})
                        lineage = store.read(n._key(self.eng))['lineage']
                        self.assertRegex(lineage, r'^[0-9a-f]{32}$')
                        stamp = checksum([self.eng.key, lineage, 1, 'exit_mismatch', status['time']])
                        expected = dict(external, generation=1, stamp=stamp)
                    self.assertEqual(store.read(bell, True), expected)
                    self.assertEqual(n.status(self.eng), status)
                    self.assertEqual(self.external.call_count, 2)

    def test_strict_options_and_default_silence(self):
        self.assertFalse(n.validate({}))
        for invalid in [dict(notify_channels=['native'] * 2), dict(notify_channels=['https://example.org']),
                        dict(notify_summary='immediate'), dict(notify_events=[{}]), dict(notify_events='problem')]:
            self.assertEqual(list(n.validate(invalid)), list(invalid))
        self.eng.row.update(active=n.DEFAULTS, draft=self.p)
        n.dispatch(self.eng, 'rotate', error='timeout')
        self.assertFalse(self.external.called)
        self.assertFalse(n.status(self.eng))
        self.assertFalse(n.due(self.eng, ZONE))
        with self.assertRaisesRegex(ValueError, 'notify_disabled'):
            n.dispatch(self.eng, 'notify_test')

    def test_problem_dedup_reboot_and_recovery(self):
        self.eng.live['watchdog'] = dict(status='failed', reason='tunnel_unresponsive')
        self.assertEqual(n.dispatch(self.eng, 'watchdog')['event'], 'problem')
        self.assertEqual(n.status(self.eng)['delivered'], ['native', 'ntfy'])
        self.assertIn('tunnel_unresponsive', self.external.call_args.args[1]['message'])
        self.assertEqual(self.eng.store.read(n._bell(self.eng), True)['event'], 'problem')
        self.eng.store.write(n._bell(self.eng), None, True)
        self.now += 600
        n.dispatch(self.eng, 'watchdog')
        self.external.assert_called_once()
        self.assertEqual(self.eng.store.read(n._bell(self.eng), True)['event'], 'problem')
        self.eng.live['watchdog'] = dict(status='healthy', reason='ok')
        self.assertEqual(n.dispatch(self.eng, 'watchdog')['event'], 'recovery')
        self.assertEqual(self.external.call_args.args[1]['incident_seconds'], 600)
        self.assertEqual(n.dispatch(self.eng, 'watchdog'), {})
        self.assertEqual(self.external.call_count, 2)

    def test_native_guard_replay_uses_the_matching_timestamp_and_policy(self):
        self.eng.guard_pending = lambda: True
        n.dispatch(self.eng, 'rotate', error='timeout')
        self.now += 60
        n.dispatch(self.eng, 'guard', error='guard_unconfirmed')
        initial = self.eng.store.read(n._bell(self.eng), True)
        self.assertEqual(initial['time'], self.now)
        self.assertEqual(initial['reason'], 'guard_unconfirmed')
        self.now += 120
        self.eng.store.write(n._bell(self.eng), None, True)
        # Legacy warnings used the shared slot. Reconstruct only against a
        # validated still-open transaction, even if its marker is present.
        from guardops import GuardChange
        change = GuardChange(self.eng)
        change.job = dict(id=self.eng.key, before='a' * 32, after='b' * 32, restore='c' * 32,
                          old=dict(lan='lan', uplinks=['wan'], sources=['10.0.0.2']), time=initial['time'] - 10)
        change.stage('uncertain')
        job = self.eng.store.read(change.key)
        for paused, channels, events in [(True, ['native'], ['problem']), (False,['ntfy'],['problem']),
                                         (False, ['native'], ['recovery'])]:
            self.eng.row.update(paused=paused)
            self.p.update(notify_channels=channels, notify_events=events)
            n.reconcile(self.eng)
            self.assertFalse(self.eng.store.read(n._bell(self.eng), True))
        self.eng.store.write(change.key, dict(job, digest='invalid'))
        self.p['notify_events'] = ['problem']
        n.reconcile(self.eng)
        self.assertFalse(self.eng.store.read(n._bell(self.eng), True))
        self.eng.store.write(change.key, job)
        n.reconcile(self.eng)
        n.reconcile(self.eng)
        self.assertEqual(self.eng.store.read(n._bell(self.eng), True), initial)
        self.assertEqual(self.external.call_count, 2)

    def test_guard_recovery_preserves_watchdog_and_catalogue_incidents(self):
        from test_guard_transaction import GuardChanges
        case = GuardChanges()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.enable_alerts()
        eng = case.t.eng()
        eng.live['watchdog'] = dict(status='failed', reason='tunnel_unresponsive')
        n.dispatch(eng, 'watchdog')
        n.dispatch(eng, 'catalog_warning', error='catalog_network', zone=ZONE)
        original = eng.store.read(n._key(eng))
        watch = eng.store.read(n._bell(eng), True)
        catalogue = eng.store.read(n._catalog_bell(eng), True)
        case.failure = 'partial'
        case.t.lab.now += 30
        self.assertEqual(case.guard_worker(False)['error'], 'guard_unconfirmed')
        self.assertEqual(eng.store.read(n._bell(eng), True)['reason'], 'guard_unconfirmed')
        case.failure = None
        case.t.lab.now += 30
        self.assertEqual(case.guard_worker(True)['status'], 'done')
        current = eng.store.read(n._key(eng))
        for key in ('problem', 'problem_at', 'since', 'catalog'):
            self.assertEqual(current[key], original[key])
        self.assertEqual(eng.store.read(n._bell(eng), True), watch)
        self.assertEqual(eng.store.read(n._catalog_bell(eng), True), catalogue)
        self.assertEqual(self.external.call_count, 3)

    def test_journal_alert_survives_restart_until_verified_console_recovery(self):
        from test_reassign import Reassignment
        t = Reassignment()
        self.addCleanup(t.doCleanups)
        f = t.start(notify_channels=['native', 'ntfy'])
        f.lab.fail = ['exit_mismatch']
        self.assertEqual(t.request()['error'], 'reassign_failed')
        eng = f.engine()
        when = f.lab.now
        bell = n._bell(eng)
        first = eng.store.read(bell, True)
        self.assertEqual(first['reason'], 'reassign_failed')
        f.lab.now += 3601
        for iteration in range(2):
            for record in eng.store.run.glob('*.json'):
                record.unlink()
            f.service.tick(boot=True)
            f.service.tick()
            self.assertEqual(eng.store.read(bell, True), first)
            self.assertEqual(first['time'], when)
            self.external.assert_called_once()
        f.service.resume_journal(f.key, t.args['rev'])
        self.assertFalse(eng.store.read(bell, True))
        f.service.tick(boot=True)
        self.assertFalse(eng.store.read(bell, True))
        self.assertFalse(eng.store.read(n._key(eng)).get('problem'))
        self.external.assert_called_once()

    def test_uncertain_gate_needs_matching_journal_and_separate_catalogue_alert(self):
        from test_reassign import Reassignment
        t = Reassignment()
        self.addCleanup(t.doCleanups)
        f = t.start(notify_channels=['native', 'ntfy'])
        f.lab.fail = ['exit_mismatch']
        self.assertEqual(t.request()['error'], 'reassign_failed')
        eng = f.engine()
        bell = n._bell(eng)
        f.lab.stale = True
        n.dispatch(eng, 'catalog_warning', error='catalog_network', zone=ZONE)
        existing = eng.store.read(n._catalog_bell(eng), True)
        count = self.external.call_count
        for reason in ('gate_unconfirmed', 'gate_states', 'gate_scope'):
            eng.state.update(critical=reason, critical_tx='a'*32)
            eng.store.write(bell, None, True)
            eng.store.write(n._catalog_bell(eng), None, True)
            n.reconcile(eng)
            self.assertFalse(eng.store.read(bell, True))
            self.assertEqual(eng.store.read(n._catalog_bell(eng), True), existing)
            job = eng.read_journal()
            eng.state.update(critical_tx=job['next_rev'])
            n.reconcile(eng)
            self.assertEqual(eng.store.read(bell, True).get('reason'), reason)
            self.assertEqual(eng.store.read(bell, True)['time'], job['time'])
            self.assertEqual(self.external.call_count, count)

    def test_unreadable_catalogue_does_not_mask_peer_without_guard_change(self):
        from test_reassign import Reassignment

        case = Reassignment()
        self.addCleanup(case.doCleanups)
        f = case.start(notify_channels=['native', 'ntfy'])
        f.lab.fail = ['exit_mismatch']
        self.assertEqual(case.request()['error'], 'reassign_failed')
        eng = f.engine()
        self.assertFalse(eng.guard_pending())
        n.dispatch(eng, 'catalog_warning', error='catalog_network', zone=ZONE)
        bells = {k: eng.store.read(k, True) for k in (n._bell(eng), n._catalog_bell(eng))}
        for k in bells:
            eng.store.write(k, None, True)
        with patch.object(eng.catalog, 'load', side_effect=PermissionError()):
            for _ in range(3):
                n.reconcile(f.engine())
                self.assertEqual({k: eng.store.read(k, True) for k in bells}, bells)
                self.assertEqual(self.external.call_count, 2)

    def test_catalogue_warning_is_independent_of_watchdog_and_is_cleared_on_opt_out(self):
        n.dispatch(self.eng, 'catalog_warning', error='catalog_http', zone=ZONE)
        n.dispatch(self.eng, 'catalog_warning', error='catalog_network', zone=ZONE)
        self.assertEqual(self.external.call_count, 1)
        self.eng.live['watchdog'] = dict(status='healthy')
        n.dispatch(self.eng, 'watchdog')
        self.assertEqual(self.external.call_count, 1)
        self.assertEqual(self.eng.store.read('bell-catalog-' + self.eng.key, True)['reason'], 'catalog_http')
        self.p['notify_channels'] = []
        n.dispatch(self.eng, 'notifyapply')
        self.assertFalse(self.eng.store.read('bell-catalog-' + self.eng.key, True))
        self.assertFalse(self.eng.store.read(n._key(self.eng)))

    def test_repair_in_one_cycle_and_no_rotation_without_change(self):
        self.eng.live['watchdog'] = dict(status='healthy')
        self.eng.state.update(commit='verified', history=[dict(trigger='repair', decision='confirmed')])
        self.assertEqual(n.dispatch(self.eng, 'watchdog')['event'], 'recovery')
        self.p['notify_events'] = ['rotation']
        self.eng.state.update(commit='another', history=[dict(trigger='activate', decision='confirmed',
                                                              old=['a', 'b'], new=['a', 'b'])])
        self.assertFalse(n.dispatch(self.eng, 'activate'))
        self.eng.state.update(commit='switch', history=[dict(trigger='scheduled', decision='confirmed',
                                                            old=['a', 'b'], new=['b', 'c'])])
        self.assertEqual(n.dispatch(self.eng, 'scheduled')['event'], 'rotation')
        self.assertFalse(n.dispatch(self.eng, 'scheduled'))

    def test_paused_test_cooldown_and_cleanup(self):
        self.eng.row['paused'] = True
        self.assertFalse(n.dispatch(self.eng, 'watchdog', 'timeout'))
        self.assertEqual(n.dispatch(self.eng, 'notify_test')['event'], 'test')
        self.now += 59
        with self.assertRaisesRegex(ValueError, 'notify_cooldown'):
            n.dispatch(self.eng, 'notify_test')
        self.now += 1
        self.assertEqual(n.dispatch(self.eng, 'notify_test')['event'], 'test')
        for action in ('clear', 'remove', 'release', 'baseline'):
            n.dispatch(self.eng, action)
            self.assertFalse(n.status(self.eng))
            self.assertFalse(self.eng.store.read(n._bell(self.eng), True))
        self.assertEqual(self.external.call_count, 2)

    def test_calendar_summary_and_clock_rollback(self):
        self.p.update(notify_events=[], notify_summary='daily')
        self.now = int(datetime.datetime(2027, 3, 28, 8, tzinfo=ZoneInfo(ZONE)).timestamp())
        self.eng.state.update(history=[
            dict(time=self.now - 100, trigger='scheduled', decision='confirmed', old=['a', 'a'], new=['a', 'b']),
            dict(time=self.now - 200, trigger='repair', decision='confirmed'),
            dict(time=self.now - 300, trigger='watchdog', decision='rejected'),
            dict(time=self.now, decision='manual'),
            dict(time=self.now - 24 * 3600, decision='manual'),
        ])
        self.assertTrue(n.due(self.eng, ZONE))
        self.assertEqual(n.dispatch(self.eng, 'summary', zone=ZONE)['event'], 'summary')
        data = self.external.call_args.args[1]
        self.assertEqual(data['end'] - data['start'], 23 * 3600)
        self.assertEqual((data['changes'], data['repairs'], data['errors']), (1, 1, 1))
        self.assertFalse(n.due(self.eng, ZONE))
        n.dispatch(self.eng, 'summary', zone=ZONE)
        self.now -= 86400
        self.assertFalse(n.due(self.eng, ZONE))
        self.external.assert_called_once()
        self.p['notify_summary'] = 'weekly'
        self.now = int(datetime.datetime(2027, 4, 5, 7, 59, tzinfo=ZoneInfo(ZONE)).timestamp())
        self.assertFalse(n.due(self.eng, ZONE))
        self.now += 60
        self.assertTrue(n.due(self.eng, ZONE))
        self.eng.row['paused'] = True
        self.assertFalse(n.due(self.eng, ZONE))
        self.eng.row['paused'] = False
        self.now += 86400
        self.assertFalse(n.due(self.eng, ZONE))

    def test_delivery_failure_is_redacted_and_does_not_change_peer(self):
        self.external.side_effect = subprocess.TimeoutExpired('EXAMPLE_TOKEN', 4)
        self.eng.state['managed'] = {'serverport': 51820}
        result = n.dispatch(self.eng, 'rotate', error='SECRET_FAILED_TOKEN')
        self.assertEqual(result['delivered'], ['native'])
        self.assertEqual(result['failed'], ['ntfy'])
        self.assertEqual(self.eng.state, {'managed': {'serverport': 51820}})
        values = [str(self.log.call_args_list), str(self.external.call_args_list), json.dumps(result)]
        values += [path.read_text() for path in self.path.rglob('*.json')]
        self.assertNotRegex(str(values), 'TOKEN|PRIVATE_PROFILE_NAME|serverport')
        self.assertEqual(n.status(self.eng), result)
        self.assertEqual(stat.S_IMODE(self.eng.store.path(n._key(self.eng), False).stat().st_mode), 0o600)

    def test_active_only_and_no_false_recovery(self):
        self.p['notify_events'] = ['problem']
        n.dispatch(self.eng, 'scheduled', 'exit_mismatch')
        self.eng.live['watchdog'] = dict(status='cooldown', reason='grace')
        n.dispatch(self.eng, 'watchdog')
        self.external.assert_called_once()
        self.eng.live['watchdog'] = dict(status='healthy')
        n.dispatch(self.eng, 'watchdog')
        self.external.assert_called_once()
        self.assertFalse(self.eng.store.read(n._bell(self.eng), True))
        n.dispatch(self.eng, 'watchdog', 'tunnel_unresponsive')
        self.p['notify_channels'] = []
        n.dispatch(self.eng, 'activate')
        self.assertEqual(self.external.call_count, 2)
        self.assertFalse(n.status(self.eng))
        self.assertFalse(self.eng.store.read(n._bell(self.eng), True))

    def test_worker_and_tick_issue_only_active_channel_jobs(self):
        from main import Service
        from test_engine import Lab, PROFILE

        lab, jobs = Lab(), []
        lab.now = int(datetime.datetime(2027, 3, 29, 8, tzinfo=ZoneInfo(ZONE)).timestamp())
        service = Service(self.eng.store, lab.native, lab, lab, lambda: lab.now, jobs.append, audit=lab.audit)
        key = service.save(dict(PROFILE, notify_channels=['ntfy'], notify_summary='daily',
                                schedule=False, refresh_at='20:00'))['id']
        args = dict(id=key, rev=lab.rows[key]['rev'])
        with self.assertRaisesRegex(ValueError, 'invalid_request'):
            service.request('notifytest', dict(args, channel='ntfy'))
        with self.assertRaisesRegex(ValueError, 'invalid_action'):
            service.request('summary', args)
        service.worker(service.request('notifytest', args)['job'])
        self.assertEqual(service.job(jobs[-1])['error'], 'notify_disabled')
        self.external.assert_not_called()
        lab.rows[key].update(active=lab.rows[key]['draft'].copy(), paused=False)
        lab.rows[key]['draft']['notify_channels'] = ['webhook']
        service.tick()
        self.assertEqual(service.job(jobs[-1])['action'], 'summary')
        service.worker(jobs[-1])
        self.assertEqual(service.job(jobs[-1])['status'], 'done')
        self.assertEqual(self.external.call_args.args[0], ['ntfy'])
        self.assertEqual(self.external.call_args.args[1]['event'], 'summary')
        lab.now += 60
        service.tick()
        self.assertEqual(len(jobs), 2)
        service.worker(service.request('notifytest', args)['job'])
        self.assertEqual(service.job(jobs[-1])['result']['delivered'], ['ntfy'])
        lab.now += 10
        service.worker(service.request('notifytest', args)['job'])
        self.assertEqual(service.job(jobs[-1])['error'], 'notify_cooldown')
        self.assertFalse(lab.attempts)

    def native_collector(self):
        return native_collector(self, self.eng)

    def test_native_bell_core_collection_acl_location_and_escaping(self):
        collect = self.native_collector()
        self.assertFalse(collect())
        n.dispatch(self.eng, 'scheduled', 'exit_mismatch')
        result = collect()['mullvadrotator']
        self.assertEqual(result['location'], '/ui/mullvadrotator/index')
        self.assertTrue(result['persistent'])
        self.assertEqual(result['statusCode'], 0)
        n.dispatch(self.eng, 'notify_test')
        warning = collect()['mullvadrotator']
        self.assertEqual(warning['statusCode'], 0)
        self.assertGreater(len(warning['message']), len(result['message']))
        self.eng.store.write(n._bell(self.eng), dict(event='summary', time=self.now, changes='<script>'), True)
        result = collect()['mullvadrotator']
        self.assertEqual(result['statusCode'], 1)
        self.assertNotIn('<script>', result['message'])

    def check_watchdog_recovery(self, *, recovery, fault):
        collect = self.native_collector()
        eng = self.eng
        eng.guard_pending = lambda: False
        eng.journal = 'journal-' + eng.key
        self.p['notify_events'] = ['problem', 'recovery'] if recovery else ['problem']
        eng.live['watchdog'] = dict(status='failed', reason='timeout')
        initial = n.dispatch(eng, 'watchdog')
        self.assertEqual(initial, dict(event='problem', time=self.now, delivered=['native', 'ntfy'], failed=[]))
        warning = collect()['mullvadrotator']
        self.assertEqual((warning['statusCode'], warning['timestamp']), (0, self.now))

        self.now += 60
        restored = self.now
        eng.live['watchdog'] = dict(status='healthy', reason='ok')
        bell = n._bell(eng)
        write = eng.store.write
        failures = []

        def once(key, data, volatile=False):
            if fault and not failures and key == bell and volatile:
                failures.append(data and data['event'])
                raise OSError(errno.EIO, 'local bell unavailable')
            write(key, data, volatile)

        with patch.object(eng.store, 'write', once):
            result = n.dispatch(eng, 'watchdog')
        self.assertEqual(failures, ['recovery' if recovery else None] if fault else [])
        self.assertNotIn('problem', eng.store.read(n._key(eng)))
        if recovery:
            self.assertEqual(result, dict(event='recovery', time=restored,
                                          delivered=['ntfy'] if fault else ['native', 'ntfy'],
                                          failed=['native'] if fault else []))
        else:
            self.assertEqual(result, {})
        self.assertEqual([call.args[1]['event'] for call in self.external.call_args_list], self.p['notify_events'])
        snapshots = []
        if fault:
            self.assertEqual(collect()['mullvadrotator'], warning)
        else:
            snapshots.append(collect())
        for _ in range(3):
            self.now += 60
            n.reconcile(eng)
            self.assertEqual(n.dispatch(eng, 'watchdog'), {})
            snapshots.append(collect())
            self.assertEqual(n.status(eng), result or initial)
            self.assertEqual(self.external.call_count, 1 + int(recovery))
        for snapshot in snapshots:
            if recovery:
                notice = snapshot['mullvadrotator']
                self.assertEqual((notice['statusCode'], notice['timestamp']), (1, restored))
            else:
                self.assertFalse(snapshot)
        if recovery:
            self.assertEqual(eng.store.read(bell, True), self.external.call_args.args[1])
        else:
            self.assertFalse(eng.store.path(bell, True).exists())

    def test_watchdog_recovery_replaces_native_warning(self):
        self.check_watchdog_recovery(recovery=True, fault=False)

    def test_watchdog_recovery_removes_native_warning_when_deselected(self):
        self.check_watchdog_recovery(recovery=False, fault=False)

    def test_watchdog_recovery_retries_failed_native_update(self):
        self.check_watchdog_recovery(recovery=True, fault=True)

    def test_watchdog_recovery_retries_failed_native_unlink_when_deselected(self):
        self.check_watchdog_recovery(recovery=False, fault=True)


class ExternalSafety(unittest.TestCase):
    def test_destination_validation_rejects_nonpublic_addresses_and_injections(self):
        for addr in ('127.0.0.1', '169.254.169.254', '10.0.0.5', '::1', '::ffff:127.0.0.1',
                     'fe80::1%em0', '2002:7f00:1::', 'fc00::', 'ff02::1', 'example.org'):
            self.assertFalse(n._destination('webhook', dict(DEST, address=addr)))
        for row in (dict(host='user@example.org'), dict(host='foo\n.example.org'), dict(host='example.org:8080'),
                    dict(path='/../send'), dict(path='//example.org'), dict(path='/secret?token=TOKEN'),
                    dict(token='a\r\nAuthorization: second'), dict(other='unexpected')):
            self.assertFalse(n._destination('ntfy', DEST | row))
        self.assertTrue(n._destination('gotify', DEST))
        self.assertFalse(n._destination('gotify', dict(DEST, path='/topic')))
        self.assertTrue(n._destination('webhook', dict(DEST, address='2606:4700:4700::1111')))

    def test_reject_unsafe_credentials_and_accept_only_root_0600(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'notifications.json'
            path.write_text(json.dumps({'gotify': DEST, 'webhook': dict(DEST, host='bogus')}))
            with patch.object(n, 'CONFIG', path):
                path.chmod(0o644)
                self.assertEqual(n.available(), ['native'])
                path.chmod(0o600)
                trusted = dict(st_uid=0, st_nlink=1, st_mode=stat.S_IFREG | 0o600)
                with patch.object(n.os, 'fstat', return_value=SimpleNamespace(**trusted)):
                    self.assertEqual(n.available(), ['native', 'gotify'])
                with patch.object(n.os, 'fstat', return_value=SimpleNamespace(**dict(trusted, st_uid=1))):
                    self.assertEqual(n.available(), ['native'])
                renamed = path.rename(path.with_suffix('.orig'))
                path.symlink_to(renamed)
                self.assertEqual(n.available(), ['native'])

    def test_pinned_tls_without_dns(self):
        with patch.object(n.socket, 'socket') as sock, patch.object(n.ssl, 'create_default_context') as context, \
                patch.object(n.socket, 'getaddrinfo', side_effect=AssertionError):
            client = n._PinnedHTTPS(DEST)
            client.connect()
            sock.return_value.connect.assert_called_once_with((DEST['address'], 443))
            context.return_value.wrap_socket.assert_called_once_with(sock.return_value, server_hostname=DEST['host'])

    def test_channel_payloads_auth_and_no_redirects(self):
        event = dict(profile='abcdef12', event='problem', message='Example')
        for channel in n.CHANNELS[1:]:
            with patch.object(n, '_PinnedHTTPS') as http:
                client = http.return_value
                response = client.getresponse.return_value.__enter__.return_value
                response.status = 302
                self.assertFalse(n._send(channel, DEST, event))
                client.request.assert_called_once()
                self.assertEqual(client.request.call_args.args, ('POST', DEST['path']))
                params = client.request.call_args.kwargs
                self.assertNotIn(DEST['token'].encode(), params['body'])
                if channel == 'gotify':
                    self.assertEqual(params['headers']['X-Gotify-Key'], DEST['token'])
                    self.assertEqual(json.loads(params['body'])['message'], 'Example')
                else:
                    self.assertEqual(params['headers']['Authorization'], 'Bearer ' + DEST['token'])
                    if channel == 'ntfy':
                        self.assertEqual(params['body'], b'Example')
                    else:
                        self.assertEqual(json.loads(params['body']), event)
                response.status = 204
                self.assertTrue(n._send(channel, DEST, event))

    def test_mixed_delivery_and_child_budget(self):
        with patch.object(n, '_settings', return_value={'webhook': DEST, 'ntfy': DEST}), \
                patch.object(n, '_send', side_effect=lambda c, *_: c == 'webhook'):
            self.assertEqual(n._deliver(['ntfy', 'gotify', 'webhook'], {}), ['webhook'])
        with patch.object(n.subprocess, 'run', return_value=SimpleNamespace(stdout=b'["webhook"]')) as run:
            self.assertEqual(n._external(['webhook'], dict(event='test')), ['webhook'])
            self.assertEqual(run.call_args.kwargs['timeout'], 4)
            self.assertNotIn(DEST['token'], str(run.call_args))


if __name__ == '__main__':
    unittest.main()

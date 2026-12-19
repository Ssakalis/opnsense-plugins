"""Model and running PF state diverge independently. Simulate process loss with BaseException."""
import unittest
from unittest.mock import patch

import test_engine as lab


class GuardChanges(unittest.TestCase):
    def setUp(self):
        self.fresh()

    def fresh(self):
        self.t = t = lab.Transaction()
        t.setUp()
        self.addCleanup(t.doCleanups)
        t.setup_review()
        self.plan = dict(sources=['10.0.0.2', 'fe80::2'], lan='lan', uplinks=['wan', 'wan2'])
        self.row = t.lab.rows[t.key]
        self.row['guard'] = self.plan
        self.loaded = dict.fromkeys(self.plan['uplinks'], self.plan)
        self.calls = []
        self.failure = None
        self.hash = 'config'
        self.bind()
        self.enterContext(patch('routing.guard_loaded', self.pf))

    def bind(self):
        self.t.service.native = self.native
        self.t.service.kwargs['audit'] = lambda p, inv: dict(self.t.lab.audit(p, inv), guard_plan=self.plan)

    def restart(self):
        self.t.restart()
        self.bind()

    def pf(self, key, plan, inv):
        return self.failure != 'unreadable' and all(v == plan for v in self.loaded.values())

    def native(self, op, **args):
        if op == 'check':
            return self.t.lab.native(op, **args) | dict(supported=True, ha=False, routing_hash=self.hash,
                guards={self.t.key: self.row['guard']})
        if op == 'guard':
            self.assertEqual(self.row['rev'], args['rev'])
            self.calls.append('restore' if args['restore'] else 'save')
            if self.failure in ('refused', 'unreadable'):
                raise ValueError('model_validation')
            self.row.update(rev=args['next_rev'], guard=args['guard'])
            if self.failure == self.calls[-1]:
                raise lab.Crash()
            if self.failure == 'save_timeout' and not args['restore']:
                raise TimeoutError
            return {}
        if op == 'reload_guard':
            self.calls.append('reload')
            self.loaded = dict.fromkeys(self.plan['uplinks'], self.row['guard'])
            if self.row['guard'] is None:
                if self.failure == 'reload':
                    raise lab.Crash()
                if self.failure == 'admin':
                    self.row['rev'] = 'f' * 32
                if self.failure == 'lan':
                    self.hash = 'different'
                if self.failure:
                    raise TimeoutError
            elif self.failure == 'partial':
                self.loaded['wan2'] = None
            elif self.failure == 'second':
                raise TimeoutError
            return {}
        return self.t.lab.native(op, **args)

    def disable(self):
        return self.t.act('guard', enabled=False, plan=None)

    def retry(self):
        return self.t.act('guard', enabled=True, plan=self.plan)

    def confirmed(self):
        return all(v == self.plan for v in self.loaded.values()) and self.row['guard'] == self.plan

    def test_refused_save_preserves_exact_current_proof_only(self):
        before = self.t.eng().state['records']
        self.failure = 'refused'
        with self.assertRaisesRegex(ValueError, 'model_validation'):
            self.disable()
        self.assertEqual(self.calls, ['save'])
        self.assertTrue(self.confirmed())
        self.assertEqual(self.t.eng().state['records'], before)

    def test_unreadable_protection_is_never_reapproved(self):
        self.failure = 'unreadable'
        with self.assertRaises(ValueError):
            self.disable()
        self.restart()
        self.assertTrue(self.t.eng().guard_pending())
        self.assertFalse(self.t.service.index()['profiles'][0]['state']['guard_loaded'])

    def test_second_reload_fails_and_targeted_retry_is_only_write(self):
        self.failure = 'partial'
        with self.assertRaisesRegex(ValueError, 'guard_unconfirmed'):
            self.disable()
        self.restart()
        self.assertEqual(self.calls, ['save', 'reload', 'restore', 'reload'])
        status = self.t.service.index()['profiles'][0]['state']
        self.assertEqual(status['guard_status'], 'unconfirmed')
        self.assertFalse(status['guard_loaded'])
        for action in ('clear', 'activate', 'resume', 'watchdog', 'rotate', 'record'):
            with self.assertRaisesRegex(ValueError, 'guard_unconfirmed'):
                self.t.act(action)
        self.assertFalse(self.t.act('audit')['verified'])
        self.failure = None
        self.assertTrue(self.retry()['enabled'])
        self.assertTrue(self.confirmed())
        self.assertFalse(self.t.eng().guard_pending())
        self.assertFalse(self.t.act('audit')['verified'])
        self.assertFalse(self.t.lab.actions)

    def test_delayed_response_does_not_restore_after_foreign_revision(self):
        for failure in ('lan', 'admin'):
            with self.subTest(failure=failure):
                if failure == 'admin':
                    self.fresh()
                self.failure = failure
                with self.assertRaisesRegex(ValueError, 'guard_unconfirmed'):
                    self.disable()
                self.assertEqual(self.calls, ['save', 'reload'])
                self.restart()
                with self.assertRaises(ValueError):
                    self.retry()
                self.assertEqual(self.calls, ['save', 'reload'])

    def test_save_timeout_and_crashes_reconcile_only_own_state(self):
        for failure in ('save_timeout', 'save', 'reload', 'restore', 'second'):
            with self.subTest(failure=failure):
                if failure != 'save_timeout':
                    self.fresh()
                self.failure = failure
                with self.assertRaises((ValueError, lab.Crash)):
                    self.disable()
                self.restart()
                self.failure = None
                if self.t.eng().guard_pending():
                    self.retry()
                self.assertTrue(self.confirmed())
                self.assertFalse(self.t.eng().guard_pending())
                self.assertFalse(self.t.act('audit')['verified'])
                self.assertEqual(self.calls.count('restore'), 1)

    def test_journal_write_failure_prevents_save(self):
        old = self.t.store.write

        def write(key, *args, **kwargs):
            if key.startswith('guard-'):
                raise OSError('full')
            return old(key, *args, **kwargs)
        with patch.object(self.t.store, 'write', write), self.assertRaises(OSError):
            self.disable()
        self.assertFalse(self.calls)
        self.assertTrue(self.confirmed())

    def test_read_responses_are_bound_to_selection(self):
        for kind in ('history', 'catalog'):
            response = self.t.service.request(kind, dict(id=self.t.key))
            self.assertEqual((response.get('id'), response.get('rev')), (self.t.key, self.row['rev']))

    def test_confirmed_removal_crash_cleans_journal_without_reenabling(self):
        write = self.t.store.write

        def interrupt(key, data, *args):
            if key.startswith('guard-') and data is None:
                raise lab.Crash()
            write(key, data, *args)
        with patch.object(self.t.store, 'write', interrupt), self.assertRaises(lab.Crash):
            self.disable()
        self.restart()
        self.assertTrue(self.t.eng().guard_interrupted())
        self.t.eng().reconcile_guard(None)
        self.assertFalse(self.t.eng().guard_pending())
        self.assertIsNone(self.row['guard'])
        self.assertEqual(self.calls, ['save', 'reload'])

    def test_confirmed_restore_lost_response_and_both_guard_types(self):
        for managed in (False, True):
            with self.subTest(managed=managed):
                if managed:
                    self.fresh()
                    self.plan['managed'] = dict(probe='10.1.1.2')
                self.failure = 'second'
                with self.assertRaisesRegex(ValueError, 'guard_restored'):
                    self.disable()
                self.assertEqual(self.calls, ['save', 'reload', 'restore', 'reload'])
                self.assertTrue(self.confirmed())
                self.assertFalse(self.t.eng().guard_pending())
                self.assertEqual(self.t.eng().state['guard_status'], 'restored')

    def test_every_open_phase_recovers_once_after_power_loss(self):
        for phase in ('saving', 'saved', 'loading', 'restoring', 'reloading'):
            with self.subTest(phase=phase):
                if phase != 'saving':
                    self.fresh()
                write = self.t.store.write

                def interrupt(key, data, *args):
                    write(key, data, *args)
                    if key.startswith('guard-') and data and data['payload']['phase'] == phase:
                        raise lab.Crash()
                self.failure = 'timeout'
                with patch.object(self.t.store, 'write', interrupt), self.assertRaises(lab.Crash):
                    self.disable()
                self.restart()
                self.failure = None
                self.t.service.tick(boot=True)
                self.assertEqual(len(self.t.jobs), 1)
                self.t.service.worker(self.t.jobs.pop())
                self.assertTrue(self.confirmed())
                self.assertFalse(self.t.eng().guard_pending())
                self.assertFalse(self.t.act('audit')['verified'])
                self.assertLessEqual(self.calls.count('restore'), 1)
                self.assertFalse(self.t.lab.actions)

    def test_lost_enable_response_checks_loaded_state_and_never_undoes(self):
        self.row['guard'] = None
        self.loaded = dict.fromkeys(self.plan['uplinks'])
        self.t.act('audit')
        self.failure = 'second'
        with patch('routing.guard_loaded', wraps=self.pf) as check, self.assertRaisesRegex(ValueError, 'guard_unconfirmed'):
            self.retry()
        self.assertTrue(check.called)
        self.assertTrue(self.confirmed())
        self.assertTrue(self.t.eng().guard_pending())
        self.assertEqual(self.calls, ['save', 'reload'])
        self.failure = None
        self.retry()
        self.assertEqual(self.calls, ['save', 'reload', 'reload'])

    def test_leak_and_explicit_revocation_survive_restart(self):
        e = self.t.eng()
        e.revoke_protection()
        e.state['records'].append(dict(e.state['records'][0], result='leak', scenario='down',
                                       device='A', revoked=False))
        e.persist()
        self.failure = 'reload'
        with self.assertRaises(lab.Crash):
            self.disable()
        self.restart()
        self.failure = None
        self.retry()
        self.assertEqual(self.t.eng().state['protection'], '')
        self.assertEqual(self.t.eng().state['records'][-1]['result'], 'leak')
        self.assertFalse(self.t.act('audit')['verified'])

    def test_committed_lan_postimage_recovered_without_replaying_edit(self):
        for changed in (False, True):
            with self.subTest(changed=changed):
                if changed:
                    self.fresh()
                self.row['guard'] = None
                self.loaded = dict.fromkeys(self.plan['uplinks'])
                self.plan['managed'] = dict(probe='10.1.1.2')
                self.t.act('audit')

                def timeout(op, **args):
                    result = self.native(op, **args)
                    if op == 'guard':
                        self.hash = 'lan-saved'
                        post = args['next_rev'] + ':' + self.hash + ':' + str(self.t.lab.rev)
                        self.row['rev'] = lab.hashlib.sha256(post.encode()).hexdigest()[:32]
                        raise lab.Crash()
                    return result

                self.t.service.native = timeout
                with self.assertRaises(lab.Crash):
                    self.retry()
                self.restart()
                if changed:
                    self.hash = 'foreign'
                    with self.assertRaisesRegex(ValueError, 'guard_unconfirmed'):
                        self.retry()
                    self.assertEqual(self.calls, ['save'])
                else:
                    self.retry()
                    self.assertTrue(self.confirmed())
                    self.assertEqual(self.calls, ['save', 'reload'])

    def test_write_pressure_cannot_prevent_already_journaled_restore(self):
        write = self.t.store.write

        def pressure(key, data, *args):
            if key == self.t.key and self.calls == ['save', 'reload']:
                raise OSError('full')
            write(key, data, *args)

        self.failure = 'timeout'
        with patch.object(self.t.store, 'write', pressure), self.assertRaisesRegex(ValueError, 'guard_restored'):
            self.disable()
        self.assertTrue(self.confirmed())
        self.assertFalse(self.t.act('audit')['verified'])

    def test_restored_guard_does_not_clear_aged_leak(self):
        t = self.t
        self.row.update(active=self.row['draft'].copy(), paused=False)
        t.act('record', record=dict(fingerprint='lab', family=4, result='leak',
                                    scenario='silent', device='A'))
        self.failure = 'second'
        with self.assertRaisesRegex(ValueError, 'guard_restored'):
            self.disable()
        self.assertTrue(self.confirmed())
        t.lab.now += 3600
        for family in (4, 6):
            t.act('record', record=dict(fingerprint='lab', family=family, result='passed',
                                        scenario='review', device='admin'))
        self.assertFalse(t.act('audit')['verified'])
        t.lab.now += self.row['active']['retention'] * 86400 - 3600 + 1
        self.restart()
        t.service.tick(boot=True)
        t.service.tick()
        self.assertFalse(t.act('audit')['verified'])

    def test_unconfirmed_guard_restores_native_warning(self):
        t = self.t
        self.row.update(active=self.row['draft'].copy(), paused=False)
        self.row['active']['notify_channels'] = ['native', 'ntfy']
        self.failure = 'partial'
        bell = 'bell-' + t.key
        with patch('notifications._external',return_value=['ntfy']) as external:
            def worker(enabled, plan):
                args = dict(id=t.key, rev=self.row['rev'], enabled=enabled, plan=plan)
                job = t.service.request('guard', args)['job']
                t.service.worker(job)
                return t.service.job(job)

            self.assertEqual(worker(False, None)['error'], 'guard_unconfirmed')
            first = t.store.read(bell, True)
            self.assertEqual(first['reason'], 'guard_unconfirmed')
            self.assertEqual(first['time'], t.lab.now)
            blocked = list(self.calls)
            old = t.store.read('notified-' + t.key)
            self.assertEqual(sorted(old['last']['delivered']), ['native', 'ntfy'])
            for _ in range(2):
                t.lab.now += 3600
                self.restart()
                self.assertFalse(t.store.read(bell, True))
                t.service.tick(boot=True)
                t.service.tick()
                self.assertTrue(t.eng().guard_pending())
                self.assertFalse(t.act('audit')['verified'])
                self.assertEqual(t.store.read(bell, True), first)
                self.assertEqual(t.store.read('notified-' + t.key), old)
                self.assertEqual(self.calls, blocked)
                external.assert_called_once()
            self.failure = None
            self.assertEqual(worker(True, self.plan)['status'], 'done')
            self.assertTrue(self.confirmed())
            self.assertFalse(t.store.read(bell, True))
            self.assertFalse(t.store.read('notified-' + t.key).get('problem'))
            external.assert_called_once()  # successful filter check alone is not a verified tunnel
            self.failure = 'partial'
            self.assertEqual(worker(False, None)['error'], 'guard_unconfirmed')
            self.assertEqual(external.call_count, 2)
            self.assertEqual(t.store.read(bell, True)['time'], t.lab.now)

    def test_uncertain_filter_without_delivery_marker_recovers_locally(self):
        t = self.t
        self.row.update(active=self.row['draft'].copy(), paused=False)
        self.row['active']['notify_channels'] = ['native', 'ntfy']
        self.failure = 'partial'
        with self.assertRaisesRegex(ValueError, 'guard_unconfirmed'):
            self.disable()  # worker lost before its final dispatch
        self.assertFalse(t.store.read('notified-' + t.key))
        when = t.lab.now
        t.lab.now += 120
        self.restart()
        with patch('notifications._external') as send:
            t.service.tick(boot=True)
            t.service.tick()
            bell = t.store.read('bell-' + t.key, True)
            self.assertEqual(bell.get('reason'), 'guard_unconfirmed')
            self.assertEqual(bell.get('time'), when)
            send.assert_not_called()
            self.failure = None
            args = dict(id=t.key, rev=self.row['rev'], enabled=True, plan=self.plan)
            t.service.worker(t.service.request('guard', args)['job'])
            self.assertFalse(t.store.read('bell-' + t.key, True))
            send.assert_not_called()

    def enable_alerts(self):
        self.row.update(active=self.row['draft'].copy(), paused=False)
        for section in ('active', 'draft'):
            self.row[section].update(notify_channels=['native', 'ntfy'], schedule=False, watchdog=False)

    def guard_worker(self, enabled):
        t = self.t
        args = dict(id=t.key, rev=self.row['rev'], enabled=enabled, plan=self.plan if enabled else None)
        job = t.service.request('guard', args)['job']
        t.service.worker(job)
        return t.service.job(job)

    def test_r07_crash_after_confirmed_guard_before_alert_cleanup(self):
        t = self.t
        self.enable_alerts()

        bell = 'bell-' + t.key
        notified = 'notified-' + t.key
        with patch('notifications._external', return_value=['ntfy']) as send:
            self.failure = 'partial'
            self.assertEqual(self.guard_worker(False)['error'], 'guard_unconfirmed')
            self.assertEqual(t.store.read(bell, True)['time'], t.lab.now)
            send.assert_called_once()
            self.failure = None
            t.lab.now += 30
            with patch('notifications.dispatch', side_effect=lab.Crash()), \
                    self.assertRaises(lab.Crash):
                self.guard_worker(True)
            self.assertTrue(self.confirmed())
            self.assertFalse(t.eng().guard_pending())
            self.assertEqual(t.eng().state['guard_status'], 'restored')
            t.service.tick()
            stale = bool(t.store.read(bell, True))
            self.restart()
            t.service.tick(boot=True)
            t.service.tick()
            older_problem = t.store.read(notified).get('problem')
            self.assertNotIn('guard', t.store.read(notified))
            send.assert_called_once()
            self.failure = 'partial'
            t.lab.now += 60
            self.assertEqual(self.guard_worker(False)['error'], 'guard_unconfirmed')
            self.assertEqual((stale, older_problem, t.store.read(bell, True).get('time'), send.call_count),
                             (False, None, t.lab.now, 2),
                             'Neue Störung benötigt neuen Zeitpunkt und genau eine weitere Zustellung')

    def test_guard_alert_completion_replays_only_verified_receipts(self):
        for fault in ('missing_rule', 'revision', 'confirmed', 'bell_removed', 'notice_committed'):
            with self.subTest(fault=fault), patch('notifications._external', return_value=['ntfy']) as send:
                if fault != 'missing_rule':
                    self.fresh()
                self.enable_alerts()
                t = self.t
                self.failure = 'partial'
                self.assertEqual(self.guard_worker(False)['error'], 'guard_unconfirmed')
                self.failure = None
                t.lab.now += 30
                write = t.store.write
                notice = 'notified-' + t.key
                bell = 'bell-' + t.key
                before = t.store.read(notice)

                def interrupt(key, data, *args):
                    write(key, data, *args)
                    if fault == 'bell_removed':
                        hit = key == bell and data is None
                    elif fault == 'notice_committed':
                        hit = key == notice and 'guard' not in data
                    else:
                        hit = key == 'guard-' + t.key and data and data['payload']['phase'] == 'confirmed'
                    if hit:
                        raise lab.Crash()

                with patch.object(t.store, 'write', interrupt), self.assertRaises(lab.Crash):
                    self.guard_worker(True)
                self.assertTrue(t.eng().guard_pending())
                self.restart()
                t.jobs.clear()
                if fault == 'missing_rule':
                    self.loaded['wan2'] = None
                elif fault == 'revision':
                    self.hash = 'foreign'
                t.service.tick(boot=True)
                self.assertEqual(len(t.jobs), 1)
                self.assertEqual(t.service.job(t.jobs[0])['action'], 'guard_recover')
                t.service.worker(t.jobs[0])
                if fault in ('missing_rule', 'revision'):
                    self.assertTrue(t.eng().guard_pending())
                    self.assertEqual(t.store.read(notice), before)
                    self.assertEqual(t.store.read(bell, True)['reason'], 'guard_unconfirmed')
                else:
                    self.assertFalse(t.eng().guard_pending())
                    self.assertFalse(t.store.read(bell, True))
                    self.assertNotIn('guard', t.store.read(notice))
                send.assert_called_once()

    def test_unknown_external_receipt_does_not_repeat_guard_attempt(self):
        for sent in (False, True):
            with self.subTest(sent=sent), patch('notifications._external', return_value=['ntfy']) as send:
                if sent:
                    self.fresh()
                self.enable_alerts()
                t = self.t
                self.failure = 'partial'
                write = t.store.write

                def interrupt(key, data, *args):
                    if key == 'notified-' + t.key and 'last' in data:
                        raise lab.Crash()
                    write(key, data, *args)
                    if not sent and key == 'notified-' + t.key:
                        raise lab.Crash()

                with patch.object(t.store, 'write', interrupt), self.assertRaises(lab.Crash):
                    self.guard_worker(False)
                for _ in range(2):
                    self.restart()
                    t.service.tick(boot=True)
                    t.service.tick()
                    self.assertEqual(t.store.read('bell-' + t.key, True)['time'], t.lab.now)
                self.assertEqual(self.guard_worker(True)['error'], 'guard_unconfirmed')
                self.assertEqual(send.call_count, int(sent))
                self.assertNotIn('last', t.store.read('notified-' + t.key))

    def test_open_legacy_guard_incident_migrates_without_external_replay(self):
        self.enable_alerts()
        t = self.t
        notice = 'notified-' + t.key
        self.failure = 'partial'
        with patch('notifications._external', return_value=['ntfy']) as send:
            self.assertEqual(self.guard_worker(False)['error'], 'guard_unconfirmed')
            old = t.store.read(notice)
            when = old.pop('guard')['time']
            old.update(problem='guard_unconfirmed', problem_at=when, since=when)
            t.store.write(notice, old)
            self.restart()
            t.service.tick(boot=True)
            t.lab.now += 60
            self.assertEqual(self.guard_worker(True)['error'], 'guard_unconfirmed')
            self.assertEqual(t.store.read(notice)['guard']['time'], when)
            self.failure = None
            t.lab.now += 60
            self.assertEqual(self.guard_worker(True)['status'], 'done')
            send.assert_called_once()
            self.assertFalse(t.store.read('bell-' + t.key, True))
            self.assertNotIn('guard', t.store.read(notice))
            self.assertNotIn('problem', t.store.read(notice))

    def open_incidents(self, sent):
        import notifications

        self.enable_alerts()
        t = self.t
        notifications.dispatch(t.eng(), 'catalog_warning', error='catalog_network')
        t.lab.now += 30
        self.failure = 'partial'
        self.assertEqual(self.guard_worker(False)['error'], 'guard_unconfirmed')
        names = ('bell-catalog-' + t.key, 'bell-' + t.key)
        original = {key: t.store.read(key, True) for key in names}
        self.assertEqual([(b['reason'], b['time']) for b in original.values()],
                         [('catalog_network', t.lab.now - 30), ('guard_unconfirmed', t.lab.now)])
        self.assertEqual(sent.call_count, 2)
        self.restart()
        self.assertFalse(any(t.store.read(k, True) for k in names))
        t.lab.now += 60
        return original

    def test_catalogue_evidence_after_boot_is_independent_of_guard(self):
        for error in ('catalog_missing', 'catalog_stale', 'catalog_corrupt', PermissionError(), OSError(), None):
            with self.subTest(error=error), patch('notifications._external', return_value=['ntfy']) as sent:
                self.fresh()
                original = self.open_incidents(sent)
                t = self.t
                catalog, guard = original
                evidence = ValueError(error) if isinstance(error, str) else error
                before = t.store.read('notified-' + t.key)
                actions = self.calls.copy()
                with patch.object(t.lab, 'load', side_effect=evidence, wraps=t.lab.load):
                    for boot in (True, False, False):
                        t.service.tick(boot=boot)
                        self.assertEqual(t.store.read(guard, True), original[guard])
                        self.assertEqual(t.store.read(catalog, True), original[catalog] if error else {})
                        state = t.store.read('notified-' + t.key)
                        self.assertEqual(state['guard'], before['guard'])
                        self.assertEqual(state.get('catalog'), before['catalog'] if error else None)
                        self.assertTrue(t.eng().guard_pending())
                        self.assertEqual(sent.call_count, 2)
                        self.assertEqual(self.calls, actions)
                        self.assertFalse(t.lab.actions)
                        t.lab.now += 60

    def test_each_local_bell_can_fail_and_recover_without_replay(self):
        for index in (0, 1):
            for operation in ('read', 'write'):
                with self.subTest(index=index, op=operation), patch('notifications._external', return_value=['ntfy']) as sent:
                    self.fresh()
                    original = self.open_incidents(sent)
                    t = self.t
                    broken, other = list(original)[index], list(original)[1 - index]
                    access = getattr(t.store, operation)

                    def fault(key, *args, **kwargs):
                        if key == broken:
                            raise PermissionError()
                        return access(key, *args, **kwargs)

                    with patch.object(t.lab, 'load', side_effect=ValueError('catalog_missing')):
                        with patch.object(t.store, operation, fault):
                            t.service.tick(boot=True)
                        self.assertFalse(t.store.read(broken, True))
                        self.assertEqual(t.store.read(other, True), original[other])
                        for _ in range(2):
                            t.service.tick()
                            self.assertEqual({k: t.store.read(k, True) for k in original}, original)
                        self.assertEqual(sent.call_count, 2)

    def test_catalogue_close_failure_is_retryable_and_does_not_hide_guard(self):
        import notifications

        for persistent in (False, True):
            with self.subTest(persistent=persistent), patch('notifications._external', return_value=['ntfy']) as sent:
                self.fresh()
                original = self.open_incidents(sent)
                t = self.t
                catalog, guard = original
                notice = 'notified-' + t.key
                t.store.write(catalog, original[catalog], True)
                write = t.store.write

                def fault(key, *args, **kwargs):
                    if key == (notice if persistent else catalog):
                        raise OSError()
                    return write(key, *args, **kwargs)

                with patch.object(t.store, 'write', fault):
                    t.service.tick(boot=True)
                self.assertEqual(t.store.read(guard, True), original[guard])
                self.assertIn('catalog', t.store.read(notice))
                t.service.tick()
                self.assertNotIn('catalog', t.store.read(notice))
                self.assertFalse(t.store.read(catalog, True))
                self.assertEqual(t.store.read(guard, True), original[guard])
                self.assertEqual(sent.call_count, 2)
                notifications.dispatch(t.eng(), 'catalog_warning', error='catalog_network')
                self.assertEqual(sent.call_count, 3)
                self.assertEqual(t.store.read(catalog, True)['time'], t.lab.now)
                self.assertEqual(t.store.read(guard, True), original[guard])

    def test_rebuild_obeys_local_policy_and_validates_guard_independently(self):
        import notifications

        with patch('notifications._external', return_value=['ntfy']) as sent:
            original = self.open_incidents(sent)
            t = self.t
            catalog, guard = original
            with patch.object(t.lab, 'load', side_effect=PermissionError()):
                for paused, channels, events in ((True, ['native'], ['problem']), (False, ['ntfy'], ['problem']),
                                                 (False, ['native'], ['recovery'])):
                    eng = t.eng()
                    eng.row['paused'] = paused
                    eng.row['active'].update(notify_channels=channels, notify_events=events)
                    notifications.reconcile(eng)
                    self.assertFalse(any(t.store.read(k, True) for k in original))
                eng.row['active']['notify_events'] = ['problem']
                key = 'guard-' + t.key
                job = t.store.read(key)
                t.store.write(key, dict(job, digest='invalid'))
                notifications.reconcile(eng)
                self.assertFalse(t.store.read(guard, True))
                self.assertEqual(t.store.read(catalog, True), original[catalog])
                t.store.write(key, job)
                notifications.reconcile(eng)
                self.assertEqual(t.store.read(guard, True), original[guard])
                self.assertEqual(sent.call_count, 2)

    def close_with_fault(self, fault=None, watch=False):
        import notifications

        self.enable_alerts()
        t = self.t
        sent = self.enterContext(patch('notifications._external', return_value=['ntfy']))
        if watch:
            notifications.dispatch(t.eng(), 'watchdog', error='tunnel_unresponsive')
            t.lab.now += 30
        bell, notice, catalog = 'bell-' + t.key, 'notified-' + t.key, 'bell-catalog-' + t.key
        prior = t.store.read(bell, True)
        notifications.dispatch(t.eng(), 'catalog_warning', error='catalog_network')
        other = t.store.read(catalog, True)
        t.lab.now += 30
        self.failure = 'partial'
        self.assertEqual(self.guard_worker(False)['error'], 'guard_unconfirmed')
        self.assertEqual(t.store.read(bell, True)['reason'], 'guard_unconfirmed')
        self.assertTrue(t.store.read(notice)['guard'])
        self.failure = None
        t.lab.now += 60
        write = t.store.write
        failed = []

        def once(key, data, *args):
            if not failed and ((fault == 'unlink' and key == bell and data is None)
                               or (fault == 'persist' and key == notice and 'guard' not in data)
                               or (fault == 'rebuild' and key == bell and data == prior)):
                failed.append(key)
                raise PermissionError
            write(key, data, *args)

        with patch.object(t.store, 'write', once):
            self.assertEqual(self.guard_worker(True)['status'], 'done')
        self.assertEqual(len(failed), int(bool(fault)))
        self.assertTrue(self.confirmed())
        self.assertFalse(t.eng().guard_pending())
        self.assertEqual(t.eng().state['guard_status'], 'restored')
        self.assertEqual(sent.call_count, 2 + int(watch))
        return sent, prior, other

    def check_close(self, fault=None, watch=False):
        for boot in (False, True):
            with self.subTest(boot=boot):
                if boot:
                    self.fresh()
                sent, prior, other = self.close_with_fault(fault, watch)
                t = self.t
                calls = self.calls.copy()
                if boot:
                    self.restart()
                with patch.object(t.lab, 'load', side_effect=ValueError('catalog_missing')):
                    for i in range(3):
                        t.lab.now += 60
                        t.service.tick(boot=boot and not i)
                        self.assertFalse(t.eng().guard_pending())
                        self.assertEqual(t.store.read('bell-catalog-' + t.key, True), other)
                        self.assertEqual(t.store.read('bell-' + t.key, True), prior)
                        state = t.store.read('notified-' + t.key)
                        self.assertNotIn('guard', state)
                        self.assertEqual(state.get('problem'), prior.get('reason'))
                        self.assertFalse(t.store.read('closed-guard-' + t.key))
                self.assertEqual(sent.call_count, 2 + int(watch))
                self.assertEqual(self.calls, calls)

    def test_control_close(self):
        self.check_close()

    def test_control_close_with_watchdog(self):
        self.check_close(watch=True)

    def test_remove_after_local_unlink_error(self):
        self.check_close('unlink')

    def test_reconcile_after_durable_cleanup_failure(self):
        self.check_close('persist')

    def test_restore_prior_warning_after_transient_write_error(self):
        self.check_close('rebuild', True)

    def test_cleanup_retries_only_the_still_open_local_incident(self):
        import notifications

        for mode in ('paused', 'external', 'deselected', 'resolved', 'release', 'remove', 'disabled', 'retry',
                     'release_fault', 'clear_fault'):
            with self.subTest(mode=mode):
                self.fresh()
                sent, prior, other = self.close_with_fault('rebuild', True)
                t = self.t
                eng = t.eng()
                receipt = 'closed-guard-' + t.key
                self.assertTrue(t.store.read(receipt))
                self.assertFalse(t.store.read('bell-' + t.key, True))
                if mode == 'paused':
                    eng.row['paused'] = True
                elif mode == 'external':
                    eng.row['active']['notify_channels'] = ['ntfy']
                elif mode == 'deselected':
                    eng.row['active']['notify_events'] = ['recovery']
                elif mode == 'resolved':
                    eng.live['watchdog'] = dict(status='healthy')
                    self.assertEqual(notifications.dispatch(eng, 'watchdog')['event'], 'recovery')
                elif mode in ('release', 'remove'):
                    notifications.dispatch(eng, mode)
                elif mode.endswith('_fault'):
                    write = t.store.write

                    def blocked(key, value, volatile=False):
                        if key == receipt:
                            raise OSError
                        write(key, value, volatile)

                    with patch.object(t.store, 'write', blocked):
                        notifications.dispatch(eng, mode.split('_')[0])
                    self.assertTrue(t.store.read(receipt))
                    self.assertFalse(t.store.read('notified-' + t.key))
                    self.assertFalse(t.store.read('bell-catalog-' + t.key, True))
                elif mode == 'disabled':
                    eng.row['active']['notify_channels'] = []
                else:
                    with patch.object(t.store, 'write', side_effect=OSError):
                        notifications.reconcile(eng)
                        notifications.reconcile(eng)
                    self.assertTrue(t.store.read(receipt))
                with patch.object(t.lab, 'load', side_effect=ValueError('catalog_missing')):
                    notifications.reconcile(eng)
                    notifications.reconcile(eng)
                self.assertFalse(t.store.read(receipt))
                alarm = t.store.read('bell-' + t.key, True)
                if mode == 'retry':
                    self.assertEqual(alarm, prior)
                elif mode == 'resolved':
                    self.assertEqual(alarm['event'], 'recovery')
                else:
                    self.assertFalse(alarm)
                self.assertEqual(sent.call_count, 3 + int(mode == 'resolved'))

    def test_deferred_watchdog_restore_keeps_intervening_secondary_notice(self):
        import notifications

        for action in ('notify_test', 'summary'):
            with self.subTest(action=action):
                self.fresh()
                sent, prior, other = self.close_with_fault('rebuild', True)
                t = self.t
                eng = t.eng()
                if action == 'summary':
                    eng.row['active']['notify_summary'] = 'daily'
                    t.lab.now = (t.lab.now // 86400 + 1) * 86400 + 8 * 3600
                result = notifications.dispatch(eng, action)
                bell = 'bell-' + t.key
                secondary = t.store.read(bell, True)
                self.assertEqual(secondary['event'], 'test' if action == 'notify_test' else 'summary')
                with patch.object(t.lab, 'load', side_effect=ValueError('catalog_missing')):
                    for _ in range(3):
                        notifications.reconcile(t.eng())
                        self.assertEqual(t.store.read(bell, True), dict(prior, notice=secondary))
                        self.assertEqual(t.store.read('bell-catalog-' + t.key, True), other)
                        self.assertEqual(t.store.read('notified-' + t.key)['last'], result)
                        self.assertEqual(sent.call_count, 4)

    def test_close_receipt_requires_valid_profile_and_exact_transaction(self):
        import notifications
        from guardops import checksum

        sent, _, _ = self.close_with_fault('unlink')
        t = self.t
        key = 'closed-guard-' + t.key
        receipt = t.store.read(key)
        payload = receipt['payload']
        notice = 'notified-' + t.key
        bell = 'bell-' + t.key
        original = t.store.read(notice)
        alarm = t.store.read(bell, True)
        with patch.object(t.lab, 'load', side_effect=ValueError('catalog_missing')):
            for invalid in ({'digest': 'invalid'}, {'id': 'wrong'}, {'time': 'unknown'}, {'restore': 'a' * 32}):
                with self.subTest(invalid=invalid):
                    data = payload | invalid
                    t.store.write(key, dict(payload=data, digest=invalid.get('digest', checksum(data))))
                    notifications.reconcile(t.eng())
                    self.assertEqual(t.store.read(bell, True), alarm)
                    self.assertEqual(t.store.read(notice), original)
            t.store.write(key, receipt)
            self.failure = 'partial'
            # Force an independent transaction in the very same second as the first warning.
            t.lab.now = alarm['time']
            self.assertEqual(self.guard_worker(False)['error'], 'guard_unconfirmed')
            current = t.store.read(notice)['guard']
            self.assertNotEqual(current['tx'], original['guard']['tx'])
            notifications.reconcile(t.eng())
            self.assertEqual(t.store.read(notice)['guard'], current)
            self.assertEqual(t.store.read(bell, True), alarm)
            self.assertEqual(sent.call_count, 3)

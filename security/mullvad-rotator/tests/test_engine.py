"""Inject faults between native operations, preserving only durable state on restart."""
import copy
import hashlib
import json
import random
import shutil
import stat
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from test_selection import row, A, B, C, D
import catalog
import clientchecks
import health
import profiles
import notifications
import selection
from engine import Engine
from main import Service
from storage import Store

SERVER, PEER, GATEWAY, OTHER = (str(uuid.uuid4()) for _ in range(4))
ALL = catalog.parse([row(i, cc) for i, cc in enumerate(('de', 'de', 'ch', 'at', 'gb', 'fr', 'se', 'fi'), 1)])
BASE = dict(serveraddress=ALL[0]['ipv4_addr_in'], serverport=51820, pubkey=ALL[0]['pubkey'])
PROFILE = dict(name='Büro', server=SERVER, peer=PEER, instance=7, interface='opt7', source_interfaces=['lan'],
               gateway4=GATEWAY, source_alias='CLIENTS', local_alias='LOCAL', wan='wan', uplinks=['wan', 'wan2'])


class Crash(BaseException):
    pass


def lab_identities():
    """Translate only the synthetic adapter's names for the native identity check.

    The historical journals bind 'lab' literally, so changing the fixture on
    disk would invalidate their digest. Native PF tests don't use this adapter.
    """
    def validate(row):
        names = (row.get('fingerprint'), row.get('policy_id'))
        parts = row.get('review_parts', {})
        lab = (names == ('lab', 'lab') and isinstance(parts, dict)
               and (not parts or (set(parts) == {'review_profile'}
                                  and clientchecks._digest(parts['review_profile']))))
        migrated = names == ('new', 'newpolicy') and parts == {'review_interfaces': 'component_digest'}
        if (lab or migrated) and row.get('protection_id') is None:
            data = dict(row, fingerprint=clientchecks._hash(names[0]), policy_id=clientchecks._hash(names[1]))
            data.pop('protection_id', None)
            data.pop('review_parts', None)
            return _native_identity(data)
        return _native_identity(row)

    return patch('clientchecks._native_identity', validate)


_native_identity = clientchecks._native_identity


class Lab:
    """Synthetic native model and probe implementation, never contacts an IP."""
    def __init__(self):
        self.rows, self.actions, self.attempts = {}, [], []
        self.now, self.version, self.stale, self.fail, self.issues = 1782583200, 'abc', False, [], []
        self.values, self.rev, self.crash = BASE.copy(), 1, None
        self.preimage = None
        self.fingerprint = 'lab'
        self.routed = True
        self.timezone = 'Europe/Berlin'

    def audit(self, p, inv):
        return dict(fingerprint=self.fingerprint, probe_safe=True, errors=False, counters={},
                    sources=['10.0.0.2/32', 'fe80::2/128'])

    def refresh(self, now):
        self.stale = False
        return self.load(now)

    def load(self, now, allow_stale=False):
        if self.stale and not allow_stale:
            raise ValueError('catalog_stale')
        return dict(fetched=self.now, version=self.version, relays=copy.deepcopy(ALL))

    def native(self, op, **args):
        if op == 'list':
            return dict(profiles=copy.deepcopy(list(self.rows.values())), timezone=self.timezone)
        if op in ('put', 'remove'):
            key = args['id']
            if args['rev'] != self.rows.get(key, {}).get('rev', ''):
                raise ValueError('revision_changed')
            if op == 'put':
                args['rev'] = args.pop('next_rev')
                self.rows[key] = copy.deepcopy(args)
            else:
                del self.rows[key]
            if self.crash == op:
                raise Crash()
            return {}
        if op in ('inventory', 'check'):
            inv = dict(revision=self.rev, issues=self.issues, timezone=self.timezone,
                        servers=[], gateways=[], aliases=[], interfaces=[],
                        clients=[dict(self.values, uuid=PEER, psk='NEVER', privkey='NEVER')])
            if 'prior' in args and self.preimage:
                before, prior, after, actual = self.preimage
                if (args['prior'], self.rev, self.values) == (prior, after, actual):
                    inv['prior_revision'] = before
            return inv
        if self.rev != args['revision'] or args['expected'] != self.values:
            raise ValueError('revision_conflict')
        assert args['profile']['server'] == SERVER
        self.actions.append(op)
        if op == 'write':
            self.preimage = self.rev, self.values.copy(), self.rev + 1, args['next'].copy()
            self.values = args['next']
            self.rev += 1
            self.attempts.append(self.values)
        if self.crash == op:
            raise Crash()
        return dict(revision=self.rev)

    def route(self, *args):
        return self.routed

    def measure(self, *args):
        return {}

    def snapshot(self, *args):
        return {'matches': True}

    def check(self, p, inv, values, host, before=None, since=None, verify_exit=False):
        if not verify_exit and not p['watchdog'] and since is None:
            return dict(verified=self.routed and not getattr(self, 'bad_path', False),
                        exit_status='unchecked', time=self.now, status='healthy', reason='ok')
        if self.crash == 'probe':
            raise Crash()
        if self.fail:
            code = self.fail.pop(0)
            if code == 'admin':
                self.values = dict(values, serverport=3333)
            if code == 'timeout':
                raise TimeoutError
            if code:
                return dict(verified=False, status='failed', reason=code, time=self.now, exit_status='unchecked')
        return dict(verified=True, exit_status='confirmed' if verify_exit else 'unchecked',
                    exit_host=host, status='healthy', reason='ok', time=self.now, ms=40, loss=0, jitter=1)


class Transaction(unittest.TestCase):
    def setUp(self):
        self.enterContext(lab_identities())
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root, self.lab, self.jobs = Path(tmp.name), Lab(), []
        self.restart()
        self.key = self.service.save(dict(PROFILE, multihop=True))['id']

    def restart(self):
        shutil.rmtree(self.root / 'run', ignore_errors=True)
        self.store = Store(self.root / 'conf', self.root / 'run')
        self.service = Service(self.store, self.lab.native, self.lab, self.lab, lambda: self.lab.now,
                               self.jobs.append, audit=self.lab.audit, rng=random.Random(12), alert=lambda *_: None)

    def eng(self):
        return self.service.engine(self.service.row(self.key))

    def act(self, action, **args):
        eng = self.eng()
        return eng.run(action, dict(rev=eng.row['rev'], **args))

    def setup_review(self):
        self.act('audit')
        for family in (4, 6):
            self.act('record', record=dict(fingerprint='lab', family=family, result='passed',
                                           scenario='review', device='admin'))
        self.act('preview')

    def activate(self):
        self.setup_review()
        self.act('activate')

    def install_guard(self):
        guard = dict(sources=['10.0.0.2', 'fe80::2'], lan='lan', uplinks=['wan', 'wan2'])
        self.lab.rows[self.key]['guard'] = guard
        self.service.kwargs['audit'] = lambda p, inv: dict(self.lab.audit(p, inv), guard_plan=guard)
        self.enterContext(patch('routing.guard_loaded', return_value=True))

    def edit(self, **args):
        row = self.eng().row
        return self.service.save(dict(row['draft'], rev=row['rev'], **args))

    def save_settings(self, **changes):
        row = self.eng().row
        profile = dict(row['draft'], rev=row['rev'], **changes)
        return self.service.request('save', dict(profile=profile, apply_settings=True))

    def test_disable_schedule_cancels_queued_run_and_preserves_audit_and_history(self):
        self.activate()
        self.lab.now += 86400
        self.service.tick()
        self.assertEqual(self.service.job(self.jobs[0])['action'], 'refresh')
        self.service.worker(self.jobs[0])
        self.service.tick()
        job = self.jobs[-1]
        self.assertEqual(self.service.job(job)['action'], 'scheduled')
        self.act('preview')
        before, actions = self.eng(), self.lab.actions.copy()
        self.assertEqual(self.save_settings(schedule=False), dict(ok=True, id=self.key, settings_applied=True))
        after = self.eng()
        self.assertEqual(after.p, dict(before.p, schedule=False))
        self.assertEqual(after.row['draft'], after.p)
        self.assertNotEqual(before.row['rev'], after.row['rev'])
        self.assertEqual(after.state, before.state)
        self.assertEqual(after.live['audit'], before.live['audit'])
        self.assertNotIn('preview', after.live)
        self.assertNotIn('plan', after.live)
        self.service.worker(job)
        self.assertEqual(self.service.job(job)['error'], 'revision_changed')
        self.restart()
        self.service.tick()
        self.assertEqual(len(self.jobs), 2)
        status = self.service.index()['profiles'][0]['state']
        self.assertFalse(status['pending'])
        self.assertIsNone(status['next_run'])
        self.assertEqual(self.lab.actions, actions)

    def test_schedule_starts_at_next_future_slot_and_keeps_real_run_day(self):
        self.activate()
        self.save_settings(schedule=False)
        self.lab.now += 86400  # 20:00 local, no run today
        self.save_settings(schedule=True, at='15:00')
        self.restart()
        self.service.tick()
        self.assertEqual([self.service.job(j)['action'] for j in self.jobs], ['refresh'])
        self.service.worker(self.jobs[0])
        self.assertGreater(self.service.index()['profiles'][0]['state']['next_run'], self.lab.now)
        self.save_settings(at='21:00')
        self.assertEqual(self.service.index()['profiles'][0]['state']['next_run'], self.lab.now + 3600)
        self.lab.now += 3600
        self.service.tick()
        job = self.jobs[-1]
        self.assertEqual(self.service.job(job)['action'], 'scheduled')
        self.service.worker(job)
        self.assertEqual(self.service.job(job)['status'], 'done')
        self.save_settings(at='22:00')
        self.lab.now += 3600
        self.service.tick()
        self.assertEqual(len(self.jobs), 2)

    def test_one_click_save_requires_only_safe_changes_on_current_active_revision(self):
        with self.assertRaisesRegex(ValueError, 'settings_changed'):
            self.save_settings(schedule=False)
        self.activate()
        old = self.eng().row
        for edit in ({}, dict(quantum=True), dict(multihop=False), dict(entry_countries=['AT']),
                     dict(source_alias='OTHER'), dict(wan='wan2'), dict(notify_channels=['native']),
                     dict(schedule=False, different_providers=True), dict(schedule=False, ram_only=True)):
            with self.subTest(edit=edit), self.assertRaisesRegex(ValueError, 'settings_changed'):
                self.save_settings(**edit)
        self.assertIn('at', self.save_settings(at='25:00')['fields'])
        with self.assertRaisesRegex(ValueError, 'invalid_request'):
            self.service.request('save', dict(profile=old['draft'], apply_settings=1))
        self.assertEqual(old, self.eng().row)
        self.edit(exit_countries=['CH'])
        with self.assertRaisesRegex(ValueError, 'settings_changed'):
            self.save_settings(schedule=False)
        with self.assertRaisesRegex(ValueError, 'revision_changed'):
            self.service.request('save', dict(profile=dict(old['draft'], rev=old['rev'], schedule=False),
                                               apply_settings=True))
        self.assertEqual(self.eng().p, old['active'])
        self.assertEqual(self.eng().row['draft']['exit_countries'], ['CH'])

    def test_failed_or_interrupted_schedule_edit_never_rearms_a_skipped_slot(self):
        self.activate()
        self.lab.now += 86400
        self.save_settings(at='13:00')
        row = self.eng().row

        def reject(op, **args):
            if op == 'put':
                raise ValueError('revision_changed')
            return self.lab.native(op, **args)

        with patch.object(self.service, 'native', reject), self.assertRaisesRegex(ValueError, 'revision_changed'):
            self.save_settings(at='14:00')
        self.restart()
        self.assertEqual(self.eng().row, row)
        self.assertGreater(self.service.index()['profiles'][0]['state']['next_run'], self.lab.now)
        self.lab.crash = 'put'  # the new model is durable, the worker did not return
        with self.assertRaises(Crash):
            self.save_settings(at='15:00')
        self.restart()
        self.assertEqual(self.eng().p['at'], '15:00')
        self.service.tick()
        self.assertEqual([self.service.job(j)['action'] for j in self.jobs], ['refresh'])

    def test_partial_settings_save_cannot_reenable_rotation_through_defaults(self):
        self.edit(schedule=False, watchdog=True, retention=60, target_ms=90)
        self.activate()
        row = self.eng().row
        payload = dict(row['draft'], rev=row['rev'], target_ms=75)
        for field in ('schedule', 'watchdog', 'retention', 'quantum'):
            partial = {k: v for k, v in payload.items() if k != field}
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'settings_changed'):
                self.service.request('save', dict(profile=partial, apply_settings=True))
        self.assertEqual(self.eng().row, row)

    def test_saved_settings_draft_and_notification_mix_preserve_pause_without_switch(self):
        self.activate()
        self.act('pause')
        before = self.lab.actions.copy()
        for changes, flag in [(dict(schedule=False, watchdog=True, interval=9, attempts=1, retention=12,
                                    target_ms=90, prefer_owned=True, name='New'), 'settings_only'),
                              (dict(at='06:00', notify_channels=['native']), 'settings_with_notifications')]:
            active = self.eng().p
            self.edit(**changes)
            self.assertEqual(self.eng().p, active)
            status = self.service.index()['profiles'][0]['state']
            self.assertTrue(status['pending'] and status[flag])
            self.assertFalse(status['notifications_only'])
            eng = self.eng()
            self.assertEqual(self.service.run_profile(eng, 'activate', dict(rev=eng.row['rev'])),
                             dict(decision='settings_applied'))
            self.assertTrue(self.eng().row['paused'])
            self.assertEqual(self.eng().p, active | changes)
            self.assertEqual(before, self.lab.actions)

    def test_default_single_and_lazy_upgrade_of_both_legacy_snapshots(self):
        created, errors = profiles.draft(PROFILE, {})
        self.assertFalse(errors)
        self.assertIs(created['draft']['multihop'], False)
        self.assertIs(self.service.index()['defaults']['multihop'], False)
        for value in (1, 'false', None):
            self.assertIn('multihop', self.edit(multihop=value)['fields'])
        self.activate()
        stored = self.lab.rows[self.key]
        for key in ('draft', 'active'):
            stored[key] = stored[key].copy()
            del stored[key]['multihop']
        self.restart()
        row = self.eng().row
        for key in ('draft', 'active'):
            self.assertIs(row[key]['multihop'], True)
            self.assertNotIn('multihop', stored[key])
        self.service.save(dict(stored['draft'], rev=stored['rev'], name='Neu'))
        self.assertTrue(self.eng().row['draft']['multihop'])
        self.assertTrue(self.eng().row['active']['multihop'])

    def test_existing_profiles_keep_optional_settings_and_old_clients_preserve_them(self):
        stored = self.lab.rows[self.key]
        for key in profiles.OPTIONAL:
            del stored['draft'][key]
        self.assertEqual(self.eng().p['notify_channels'], [])
        self.assertFalse(self.eng().p['ram_only'])
        self.assertTrue(self.edit(prefer_owned=True, notify_channels=['native'])['ok'])
        stored = self.lab.rows[self.key]
        payload = {k: v for k,v in stored['draft'].items() if k not in profiles.OPTIONAL}
        self.service.save(dict(payload, rev=stored['rev']))
        self.assertTrue(self.eng().p['prefer_owned'])
        self.assertEqual(self.eng().p['notify_channels'], ['native'])
        self.assertFalse(self.lab.actions)

    def test_ipv4_only_requires_explicit_mode_and_empty_ipv6_bindings(self):
        self.assertEqual(self.eng().p['ipv6'], 'block')
        for field, value in (('alias6', 'CLIENTS6'), ('gateway6', OTHER), ('ipv6', 'off')):
            result = self.edit(**{'ipv6': 'ipv4_only', field: value})
            self.assertEqual(result['fields'][field], 'invalid_family')
        self.assertTrue(self.edit(ipv6='ipv4_only')['ok'])
        self.restart()
        self.assertEqual(self.eng().p['ipv6'], 'ipv4_only')
        self.assertIn('gateway6', self.edit(ipv6='tunnel')['fields'])
        self.assertTrue(self.edit(ipv6='block')['ok'])
        self.assertFalse(self.lab.actions)

    def test_public_match_exposes_only_known_relays_transport_and_digest(self):
        self.lab.values['keepalive'] = '25'
        client = self.service.index()['inventory']['clients'][0]
        signature = f"{BASE['serveraddress']}|51820|{BASE['pubkey']}"
        self.assertEqual(client, dict(uuid=PEER, default4=False, keepalive='25', mullvad=dict(entry=A, exit=A, outer=4,
            digest=hashlib.sha256(signature.encode()).hexdigest())))
        self.lab.values['serveraddress'] = ALL[0]['ipv6_addr_in']
        self.assertEqual(self.service.index()['inventory']['clients'][0]['mullvad']['outer'], 6)
        self.lab.values['pubkey'] = 'unknown'
        self.assertEqual(self.service.index()['inventory']['clients'], [dict(uuid=PEER, default4=False, keepalive='25')])

    def test_guard_restore_reloads_both_uplinks_after_lost_reply(self):
        plan = dict(sources=['10.0.0.2', 'fe80::2'], lan='lan', uplinks=['wan', 'wan2'])
        row = self.lab.rows[self.key]
        row['guard'] = plan
        loaded = dict.fromkeys(plan['uplinks'], plan)
        reloads = []

        def native(op, **args):
            if op == 'check':
                return dict(supported=True, ha=False, revision='wg', routing_hash='test',
                            guards={self.key: row.get('guard')})
            if op == 'guard':
                self.assertEqual(row['rev'], args['rev'])
                row.update(guard=args['guard'], rev=args['next_rev'])
                return {}
            if op == 'reload_guard':
                loaded.update(dict.fromkeys(plan['uplinks'], row['guard']))
                reloads.append(row['guard'])
                if len(reloads) == 1:
                    raise TimeoutError
                return {}
            return self.lab.native(op, **args)
        self.service.native = native
        self.service.kwargs['audit'] = lambda p, inv: dict(self.lab.audit(p, inv), guard_plan=plan)
        with patch('routing.guard_loaded', side_effect=lambda k, expected, inv: all(x == expected for x in loaded.values())):
            with self.assertRaises(ValueError):
                self.act('guard', enabled=False, plan=None)
        self.assertEqual(row['guard'], plan)
        self.assertEqual(loaded, dict.fromkeys(plan['uplinks'], plan))
        self.assertEqual(reloads, [None, plan])

    def test_guard_upgrade_requires_fresh_inventory_and_identical_pins(self):
        base = dict(sources=['192.0.2.10'], lan='lan', uplinks=['wan'])
        plan = dict(base, managed=dict(probe='10.1.1.1'))
        self.lab.rows[self.key]['guard'] = base
        calls = []

        def guarded(op, **args):
            if op == 'check':
                return dict(supported=True, ha=False, revision='wg', routing_hash='test',
                            guards={self.key: self.lab.rows[self.key]['guard']})
            if op == 'guard':
                self.assertEqual(args['revision'], 'wg')
                self.lab.rows[self.key].update(guard=args['guard'], rev=args['next_rev'])
                calls.append(args['guard'])
                return {}
            if op == 'reload_guard':
                return {}
            return self.lab.native(op, **args)

        self.service.native = guarded
        self.service.kwargs['audit'] = lambda p, inv: dict(fingerprint='fp', guard_plan=plan, errors=True)
        with self.assertRaisesRegex(ValueError, 'guard_scope'):
            self.act('guard', enabled=True, plan=plan)
        plan['lan'] = 'opt2'
        self.act('audit')
        with self.assertRaisesRegex(ValueError, 'guard_scope'):
            self.act('guard', enabled=True, plan=plan)
        plan['lan'] = 'lan'
        self.act('audit')
        with patch('routing.guard_loaded', side_effect=lambda k, guard, inv: inv['guards'][k] == guard):
            self.assertTrue(self.act('guard', enabled=True, plan=plan)['enabled'])
            self.assertTrue(self.act('guard', enabled=True, plan=plan)['enabled'])
        self.assertEqual(calls, [plan])
        self.assertTrue(self.eng().row['paused'])
        with patch('routing.guard_loaded', return_value=False), patch.object(self.service, 'native', wraps=guarded) as native:
            with self.assertRaisesRegex(ValueError, 'guard_unconfirmed'):
                self.act('guard', enabled=False, plan=None)
            self.assertEqual([c.kwargs['restore'] for c in native.call_args_list if c.args[0] == 'guard'], [False, True])
            self.assertEqual(sum(c.args[0] == 'reload_guard' for c in native.call_args_list), 2)
            self.assertTrue(self.eng().guard_pending())
        self.assertEqual(self.eng().row['guard'], plan)

    def test_guard_is_separate_from_activation_and_never_takes_a_client_from_the_request(self):
        plan = dict(sources=['192.0.2.10'], lan='lan', uplinks=['wan', 'wan2'])
        calls = []

        def guarded(op, **args):
            if op == 'check':
                return dict(supported=True, ha=False, routing_hash='test')
            if op == 'guard':
                row = self.lab.rows[self.key]
                self.assertEqual(args['rev'], row['rev'])
                row.update(guard=args['guard'], rev=args['next_rev'])
                calls.append(args['guard'])
                return {}
            if op == 'reload_guard':
                calls.append('reload')
                return {}
            return self.lab.native(op, **args)

        self.service.native = guarded
        self.service.kwargs['audit'] = lambda p, inv: dict(fingerprint=self.lab.fingerprint, guard_plan=plan, errors=True)
        with self.assertRaisesRegex(ValueError, 'guard_scope'):
            self.act('guard', enabled=True, plan=plan)
        self.act('audit')
        with self.assertRaisesRegex(ValueError, 'guard_scope'):
            self.act('guard', enabled=True, plan=plan | dict(sources=['192.0.2.11']))
        self.lab.fingerprint = 'changed'
        with self.assertRaisesRegex(ValueError, 'guard_scope'):
            self.act('guard', enabled=True, plan=plan)
        self.act('audit')
        self.assertEqual(calls, [])
        rev = self.eng().row['rev']
        with patch('routing.guard_loaded', return_value=False):
            job = self.service.request('guard', dict(id=self.key, rev=rev, enabled=True, plan=plan))['job']
            self.service.worker(job)
            self.assertEqual(self.service.job(job)['error'], 'guard_unconfirmed')
            self.assertEqual(self.eng().row['guard'], plan)
            self.assertNotIn('audit', self.eng().live)
            with patch.object(self.store, 'write', side_effect=OSError('full')):
                with self.assertRaises(OSError):
                    self.act('guard', enabled=True, plan=plan)
            self.assertEqual(self.eng().row['guard'], plan)
            with self.assertRaisesRegex(ValueError, 'revision_changed'):
                self.service.request('guard', dict(id=self.key, rev=rev, enabled=False, plan=None))
            with self.assertRaisesRegex(ValueError, 'guard_unconfirmed'):
                self.act('guard', enabled=False, plan=None)
            self.assertEqual(self.eng().row['guard'], plan)
        with patch('routing.guard_loaded', return_value=True):
            self.assertTrue(self.act('guard', enabled=True, plan=plan)['enabled'])
            self.assertFalse(self.act('guard', enabled=False, plan=None)['enabled'])
        self.assertEqual(calls, [plan, 'reload', 'reload', None, 'reload'])
        self.assertIsNone(self.eng().row['guard'])
        self.assertTrue(self.eng().row['paused'])
        self.assertIsNone(self.eng().row['active'])
        self.assertFalse(self.lab.actions)

    def test_apply_notifications_without_touching_peer_schedule_or_pause(self):
        self.activate()
        self.act('pause')
        before = self.lab.actions.copy()
        state = self.eng().state.copy()
        self.edit(notify_channels=['native'], notify_events=['rotation'])
        self.assertTrue(self.service.index()['profiles'][0]['state']['notifications_only'])
        eng = self.eng()
        self.assertEqual(self.service.run_profile(eng, 'activate', dict(rev=eng.row['rev'])),
                         dict(decision='notifications_applied'))
        self.assertEqual(before, self.lab.actions)
        self.assertEqual(self.eng().state, state)
        self.assertTrue(self.eng().row['paused'])
        self.assertEqual(self.eng().row['active']['notify_channels'], ['native'])
        self.assertEqual(notifications.status(self.eng()), {})
        self.edit(multihop=False, notify_channels=[])
        self.assertIsNone(profiles.settings_change(self.eng().row))
        with self.assertRaisesRegex(ValueError, 'preview_required'):
            self.act('activate')
        self.assertEqual(before, self.lab.actions)

    def test_notifytest_routes_to_active_bell_no_rotation_and_rate_limit(self):
        self.edit(notify_channels=['native'])
        def send():
            args = dict(id=self.key, rev=self.eng().row['rev'])
            job = self.service.request('notifytest', args)['job']
            self.service.worker(job)
            return self.service.job(job)
        self.assertEqual(send()['error'], 'notify_disabled')
        self.activate()
        self.edit(notify_channels=['webhook'])
        before = self.lab.actions.copy()
        self.assertEqual(send()['result']['delivered'], ['native'])
        self.lab.now += 5
        self.assertEqual(send()['error'], 'notify_cooldown')
        self.assertEqual(self.lab.actions, before)

    def test_summary_private_job_idempotent_after_restart(self):
        self.edit(notify_channels=['native'], notify_summary='daily', schedule=False)
        self.activate()
        with self.assertRaisesRegex(ValueError, 'invalid_action'):
            self.service.request('summary', {})
        self.lab.now = 1782648000  # 12:00 UTC
        self.service.tick()
        jobs = [job for job in self.jobs if self.service.job(job)['action'] == 'summary']
        self.assertEqual(len(jobs),1)
        self.service.worker(jobs[0])
        self.assertEqual(notifications.status(self.eng())['event'], 'summary')
        self.restart()
        self.jobs.clear()
        self.service.tick()
        self.assertFalse(self.jobs)

    def test_delivery_failure_cannot_undo_a_confirmed_connection(self):
        self.edit(notify_channels=['native'])
        self.activate()
        old = self.lab.values
        with patch.object(notifications, 'dispatch', side_effect=OSError), patch('main.notify') as alert:
            args = dict(id=self.key, rev=self.eng().row['rev'])
            job = self.service.request('rotate', args)['job']
            self.service.worker(job)
            alert.assert_called_once_with(self.key, 'notification_failed')
        self.assertEqual(self.service.job(job)['status'], 'done')
        self.assertNotEqual(old, self.lab.values)
        self.assertEqual(self.lab.values, self.eng().state['managed'])

    def test_single_manual_job_scheduled_rotation_and_restore(self):
        self.edit(multihop=False, entry_countries=['DE'], exit_countries=[], different_providers=True)
        self.activate()
        first = self.lab.values
        host, _ = selection.identify(ALL, first)
        other = B if host == A else A
        with self.assertRaisesRegex(ValueError, 'single_server_required'):
            self.act('manual', entry=other, exit=C)
        self.assertEqual(self.lab.values, first)
        args = dict(id=self.key, rev=self.eng().row['rev'], entry=other)
        job = self.service.request('manual', args)['job']
        self.service.worker(job)
        self.assertEqual(self.service.job(job)['status'], 'done')
        expected = next(r for r in ALL if r['hostname'] == other)
        second = dict(serveraddress=expected['ipv4_addr_in'], serverport=51820, pubkey=expected['pubkey'])
        self.assertEqual(self.lab.values, second)
        self.lab.now += 86400
        self.act('scheduled')
        self.assertEqual(self.lab.values, first)
        self.act('restore')
        self.assertEqual(self.lab.values, second)
        self.assertTrue(all(v['serverport'] == 51820 for v in self.lab.attempts))

    def test_single_no_second_server_no_fallback(self):
        self.edit(multihop=False, entry_hosts=[B])
        self.activate()
        with self.assertRaisesRegex(ValueError, 'server_must_change'):
            self.act('rotate')
        self.assertEqual(len(self.lab.attempts), 1)
        self.assertEqual(selection.identify(ALL, self.lab.values), (B, B))

    def test_single_watchdog_repair_and_replacement_use_active_mode(self):
        self.edit(multihop=False, watchdog=True, threshold=1, exit_countries=[])
        self.activate()
        self.edit(multihop=True, exit_countries=['CH'])
        self.install_guard()
        first = self.lab.values
        self.lab.now += 600
        self.lab.fail = ['tunnel_unresponsive'] * 3
        self.act('watchdog')
        self.assertEqual(self.lab.actions[-3:], ['repair', 'write', 'apply'])
        self.assertNotEqual(first, self.lab.values)
        self.assertEqual(self.lab.values['serverport'], 51820)
        self.assertFalse(self.eng().row['active']['multihop'])

    def test_failed_switch_restores_active_multihop_and_keeps_single_draft(self):
        self.edit(entry_hosts=[B], exit_hosts=[C])
        self.activate()
        old = self.lab.values
        self.edit(multihop=False, entry_hosts=[D], exit_countries=[])
        self.setup_review()
        self.lab.fail = ['exit_unavailable']
        with self.assertRaisesRegex(ValueError, 'exit_unavailable'):
            self.act('activate')
        self.assertEqual(self.lab.attempts[-2]['serverport'], 51820)
        self.assertEqual(self.lab.values, old)
        self.assertTrue(self.eng().row['active']['multihop'])
        self.assertFalse(self.eng().row['draft']['multihop'])
        self.assertFalse(self.eng().state.get('critical'))

    def test_restore_cannot_switch_modes_but_explicit_baseline_can(self):
        self.edit(multihop=False, entry_hosts=[B])
        self.activate()
        self.edit(multihop=True, entry_hosts=[A, B], exit_hosts=[C])
        self.activate()
        old = self.lab.values
        self.assertEqual(old['serverport'], ALL[2]['multihop_port'])
        with self.assertRaisesRegex(ValueError, 'restore_forbidden'):
            self.act('restore')
        self.assertEqual(self.lab.values, old)
        self.act('baseline')
        self.assertEqual(self.lab.values, BASE)
        self.assertIsNone(self.eng().row['active'])

    def test_measure_honours_single_draft_without_changing_active_peer(self):
        self.activate()
        old = self.lab.values
        self.edit(multihop=False, entry_hosts=[B], exit_countries=[])
        with patch.object(self.lab, 'measure', return_value={}) as measure:
            self.act('measure')
            self.assertEqual([r['hostname'] for r in measure.call_args.args[2]], [B])
        self.assertEqual(old, self.lab.values)
        self.assertTrue(self.eng().row['active']['multihop'])

    def test_pending_mode_blocks_manual_job_and_preview_checks_outer_family(self):
        self.edit(multihop=False, entry_hosts=[B])
        self.activate()
        self.edit(outer=6)
        self.assertFalse(self.act('preview')['current_allowed'])
        self.edit(multihop=True)
        with self.assertRaisesRegex(ValueError, 'draft_pending'):
            self.act('manual', entry=B, exit=C)
        self.assertEqual(selection.identify(ALL, self.lab.values), (B, B))

    def test_endpoint_only_mode_switch_keeps_session_and_rechecks_exit(self):
        self.edit(entry_hosts=[C], exit_hosts=[A])
        with patch.object(self.lab, 'check', wraps=self.lab.check) as check:
            self.activate()
            self.assertIsNone(check.call_args.kwargs['since'])
            self.assertTrue(check.call_args.kwargs['verify_exit'])
            self.assertEqual(selection.identify(ALL, self.lab.values), (C, A))
            self.edit(multihop=False, entry_hosts=[C])
            self.activate()
            self.assertEqual(check.call_args.kwargs['since'], self.lab.now)
            self.assertEqual(selection.identify(ALL, self.lab.values), (C, C))

    def test_passive_preview_audit_only(self):
        self.service.tick()
        self.assertFalse(self.jobs)
        with self.assertRaisesRegex(ValueError, 'preview_required'):
            self.act('activate')
        self.act('preview')
        with self.assertRaisesRegex(ValueError, 'audit_required'):
            self.act('activate')
        self.act('check')
        self.assertFalse(self.lab.actions)
        self.assertFalse(self.eng().state.get('day'))
        self.assertIsNone(self.eng().row['active'])

    def test_preflight_required(self):
        self.setup_review()
        self.lab.bad_path = True
        with self.assertRaisesRegex(ValueError, 'preflight_failed'):
            self.act('activate')
        self.assertFalse(self.lab.actions)

    def test_versions_invalidate_plan(self):
        self.setup_review()
        self.lab.version = 'def'
        with self.assertRaisesRegex(ValueError, 'preview_required'):
            self.act('activate')
        self.act('preview')
        self.lab.rev += 1
        with self.assertRaisesRegex(ValueError, 'preview_required'):
            self.act('activate')
        self.assertFalse(self.lab.actions)

    def test_activation_rotation_previous_and_release(self):
        self.activate()
        first = self.lab.values
        self.assertEqual(self.eng().state['baseline'], BASE)
        self.act('rotate')
        second = self.lab.values
        self.assertFalse(set(selection.identify(ALL, first)) & set(selection.identify(ALL, second)))
        self.act('restore')
        self.assertEqual(first, self.lab.values)
        self.act('pause')
        with self.assertRaisesRegex(ValueError, 'paused'):
            self.act('rotate')
        self.act('resume')
        with self.assertRaisesRegex(ValueError, 'release_first'):
            self.act('remove')
        self.act('release')
        self.act('remove')
        self.assertEqual(first, self.lab.values)
        self.assertFalse(self.lab.rows)

    def test_baseline_explicit(self):
        self.activate()
        self.act('baseline')
        self.assertEqual(BASE, self.lab.values)
        self.assertIsNone(self.eng().row['active'])

    def test_timeout_remains_draft(self):
        self.activate()
        old = self.lab.values
        self.edit(entry_countries=['AT'], exit_countries=['CH'])
        self.setup_review()
        self.lab.fail = ['timeout']
        with self.assertRaises(TimeoutError):
            self.act('activate')
        self.assertEqual(self.lab.values, old)
        self.assertNotEqual(self.eng().row['active'], self.eng().row['draft'])

    def test_no_retry_on_exit_outage(self):
        self.setup_review()
        self.lab.fail = ['exit_unavailable']
        with self.assertRaisesRegex(ValueError, 'exit_unavailable'):
            self.act('activate')
        self.assertEqual(self.lab.attempts, [self.lab.attempts[0], BASE])
        self.assertIsNone(self.eng().row['active'])

    def test_retry_uses_only_new_draft(self):
        self.activate()
        self.edit(entry_countries=['AT'], exit_countries=['CH', 'GB', 'FR'])
        self.setup_review()
        self.lab.fail = ['exit_mismatch', None]
        self.act('activate')
        self.assertEqual(selection.identify(ALL, self.lab.values)[0], D)
        self.assertEqual(self.eng().row['active']['entry_countries'], ['AT'])

    def test_committed_while_policy_changed_or_cache_expired(self):
        self.activate()
        self.edit(entry_countries=[], exit_countries=[])
        self.setup_review()
        before = self.lab.values
        with self.assertRaisesRegex(ValueError, 'no_entry'):
            self.act('activate')
        self.assertEqual(self.lab.values, before)
        self.assertNotEqual(self.eng().row['active'], self.eng().row['draft'])

    def test_retention_purged_when_paused(self):
        self.activate()
        self.act('pause')
        self.lab.now += 31 * 86400
        self.service.tick()
        state = self.store.read(self.key)
        self.assertEqual(state['history'], [])
        self.assertEqual(state['records'], [])
        self.assertEqual(state['baseline'], BASE)
        self.assertFalse(self.jobs)

    def test_block_illegal_manual_and_old_baseline(self):
        self.edit(excluded_countries=['DE'])
        self.activate()
        prior = self.lab.values
        with self.assertRaisesRegex(ValueError, 'excluded_country'):
            self.act('manual', entry=A, exit=C)
        with self.assertRaisesRegex(ValueError, 'restore_forbidden'):
            self.act('baseline')
        self.assertEqual(self.lab.values, prior)

    def test_clean_job_output_and_queued_timeout(self):
        self.service.monotonic = lambda: self.lab.now
        args = dict(id=self.key, rev=self.eng().row['rev'])
        submitted = self.service.request('audit', args)
        self.lab.now += 601
        self.assertEqual(self.service.request('job', submitted)['error'], 'timeout')
        second = self.service.request('audit', args)
        self.assertNotEqual(submitted, second)
        self.service.worker(second['job'])
        self.assertEqual(set(self.service.request('job', second)), {'ok', 'result', 'progress', 'status'})

    def test_wrong_exit_three_attempts(self):
        self.setup_review()
        self.lab.fail = ['exit_mismatch', None] * 3
        with self.assertRaisesRegex(ValueError, 'exit_mismatch'):
            self.act('activate')
        self.assertEqual(len(self.lab.attempts), 6)
        self.assertEqual(len(self.eng().state['blocked']), 3)
        self.assertFalse(self.eng().state['success'])
        self.assertEqual(self.lab.values, BASE)

    def test_no_write_when_safety_inconclusive(self):
        self.setup_review()
        for code in ('admin_disabled', 'ha_unsupported', 'gateway_binding_4', 'wg_pending_reload'):
            self.lab.issues = [code]
            with self.assertRaisesRegex(ValueError, code):
                self.act('activate')
        self.lab.issues = []
        self.lab.fingerprint = 'new'
        with self.assertRaisesRegex(ValueError, 'manual_review'):
            self.act('activate')
        self.assertFalse(self.lab.actions)

    def test_no_blind_rollback(self):
        self.setup_review()
        self.lab.fail = ['admin']
        with self.assertRaisesRegex(ValueError, 'external_change'):
            self.act('activate')
        self.assertEqual(3333, self.lab.values['serverport'])
        self.assertEqual(self.eng().state['critical'], 'external_change')
        self.assertEqual(len(self.lab.attempts), 1)

    def test_unverified_rollback_critical(self):
        self.setup_review()
        self.lab.fail = ['exit_mismatch', 'tunnel_unresponsive']
        with self.assertRaisesRegex(ValueError, 'rollback_unverified'):
            self.act('activate')
        self.assertEqual(self.eng().state['critical'], 'rollback_unverified')

    def test_power_loss_after_native_actions(self):
        for fault in ('write', 'apply', 'probe', 'put'):
            with self.subTest(fault=fault):
                self.setUp()
                self.setup_review()
                self.lab.crash = fault
                with self.assertRaises(Crash):
                    self.act('activate')
                self.lab.crash = None
                self.restart()
                for action in ('preview', 'audit', 'check'):
                    with self.assertRaisesRegex(ValueError, 'recovery_required'):
                        self.act(action)
                self.service.tick(boot=True)
                self.service.worker(self.jobs[0])
                self.assertEqual(self.service.job(self.jobs[0])['status'], 'done')
                self.assertFalse(self.store.read(self.eng().journal))
                self.assertEqual(self.lab.values == BASE, fault != 'put')
                self.assertEqual(bool(self.eng().row['active']), fault == 'put')

    def test_loss_after_each_journal_boundary(self):
        real = Engine.stage
        for stage in ('prepared', 'written', 'applied', 'verified', 'rollback', 'reverted'):
            with self.subTest(stage=stage):
                self.setUp()
                self.setup_review()
                if stage in ('rollback', 'reverted'):
                    self.lab.fail = ['exit_unavailable']

                def fault(engine, job, phase):
                    real(engine, job, phase)
                    if phase == stage:
                        raise Crash()

                with patch.object(Engine, 'stage', fault), self.assertRaises(Crash):
                    self.act('activate')
                self.restart()
                self.eng().recover()
                self.assertEqual(self.lab.values == BASE, stage != 'verified')
                self.assertFalse(self.store.read(self.eng().journal))
                self.assertEqual(bool(self.eng().row['active']), stage == 'verified')

    def test_bad_journal(self):
        self.store.write(self.eng().journal, {'payload': {}, 'digest': 'bad'})
        with self.assertRaisesRegex(ValueError, 'invalid_journal'):
            self.eng().recover()
        self.assertFalse(self.lab.actions)

    def test_stale_catalog_keeps_checking(self):
        self.activate()
        self.lab.stale = True
        self.assertTrue(self.act('check')['verified'])
        with self.assertRaisesRegex(ValueError, 'catalog_stale'):
            self.act('rotate')

    def test_job_dedup_tick_and_ui(self):
        self.activate()
        self.lab.now += 86400
        self.service.tick()
        self.service.tick()
        self.assertEqual(len(self.jobs), 1)
        self.service.worker(self.jobs[0])
        self.service.tick()
        self.service.tick()
        self.assertEqual(len(self.jobs), 2)  # refresh, then scheduled
        args = dict(id=self.key, rev=self.eng().row['rev'])
        with self.assertRaisesRegex(ValueError, 'busy'):
            self.service.request('rotate', args)
        self.service.worker(self.jobs[-1])
        self.assertEqual(self.service.job(self.jobs[-1])['status'], 'done')
        self.service.tick()
        self.assertEqual(len(self.jobs), 2)
        first = self.service.request('check', args)
        self.assertEqual(first, self.service.request('check', args))
        self.assertEqual(len(self.jobs), 3)
        with self.store.lock(self.key):
            self.service.worker(first['job'])
            self.assertEqual(self.service.job(first['job'])['error'], 'busy')

    def test_same_pair_repair_and_manual_check(self):
        self.edit(watchdog=True, threshold=1)
        self.activate()
        self.install_guard()
        self.lab.now += 600
        self.lab.fail = ['tunnel_unresponsive'] * 3
        self.act('check')
        self.assertNotIn('repair', self.lab.actions)
        old = self.lab.values
        self.act('watchdog')
        self.assertEqual(self.lab.actions[-1], 'repair')
        self.assertEqual(old, self.lab.values)
        self.assertEqual(len(self.eng().state['success']), 1)

    def test_repair_replacement_and_no_repair_if_ambiguous(self):
        self.edit(watchdog=True, threshold=1)
        self.activate()
        self.install_guard()
        self.lab.now += 600
        self.lab.fail = ['tunnel_unresponsive', None]
        self.act('watchdog')
        self.assertNotIn('repair', self.lab.actions)
        self.lab.now += 600
        self.lab.fail = ['tunnel_unresponsive'] * 3
        self.act('watchdog')
        self.assertEqual(self.lab.actions[-3:], ['repair', 'write', 'apply'])
        self.assertEqual(len(self.eng().state['success']), 2)

    def test_input_rejection_exclusivity_and_history(self):
        for k, v in [('server', ''), ('server', '0'), ('wan', '../x'), ('source_alias', 'bad|name'),
                     ('retention', -1), ('at', '25:00'), ('attempts', True), ('name', '<script>')]:
            self.assertIn(k, self.edit(**{k: v})['fields'])
        self.assertIn('peer', self.service.save(PROFILE)['fields'])
        self.assertTrue(profiles.overlap(['10.0.0.0/24'], ['10.0.0.25/32']))
        self.assertFalse(profiles.overlap(['10.0.0.0/24'], ['10.0.1.25/32']))
        with self.assertRaisesRegex(ValueError, 'invalid_id'):
            self.service.request('job', {'job': '../../etc'})
        with self.assertRaisesRegex(ValueError, 'invalid_action'):
            self.service.request('scheduled', {})
        self.activate()
        for payload in (self.service.index(), self.service.request('catalog', {'id': self.key}),
                        self.service.request('history', {'id': self.key})):
            self.assertNotRegex(json.dumps(payload), 'NEVER|pubkey|privkey|"psk"')
        path = self.store.path(self.key, False)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertNotIn('NEVER', path.read_text())
        self.act('clear')
        self.assertFalse(self.eng().state['history'])


    def test_failed_client_retest_write_cannot_clear_durable_block(self):
        self.activate()
        row = dict(fingerprint='lab', family=4, result='leak', scenario='down', device='B')
        self.act('record', record=row)
        before = self.store.path(self.key, False).read_bytes()
        original = self.store.write

        def full(key, data, volatile=False):
            if key == self.key and not volatile:
                raise OSError('disk full')
            original(key, data, volatile)

        with patch.object(self.store, 'write', full), self.assertRaises(OSError):
            self.act('record', record=dict(row, result='passed'))
        self.assertEqual(self.store.path(self.key, False).read_bytes(), before)
        self.restart()
        self.assertEqual(self.act('audit')['retests'], [dict(scenario='down', device='B', family=4)])
        self.assertEqual(self.store.read(self.key)['records'][-1]['result'], 'leak')

    def test_client_failure_recheck_never_grants_or_revokes_the_other_family(self):
        self.activate()
        failed = dict(fingerprint='lab', family=4, result='failed', scenario='down', device='A')
        self.act('record', record=failed)
        report = self.act('record', record=dict(failed, result='passed'))
        self.assertFalse(report['verified'])
        self.assertEqual(report['review']['6'], ['passed'])
        review = dict(failed, result='passed', scenario='review', device='admin')
        self.assertTrue(self.act('record', record=review)['verified'])
        self.act('clear')
        self.assertFalse(self.act('record', record=review)['verified'])

    def test_aged_client_failure_blocks_daily_rotation_before_reservation(self):
        self.activate()
        self.act('record', record=dict(fingerprint='lab', family=6, result='failed', scenario='down', device='A'))
        self.act('clear')
        self.setup_review()
        self.lab.now += 86400
        before = self.store.read(self.key)
        writes = self.lab.actions.copy()
        with self.assertRaisesRegex(ValueError, 'routing_conflict'):
            self.act('scheduled')
        self.assertEqual(self.lab.actions, writes)
        self.assertEqual(self.store.read(self.key).get('day'), before.get('day'))
        self.assertEqual(self.store.read(self.key).get('backoff'), before.get('backoff'))


if __name__ == '__main__':
    unittest.main()

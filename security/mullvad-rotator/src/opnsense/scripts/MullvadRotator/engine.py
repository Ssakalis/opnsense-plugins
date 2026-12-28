"""One Engine per locked profile. All time, network and configuration IO is injected."""
from contextlib import contextmanager
import hashlib
import ipaddress
import json
import re
import secrets
import syslog
import time

import clientchecks
from clientgate import ClientGate
import health
import notifications
import ownership
from guardops import GuardChange
import profiles
from probes import ProbeBatch, sample
import quantum
import routing
import selection
from storage import error_code, identifier, require, REV


class TargetFailure(ValueError):
    """A completed active verification isolated a tunnel or exit failure."""
    restored_revision = None


def fields(inv, profile):
    peers = [r for r in inv['clients'] if r['uuid'] == profile['peer']]
    require(len(peers) == 1, 'peer_missing')
    return {k: peers[0][k] for k in ('serveraddress', 'serverport', 'pubkey')}


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def prune(rows, now, days, count):
    return [r for r in rows if now - r['time'] <= days * 86400][-count:]


def manual_target(args, profile):
    """An incomplete target is never a request to choose a server automatically."""
    supplied = {k for k in args if k not in ('rev', 'id')}
    expected = {'entry', 'exit'} if profile['multihop'] else {'entry'}
    require(supplied == expected and all(isinstance(args[k], str)
            and re.fullmatch('[a-z0-9][a-z0-9-]{0,62}', args[k]) for k in expected), 'recovery_target')
    return args['entry'], args.get('exit', args['entry'])


def notify(profile_id, code):
    syslog.openlog('mullvadrotator')
    syslog.syslog(syslog.LOG_NOTICE if code in ('healthy', 'confirmed') else syslog.LOG_WARNING,
                  'profile %s %s' % (profile_id, code))


class Engine:
    HELD_PHASES = ('prepared', 'written', 'applied', 'parked', 'resuming', 'verified', 'opening',
                   'reverted', 'aligning')

    def __init__(self, row, store, native, catalog, probes, clock=time.time, audit=routing.audit,
                 alert=notify, rng=None, progress=lambda n: None, job_status=None):
        self.row, self.key = row, identifier(row['id'])
        self.store, self.native, self.catalog = store, native, catalog
        self.probes, self.audit, self.alert, self.rng = probes, audit, alert, rng
        self.now, self.progress = lambda: int(clock()), progress
        self.job_status = job_status
        self.live = store.read(self.key, True)
        self.journal = 'journal-' + self.key
        self.repair_cycle = None
        self.confirmed_down = False
        self.p = row['active'] or row['draft']
        self.align_watchdog()
        self.reload_state()

    def align_watchdog(self):
        # A model commit can outlive the process writing the volatile timer.
        # Both the overview and cron load the same active interval here.
        watch = self.live.get('watchdog', {})
        checked = watch.get('checked_at')
        if type(checked) is int and 0 < checked <= self.now():
            watch.update(health.check_times(checked, self.p['interval']))
        elif 'checked_at' in watch:
            watch.pop('next_check', None)

    def reload_state(self):
        self.state = self.store.read(self.key)
        clientchecks.restore(self.state, self.key)
        ownership.legacy(self.row, self.state)
        self.trim()

    def trim(self):
        # Audits and client observations can persist while self.p is a draft.
        retention = (self.row['active'] or self.row['draft'])['retention']
        for target, key, n in [(self.state, 'history', 500), (self.state, 'records', 200),
                               (self.live, 'checks', 288), (self.state, 'success', 200)]:
            target[key] = prune(target.get(key, []), self.now(), retention, n)
        self.state['blocked'] = {k: t for k, t in self.state.get('blocked', {}).items() if t > self.now()}

    def persist(self):
        self.trim()
        self.store.write(self.key, self.state)

    def runtime(self):
        self.store.write(self.key, self.live, True)

    def revoke_protection(self, family=None):
        # A removed binding revokes every approval. A failed check revokes
        # approval of that family and also invalidates the combined proof.
        self.state['protection'] = ''
        self.state.pop('boot_policy', None)
        if family is None:
            clientchecks.revoke(self.state, self.key)
        for row in self.state['records']:
            if (row['scenario'] == 'review' and row['result'] == 'passed'
                    and (family is None or row['family'] == family)):
                row['revoked'] = True

    def change(self, **data):
        with self.store.lock('config', wait=True):
            self._put(**data)

    def _put(self, **data):
        rev = data.pop('next_rev', secrets.token_hex(16))
        row = self.row | data
        self.native('put', **row, next_rev=rev)
        self.row = row | {'rev': rev}

    def scheduled_day(self):
        """A past slot skipped on edit is not an actual run at a different time."""
        day = self.state.get('day', '')
        for slot in self.state.get('skip_slots', []):
            if health.same_weekly_slot(self.p, slot) and health.valid_slot_date(slot.get('day')):
                day = max(day, slot['day'])
        return day

    def schedule_retry(self):
        """Only a complete preflight record can defer a slot or carry its count."""
        retry = self.state.get('schedule_retry')
        if not isinstance(retry, dict) or 'retry_at' not in retry:
            return {}
        count, when, error = retry.get('count'), retry['retry_at'], retry.get('error')
        if (type(count) is int and 1 <= count <= 3 and isinstance(error, str) and error
                and (when is None or (type(when) is int and when > 0))):
            return retry
        return {}

    def schedule(self, now, zone):
        retry = self.schedule_retry()
        if retry.get('worker') and self.job_status:
            try:
                if self.job_status(retry['worker'])['status'] == 'running':
                    return dict(schedule_status='running')
            except ValueError as exc:
                if str(exc) != 'job_missing':
                    raise
        return health.schedule(self.p, self.scheduled_day(), retry, now, zone)

    def start_schedule(self, args):
        zone = args.get('zone') or self.native('inventory')['timezone']
        now = self.now()
        today = health.day(now, zone)
        require(args.get('day', today) == today, 'slot_expired')
        require(self.schedule(now, zone).get('schedule_status') == 'ready', 'already_ran')
        require(self.store.read('refresh').get('status') not in ('queued', 'running'), 'catalog_waiting')
        self.schedule_slot, self.day_reserved = (today, zone), False
        # A lost worker should not start unlimited preflights. Keep the retry
        # marker separate from the reservation made at the first possible write.
        self.prior_retry = old = self.schedule_retry()
        slot = dict(day=today, at=self.p['at'], days=self.p['days'])
        same = old.get('day') == today and health.same_weekly_slot(self.p, old)
        count = 1 + (old['count'] if same else 0)
        self.state['schedule_retry'] = dict(slot, count=count, error='timeout',
                                            retry_at=health.retry_time(count, now, zone),
                                            worker=args.get('worker'), deadline=args.get('deadline'))

    def reserve_day(self, job, inv):
        # The profile lock spans the job. A prepared journal exists but the
        # first write/apply is still ahead of us. Same-job retries share it.
        today, zone = self.schedule_slot
        # A long measurement can span midnight or a system time zone edit.
        # This is the last check before we charge the slot under the model lock.
        require(zone == inv['timezone'] == self.native('inventory')['timezone']
                and health.day(self.now(), zone) == today == job['day'], 'slot_expired')
        require(self.store.read('refresh').get('status') not in ('queued', 'running'), 'catalog_waiting')
        if not self.day_reserved:
            require(health.due(self.p, self.scheduled_day(), self.now(), zone), 'already_ran')
            updated = dict(self.state, day=today)
            updated.pop('schedule_retry', None)
            self.store.write(self.key, updated)
            self.state = updated
            self.day_reserved = True

    def defer_schedule(self, error):
        if self.day_reserved:
            return
        retry = self.state.pop('schedule_retry')
        if error in ('catalog_waiting', 'slot_expired'):
            if self.prior_retry:
                self.state['schedule_retry'] = self.prior_retry
            return
        today, zone = self.schedule_slot
        now = self.now()
        if health.day(now, zone) != today:
            return
        # Safety or ownership refusals need attention. Only retry temporary faults.
        retryable = error.startswith('catalog_') or error in {
            'busy', 'timeout', 'entry_route', 'wan_down', 'wan_unknown', 'runtime_peer',
            'preflight_failed', 'revision_conflict', 'adapter_error', 'probe_path', 'exit_unavailable',
        }
        when = health.retry_time(retry['count'], now, zone) if retryable else None
        self.state['schedule_retry'] = dict(retry, worker=None, error=error, retry_at=when)

    def past_slot(self, now=None, zone=None):
        """Only a newly enabled or changed plan starts with future slots."""
        active, draft = self.row['active'], self.row['draft']
        if not draft['schedule'] or (active and active['schedule'] and health.same_weekly_slot(active, draft)):
            return None
        zone = zone or self.native('inventory')['timezone']
        if now is None:
            now = self.now()
        if health.due(draft, self.state.get('day'), now, zone):
            return dict(at=draft['at'], days=draft['days'], day=health.day(now, zone))

    def apply_settings(self):
        """Caller holds profile and config locks and has checked the entire diff."""
        draft = self.row['draft']
        if slot := self.past_slot():
            # Persist before the model write so cron cannot catch up a past
            # slot after a crash. Keep the current slot if the write fails.
            self.state['skip_slots'] = [
                dict(at=self.p['at'], days=self.p['days'], day=self.scheduled_day()),
                slot,
            ]
            self.persist()
        self._put(active=draft)
        if any(self.p[k] != draft[k] for k in ('watchdog', 'targets', 'threshold')):
            self.live.pop('watchdog', None)
        self.p = draft
        self.align_watchdog()
        self.live.pop('plan', None)
        self.live.pop('preview', None)
        self.runtime()

    def event(self, trigger, decision, old=None, new=None, result=None, error='', rollback='', *, save=True):
        result = result or {}
        self.state['history'].append(dict(time=self.now(), trigger=trigger, decision=decision,
                                          old=old, new=new, error=error, rollback=rollback,
                                          ms=result.get('ms'), loss=result.get('loss')))
        if save:
            self.persist()

    def critical(self, reason, job=None):
        # A pre-existing, unbound warning is never evidence for a new job.
        # Only adopt_legacy_hold may bind a known old failure.
        if self.state.get('critical') and not self.state.get('critical_tx'):
            return
        if self.state.get('critical_tx') not in (None, (job or {}).get('next_rev')):
            return
        bound = job and self.state.get('critical_tx') != job['next_rev']
        if bound:
            self.state['critical_tx'] = job['next_rev']
        if self.state.get('critical') != reason:
            self.state['critical'] = reason
            self.event('recovery', 'manual', error=reason)
            self.alert(self.key, reason)
        elif bound:
            self.persist()

    def target_profile(self, job):
        return self.row['draft'] if job['trigger'] == 'activate' else self.row['active'] or self.p

    def same_guard_owner(self, job):
        """A child can use active policy while its parent's target belongs to a draft."""
        active = self.row['active']
        profile = self.target_profile(job)
        return (active and self.row.get('guard') and active['instance'] == profile['instance']
                and routing.review_profile(active) == routing.review_profile(profile)
                and job.get('owner') == digest([profile, self.row['guard']]))

    def previous_target(self, job):
        """A lost child write can leave a grandparent's B live while C is stored."""
        source = job.get('running_before')
        parent = job.get('parent') or {}
        if source is None and self.held_return(parent) and job['current'] == parent['new']:
            source = parent
        if source is None:
            return None
        require(isinstance(source, dict) and {'trigger', 'next_rev', 'target', 'relay_binding'} <= source.keys()
                and job['trigger'] == 'reassign' and job.get('gate')
                and source.get('id') == job['id'] and source.get('rev') == job['rev']
                and source.get('gate') == job['gate'] and self.same_guard_owner(source)
                and source.get('new') == job['current'] and source.get('target') != job['target']
                and isinstance(source['relay_binding'], dict) and source['relay_binding'].get('names') == job['current']
                and source['relay_binding'].get('scope') == ownership.scope(
                    self.row, self.target_profile(source), source['target'], source['next_rev']), 'invalid_journal')
        if parent and 'running_before' in job:
            prior = parent if source['target'] == parent['target'] else parent.get('running_before', {})
            require(all(prior.get(k) == v for k, v in source.items()), 'invalid_journal')
        return source

    def read_journal(self):
        envelope = self.store.read(self.journal)
        job = envelope.get('payload')
        require(isinstance(job, dict) and envelope.get('digest') == digest(job)
                and job.get('id') == self.key and isinstance(job.get('next_rev'), str) and REV.fullmatch(job['next_rev'])
                and job.get('phase') in ('prepared', 'written', 'applied', 'verified', 'opening',
                                         'rollback', 'reverted', 'parked', 'restored', 'resuming', 'aligning')
                and ownership.valid(job.get('new')) and ownership.valid(job.get('current')),
                'invalid_journal')
        require(self.row['rev'] == job['rev'] or (
            job['phase'] in ('verified', 'opening') and self.row['rev'] == job['next_rev']), 'revision_changed')
        profile = self.target_profile(job)
        # A legacy rollback can gain native_rev on the first new write.
        # Modern rotations also carried the target binding at preparation.
        if 'native_rev' in job and ('relay_binding' in job or 'prior_budget' in job):
            require(job.get('owner') and job.get('fingerprint'), 'invalid_journal')
        if 'owner' in job:
            require(job['owner'] == digest([profile, self.row.get('guard')]), 'ownership_unknown')
        if job.get('gate'):
            require(isinstance(job['gate'], str) and REV.fullmatch(job['gate']) and job.get('rollback_policy') == 'hold'
                    and job.get('owner'), 'invalid_journal')
        if job['phase'] == 'aligning' or 'returning' in job:
            require(job.get('gate') and not job.get('park_marker') and job['old'] != job['target']
                    and (('returning' not in job and job['phase'] == 'aligning') or
                         (job['phase'] == 'opening' and job['returning'] is True
                          and job.get('outcome') == 'exit_confirmed')), 'invalid_journal')
        if self.held_return(job):
            require(job.get('native_rev') is not None and (job.get('repair_cycle') or job.get('prior_budget')),
                    'invalid_journal')
        parent = job.get('parent', {})
        require(isinstance(parent, dict) and ('parent' not in job or parent.get('phase') in self.HELD_PHASES),
                'invalid_journal')
        if self.held_return(parent):
            require(job.get('gate') and job['trigger'] == 'reassign'
                    and parent.get('gate') == job['gate'] and parent.get('id') == job['id']
                    and self.same_guard_owner(parent) and parent.get('rev') == job['rev']
                    and job['old'] in (parent.get('old'), parent.get('target'))
                    and job['current'] in (parent.get('current'), parent.get('new')), 'invalid_journal')
        return job

    def check_native_revision(self, job, inv):
        expected = job.get('restored_rev') if job['phase'] == 'restored' else None
        expected = expected if expected is not None else job.get('native_rev')
        if expected is None:
            # Pre-0.6.6 rollback journals did not record either field.
            require('owner' not in job and 'native_rev' not in job, 'invalid_journal')
            return
        actual = fields(inv, self.p)
        if job['old'] != job['target'] and (
                (job['phase'] in ('prepared', 'aligning') and actual == job['target']) or
                (job['phase'] == 'rollback' and actual == job['old'] and expected != inv['revision'])):
            # A lost acknowledgement permits exactly one substitution. Prove
            # the entire previous revision using a read-only native projection.
            prior = job['target'] if job['phase'] == 'rollback' else job['old']
            proof = self.native('check', profile=self.p, prior=prior)
            require(not proof['issues'] and proof['revision'] == inv['revision']
                    and fields(proof, self.p) == actual and proof.get('prior_revision') == expected,
                    'revision_conflict')
            return
        require(expected == inv['revision'], 'revision_conflict')

    def journal_peer(self, job, inv):
        """Check the stored image and identify which peer actually runs."""
        phase = job['phase']
        actual = fields(inv, self.p)
        expected = (job['old'], job['target']) if phase in ('prepared', 'rollback', 'aligning') else (
            job['old'] if phase in ('reverted', 'parked') else job['target'],)
        if phase == 'restored' or job.get('returning'):
            expected = (self.restored_peer(job),)
        require(actual in expected, 'external_change')
        self.check_native_revision(job, inv)

        source = self.previous_target(job)

        def loaded(peer):
            profile = self.p
            if source and peer == source['target']:
                profile = self.target_profile(source)
            elif job['trigger'] == 'activate':
                profile = self.row['draft'] if peer == job['target'] else self.origin(peer)
            return self.runtime_owner(inv, peer, profile=profile)

        # A confirmed replacement may begin with A saved but B running.
        # The child's native preimage is A, its only prior runtime is B.
        previous = source['target'] if source else job['old']
        if phase == 'prepared' and actual == job['old']:
            require(loaded(previous), 'runtime_peer')
            return previous
        if loaded(actual):
            return actual
        # A model write precedes a separate kernel update. No other phase
        # permits a different running image, even with a matching revision.
        if phase in ('prepared', 'written', 'rollback') and actual == job['target'] and job['target'] != job['old']:
            if loaded(previous):
                return previous
        if phase in ('rollback', 'reverted', 'aligning') and actual == job['old'] and job['target'] != job['old']:
            if loaded(job['target']):
                return job['target']
        raise ValueError('runtime_peer')

    def journal_budget(self, job):
        tx = self.state.get('critical_tx')
        require(not self.state.get('critical') or tx, 'manual_required')
        require(not tx or tx == job['next_rev'] or
                (job['phase'] == 'prepared' and tx == job.get('parent', {}).get('next_rev')), 'manual_required')
        if not job.get('repair_cycle'):
            require(not job.get('owner') or job['trigger'] not in ('repair', 'rescue', 'replace', 'reassign'),
                    'invalid_journal')
            if 'prior_budget' in job:
                require(job['prior_budget'] == self.budget_digest(), 'invalid_journal')
            return True
        if job['repair_cycle'] != self.state.get('repair_cycle'):
            require(job['phase'] == 'prepared' and job.get('prior_budget') == self.budget_digest(), 'invalid_journal')
            return False
        if job.get('owner'):
            require(job.get('charged_budget') == self.budget_digest(), 'invalid_journal')
        return True

    def journal_status(self, inv):
        pending = self.store.path(self.journal, False).exists()
        held = self.store.path('gate-' + self.key, False).exists()
        if not pending and not held and not self.state.get('critical'):
            return {}
        info = dict(journal_own=False, gate_status='unconfirmed' if held else 'absent',
                    critical='unfinished_transaction' if pending else 'orphan_critical')
        names = self.state.get('relay_binding', {}).get('names')
        if ownership.valid(names):
            info['last_confirmed'] = names
        if pending:
            try:
                job = self.read_journal()
                if job.get('gate') or job.get('rollback_policy') == 'hold':
                    info['gate_status'] = 'unconfirmed'
                    if job.get('gate') and ClientGate(self).status(inv) == 'loaded':
                        ClientGate(self).check(job, inv)
                        info['gate_status'] = 'loaded'
                self.journal_budget(job)
                self.journal_peer(job, inv)
                info['journal_own'] = bool(not inv['issues'] and job.get('owner'))
                info['critical'] = self.state.get('critical') or 'unfinished_transaction'
            except (TypeError, KeyError, ValueError, OSError) as exc:
                info['critical'] = error_code(exc)
        if info['gate_status'] == 'unconfirmed':
            info['critical'] = 'gate_unconfirmed'
        return info

    def origin(self, values):
        if self.row['active']:
            return self.row['active']
        # A first single-hop IPv4 endpoint may precede an explicit move to IPv6.
        return dict(self.p, quantum=False, outer=ipaddress.ip_address(values['serveraddress']).version)

    def replacing_quantum(self):
        return bool(self.state.get('quantum_pending') or (self.row['active'] or {}).get('quantum'))

    def preview_rotation(self):
        # A retry or explicit return to the original policy can reuse a sole relay.
        return self.row['active'] == self.p and not self.replacing_quantum()

    def inspect(self):
        inv = self.native('check', profile=self.p)
        require(not inv['issues'], next(iter(inv['issues']), 'binding'))
        return inv

    def review(self, report, inv, *, profile=None, migrate=False):
        """One decision for the GUI, read-only checks and locked operations."""
        profile = profile or self.p
        records = self.state['records']
        changed = migrate and routing.upgrade_records(records, report)
        report = report | clientchecks.status(self.state, report)
        result = dict(report, verified=routing.verified(records, report),
                      review=routing.review_status(records, report))
        if self.row.get('guard'):
            try:
                self.protection(inv, report, profile)
                result['guard_loaded'] = True
            except ValueError:
                # A missing WG policy pass during gateway downtime does not
                # imply the independent client or probe WAN blocks disappeared.
                conflict = next((f['code'] for f in report.get('findings', [])
                                 if f['code'] in ('dns_native_required', 'guard_rule_conflict')), None)
                missing_path = self.row['guard'].get('managed') and any(
                    path['protected'] and not path['routed'] for path in report.get('probe_paths', []))
                result.update(guard_loaded=False,
                              guard_error=conflict or ('probe_path' if missing_path else 'guard_scope'))
            if routing.blocked(records, result):
                result.setdefault('guard_error', 'routing_conflict')
            if result.get('probe_safe') is not True:
                result.setdefault('guard_error', 'probe_path')
            if result.get('guard_error'):
                result['verified'] = False
            managed = (self.row['active'] and self.state.get('managed')
                       and not self.state.get('released') and not self.state.get('quantum_pending'))
            active = managed and profile == self.row['active']
            # A different draft must match the complete, already-approved
            # routing scope. Only the active profile may migrate older proofs.
            saved = self.state.get('protection', None if active else '')
            if managed and not result['verified'] and routing.reusable(records, result, saved):
                result.update(verified=True, review_basis='protection',
                              review={family: ['protected'] for family in result['review']})
            # Never persist an authorization from a GET, a draft, a mismatched
            # peer or a transaction in progress. Activation commits its own key.
            key = result.get('protection_id')
            if (migrate and active and result['verified'] and key
                    and (key != saved or not self.state.get('boot_policy') and report.get('boot_policy'))
                    and not inv.get('issues') and not self.state.get('critical')
                    and not self.store.path(self.journal, False).exists()
                    and fields(inv, profile) == self.state['managed']):
                self.state['protection'] = key
                self.state['boot_policy'] = report.get('boot_policy')
                changed = True
        if changed:
            self.persist()
        return result

    @staticmethod
    def public_audit(report):
        return {k: v for k, v in report.items()
                if k not in ('review_parts', 'legacy_fingerprint', 'legacy_policy_id', 'protection_id', 'boot_policy',
                             'client_path', 'migration_safe', 'standard_nat')}

    def audit_now(self, inv):
        report = self.review(self.audit(self.p, inv), inv, migrate=True)
        self.live['audit'] = self.public_audit(report)
        self.runtime()
        return report

    def protection(self, inv, report, profile):
        """Only inspect the saved guard. Never add, unload or rebuild PF rules here."""
        pinned = self.row.get('guard')
        require(pinned and pinned.get('sources'), 'guard_required')
        if 'guards' in inv:
            require(inv['guards'].get(self.key) == pinned, 'guard_scope')
        plan = report.get('guard_plan') or {}
        sources = {str(ipaddress.ip_network(ip)) for ip in pinned['sources']}
        if pinned.get('managed') or profile['ipv6'] == 'ipv4_only':
            require(plan == pinned and report.get('sources') == [pinned['sources'][0] + '/32'], 'guard_scope')
        require(all(plan.get(k) == v for k, v in pinned.items())
                and set(report.get('sources', [])) == sources
                and routing.guard_loaded(self.key, pinned, inv), 'guard_scope')

    def review_issue(self, report):
        """Share the active protection decision across passive reads and locked checks."""
        if report.get('guard_error'):
            return report['guard_error']
        if routing.blocked(self.state['records'], report):
            return 'routing_conflict'
        if report.get('probe_safe') is not True:
            return 'probe_path'
        return '' if report.get('verified') is True else 'manual_review_required'

    def active_actions(self, report, inv, values, runtime, fresh, relays, critical, helper_ready):
        """Return a reason per action. Empty means eligible for the worker's fresh preflight.

        Never run active probes, migrate evidence or spend a repair attempt here.
        A known inert placeholder/down interface permits protected outage detection.
        An unexplained mismatch never does.
        """
        active = self.row['active']
        pending = active != self.row['draft']
        check = critical or next(iter(inv['issues']), '')
        if active and not check and self.state.get('managed') != values:
            check = 'external_change'
        issue = check or ('inactive' if not active else self.review_issue(report))
        if not issue:
            issue = self.relay_issue(relays, values) if fresh else 'catalog_stale'
        if not issue and self.p['quantum'] and not helper_ready:
            issue = 'quantum_unavailable'
        matched = False
        if not issue:
            check_session = (not self.p['quantum'] or
                             runtime.get('quantum') is True and runtime.get('quantum_suite') == quantum.SUITE)
            matched = runtime.get('matches') is True and runtime.get('loaded_endpoint') and check_session
            if (not matched and runtime.get('interface_up') is not False
                    and not (self.p['quantum'] and self.inert_marker(inv, values))):
                issue = 'runtime_peer'
        paused = 'inactive' if self.row['paused'] else ''
        recovery = issue or paused
        if not recovery:
            if not self.row.get('guard'):
                recovery = 'guard_required'
            else:
                try:
                    self.repair_budget()
                except ValueError as exc:
                    recovery = str(exc)
        repair = 'draft_pending' if pending and active and not issue else recovery
        transfer = issue
        if not transfer and not self.row.get('guard'):
            # Same precondition as the hold policy in transact(). Native-only
            # rules cannot install the temporary client block for this move.
            if self.banned(selection.identify(relays, values)):
                transfer = 'guard_required'
            elif not selection.managed_allowed(relays, values, self.p):
                transfer = 'excluded_current'
        rotate = transfer or paused or ('' if matched else repair)
        manual = rotate or ('draft_pending' if pending else '')
        runtime_issue = '' if matched else 'runtime_peer'
        restore = transfer or paused or runtime_issue
        release = issue or ('quantum_required' if self.p['quantum'] else runtime_issue)
        baseline = release or transfer
        if not issue:
            def saved(name, allowed):
                candidate = self.state.get(name)
                if not candidate or not allowed(relays, candidate, self.p):
                    return 'restore_forbidden'
                pair = '|'.join(selection.identify(relays, candidate))
                return 'blocked' if self.state.get('blocked', {}).get(pair, 0) > self.now() else ''
            name = next((k for k in ('good', 'previous') if self.state.get(k) and self.state[k] != values
                         and selection.managed_allowed(relays, self.state[k], self.p)), '')
            restore = restore or saved(name, selection.managed_allowed)
            baseline = baseline or saved('baseline', selection.baseline_allowed)
            release = release or saved('managed', selection.managed_allowed)
        resume = issue or ('' if selection.managed_allowed(relays, values, self.p) else 'excluded_current')
        return dict(check=check, rotate=rotate, manual=manual, repair=repair, watchdog=recovery,
                    restore=restore, release=release, baseline=baseline, resume=resume)

    def guard(self, inv, fingerprint=None, expected=None, *, recovering=False, quarantine=False):
        # Only recovery of a validated journal may retry its own failed guard.
        require(not self.guard_pending(), 'guard_unconfirmed')
        require(not self.state.get('critical') or recovering, 'manual_required')
        require(not inv['issues'], next(iter(inv['issues']), 'binding'))
        report = self.audit_now(inv)
        issue = self.review_issue(report)
        # A negative client observation vetoes peer changes and release. It
        # must not veto an additional block on the same proven client scope.
        require(not issue or (quarantine and issue == 'routing_conflict' and report.get('retests')
                              and not report['errors'] and report.get('probe_safe') is True
                              and report.get('guard_loaded') is True), issue)
        require(not fingerprint or fingerprint in (report['fingerprint'], report.get('legacy_fingerprint')),
                'routing_changed')
        rows = profiles.get_rows(self.native)
        require(rows.get(self.key, {}).get('rev') == self.row['rev'], 'revision_changed')
        if recovering:
            require(all(rows[self.key].get(k) == self.row.get(k) for k in ('active', 'draft', 'guard')),
                    'ownership_unknown')
        for other in rows.values():
            if other['id'] == self.key:
                continue
            for binding in (other['active'], other['draft']):
                if binding:
                    require(binding['server'] != self.p['server'] and binding['peer'] != self.p['peer'],
                            'already_managed')
                    other_sources = self.audit(binding, inv)['sources']
                    require(not profiles.overlap(report['sources'], other_sources), 'source_conflict')
        if expected or self.row['active'] or self.state.get('quantum_pending'):
            require((expected or self.state.get('managed')) == fields(inv, self.p), 'external_change')
        return report['fingerprint']

    def recheck_guard(self, job, expected, revision=None):
        # Also required during recovery after power loss. Stop on a concurrent
        # filter change, retaining the journal until protection is restored.
        if job['trigger'] in ('rescue', 'repair', 'replace', 'reassign'):
            require(self.row.get('guard'), 'guard_required')
        if self.row.get('guard'):
            fresh = self.inspect()
            require(revision is None or revision == fresh['revision'], 'revision_conflict')
            if job.get('gate') and job['phase'] != 'opening':
                ClientGate(self).check(job, fresh)
            self.guard(fresh, job['fingerprint'], expected=expected, recovering=True)

    def result(self, check):
        self.live['checks'] = (self.live['checks'] + [check])[-288:]
        self.live['last_check'] = check
        if check.get('exit_status') == 'confirmed':
            self.live['confirmed_exit'] = dict(time=self.now(), host=check['exit_host'])
        elif check.get('exit_status') == 'mismatch':
            self.live.pop('confirmed_exit', None)
        self.runtime()
        return check

    def verify(self, inv, values, host, before=None, since=None, exit_check=True):
        return self.result(self.probes.check(self.p, inv, values, host, before=before,
                                             since=since, verify_exit=exit_check))

    def check_mtu(self, inv, job, *, adjust=False, rollback=False):
        # A core configure/start can reset the effective MTU without changing
        # config.xml. Only set it after that operation, under the same lock.
        binding = job.get('mtu')
        if not binding:
            return
        _, current = quantum.mtu_binding(self.p, inv, binding)
        wanted = quantum.MULTIHOP_MTU if quantum.multihop(self.p) else binding['original']
        if rollback:
            wanted = job['before_mtu']
        if current != wanted:
            require(adjust, 'quantum_mtu')
            reply = self.native('mtu', profile=self.p, revision=inv['revision'], expected=fields(inv, self.p),
                                before=current, after=wanted)
            require(reply.get('runtime_mtu') == wanted, 'quantum_mtu')

    def repair_budget(self):
        budget = self.state.get('backoff', {})
        now = self.now()
        require(len(health.repair_window(budget, now)) < self.p['limit'], 'rescue_limit')
        require(now >= budget.get('resume', 0), 'rescue_cooldown')
        return budget

    def begin_repair(self, reason=None):
        """Allocate one cycle for the whole job, including any replacement."""
        self.repair_budget()
        self.repair_cycle = secrets.token_hex(16)
        self.confirmed_down = reason == 'interface_down'

    def budget_digest(self):
        return digest([self.state.get('repair_cycle'), self.state.get('backoff')])

    def charge_repair(self, job):
        cycle = job.get('repair_cycle')
        if not cycle:
            return
        if self.state.get('repair_cycle') == cycle:
            require(job['charged_budget'] == self.budget_digest(), 'invalid_journal')
            return
        require(cycle == self.repair_cycle, 'invalid_journal')
        attempted = health.attempted(self.p, self.repair_budget(), self.now())
        backoff = {k: attempted[k] for k in ('repairs', 'resume', 'streak')}
        job['charged_budget'] = digest([cycle, backoff])
        self.stage(job, 'prepared')
        # A single durable write binds the hour/cooldown charge to the
        # prepared journal. Do not retain an in-memory charge on failed IO.
        updated = dict(self.state, repair_cycle=cycle, backoff=backoff)
        self.store.write(self.key, updated)
        self.state = updated

    def install_peer(self, inv, expected, target, job, *, block=False, recovery_version=None):
        """One short serialized model/template section. Never hold it during probes."""
        preparing = not block and job['phase'] == 'prepared'
        if preparing and self.p['quantum'] and job.get('repair_cycle'):
            # Entry measurements may have taken up to 45 seconds. Recheck
            # package trust before charging or changing the native peer.
            quantum.preflight(self.p, inv, self.row.get('guard'))
        with self.store.lock('publication', shared=True, wait=True), self.store.lock('config', wait=True):
            if preparing or recovery_version is not None:
                version = job['catalog'] if preparing else recovery_version
                require(self.catalog.load(self.now())['version'] == version, 'catalog_changed')
            require(profiles.get_rows(self.native)[self.key]['rev'] == self.row['rev'], 'revision_changed')
            revision = inv['revision']
            self.recheck_guard(job, expected, revision)
            if not preparing or not job.get('repair_cycle') or job.get('parent'):
                # The profile lock does not prevent an independent kernel
                # or XML edit while checking the route or waiting for config.
                fresh = self.inspect()
                require(fresh['revision'] == revision and fields(fresh, self.p) == expected, 'revision_conflict')
                self.journal_peer(job, fresh)
                self.journal_budget(job)
            if job['phase'] in ('rollback', 'reverted') and (not block or not (
                    job.get('disable') or job.get('protect') or job.get('park_marker'))):
                self.rollback_target(job, self.catalog.load(self.now())['relays'])
            if preparing:
                if job.get('gate'):
                    require(self.probes.route(self.p, inv, target), 'entry_route')
                if job.get('repair_cycle') and not job.get('parent'):
                    runtime = self.probes.snapshot(self.p, inv, expected)
                    require((self.confirmed_down and runtime.get('interface_up') is False)
                            or self.runtime_owner(inv, expected, runtime), 'runtime_peer')
                if job['trigger'] == 'scheduled':
                    self.reserve_day(job, inv)
                self.charge_repair(job)
            if expected != target:
                revision = self.native('write', profile=self.p, revision=revision,
                                       expected=expected, next=target)['revision']
                job['native_rev'] = revision
                self.stage(job, 'reverted' if job['phase'] == 'rollback' else 'written')
                self.recheck_guard(job, target, revision)
            self.native('repair' if block or job['trigger'] in ('repair', 'rescue', 'reassign') else 'apply',
                        profile=self.p, revision=revision, expected=target)
            self.recheck_guard(job, target, revision)
            clear = job.get('disable') and target == job['target'] and job['new'][1] == job['current'][1]
            if clear or job.get('mtu'):
                updated = self.inspect()
                require(updated['revision'] == revision and fields(updated, self.p) == target, 'revision_conflict')
                self.check_mtu(updated, job, adjust=True, rollback=block and job['phase'] != 'verified')
            if clear:
                quantum.clear_session_key(self.p, updated, target)
            return revision

    def apply(self, inv, expected, target, job, *, recovery_version=None):
        # A lost write reply can leave a validated recovery in 'written'.
        # Preserve that phase until the old running peer has been replaced.
        revision = self.install_peer(inv, expected, target, job, recovery_version=recovery_version)
        if self.p['quantum']:
            # Never hold the native lock or block other profiles during either KEM.
            recovering = recovery_version is not None
            catalog = self.catalog.load(self.now())
            require(catalog['version'] == (recovery_version if recovering else job['catalog']), 'catalog_changed')
            relays = catalog['relays']
            pair = selection.identify(relays, target)
            require(selection.managed_allowed(relays, target, self.p), 'quantum_conflict')
            source = quantum.preflight(self.p, inv, self.row.get('guard'))

            def recheck():
                updated = self.inspect()
                require(updated['revision'] == revision, 'revision_conflict')
                self.check_mtu(updated, job)
                require(self.catalog.load(self.now())['version'] == catalog['version'], 'catalog_changed')
                if job.get('gate'):
                    ClientGate(self).check(job, updated)
                self.guard(updated, job['fingerprint'], expected=target,
                           recovering=recovering or bool(job.get('parent')))

            quantum.connect(self.store, self.p, source, target, relays, pair, recheck)
            self.recheck_guard(job, target, revision)
        else:
            self.store.write('pq-' + self.key, None, True)
        self.live.setdefault('watchdog', {})['changed'] = self.now()
        self.runtime()

    def stage(self, job, phase):
        job['phase'] = phase
        self.store.write(self.journal, {'payload': job, 'digest': digest(job)})

    def finish_transaction(self, job, expected, *, replaced=None, owners=None):
        """Durable terminal receipt first. Only the matching journal may be unlinked."""
        receipt = dict(tx=job['next_rev'], image=digest(job), peer=digest(expected),
                       budget=self.budget_digest(), revision=self.row['rev'])
        if owners is None:
            owners = notifications.legacy_journal_owners(self)
        if self.state.get('commit') == receipt['tx'] and expected == job['target']:
            # Keep the predecessor across a crash between the terminal write
            # and unlink. Notification reconciliation never reads the journal
            # to infer which peer was displaced after that point.
            prior = self.state.get('closed')
            if isinstance(prior, dict) and prior.get('tx') == receipt['tx'] and 'replaced' in prior:
                receipt['replaced'] = prior['replaced']
            if job['trigger'] == 'reassign' and not owners:
                owners = notifications.journal_owners(self, job)
                if job.get('gate') and self.state.get('critical_tx') == receipt['tx'] and receipt['tx'] not in owners:
                    # A resume can close the original journal or its held child.
                    owners = (owners + [receipt['tx']])[:2]
            if replaced:
                receipt['replaced'] = dict(replaced, target=notifications.relay_identity(self, receipt),
                                           time=replaced.get('time', self.state['changed']))
        elif (job.get('phase') == 'prepared' and expected == job['old'] == self.state.get('good')
              and (proof := notifications.confirmed_replacement(self))):
            # An unwritten attempt kept the verified peer. It can preserve
            # an earlier replacement, never certify a new one.
            receipt.update(restored_commit=self.state['commit'], replaced=proof)
        elif (not job.get('gate') and job.get('outcome') in ('exit_confirmed', 'path_only')
              and expected == job['old'] == self.state.get('good') and notifications.relay_identity(self, receipt)):
            # A verified rollback ends a different transaction while keeping
            # the confirmed commit. Never treat a failed reassignment this way.
            receipt['restored_commit'] = self.state['commit']
            if proof := notifications.confirmed_replacement(self):
                receipt['replaced'] = proof
        require(not self.state.get('critical') or self.state.get('critical_tx') == job['next_rev'], 'manual_required')
        if owners:
            # Later rotations and rollbacks replace the terminal receipt.
            # The outstanding local warning keeps only its original owners.
            self.state.setdefault('pending_notice_owners', owners)
        self.state.pop('critical_tx', None)
        self.state.pop('critical', None)
        self.state['closed'] = receipt
        self.persist()
        self.store.write(self.journal, None)

    def release_gate(self, job, expected):
        if not job.get('gate'):
            return
        with self.store.lock('config', wait=True):
            gate = ClientGate(self)
            inv = self.inspect()
            require(fields(inv, self.p) == expected, 'external_change')
            require(digest(self.read_journal()) == digest(job), 'journal_changed')
            self.check_native_revision(job, inv)
            self.journal_budget(job)
            self.guard(inv, job['fingerprint'], expected, recovering=True)
            if job['phase'] == 'opening':
                # The verified exit preceded the durable receipt. Check the
                # loaded binding again under the local lock before unblocking.
                self.check_mtu(inv, job)
                gate.check(job, inv)
                runtime = self.probes.snapshot(self.p, inv, expected)
                require(runtime.get('matches') and (not self.p['quantum'] or runtime.get('quantum')),
                        'runtime_peer')
            else:
                require(job['phase'] == 'prepared' and self.runtime_owner(inv, expected), 'runtime_peer')
            try:
                gate.release(job, inv)
                fresh = self.inspect()
                require(fresh['revision'] == inv['revision'], 'revision_conflict')
                require(self.runtime_owner(fresh, expected), 'runtime_peer')
                self.guard(fresh, job['fingerprint'], expected, recovering=True)
                require(gate.status(fresh) == 'absent', 'gate_unconfirmed')
            except Exception:
                # The hook must keep requesting protection even after a
                # failed opening. Its marker alone cannot prove PF effect.
                gate.retain_hold(job, inv)
                raise

    def open_verified(self, job):
        if self.p['quantum']:
            quantum.preflight(self.p, self.inspect(), self.row.get('guard'))
        with self.store.lock('publication', shared=True, wait=True):
            self.reload_state()
            self.journal_budget(job)
            cat = self.catalog.load(self.now())
            if job.get('returning'):
                target = job['old']
                self.rollback_target(job, cat['relays'])
            else:
                target = job['target']
                require(selection.managed_allowed(cat['relays'], target, self.p)
                        and ownership.binding(self.row, self.p, job, cat['relays']) == job['relay_binding']
                        and not self.banned(job['new']), 'commit_forbidden')
            inv = self.inspect()
            require(fields(inv, self.p) == target, 'external_change')
            self.check_mtu(inv, job)
            require(self.probes.route(self.p, inv, target), 'entry_route')
            self.recheck_guard(job, target, inv['revision'])
            if job['phase'] == 'verified':
                self.stage(job, 'opening')
            self.release_gate(job, target)

    def complete(self, job):
        """Idempotent commit, also entered after a crash between model and state writes."""
        trigger, target = job['trigger'], job['target']
        if job.get('gate'):
            try:
                self.open_verified(job)
            except Exception as exc:
                self.critical(error_code(exc), job)
                raise
        if trigger in ('activate', 'baseline', 'release') and self.row['rev'] != job['next_rev']:
            require(self.row['rev'] == job['rev'], 'revision_changed')
            if trigger == 'activate':
                self.change(active=self.row['draft'], paused=False, next_rev=job['next_rev'])
            else:
                self.change(active=None, paused=True, next_rev=job['next_rev'])
        previous_commit = self.state.get('commit')
        # A direct 0.6.13 resume needs the previous peer binding as proof.
        owners = notifications.legacy_journal_owners(self)
        replaced = None
        if previous_commit != job['next_rev']:
            # A console child, including one restored after a cancellation,
            # can replace an unverified intermediate peer.
            # Capture the last verified owner before committing the new one.
            if (trigger == 'reassign' and self.state.get('good') != target
                    and (notifications.journal_owners(self, job) or
                         (not job.get('parent') and self.state.get('good') == job['old']))):
                replaced = notifications.replacement_origin(self)
            elif (trigger not in ('activate', 'baseline', 'release', 'reassign')
                  and self.state.get('good') == job['old']):
                # Another verified rotation can precede the local cleanup.
                # Carry only one source, and only across an exact peer match.
                replaced = notifications.confirmed_replacement(self)
            self.state.update(commit=job['next_rev'], error='')
            self.state.pop('quantum_pending', None)
            if job.get('mtu'):
                if quantum.multihop(self.p):
                    self.state['mtu'] = job['mtu']
                else:
                    self.state.pop('mtu', None)
            if trigger == 'activate':
                self.state['protection'] = job.get('protection') or ''
                self.state['boot_policy'] = job.get('boot_policy')
            if trigger in ('baseline', 'release'):
                self.revoke_protection()
                self.state['released'] = True
                for field in ('managed', 'baseline', 'good', 'previous', 'relay_binding'):
                    self.state.pop(field, None)
            else:
                self.state.update(managed=target, released=False)
                good = self.state.get('good')
                if job.get('rollback_policy') == 'hold':
                    self.state.pop('previous', None)
                elif good and good != target:
                    self.state['previous'] = good
                self.state['relay_binding'] = job['relay_binding']
                self.state['good'] = target
                self.state['changed'] = self.now()
                if job['target'] != job['old']:
                    self.state['last_success'] = job['time']
                    self.state['success'].append(dict(entry=job['new'][0], exit=job['new'][1],
                                                      time=job['time'], path_id=job.get('path_id'),
                                                      **job['metrics'], **self.context()))
                    self.state['day'] = max(self.state.get('day') or '', job['day'])
                    self.state.pop('schedule_retry', None)
                elif trigger == 'activate' and job.get('skip_slot'):
                    self.state['skip_slots'] = [job['skip_slot']]
            self.event(trigger, 'confirmed', job['current'], job['new'], job['metrics'], save=False)
            if trigger in ('activate', 'baseline', 'release'):
                self.live.pop('plan', None)
                self.live.pop('preview', None)
                self.runtime()
        self.finish_transaction(job, target, replaced=replaced, owners=owners)

    def rearm(self, inv, target, job):
        # configure skips unchanged template hashes. A targeted start forces
        # syncconf of the inert peer even after a successful kernel hand-off.
        self.install_peer(inv, fields(inv, self.p), target, job, block=True)
        # The old session receipt is required to prove ownership immediately
        # before the kernel change. Discard it only after that change.
        self.store.write('pq-' + self.key, None, True)
        runtime = self.probes.snapshot(dict(self.p, quantum=False), inv, target)
        require(runtime['matches'], 'quantum_runtime')

    def banned(self, pair):
        return self.state['blocked'].get('|'.join(pair), 0) > self.now()

    def rollback_target(self, job, relays):
        old = job['old']
        if self.row['active']:
            require(self.state.get('managed') == old, 'external_change')
            require(not self.banned(job['current']) and
                    selection.managed_allowed(relays, old, self.row['active']) and
                    not ownership.classify(self.row, self.state, relays, old)[0]
                    and selection.identify(relays, old) == tuple(job['current']), 'rollback_forbidden')
        return selection.identify(relays, old)

    def rollback(self, job, inv, reason):
        """Only restore the exact pre-image. A failed draft never becomes rollback policy."""
        actual, old = fields(inv, self.p), job['old']
        require(actual in (job['target'], old), 'external_change')
        self.recheck_guard(job, actual)
        if actual == old and job['phase'] == 'prepared' and job['target'] != old:
            outcome = 'unchanged'
        elif job.get('disable'):
            # Never keep an unverified ordinary peer while waiting for the
            # old route, catalog or helper. The running policy can rekey later.
            require(old == self.state['managed'], 'external_change')
            self.stage(job, 'rollback')
            self.rearm(inv, old, job)
            outcome = 'quantum_required'
        elif job.get('protect') and actual == job['target']:
            # The first switch from classic WG has crossed its point of no
            # return. Keep the inert peer, freeze automatic jobs and allow only
            # an explicit new activation. Never mark the failed draft as good.
            self.rearm(inv, actual, job)
            self.state.update(managed=actual, quantum_pending=True, released=False, error=reason)
            outcome = 'quantum_required'
        elif job['target'] == old:
            if self.p['quantum']:
                if (reason == 'interrupted' and job['trigger'] in ('repair', 'rekey')
                        and self.inert_marker(inv, actual)):
                    self.check_mtu(inv, job, rollback=True)
                    self.recheck_guard(job, actual, inv['revision'])
                    self.store.write('pq-' + self.key, None, True)
                else:
                    self.rearm(inv, actual, job)
                outcome = 'quantum_required'
            else:
                outcome = 'unchanged'
        else:
            require(actual == job['target'] or job['phase'] in ('rollback', 'reverted'), 'external_change')
            self.p = self.origin(old)
            self.rollback_target(job, self.catalog.load(self.now())['relays'])
            # A lost rollback reply can leave the prior peer running. Do
            # not apply it again just to find out whether the exit works.
            returned = actual == old and self.probes.snapshot(self.p, inv, old)
            running = returned and returned.get('matches') and (not self.p['quantum'] or returned.get('quantum'))
            if self.p['quantum'] and not running:
                require(old == self.state['managed'], 'external_change')
                if job.get('gate'):
                    quantum.preflight(self.p, inv, self.row.get('guard'))
                self.stage(job, 'reverted' if actual == old else 'rollback')
                self.rearm(inv, old, job)
                inv = self.inspect()
                actual = fields(inv, self.p)
                require(actual == old, 'external_change')
            catalog = self.catalog.load(self.now())
            pair = self.rollback_target(job, catalog['relays'])
            require(self.probes.route(self.p, inv, old), 'entry_route')
            if not running:
                self.stage(job, 'reverted' if actual == old else 'rollback')
                self.apply(inv, actual, old, job, recovery_version=catalog['version'])
            elif self.p['quantum']:
                quantum.preflight(self.p, inv, self.row.get('guard'))
            restored = self.inspect()
            require(fields(restored, self.p) == old, 'external_change')
            try:
                result = self.verify(restored, old, pair[1], exit_check=not reason.startswith('exit_unavailable')
                                     and reason != 'exit_dns')
                if job.get('gate'):
                    self.confirm_reassignment(result, pair)
                    self.check_mtu(restored, job, rollback=True)
                elif result.get('exit_status') == 'unavailable':
                    result = self.verify(restored, old, pair[1], exit_check=False)
                require(result['verified'], 'rollback_unverified')
            except Exception:
                if self.p['quantum']:
                    self.rearm(restored, old, job)
                raise
            self.recheck_guard(job, old, restored['revision'])
            require(self.inspect()['revision'] == restored['revision'], 'revision_conflict')
            outcome = 'exit_confirmed' if result['exit_status'] == 'confirmed' else 'path_only'
            job['restored_rev'] = restored['revision']
        job.update(outcome=outcome, failure=reason)
        if job.get('gate'):
            require(outcome == 'exit_confirmed', 'rollback_unverified')
            job['returning'] = True
            self.stage(job, 'opening')
            self.open_verified(job)
        else:
            self.stage(job, 'restored')
        self.finish_restored(job, self.inspect())
        if outcome == 'exit_confirmed':
            return restored['revision']

    @staticmethod
    def restored_peer(job):
        return job['target'] if job.get('protect') and job['outcome'] == 'quantum_required' else job['old']

    def finish_restored(self, job, inv):
        expected = self.restored_peer(job)
        require(fields(inv, self.p) == expected, 'external_change')
        self.check_native_revision(job, inv)
        if job['outcome'] in ('exit_confirmed', 'path_only'):
            require(self.runtime_owner(inv, expected), 'runtime_peer')
        self.recheck_guard(job, expected, inv['revision'])
        if job.get('protect') and expected == job['target']:
            self.state.update(managed=expected, quantum_pending=True, released=False, error=job['failure'])
        self.event(job['trigger'], 'rejected', job['current'], job['new'], error=job['failure'],
                   rollback=job['outcome'], save=False)
        self.finish_transaction(job, expected)

    def arm_gate(self, job):
        with self.store.lock('config', wait=True):
            inv = self.inspect()
            actual = fields(inv, self.p)
            self.journal_peer(job, inv)
            self.journal_budget(job)
            self.guard(inv, job['fingerprint'], expected=actual, recovering=True,
                       quarantine=job['phase'] in ('reverted', 'aligning'))
            gate = ClientGate(self)
            gate.arm(job, inv)
            self.recheck_guard(job, fields(inv, self.p), inv['revision'])

    def abandon_prepared(self, job, inv):
        actual = fields(inv, self.p)
        require(job['phase'] == 'prepared' and actual == job['old'], 'invalid_journal')
        require(job.get('native_rev', inv['revision']) == inv['revision'], 'revision_conflict')
        if job.get('parent'):
            return self.restore_parent(job, inv)
        require('running_before' not in job, 'invalid_journal')
        self.journal_peer(job, inv)
        self.guard(inv, job['fingerprint'], actual, recovering=True)
        if job.get('gate'):
            self.release_gate(job, actual)
        self.finish_transaction(job, actual)
        if job.get('gate'):
            # Only this worker saw both the verified release and durable
            # abandonment. An older terminal receipt alone cannot prove it.
            self.abandoned_gate = job['next_rev']

    def restore_parent(self, job, inv):
        """Cancel an unwritten replacement without releasing the original hold."""
        previous = job['parent']
        require(job['trigger'] == 'reassign' and job.get('gate') and self.same_guard_owner(job)
                and previous.get('id') == job['id'] and previous.get('rev') == job['rev']
                and previous.get('gate') == job['gate'] and previous.get('rollback_policy') == 'hold'
                and self.same_guard_owner(previous) and previous.get('fingerprint') == job['fingerprint']
                and REV.fullmatch(previous.get('next_rev') or '') and previous['next_rev'] != job['next_rev']
                and REV.fullmatch(job.get('repair_cycle') or ''), 'invalid_journal')
        target = job.get('relay_binding') or {}
        require(target.get('names') == job['new'] and target.get('scope') == ownership.scope(
            self.row, self.p, job['target'], job['next_rev']), 'ownership_unknown')
        # A charge supersedes the parent's budget. Its historical evidence
        # still has to match the snapshot from which this child started.
        prior = previous.get('charged_budget' if previous.get('repair_cycle') else 'prior_budget')
        # Older ordinary holds have no prior_budget. Only a child created
        # from a held return or a repair necessarily has that earlier proof.
        if self.held_return(previous) or previous.get('repair_cycle') or 'prior_budget' in previous:
            require(job.get('prior_budget') and prior == job['prior_budget'], 'invalid_journal')

        def checkpoint():
            self.reload_state()
            require(self.read_journal() == job, 'journal_changed')
            charged = self.journal_budget(job)
            require(self.state.get('critical') and (charged or self.journal_budget(previous)), 'manual_required')
            if self.held_return(previous):
                self.return_owner(previous)
            inv = self.inspect()
            require(fields(inv, self.p) == job['old'], 'external_change')
            running = self.journal_peer(job, inv)
            require(self.journal_peer(previous, inv) == running, 'runtime_peer')
            current = previous['new'] if running == previous['target'] else previous['current']
            require(current == job['current'] and job['target'] not in (running, job['old']), 'invalid_journal')
            self.guard(inv, job['fingerprint'], job['old'], recovering=True, quarantine=True)
            return inv, charged

        with self.store.lock('config', wait=True):
            gate = ClientGate(self)
            # The PF scan may take time. Revalidate both images, the budget
            # and the exact marker after it, before allowing a filter write.
            loaded = gate.status(inv) == 'loaded'
            inv, charged = checkpoint()
            require(gate.owned(job['gate'], inv)['phase'] == 'hold', 'gate_unconfirmed')
            if not loaded:
                gate.arm(job, inv)
            gate.check(previous, self.inspect())
            _, current = checkpoint()
            require(charged == current, 'invalid_journal')
            if charged:
                previous.update(repair_cycle=job['repair_cycle'], charged_budget=job['charged_budget'])
            # Persist first. If interrupted here journal_budget still accepts
            # the parent's transaction while the prepared child is on disk.
            previous['abandoned_child'] = job['next_rev']
            self.state.update(critical_tx=previous['next_rev'], critical='reassign_failed')
            self.persist()
            self.stage(previous, previous['phase'])

    def adopt_legacy_hold(self, job, inv):
        """Bind only the identifiable 0.6.5 failure, including a partial 0.6.6 adoption."""
        state = self.state
        history = state.get('history') or []
        prior = state.get('relay_binding') or {}
        target = job.get('relay_binding') or {}
        require(self.row['active'] == self.p and self.row.get('guard') and job['trigger'] == 'reassign'
                and job['phase'] == 'applied' and not job.get('parent') and not job.get('park_marker')
                and state.get('critical') == 'reassign_failed' and 'critical_tx' not in state
                and 'closed' not in state and history and history[-1].get('decision') == 'manual'
                and history[-1].get('trigger') == 'recovery' and history[-1].get('error') == state['critical']
                and state.get('good') == state.get('managed') == job['old'] != job['target']
                and prior.get('names') == job['current'] and REV.fullmatch(state.get('commit') or '')
                and prior.get('scope') == ownership.scope(self.row, self.p, job['old'], state['commit'])
                and target.get('names') == job['new']
                and target.get('scope') == ownership.scope(self.row, self.p, job['target'], job['next_rev'])
                and fields(inv, self.p) == job['target'] and self.runtime_owner(inv, job['target']),
                'manual_required')
        backoff = state.get('backoff') or {}
        repairs = backoff.get('repairs') or []
        require(REV.fullmatch(job.get('repair_cycle') or '') and state.get('repair_cycle') == job['repair_cycle']
                and repairs and job['time'] <= repairs[-1] <= history[-1]['time']
                and backoff.get('streak') in range(1, 8)
                and backoff.get('resume') == repairs[-1] + min(86400, self.p['cooldown'] * 60 *
                                                              (2 ** (backoff['streak'] - 1))), 'invalid_journal')
        if job.get('gate'):
            require(job.get('charged_budget') == self.budget_digest()
                    and ('native_rev' not in job or job.get('adopting') is True), 'invalid_journal')
            if 'native_rev' in job:
                self.check_native_revision(job, inv)
            if ClientGate(self).pending():
                ClientGate(self).check(job, inv)
        else:
            require(not ClientGate(self).pending() and not any(k in job for k in (
                'gate', 'owner', 'native_rev', 'charged_budget')), 'gate_unconfirmed')
        self.guard(inv, job['fingerprint'], expected=job['target'], recovering=True)
        # A crash at either durable boundary leaves the same proof to replay.
        job.update(adopting=True, native_rev=inv['revision'], gate=job.get('gate') or secrets.token_hex(16),
                   owner=digest([self.p, self.row['guard']]), charged_budget=self.budget_digest())
        self.stage(job, job['phase'])
        self.state['critical_tx'] = job['next_rev']
        self.persist()

    def guard_receipt(self):
        """Only finalize a confirmed, unchanged positive guard while WG is pending."""
        try:
            receipt = GuardChange(self).read()
            return bool(receipt['phase'] == 'confirmed' and receipt.get('final_plan')
                        and receipt.get('final_plan') == self.row.get('guard')
                        and receipt.get('final_rev') == self.row['rev'])
        except (ValueError, KeyError, TypeError, OSError):
            return False

    @staticmethod
    def held_return(job):
        return bool(job.get('gate') and not job.get('park_marker')
                    and (job['phase'] in ('reverted', 'aligning') or job.get('returning')))

    def return_owner(self, job):
        """Validate saved identities without consulting a possibly unavailable catalog."""
        old, target = job['old'], job['target']
        prior = self.state.get('relay_binding') or {}
        proof = job.get('relay_binding') or {}
        active, profile = self.row['active'], self.target_profile(job)
        require(self.same_guard_owner(job) and job.get('fingerprint')
                and not (job.get('protect') or job.get('disable') or job.get('park_marker'))
                and self.state.get('good') == self.state.get('managed') == old != target
                and prior.get('names') == job['current'] and proof.get('names') == job['new']
                and prior.get('scope') == ownership.scope(self.row, active, old, self.state.get('commit'))
                and proof.get('scope') == ownership.scope(self.row, profile, target, job['next_rev']),
                'ownership_unknown')
        if quantum.multihop(active):
            require(job.get('mtu') and job['mtu'] == self.state.get('mtu')
                    and job.get('before_mtu') == quantum.MULTIHOP_MTU, 'quantum_mtu')

    def align_target(self, job, cat):
        """A is saved, B is live. Prove B before saving it, without applying it again."""
        self.p = self.target_profile(job)
        inv = self.inspect()
        require(self.journal_peer(job, inv) == job['target'], 'runtime_peer')
        target, pair = job['target'], job['new']
        relays = cat['relays']
        require(not self.banned(pair), 'blocked')
        require(selection.managed_allowed(relays, target, self.p) and selection.identify(relays, target) == tuple(pair)
                and ownership.binding(self.row, self.p, job, relays) == job['relay_binding'], 'commit_forbidden')
        if self.p['quantum']:
            quantum.preflight(self.p, inv, self.row['guard'])
        self.recheck_guard(job, job['old'], inv['revision'])
        self.check_mtu(inv, job)
        require(self.probes.route(self.p, inv, target), 'entry_route')
        check = self.verify(inv, target, pair[1])
        require(check['verified'], 'commit_unverified')
        self.confirm_reassignment(check, pair)
        with self.store.lock('publication', shared=True, wait=True), self.store.lock('config', wait=True):
            require(self.catalog.load(self.now())['version'] == cat['version'], 'catalog_changed')
            require(self.read_journal() == job, 'journal_changed')
            self.reload_state()
            self.return_owner(job)
            self.journal_budget(job)
            require(not self.banned(pair), 'blocked')
            fresh = self.inspect()
            require(fresh['revision'] == inv['revision'] and fields(fresh, self.p) == job['old'], 'revision_conflict')
            self.guard(fresh, job['fingerprint'], expected=job['old'], recovering=True)
            self.check_mtu(fresh, job)
            ClientGate(self).check(job, fresh)
            runtime = self.probes.snapshot(self.p, fresh, target)
            require(runtime.get('matches') and (not self.p['quantum'] or runtime.get('quantum')), 'runtime_peer')
            self.stage(job, 'aligning')
            job['native_rev'] = self.native('write', profile=self.p, revision=inv['revision'],
                                            expected=job['old'], next=target)['revision']
            self.stage(job, 'applied')

    def recover_return(self, job, inv, running, reason, console):
        """Continue a saved rollback without treating its write as a kernel handoff."""
        if not job.get('gate'):
            # If A is already loaded, including its inert PQ marker, an
            # eligible verified return needs no extra filter reload.
            if running == job['old']:
                try:
                    self.rollback_target(job, self.catalog.load(self.now())['relays'])
                except (ValueError, OSError):
                    pass
                else:
                    return self.rollback(job, inv, reason)
            # With B still live, isolation precedes any catalog dependency.
            self.return_owner(job)
            job.update(rollback_policy='hold', gate=secrets.token_hex(16))
            if not job.get('repair_cycle'):
                # 0.6.7 ordinary rotations did not bind a budget. Pin it
                # from this checkpoint onwards without charging a repair.
                job['prior_budget'] = self.budget_digest()
            self.stage(job, 'reverted')
        else:
            self.return_owner(job)
        if ClientGate(self).status(inv) != 'loaded':
            self.arm_gate(job)
            inv = self.inspect()
        ClientGate(self).check(job, inv)
        running = self.journal_peer(job, inv)
        if fields(inv, self.p) == job['target']:
            # The verified model-only update landed before a crash.
            require(job['phase'] == 'aligning' and running == job['target'], 'runtime_peer')
            job['native_rev'] = inv['revision']
            self.stage(job, 'applied')
            return self.recover_target(job, inv, running)
        if job['phase'] != 'reverted':
            job.pop('returning', None)
            self.stage(job, 'reverted')
        try:
            cat = self.catalog.load(self.now())
        except OSError:
            raise ValueError('catalog_missing') from None
        try:
            self.rollback_target(job, cat['relays'])
        except ValueError as exc:
            if str(exc) != 'rollback_forbidden':
                raise
            require(console and running == job['target'], 'reassign_failed')
            self.align_target(job, cat)
            inv = self.inspect()
            return self.recover_target(job, inv, self.journal_peer(job, inv))
        return self.rollback(job, inv, reason)

    def recover_target(self, job, inv, running):
        if job['trigger'] == 'activate' and self.p != self.row['draft']:
            self.p = self.row['draft']
            inv = self.inspect()
            require(self.journal_peer(job, inv) == running, 'runtime_peer')
        actual = fields(inv, self.p)
        held = job.get('rollback_policy') == 'hold'
        recovery_catalog = self.catalog.load(self.now())
        relays = recovery_catalog['relays']
        require(actual == job['target'], 'external_change')
        self.recheck_guard(job, actual)
        allowed = selection.baseline_allowed if job['trigger'] == 'baseline' else selection.managed_allowed
        require(tuple(job['new']) == selection.identify(relays, actual) and
                allowed(relays, actual, self.p), 'commit_forbidden')
        binding = ownership.binding(self.row, self.p, job, relays)
        if held:
            require(job.get('relay_binding') == binding and not self.banned(job['new']), 'commit_forbidden')
            require(self.probes.route(self.p, inv, actual), 'entry_route')
            if self.p['quantum']:
                quantum.preflight(self.p, inv, self.row.get('guard'))
        require(job.get('relay_binding', binding) == binding, 'commit_forbidden')
        job['relay_binding'] = binding
        report = self.audit(self.p, inv)
        require(job.get('fingerprint') and job['fingerprint'] in (
            report['fingerprint'], report.get('legacy_fingerprint')), 'routing_changed')
        if job['trigger'] == 'activate' and self.row.get('guard') and report.get('protection_id'):
            job['protection'] = report['protection_id']
            job['boot_policy'] = report.get('boot_policy')
        if running != actual or (self.p['quantum'] and not self.probes.snapshot(self.p, inv, actual).get('quantum')):
            # The verified journal survives a reboot, session keys do not.
            self.guard(inv, job['fingerprint'], expected=actual, recovering=True)
            if self.p['quantum']:
                quantum.preflight(self.p, inv, self.row.get('guard'))
            require(self.probes.route(self.p, inv, actual), 'entry_route')
            if held and running == actual:
                require(self.inert_marker(inv, actual), 'runtime_peer')
                self.stage(job, 'resuming')
                self.arm_gate(job)
            self.apply(inv, actual, actual, job, recovery_version=recovery_catalog['version'])
            inv = self.inspect()
            require(fields(inv, self.p) == actual, 'external_change')
        try:
            self.check_native_revision(job, inv)
            require(self.runtime_owner(inv, actual), 'runtime_peer')
            self.check_mtu(inv, job)
            check = self.verify(inv, actual, job['new'][1])
            require(check['verified'], 'commit_unverified')
            if held:
                self.confirm_reassignment(check, job['new'])
                job['metrics'] = {k: check.get(k) for k in ('ms', 'loss', 'jitter', 'sent', 'received')}
                job['path_id'] = self.measured_path(job, relays)
        except Exception:
            if self.p['quantum'] and not held:
                self.rearm(inv, actual, job)
            raise
        self.recheck_guard(job, actual, inv['revision'])
        fresh = self.inspect()
        require(fresh['revision'] == inv['revision'] and fields(fresh, self.p) == actual, 'revision_conflict')
        require(self.runtime_owner(fresh, actual), 'runtime_peer')
        require(self.catalog.load(self.now())['version'] == recovery_catalog['version'], 'catalog_changed')
        self.stage(job, 'verified')
        self.complete(job)

    def recover(self, reason='interrupted', *, console=False):
        if self.guard_pending():
            require(self.guard_receipt(), 'guard_unconfirmed')
            self.reconcile_guard(None)
        if not self.store.path(self.journal, False).exists():
            return
        job = None
        try:
            job = self.read_journal()
            if job['trigger'] == 'activate':
                self.p = self.row['draft']
            if self.row['active'] and (job.get('returning') or job['phase'] not in ('verified', 'opening')):
                self.p = self.row['active']
            inv = self.inspect()
            actual = fields(inv, self.p)
            held = job.get('rollback_policy') == 'hold'
            # The terminal receipt deliberately clears critical_tx before
            # unlink. Revalidate it below without adopting the same job twice.
            receipt = self.state.get('closed') or {}
            if held and receipt.get('tx') != job['next_rev'] and (
                    not job.get('gate') or 'native_rev' not in job
                    or (job.get('adopting') and 'critical_tx' not in self.state)):
                require(console, 'gate_unconfirmed')
                self.adopt_legacy_hold(job, inv)
            charged = self.journal_budget(job)
            running = self.journal_peer(job, inv)
            if receipt.get('tx') == job['next_rev']:
                require(running == actual and receipt['image'] == digest(job) and receipt['peer'] == digest(actual)
                        and receipt['budget'] == self.budget_digest()
                        and receipt['revision'] == self.row['rev'], 'invalid_journal')
                require(not job.get('gate') or ClientGate(self).status(inv) == 'absent', 'gate_unconfirmed')
                self.finish_transaction(job, actual)
                return
            if not charged:
                return self.abandon_prepared(job, inv)
            if job['phase'] == 'restored':
                return self.finish_restored(job, inv)
            # Normalize only after proving the complete preimage above.
            if job['old'] != job['target'] and (
                    (job['phase'] == 'prepared' and actual == job['target']) or
                    (job['phase'] == 'rollback' and actual == job['old'])):
                job['native_rev'] = inv['revision']
                self.stage(job, 'written' if job['phase'] == 'prepared' else 'reverted')
            if held and job.get('park_marker') and job['phase'] in ('rollback', 'reverted'):
                ClientGate(self).check(job, inv)
                if actual == job['old']:
                    require(self.inert_marker(inv, actual), 'runtime_peer')
                    job['native_rev'] = inv['revision']
                    self.stage(job, 'parked')
                else:
                    require(job['phase'] == 'rollback' and actual == job['target']
                            and self.runtime_owner(inv, actual), 'external_change')
                    self.stage(job, 'applied')
                raise ValueError('reassign_failed')
            if self.held_return(job) or (not held and job['phase'] == 'reverted' and job.get('owner')
                    and self.row['active'] and self.row.get('guard') and job['old'] != job['target']
                    and not job.get('protect') and not job.get('disable')):
                return self.recover_return(job, inv, running, reason, console)
            if (not held and actual == job['target'] and actual != job['old'] and job.get('owner')
                    and self.row['active'] and job['phase'] in ('written', 'applied', 'rollback')
                    and not job.get('protect') and not job.get('disable')):
                # The catalogue may have changed after prepare. Never reinstall
                # the previous relay first and only then test its eligibility.
                try:
                    self.rollback_target(job, self.catalog.load(self.now())['relays'])
                except (ValueError, OSError) as exc:
                    if str(exc) == 'external_change' or not self.row.get('guard'):
                        raise
                    job.update(rollback_policy='hold', gate=secrets.token_hex(16))
                    if job['phase'] == 'rollback':
                        job['phase'] = 'applied' if actual == running else 'written'
                    self.stage(job, job['phase'])
                    self.arm_gate(job)
                    raise ValueError('reassign_failed') from None
            if held and job['phase'] == 'prepared' and actual == job['old']:
                return self.abandon_prepared(job, inv)
            if held:
                require(actual == job['target'], 'external_change')
                # The intent can outlive a crash before the marker, during a
                # reload, or after an opening with an unknown outcome.
                if ClientGate(self).status(inv) != 'loaded':
                    self.arm_gate(job)
                    inv = self.inspect()
                    if not console and job['phase'] not in ('verified', 'opening', 'resuming'):
                        raise ValueError('reassign_failed')
                ClientGate(self).check(job, inv)
                if console:
                    require(not self.banned(job['new']), 'blocked')
            if held and job['phase'] not in ('verified', 'opening'):
                if (reason != 'interrupted' and self.p['quantum'] and job.get('park_marker')
                        and job['phase'] == 'applied' and not job.get('parent')):
                    # A previously banned PQ marker is a non-routing park
                    # position only. Keep the client gate and the journal.
                    self.stage(job, 'rollback')
                    self.rearm(inv, job['old'], job)
                    self.stage(job, 'parked')
                    self.critical(reason, job)
                    self.event(job['trigger'], 'rejected', job['current'], job['new'],
                               error=reason, rollback='quantum_required')
                    return
                require(reason == 'interrupted' and (job['phase'] in ('applied', 'resuming') or
                        (console and job['phase'] in ('prepared', 'written'))), 'reassign_failed')
                require(running == actual or (console and job['phase'] == 'written'), 'runtime_peer')
            if job['phase'] not in ('verified', 'opening') and not held:
                return self.rollback(job, inv, reason)
            self.recover_target(job, inv, running)
        except Exception as exc:
            # Even a failed unlink may already have removed the last name.
            # Never manufacture an orphan critical flag after durable close.
            if self.store.path(self.journal, False).exists():
                self.reload_state()
                if not job or self.state.get('closed', {}).get('tx') != job['next_rev']:
                    self.critical(error_code(exc), job)
            raise

    def held_offer(self, job, cat):
        return self.held_images(job, cat)[0]

    def held_images(self, job, cat):
        require(job.get('gate') and job['phase'] in self.HELD_PHASES
                and self.state.get('critical') and self.state.get('critical_tx') == job['next_rev']
                and self.row['active'] and self.p == self.row['active'] and not self.guard_pending(), 'recovery_required')
        # A request to hold does not prove that the loaded gate belongs to
        # this journal. Check the same binding before offering any target.
        inv = self.inspect()
        require(self.journal_budget(job), 'invalid_journal')
        actual = fields(inv, self.p)
        running = self.journal_peer(job, inv)
        if self.held_return(job):
            self.return_owner(job)
        elif running != actual:
            source = self.previous_target(job)
            require(job['phase'] == 'written' and actual == job['target'] and source
                    and source['target'] == running, 'runtime_peer')
        require(job['phase'] != 'prepared' or actual == job['target'], 'recovery_required')
        ClientGate(self).check(job, inv)
        # A local challenge for both images. Never expose the envelope or
        # allow one confirmation to cover a later stage of the same job.
        challenge = digest(['replace-journal', job, actual, running, inv['revision'], cat['version'], self.budget_digest()])
        offer = dict(challenge=challenge, catalog=cat['version'], phase=job['phase'],
                     failed=job['new'], instance=self.p['instance'])
        return offer, inv, running

    def replace_held(self, challenge, version, args):
        job = self.read_journal()
        cat = self.catalog.load(self.now())
        require(version == cat['version'], 'catalog_changed')
        offer, inv, running = self.held_images(job, cat)
        require(challenge == offer['challenge'], 'journal_changed')
        actual = fields(inv, self.p)
        self.guard(inv, job['fingerprint'], expected=actual, recovering=True)
        if self.p['quantum']:
            quantum.preflight(self.p, inv, self.row.get('guard'))
        quantum.mtu_binding(self.p, inv, self.state.get('mtu'))
        current = job['new'] if running == job['target'] else job['current']
        pair = manual_target(args, self.p)
        relays = cat['relays']
        reason, retired = ownership.classify(self.row, self.state, relays, self.state.get('managed'))
        require(reason in ('', 'relay_removed', 'relay_identity_changed'), reason)
        require(not retired.intersection(pair) and list(pair) != list(job['new']), 'recovery_target')
        require(not self.banned(pair), 'blocked')
        target = selection.mapping(relays, pair, self.p)
        require(target not in (actual, running, self.state.get('managed')), 'recovery_target')
        self.begin_repair()
        require(self.probes.route(self.p, inv, target), 'entry_route')
        require(self.probes.entry_online(self.p, inv, target), 'wan_unknown')
        require(self.read_journal() == job, 'journal_changed')
        return self.transact('reassign', inv, cat, current, pair, target, job['fingerprint'],
                             parent=job, previous=running)

    def review_orphan(self, cause):
        """Only the known pre-write device-loss orphan can be proven harmless."""
        require(not self.store.path(self.journal, False).exists() and not self.guard_pending()
                and not self.store.path('gate-' + self.key, False).exists()
                and self.state.get('critical') == cause == 'wg_device_missing'
                and not self.state.get('critical_tx') and not self.state.get('quantum_pending')
                and self.row['active'] and self.row.get('guard'), 'manual_required')
        cat = self.catalog.load(self.now())
        inv = self.inspect()
        actual = fields(inv, self.p)
        require(self.state.get('managed') == self.state.get('good') == actual, 'external_change')
        require(self.state.get('relay_binding'), 'ownership_unknown')
        reason, _ = ownership.classify(self.row, self.state, cat['relays'], actual)
        require(reason in ('', 'relay_removed', 'relay_identity_changed'), reason)
        require(self.runtime_owner(inv, actual), 'runtime_peer')
        self.check_mtu(inv, self.state)
        fingerprint = self.guard(inv, expected=actual, recovering=True)
        if self.p['quantum']:
            quantum.preflight(self.p, inv, self.row.get('guard'))
        if not reason:
            require(selection.managed_allowed(cat['relays'], actual, self.p), 'excluded_current')
            pair = selection.identify(cat['relays'], actual)
            require(not self.banned(pair), 'blocked')
            require(self.probes.route(self.p, inv, actual), 'entry_route')
            check = self.verify(inv, actual, pair[1])
            require(check['verified'], 'commit_unverified')
            self.confirm_reassignment(check, pair)
        with self.store.lock('publication', shared=True, wait=True), self.store.lock('config', wait=True):
            fresh = self.inspect()
            require(fresh['revision'] == inv['revision'], 'revision_conflict')
            require(self.runtime_owner(fresh, actual), 'runtime_peer')
            self.guard(fresh, fingerprint, actual, recovering=True)
            require(self.catalog.load(self.now())['version'] == cat['version'], 'catalog_changed')
            self.state.pop('critical')
            self.event('recovery', 'reviewed')

    def transact(self, trigger, inv, cat, current, pair, target, fingerprint, *, parent=None, previous=None):
        fresh = self.inspect()
        require(fresh['revision'] == inv['revision'], 'revision_conflict')
        old = fields(inv, self.p)
        self.guard(fresh, fingerprint, expected=old if parent else None, recovering=bool(parent))
        require(cat['version'] == self.catalog.load(self.now())['version'], 'catalog_changed')
        require(self.probes.route(self.p, fresh, target), 'entry_route')
        origin = self.origin(old)
        source = None
        if parent:
            self.reload_state()
            require(self.journal_peer(parent, fresh) == previous, 'runtime_peer')
            self.journal_budget(parent)
            ClientGate(self).check(parent, fresh)
            if previous != old:
                source = parent if previous == parent['target'] else self.previous_target(parent)
                require(source and source['target'] == previous, 'runtime_peer')
                origin = self.target_profile(source)
        before = self.probes.snapshot(origin, fresh, previous or old)
        pending = self.state.get('quantum_pending')
        if trigger == 'reassign':
            require(self.runtime_owner(fresh, previous or old, before, profile=origin), 'runtime_peer')
        elif trigger not in ('repair', 'replace', 'rekey', 'rescue') and not (trigger == 'activate' and self.replacing_quantum()):
            require(before['matches'], 'runtime_peer')
        require(trigger in ('release', 'activate', 'repair', 'baseline', 'rekey') or target != old, 'unchanged')
        if not self.row['active'] and not pending:
            self.state['baseline'] = old
        self.persist()
        now = self.now()
        job = dict(trigger=trigger, id=self.key, rev=self.row['rev'], next_rev=secrets.token_hex(16),
                   old=old, target=target, current=current, new=pair, catalog=cat['version'],
                   native_rev=inv['revision'], owner=digest([self.p, self.row.get('guard')]),
                   prior_budget=self.budget_digest(),
                   protect=bool(trigger == 'activate' and self.p['quantum'] and (not origin['quantum'] or pending)),
                   disable=bool(trigger == 'activate' and not self.p['quantum'] and (origin['quantum'] or pending)),
                   fingerprint=fingerprint, time=now, day=health.day(now, inv['timezone']))
        if trigger == 'activate' and old == target:
            # Recovery may see the new active model and a newly due slot.
            # Record the decision now but apply it only on verified completion.
            if slot := self.past_slot(now, inv['timezone']):
                job['skip_slot'] = slot
        job['relay_binding'] = ownership.binding(self.row, self.p, job, cat['relays'])
        if trigger == 'reassign' and not parent:
            self.started_reassign = job['next_rev']
        binding, current_mtu = quantum.mtu_binding(self.p, fresh, self.state.get('mtu'))
        if trigger in ('repair', 'replace', 'rescue', 'reassign'):
            require(self.repair_cycle, 'invalid_journal')
            job['repair_cycle'] = self.repair_cycle
            if self.repair_cycle == self.state.get('repair_cycle'):
                job['charged_budget'] = self.budget_digest()
        if binding:
            job.update(mtu=binding, before_mtu=current_mtu)
        if trigger == 'reassign' or (self.row['active'] and old != target and not pending and
                                     (self.banned(current) or
                                      not selection.managed_allowed(cat['relays'], old, origin))):
            require(self.row.get('guard'), 'guard_required')
            job.update(rollback_policy='hold', gate=parent['gate'] if parent else secrets.token_hex(16),
                       park_marker=bool(self.banned(current) and self.p['quantum'] and
                                        trigger in ('replace', 'rescue')))
            if parent:
                # Bound journal size even when multiple explicit attempts fail.
                job['parent'] = {k: v for k, v in parent.items() if k != 'parent'}
                # The flattened parent may itself be restored if this attempt
                # stops before the write. Keep its original alert owner there.
                if owners := notifications.journal_owners(self, parent):
                    job['parent']['notice_owners'] = owners
                if source:
                    # Preserve just the proven runtime binding when a later
                    # child replaces this parent or is canceled before write.
                    job['running_before'] = {k: source[k] for k in (
                        'id', 'rev', 'gate', 'owner', 'trigger', 'next_rev', 'target', 'new', 'relay_binding')}
        self.stage(job, 'prepared')
        try:
            if parent:
                self.state['critical_tx'] = job['next_rev']
            if job.get('gate'):
                self.arm_gate(job)
            if old != target or trigger == 'repair' or self.p['quantum'] or binding:
                self.apply(inv, old, target, job)
            self.stage(job, 'applied')
            inv = self.inspect()
            require(fields(inv, self.p) == target, 'external_change')
            self.check_native_revision(job, inv)
            # WireGuard can retain a live session when only its endpoint changes.
            since = job['time'] if target['pubkey'] != (previous or old)['pubkey'] else None
            check = self.verify(inv, target, pair[1], before, since)
            if not check['verified']:
                if check['status'] == 'failed' and check['reason'] in ('tunnel_unresponsive', 'exit_mismatch'):
                    if trigger != 'repair':
                        self.state['blocked']['|'.join(pair)] = self.now() + 60 * self.p['ban_minutes']
                        self.persist()
                    raise TargetFailure(check['reason'])
                raise ValueError(check['reason'])
            if job.get('gate'):
                self.confirm_reassignment(check, pair)
            latest = self.inspect()
            self.check_mtu(latest, job)
            require(fields(latest, self.p) == target, 'external_change')
            require(latest['revision'] == inv['revision'], 'revision_conflict')
            audit = self.audit(self.p, latest)
            require(audit['fingerprint'] == fingerprint, 'routing_changed')
            if trigger == 'activate' and self.row.get('guard') and audit.get('protection_id'):
                job['protection'] = audit['protection_id']
                job['boot_policy'] = audit.get('boot_policy')
            self.recheck_guard(job, target, latest['revision'])
            require(cat['version'] == self.catalog.load(self.now())['version'], 'catalog_changed')
            job['metrics'] = {k: check.get(k) for k in ('ms', 'loss', 'jitter', 'sent', 'received')}
            job['path_id'] = self.measured_path(job, cat['relays'])
            job['relay_binding'] = ownership.binding(self.row, self.p, job, cat['relays'])
            self.stage(job, 'verified')
        except Exception as exc:
            policy = self.p
            try:
                restored_revision = self.recover(error_code(exc))
                if isinstance(exc, TargetFailure):
                    exc.restored_revision = restored_revision
            finally:
                self.p = policy
            raise
        self.complete(job)
        return check

    def measured_path(self, job, relays):
        index = {r['hostname']: r for r in relays}
        a, b = job['new']
        return selection.path_identity(index[a], index[b], self.p)

    def context(self):
        return {k: self.p[k] for k in ('wan', 'outer', 'ipv6', 'targets', 'quantum', 'multihop')}

    def entry_identity(self, relay):
        return digest([relay['pubkey'], relay[f"ipv{self.p['outer']}_addr_in"]])

    def rank(self, relays, current, planned, **retry):
        # A re-used hostname is not proof of the same relay or WAN address.
        cache = self.live.get('entries', {})
        required = self.context().keys()
        entries = {r['hostname']: item for r in relays
                   if isinstance(item := cache.get(r['hostname']), dict) and required <= item.keys()
                   and item.get('relay') == self.entry_identity(r)}
        return selection.rank(relays, self.p, current, self.now(), history=self.state['success'],
                              blocked=self.state['blocked'], entries=entries,
                              samples=self.state['success'], rng=self.rng, planned=planned, **retry)

    def measure(self, inv, cat, current, planned, *, exclude=()):
        """Advance once per completed batch under the caller's profile lock."""
        now = self.now()
        @contextmanager
        def start():
            # The publisher replaces the catalogue under the exclusive side
            # of this lock. Release it once the child has started, before IO.
            with self.store.lock('publication', shared=True, wait=True):
                current_catalog = self.catalog.load(self.now())
                require(current_catalog['version'] == cat['version'], 'catalog_changed')
                yield

        snapshot = self.catalog.load(now)
        require(snapshot['version'] == cat['version'], 'catalog_changed')
        choices = selection.candidates(snapshot['relays'], self.p, current, planned,
                                       blocked=self.state['blocked'], now=now, exclude=exclude)
        if not choices:
            return {}
        context = self.context()
        key = digest([self.p['server'], self.p['instance'], self.p['peer'], self.p['interface'],
                      dict(context, targets=sorted(context['targets']))])
        # Only counters survive a reboot. A changed filter or catalogue always
        # uses the fresh eligible pool and never a previously saved endpoint.
        counters = self.state.get('sample_v1')
        if not isinstance(counters, dict):
            counters = {}
        cursors = {k: v for k, v in counters.items()
                   if re.fullmatch('[a-f0-9]{64}', k) and type(v) is int and 0 <= v < 2**32}
        visit = cursors.pop(key, 0)
        batch = ProbeBatch(sample(choices, visit), start)
        samples = self.probes.measure(self.p, inv, batch, now)
        with start():
            # Merge only the measurements. The worker may have spent up to
            # 45 seconds probing since it loaded the profile's runtime state.
            live = self.store.read(self.key, True)
            entries = live.setdefault('entries', {})
            for relay in batch:
                name = relay['hostname']
                if name in samples:
                    entries[name] = dict(samples[name], **context, relay=self.entry_identity(relay))
            live['entries'] = {k: v for k, v in entries.items() if 0 <= self.now() - v['time'] <= 86400}
            self.store.write(self.key, live, True)
            self.live = live
            self.live.setdefault('checks', [])
            # At least one completed transmission advances the batch. A
            # skipped route, local error or interrupted job alone does not.
            if len(choices) > len(batch) and any(m.get('sent') for m in samples.values()):
                cursors[key] = (visit + 1) % 2**32
                self.state['sample_v1'] = dict(list(cursors.items())[-8:])
                # Profile lock held. Do not apply draft retention or flush
                # unrelated in-memory state when saving measurement progress.
                state = self.store.read(self.key)
                state['sample_v1'] = self.state['sample_v1']
                self.store.write(self.key, state)
        return samples

    def preview(self):
        inv = self.native('check', profile=self.p)
        cat = self.catalog.load(self.now())
        relays = cat['relays']
        issues = list(inv['issues'])
        try:
            if self.p['quantum'] and not issues:
                quantum.preflight(self.p, inv, self.row.get('guard'))
            if not issues:
                quantum.mtu_binding(self.p, inv, self.state.get('mtu'))
            old = fields(inv, self.p)
            current = selection.identify(relays, old)
            if not self.replacing_quantum() and not self.probes.route(self.origin(old), inv, old):
                issues.append('entry_route')
        except ValueError as exc:
            issues.append(error_code(exc))
            current = None
        planned = self.preview_rotation()
        ranked = self.rank(relays, current, planned)
        reason = '' if ranked else selection.rotation_reason(relays, self.p, current, planned) or 'blocked'
        self.live['preview'] = dict(ranked=ranked, reason=reason, issues=issues,
                                    current_allowed=bool(current and selection.managed_allowed(relays, old, self.p)),
                                    version=cat['version'], rev=self.row['rev'], time=self.now())
        self.live['plan'] = digest([inv['revision'], self.row['rev'], cat['version']])
        self.runtime()
        return self.live['preview']

    def outage(self, check, inv, old, current, relays):
        reason = check['reason']
        if (check['status'] == 'failed' and reason in ('interface_down', 'tunnel_unresponsive')
                and not check['verified']):
            return reason
        # A reboot can load the deliberately inert marker instead of the
        # negotiated peer. Never classify an arbitrary mismatch as an outage.
        if self.p['quantum'] and reason == 'runtime_peer' and check['status'] == 'unverifiable':
            # Recognition of the existing marker must also work for listed,
            # inactive relays. Candidate eligibility applies to the new peer.
            require(self.state.get('managed') == old and current == selection.identify(relays, old)
                    and self.p['multihop'] == (current[0] != current[1])
                    and ipaddress.ip_address(old['serveraddress']).version == self.p['outer'],
                    'outage_unconfirmed')
            keys = {r['hostname']: r['pubkey'] for r in relays if not r['errors']}
            require(old['pubkey'] == quantum.marker(keys[current[0]], keys[current[1]]), 'outage_unconfirmed')
            loaded = self.probes.snapshot(dict(self.p, quantum=False), inv, old)
            require(loaded.get('interface_up') and loaded.get('matches') and loaded.get('tx') is not None
                    and loaded.get('handshake') == 0, 'outage_unconfirmed')
            require(self.probes.entry_online(self.p, inv, old), 'wan_unknown')
            return 'inert_peer'
        if reason in ('wan_down', 'wan_unknown', 'probe_path', 'entry_route', 'admin_disabled'):
            raise ValueError(reason)
        raise ValueError('outage_unconfirmed')

    def rescue(self, pair, inv, cat, old, current, fingerprint, first):
        """One confirmed replacement, with the same persistent budget as watchdog repairs."""
        p, relays = self.p, cat['relays']
        self.begin_repair(first)
        if pair:
            target = selection.mapping(relays, pair, p)
        else:
            reason = selection.rotation_reason(relays, p, current, True)
            require(not reason, reason)
        self.progress(20)
        if not pair:
            self.measure(inv, cat, current, True)
            ranked = self.rank(relays, current, True)
            require(ranked, 'blocked')
            selected = selection.choose(ranked, self.rng)
            pair = selected['entry'], selected['exit']
            target = selection.mapping(relays, pair, p)
        self.progress(45)
        fresh = self.inspect()
        require(inv['revision'] == fresh['revision'], 'revision_conflict')
        self.guard(fresh, fingerprint)
        require(cat['version'] == self.catalog.load(self.now())['version'], 'catalog_changed')
        require(self.probes.route(p, fresh, target), 'entry_route')
        second = self.verify(fresh, old, current[1], exit_check=False)
        require(self.outage(second, fresh, old, current, relays) == first, 'outage_unconfirmed')
        self.progress(60)
        result = self.transact('rescue', fresh, cat, current, pair, target, fingerprint)
        self.watch(health.decide(p, dict(self.state['backoff'], changed=self.now()), result, self.now()))
        return dict(result, decision='rescued')

    def relay_issue(self, relays, values):
        if not self.row['active'] or self.state.get('quantum_pending'):
            return ''
        reason, _ = ownership.classify(self.row, self.state, relays, values)
        if reason:
            return reason
        try:
            actual = selection.identify(relays, values)
        except ValueError:
            return 'ownership_unknown' if not self.state.get('relay_binding') else 'catalog_ambiguous'
        if tuple(self.state.get('relay_binding', {}).get('names', actual)) != actual:
            return 'catalog_ambiguous'
        return ''

    def runtime_owner(self, inv, values, runtime=None, *, profile=None):
        profile = profile or self.p
        if runtime is None:
            runtime = self.probes.snapshot(profile, inv, values)
        if runtime.get('matches'):
            return True
        return profile['quantum'] and self.inert_marker(inv, values, profile=profile)

    def inert_marker(self, inv, values, *, profile=None):
        marker = self.probes.snapshot(dict(profile or self.p, quantum=False), inv, values)
        return bool(marker.get('matches') and marker.get('interface_up')
                    and marker.get('tx') is not None and marker.get('handshake') == 0)

    def reassignment(self, meta, relays, values, inv, status):
        reason = self.relay_issue(relays, values)
        if not reason:
            return None
        previous = self.state.get('relay_binding', {}).get('names')
        if meta.get('error') == 'catalog_stale':
            reason = 'catalog_stale'
        if reason in ('relay_removed', 'relay_identity_changed'):
            if not self.runtime_owner(inv, values, status['runtime']):
                reason = 'runtime_peer'
        allowed = bool(reason in ('relay_removed', 'relay_identity_changed') and
                       status.get('guard_loaded') and status.get('audit', {}).get('verified') and
                       not (status['issues'] or status['pending'] or status.get('critical')))
        return dict(reason=reason, previous=previous if ownership.valid(previous) else None,
                    catalog=meta.get('version'), allowed=allowed)

    @staticmethod
    def confirm_reassignment(check, pair):
        require(check.get('exit_status') == 'confirmed' and check.get('exit_host') == pair[1],
                'commit_unverified')

    def reassign(self, args):
        require(args.get('confirm') is True, 'invalid_request')
        require(self.row['active'] == self.row['draft'], 'draft_pending')
        require(self.row.get('guard'), 'guard_required')
        inv = self.inspect()
        cat = self.catalog.load(self.now())
        require(args.get('catalog') == cat['version'], 'catalog_changed')
        relays, old = cat['relays'], fields(inv, self.p)
        reason, retired = ownership.classify(self.row, self.state, relays, old)
        require(self.state.get('relay_binding'), 'ownership_unknown')
        require(reason in ('relay_removed', 'relay_identity_changed'), reason or 'recovery_target')
        require(self.runtime_owner(inv, old), 'runtime_peer')
        fingerprint = self.guard(inv)
        if self.p['quantum']:
            quantum.preflight(self.p, inv, self.row['guard'])
        quantum.mtu_binding(self.p, inv, self.state.get('mtu'))
        pair = manual_target({k: v for k, v in args.items() if k not in ('catalog', 'confirm')}, self.p)
        require(not retired.intersection(pair), 'recovery_target')
        target = selection.mapping(relays, pair, self.p)
        require(target != old, 'recovery_target')
        require(self.state['blocked'].get('|'.join(pair), 0) <= self.now(), 'blocked')
        self.begin_repair()
        require(self.probes.route(self.p, inv, target), 'entry_route')
        require(self.probes.entry_online(self.p, inv, target), 'wan_unknown')
        current = self.state['relay_binding']['names']
        return self.transact('reassign', inv, cat, current, pair, target, fingerprint)

    def boot_filter(self, inv, old):
        # CE can build PF before WireGuard has its addresses and skip the VPN's boot reload.
        policy = self.state.get('boot_policy')
        if (not policy or not self.state.get('protection') or self.state.get('good') != old
                or not self.inert_marker(inv, old)):
            return inv
        report = self.review(self.audit(self.p, inv), inv)
        if (report.get('boot_policy') != policy or not report.get('guard_loaded')
                or self.review_issue(report) != 'manual_review_required'):
            return inv
        with self.store.lock('config', wait=True):
            GuardChange(self).apply(inv, self.row['guard'])
        fresh = self.inspect()
        require(fresh['revision'] == inv['revision'] and fields(fresh, self.p) == old, 'revision_conflict')
        return fresh

    def rotate(self, trigger, args):
        inv = self.inspect()
        cat = self.catalog.load(self.now())
        relays = cat['relays']
        old = fields(inv, self.p)
        issue = self.relay_issue(relays, old)
        if issue in notifications.RELAY_ALERTS:
            # Only this check concerns the active peer. Target selection
            # can fail independently with the same error.
            self.relay_diagnosis = (trigger, issue, notifications.relay_identity(self, self.state.get('closed')))
        require(not issue, issue)
        current = selection.identify(relays, old)
        if trigger == 'activate':
            require(self.live.get('plan') == digest([inv['revision'], self.row['rev'], cat['version']]),
                    'preview_required')
            require(self.live.get('audit', {}).get('verified'), 'audit_required')
        if self.p['quantum']:
            quantum.preflight(self.p, inv, self.row.get('guard'))
        elif self.replacing_quantum():
            require(not any(c.get('has_psk', True) for c in inv['clients'] if c['uuid'] == self.p['peer']),
                    'quantum_conflict')
        quantum.mtu_binding(self.p, inv, self.state.get('mtu'))
        if trigger in ('repair', 'replace'):
            require(args['catalog'] == cat['version'], 'catalog_changed')
            require(args['revision'] == inv['revision'], 'revision_conflict')
        if (trigger == 'rekey' and args.get('boot') and not self.banned(current)
                and selection.managed_allowed(relays, old, self.p)):
            inv = self.boot_filter(inv, old)
        fingerprint = self.guard(inv, args.get('fingerprint') if trigger in ('repair', 'replace') else None)
        if trigger == 'manual':
            pair = manual_target(args, self.p)
            target = selection.mapping(relays, pair, self.p)
            require(target != old, 'recovery_target')
            require(self.state['blocked'].get('|'.join(pair), 0) <= self.now(), 'blocked')
        # The inert peer can have a different address family or no route at all.
        # An explicit replacement still validates its target in transact().
        replacing = trigger == 'activate' and self.replacing_quantum()
        if not replacing:
            require(self.probes.route(self.origin(old), inv, old), 'entry_route')
        if trigger not in ('repair', 'replace', 'release', 'rekey') and not replacing:
            # Reject an unproven source/route before touching a working peer.
            previous = self.origin(old)
            check = self.result(self.probes.check(previous, inv, old, current[1], verify_exit=False))
            if not check['verified'] and trigger in ('rotate', 'manual'):
                require(self.row['active'] == self.row['draft'], 'draft_pending')
                first = self.outage(check, inv, old, current, relays)
                require(self.row.get('guard'), 'guard_required')
                return self.rescue(pair if trigger == 'manual' else None, inv, cat, old,
                                   current, fingerprint, first)
            repairable = (trigger == 'restore' and check['reason'] == 'tunnel_unresponsive'
                          and check['status'] == 'failed')
            require(check['verified'] or repairable, 'preflight_failed')
        self.progress(20)
        if trigger in ('baseline', 'restore', 'manual', 'release', 'repair', 'rekey'):
            if trigger != 'manual':
                target = old
                if trigger == 'baseline':
                    target = self.state.get('baseline')
                elif trigger == 'restore':
                    target = next((self.state.get(k) for k in ('good', 'previous')
                                   if self.state.get(k) and self.state[k] != old
                                   and selection.managed_allowed(relays, self.state[k], self.p)), None)
                allowed = selection.baseline_allowed if trigger == 'baseline' else selection.managed_allowed
                require(target and allowed(relays, target, self.p), 'restore_forbidden')
                pair = selection.identify(relays, target)
            require(self.state['blocked'].get('|'.join(pair), 0) <= self.now(), 'blocked')
            self.progress(60)
            return self.transact(trigger, inv, cat, current, pair, target, fingerprint)

        planned = trigger in ('scheduled', 'rotate')
        reason = selection.rotation_reason(relays, self.p, current, planned)
        require(not reason, reason)
        tried = set() if trigger == 'activate' else {current}
        avoid_entries, avoid_exits, attempted = set(), set(), set()
        prefer_exit = False
        if trigger == 'replace':
            attempted.add(current)
            if self.p['no_swap']:
                tried.add(current[::-1])
            prefer_exit = args.get('failed') == 'exit_mismatch'
            if prefer_exit:
                avoid_exits.add(current[1])
            elif args.get('failed') == 'tunnel_unresponsive':
                avoid_entries.add(current[0])

        self.measure(inv, cat, current, planned, exclude=tried)
        self.progress(45)

        def shortlist():
            return self.rank(relays, current, planned, exclude=tried, attempted=attempted,
                             avoid_entries=avoid_entries, avoid_exits=avoid_exits, prefer_exit=prefer_exit)

        ranked = shortlist()
        require(ranked, 'blocked')
        for index in range(self.p['attempts']):
            item = selection.choose(ranked, self.rng)
            pair = item['entry'], item['exit']
            target = selection.mapping(relays, pair, self.p)
            self.progress(50 + index * 15)
            try:
                return self.transact(trigger, inv, cat, current, pair, target, fingerprint)
            except TargetFailure as exc:
                if (exc.restored_revision is None or index + 1 >= self.p['attempts']
                        or self.state.get('critical') or self.state.get('quantum_pending')
                        or (replacing and not self.p['quantum'])):
                    raise
                inv = self.inspect()
                require(fields(inv, self.p) == old, 'external_change')
                require(inv['revision'] == exc.restored_revision, 'revision_conflict')
                require(self.catalog.load(self.now())['version'] == cat['version'], 'catalog_changed')
                self.guard(inv, fingerprint)
                attempted.add(pair)
                tried.add(pair)
                if self.p['no_swap']:
                    tried.add(pair[::-1])
                # An exit mismatch implicates this exit only. The entry
                # remains eligible if a different entry later goes silent.
                prefer_exit = str(exc) == 'exit_mismatch'
                if prefer_exit:
                    avoid_exits.add(pair[1])
                else:
                    avoid_entries.add(pair[0])
                ranked = shortlist()
                if not ranked:
                    raise

    def observe(self, repair=False):
        inv = self.native('check', profile=self.p)
        values = fields(inv, self.p)
        relays = []
        try:
            relays = self.catalog.load(self.now(), allow_stale=True)['relays']
            current = selection.identify(relays, values)
        except ValueError:
            require(self.state.get('managed') == values, 'unknown_peer')
            current = ('', '')

        def probe():
            result = self.probes.check(self.p, inv, values, current[1], verify_exit=not repair)
            if (repair and self.p['quantum'] and current[1] and result['reason'] == 'runtime_peer'
                    and result['status'] == 'unverifiable'):
                try:
                    reason = self.outage(result, inv, values, current, relays)
                except ValueError as exc:
                    if str(exc) in ('wan_unknown', 'wan_down', 'entry_route'):
                        result = dict(result, reason=str(exc))
                else:
                    result = dict(result, status='failed', reason=reason)
            return self.result(result)

        issue = self.relay_issue(relays, values) if repair and relays else None
        if issue or inv['issues']:
            check = self.result(dict(status='unverifiable', reason=issue or inv['issues'][0], time=self.now(),
                                     verified=False, exit_status='unchecked'))
        else:
            check = probe()
        if not repair:
            return check
        prev = self.live.get('watchdog', {}) | self.state.get('backoff', {})
        prev['changed'] = max(prev.get('changed', 0), self.state.get('changed', 0))
        status = health.decide(self.p, prev, check, self.now())
        if issue:
            status['status'] = 'manual'
        # A shorter interval, grace or an inconclusive probe must not end
        # a selection wait. A healthy probe or its own deadline ends it.
        if status['status'] == 'healthy' or prev.get('retry_after', 0) <= self.now():
            status.pop('retry_after', None)
            status.pop('retry_reason', None)
        elif status['repair']:
            status.update(status='manual', repair=False, reason=prev.get('retry_reason', prev['reason']))
        self.watch(status)
        if not status['repair']:
            return check
        try:
            require(self.row.get('guard'), 'guard_required')
            fingerprint = self.guard(inv)
            catalog = self.catalog.load(self.now())
        except Exception as exc:
            self.watch(dict(status, repair=False, status='manual', reason=error_code(exc)))
            raise
        confirmed = probe()
        if (confirmed['status'] != 'failed' or confirmed['reason'] != check['reason']
                or confirmed['reason'] not in ('interface_down', 'tunnel_unresponsive', 'inert_peer')):
            if confirmed['status'] == 'failed':
                confirmed = self.result(dict(confirmed, status='unverifiable', reason='outage_unconfirmed',
                                             verified=False))
            self.watch(health.decide(self.p, status, confirmed, self.now()))
            return confirmed
        self.begin_repair(confirmed['reason'])
        args = dict(catalog=catalog['version'], fingerprint=fingerprint, revision=inv['revision'])
        blocked = self.state['blocked'].get('|'.join(current), 0) > self.now()
        if blocked or not selection.managed_allowed(catalog['relays'], values, self.p):
            check = self.rotate('replace', args)
        else:
            try:
                check = self.rotate('repair', args)
            except TargetFailure as exc:
                check = self.rotate('replace', dict(args, failed=str(exc)))
        status.update(self.state['backoff'], changed=self.now())
        self.watch(health.decide(self.p, status, check, self.now()))
        return check

    def watch(self, state):
        if self.live.get('watchdog', {}).get('status') != state['status']:
            self.alert(self.key, state['status'])
        if state['status'] == 'healthy' and self.state.get('backoff', {}).get('streak'):
            self.state['backoff']['streak'] = 0
            self.persist()
        self.live['watchdog'] = state
        self.runtime()

    def set_guard(self, args):
        """Only an explicit, revision-bound UI/API action may change the firewall hook."""
        enabled, previous = args.get('enabled'), self.row.get('guard')
        require(type(enabled) is bool and 'plan' in args, 'invalid_request')
        with self.store.lock('config', wait=True):
            inv = self.native('check', profile=self.row['draft'])
            require(inv['supported'] and not inv['ha'], 'guard_scope')
            plan = None
            if enabled:
                if previous and args['plan'] == previous:
                    plan = previous  # retry a pending reload with the same pinned hosts
                else:
                    preview = self.live.get('audit', {})
                    current = self.audit(self.row['draft'], inv)
                    plan = current.get('guard_plan')
                    require(plan and plan == preview.get('guard_plan') and
                            current['fingerprint'] == preview.get('fingerprint'), 'guard_scope')
                    if previous:
                        require('managed' in plan and {k: v for k, v in plan.items() if k != 'managed'} == previous,
                                'guard_scope')
                require(args['plan'] == plan, 'guard_scope')

                def protected(binding):
                    addresses = set(binding['sources'])
                    if 'managed' in binding:
                        addresses.add(binding['managed']['probe'])
                    return addresses

                for other in profiles.get_rows(self.native).values():
                    if other['id'] != self.key and other.get('guard'):
                        require(protected(plan).isdisjoint(protected(other['guard'])), 'guard_conflict')
            else:
                require(previous and args['plan'] is None, 'invalid_request')

            return GuardChange(self).apply(inv, plan)

    def guard_pending(self):
        return GuardChange(self).pending()

    def guard_interrupted(self):
        try:
            job = GuardChange(self).read()
            return job['phase'] == 'confirmed' or (not job['new'] and job['phase'] != 'uncertain')
        except (ValueError, KeyError, TypeError, OSError):
            return False

    def reconcile_guard(self, args):
        with self.store.lock('config', wait=True):
            if self.store.path(self.journal, False).exists():
                require(args is None and self.guard_receipt(), 'recovery_required')
                self.read_journal()
            change = GuardChange(self)
            if args is None:
                job = change.read()
                return change.reconcile(job['new'] or job['old'], automatic=True)
            require(args.get('enabled') is True, 'guard_unconfirmed')
            return change.reconcile(args.get('plan'))

    def run(self, action, args):
        self.abandoned_gate = None
        self.started_reassign = None
        self.relay_diagnosis = None
        require(not self.store.path(self.journal, False).exists(), 'recovery_required')
        require(not self.store.path('gate-' + self.key, False).exists() or action == 'audit', 'gate_unconfirmed')
        require(self.row['rev'] == args.get('rev'), 'revision_changed')
        if self.guard_pending():
            if action == 'guard':
                return self.reconcile_guard(args)
            require(action == 'audit', 'guard_unconfirmed')
            inv = self.native('check', profile=self.row['draft'])
            report = self.public_audit(self.audit(self.row['draft'], inv))
            return dict(report, verified=False, guard_loaded=False, guard_error='guard_unconfirmed')
        require(not self.state.get('critical') or action in ('audit', 'check', 'record', 'preview'),
                'manual_required')
        pending = self.state.get('quantum_pending')
        if pending:
            retry = (action == 'guard' and args.get('enabled') is True and self.row.get('guard')
                     and args.get('plan') == self.row['guard'])
            require(retry or action in ('audit', 'record', 'preview', 'activate', 'pause', 'check', 'measure'),
                    'quantum_required')
        if self.p['quantum'] and self.row['active']:
            require(action not in ('release', 'baseline') and not (action == 'guard' and not args.get('enabled')),
                    'quantum_required')
        if action == 'guard':
            return self.set_guard(args)
        if action == 'activate' and self.row['draft']['notify_channels'] and not (
                self.row['active'] or {}).get('notify_channels'):
            notifications.before_reenable(self)
        if action == 'activate' and not pending:
            change = profiles.settings_change(self.row)
            if change:
                with self.store.lock('config', wait=True):
                    self.apply_settings()
                return {'decision': 'notifications_applied' if change == 'notifications_only' else 'settings_applied'}
        if action in ('preview', 'activate', 'audit', 'record', 'measure'):
            self.p = self.row['draft']
        if action == 'preview':
            return self.preview()
        if action in ('record', 'audit'):
            inv = self.native('check', profile=self.p)
            report = self.audit_now(inv)
            if action == 'record':
                record = routing.record(args.get('record'), report, self.now())
                if (record['result'] in ('failed', 'leak')
                        or (record['scenario'] == 'review' and record['result'] != 'passed')):
                    self.revoke_protection(record['family'])
                clientchecks.observe(self.state, self.key, record, report)
                self.state['records'].append(record)
                self.persist()
                report = self.audit_now(inv)
            return self.public_audit(report)
        if action == 'measure':
            inv = self.inspect()
            cat = self.catalog.load(self.now())
            if 'catalog' in args:
                require(args['catalog'] == cat['version'], 'catalog_changed')
            return self.measure(inv, cat, selection.identify(cat['relays'], fields(inv, self.p)),
                                self.preview_rotation())
        if action == 'clear':
            notifications.prepare_clear(self)
            self.revoke_protection()
            for key in ('success', 'records', 'history'):
                self.state[key] = []
            self.persist()
            self.live = {'watchdog': self.live.get('watchdog', {})}
            self.runtime()
            return {}
        if action == 'remove':
            require(not self.row['active'] and not self.state.get('managed'), 'release_first')
            notifications.prepare_remove(self)
            with self.store.lock('config', wait=True):
                self.native('remove', id=self.key, rev=self.row['rev'])
            # Service.run_profile verifies absence under the profile lock
            # before using the same cleanup receipt as the scheduler.
            return {}
        if action == 'check':
            return self.observe()
        if action == 'pause':
            self.change(paused=True)
            self.watch(dict(status='paused'))
            return {}
        if action == 'resume':
            require(self.row['active'], 'activation_required')
            inv = self.inspect()
            self.guard(inv)
            cat = self.catalog.load(self.now())
            require(selection.managed_allowed(cat['relays'], fields(inv, self.p), self.p), 'excluded_current')
            self.change(paused=False)
            self.live.pop('watchdog', None)
            self.runtime()
            return {}
        require(action == 'activate' or self.row['active'], 'activation_required')
        require(not self.row['paused'] or action in ('activate', 'release', 'baseline', 'reassign'), 'paused')
        if action == 'reassign':
            return self.reassign(args)
        if action == 'manual':
            require(self.row['active'] == self.row['draft'], 'draft_pending')
            require(self.p['multihop'] or 'exit' not in args, 'single_server_required')
        if action == 'watchdog':
            try:
                return self.observe(repair=True)
            except Exception as exc:
                timing = health.check_times(self.now(), self.p['interval'])
                status = dict(self.live.get('watchdog', {}), repair=False, status='manual',
                              reason=error_code(exc), **timing)
                status.update(self.state.get('backoff', {}))
                if status['reason'] in ('blocked', 'no_entry', 'no_exit', 'distinct_relays',
                                       'different_countries', 'different_providers'):
                    status['retry_after'] = max(timing['checked_at'] + 300, timing['next_check'])
                    status['retry_reason'] = status['reason']
                self.watch(status)
                raise
        if action == 'rekey':
            require(self.p['quantum'], 'quantum_required')
            inv = self.inspect()
            if self.probes.snapshot(self.p, inv, fields(inv, self.p)).get('quantum'):
                return {}
            self.live['rekey_after'] = self.now() + 300
            self.runtime()
        require(action in ('rotate', 'scheduled', 'activate', 'manual', 'baseline', 'release', 'restore', 'rekey'),
                'invalid_action')
        self.state['last_run'] = self.now()
        if action == 'scheduled':
            self.start_schedule(args)
        self.persist()
        try:
            if action == 'scheduled':
                require(self.schedule_slot[1] == self.native('inventory')['timezone'], 'slot_expired')
            return self.rotate(action, args)
        except Exception as exc:
            self.state['error'] = error_code(exc)
            if action == 'scheduled':
                self.defer_schedule(self.state['error'])
            self.event(action, 'stopped', error=error_code(exc))
            if action != 'scheduled':
                self.alert(self.key, error_code(exc))
            raise

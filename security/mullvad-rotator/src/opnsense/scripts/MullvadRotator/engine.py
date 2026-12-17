"""One Engine per locked profile. All time, network and configuration IO is injected."""
import hashlib
import ipaddress
import json
import re
import secrets
import syslog
import time

import health
import ownership
from guardops import GuardChange
import profiles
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
    def __init__(self, row, store, native, catalog, probes, clock=time.time, audit=routing.audit,
                 alert=notify, rng=None, progress=lambda n: None):
        self.row, self.key = row, identifier(row['id'])
        self.store, self.native, self.catalog = store, native, catalog
        self.probes, self.audit, self.alert, self.rng = probes, audit, alert, rng
        self.now, self.progress = lambda: int(clock()), progress
        self.state = store.read(self.key)
        self.live = store.read(self.key, True)
        self.journal = 'journal-' + self.key
        self.repair_cycle = None
        self.confirmed_down = False
        self.p = row['active'] or row['draft']
        ownership.legacy(row, self.state)
        self.trim()

    def trim(self):
        for target, key, n in [(self.state, 'history', 500), (self.state, 'records', 200),
                               (self.live, 'checks', 288), (self.state, 'success', 200)]:
            target[key] = prune(target.get(key, []), self.now(), self.p['retention'], n)
        self.state['blocked'] = {k: t for k, t in self.state.get('blocked', {}).items() if t > self.now()}

    def persist(self):
        self.trim()
        self.store.write(self.key, self.state)

    def runtime(self):
        self.store.write(self.key, self.live, True)

    def revoke_protection(self):
        # A deliberately removed binding must not silently reacquire its old
        # permission when the same hosts are enrolled again. Keep the log.
        self.state['protection'] = ''
        for row in self.state['records']:
            if row['scenario'] == 'review' and row['result'] == 'passed':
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
            if slot['at'] == self.p['at'] and slot['days'] == self.p['days']:
                day = max(day, slot['day'])
        return day

    def schedule(self, now, zone):
        retry = self.state.get('schedule_retry', {})
        if retry.get('worker') and now <= retry['deadline']:
            info = self.store.read('job-' + identifier(retry['worker']), True)
            if info.get('status') == 'running':
                return dict(schedule_status='running')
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
        self.prior_retry = old = self.state.get('schedule_retry', {})
        slot = dict(day=today, at=self.p['at'], days=self.p['days'])
        count = 1 + (old['count'] if all(old.get(k) == v for k, v in slot.items()) else 0)
        self.state['schedule_retry'] = dict(slot, count=count, error='timeout',
                                            retry_at=health.retry_time(count, now, zone),
                                            worker=args.get('worker'), deadline=args.get('deadline'))

    def reserve_day(self, job, inv):
        # The profile lock spans the job. A prepared journal exists but the
        # first write/apply is still ahead of us. Same-job retries share it.
        today, zone = self.schedule_slot
        require(zone == inv['timezone'] and health.day(self.now(), zone) == today == job['day'], 'slot_expired')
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

    def apply_settings(self):
        """Caller holds profile and config locks and has checked the entire diff."""
        draft = self.row['draft']
        if draft['schedule'] and any(draft[k] != self.p[k] for k in ('schedule', 'at', 'days')):
            zone = self.native('inventory')['timezone']
            now = self.now()
            if health.due(draft, self.state.get('day'), now, zone):
                # Persist before the model write so cron cannot catch up a past
                # slot after a crash. Keep the current slot if the write fails.
                self.state['skip_slots'] = [
                    dict(at=self.p['at'], days=self.p['days'], day=self.scheduled_day()),
                    dict(at=draft['at'], days=draft['days'], day=health.day(now, zone)),
                ]
                self.persist()
        self._put(active=draft)
        if any(self.p[k] != draft[k] for k in ('watchdog', 'targets', 'threshold')):
            self.live.pop('watchdog', None)
        self.p = draft
        self.live.pop('plan', None)
        self.live.pop('preview', None)
        self.runtime()

    def event(self, trigger, decision, old=None, new=None, result=None, error='', rollback=''):
        result = result or {}
        self.state['history'].append(dict(time=self.now(), trigger=trigger, decision=decision,
                                          old=old, new=new, error=error, rollback=rollback,
                                          ms=result.get('ms'), loss=result.get('loss')))
        self.persist()

    def critical(self, reason):
        if self.state.get('critical') != reason:
            self.state['critical'] = reason
            self.event('recovery', 'manual', error=reason)
            self.alert(self.key, reason)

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
            if (migrate and active and result['verified'] and key and key != self.state.get('protection')
                    and not inv.get('issues') and not self.state.get('critical')
                    and not self.store.path(self.journal, False).exists()
                    and fields(inv, profile) == self.state['managed']):
                self.state['protection'] = key
                changed = True
        if changed:
            self.persist()
        return result

    @staticmethod
    def public_audit(report):
        return {k: v for k, v in report.items()
                if k not in ('review_parts', 'legacy_fingerprint', 'legacy_policy_id', 'protection_id',
                             'migration_safe', 'standard_nat')}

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

    def guard(self, inv, fingerprint=None, expected=None, *, recovering=False):
        # Only recovery of a validated journal may retry its own failed guard.
        require(not self.guard_pending(), 'guard_unconfirmed')
        require(not self.state.get('critical') or recovering, 'manual_required')
        require(not inv['issues'], next(iter(inv['issues']), 'binding'))
        report = self.audit_now(inv)
        if report.get('guard_error'):
            raise ValueError(report['guard_error'])
        require(not routing.blocked(self.state['records'], report), 'routing_conflict')
        require(report['probe_safe'], 'probe_path')
        require(report['verified'], 'manual_review_required')
        require(not fingerprint or fingerprint in (report['fingerprint'], report.get('legacy_fingerprint')),
                'routing_changed')
        rows = profiles.get_rows(self.native)
        require(rows.get(self.key, {}).get('rev') == self.row['rev'], 'revision_changed')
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
        if not cycle or self.state.get('repair_cycle') == cycle:
            return
        require(cycle == self.repair_cycle, 'invalid_journal')
        attempted = health.attempted(self.p, self.repair_budget(), self.now())
        backoff = {k: attempted[k] for k in ('repairs', 'resume', 'streak')}
        # A single durable write binds the hour/cooldown charge to the
        # prepared journal. Do not retain an in-memory charge on failed IO.
        updated = dict(self.state, repair_cycle=cycle, backoff=backoff)
        self.store.write(self.key, updated)
        self.state = updated

    def install_peer(self, inv, expected, target, job, *, block=False):
        """One short serialized model/template section. Never hold it during probes."""
        preparing = not block and job['phase'] == 'prepared'
        if preparing and self.p['quantum'] and job.get('repair_cycle'):
            # Entry measurements may have taken up to 45 seconds. Recheck
            # package trust before charging or changing the native peer.
            quantum.preflight(self.p, inv, self.row.get('guard'))
        with self.store.lock('publication', shared=True, wait=True), self.store.lock('config', wait=True):
            if preparing:
                require(self.catalog.load(self.now())['version'] == job['catalog'], 'catalog_changed')
            require(profiles.get_rows(self.native)[self.key]['rev'] == self.row['rev'], 'revision_changed')
            revision = inv['revision']
            self.recheck_guard(job, expected, revision)
            if preparing:
                if job.get('repair_cycle'):
                    runtime = self.probes.snapshot(self.p, inv, expected)
                    require((self.confirmed_down and runtime.get('interface_up') is False)
                            or self.runtime_owner(inv, expected, runtime), 'runtime_peer')
                if job['trigger'] == 'scheduled':
                    self.reserve_day(job, inv)
                self.charge_repair(job)
            if expected != target:
                revision = self.native('write', profile=self.p, revision=revision,
                                       expected=expected, next=target)['revision']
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

    def apply(self, inv, expected, target, job):
        revision = self.install_peer(inv, expected, target, job)
        if self.p['quantum']:
            # Never hold the native lock or block other profiles during either KEM.
            recovering = job['phase'] in ('rollback', 'reverted', 'verified')
            catalog = self.catalog.load(self.now())
            require(recovering or catalog['version'] == job['catalog'], 'catalog_changed')
            relays = catalog['relays']
            pair = selection.identify(relays, target)
            require(selection.managed_allowed(relays, target, self.p), 'quantum_conflict')
            source = quantum.preflight(self.p, inv, self.row.get('guard'))

            def recheck():
                updated = self.inspect()
                require(updated['revision'] == revision, 'revision_conflict')
                self.check_mtu(updated, job)
                require(self.catalog.load(self.now())['version'] == catalog['version'], 'catalog_changed')
                self.guard(updated, job['fingerprint'], expected=target, recovering=recovering)

            quantum.connect(self.store, self.p, source, target, relays, pair, recheck)
            self.recheck_guard(job, target, revision)
        else:
            self.store.write('pq-' + self.key, None, True)
        self.live.setdefault('watchdog', {})['changed'] = self.now()
        self.runtime()

    def stage(self, job, phase):
        job['phase'] = phase
        self.store.write(self.journal, {'payload': job, 'digest': digest(job)})

    def complete(self, job):
        """Idempotent commit, also entered after a crash between model and state writes."""
        trigger, target = job['trigger'], job['target']
        if trigger in ('activate', 'baseline', 'release') and self.row['rev'] != job['next_rev']:
            require(self.row['rev'] == job['rev'], 'revision_changed')
            if trigger == 'activate':
                self.change(active=self.row['draft'], paused=False, next_rev=job['next_rev'])
            else:
                self.change(active=None, paused=True, next_rev=job['next_rev'])
        if self.state.get('commit') != job['next_rev']:
            self.state.update(commit=job['next_rev'], error='', critical='')
            self.state.pop('quantum_pending', None)
            if job.get('mtu'):
                if quantum.multihop(self.p):
                    self.state['mtu'] = job['mtu']
                else:
                    self.state.pop('mtu', None)
            if trigger == 'activate':
                self.state['protection'] = job.get('protection') or ''
            if trigger in ('baseline', 'release'):
                self.revoke_protection()
                self.state['released'] = True
                for field in ('managed', 'baseline', 'good', 'previous', 'relay_binding'):
                    self.state.pop(field, None)
            else:
                self.state.update(managed=target, released=False)
                good = self.state.get('good')
                if trigger == 'reassign':
                    self.state.pop('previous', None)
                elif good and good != target:
                    self.state['previous'] = good
                self.state['relay_binding'] = job['relay_binding']
                self.state['good'] = target
                self.state['changed'] = self.now()
                if job['target'] != job['old']:
                    self.state['last_success'] = job['time']
                    self.state['success'].append(dict(entry=job['new'][0], exit=job['new'][1],
                                                      time=job['time'], **job['metrics'], **self.context()))
                    self.state['day'] = max(self.state.get('day') or '', job['day'])
                    self.state.pop('schedule_retry', None)
            self.event(trigger, 'confirmed', job['current'], job['new'], job['metrics'])
            if trigger in ('activate', 'baseline', 'release'):
                self.live.pop('plan', None)
                self.live.pop('preview', None)
                self.runtime()
        self.store.write(self.journal, None)

    def rearm(self, inv, target, job):
        # configure skips unchanged template hashes. A targeted start forces
        # syncconf of the inert peer even after a successful kernel hand-off.
        self.store.write('pq-' + self.key, None, True)
        self.install_peer(inv, fields(inv, self.p), target, job, block=True)
        runtime = self.probes.snapshot(dict(self.p, quantum=False), inv, target)
        require(runtime['matches'], 'quantum_runtime')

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
        elif (self.p['quantum'] and job['trigger'] in ('replace', 'rescue')
              and self.state['blocked'].get('|'.join(job['current']), 0) > self.now()):
            # A failed replacement must not negotiate a banned connection.
            # Restore only the managed, inert marker under the pinned guard.
            require(old == self.state['managed'], 'external_change')
            self.stage(job, 'rollback')
            self.rearm(inv, old, job)
            outcome = 'quantum_required'
        else:
            require(actual == job['target'] or job['phase'] in ('rollback', 'reverted'), 'external_change')
            self.p = self.origin(old)
            if self.p['quantum']:
                require(old == self.state['managed'], 'external_change')
                self.stage(job, 'rollback')
                self.rearm(inv, old, job)
                inv = self.inspect()
                actual = fields(inv, self.p)
                require(actual == old, 'external_change')
            relays = self.catalog.load(self.now())['relays']
            pair = selection.identify(relays, old)
            if self.row['active']:
                require(selection.managed_allowed(relays, old, self.row['active']), 'rollback_forbidden')
            require(self.probes.route(self.p, inv, old), 'entry_route')
            self.stage(job, 'rollback')
            self.apply(inv, actual, old, job)
            restored = self.inspect()
            require(fields(restored, self.p) == old, 'external_change')
            try:
                result = self.verify(restored, old, pair[1], exit_check=not reason.startswith('exit_unavailable')
                                     and reason != 'exit_dns')
                if result.get('exit_status') == 'unavailable':
                    result = self.verify(restored, old, pair[1], exit_check=False)
                require(result['verified'], 'rollback_unverified')
            except Exception:
                if self.p['quantum']:
                    self.rearm(restored, old, job)
                raise
            self.recheck_guard(job, old, restored['revision'])
            outcome = 'exit_confirmed' if result['exit_status'] == 'confirmed' else 'path_only'
        self.event(job['trigger'], 'rejected', job['current'], job['new'], error=reason, rollback=outcome)
        self.store.write(self.journal, None)
        if outcome == 'exit_confirmed':
            return restored['revision']

    def recover(self, reason='interrupted', *, console=False):
        require(not self.guard_pending(), 'guard_unconfirmed')
        if not self.store.path(self.journal, False).exists():
            return
        try:
            envelope = self.store.read(self.journal)
            job = envelope.get('payload')
            require(job and envelope.get('digest') == digest(job) and job['id'] == self.key
                    and REV.fullmatch(job['next_rev']) and job['phase'] in
                    ('prepared', 'written', 'applied', 'verified', 'rollback', 'reverted'), 'invalid_journal')
            require(self.row['rev'] == job['rev'] or (
                job['phase'] == 'verified' and self.row['rev'] == job['next_rev']), 'revision_changed')
            if job['trigger'] == 'activate':
                self.p = self.row['draft']
            if job['phase'] != 'verified' and self.row['active']:
                self.p = self.row['active']
            inv = self.inspect()
            if job.get('repair_cycle') and job['repair_cycle'] != self.state.get('repair_cycle'):
                # The worker died before the first possible mutation. Do not
                # restart an intact PQ peer merely because a journal exists.
                require(job['phase'] == 'prepared' and fields(inv, self.p) == job['old']
                        and job.get('prior_budget') == self.budget_digest(), 'invalid_journal')
                self.store.write(self.journal, None)
                return
            restored_revision = None
            if job['trigger'] == 'reassign' and job['phase'] != 'verified':
                # The retired endpoint is not a legal rollback target. After
                # a crash only re-verify the loaded replacement.
                actual = fields(inv, self.p)
                if job['phase'] == 'prepared' and actual == job['old']:
                    self.store.write(self.journal, None)
                    return
                require(actual == job['target'], 'external_change')
                require(reason == 'interrupted' and (job['phase'] == 'applied' or
                        (console and job['phase'] in ('prepared', 'written'))), 'reassign_failed')
                require(self.probes.snapshot(self.p, inv, actual).get('matches'), 'runtime_peer')
            if job['phase'] == 'verified' or job['trigger'] == 'reassign':
                recovery_catalog = self.catalog.load(self.now())
                relays = recovery_catalog['relays']
                require(fields(inv, self.p) == job['target'], 'external_change')
                self.recheck_guard(job, job['target'])
                allowed = selection.baseline_allowed if job['trigger'] == 'baseline' else selection.managed_allowed
                require(tuple(job['new']) == selection.identify(relays, job['target']) and
                        allowed(relays, job['target'], self.p), 'commit_forbidden')
                binding = ownership.binding(self.row, self.p, job, relays)
                if job['trigger'] == 'reassign':
                    require(job.get('rollback_policy') == 'hold' and job.get('relay_binding') == binding,
                            'commit_forbidden')
                    require(self.probes.route(self.p, inv, job['target']), 'entry_route')
                    if self.p['quantum']:
                        quantum.preflight(self.p, inv, self.row.get('guard'))
                require(job.get('relay_binding', binding) == binding, 'commit_forbidden')
                job['relay_binding'] = binding
                report = self.audit(self.p, inv)
                require(job.get('fingerprint') and job['fingerprint'] in (
                    report['fingerprint'], report.get('legacy_fingerprint')), 'routing_changed')
                if self.p['quantum'] and not self.probes.snapshot(self.p, inv, job['target']).get('quantum'):
                    # The verified journal survives a reboot, session keys do not.
                    self.guard(inv, job['fingerprint'], expected=job['target'], recovering=True)
                    quantum.preflight(self.p, inv, self.row.get('guard'))
                    require(self.probes.route(self.p, inv, job['target']), 'entry_route')
                    self.apply(inv, job['target'], job['target'], job)
                    inv = self.inspect()
                    require(fields(inv, self.p) == job['target'], 'external_change')
                try:
                    self.check_mtu(inv, job)
                    check = self.verify(inv, job['target'], job['new'][1])
                    require(check['verified'], 'commit_unverified')
                    if job['trigger'] == 'reassign':
                        self.confirm_reassignment(check, job['new'])
                        job['metrics'] = {k: check.get(k) for k in ('ms', 'loss', 'jitter', 'sent', 'received')}
                except Exception:
                    if self.p['quantum'] and job['trigger'] != 'reassign':
                        self.rearm(inv, job['target'], job)
                    raise
                self.recheck_guard(job, job['target'], inv['revision'])
                require(self.catalog.load(self.now())['version'] == recovery_catalog['version'], 'catalog_changed')
                if job['phase'] != 'verified':
                    self.stage(job, 'verified')
                self.complete(job)
            else:
                restored_revision = self.rollback(job, inv, reason)
            self.state.pop('critical', None)
            self.persist()
            return restored_revision
        except Exception as exc:
            self.critical(error_code(exc))
            raise

    def transact(self, trigger, inv, cat, current, pair, target, fingerprint):
        fresh = self.inspect()
        require(fresh['revision'] == inv['revision'], 'revision_conflict')
        self.guard(fresh, fingerprint)
        require(cat['version'] == self.catalog.load(self.now())['version'], 'catalog_changed')
        old = fields(inv, self.p)
        require(self.probes.route(self.p, fresh, target), 'entry_route')
        origin = self.origin(old)
        before = self.probes.snapshot(origin, fresh, old)
        pending = self.state.get('quantum_pending')
        if trigger == 'reassign':
            require(self.runtime_owner(fresh, old, before), 'runtime_peer')
        elif trigger not in ('repair', 'replace', 'rekey', 'rescue') and not (trigger == 'activate' and self.replacing_quantum()):
            require(before['matches'], 'runtime_peer')
        require(trigger in ('release', 'activate', 'repair', 'baseline', 'rekey') or target != old, 'unchanged')
        if not self.row['active'] and not pending:
            self.state['baseline'] = old
        self.persist()
        job = dict(trigger=trigger, id=self.key, rev=self.row['rev'], next_rev=secrets.token_hex(16),
                   old=old, target=target, current=current, new=pair, catalog=cat['version'],
                   protect=bool(trigger == 'activate' and self.p['quantum'] and (not origin['quantum'] or pending)),
                   disable=bool(trigger == 'activate' and not self.p['quantum'] and (origin['quantum'] or pending)),
                   fingerprint=fingerprint, time=self.now(), day=health.day(self.now(), inv['timezone']))
        binding, current_mtu = quantum.mtu_binding(self.p, fresh, self.state.get('mtu'))
        if trigger in ('repair', 'replace', 'rescue', 'reassign'):
            require(self.repair_cycle, 'invalid_journal')
            job.update(repair_cycle=self.repair_cycle, prior_budget=self.budget_digest())
        if binding:
            job.update(mtu=binding, before_mtu=current_mtu)
        if trigger == 'reassign':
            job['rollback_policy'] = 'hold'
            job['relay_binding'] = ownership.binding(self.row, self.p, job, cat['relays'])
        self.stage(job, 'prepared')
        try:
            if old != target or trigger == 'repair' or self.p['quantum'] or binding:
                self.apply(inv, old, target, job)
            self.stage(job, 'applied')
            inv = self.inspect()
            require(fields(inv, self.p) == target, 'external_change')
            # WireGuard can retain a live session when only its endpoint changes.
            since = job['time'] if target['pubkey'] != old['pubkey'] else None
            check = self.verify(inv, target, pair[1], before, since)
            if not check['verified']:
                if check['status'] == 'failed' and check['reason'] in ('tunnel_unresponsive', 'exit_mismatch'):
                    if trigger != 'repair':
                        self.state['blocked']['|'.join(pair)] = self.now() + 60 * self.p['ban_minutes']
                    raise TargetFailure(check['reason'])
                raise ValueError(check['reason'])
            if trigger == 'reassign':
                self.confirm_reassignment(check, pair)
            latest = self.inspect()
            self.check_mtu(latest, job)
            require(fields(latest, self.p) == target, 'external_change')
            require(latest['revision'] == inv['revision'], 'revision_conflict')
            audit = self.audit(self.p, latest)
            require(audit['fingerprint'] == fingerprint, 'routing_changed')
            if trigger == 'activate' and self.row.get('guard') and audit.get('protection_id'):
                job['protection'] = audit['protection_id']
            self.recheck_guard(job, target, latest['revision'])
            require(cat['version'] == self.catalog.load(self.now())['version'], 'catalog_changed')
            job['metrics'] = {k: check.get(k) for k in ('ms', 'loss', 'jitter', 'sent', 'received')}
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

    def context(self):
        return {k: self.p[k] for k in ('wan', 'outer', 'ipv6', 'targets', 'quantum', 'multihop')}

    def rank(self, relays, current, planned, **retry):
        return selection.rank(relays, self.p, current, self.now(), history=self.state['success'],
                              blocked=self.state['blocked'], entries=self.live.get('entries', {}),
                              samples=self.state['success'], rng=self.rng, planned=planned, **retry)

    def measure(self, inv, relays, current, planned, *, exclude=()):
        choices = selection.candidates(relays, self.p, current, planned,
                                       blocked=self.state['blocked'], now=self.now(), exclude=exclude)
        samples = self.probes.measure(self.p, inv, choices, self.now())
        entries = self.live.setdefault('entries', {})
        entries.update({name: row | self.context() for name, row in samples.items()})
        self.live['entries'] = {k: v for k, v in entries.items() if 0 <= self.now() - v['time'] <= 86400}
        self.runtime()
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
            self.measure(inv, relays, current, True)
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

    def runtime_owner(self, inv, values, runtime=None):
        if (runtime or self.probes.snapshot(self.p, inv, values)).get('matches'):
            return True
        return self.p['quantum'] and self.inert_marker(inv, values)

    def inert_marker(self, inv, values):
        marker = self.probes.snapshot(dict(self.p, quantum=False), inv, values)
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

    def rotate(self, trigger, args):
        inv = self.inspect()
        cat = self.catalog.load(self.now())
        relays = cat['relays']
        old = fields(inv, self.p)
        issue = self.relay_issue(relays, old)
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
        avoid_entries, avoid_exits = set(), set()
        attempted = []
        prefer_exit = False
        if trigger == 'replace':
            attempted.append(current)
            if self.p['no_swap']:
                tried.add(current[::-1])
            prefer_exit = args.get('failed') == 'exit_mismatch'
            if prefer_exit:
                avoid_exits.add(current[1])
            else:
                avoid_entries.add(current[0])

        self.measure(inv, relays, current, planned, exclude=tried)
        self.progress(45)

        def shortlist():
            return self.rank(relays, current, planned, exclude=tried,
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
                tried.add(pair)
                if self.p['no_swap']:
                    tried.add(pair[::-1])
                attempted.append(pair)
                prefer_exit = str(exc) == 'exit_mismatch'
                if prefer_exit or avoid_exits:
                    avoid_exits.update(k for _, k in attempted)
                if not prefer_exit or avoid_entries:
                    avoid_entries.update(h for h, _ in attempted)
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

        if repair and relays:
            issue = self.relay_issue(relays, values)
            if issue:
                self.watch(dict(status='manual', reason=issue, next_check=self.now() + 60 * self.p['interval']))
                return self.result(dict(status='unverifiable', reason=issue, verified=False,
                                        exit_status='unchecked', time=self.now()))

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

        if inv['issues']:
            check = self.result(dict(status='unverifiable', reason=inv['issues'][0], time=self.now(),
                                     verified=False, exit_status='unchecked'))
        else:
            check = probe()
        if not repair:
            return check
        prev = self.live.get('watchdog', {}) | self.state.get('backoff', {})
        prev['changed'] = max(prev.get('changed', 0), self.state.get('changed', 0))
        status = health.decide(self.p, prev, check, self.now())
        # A short monitoring interval must not launch a new selection every
        # minute when no target is eligible. Keep the next probe independent.
        delay = prev.get('retry_after', 0) - self.now()
        if status['repair'] and 0 < delay <= max(300, self.p['interval'] * 60):
            status.update(status='manual', repair=False, reason=prev['reason'])
        else:
            status.pop('retry_after', None)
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
        require(not self.store.path(self.journal, False).exists(), 'recovery_required')
        with self.store.lock('config', wait=True):
            change = GuardChange(self)
            if args is None:
                job = change.read()
                return change.reconcile(job['new'] or job['old'], automatic=True)
            require(args.get('enabled') is True, 'guard_unconfirmed')
            return change.reconcile(args.get('plan'))

    def run(self, action, args):
        require(not self.store.path(self.journal, False).exists(), 'recovery_required')
        require(self.row['rev'] == args.get('rev'), 'revision_changed')
        if self.guard_pending():
            if action == 'guard':
                return self.reconcile_guard(args)
            require(action == 'audit', 'guard_unconfirmed')
            inv = self.native('check', profile=self.row['draft'])
            report = self.public_audit(self.audit(self.row['draft'], inv))
            return dict(report, verified=False, guard_loaded=False, guard_error='guard_unconfirmed')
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
                    self.state['protection'] = ''
                self.state['records'].append(record)
                self.persist()
                report = self.audit_now(inv)
            return self.public_audit(report)
        if action == 'measure':
            inv = self.inspect()
            relays = self.catalog.load(self.now())['relays']
            return self.measure(inv, relays, selection.identify(relays, fields(inv, self.p)),
                                self.preview_rotation())
        if action == 'clear':
            self.state['protection'] = ''
            for key in ('success', 'records', 'history'):
                self.state[key] = []
            self.persist()
            self.live = {'watchdog': self.live.get('watchdog', {})}
            self.runtime()
            return {}
        if action == 'remove':
            require(not self.row['active'] and not self.state.get('managed'), 'release_first')
            with self.store.lock('config', wait=True):
                self.native('remove', id=self.key, rev=self.row['rev'])
            for volatile in (False, True):
                self.store.write(self.key, None, volatile)
            self.store.write('alert-' + self.key, None, True)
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
                interval = 60 * self.p['interval']
                status = dict(self.live.get('watchdog', {}), repair=False, status='manual',
                              reason=error_code(exc), next_check=self.now() + interval)
                status.update(self.state.get('backoff', {}))
                if status['reason'] in ('blocked', 'no_entry', 'no_exit', 'distinct_relays',
                                       'different_countries', 'different_providers'):
                    status['retry_after'] = self.now() + max(300, interval)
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

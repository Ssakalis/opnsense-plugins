"""One Engine per locked profile. All time, network and configuration IO is injected."""
import hashlib
import ipaddress
import json
import secrets
import syslog
import time

import health
import profiles
import quantum
import routing
import selection
from storage import error_code, identifier, require, REV


def fields(inv, profile):
    peers = [r for r in inv['clients'] if r['uuid'] == profile['peer']]
    require(len(peers) == 1, 'peer_missing')
    return {k: peers[0][k] for k in ('serveraddress', 'serverport', 'pubkey')}


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def prune(rows, now, days, count):
    return [r for r in rows if now - r['time'] <= days * 86400][-count:]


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
        self.p = row['active'] or row['draft']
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

    def audit_now(self, inv):
        report = self.audit(self.p, inv)
        report['verified'] = routing.verified(self.state['records'], report)
        self.live['audit'] = report
        self.runtime()
        return report

    def guard(self, inv, fingerprint=None, expected=None, *, recovering=False):
        # Only recovery of a validated journal may retry its own failed guard.
        require(not self.state.get('critical') or recovering, 'manual_required')
        require(not inv['issues'], next(iter(inv['issues']), 'binding'))
        report = self.audit_now(inv)
        pinned = self.row.get('guard')
        if pinned and (pinned.get('managed') or self.p['ipv6'] == 'ipv4_only'):
            require(report.get('guard_plan') == pinned and report['sources'] == [pinned['sources'][0] + '/32']
                    and routing.guard_loaded(self.key, pinned, inv), 'guard_scope')
        require(not routing.blocked(self.state['records'], report), 'routing_conflict')
        require(report['probe_safe'], 'probe_path')
        require(report['verified'], 'manual_review_required')
        require(not fingerprint or fingerprint == report['fingerprint'], 'routing_changed')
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

    def install_peer(self, inv, expected, target, job, *, block=False):
        """One short serialized model/template section. Never hold it during probes."""
        with self.store.lock('publication', shared=True, wait=True), self.store.lock('config', wait=True):
            if not block and job['phase'] == 'prepared':
                require(self.catalog.load(self.now())['version'] == job['catalog'], 'catalog_changed')
            require(profiles.get_rows(self.native)[self.key]['rev'] == self.row['rev'], 'revision_changed')
            revision = inv['revision']
            if expected != target:
                revision = self.native('write', profile=self.p, revision=revision,
                                       expected=expected, next=target)['revision']
                self.stage(job, 'reverted' if job['phase'] == 'rollback' else 'written')
            self.native('repair' if block or job['trigger'] == 'repair' else 'apply',
                        profile=self.p, revision=revision, expected=target)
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
            if trigger in ('baseline', 'release'):
                self.state['released'] = True
                for field in ('managed', 'baseline', 'good', 'previous'):
                    self.state.pop(field, None)
            else:
                self.state.update(managed=target, released=False)
                good = self.state.get('good')
                if good and good != target:
                    self.state['previous'] = good
                self.state['good'] = target
                self.state['changed'] = self.now()
                if job['target'] != job['old']:
                    self.state['last_success'] = job['time']
                    self.state['success'].append(dict(entry=job['new'][0], exit=job['new'][1],
                                                      time=job['time'], **job['metrics'], **self.context()))
                    self.state['day'] = job['day']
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
                self.rearm(inv, actual, job)
                outcome = 'quantum_required'
            else:
                outcome = 'unchanged'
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
            outcome = 'exit_confirmed' if result['exit_status'] == 'confirmed' else 'path_only'
        self.event(job['trigger'], 'rejected', job['current'], job['new'], error=reason, rollback=outcome)
        self.store.write(self.journal, None)

    def recover(self, reason='interrupted'):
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
            if job['phase'] == 'verified':
                relays = self.catalog.load(self.now())['relays']
                require(fields(inv, self.p) == job['target'], 'external_change')
                allowed = selection.baseline_allowed if job['trigger'] == 'baseline' else selection.managed_allowed
                require(tuple(job['new']) == selection.identify(relays, job['target']) and
                        allowed(relays, job['target'], self.p), 'commit_forbidden')
                require(self.audit(self.p, inv)['fingerprint'] == job['fingerprint'], 'routing_changed')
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
                    require(self.verify(inv, job['target'], job['new'][1])['verified'], 'commit_unverified')
                except Exception:
                    if self.p['quantum']:
                        self.rearm(inv, job['target'], job)
                    raise
                self.complete(job)
            else:
                self.rollback(job, inv, reason)
            self.state.pop('critical', None)
            self.persist()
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
        if trigger not in ('repair', 'replace', 'rekey') and not (trigger == 'activate' and self.replacing_quantum()):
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
        if binding:
            job.update(mtu=binding, before_mtu=current_mtu)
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
                if check['status'] == 'failed' and trigger != 'repair':
                    self.state['blocked']['|'.join(pair)] = self.now() + 60 * self.p['ban_minutes']
                raise ValueError(check['reason'])
            latest = self.inspect()
            self.check_mtu(latest, job)
            require(fields(latest, self.p) == target, 'external_change')
            require(latest['revision'] == inv['revision'], 'revision_conflict')
            require(self.audit(self.p, latest)['fingerprint'] == fingerprint, 'routing_changed')
            require(cat['version'] == self.catalog.load(self.now())['version'], 'catalog_changed')
            job['metrics'] = {k: check.get(k) for k in ('ms', 'loss', 'jitter')}
            self.stage(job, 'verified')
        except Exception as exc:
            policy = self.p
            try:
                self.recover(error_code(exc))
            finally:
                self.p = policy
            raise
        self.complete(job)
        return check

    def context(self):
        return {k: self.p[k] for k in ('wan', 'outer', 'ipv6', 'targets', 'quantum')}

    def rank(self, relays, current, planned):
        return selection.rank(relays, self.p, current, self.now(), history=self.state['success'],
                              blocked=self.state['blocked'], entries=self.live.get('entries', {}),
                              samples=self.state['success'], rng=self.rng, planned=planned)

    def measure(self, inv, relays, current, planned):
        choices = selection.candidates(relays, self.p, current, planned)
        samples = self.probes.measure(self.p, inv, choices, self.now())
        entries = self.live.setdefault('entries', {})
        entries.update({name: row | self.context() for name, row in samples.items()})
        self.live['entries'] = {k: v for k, v in entries.items() if self.now() - v['time'] <= 86400}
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

    def rotate(self, trigger, args):
        inv = self.inspect()
        cat = self.catalog.load(self.now())
        relays = cat['relays']
        old = fields(inv, self.p)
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
        fingerprint = self.guard(inv)
        # The inert peer can have a different address family or no route at all.
        # An explicit replacement still validates its target in transact().
        replacing = trigger == 'activate' and self.replacing_quantum()
        if not replacing:
            require(self.probes.route(self.origin(old), inv, old), 'entry_route')
        if trigger not in ('repair', 'replace', 'release', 'rekey') and not replacing:
            # Reject an unproven source/route before touching a working peer.
            previous = self.origin(old)
            check = self.result(self.probes.check(previous, inv, old, current[1], verify_exit=False))
            repairable = (trigger == 'restore' and check['reason'] == 'tunnel_unresponsive'
                          and check['status'] == 'failed')
            require(check['verified'] or repairable, 'preflight_failed')
        self.progress(20)
        if trigger in ('baseline', 'restore', 'manual', 'release', 'repair', 'rekey'):
            if trigger == 'manual':
                entry = args.get('entry')
                if self.p['multihop']:
                    pair = (entry, args.get('exit'))
                else:
                    pair = (entry, entry)
                target = selection.mapping(relays, pair, self.p)
            else:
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
        self.measure(inv, relays, current, planned)
        self.progress(45)
        ranked = self.rank(relays, current, planned)
        ranked = [r for r in ranked if (r['entry'], r['exit']) != current or trigger == 'activate']
        require(ranked, 'blocked')
        for index in range(min(len(ranked), self.p['attempts'])):
            item = selection.choose(ranked, self.rng)
            ranked.remove(item)
            pair = item['entry'], item['exit']
            target = selection.mapping(relays, pair, self.p)
            self.progress(50 + index * 15)
            try:
                return self.transact(trigger, inv, cat, current, pair, target, fingerprint)
            except ValueError as exc:
                # A verification service outage or a write/ownership conflict ends this run.
                if (self.state.get('critical') or self.state.get('quantum_pending')
                        or (replacing and not self.p['quantum']) or str(exc) not in
                        ('tunnel_unresponsive', 'exit_mismatch', 'interface_down', 'runtime_peer')):
                    raise
                if index + 1 >= self.p['attempts'] or not ranked:
                    raise
                inv = self.inspect()
                require(fields(inv, self.p) == old, 'external_change')

    def observe(self, repair=False):
        inv = self.native('check', profile=self.p)
        values = fields(inv, self.p)
        try:
            relays = self.catalog.load(self.now(), allow_stale=True)['relays']
            current = selection.identify(relays, values)
        except ValueError:
            require(self.state.get('managed') == values, 'unknown_peer')
            current = ('', '')
        if inv['issues']:
            check = self.result(dict(status='unverifiable', reason=inv['issues'][0], time=self.now(),
                                     verified=False, exit_status='unchecked'))
        else:
            check = self.verify(inv, values, current[1], exit_check=not repair)
        if not repair:
            return check
        prev = self.live.get('watchdog', {}) | self.state.get('backoff', {})
        prev['changed'] = max(prev.get('changed', 0), self.state.get('changed', 0))
        status = health.decide(self.p, prev, check, self.now())
        self.watch(status)
        if not status['repair']:
            return check
        try:
            self.guard(inv)
            self.catalog.load(self.now())
        except Exception as exc:
            self.watch(dict(status, repair=False, status='manual', reason=error_code(exc)))
            raise
        confirmed = self.verify(inv, values, current[1], exit_check=False)
        if confirmed['status'] != 'failed':
            self.watch(health.decide(self.p, status, confirmed, self.now()))
            return confirmed
        status = health.attempted(self.p, status, self.now())
        self.state['backoff'] = {k: status[k] for k in ('repairs', 'resume', 'streak')}
        self.persist()
        self.watch(status)
        try:
            try:
                check = self.rotate('repair', {})
            except ValueError as exc:
                if str(exc) not in ('tunnel_unresponsive', 'interface_down', 'exit_mismatch', 'runtime_peer', 'restore_forbidden'):
                    raise
                check = self.rotate('replace', {})
            self.watch(health.decide(self.p, dict(status, changed=self.now()), check, self.now()))
            return check
        except Exception as exc:
            self.watch(dict(status, status='cooldown', reason=error_code(exc)))
            raise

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

            def save(binding, restore=False):
                rev = secrets.token_hex(16)
                self.native('guard', id=self.key, rev=self.row['rev'], next_rev=rev,
                            guard=binding, routing_hash=inv['routing_hash'], revision=inv.get('revision'), restore=restore)
                self.row.update(rev=rev, guard=binding)

            for key in ('audit', 'plan', 'preview'):
                self.live.pop(key, None)
            self.runtime()
            if plan != previous:
                save(plan)
            try:
                self.native('reload_guard')
                if plan and plan.get('managed'):
                    inv = self.native('check', profile=self.row['draft'])
                require(routing.guard_loaded(self.key, plan, inv), 'guard_reload')
            except Exception:
                # Preserve the protected intent on disk if removal could not be confirmed.
                if not enabled:
                    save(previous, restore=True)
                raise ValueError('guard_reload') from None
        return {'enabled': enabled}

    def run(self, action, args):
        require(not self.store.path(self.journal, False).exists(), 'recovery_required')
        require(self.row['rev'] == args.get('rev'), 'revision_changed')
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
                self.state['records'].append(record)
                self.persist()
                report = self.audit_now(inv)
            return report
        if action == 'measure':
            inv = self.inspect()
            relays = self.catalog.load(self.now())['relays']
            return self.measure(inv, relays, selection.identify(relays, fields(inv, self.p)),
                                self.preview_rotation())
        if action == 'clear':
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
        require(not self.row['paused'] or action in ('activate', 'release', 'baseline'), 'paused')
        if action == 'manual':
            require(self.row['active'] == self.row['draft'], 'draft_pending')
            require(self.p['multihop'] or 'exit' not in args, 'single_server_required')
        if action == 'watchdog':
            try:
                return self.observe(repair=True)
            except Exception as exc:
                self.watch(dict(self.live.get('watchdog', {}), repair=False, status='manual',
                                reason=error_code(exc), next_check=self.now() + 60 * self.p['interval']))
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
            inv = self.native('inventory')
            require(health.due(self.p, self.scheduled_day(), self.now(), inv['timezone']), 'already_ran')
            self.state['day'] = health.day(self.now(), inv['timezone'])
        self.persist()
        try:
            return self.rotate(action, args)
        except Exception as exc:
            self.state['error'] = error_code(exc)
            self.event(action, 'stopped', error=error_code(exc))
            if action != 'scheduled':
                self.alert(self.key, error_code(exc))
            raise

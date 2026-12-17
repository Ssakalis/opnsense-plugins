"""Fixed configd entry points, synchronous read API and bounded worker jobs."""
import hashlib
import ipaddress
import json
import os
import pwd
import re
import secrets
import signal
import stat
import subprocess
import sys
import time
import uuid
from pathlib import Path

import catalog
import companion
import dashboard
from guardops import GuardChange
import health
import notifications
import profiles
import quantum
import routing
import selection
from engine import Engine, fields, manual_target, notify
from probes import Probes
from storage import Deadline, Store, native, identifier, error_code, require, REV

PUBLIC = {'activate', 'pause', 'resume', 'remove', 'release', 'baseline', 'clear', 'record', 'notifytest', 'guard',
          'rotate', 'manual', 'reassign', 'restore', 'check', 'measure', 'refresh', 'audit', 'preview'}
TIMEOUT = 540
DEFERRED = {'slot_expired', 'catalog_waiting'}


def pick(row, keys):
    return {k: row[k] for k in keys.split() if k in row}


def public_inventory(inv, relays=()):
    result = pick(inv, 'timezone version supported enabled ha skip_rules nat_mode gateway_groups gateway_switching')
    for section, keys in {
        'servers': 'uuid name instance interface enabled disableroutes peers carp present current tunneladdress gateway',
        'clients': 'uuid name enabled keepalive',
        'aliases': 'uuid name type enabled',
        'interfaces': 'id device name enabled addresses up',
        'gateways': 'uuid name interface family gateway enabled monitor monitor_disabled monitor_noroute default far online',
    }.items():
        result[section] = [pick(row, keys) for row in inv[section]]
    # Match the public relay tuple locally. A browser can compare the digest
    # without receiving an arbitrary WireGuard public key or sending a file.
    for raw, client in zip(inv['clients'], result['clients']):
        client['default4'] = '0.0.0.0/0' in raw.get('tunneladdress', [])
        try:
            entry, exit_host = selection.identify(relays, raw)
            address = ipaddress.ip_address(raw['serveraddress'])
            signature = f"{address}|{int(raw['serverport'])}|{raw['pubkey']}"
            client['mullvad'] = dict(entry=entry, exit=exit_host, outer=address.version,
                                     digest=hashlib.sha256(signature.encode('ascii')).hexdigest())
        except (ValueError, KeyError, TypeError):
            continue
    return result


def launch(job):
    subprocess.Popen([sys.executable, '-B', str(Path(__file__).resolve()), 'worker', job],
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True, close_fds=True)


def expire(*_):
    # Avoid an OSError subclass swallowed by network error handling.
    raise Deadline()


class Service:
    def __init__(self, store, backend=native, cache=None, probes=None, clock=time.time, spawn=launch, **kwargs):
        self.store, self.native = store, backend
        self.cache = cache or catalog.Catalog(store.durable, publish=lambda: store.lock('publication', wait=True))
        self.probes = probes or Probes()
        self.now, self.spawn = lambda: int(clock()), spawn
        self.kwargs = kwargs

    def engine(self, row, progress=lambda n: None):
        return Engine(row, self.store, self.native, self.cache, self.probes, clock=self.now,
                      progress=progress, **self.kwargs)

    def rows(self):
        return profiles.get_rows(self.native)

    def row(self, key):
        row = self.rows().get(identifier(key))
        require(row, 'profile_missing')
        return row

    def refresh_state(self, zone, *, reconcile=False):
        """One persistent lease for all profiles, independent of volatile jobs."""
        now = self.now()
        marker = self.store.read('refresh')
        if marker.get('status') in ('queued', 'running'):
            try:
                pending = self.job(marker['job'])['status'] in ('queued', 'running')
            except ValueError:
                pending = False
            if not pending:
                marker.update(status='failed', error='timeout', finished=now)
                if reconcile:  # scheduler only, under queue lock
                    self.store.write('refresh', marker)
        if marker.get('status') == 'failed':
            zone = zone or self.native('inventory')['timezone']
            today = health.day(now, zone)
            if health.day(marker['finished'], zone) == today:
                count = sum(health.day(t, zone) == today for t in marker['attempts'])
                marker['retry_at'] = health.retry_time(max(1, count), marker['finished'], zone)
        if marker.get('backoff', 0) > now:
            marker['retry_at'] = max(marker.get('retry_at') or 0, marker['backoff'])
        return marker

    def catalog(self, zone=None):
        last = self.refresh_state(zone) or self.store.read('refresh', True)
        try:
            result = self.cache.load(self.now(), allow_stale=True)
            meta = pick(result, 'fetched version rejected')
            meta['error'] = last.get('error', '')
            if not 0 <= self.now() - meta['fetched'] <= catalog.MAX_AGE:
                meta['error'] = 'catalog_stale'
            relays = result['relays']
        except ValueError as exc:
            meta, relays = dict(error=last.get('error') or error_code(exc)), []
        fetched = meta.get('fetched', 0)
        success = fetched if 0 < fetched <= self.now() else last.get('last_success')
        meta.update(refresh_status=last.get('status', 'idle'), refresh_error=last.get('error', ''),
                    retry_at=last.get('retry_at'), last_success=success)
        return meta, relays

    def schedule(self, eng, zone, waiting, retry_at=None):
        now = self.now()
        status = eng.schedule(now, zone)
        if status.get('schedule_status') == 'ready' and waiting:
            status.update(schedule_status='waiting_catalog', retry_at=retry_at)
        if status.get('schedule_status') in ('retry', 'waiting_catalog', 'running'):
            status['next_run'] = status.get('retry_at')
        else:
            last = health.day(now, zone) if status.get('schedule_status') == 'stopped' else eng.scheduled_day()
            status['next_run'] = health.next_run(eng.p, last, now, zone)
        return status

    def index(self):
        inv = self.native('inventory')
        meta, relays = self.catalog(inv['timezone'])
        waiting = meta['refresh_status'] in ('queued', 'running') or not relays or meta['error'] == 'catalog_stale'
        rows = list(self.rows().values())
        for row in rows:
            try:
                eng = self.engine(row)
                p = eng.p
                status = pick(eng.state, 'last_run last_success error critical released blocked guard_status')
                guard_status = GuardChange(eng).status()
                status.update(guard_status)
                row['state'] = status
                status['notifications'] = notifications.status(eng)
                status['quantum_pending'] = bool(eng.state.get('quantum_pending'))
                change = None if status['quantum_pending'] else profiles.settings_change(row)
                for flag in ('settings_only', 'notifications_only', 'settings_with_notifications'):
                    status[flag] = change == flag
                status.update(pick(eng.live, 'last_check confirmed_exit watchdog preview audit'))
                status.update(managed=bool(eng.state.get('managed')), pending=status['quantum_pending'] or row['active'] != row['draft'])
                if self.store.path(eng.journal, False).exists():
                    status['critical'] = status.get('critical') or 'unfinished_transaction'
                if row['paused'] or not p['watchdog']:
                    status['watchdog'] = {'status': 'paused'}
                if (row['active'] and not row['paused'] and not guard_status
                        and not status.get('critical') and not status['quantum_pending']):
                    zone = inv['timezone']
                    status.update(self.schedule(eng, zone, waiting, meta['retry_at']))
                checked = self.native('check', profile=p)
                status['issues'] = list(checked['issues'])
                if status.get('audit') or (row.get('guard') and row['active']):
                    # Never mix stale findings or PF counters with current approvals.
                    current = checked if row['active'] and not status['pending'] else inv
                    report = eng.audit(row['draft'], current)
                    status['audit'] = eng.public_audit(eng.review(report, current, profile=row['draft']))
                    if guard_status:
                        status['audit'].update(guard_loaded=False, verified=False, guard_error='guard_unconfirmed')
                        status['audit'].pop('review_basis', None)
                if row.get('guard'):
                    if row['active'] and not status['pending']:
                        status['guard_loaded'] = status['audit']['guard_loaded']
                    else:
                        status['guard_loaded'] = routing.guard_loaded(row['id'], row['guard'], inv)
                status.update(guard_status)
                values = fields(checked, p)
                if row['active'] and values != eng.state.get('managed'):
                    status['issues'].append('external_change')
                status['runtime'] = self.probes.snapshot(p, checked, values)
                if row['active']:
                    offer = eng.reassignment(meta, relays, values, checked, status)
                    if offer:
                        status.update(reassignment=offer, current_allowed=False)
                        status['issues'].append(offer['reason'])
                        continue
                status['current'] = selection.identify(relays, values)
                status['fields'] = pick(values, 'serveraddress serverport')
                status['current_allowed'] = selection.managed_allowed(relays, values, p)
            except ValueError as exc:
                row.setdefault('state', {}).setdefault('issues', []).append(error_code(exc))
        helper = companion.status(self.store)
        return dict(ok=True, profiles=rows, inventory=public_inventory(inv, relays),
                    notify_available=notifications.available(), quantum_helper=helper,
                    quantum_available=helper in ('verified', 'manual'),
                    quantum_installable=bool(inv.get('supported') and helper == 'missing'
                                             and companion.installable(self.store)),
                    defaults=profiles.DEFAULTS, settings_fields=sorted(profiles.SETTINGS), catalog=meta, now=self.now())

    def save(self, data, apply_settings=False):
        require(isinstance(data, dict) and type(apply_settings) is bool, 'invalid_request')
        key = identifier(data['id']) if data.get('id') else 'new'
        with self.store.lock(key):
            if key != 'new':
                require(not self.store.path('journal-' + key, False).exists(), 'recovery_required')
                require(not self.store.path('guard-' + key, False).exists(), 'guard_unconfirmed')
            with self.store.lock('config', wait=True):
                row, errors = profiles.draft(data, self.rows())
                if errors:
                    return dict(ok=False, error='validation', fields=errors)
                if apply_settings:
                    # The draft API fills omitted fields with defaults. Never
                    # let a partial save silently turn the schedule back on.
                    require(row['draft'].keys() <= data.keys(), 'settings_changed')
                    require(profiles.settings_change(row) == 'settings_only', 'settings_changed')
                    eng = self.engine(row)
                    require(not eng.state.get('quantum_pending'), 'quantum_required')
                    eng.apply_settings()
                    return dict(ok=True, id=row['id'], settings_applied=True)
                self.native('put', **row, next_rev=secrets.token_hex(16))
            live = self.store.read(row['id'], True)
            for name in ('plan', 'preview', 'audit'):
                live.pop(name, None)
            self.store.write(row['id'], live, True)
            return dict(ok=True, id=row['id'])

    def request(self, action, args):
        if args == []:  # PHP encodes an empty associative array as [].
            args = {}
        require(isinstance(args, dict), 'invalid_request')
        if action == 'index':
            return self.index()
        if action == 'dashboard':
            return dashboard.dashboard(self)
        if action == 'save':
            return self.save(args.get('profile'), args.get('apply_settings', False))
        if action == 'catalog':
            row = self.row(args['id']) if args.get('id') else None
            p = row['draft'] if row else profiles.DEFAULTS
            meta, relays = self.catalog()
            summary = selection.summary(relays, p)
            for relay in relays:
                relay.pop('pubkey', None)
            return dict(ok=True, summary=summary, relays=relays, **meta, **(pick(row, 'id rev') if row else {}))
        if action == 'history':
            eng = self.engine(self.row(args.get('id')))
            records = [pick(row, 'time fingerprint manual delta local dns scenario family device result')
                       for row in eng.state['records']]
            return dict(ok=True, id=eng.key, rev=eng.row['rev'], checks=eng.live['checks'],
                        history=eng.state['history'], records=records)
        if action == 'job':
            info = self.job(identifier(args.get('job')))
            return dict(ok=True, **pick(info, 'status progress result error'))
        if action == 'installhelper':
            require(set(args) <= {'confirm', 'verify_only'} and args.get('confirm') is True
                    and args.get('verify_only', True) is True, 'invalid_request')
            return dict(ok=True, job=self.enqueue(action, {'verify_only': 'verify_only' in args}))
        require(action in PUBLIC, 'invalid_action')
        allowed = {'id', 'rev'} | {'manual': {'entry', 'exit'}, 'record': {'record'},
                                   'reassign': {'entry', 'exit', 'catalog', 'confirm'},
                                   'guard': {'enabled', 'plan'}}.get(action, set())
        require(set(args) <= allowed, 'invalid_request')
        if action != 'refresh':
            row = self.row(args.get('id'))
            require(row['rev'] == args.get('rev'), 'revision_changed')
            if action == 'reassign':
                require(args.get('confirm') is True and isinstance(args.get('catalog'), str)
                        and re.fullmatch('[a-f0-9]{64}', args['catalog']), 'invalid_request')
                require(row['active'], 'activation_required')
                manual_target(pick(args, 'entry exit'), row['active'])
        else:
            args = {}
        return dict(ok=True, job=self.enqueue(action, args))

    def job(self, job):
        info = self.store.read('job-' + identifier(job), True)
        require(info, 'job_missing')
        if info['status'] in ('queued', 'running') and self.now() - info['created'] > TIMEOUT + 60:
            info.update(status='error', error='timeout')
        return info

    def enqueue(self, action, args, *, expected_refresh=None):
        slot = 'queue-' + (identifier(args['id']) if 'id' in args else
                           'helper' if action == 'installhelper' else 'catalog')
        signature = hashlib.sha256(json.dumps([action, args], sort_keys=True).encode()).hexdigest()
        with self.store.lock('queue', wait=True):
            prev = self.store.read(slot, True)
            if prev and self.store.path('job-' + identifier(prev['id']), True).exists():
                info = self.job(prev['id'])
                pending = info['status'] in ('queued', 'running')
                if prev['signature'] == signature and (pending or 0 <= self.now() - info['created'] < 4):
                    return prev['id']
                require(not pending, 'busy')
            job = str(uuid.uuid4())
            if action == 'refresh':
                marker = self.store.read('refresh')
                if expected_refresh is not None and marker.get('job', '') != expected_refresh:
                    return marker['job']  # a concurrent manual refresh won the slot
                now = self.now()
                require(marker.get('backoff', 0) <= now, 'catalog_rate_limit')
                attempts = (marker.get('attempts', []) + [now])[-3:]
                self.store.write('refresh', dict(status='queued', job=job, attempts=attempts,
                                                 last_success=marker.get('last_success')))
            self.store.write('job-' + job, dict(created=self.now(), status='queued', progress=0,
                                                action=action, args=args), True)
            self.store.write(slot, dict(id=job, signature=signature), True)
        self.spawn(job)
        return job

    def refresh(self, job):
        def transition(previous, status, **changes):
            with self.store.lock('queue', wait=True):
                marker = self.store.read('refresh')
                require(marker.get('job') == job and marker['status'] == previous, 'job_state')
                self.store.write('refresh', dict(marker, status=status, **changes))

        transition('queued', 'running')
        try:
            data = self.cache.refresh(self.now())
        except Exception as exc:
            backoff = 0
            if error_code(exc) == 'catalog_rate_limit':
                backoff = getattr(self.cache, 'retry_after', lambda: self.now() + 900)()
            transition('running', 'failed', error=error_code(exc), backoff=backoff, finished=self.now())
            raise
        transition('running', 'success', last_success=data['fetched'])
        return pick(data, 'version fetched rejected')

    def run_profile(self, eng, action, args):
        if action in ('summary', 'notifytest'):
            require(not eng.guard_pending(), 'guard_unconfirmed')
            require(eng.row['rev'] == args.get('rev'), 'revision_changed')
            require(not self.store.path(eng.journal, False).exists(), 'recovery_required')
            if action == 'notifytest':
                return notifications.dispatch(eng, 'notify_test')
            zone = self.native('inventory')['timezone']
            if notifications.due(eng, zone):
                notifications.dispatch(eng, 'summary', zone=zone)
            return {}
        failure = ''
        settings = action == 'activate' and not eng.state.get('quantum_pending') and profiles.settings_change(eng.row)
        try:
            if action == 'guard_recover':
                require(eng.row['rev'] == args.get('rev'), 'revision_changed')
                return eng.reconcile_guard(None)
            if action == 'recover':
                eng.recover()
                return {}
            return eng.run(action, args)
        except Exception as exc:
            failure = error_code(exc)
            raise
        finally:
            # Only a completed operation can trigger delivery. No global
            # config or publication lock is held and delivery cannot roll back
            # a verified peer or turn its job into a failure.
            if action not in ('preview', 'measure', 'record', 'audit') and failure not in DEFERRED:
                try:
                    notifications.dispatch(eng, 'notifyapply' if settings else action, error=failure)
                except Exception:
                    notify(eng.key, 'notification_failed')

    def worker(self, job):
        def update(progress):
            info.update(status='running', progress=progress)
            self.store.write(key, info, True)

        # A duplicate worker cannot claim the same request or overwrite the
        # first worker's status. Release the queue before acquiring other locks.
        with self.store.lock('queue', wait=True):
            info = self.job(job)
            require(info['status'] == 'queued', 'job_state')
            key = 'job-' + job
            args, action = info.pop('args'), info.pop('action')
            update(5)
        try:
            if action == 'refresh':
                result = self.refresh(job)
            elif action == 'installhelper':
                with self.store.lock('helper'):
                    require(self.native('inventory').get('supported'), 'quantum_repo')
                    if args.get('verify_only'):
                        companion.recheck(self.store)
                    else:
                        companion.install(self.store)
                    result = {'quantum_available': True}
            else:
                with self.store.lock(identifier(args['id'])):
                    eng = self.engine(self.row(args['id']), update)
                    if action == 'scheduled':
                        args.update(worker=job, deadline=info['created'] + TIMEOUT + 60)
                    result = self.run_profile(eng, action, args)
            if action in ('scheduled', 'watchdog', 'recover'):
                self.store.write('alert-' + args['id'], None, True)
            info.update(status='done', progress=100, result=result)
        except Exception as exc:
            info.update(status='error', error=error_code(exc))
            if action in ('scheduled', 'watchdog', 'recover') and info['error'] not in DEFERRED:
                code = info['error']
                last = self.store.read('alert-' + args['id'], True)
                if last.get('code') != code:
                    if action == 'scheduled':
                        notify(args['id'], code)
                    self.store.write('alert-' + args['id'], {'code': code}, True)
        self.store.write(key, info, True)

    def resume_journal(self, key, revision):
        """Local console only. Continue the same transaction after manual diagnosis."""
        with self.store.lock(identifier(key)):
            eng = self.engine(self.row(key))
            require(eng.row['rev'] == revision, 'revision_changed')
            job = self.store.read(eng.journal).get('payload') or {}
            require(eng.state.get('critical') and job, 'recovery_required')
            if job.get('trigger') == 'reassign':
                require(job.get('phase') in ('prepared', 'written', 'applied', 'verified'), 'recovery_required')
                require(eng.state.get('blocked', {}).get('|'.join(job['new']), 0) <= self.now(), 'blocked')
            eng.recover(console=True)

    def tick(self, boot=False):
        with self.store.lock('scheduler'):
            for path in self.store.run.glob('job-*.json'):
                if self.now() - path.stat().st_mtime > 3600:
                    # File timestamps can disagree with the scheduler clock.
                    # Never reap a fresh lease based on mtime alone.
                    try:
                        created = self.store.read(path.stem, True).get('created')
                    except ValueError:
                        created = None
                    if type(created) is not int or self.now() - created > 3600:
                        path.unlink(missing_ok=True)
            rows = self.rows()
            calendar = self.store.read('calendar')
            if calendar.keys() - rows.keys():
                self.store.write('calendar', {k: v for k, v in calendar.items() if k in rows})
            if not rows:
                return
            zone = self.native('inventory')['timezone']
            active, interrupted = [], []
            for row in rows.values():
                args = pick(row, 'id rev')
                try:
                    with self.store.lock(row['id']):
                        eng = self.engine(row)
                        if eng.guard_pending():
                            if eng.guard_interrupted() and not self.store.path(eng.journal, False).exists():
                                interrupted.append(args)
                            continue
                        # Preserve exact historical records. For active guards,
                        # capture the operational approval under the profile lock
                        # before normal history retention discards that evidence.
                        records = eng.state['records']
                        upgrade = not eng.state.get('review_v2') and any('review_parts' not in r for r in records)
                        migrate = (row['active'] and row.get('guard') and 'protection' not in eng.state
                                   and records and (boot or not 0 < eng.live.get('review_after', 0) - self.now() <= 300))
                        if (upgrade or migrate) and not self.store.path(eng.journal, False).exists():
                            inv = eng.native('check', profile=eng.p)
                            report = eng.audit(eng.p, inv)
                            if upgrade:
                                routing.upgrade_records(records, report)
                                eng.state['review_v2'] = True
                            if migrate:
                                # PF might still be starting at boot. Never bind
                                # stale evidence just because a profile is active.
                                eng.live['review_after'] = self.now() + 300
                                eng.review(report, inv, migrate=True)
                        # Purge expired entries even for paused profiles. Do not write
                        # empty snapshots or unchanged records on every cron tick.
                        stored = self.store.read(row['id'])
                        if stored and stored != eng.state:
                            eng.persist()
                        volatile = self.store.read(row['id'], True)
                        if (volatile or eng.live.get('review_after')) and volatile != eng.live:
                            eng.runtime()
                    if self.store.path(eng.journal, False).exists():
                        if not eng.state.get('critical'):
                            self.enqueue('recover', args)
                        continue
                    if not row['active'] or row['paused'] or eng.state.get('critical') or eng.state.get('quantum_pending'):
                        continue
                    p = row['active']
                    # Bootstrap the volatile session once on boot. In normal
                    # operation a configured watchdog owns confirmation, grace
                    # and the persistent repair budget, including inert markers.
                    if (p['quantum'] and (boot or not p['watchdog'])
                            and not 0 < eng.live.get('rekey_after', 0) - self.now() <= 300):
                        inv = eng.inspect()
                        if not self.probes.snapshot(p, inv, fields(inv, p)).get('quantum'):
                            self.enqueue('rekey', args)
                            continue
                    if boot:
                        continue
                    active.append(eng)
                except ValueError as exc:
                    if str(exc) != 'busy':
                        notify(row['id'], error_code(exc))
            for args in interrupted:
                # The worker must be able to acquire the profile lock immediately.
                try:
                    self.enqueue('guard_recover', args)
                except ValueError as exc:
                    if str(exc) != 'busy':
                        notify(args['id'], error_code(exc))
            if active:
                self.dispatch(active, zone, calendar)

    def dispatch(self, active, zone, calendar):
        # Decide the common refresh before offering *any* scheduled worker.
        # The worker also rechecks the lease (including manual requests).
        now = self.now()
        today = health.day(now, zone)
        with self.store.lock('queue', wait=True):
            marker = self.refresh_state(zone, reconcile=True)
        try:
            self.cache.load(now)
            usable = True
        except ValueError:
            usable = False
        pending = marker.get('status') in ('queued', 'running')
        daily = {'at': min(eng.p['refresh_at'] for eng in active)}
        due = health.due(daily, None, now, zone)
        if usable:
            # An earlier manual fetch leaves the upcoming daily slot intact.
            # A 0.6.4 calendar entry alone never proves freshness.
            success = marker.get('last_success')
            if success and health.day(success, zone) == today and health.due(daily, None, success, zone):
                due = False
            elif not marker and today in calendar.values():
                due = False
        elif any(health.due(eng.p, eng.scheduled_day(), now, zone) for eng in active):
            due = True
        retry = marker.get('retry_at', 0)
        if due and not pending and retry is not None and retry <= now:
            self.enqueue('refresh', {}, expected_refresh=marker.get('job', ''))
            pending = True
        for eng in active:
            p, args = eng.p, pick(eng.row, 'id rev')
            try:
                if self.schedule(eng, zone, pending or not usable).get('schedule_status') == 'ready':
                    self.enqueue('scheduled', dict(args, day=today, zone=zone))
                elif notifications.due(eng, zone):
                    self.enqueue('summary', args)
                elif p['watchdog']:
                    delay = eng.live.get('watchdog', {}).get('next_check', 0) - self.now()
                    if delay <= 0 or delay > p['interval'] * 60:
                        self.enqueue('watchdog', args)
            except ValueError as exc:
                if str(exc) != 'busy':
                    notify(eng.key, error_code(exc))


def read_request(ref):
    require(REV.fullmatch(ref), 'invalid_reference')
    path = Path('/tmp') / ('mvr-' + ref + '.req')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        attrs = os.fstat(stream.fileno())
        require(stat.S_ISREG(attrs.st_mode) and attrs.st_nlink == 1 and not attrs.st_mode & 0o077
                and (attrs.st_uid == 0 or attrs.st_uid == pwd.getpwnam('wwwonly').pw_uid), 'invalid_owner')
        raw = stream.read(65537)
        require(len(raw) <= 65536, 'request_size')
        return json.loads(raw)


def main(argv):
    os.umask(0o077)
    store = Store()
    with store.lock('install', shared=True):
        require(not (store.run / 'maintenance').exists(), 'maintenance')
        service = Service(store)
        signal.signal(signal.SIGALRM, expire)
        signal.alarm(TIMEOUT if argv[0] in ('worker', 'resume-journal') else 42)
        if argv[0] == 'request':
            req = read_request(argv[1])
            return service.request(req['action'], req['payload'])
        if argv[0] == 'worker':
            service.worker(identifier(argv[1]))
        elif argv[0] == 'resume-journal' and len(argv) == 3 and os.geteuid() == 0:
            service.resume_journal(argv[1], argv[2])
        elif argv[0] in ('tick', 'recover'):
            service.tick(boot=argv[0] == 'recover')
        else:
            raise ValueError('invalid_action')
        return {'ok': True}


if __name__ == '__main__':
    try:
        print(json.dumps(main(sys.argv[1:]), allow_nan=False))
    except Exception as exc:
        print(json.dumps(dict(ok=False, error=error_code(exc))))

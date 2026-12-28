"""Fixed configd entry points, synchronous read API and bounded worker jobs."""
from contextlib import contextmanager, nullcontext, suppress
import errno
import fcntl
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
import syslog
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
from storage import Deadline, Store, native, identifier, error_code, require, REV, UUID

PUBLIC = {'activate', 'pause', 'resume', 'remove', 'release', 'baseline', 'clear', 'record', 'notifytest', 'guard',
          'rotate', 'manual', 'reassign', 'restore', 'check', 'measure', 'refresh', 'audit', 'preview'}
TIMEOUT = 540
DEFERRED = {'slot_expired', 'catalog_waiting'}


def pick(row, keys):
    return {k: row[k] for k in keys.split() if k in row}


def queue_request(action, args):
    key = ('catalog' if action == 'refresh' else 'helper' if action == 'installhelper'
           else identifier(args.get('id')))
    return 'queue-' + key, hashlib.sha256(json.dumps([action, args], sort_keys=True).encode()).hexdigest()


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


class LaunchRejected(Exception):
    """Local setup, fork or exec failed before a worker could run."""


def launch(job):
    command = [sys.executable, '-B', str(Path(__file__).resolve()), 'worker', job]
    try:
        subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)
    except OSError as exc:
        # A timeout, interrupted wait or unknown outcome must keep the lease.
        if exc.errno not in (errno.EAGAIN, errno.ENOMEM, errno.EMFILE, errno.ENFILE, errno.EACCES,
                             errno.EPERM, errno.ENOENT, errno.ENOEXEC, errno.ENOTDIR, errno.ETXTBSY,
                             errno.E2BIG, errno.ELOOP, errno.ENAMETOOLONG):
            raise
        raise LaunchRejected from None


def expire(*_):
    # Avoid an OSError subclass swallowed by network error handling.
    raise Deadline()


def schedule_error(profile, exc):
    """Keep local I/O failures visible without starving independent profiles."""
    if isinstance(exc, OSError):
        notify(profile, 'schedule_recheck_failed')
    elif str(exc) != 'busy':
        notify(profile, error_code(exc))


class Service:
    def __init__(self, store, backend=native, cache=None, probes=None, clock=time.time, spawn=launch,
                 monotonic=time.monotonic, **kwargs):
        self.store, self.native = store, backend
        self.cache = cache or catalog.Catalog(store.durable, publish=self.publish_refresh)
        self.refresh_job = None
        self.probes = probes or Probes()
        self.now, self.spawn = lambda: int(clock()), spawn
        self.monotonic = monotonic
        self.kwargs = kwargs

    def engine(self, row, progress=lambda n: None):
        return Engine(row, self.store, self.native, self.cache, self.probes, clock=self.now,
                      progress=progress, job_status=self.job, **self.kwargs)

    def rows(self):
        return profiles.get_rows(self.native)

    def row(self, key):
        row = self.rows().get(identifier(key))
        require(row, 'profile_missing')
        return row

    def refresh_owned(self):
        """Check the worker's kernel lease without creating a file on a GET."""
        try:
            with (self.store.run / 'refresh-owner.lock').open('rb') as fd:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        except FileNotFoundError:
            pass
        return False

    def read_refresh(self, owner=None):
        """Only recognized records can authorize a lease transition."""
        marker = self.store.read('refresh')
        slot = self.store.read('queue-catalog', True)
        if slot or self.store.path('queue-catalog', True).exists():
            require(isinstance(slot.get('id'), str) and UUID.fullmatch(slot['id'])
                    and isinstance(slot.get('signature'), str)
                    and re.fullmatch('[a-f0-9]{64}', slot['signature']), 'corrupt_record')

        def timestamp(value):
            return type(value) is int and 0 <= value < 10**10

        # A first 0.6.7 reconciliation can persist just the waiting period.
        # Clearing its last repair_at also leaves a legitimate empty record.
        status = marker.get('status')
        if 'status' not in marker:
            require(marker.keys() <= {'backoff', 'repair_at'}, 'corrupt_record')
        else:
            require(status in ('queued', 'running', 'success', 'failed'), 'corrupt_record')
            require(marker.keys() <= {'status', 'job', 'finished', 'last_success', 'attempts', 'failures',
                                      'error', 'backoff', 'repair_at'}, 'corrupt_record')
        if 'error' in marker:
            require(isinstance(marker['error'], str) and re.fullmatch('[a-z][a-z0-9_]{0,63}', marker['error']),
                    'corrupt_record')
        if status in ('queued', 'running') or 'job' in marker:
            require(isinstance(marker.get('job'), str) and UUID.fullmatch(marker['job']), 'corrupt_record')
        if status == 'failed' or 'finished' in marker:
            require(timestamp(marker.get('finished')), 'corrupt_record')
        if status == 'success' or marker.get('last_success') is not None:
            require(timestamp(marker.get('last_success')), 'corrupt_record')
        for field in ('backoff', 'repair_at'):
            if field in marker:
                require(timestamp(marker[field]), 'corrupt_record')
        for field in ('attempts', 'failures'):
            times = marker.get(field, [])
            require(isinstance(times, list) and all(map(timestamp, times)), 'corrupt_record')
        if owner:
            require(owner == marker.get('job') == slot.get('id'), 'job_state')
        return marker

    def pending_limit(self, job):
        """A lost completion can outlive the volatile queue job, but not its durable lease."""
        if not job:
            return 0
        key = 'retry-' + identifier(job)
        pending = self.store.read(key, True)
        if not pending and not self.store.path(key, True).exists():
            return 0
        until = catalog.valid_backoff(pending.get('backoff'), self.now())
        require(pending.keys() == {'job', 'backoff'} and pending['job'] == job and until, 'corrupt_record')
        return until

    def completion_limit(self, job):
        # Only for recording a failed request, never for permitting a download.
        # An unreadable runtime receipt must not defeat the durable write or
        # be overwritten with a potentially shorter deadline.
        try:
            return self.pending_limit(job)
        except OSError:
            with suppress(OSError):
                return self.pending_limit(job)
            return None

    def remember_limit(self, job, until, previous):
        # The worker may record a receipt for its own job even when it cannot
        # read the shared lease. Only the matching durable lease can adopt it.
        with suppress(OSError):
            if previous is not None and until > max(self.now(), previous):
                self.store.write('retry-' + job, dict(job=job, backoff=until), True)

    def forget_limit(self, job, until):
        # Under queue lock, after durable handoff or expiry. A failed unlink
        # is harmless: the next reconciliation will see the same lower bound.
        with suppress(OSError):
            if until and self.pending_limit(job) == until:
                self.store.write('retry-' + job, None, True)

    @contextmanager
    def publish_refresh(self):
        # A stale HTTP response cannot commit either a catalogue or a 429
        # deadline. Never hold the queue or publication locks across the HTTP call.
        with self.store.lock('publication', wait=True), self.store.lock('queue', wait=True):
            marker = self.read_refresh(self.refresh_job)
            require(self.refresh_job and marker['status'] == 'running', 'job_state')
            yield max(catalog.valid_backoff(marker.get('backoff'), self.now()), self.pending_limit(self.refresh_job))

    def before_download(self):
        # A queued worker can wait for the catalogue lock. Check the owner
        # and all lower bounds again, then release both locks before HTTP.
        with self.publish_refresh() as backoff:
            now = self.now()
            retry = self.cache.retry_after(now)
            require(retry is not None, 'catalog_retry_invalid')
            until = max(retry, backoff)
            if until > now:
                raise catalog.RateLimit(until)

    def download_catalog(self, now, repair):
        options = {'repair': True} if repair else {}
        cache = self.cache
        if not isinstance(cache, catalog.Catalog):
            return cache.refresh(now, **options)
        # A standalone cache can also be supplied to a worker. Bind its
        # transport to this lease only for the lifetime of the request.
        original = cache.clock, cache.before_download, cache.publish
        cache.clock, cache.before_download = self.now, self.before_download
        if cache.publish is nullcontext or getattr(cache.publish, '__func__', None) is Service.publish_refresh:
            cache.publish = self.publish_refresh
        try:
            return cache.refresh(now, **options)
        finally:
            cache.clock, cache.before_download, cache.publish = original

    def write_refresh(self, marker):
        """Under the queue lock, report a storage incident once until a successful write."""
        warning = self.store.run / 'refresh-write-failed'
        try:
            self.store.write('refresh', marker)
        except OSError:
            try:
                warning.touch(exist_ok=False)
            except FileExistsError:
                return False
            except OSError:
                pass
            notify('catalog', 'refresh_write_failed')
            return False
        with suppress(OSError):
            warning.unlink(missing_ok=True)
        return True

    def refresh_state(self, zone, *, reconcile=False, failed_start=None):
        """One persistent lease for all profiles, independent of volatile jobs."""
        now = self.now()
        marker = self.read_refresh()
        if failed_start and (marker.get('job') != failed_start or marker.get('status') != 'queued'):
            return marker
        # 0.6.5 counted starts, including successes. Keep only the bounded
        # suffix after its recorded success. The pending start isn't a failure.
        if 'attempts' in marker:
            starts = marker.pop('attempts')[-3:]
            if marker.get('status') in ('queued', 'running'):
                starts = starts[:-1]
            marker['failures'] = ([] if marker.get('status') == 'success' else
                                  [t for t in starts if t > (marker.get('last_success') or 0)])
        # A crash can land after writing Retry-After but before the transition.
        # Keep the last known deadline separate from a temporary repair delay.
        deadline = getattr(self.cache, 'retry_after', lambda now: 0)(now)
        previous = catalog.valid_backoff(marker.get('backoff'), now)
        if 'backoff' in marker:
            marker['backoff'] = previous
        buffered = self.pending_limit(marker.get('job'))
        backoff = max(previous, deadline or 0, buffered)
        update = backoff > now and backoff != previous
        if update:
            marker['backoff'] = backoff
        if deadline is None:
            when = marker.get('repair_at')
            if type(when) is not int or not 0 < when <= now + catalog.RETRY_RECOVERY:
                marker['repair_at'] = now + catalog.RETRY_RECOVERY
                update = True
        elif 'repair_at' in marker:
            marker.pop('repair_at')
            update = True
        if marker.get('status') in ('queued', 'running'):
            failure = 'worker_start_failed' if failed_start else 'timeout'
            if marker['status'] == 'running':
                pending = self.refresh_owned()
            else:
                try:
                    info = self.job(marker['job'])
                    pending = info['status'] in ('queued', 'running')
                    if info.get('refresh') and info.get('error') == 'worker_start_failed':
                        failure = 'worker_start_failed'
                except ValueError as exc:
                    if str(exc) != 'job_missing':
                        raise
                    pending = False
            if not pending:
                marker.update(status='failed', error=failure, finished=now,
                              failures=(marker.get('failures', []) + [now])[-3:])
                update = True
        if update and reconcile and not self.write_refresh(marker):
            # Preserve the effective limit for this pass. A timeout or
            # repair inferred here is not a committed lease transition.
            marker['unsaved'] = True
        elif reconcile and buffered:
            self.forget_limit(marker['job'], buffered)
        if deadline is None:
            backoff = max(backoff, marker['repair_at'])
            marker['error'] = 'catalog_retry_invalid'
            marker['backoff'] = backoff
        if (marker.get('status') == 'failed' or backoff > now) and (zone or not reconcile):
            zone = zone or self.native('list')['timezone']
            today = health.day(now, zone)
            if marker.get('status') == 'failed' and health.day(marker['finished'], zone) == today:
                count = sum(health.day(t, zone) == today for t in marker.get('failures', []))
                marker['retry_at'] = health.retry_time(max(1, count), marker['finished'], zone)
                if marker['retry_at'] is None:
                    marker['exhausted'] = True
            # A limit can span a whole subsequent local date, including days
            # with 23 or 25 hours. A valid cache can still serve the rotation.
            if backoff > now and health.day(backoff, zone) != today:
                marker.update(exhausted=True, retry_at=None)
                marker.setdefault('error', 'catalog_rate_limit')
        if backoff > now and not marker.get('exhausted'):
            marker['retry_at'] = max(marker.get('retry_at') or 0, backoff)
        return marker

    def catalog(self, zone=None):
        try:
            last = self.refresh_state(zone) or self.store.read('refresh', True)
        except (ValueError, OSError) as exc:
            if isinstance(exc, ValueError) and str(exc) != 'corrupt_record':
                raise
            # Display only. Independent sources may still carry a valid lower bound.
            now = self.now()
            deadline = getattr(self.cache, 'retry_after', lambda now: 0)(now) or 0
            with suppress(ValueError, OSError):
                marker = self.store.read('refresh')
                deadline = max(deadline, catalog.valid_backoff(marker.get('backoff'), now))
                deadline = max(deadline, self.pending_limit(marker.get('job')))
            last = dict(status='failed', error=error_code(exc), backoff=deadline)
        try:
            result = self.cache.load(self.now(), allow_stale=True)
            meta = pick(result, 'fetched version rejected')
            meta['error'] = last.get('error', '')
            if not 0 <= self.now() - meta['fetched'] <= catalog.MAX_AGE:
                meta['error'] = 'catalog_stale'
            relays = result['relays']
        except (ValueError, OSError) as exc:
            meta, relays = dict(error=last.get('error') or error_code(exc)), []
        fetched = meta.get('fetched', 0)
        success = fetched if 0 < fetched <= self.now() else last.get('last_success')
        meta.update(refresh_status=last.get('status', 'idle'), refresh_error=last.get('error', ''),
                    retry_at=last.get('retry_at'), last_success=success, exhausted=bool(last.get('exhausted')))
        if last.get('backoff', 0) > self.now():
            meta['manual_after'] = last['backoff']
        return meta, relays

    def schedule(self, eng, zone, waiting, meta=None):
        now = self.now()
        status = eng.schedule(now, zone)
        if status.get('schedule_status') == 'ready' and waiting:
            if meta and meta.get('exhausted'):
                status.update(schedule_status='catalog_exhausted', schedule_error=meta['refresh_error'])
            else:
                status.update(schedule_status='waiting_catalog', retry_at=(meta or {}).get('retry_at'))
        if status.get('schedule_status') in ('retry', 'waiting_catalog', 'running', 'catalog_exhausted'):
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
        helper = companion.status(self.store)
        fresh = bool(relays) and meta.get('error') != 'catalog_stale' and 0 <= self.now() - meta['fetched'] <= catalog.MAX_AGE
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
                status.update(pick(eng.live, 'last_check confirmed_exit watchdog preview'))
                status.update(managed=bool(eng.state.get('managed')), pending=status['quantum_pending'] or row['active'] != row['draft'])
                checked = self.native('check', profile=p)
                status['issues'] = list(checked['issues'])
                status.update(eng.journal_status(checked))
                if row['paused'] or not p['watchdog']:
                    status['watchdog'] = {'status': 'paused'}
                if (row['active'] and not row['paused'] and not guard_status
                        and not status.get('critical') and not status['quantum_pending']):
                    zone = inv['timezone']
                    status.update(self.schedule(eng, zone, waiting, meta))
                # Always evaluate active policy, including after clear/reboot or
                # on native-only routing. Never use draft evidence for it.
                raw = eng.audit(p, checked)
                report = eng.review(raw, checked, profile=p, migrate=False)
                if row.get('guard'):
                    status['guard_loaded'] = report.get('guard_loaded') is True
                draft = report
                if row['active'] and row['draft'] != p:
                    # Schedule/notification-only drafts have the same PF inputs.
                    # Evaluate eligibility independently even with shared facts.
                    candidate, current = (raw, checked) if change else (eng.audit(row['draft'], inv), inv)
                    draft = eng.review(candidate, current, profile=row['draft'], migrate=False)
                if guard_status:
                    for current in (report, draft):
                        current.update(guard_loaded=False, verified=False, guard_error='guard_unconfirmed')
                        current.pop('review_basis', None)
                status['audit'] = eng.public_audit(draft)
                if row['active']:
                    status['active_review'] = pick(report, 'verified review review_basis guard_error guard_loaded '
                                                         'probe_safe errors retests evidence_invalid evidence_uncertain')
                status.update(guard_status)
                values = fields(checked, p)
                if (row['active'] and values != eng.state.get('managed') and not status.get('journal_own')
                        and 'external_change' not in status['issues']):
                    status['issues'].append('external_change')
                runtime = self.probes.snapshot(p, checked, values)
                status['runtime'] = pick(runtime, 'handshake rx tx loaded_endpoint matches interface_up quantum quantum_suite')
                critical = status.get('critical') or ('quantum_pending' if status['quantum_pending'] else '')
                status['actions'] = eng.active_actions(report, checked, values, runtime, fresh, relays, critical,
                                                       helper in ('verified', 'manual'))
                if row['active'] and not critical:
                    offer = eng.reassignment(meta, relays, values, checked, status)
                    if offer:
                        if offer['allowed'] and p['quantum'] and helper not in ('verified', 'manual'):
                            offer.update(allowed=False, reason='quantum_unavailable')
                        if offer['allowed']:
                            try:
                                eng.repair_budget()
                            except ValueError as exc:
                                offer.update(allowed=False, reason=error_code(exc))
                        status.update(reassignment=offer, current_allowed=False)
                        if offer['reason'] not in status['issues']:
                            status['issues'].append(offer['reason'])
                        continue
                status['current'] = selection.identify(relays, values)
                status['fields'] = pick(values, 'serveraddress serverport')
                status['current_allowed'] = selection.managed_allowed(relays, values, p)
            except ValueError as exc:
                row.setdefault('state', {}).setdefault('issues', []).append(error_code(exc))
        return dict(ok=True, profiles=rows, inventory=public_inventory(inv, relays),
                    notify_available=notifications.available(), quantum_helper=helper,
                    quantum_available=helper in ('verified', 'manual'),
                    quantum_installable=bool(inv.get('supported') and helper in ('missing', 'interrupted')
                                             and companion.installable(self.store)),
                    defaults=profiles.DEFAULTS, settings_fields=sorted(profiles.SETTINGS), catalog=meta, now=self.now())

    def save(self, data, apply_settings=False):
        require(isinstance(data, dict) and type(apply_settings) is bool, 'invalid_request')
        key = identifier(data['id']) if data.get('id') else 'new'
        with self.store.lock(key):
            if key != 'new':
                require(not self.store.path('journal-' + key, False).exists(), 'recovery_required')
                require(not self.store.path('gate-' + key, False).exists(), 'gate_unconfirmed')
                require(not self.store.path('guard-' + key, False).exists(), 'guard_unconfirmed')
                require(not self.store.read(key).get('critical'), 'manual_required')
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
                                   'measure': {'catalog'},
                                   'reassign': {'entry', 'exit', 'catalog', 'confirm'},
                                   'guard': {'enabled', 'plan'}}.get(action, set())
        require(set(args) <= allowed, 'invalid_request')
        if action != 'refresh':
            row = self.row(args.get('id'))
            require(row['rev'] == args.get('rev'), 'revision_changed')
            if action == 'reassign' or 'catalog' in args:
                require(isinstance(args.get('catalog'), str)
                        and re.fullmatch('[a-f0-9]{64}', args['catalog']), 'invalid_request')
            if action == 'reassign':
                require(args.get('confirm') is True, 'invalid_request')
                require(row['active'], 'activation_required')
                manual_target(pick(args, 'entry exit'), row['active'])
        else:
            args = {}
        return dict(ok=True, job=self.enqueue(action, args))

    def job(self, job):
        key = 'job-' + identifier(job)
        info = self.store.read(key, True)
        require(info or self.store.path(key, True).exists(), 'job_missing')
        require(info.get('status') in ('queued', 'running', 'done', 'error'), 'corrupt_record')
        require(type(info.get('created')) is int and isinstance(info.get('error', ''), str), 'corrupt_record')
        if info['status'] == 'queued':
            require(isinstance(info.get('action'), str) and isinstance(info.get('args'), dict), 'corrupt_record')
        if info['status'] in ('queued', 'running'):
            require(type(info.get('start', 0)) in (int, float), 'corrupt_record')
            elapsed = self.monotonic() - info['start'] if 'start' in info else self.now() - info['created']
            expired = not 0 <= elapsed <= TIMEOUT + 60
            if info.get('refresh') and info['status'] == 'running':
                marker = self.read_refresh()
                if marker.get('job') != job:
                    expired = True
                elif marker['status'] == 'running':
                    expired = not self.refresh_owned()
                elif marker['status'] == 'failed' and marker.get('error') == 'timeout':
                    expired = True
            if expired:
                info.update(status='error', error='timeout')
        return info

    def failed_start(self, slot, job, request):
        """The caller verified the original waiting request under queue lock."""
        failed = dict(pick(request, 'created progress start refresh'),
                      status='error', error='worker_start_failed')
        notify(slot.removeprefix('queue-'), 'worker_start_failed')
        self.store.write('job-' + job, failed, True)
        if request.get('refresh'):
            self.refresh_state(None, reconcile=True, failed_start=job)

    def enqueue(self, action, args, *, expected_refresh=None):
        slot, signature = queue_request(action, args)
        with self.store.lock('queue', wait=True):
            prev = self.store.read(slot, True)
            if action == 'refresh':
                # Check the durable lease even on a duplicate manual request.
                marker = self.refresh_state(None, reconcile=True)
            if prev and self.store.path('job-' + identifier(prev['id']), True).exists():
                info = self.job(prev['id'])
                pending = info['status'] in ('queued', 'running')
                duplicate = (0 <= self.now() - info['created'] < 4 and info.get('error') not in DEFERRED
                             and info.get('error') != 'timeout')
                # Manual double clicks can reuse a finished result. A daily
                # refresh due *after* that completion needs its own slot.
                if prev['signature'] == signature and (pending or (duplicate and expected_refresh is None)):
                    return prev['id']
                require(not pending, 'busy')
            job = str(uuid.uuid4())
            if action == 'refresh':
                if expected_refresh is not None and marker.get('job', '') != expected_refresh:
                    require(marker.get('job'), 'busy')
                    return marker['job']  # a concurrent manual refresh won the slot
                now = self.now()
                if marker.get('status') in ('queued', 'running'):
                    return marker['job']
                require(marker.get('backoff', 0) <= now,
                        'catalog_retry_invalid' if 'repair_at' in marker else 'catalog_rate_limit')
                require(not marker.get('unsaved'), 'internal_error')
                queued = dict(status='queued', job=job, failures=marker.get('failures', []),
                              last_success=marker.get('last_success'))
                if 'repair_at' in marker:
                    queued['repair_at'] = marker['backoff']
                if not self.write_refresh(queued):
                    # The replacement may have succeeded before fsync failed.
                    self.refresh_state(None, reconcile=True, failed_start=job)
                    raise ValueError('internal_error')
            request = dict(created=self.now(), status='queued', progress=0, start=self.monotonic(),
                           refresh=action == 'refresh', action=action, args=args)
            owner = dict(id=job, signature=signature)
            try:
                self.store.write('job-' + job, request, True)
                self.store.write(slot, owner, True)
            except OSError:
                # Only launch if both records were published. Before the
                # slot changed, no worker could have been started by us.
                current = self.store.read(slot, True)
                record = self.store.read('job-' + job, True)
                if current == prev and record == request:
                    self.failed_start(slot, job, request)
                    return job
                if current != owner or record != request:
                    if current == prev and not record and action == 'refresh':
                        self.refresh_state(None, reconcile=True, failed_start=job)
                    raise
        try:
            self.spawn(job)
        except LaunchRejected:
            # A concurrent worker may have claimed this job or another
            # request may have replaced the slot while we were unlocked.
            with self.store.lock('queue', wait=True):
                if self.store.read(slot, True) != owner or self.job(job) != request:
                    return job
                self.failed_start(slot, job, request)
        return job

    def refresh(self, job):
        def transition(previous, status, **changes):
            with self.store.lock('queue', wait=True):
                try:
                    marker = self.read_refresh(job)
                except OSError:
                    if self.refresh_job == job and changes.get('backoff'):
                        self.remember_limit(job, changes['backoff'], self.completion_limit(job))
                    raise
                require(marker['status'] == previous, 'job_state')
                if status == 'failed':
                    marker['failures'] = (marker.get('failures', []) + [changes['finished']])[-3:]
                    now = self.now()
                    stored = catalog.valid_backoff(marker.get('backoff'), now)
                    pending = self.completion_limit(job)
                    retry = getattr(self.cache, 'retry_after', lambda now: 0)(now) or 0
                    until = changes['backoff'] = max(changes['backoff'], stored, pending or 0, retry)
                    if pending is not None and until > max(now, stored, pending, retry):
                        # The retry file did not take the received deadline.
                        # Keep a process-independent copy before the last durable attempt.
                        self.remember_limit(job, until, pending)
                        pending = until
                elif status == 'success':
                    marker['failures'] = []
                if status != 'running':
                    marker.pop('repair_at', None)
                require(self.write_refresh(dict(marker, status=status, **changes)), 'internal_error')
                if status == 'failed':
                    self.forget_limit(job, pending)
                return marker

        marker = transition('queued', 'running')
        try:
            now = self.now()
            require(catalog.valid_backoff(marker.get('backoff'), now) <= now, 'catalog_rate_limit')
            if 'repair_at' in marker:
                require(now >= marker['repair_at'], 'catalog_retry_invalid')
            data = self.download_catalog(now, 'repair_at' in marker)
        except Exception as exc:
            backoff = 0
            if error_code(exc) == 'catalog_rate_limit':
                backoff = getattr(self.cache, 'retry_after', lambda now: now + 900)(self.now()) or 0
                if isinstance(exc, catalog.RateLimit):
                    backoff = max(backoff, exc.deadline)
            transition('running', 'failed', error=error_code(exc), backoff=backoff, finished=self.now())
            raise
        transition('running', 'success', last_success=data['fetched'], finished=self.now())
        return pick(data, 'version fetched rejected')

    def run_profile(self, eng, action, args):
        if action in ('summary', 'notifytest', 'catalog_warning'):
            require(not eng.guard_pending(), 'guard_unconfirmed')
            require(eng.row['rev'] == args.get('rev'), 'revision_changed')
            require(not self.store.path(eng.journal, False).exists(), 'recovery_required')
            if action == 'notifytest':
                return notifications.dispatch(eng, 'notify_test')
            zone = self.native('list')['timezone']
            if action == 'catalog_warning':
                now = self.now()
                if (eng.row['paused'] or not eng.row['active'] or eng.state.get('critical')
                        or eng.state.get('quantum_pending') or args['zone'] != zone
                        or args['day'] != health.day(now, zone)
                        or eng.schedule(now, zone).get('schedule_status') != 'ready'):
                    return {}
                marker = self.refresh_state(zone)
                if marker.get('exhausted') and not self.usable_catalog(now):
                    return notifications.dispatch(eng, action, error=marker['error'], zone=zone)
                return {}
            if notifications.due(eng, zone):
                notifications.dispatch(eng, 'summary', zone=zone)
            return {}
        if action == 'recover' and not eng.guard_pending() and not self.store.path(eng.journal, False).exists():
            # The console already closed the transaction under this lock.
            # An empty worker has no new health evidence to dispatch.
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
                    # A lost remove reply can follow a committed model change.
                    # Never let a pending history reset rewrite the captured
                    # profile. An unreadable model leaves the receipt for cron.
                    if action == 'remove':
                        if eng.key not in self.rows():
                            notifications.dispatch(eng, 'removed')
                    else:
                        notifications.dispatch(eng, 'notifyapply' if settings else action, error=failure)
                except Exception:
                    notify(eng.key, 'notification_failed')

    def worker_alert(self, profile, action, code):
        """A missing or unreadable cache cannot prove a duplicate."""
        key = 'alert-' + profile
        failed = False
        if code:
            try:
                if self.store.read(key, True).get('code') == code:
                    return
            except (OSError, ValueError, Deadline):
                failed = True
            if action == 'scheduled':
                notify(profile, code)
        try:
            self.store.write(key, {'code': code} if code else None, True)
        except (OSError, ValueError, Deadline):
            failed = True
        if failed:
            notify(profile, 'alert_cache_failed')

    def pending_request(self, job):
        # A single failed read is safe to retry before any write. Read both
        # records again under the same queue lock, never just the missing half.
        for attempt in range(2):
            try:
                request = self.job(job)
                require(request['status'] == 'queued', 'job_state')
                try:
                    slot, signature = queue_request(request['action'], request['args'])
                except ValueError:
                    return request, None, None  # Invalid profile, no action may run.
                owner = dict(id=job, signature=signature)
                require(self.store.read(slot, True) == owner, 'job_state')
                return request, slot, owner
            except OSError:
                if attempt:
                    notify('queue', 'worker_start_failed')
                    raise

    def worker(self, job):
        def update(progress):
            info.update(status='running', progress=progress)
            self.store.write(key, info, True)

        # A duplicate worker cannot claim the same request or overwrite the
        # first worker's status. Release the queue before acquiring other locks.
        with self.store.lock('queue', wait=True):
            request, slot, owner = self.pending_request(job)
            key = 'job-' + job
            info = request.copy()
            args, action = info.pop('args'), info.pop('action')
            if slot is None:
                self.store.write(key, dict(info, status='error', error='invalid_id'), True)
                return
            try:
                update(5)
            except OSError:
                # An atomic replacement can lose its acknowledgement. Only
                # our exact running record authorizes any work in that case.
                if self.store.read(slot, True) != owner:
                    raise
                current = self.job(job)
                if current == request:
                    self.failed_start(slot, job, request)
                    return
                if current != info:
                    raise
        profile = None
        try:
            if action == 'refresh':
                # This lock is never held by other jobs, even during HTTP.
                # Once the marker becomes running, only its owner can publish
                # or transition it until completion or process death.
                with self.store.lock('refresh-owner'):
                    self.refresh_job = job
                    try:
                        result = self.refresh(job)
                    finally:
                        self.refresh_job = None
            elif action == 'installhelper':
                with self.store.lock('helper'):
                    require(self.native('inventory').get('supported'), 'quantum_repo')
                    if args.get('verify_only'):
                        companion.recheck(self.store)
                    else:
                        companion.install(self.store)
                    result = {'quantum_available': True}
            else:
                profile = identifier(args.get('id'))
                with self.store.lock(profile):
                    eng = self.engine(self.row(profile), update)
                    if action == 'scheduled':
                        args.update(worker=job, deadline=info['created'] + TIMEOUT + 60)
                    result = self.run_profile(eng, action, args)
            info.update(status='done', progress=100, result=result)
        except Exception as exc:
            info.update(status='error', error=error_code(exc))
        # Finish deduplication before the terminal write frees this profile's
        # slot. A newer worker must not have its alarm cleared by this one.
        try:
            if profile and action in ('scheduled', 'watchdog', 'recover') and info.get('error') not in DEFERRED:
                self.worker_alert(profile, action, info.get('error'))
        finally:
            self.store.write(key, info, True)
        if not profile and action != 'refresh':
            return  # Only a catalogue refresh may offer slots to all profiles.
        if ((action in ('refresh', 'watchdog', 'summary', 'catalog_warning') and info.get('error') != 'job_state')
                or (action == 'scheduled' and info.get('error') == 'catalog_waiting')):
            # A common refresh and an independent health/summary job may
            # finish in either order. The last finisher offers the due slot
            # after dropping all locks, without waiting for the next minute.
            try:
                self.after_refresh(profile, action, info.get('result'))
            except Exception:
                # The completed worker result stands. Cron will reconcile.
                notify(profile or 'catalog', 'schedule_recheck_failed')

    def console_engine(self, key, revision):
        eng = self.engine(self.row(key))
        require(eng.row['rev'] == revision, 'revision_changed')
        return eng

    def inspect_journal(self, key, revision):
        with self.store.lock(identifier(key)):
            eng = self.console_engine(key, revision)
            return eng.held_offer(eng.read_journal(), self.cache.load(self.now()))

    def replace_journal(self, key, revision, challenge, catalog_version, target, *, confirm):
        require(confirm is True, 'invalid_request')
        with self.store.lock(identifier(key)):
            eng = self.console_engine(key, revision)
            result = eng.replace_held(challenge, catalog_version, target)
            notifications.reconcile(eng)
            return result

    def review_critical(self, key, revision, cause, *, confirm):
        require(confirm is True, 'invalid_request')
        with self.store.lock(identifier(key)):
            eng = self.console_engine(key, revision)
            eng.review_orphan(cause)
            notifications.reconcile(eng)

    def resume_journal(self, key, revision):
        """Local console only. Continue the same transaction after manual diagnosis."""
        with self.store.lock(identifier(key)):
            eng = self.console_engine(key, revision)
            require(eng.state.get('critical') and self.store.path(eng.journal, False).exists(), 'recovery_required')
            job = eng.read_journal()
            if job.get('rollback_policy') == 'hold':
                require(job.get('phase') in ('prepared', 'written', 'applied', 'verified', 'opening', 'resuming',
                                             'reverted', 'aligning'),
                        'recovery_required')
                # Recovery first restores any missing client gate. It checks
                # the pair ban before applying or probing the target.
            eng.recover(console=True)
            notifications.reconcile(eng)

    def finish_removed_notices(self):
        # A failed list operation never authorizes deletion. Scan only
        # explicit removal receipts, including after removing the last row.
        for path in self.store.durable.glob('remove-notices-*.json'):
            key = path.stem.removeprefix('remove-notices-')
            if not UUID.fullmatch(key):
                continue
            try:
                with self.store.lock(key):
                    if key not in self.rows():
                        notifications.finish_removed(self.store, key)
                    else:
                        # The serialized removal never committed or the model
                        # was restored. It cannot authorize a future cleanup.
                        self.store.write(path.stem, None)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                if str(exc) != 'busy':
                    notify(key, 'notification_failed')

    def locked_row(self, row):
        # A concurrent activation may have replaced the scheduler snapshot
        # before this lock was acquired. Recheck both opt-out and rebuilding.
        try:
            # A remove may already have consumed every notice file.
            # Reset and retention can still write either profile file.
            if notifications.has_profile_records(self.store, row['id']):
                return self.row(row['id'])
        except (OSError, subprocess.SubprocessError):
            raise ValueError('invalid_model') from None
        return row

    def tick(self, boot=False):
        with self.store.lock('scheduler'):
            for path in self.store.run.glob('job-*.json'):
                if self.now() - path.stat().st_mtime > 3600:
                    # File timestamps can disagree with the scheduler clock.
                    # Never reap a fresh lease based on mtime alone.
                    try:
                        current = self.job(path.stem[4:])
                        if current['status'] in ('queued', 'running'):
                            continue
                        created = current.get('created')
                    except OSError:
                        continue
                    except ValueError as exc:
                        # A damaged record is not proof of an abandoned lease.
                        if str(exc) == 'corrupt_record':
                            continue
                        created = None
                    if type(created) is not int or self.now() - created > 3600:
                        path.unlink(missing_ok=True)
            rows = self.rows()
            self.finish_removed_notices()
            calendar = self.store.read('calendar')
            if calendar.keys() - rows.keys():
                self.store.write('calendar', {k: v for k, v in calendar.items() if k in rows})
            if not rows:
                return
            active, interrupted = [], []
            for row in rows.values():
                try:
                    with self.store.lock(row['id']):
                        row = self.locked_row(row)
                        args = pick(row, 'id rev')
                        eng = self.engine(row)
                        notifications.reconcile(eng)
                        if eng.guard_pending():
                            if eng.guard_interrupted() and (eng.guard_receipt() or
                                                           not self.store.path(eng.journal, False).exists()):
                                interrupted.append(args)
                            continue
                        # Preserve exact historical records. For active guards,
                        # capture the operational approval under the profile lock
                        # before normal history retention discards that evidence.
                        records = eng.state['records']
                        upgrade = not eng.state.get('review_v2') and any('review_parts' not in r for r in records)
                        missing = ('protection' not in eng.state and records or
                                   row['active'] and row['active']['quantum'] and eng.state.get('protection')
                                   and not eng.state.get('boot_policy'))
                        migrate = (row['active'] and row.get('guard') and missing
                                   and (boot or not 0 < eng.live.get('review_after', 0) - self.now() <= 300))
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
                            self.enqueue('rekey', dict(args, boot=boot))
                            continue
                    if boot:
                        continue
                    active.append(eng)
                except (OSError, ValueError) as exc:
                    schedule_error(row['id'], exc)
            for args in interrupted:
                # The worker must be able to acquire the profile lock immediately.
                try:
                    self.enqueue('guard_recover', args)
                except (OSError, ValueError) as exc:
                    schedule_error(args['id'], exc)
            if active:
                self.dispatch(active, rows.timezone, calendar)

    def usable_catalog(self, now):
        try:
            self.cache.load(now)
            return True
        except (ValueError, OSError):
            return False

    def after_refresh(self, key=None, completed='refresh', result=None):
        """One pass over current policies. Never start a refresh recursively."""
        # A digest can finish during the last refresh of the day and must
        # still allow its warning. In the other direction require a recorded
        # warning result so two unrecordable notices cannot start each other.
        digest = completed == 'watchdog' or (completed == 'catalog_warning' and bool(result))
        rows = self.rows()
        zone = rows.timezone
        try:
            marker = self.refresh_state(zone)
        except (OSError, ValueError):
            if not digest:
                raise
            # A digest needs no catalogue. An unknown lease cannot permit a rotation.
            notify(key, 'schedule_recheck_failed')
            marker = {}
        if marker.get('status') in ('success', 'failed'):
            ready = marker, self.usable_catalog(self.now())
        elif digest:
            ready = None
            # A deadline-only record can exclude the entire local day.
            if not marker.get('status') and marker.get('exhausted') and not self.usable_catalog(self.now()):
                ready = marker, False
        else:
            return
        for row in rows.values():
            if (key and row['id'] != key) or not row['active'] or row['paused']:
                continue
            try:
                with self.store.lock(row['id']):
                    row = self.locked_row(row)
                    if not row['active'] or row['paused']:
                        continue
                    eng = self.engine(row)
                    notifications.reconcile(eng)
                if (eng.guard_pending() or eng.state.get('critical') or eng.state.get('quantum_pending')
                        or self.store.path(eng.journal, False).exists()):
                    continue
                self.offer_slot(eng, zone, ready, completed=completed, digest=digest)
            except (OSError, ValueError) as exc:
                schedule_error(row['id'], exc)

    def offer_slot(self, eng, zone, ready, *, completed=None, digest=True):
        """Only cron starts health checks. Completions can offer lower-priority notices once."""
        now = self.now()
        args = pick(eng.row, 'id rev')
        warning = None
        if ready and eng.schedule(now, zone).get('schedule_status') == 'ready':
            marker, usable = ready
            slot = dict(args, day=health.day(now, zone), zone=zone)
            if usable:
                self.enqueue('scheduled', slot)
                return
            if marker.get('exhausted'):
                warning = slot

        # A failed attempt must not enqueue itself, even if the worker took
        # longer than the duplicate-click window. Never give a notice the
        # next free slot of a due watchdog.
        if eng.p['watchdog']:
            delay = eng.live.get('watchdog', {}).get('next_check', 0) - now
            if delay <= 0 or delay > eng.p['interval'] * 60:
                if completed is None:
                    self.enqueue('watchdog', args)
                return
        if warning and completed != 'catalog_warning' and notifications.catalog_due(eng, warning['day']):
            self.enqueue('catalog_warning', warning)
        elif digest and notifications.due(eng, zone):
            self.enqueue('summary', args)

    def dispatch_catalog(self, active, zone, calendar):
        # Decide the common refresh before offering *any* scheduled worker.
        # The worker also rechecks the lease (including manual requests).
        now = self.now()
        today = health.day(now, zone)
        with self.store.lock('queue', wait=True):
            marker = self.refresh_state(zone, reconcile=True)
        if marker.get('unsaved') or marker.get('status') in ('queued', 'running'):
            return None
        usable = self.usable_catalog(now)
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
        if due and retry is not None and retry <= now:
            try:
                self.enqueue('refresh', {}, expected_refresh=marker.get('job', ''))
            except ValueError as exc:
                if str(exc) == 'internal_error':
                    return None
                if str(exc) not in ('catalog_retry_invalid', 'catalog_rate_limit', 'busy'):
                    raise
            # A manual worker may have won and finished between these passes.
            # Re-evaluate the authoritative lease and whichever cache survived.
            marker = self.refresh_state(zone)
            if marker.get('status') in ('queued', 'running'):
                return None
            usable = self.usable_catalog(self.now())
        return marker, usable

    def dispatch(self, active, zone, calendar):
        try:
            ready = self.dispatch_catalog(active, zone, calendar)
        except ValueError as exc:
            if str(exc) != 'corrupt_record':
                raise
            ready = None
        except OSError:
            # An unreadable owner or failed queue cannot authorize a rotation.
            notify('catalog', 'schedule_recheck_failed')
            ready = None
        for eng in active:
            try:
                self.offer_slot(eng, zone, ready)
            except (OSError, ValueError) as exc:
                schedule_error(eng.key, exc)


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


def resume_package(store, argv):
    """Local root console only, after independently confirming pkg aborted."""
    prior = argv[2:] == ['--confirm-aborted', '--confirm-prior-ended']
    require(os.geteuid() == 0 and (prior or argv[2:] == ['--confirm-aborted']), 'invalid_action')
    marker = store.durable / 'package-maintenance'
    transient = store.run / 'maintenance'
    with store.lock('install'):
        def idle():
            expected = b'prior\n' if prior else b'remove\n'
            require(not marker.is_symlink() and marker.is_file() and marker.read_bytes() == expected
                    and not transient.is_symlink() and (not transient.exists() or
                    (not prior and transient.is_file() and transient.read_bytes() == expected)), 'maintenance')
            status = subprocess.run(['/usr/bin/pgrep', '-x', 'pkg|pkg-static'], stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            require(status.returncode == 1, 'busy')

        idle()
        identity = companion.identity()
        require(identity[0] == argv[1], 'package_changed')
        companion.pkg('check', '-s', companion.PARENT)
        require(companion.identity() == identity, 'package_changed')
        idle()
        reason = 'aborted removal and prior maintenance ended' if prior else 'aborted removal'
        syslog.syslog(syslog.LOG_NOTICE, 'Mullvad Rotator: root confirmed ' + reason + ', package verified')
        if not prior:
            transient.unlink(missing_ok=True)
        marker.unlink()
    return {'ok': True}


def main(argv):
    os.umask(0o077)
    store = Store()
    if argv[0] == 'resume-package':
        return resume_package(store, argv)
    with store.lock('install', shared=True):
        require(not os.path.lexists(store.run / 'maintenance') and
                not os.path.lexists(store.durable / 'package-maintenance'), 'maintenance')
        service = Service(store)
        signal.signal(signal.SIGALRM, expire)
        signal.alarm(TIMEOUT if argv[0] in ('worker', 'resume-journal', 'replace-journal', 'review-critical') else 42)
        if argv[0] == 'request':
            req = read_request(argv[1])
            return service.request(req['action'], req['payload'])
        if argv[0] == 'worker':
            service.worker(identifier(argv[1]))
        elif argv[0] == 'resume-journal' and len(argv) == 3 and os.geteuid() == 0:
            service.resume_journal(argv[1], argv[2])
        elif argv[0] == 'inspect-journal' and len(argv) == 3 and os.geteuid() == 0:
            return dict(ok=True, **service.inspect_journal(*argv[1:]))
        elif argv[0] == 'replace-journal' and len(argv) in (7, 8) and os.geteuid() == 0:
            target = dict(zip(('entry', 'exit'), argv[5:-1]))
            service.replace_journal(*argv[1:5], target, confirm=argv[-1] == '--confirm')
        elif argv[0] == 'review-critical' and len(argv) == 5 and os.geteuid() == 0:
            service.review_critical(*argv[1:4], confirm=argv[-1] == '--confirm')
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

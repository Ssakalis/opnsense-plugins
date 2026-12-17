"""Fixed configd entry points, synchronous read API and bounded worker jobs."""
import hashlib
import ipaddress
import json
import os
import pwd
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
import health
import notifications
import profiles
import quantum
import routing
import selection
from engine import Engine, fields, notify
from probes import Probes
from storage import Deadline, Store, native, identifier, error_code, require, REV

PUBLIC = {'activate', 'pause', 'resume', 'remove', 'release', 'baseline', 'clear', 'record', 'notifytest', 'guard',
          'rotate', 'manual', 'restore', 'check', 'measure', 'refresh', 'audit', 'preview'}
TIMEOUT = 540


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
        self.cache = cache or catalog.Catalog(store.durable)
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

    def catalog(self):
        last = self.store.read('refresh', True)
        try:
            result = self.cache.load(self.now(), allow_stale=True)
            meta = pick(result, 'fetched version rejected')
            meta['error'] = last.get('error', '')
            if not 0 <= self.now() - meta['fetched'] <= catalog.MAX_AGE:
                meta['error'] = 'catalog_stale'
            return meta, result['relays']
        except ValueError as exc:
            return dict(error=last.get('error') or error_code(exc)), []

    def index(self):
        inv = self.native('inventory')
        meta, relays = self.catalog()
        rows = list(self.rows().values())
        for row in rows:
            try:
                eng = self.engine(row)
                p = eng.p
                status = pick(eng.state, 'last_run last_success error critical released blocked')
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
                if row['active'] and not row['paused'] and not status.get('critical') and not status['quantum_pending']:
                    status['next_run'] = health.next_run(p, eng.scheduled_day(), self.now(), inv['timezone'])
                checked = self.native('check', profile=p)
                status['issues'] = list(checked['issues'])
                if status.get('audit') or (row.get('guard') and row['active']):
                    # Never mix stale findings or PF counters with current approvals.
                    report = eng.audit(row['draft'], inv)
                    status['audit'] = eng.public_audit(eng.review(report, inv, profile=row['draft']))
                if row.get('guard'):
                    if row['active'] and not status['pending']:
                        status['guard_loaded'] = status['audit']['guard_loaded']
                    else:
                        status['guard_loaded'] = routing.guard_loaded(row['id'], row['guard'], inv)
                values = fields(checked, p)
                if row['active'] and values != eng.state.get('managed'):
                    status['issues'].append('external_change')
                status['runtime'] = self.probes.snapshot(p, checked, values)
                status['current'] = selection.identify(relays, values)
                status['fields'] = pick(values, 'serveraddress serverport')
                status['current_allowed'] = selection.managed_allowed(relays, values, p)
            except ValueError as exc:
                row.setdefault('state', {}).setdefault('issues', []).append(error_code(exc))
        return dict(ok=True, profiles=rows, inventory=public_inventory(inv, relays),
                    notify_available=notifications.available(), quantum_available=quantum.available(),
                    quantum_installable=bool(inv.get('supported') and companion.installable()),
                    defaults=profiles.DEFAULTS, settings_fields=sorted(profiles.SETTINGS), catalog=meta, now=self.now())

    def save(self, data, apply_settings=False):
        require(isinstance(data, dict) and type(apply_settings) is bool, 'invalid_request')
        key = identifier(data['id']) if data.get('id') else 'new'
        with self.store.lock(key):
            if key != 'new':
                require(not self.store.path('journal-' + key, False).exists(), 'recovery_required')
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
            p = self.row(args['id'])['draft'] if args.get('id') else profiles.DEFAULTS
            meta, relays = self.catalog()
            summary = selection.summary(relays, p)
            for relay in relays:
                relay.pop('pubkey', None)
            return dict(ok=True, summary=summary, relays=relays, **meta)
        if action == 'history':
            eng = self.engine(self.row(args.get('id')))
            records = [pick(row, 'time fingerprint manual delta local dns scenario family device result')
                       for row in eng.state['records']]
            return dict(ok=True, checks=eng.live['checks'], history=eng.state['history'], records=records)
        if action == 'job':
            info = self.job(identifier(args.get('job')))
            return dict(ok=True, **pick(info, 'status progress result error'))
        if action == 'installhelper':
            require(set(args) == {'confirm'} and args['confirm'] is True, 'invalid_request')
            return dict(ok=True, job=self.enqueue(action, {}))
        require(action in PUBLIC, 'invalid_action')
        allowed = {'id', 'rev'} | {'manual': {'entry', 'exit'}, 'record': {'record'},
                                   'guard': {'enabled', 'plan'}}.get(action, set())
        require(set(args) <= allowed, 'invalid_request')
        if action != 'refresh':
            require(self.row(args.get('id'))['rev'] == args.get('rev'), 'revision_changed')
        else:
            args = {}
        return dict(ok=True, job=self.enqueue(action, args))

    def job(self, job):
        info = self.store.read('job-' + identifier(job), True)
        require(info, 'job_missing')
        if info['status'] in ('queued', 'running') and self.now() - info['created'] > TIMEOUT + 60:
            info.update(status='error', error='timeout')
        return info

    def enqueue(self, action, args):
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
            self.store.write('job-' + job, dict(created=self.now(), status='queued', progress=0,
                                                action=action, args=args), True)
            self.store.write(slot, dict(id=job, signature=signature), True)
            self.spawn(job)
            return job

    def refresh(self):
        try:
            with self.store.lock('publication', wait=True):
                data = self.cache.refresh(self.now())
        except Exception as exc:
            self.store.write('refresh', {'error': error_code(exc)}, True)
            raise
        self.store.write('refresh', {}, True)
        return pick(data, 'version fetched rejected')

    def run_profile(self, eng, action, args):
        if action in ('summary', 'notifytest'):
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
            if action not in ('preview', 'measure', 'record', 'audit', 'guard'):
                try:
                    notifications.dispatch(eng, 'notifyapply' if settings else action, error=failure)
                except Exception:
                    notify(eng.key, 'notification_failed')

    def worker(self, job):
        info = self.job(job)
        require(info['status'] == 'queued', 'job_state')
        key = 'job-' + job
        args, action = info.pop('args'), info.pop('action')

        def update(progress):
            info.update(status='running', progress=progress)
            self.store.write(key, info, True)

        try:
            update(5)
            if action == 'refresh':
                result = self.refresh()
            elif action == 'installhelper':
                with self.store.lock('helper'):
                    require(self.native('inventory').get('supported'), 'quantum_repo')
                    companion.install()
                    result = {'quantum_available': True}
            else:
                with self.store.lock(identifier(args['id'])):
                    eng = self.engine(self.row(args['id']), update)
                    result = self.run_profile(eng, action, args)
            if action in ('scheduled', 'watchdog', 'recover'):
                self.store.write('alert-' + args['id'], None, True)
            info.update(status='done', progress=100, result=result)
        except Exception as exc:
            info.update(status='error', error=error_code(exc))
            if action in ('scheduled', 'watchdog', 'recover'):
                code = error_code(exc)
                last = self.store.read('alert-' + args['id'], True)
                if last.get('code') != code:
                    if action == 'scheduled':
                        notify(args['id'], code)
                    self.store.write('alert-' + args['id'], {'code': code}, True)
        self.store.write(key, info, True)

    def tick(self, boot=False):
        with self.store.lock('scheduler'):
            for path in self.store.run.glob('job-*.json'):
                if self.now() - path.stat().st_mtime > 3600:
                    path.unlink(missing_ok=True)
            rows = self.rows()
            calendar = self.store.read('calendar')
            if calendar.keys() - rows.keys():
                self.store.write('calendar', {k: v for k, v in calendar.items() if k in rows})
            if not rows:
                return
            zone = self.native('inventory')['timezone']
            for row in rows.values():
                args = pick(row, 'id rev')
                try:
                    with self.store.lock(row['id']):
                        eng = self.engine(row)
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
                        if boot or not eng.state.get('critical'):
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
                    today = health.day(self.now(), zone)
                    meta = self.store.read('calendar')
                    if health.due({'at': p['refresh_at']}, meta.get(row['id']), self.now(), zone):
                        if today not in meta.values():
                            self.enqueue('refresh', {})
                        meta[row['id']] = today
                        self.store.write('calendar', meta)
                    if health.due(p, eng.scheduled_day(), self.now(), zone):
                        self.enqueue('scheduled', args)
                    elif notifications.due(eng, zone):
                        self.enqueue('summary', args)
                    elif p['watchdog']:
                        delay = eng.live.get('watchdog', {}).get('next_check', 0) - self.now()
                        if delay <= 0 or delay > p['interval'] * 60:
                            self.enqueue('watchdog', args)
                except ValueError as exc:
                    if str(exc) != 'busy':
                        notify(row['id'], error_code(exc))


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
        signal.alarm(TIMEOUT if argv[0] == 'worker' else 42)
        if argv[0] == 'request':
            req = read_request(argv[1])
            return service.request(req['action'], req['payload'])
        if argv[0] == 'worker':
            service.worker(identifier(argv[1]))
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

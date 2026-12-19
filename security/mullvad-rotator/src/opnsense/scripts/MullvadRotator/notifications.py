"""Opt-in post-job events. No destinations, names or credentials in profile snapshots."""
import concurrent.futures
import datetime
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import sys
import syslog
from zoneinfo import ZoneInfo

import health
from storage import identifier, require, REV

DEFAULTS = {'notify_channels': [], 'notify_events': ['problem', 'recovery'], 'notify_summary': 'off'}
CHANNELS = ('native', 'ntfy', 'gotify', 'webhook')
EVENTS = ('problem', 'recovery', 'rotation')
JOURNAL_ALERTS = {'gate_unconfirmed', 'gate_states', 'gate_scope', 'reassign_failed'}
CONFIG = Path('/conf/mullvadrotator/notifications.json')
TITLES = {
    'problem': 'Attention required', 'recovery': 'Connection verified again',
    'rotation': 'Server changed', 'summary': 'Activity summary', 'test': 'Test notification',
}
# Restrict outgoing data to this fixed vocabulary even on unexpected worker errors.
REASONS = {
    *JOURNAL_ALERTS, 'wg_device_missing', 'guard_required', 'guard_scope', 'guard_unconfirmed', 'guard_restored',
    'relay_removed', 'relay_identity_changed', 'ownership_unknown', 'catalog_ambiguous',
    'dns_native_required', 'guard_rule_conflict', 'quantum_verify',
    'rescue_limit', 'rescue_cooldown', 'outage_unconfirmed',
    'manual_review_required', 'recovery_target',
    'catalog_network', 'catalog_rate_limit', 'catalog_retry_invalid', 'catalog_http', 'catalog_schema', 'catalog_unusable',
    'catalog_changed', 'catalog_shrunk', 'catalog_corrupt', 'catalog_empty', 'catalog_size',
    'catalog_encoding', 'catalog_invalid_rows', 'catalog_missing',
    'manual', 'failed', 'operation_failed', 'degraded', 'unverifiable', 'cooldown', 'repair_limit', 'repair_cooldown',
    'tunnel_unresponsive', 'interface_down', 'inert_peer', 'probe_path', 'entry_route', 'wan_unknown',
    'handshake_stale', 'targets_unreachable', 'family_unreachable', 'runtime_peer',
    'wan_down', 'counter_reset', 'probe_error', 'partial_loss', 'slow', 'icmp_filtered', 'runtime_changed',
    'counter_deltas', 'admin_disabled', 'routing_conflict', 'routing_changed', 'catalog_stale',
    'exit_mismatch', 'exit_unavailable', 'exit_dns', 'external_change', 'rollback_unverified',
    'rollback_forbidden', 'manual_required', 'timeout', 'no_entry', 'no_exit', 'preflight_failed',
    'server_must_change', 'both_hops_must_change', 'both_hops_must_change_no_swap', 'blocked',
}


def validate(profile):
    p = DEFAULTS | profile
    errors = {}
    for key, options in (('notify_channels', CHANNELS), ('notify_events', EVENTS)):
        choices = p[key]
        if (type(choices) is not list or len(choices) > len(options)
                or any(c not in options for c in choices) or len(set(choices)) != len(choices)):
            errors[key] = 'invalid_choice'
    if p['notify_summary'] not in ('off', 'daily', 'weekly'):
        errors['notify_summary'] = 'invalid_choice'
    return errors


def _destination(channel, row):
    """Only locally provisioned DNS name, pinned public IP and fixed HTTPS path."""
    if (channel not in CHANNELS[1:] or type(row) is not dict or set(row) != {'host', 'address', 'path', 'token'}
            or any(type(value) is not str for value in row.values())):
        return False
    host = row['host']
    if (len(host) > 253 or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', host)
            or not re.fullmatch(r'[A-Za-z0-9_.~+/=-]{1,512}', row['token'])):
        return False
    path = row['path']
    if not re.fullmatch(r'(?:/[A-Za-z0-9_~-]{1,128}){1,8}', path):
        return False
    if channel == 'gotify' and not path.endswith('/message'):
        return False
    try:
        addr = ipaddress.ip_address(row['address'])
    except ValueError:
        return False
    return (addr.is_global and not addr.is_multicast and not addr.is_reserved and
            (addr.version == 4 or (not addr.scope_id and not addr.ipv4_mapped and not addr.sixtofour
             and addr in ipaddress.ip_network('2000::/3'))))


def _settings():
    try:
        fd = os.open(CONFIG, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as handle:
            info = os.fstat(handle.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                    or stat.S_IMODE(info.st_mode) != 0o600):
                return {}
            raw = handle.read(8193)
            if len(raw) > 8192:
                return {}
        data = json.loads(raw)
        if isinstance(data, dict):
            return {k: v for k, v in data.items() if _destination(k, v)}
    except (OSError, ValueError, RecursionError):
        pass
    return {}


def available():
    configured = _settings()
    return [c for c in CHANNELS if c == 'native' or c in configured]


class _PinnedHTTPS(http.client.HTTPConnection):
    """Never re-resolve the hostname, use the normal CA trust store and SNI."""
    default_port = 443

    def __init__(self, destination):
        super().__init__(destination['host'], timeout=2)
        self.address = ipaddress.ip_address(destination['address'])

    def connect(self):
        context = ssl.create_default_context()
        net = socket.AF_INET if self.address.version == 4 else socket.AF_INET6
        sock = socket.socket(net, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect((str(self.address), self.default_port))
            self.sock = context.wrap_socket(sock, server_hostname=self.host)
        except Exception:
            sock.close()
            raise


def _send(channel, dest, event):
    """External child process only. Neither redirect targets nor response bodies are consumed."""
    client = _PinnedHTTPS(dest)
    title = 'Mullvad Rotator ' + event['profile']
    priority = 4 if event['event'] == 'problem' else 3
    headers = {'Connection': 'close', 'Content-Type': 'application/json'}
    if channel == 'gotify':
        headers['X-Gotify-Key'] = dest['token']
        body = json.dumps(dict(title=title, message=event['message'], priority=priority))
    else:
        headers['Authorization'] = 'Bearer ' + dest['token']
        if channel == 'ntfy':
            headers.update({'Title': title, 'Priority': str(priority), 'Content-Type': 'text/plain'})
            body = event['message']
        else:
            body = json.dumps(event)
    try:
        client.request('POST', dest['path'], body=body.encode('utf-8'), headers=headers)
        with client.getresponse() as response:
            return 200 <= response.status < 300
    finally:
        client.close()


def _deliver(channels, event):
    destinations = _settings()
    delivered = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        jobs = {c: pool.submit(_send, c, destinations[c], event) for c in CHANNELS[1:]
                if c in channels and c in destinations}
        for channel, job in jobs.items():
            try:
                if job.result():
                    delivered.append(channel)
            except Exception:
                # A third-party response or exception may contain credentials.
                pass
    return delivered


def _external(channels, event):
    if not channels:
        return []
    # Hard total bound, including TLS, partial responses and slow servers.
    result = subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()), 'deliver'],
                            input=json.dumps([channels, event]).encode(), stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, check=True, timeout=4)
    return [c for c in channels if c in json.loads(result.stdout)]


def _key(eng):
    return 'notified-' + identifier(eng.key)


def _bell(eng):
    return 'bell-' + identifier(eng.key)


def _catalog_bell(eng):
    return 'bell-catalog-' + identifier(eng.key)


def _closed_guard(eng):
    return 'closed-guard-' + identifier(eng.key)


def clear(eng):
    for name, volatile in ((_key(eng), False), (_bell(eng), True),
                           (_catalog_bell(eng), True), (_closed_guard(eng), False)):
        if eng.store.path(name, volatile).exists():
            eng.store.write(name, None, volatile)


def catalog_due(eng, day):
    p = eng.row.get('active') or {}
    return bool(p.get('notify_channels') and 'problem' in p.get('notify_events', ())
                and eng.store.read(_key(eng)).get('catalog', {}).get('day') != day)


def _rebuild(eng, key, reason, when):
    """Reconstruct only the native warning. Never repeat an external delivery."""
    if reason not in REASONS or type(when) is not int:
        return False
    old = eng.store.read(key, True)
    if (old.get('reason'), old.get('time')) != (reason, when):
        alert = dict(event='problem', reason=reason, time=when, profile=eng.key[:8],
                     message=TITLES['problem'] + ' (' + reason + ')')
        if old.get('event') in ('test', 'summary'):
            alert['notice'] = old
        eng.store.write(key, alert, True)
    return True


def _guard_incident(state, job, now):
    # 0.6.6 used the shared problem slot. Bind only a warning that arose
    # during this validated, still-open transaction.
    if 'guard' not in state and state.get('problem') == 'guard_unconfirmed':
        start, when = job.get('time'), state.get('problem_at')
        if type(start) is int and type(when) is int and start <= when <= now:
            state['guard'] = dict(tx=job['restore'], time=when)
            for field in ('problem', 'problem_at', 'since'):
                state.pop(field, None)
    return state.get('guard', {})


def _local_problem(eng):
    p = eng.row.get('active') or {}
    return (not eng.row['paused'] and 'native' in p.get('notify_channels', ())
            and 'problem' in p.get('notify_events', ()) and not validate(p))


def _restore_problem(eng, state, alarm):
    # A failed local write may leave the preceding watchdog cause visible.
    # Only the owning transaction can supersede a protection warning.
    reason, when = state.get('problem'), state.get('problem_at')
    if reason == 'guard_unconfirmed' or type(when) is not int:
        return
    if alarm.get('event') == 'problem':
        if alarm.get('reason') in JOURNAL_ALERTS or alarm.get('reason') == 'guard_unconfirmed':
            return
        if type(alarm.get('time')) is not int or alarm['time'] > when:
            return
    if _rebuild(eng, _bell(eng), reason, when) and state.pop('prior_warnings', None):
        eng.store.write(_key(eng), state)


def _close_guard(eng, job):
    state = eng.store.read(_key(eng))
    guard = _guard_incident(state, job, job.get('closed', eng.now()))
    if guard and guard.get('tx') != job['restore']:
        return
    # After a crash before dispatch, reconcile can have reconstructed just
    # the local bell at the journal's original time.
    when = guard.get('time', job.get('time'))
    alarm = eng.store.read(_bell(eng), True)
    if type(when) is int and alarm.get('reason') == 'guard_unconfirmed' and alarm.get('time') == when:
        eng.store.write(_bell(eng), None, True)
        alarm = {}
    # Unlink may have succeeded on a previous pass. Only the current open
    # incident can supply a replacement, never a saved copy of the old bell.
    if _local_problem(eng):
        _restore_problem(eng, state, alarm)
    if guard:
        state.pop('guard')
        eng.store.write(_key(eng), state)


def guard_confirmed(eng, job):
    """Only invoked after verified PF and the durable confirmed journal phase."""
    try:
        _close_guard(eng, job)
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        # The confirmed operational journal still exists until we return.
        # Persist only the identity needed to finish local notification work.
        from guardops import checksum
        receipt = dict(id=eng.key, restore=job['restore'], time=job.get('time'), closed=eng.now())
        try:
            eng.store.write(_closed_guard(eng), dict(payload=receipt, digest=checksum(receipt)))
        except (OSError, ValueError):
            syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator guard notice receipt unavailable')
        else:
            syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator guard notice cleanup deferred')


def _finish_guard_notice(eng):
    from guardops import checksum
    key = _closed_guard(eng)
    if not eng.store.path(key, False).exists() or eng.guard_pending():
        return
    record = eng.store.read(key)
    job = record.get('payload')
    require(isinstance(job, dict) and record.get('digest') == checksum(job)
            and job.get('id') == eng.key and REV.fullmatch(job.get('restore', ''))
            and type(job.get('time')) is int and type(job.get('closed')) is int
            and 0 < job['time'] <= job['closed'] <= eng.now(), 'corrupt_record')
    _close_guard(eng, job)
    eng.store.write(key, None)


def _ordinary_problem(reason):
    return reason in REASONS and reason not in JOURNAL_ALERTS and reason != 'guard_unconfirmed'


def _prior_warnings(eng, state):
    """Keep exact predecessors until the next problem replaces the bell."""
    pending = state.get('local_recovery', {})
    if not isinstance(pending, dict) or (pending and pending.get('id') != eng.key):
        return []
    reason = pending.get('reason', state.get('problem'))
    when = pending.get('problem_at', state.get('problem_at', state.get('since')))
    if state.get('journal') or not _ordinary_problem(reason) or type(when) is not int:
        return []
    current = dict(id=eng.key, reason=reason, time=when)
    prior = state.get('prior_warnings', [])
    if not prior:
        return [current]
    try:
        alarm = eng.store.read(_bell(eng), True)
    except (OSError, ValueError):
        # A rebuild may have succeeded without a durable acknowledgement.
        # Keep both candidates. While unreadable, _notice cannot replace it.
        return (prior + [current])[:2]
    observed = dict(id=eng.key, reason=alarm.get('reason'), time=alarm.get('time'))
    return [observed] if observed in prior or observed == current else []


def _finish_recovery(eng, state, alarm):
    """Finish only the local half of an already committed recovery."""
    pending = state['local_recovery']
    reason, when = pending['reason'], pending['problem_at']
    closed, since = pending['closed'], pending['since']
    require(pending['id'] == eng.key and _ordinary_problem(reason) and type(pending['announce']) is bool
            and all(type(t) is int and t > 0 for t in (when, closed, since)), 'corrupt_record')
    # A failed update may leave an older cause or even the preceding
    # incident visible. Never infer ownership from a time range.
    cause, at = alarm.get('reason'), alarm.get('time')
    prior = state.get('prior_warnings', [])
    if (alarm.get('event') == 'problem' and alarm.get('profile') == eng.key[:8]
            and _ordinary_problem(cause) and type(at) is int
            and ((cause, at) == (reason, when) or dict(id=eng.key, reason=cause, time=at) in prior)):
        p = eng.row['active']
        replacement = None
        if not eng.row['paused'] and 'native' in p['notify_channels']:
            secondary = alarm.get('notice') or {}
            if (secondary.get('event') in ('test', 'summary') and type(secondary.get('time')) is int
                    and secondary['time'] >= closed):
                replacement = secondary
            elif pending['announce'] and 'recovery' in p['notify_events']:
                replacement = _message(eng, _recovery(since, closed), closed)
        eng.store.write(_bell(eng), replacement, True)
    # A missing bell or a different incident needs no further work. If this
    # acknowledgement fails, the next pass cannot overwrite a later notice.
    state.pop('local_recovery')
    state.pop('prior_warnings', None)
    eng.store.write(_key(eng), state)


def _journal_notice(eng, state, local):
    reason = eng.state.get('critical')
    if reason:
        if local and eng.store.path(eng.journal, False).exists():
            job = eng.read_journal()
            if eng.state.get('critical_tx', job['next_rev']) == job['next_rev']:
                reason = reason if reason in REASONS else 'manual_required'
                when = state.get('problem_at', state.get('since')) if state.get('problem') == reason else None
                _rebuild(eng, _bell(eng), reason, when or job.get('time'))
        return
    if (eng.store.path(eng.journal, False).exists() or eng.store.path('gate-' + eng.key, False).exists()):
        return
    # A successful console recovery need not be a new verified connection.
    # Clear only the journal incident, without an external recovery message.
    alarm = eng.store.read(_bell(eng), True)
    if state.get('journal') or state.get('problem') == 'reassign_failed':
        if alarm.get('reason') == state.get('problem'):
            eng.store.write(_bell(eng), None, True)
        for field in ('problem', 'journal', 'since', 'problem_at'):
            state.pop(field, None)
        eng.store.write(_key(eng), state)
    elif not state.get('problem') and 'local_recovery' in state:
        _finish_recovery(eng, state, alarm)
    elif not state.get('problem') and alarm.get('reason') in JOURNAL_ALERTS:
        eng.store.write(_bell(eng), None, True)
    elif local:
        _restore_problem(eng, state, alarm)


def _catalog_notice(eng, state, local):
    pending = state.get('catalog')
    if not pending:
        return
    try:
        eng.catalog.load(eng.now())
    except (ValueError, OSError):
        # Unreadable evidence cannot resolve a previously recorded incident.
        if local:
            _rebuild(eng, _catalog_bell(eng), pending.get('reason'), pending.get('time'))
        return
    if eng.store.path(_catalog_bell(eng), True).exists():
        eng.store.write(_catalog_bell(eng), None, True)
    state.pop('catalog')
    eng.store.write(_key(eng), state)


def _profile_notice(eng, state, local):
    if not eng.guard_pending():
        _journal_notice(eng, state, local)
    elif local:
        # Even the legacy shared problem slot needs a matching journal.
        # If dispatch never ran, the validated uncertain phase is evidence.
        from guardops import GuardChange
        job = GuardChange(eng).read()
        guard = _guard_incident(state, job, eng.now())
        if guard.get('tx') == job['restore']:
            _rebuild(eng, _bell(eng), 'guard_unconfirmed', guard.get('time'))
        elif job['phase'] == 'uncertain':
            _rebuild(eng, _bell(eng), 'guard_unconfirmed', job.get('time'))


def reconcile(eng):
    """Profile lock held. Restore lost bells without changing any tunnel state."""
    try:
        _finish_guard_notice(eng)
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator guard notice cleanup unavailable')
    p = eng.row.get('active') or {}
    if not p or not p.get('notify_channels') or validate(p):
        return
    local = _local_problem(eng)
    # Each handler may close its own incident. Reread committed state so a
    # failed write in one handler cannot be committed by the other.
    for restore in (_catalog_notice, _profile_notice):
        try:
            restore(eng, eng.store.read(_key(eng)), local)
        except (OSError, ValueError, TypeError, AttributeError, KeyError):
            syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator local notification unavailable')


def status(eng):
    try:
        row = eng.store.read(_key(eng)).get('last', {})
        if (type(row) is dict and row.get('event') in TITLES and type(row.get('time')) is int
                and all(type(row.get(field)) is list for field in ('delivered', 'failed'))):
            return dict(event=row['event'], time=row['time'],
                        delivered=[c for c in CHANNELS if c in row['delivered']],
                        failed=[c for c in CHANNELS if c in row['failed']])
    except (OSError, TypeError, ValueError):
        pass
    return {}


def _period(now, zone, cadence):
    today = datetime.datetime.fromtimestamp(now, ZoneInfo(zone))
    if today.hour < 8 or cadence not in ('daily', 'weekly') or (cadence == 'weekly' and today.weekday() != 0):
        return None
    end = today.replace(hour=8, minute=0, second=0, microsecond=0)
    start = end - datetime.timedelta(days=7 if cadence == 'weekly' else 1)
    return int(start.timestamp()), int(end.timestamp())


def due(eng, zone):
    """At most one digest per local date. No queue of missed digests."""
    p = eng.row.get('active')
    if not p or not p.get('notify_channels') or eng.row['paused'] or eng.state.get('critical'):
        return False
    try:
        window = _period(eng.now(), zone, p.get('notify_summary'))
        return bool(window and window[1] > eng.store.read(_key(eng)).get('summary', 0))
    except (OSError, KeyError, TypeError, ValueError):
        return False


def _summary(eng, zone, state, p):
    if not due(eng, zone):
        return None
    start, end = _period(eng.now(), zone, p['notify_summary'])
    state['summary'] = end
    counts = dict(changes=0, repairs=0, errors=0)
    for row in eng.state.get('history', []):
        if start <= row['time'] < end:
            if row['decision'] == 'confirmed':
                if row['trigger'] in ('repair', 'replace', 'rescue'):
                    counts['repairs'] += 1
                elif row['old'] != row['new']:
                    counts['changes'] += 1
            elif row['decision'] in ('manual', 'stopped', 'rejected'):
                counts['errors'] += 1
    return dict(event='summary', start=start, end=end, **counts)


def _recovery(since, now):
    event = dict(event='recovery')
    if type(since) is int and since < now:
        event['incident_seconds'] = now - since
    return event


def _transition(eng, action, error, state, now):
    """Inspect final state only, after commit/rollback. Ignore stale job attempts."""
    if action not in ('watchdog', 'activate', 'rotate', 'scheduled', 'manual', 'restore', 'recover',
                      'reassign', 'guard', 'guard_recover'):
        return None
    watch = eng.live.get('watchdog', {}) if action == 'watchdog' else {}
    reason = eng.state.get('critical') or error
    if reason in ('revision_changed', 'already_ran', 'paused', 'busy', 'activation_required'):
        return None
    if action in ('guard', 'guard_recover') and not reason and not eng.guard_pending():
        # The filter transaction already closed its own incident. Its success
        # never proves the tunnel healthy.
        return None
    if reason == 'guard_unconfirmed' and eng.store.path('guard-' + eng.key, False).exists():
        from guardops import GuardChange
        job = GuardChange(eng).read()
        guard = _guard_incident(state, job, now)
        if guard.get('tx') == job['restore']:
            return None
        state['guard'] = dict(tx=job['restore'], time=now)
        return dict(event='problem', reason=reason)
    if not reason and watch:
        if watch.get('reason') == 'grace':
            return None
        if watch.get('status') in ('manual', 'failed', 'degraded', 'unverifiable', 'cooldown'):
            reason = watch.get('reason') or watch['status']
    if reason:
        code = reason if reason in REASONS else 'operation_failed'
        if state.get('problem') != code:
            prior = _prior_warnings(eng, state) if 'native' in eng.row['active']['notify_channels'] else []
            state.pop('local_recovery', None)
            state.pop('prior_warnings', None)
            if prior and _ordinary_problem(code) and not eng.state.get('critical'):
                state['prior_warnings'] = prior
        if eng.state.get('critical'):
            state['journal'] = True
        else:
            state.pop('journal', None)
        if state.get('problem') == code:
            # Rebuild the local bell after /var loss without resending externally.
            p = eng.row['active']
            if 'native' in p['notify_channels'] and 'problem' in p['notify_events']:
                if _rebuild(eng, _bell(eng), code, state.get('problem_at', state.get('since'))):
                    state.pop('prior_warnings', None)
            return None
        state.setdefault('since', now)
        state['problem_at'] = now
        state['problem'] = code
        return dict(event='problem', reason=code)
    history = eng.state.get('history')
    latest = history[-1] if history else {}
    commit = eng.state.get('commit')
    new = commit and commit != state.get('commit') and latest.get('decision') == 'confirmed'
    if new:
        state['commit'] = commit
    verified = watch.get('status') == 'healthy' or (new and action != 'watchdog')
    repaired = new and latest.get('trigger') in ('repair', 'replace', 'rescue')
    if verified and (state.pop('problem', None) or repaired):
        state.pop('journal', None)
        state.pop('problem_at', None)
        return _recovery(state.pop('since', None), now)
    if new and action != 'watchdog' and latest.get('old') != latest.get('new'):
        return dict(event='rotation')
    return None


def _message(eng, data, now):
    event = data['event']
    data.update(time=now, profile=identifier(eng.key)[:8], message=TITLES[event])
    if event == 'problem':
        data['message'] += ' (' + data['reason'] + ')'
    if 'incident_seconds' in data:
        data['message'] += ' ({} s since first alert)'.format(data['incident_seconds'])
    if event == 'summary':
        data['message'] += ' — changes {changes}, repairs {repairs}, error records {errors}'.format(**data)
    return data


def _notice(eng, data, selected):
    """The native status bell shows the most important unresolved message."""
    key = _bell(eng)
    old = eng.store.read(key, True)
    if old.get('event') == 'problem':
        if selected and data['event'] in ('test', 'summary'):
            # Preserve the warning and show the secondary notice alongside it.
            eng.store.write(key, dict(old, notice=data), True)
            return
        if not selected:
            eng.store.write(key, None, True)
            return
    if selected:
        eng.store.write(key, data, True)


def _dispatch(eng, action, error, zone):
    p = eng.row.get('active') or {}
    channels = p.get('notify_channels', [])
    if action == 'notify_test':
        require(channels, 'notify_disabled')
    if action in ('clear', 'remove', 'release', 'baseline') and not error:
        clear(eng)
        return {}
    if not channels:
        if action in ('activate', 'notifyapply') and not error:
            clear(eng)
        return {}
    if action in ('notifyapply', 'activate') and not error and ('native' not in channels or 'problem' not in p['notify_events']):
        for name in (_bell(eng), _catalog_bell(eng)):
            if eng.store.path(name, True).exists():
                eng.store.write(name, None, True)
    if (action != 'notify_test' and eng.row['paused']) or validate(p):
        return {}
    state = eng.store.read(_key(eng))
    before = state.copy()
    now = eng.now()
    if action == 'notify_test':
        require('test' not in state or now - state['test'] >= 60, 'notify_cooldown')
        state['test'] = now
        data = dict(event='test')
    elif action == 'summary':
        data = _summary(eng, zone, state, p)
    elif action == 'catalog_warning':
        day = health.day(now, zone)
        if not catalog_due(eng, day):
            return {}
        code = error if error in REASONS else 'catalog_unusable'
        state['catalog'] = dict(day=day, reason=code, time=now)
        data = dict(event='problem', reason=code)
    else:
        data = _transition(eng, action, error, state, now)
    selected = bool(data and (data['event'] in ('test', 'summary') or data['event'] in p['notify_events']))
    reason = before.get('problem')
    if (data and data['event'] == 'recovery' and 'native' in channels and not before.get('journal')
            and _ordinary_problem(reason)):
        # Commit the cleanup together with removal of the incident, even
        # when recovery messages are disabled and the bell must be deleted.
        when = before.get('problem_at', before.get('since'))
        state['local_recovery'] = dict(id=eng.key, reason=reason, problem_at=when,
                                       since=before.get('since', when), closed=now, announce=selected)
    if selected:
        # A crash during this attempt must not report an older success as its result.
        state.pop('last', None)
    if state != before:
        # Mark attempts before any external sends, including after process restart.
        eng.store.write(_key(eng), state)
    if not data:
        return {}
    event = data['event']
    _message(eng, data, now)
    delivered = []
    if 'native' in channels:
        try:
            if action == 'catalog_warning':
                eng.store.write(_catalog_bell(eng), data, True)
            else:
                _notice(eng, data, selected)
                if event in ('problem', 'recovery'):
                    state.pop('prior_warnings', None)
            if event == 'recovery' and 'local_recovery' in state:
                state.pop('local_recovery')
                if not selected:
                    eng.store.write(_key(eng), state)
            if selected:
                delivered.append('native')
        except (OSError, ValueError, TypeError):
            if not selected:
                syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator local notice cleanup unavailable')
    if not selected:
        return {}
    external = [c for c in channels if c != 'native']
    if external:
        try:
            delivered.extend(_external(external, data))
        except (OSError, ValueError, TypeError, subprocess.SubprocessError):
            pass
    failed = [c for c in CHANNELS if c in channels and c not in delivered]
    state['last'] = dict(time=now, event=event, delivered=delivered, failed=failed)
    try:
        eng.store.write(_key(eng), state)
    except (OSError, ValueError):
        syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator notification result unknown')
        if action == 'notify_test':
            raise
        return {}
    if failed:
        syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator notification failed for ' + ', '.join(failed))
    return state['last']


def dispatch(eng, action, error='', zone='UTC'):
    """Best effort. Observability problems must not roll back a verified peer."""
    try:
        return _dispatch(eng, action, error, zone)
    except Exception as exc:
        if action == 'notify_test':
            if isinstance(exc, ValueError) and str(exc) in ('notify_cooldown', 'notify_disabled'):
                raise
            raise ValueError('notify_failed') from None
        syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator notification unavailable')
        return {}


if __name__ == '__main__' and sys.argv[1:] == ['deliver']:
    channels, event = json.loads(sys.stdin.buffer.read(8192))
    print(json.dumps(_deliver(channels, event)))

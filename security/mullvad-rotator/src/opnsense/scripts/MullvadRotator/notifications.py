"""Opt-in post-job events. No destinations, names or credentials in profile snapshots."""
import concurrent.futures
import datetime
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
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


def _files(key):
    key = identifier(key)
    return (('bell-' + key, True), ('bell-catalog-' + key, True),
            ('notified-' + key, False), ('closed-guard-' + key, False))


def _version(store, name, volatile):
    # Store.write always replaces the file. Even equal messages written in
    # the same second must be distinguishable after a lost acknowledgement.
    path = store.path(name, volatile)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError:
        # A transient lookup failure is not proof of absence. Bind the
        # same identity through an open descriptor before leaving the lock.
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
        finally:
            os.close(fd)
    return [info.st_ino, info.st_ctime_ns]


def prepare_clear(eng):
    """The history commit also authorizes cleanup of these exact records."""
    versions = {}
    for name, volatile in _files(eng.key):
        try:
            version = _version(eng.store, name, volatile)
            if version:
                versions[name] = version
        except OSError:
            syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator notice identity unavailable')
    if versions:
        eng.state['notice_reset'] = versions


def _drop(store, key, *, versions=None, local_only=False, problems_only=False):
    """Retire each file independently. Missing or superseded files are done."""
    complete = True
    for name, volatile in _files(key):
        if local_only and not volatile:
            continue
        try:
            current = _version(store, name, volatile)
            if not current or (versions is not None and current != versions.get(name)):
                continue
            replacement = None
            if problems_only:
                old = store.read(name, volatile)
                if old.get('event') != 'problem':
                    continue
                if name == 'bell-' + key and store.read('notified-' + key).get('local_recovery'):
                    # The pending recovery still needs this warning to
                    # verify ownership and may itself remain selected.
                    continue
                replacement = _secondary(old)
            store.write(name, replacement, volatile)
        except (OSError, ValueError):
            complete = False
            syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator local notice cleanup deferred')
    return complete


def _finish_clear(eng):
    versions = getattr(eng, 'state', {}).get('notice_reset')
    if not isinstance(versions, dict):
        return
    try:
        durable = eng.store.read(eng.key)
        if durable.get('notice_reset') == versions and _drop(eng.store, eng.key, versions=versions):
            durable.pop('notice_reset')
            eng.store.write(eng.key, durable)
            eng.state.pop('notice_reset')
    except (OSError, ValueError):
        syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator notice acknowledgement deferred')


def _reset_pending(eng, name, volatile=False):
    versions = getattr(eng, 'state', {}).get('notice_reset')
    try:
        return (isinstance(versions, dict) and name in versions
                and _version(eng.store, name, volatile) == versions[name])
    except OSError:
        return False


def _notification_state(eng):
    return {} if _reset_pending(eng, _key(eng)) else eng.store.read(_key(eng))


def before_reenable(eng):
    """Keep the cleanup decision when activation replaces a disabled policy."""
    if not _drop(eng.store, eng.key):
        prepare_clear(eng)
        try:
            eng.persist()
        except OSError:
            syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator prior notice cleanup unavailable')


def prepare_remove(eng):
    """Record intent before the row can disappear from the native model."""
    try:
        if any(eng.store.path(name, volatile).exists() for name, volatile in _files(eng.key)):
            eng.store.write('remove-notices-' + eng.key, dict(id=eng.key, rev=eng.row['rev']))
    except OSError:
        # Already inactive. Attempt cleanup even when no receipt can be saved.
        clear(eng)


def finish_removed(store, key):
    """The caller confirmed removal while holding the profile lock."""
    name = 'remove-notices-' + identifier(key)
    record = store.read(name)
    rev = record.get('rev')
    if record.get('id') == key and isinstance(rev, str) and REV.fullmatch(rev) and _drop(store, key):
        store.write(name, None)


def clear(eng):
    _drop(eng.store, eng.key)


def has_notices(store, key):
    records = _files(key) + (('guard-' + key, False), ('journal-' + key, False))
    for name, volatile in records:
        try:
            store.path(name, volatile).stat()
        except FileNotFoundError:
            continue
        except OSError:
            # An inconclusive lookup requires a fresh row, too. Never skip
            # the watchdog just because a bell could not be inspected.
            return True
        return True
    return False


def _opt_out(eng, p):
    if 'native' not in p['notify_channels']:
        _drop(eng.store, eng.key, local_only=True)
    elif 'problem' not in p['notify_events']:
        _drop(eng.store, eng.key, local_only=True, problems_only=True)


def catalog_due(eng, day):
    p = eng.row.get('active') or {}
    return bool(p.get('notify_channels') and 'problem' in p.get('notify_events', ())
                and _notification_state(eng).get('catalog', {}).get('day') != day)


def _stamp(eng, lineage, generation, reason, when):
    """Bind the locally stored generation to this profile and this exact observation."""
    from guardops import checksum
    return checksum([eng.key, lineage, generation, reason, when])


def _local_alert(eng, data, state, tx=None):
    """Only the local copy carries the transaction or outage identity."""
    if state and data['reason'] == 'guard_unconfirmed' and state.get('guard'):
        # A local rebuild can precede the first external attempt.
        return dict(data, time=state['guard']['time'])
    if tx:
        alert = dict(data, tx=tx)
        journal = (state.get('journal') or state.get('local_journal')) if state else None
        if isinstance(journal, dict) and journal.get('lineage'):
            alert['stamp'] = _stamp(eng, journal['lineage'], tx, data['reason'], data['time'])
        return alert
    if state and 'lineage' in state and _ordinary_problem(data['reason']):
        generation = state['generation']
        stamp = _stamp(eng, state['lineage'], generation, data['reason'], data['time'])
        return dict(data, generation=generation, stamp=stamp)
    return data


def _secondary(old):
    notice = old.get('notice') if old.get('event') == 'problem' else old
    if isinstance(notice, dict) and notice.get('event') in ('test', 'summary'):
        return notice


def _rebuild(eng, key, reason, when, *, state=None, tx=None):
    """Reconstruct only the native warning. Never repeat an external delivery."""
    if reason not in REASONS or type(when) is not int:
        return False
    old = eng.store.read(key, True)
    alert = _local_alert(eng, _message(eng, dict(event='problem', reason=reason), when), state, tx)
    if secondary := _secondary(old):
        alert['notice'] = secondary
    if old != alert:
        eng.store.write(key, alert, True)
    return True


def _guard_incident(state, job, now):
    # 0.6.6 used the shared problem slot. Bind only a warning that arose
    # during this validated, still-open transaction.
    if 'guard' not in state and not state.get('journal') and state.get('problem') == 'guard_unconfirmed':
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


def _restore_problem(eng, state, alarm, *, persist=True):
    # A failed local write may leave the preceding watchdog cause visible.
    # Only the owning transaction can supersede a protection warning.
    reason, when = state.get('problem'), state.get('problem_at', state.get('since'))
    if reason == 'guard_unconfirmed' or type(when) is not int:
        return
    if alarm.get('event') == 'problem':
        if 'tx' in alarm or alarm.get('reason') in JOURNAL_ALERTS or alarm.get('reason') == 'guard_unconfirmed':
            return
        if not _owns_warning(eng, state, alarm, reason, when):
            return
    if (_rebuild(eng, _bell(eng), reason, when, state=state)
            and state.pop('prior_warnings', None) is not None and persist):
        eng.store.write(_key(eng), state)


def _prior_guard_visible(eng, guard, alarm):
    prior = guard.get('prior')
    return (prior and alarm.get('reason') == 'guard_unconfirmed' and 'tx' not in alarm
            and alarm.get('profile') == eng.key[:8] and prior['time'] == alarm.get('time')
            and prior['version'] == _version(eng.store, _bell(eng), True))


def _guard_warning(eng, guard, alarm, when):
    return (type(when) is int and alarm.get('event') == 'problem' and alarm.get('profile') == eng.key[:8]
            and alarm.get('reason') == 'guard_unconfirmed' and 'tx' not in alarm
            and (alarm.get('time') == when or _prior_guard_visible(eng, guard, alarm)))


def _close_guard(eng, job):
    state = eng.store.read(_key(eng))
    guard = _guard_incident(state, job, job.get('closed', eng.now()))
    if guard and guard.get('tx') != job['restore']:
        return
    # After a crash before dispatch, reconcile can have reconstructed just
    # the local bell at the journal's original time.
    when = guard.get('time', job.get('time'))
    alarm = eng.store.read(_bell(eng), True)
    if _guard_warning(eng, guard, alarm, when):
        if (state.get('local_recovery', {}).get('guard_tx') == job['restore']
                and not state.get('journal') and not eng.state.get('critical')):
            # A later healthy observation supersedes this confirmed guard.
            # Replace the warning in one write, without an intervening unlink.
            state.pop('guard', None)
            _finish_recovery(eng, state, alarm, confirmed_guard=True)
            return
        alarm = _secondary(alarm)
        eng.store.write(_bell(eng), alarm, True)
        alarm = alarm or {}
    # Unlink may have succeeded on a previous pass. Only the current open
    # incident can supply a replacement, never a saved copy of the old bell.
    if guard:
        state.pop('guard')
    if not state.get('journal') and not eng.state.get('critical'):
        if not state.get('problem') and 'local_recovery' in state:
            _finish_recovery(eng, state, alarm)
            return
        if _local_problem(eng):
            _restore_problem(eng, state, alarm, persist=not guard)
    if guard:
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


def _guard_receipt(eng):
    from guardops import checksum
    record = eng.store.read(_closed_guard(eng))
    job = record.get('payload')
    require(isinstance(job, dict) and record.get('digest') == checksum(job)
            and job.get('id') == eng.key and REV.fullmatch(job.get('restore', ''))
            and type(job.get('time')) is int and type(job.get('closed')) is int
            and 0 < job['time'] <= job['closed'] <= eng.now(), 'corrupt_record')
    return job


def _next_guard(eng, old, tx, now):
    """Carry one proven, still-visible predecessor across failed replacements."""
    guard = dict(tx=tx, time=now)
    if not old:
        return guard
    try:
        receipt = _guard_receipt(eng)
        if receipt['restore'] == old.get('tx'):
            version = _version(eng.store, _bell(eng), True)
            prior = old.get('prior', {})
            if version:
                guard['prior'] = (prior if prior.get('version') == version else
                                  dict(time=old['time'], version=version))
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator prior guard notice unavailable')
    return guard


def _finish_guard_notice(eng):
    key = _closed_guard(eng)
    if not eng.store.path(key, False).exists() or eng.guard_pending():
        return
    _close_guard(eng, _guard_receipt(eng))
    eng.store.write(key, None)


def _ordinary_problem(reason):
    return reason in REASONS and reason not in JOURNAL_ALERTS and reason != 'guard_unconfirmed'


def _begin_warning(eng, state):
    """Start a new generation only for a separate incident, never for a change of cause."""
    pending = state.pop('local_recovery', {})
    previous = state.get('problem') or pending.get('reason')
    # A preceding unacknowledged write can still be visible. All generations
    # within this lineage have been closed except the one currently open.
    if 'lineage' not in state:
        state.update(lineage=secrets.token_hex(16), generation=1)
        # Preserve only exact, pre-upgrade identities. New observations never
        # extend this list, even after arbitrarily many interrupted rebuilds.
        when = state.get('problem_at', state.get('since', pending.get('problem_at')))
        if (_ordinary_problem(previous) and type(when) is int
                and (not pending or pending.get('id') == eng.key)):
            legacy = dict(id=eng.key, reason=previous, time=when)
            state['prior_warnings'] = state.get('prior_warnings', []) + [legacy]
    elif pending:
        state['generation'] += 1
    if previous:
        state.setdefault('prior_warnings', [])


def _owns_warning(eng, state, alarm, reason, when):
    cause, at = alarm.get('reason'), alarm.get('time')
    if (alarm.get('event') != 'problem' or alarm.get('profile') != eng.key[:8] or 'tx' in alarm
            or not _ordinary_problem(cause) or type(at) is not int):
        return False
    if 'stamp' in alarm or 'generation' in alarm:
        lineage, current = state.get('lineage'), state.get('generation')
        number = alarm.get('generation')
        return (isinstance(lineage, str) and REV.fullmatch(lineage) is not None
                and type(current) is int and type(number) is int and 0 < number <= current
                and alarm.get('stamp') == _stamp(eng, lineage, number, cause, at))
    # Legacy records cannot prove anything beyond their recorded cause and time.
    return (('lineage' not in state and (cause, at) == (reason, when))
            or dict(id=eng.key, reason=cause, time=at) in state.get('prior_warnings', []))


def _forget_recovery(state):
    for field in ('lineage', 'generation', 'local_recovery', 'prior_warnings'):
        state.pop(field, None)


def _recovery_bell(eng, state, alarm):
    pending = state.get('local_recovery', {})
    previous = state.get('local_journal')
    guard = state.get('guard', {})
    if (pending.get('guard_tx') and pending['guard_tx'] == guard.get('tx')
            and _guard_warning(eng, guard, alarm, guard['time'])):
        return not eng.guard_pending() and _guard_receipt(eng)['restore'] == guard['tx']
    return (_owns_warning(eng, state, alarm, pending.get('reason'), pending.get('problem_at'))
            or (pending and previous and pending.get('journal_tx') == previous.get('tx')
                and _journal_warning(eng, alarm, previous)))


def _finish_recovery(eng, state, alarm, *, confirmed_guard=False):
    """Finish only the local half of an already committed recovery."""
    pending = state['local_recovery']
    reason, when = pending['reason'], pending['problem_at']
    closed, since = pending['closed'], pending['since']
    require(pending['id'] == eng.key and _ordinary_problem(reason) and type(pending['announce']) is bool
            and all(type(t) is int and t > 0 for t in (when, closed, since)), 'corrupt_record')
    if confirmed_guard or _recovery_bell(eng, state, alarm):
        p = eng.row['active']
        replacement = None
        if 'native' in p['notify_channels']:
            secondary = alarm.get('notice') or {}
            if (secondary.get('event') in ('test', 'summary') and type(secondary.get('time')) is int
                    and secondary['time'] >= closed):
                replacement = secondary
            elif not eng.row['paused'] and pending['announce'] and 'recovery' in p['notify_events']:
                replacement = _message(eng, _recovery(since, closed), closed)
        eng.store.write(_bell(eng), replacement, True)
    # A missing bell or a different incident needs no further work. If this
    # acknowledgement fails, the next pass cannot overwrite a later notice.
    state.pop('local_journal', None)
    _forget_recovery(state)
    eng.store.write(_key(eng), state)


_WATCH_FIELDS = ('problem', 'problem_at', 'since', 'local_recovery', 'lineage', 'generation', 'prior_warnings')


def _journal_transition(eng, state, reason, now):
    """Keep the original watchdog incident separate while a journal takes precedence."""
    code = reason if reason in REASONS else 'operation_failed'
    tx = eng.state.get('critical_tx')
    marker = state.get('journal')
    journal = marker if isinstance(marker, dict) else {}
    if marker:
        # Older records marked a journal with a boolean.
        if state.get('problem') == code and journal.get('tx', tx) == tx:
            _journal_notice(eng, state, _local_problem(eng))
            return None
        watch = journal.get('watch', {})
    else:
        watch = {k: state.pop(k) for k in _WATCH_FIELDS if k in state}
    # One binding covers earlier unresolved local writes, even when a
    # storage outage spans several independent journal transactions.
    prior = journal or state.get('local_journal', {})
    lineage = prior.get('lineage') or secrets.token_hex(16)
    state.update(journal=dict(tx=tx, watch=watch, lineage=lineage), problem=code, problem_at=now, since=now)
    return dict(event='problem', reason=code)


def _resume_watch(eng, state):
    """Return the closed alert's identity without requiring a working bell."""
    marker = state.pop('journal', None)
    if not marker and state.get('problem') != 'reassign_failed':
        return None
    journal = marker if isinstance(marker, dict) else {}
    tx = journal.get('tx')
    alert = dict(tx=tx, lineage=journal.get('lineage'), reason=state.pop('problem', None),
                 time=state.pop('problem_at', state.get('since')))
    state.pop('since', None)
    watch = journal.get('watch', {})
    state.update({k: watch[k] for k in _WATCH_FIELDS if k in watch})
    # A queued worker can find the journal already gone. Neither the old
    # commit nor a confirmed console replacement is a new recovery event.
    closed = eng.state.get('closed', {}).get('tx')
    last = (eng.state.get('history') or [{}])[-1]
    if closed and closed == eng.state.get('commit') and (tx == closed or last.get('trigger') == 'reassign'):
        state['commit'] = closed
    return alert


def _journal_warning(eng, alarm, alert):
    if alarm.get('event') != 'problem' or alarm.get('profile') != eng.key[:8]:
        return False
    if 'tx' in alarm:
        # A crash before dispatch can leave only the terminal receipt to
        # identify a warning reconstructed from the validated peer journal.
        owner = alarm['tx']
        closed = eng.state.get('closed', {}).get('tx')
        if not isinstance(owner, str) or not REV.fullmatch(owner):
            return False
        lineage = alert.get('lineage')
        return (owner in (alert.get('tx'), closed) or
                (isinstance(lineage, str) and REV.fullmatch(lineage)
                 and alarm.get('stamp') == _stamp(eng, lineage, owner, alarm.get('reason'), alarm.get('time'))))
    # Legacy alerts and explicitly reviewed orphans have no transaction.
    return (not alert.get('tx') and alarm.get('reason') == alert.get('reason')
            and type(alarm.get('time')) is int and alarm['time'] == alert.get('time'))


def _journal_pending(eng):
    return eng.store.path(eng.journal, False).exists() or eng.store.path('gate-' + eng.key, False).exists()


def _journal_notice(eng, state, local):
    marker = state.get('journal')
    journal = marker if isinstance(marker, dict) else {}
    reason = eng.state.get('critical')
    if reason:
        if local and eng.store.path(eng.journal, False).exists():
            job = eng.read_journal()
            tx = job['next_rev']
            if eng.state.get('critical_tx', tx) == tx:
                reason = reason if reason in REASONS else 'manual_required'
                same = marker and journal.get('tx', tx) == tx and state.get('problem') == reason
                when = state.get('problem_at', state.get('since')) if same else job.get('time')
                # The worker may have died before dispatch. A subsequent
                # console replacement closes under a different transaction.
                # Retain this local identity without claiming an attempt.
                previous = state.get('local_journal', {})
                if not same and previous.get('tx') != tx:
                    lineage = journal.get('lineage') or previous.get('lineage') or secrets.token_hex(16)
                    state['local_journal'] = dict(tx=tx, lineage=lineage, reason=reason, time=when)
                    eng.store.write(_key(eng), state)
                _rebuild(eng, _bell(eng), reason, when, state=state, tx=tx)
        return
    if _journal_pending(eng):
        return
    # A successful console recovery need not be a new verified connection.
    # Clear only the journal incident, without an external recovery message.
    alarm = eng.store.read(_bell(eng), True)
    current = _resume_watch(eng, state)
    previous = state.get('local_journal')
    if (previous and 'local_recovery' in state and not state.get('problem') and not current
            and state['local_recovery'].get('journal_tx') == previous.get('tx')):
        _finish_recovery(eng, state, alarm)
        return
    owned = _journal_warning(eng, alarm, current or {}) or (previous and _journal_warning(eng, alarm, previous))
    if owned:
        if alarm.get('tx') and alarm['tx'] == eng.state.get('commit'):
            state['commit'] = alarm['tx']
        alarm = _secondary(alarm)
        eng.store.write(_bell(eng), alarm, True)
        alarm = alarm or {}
    if current or previous or owned:
        state.pop('local_journal', None)
        eng.store.write(_key(eng), state)
    if not state.get('problem') and 'local_recovery' in state:
        _finish_recovery(eng, state, alarm)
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
            # Bind the replacement before changing the bell, even if an old
            # guard receipt is still pending. No delivery has been attempted.
            state['guard'] = dict(_next_guard(eng, guard, job['restore'], job['time']), local_only=True)
            eng.store.write(_key(eng), state)
            _rebuild(eng, _bell(eng), 'guard_unconfirmed', job.get('time'))


def reconcile(eng):
    """Profile lock held. Restore lost bells without changing any tunnel state."""
    _finish_clear(eng)
    p = eng.row.get('active')
    if p is not None and validate(p):
        return
    if not p or not p.get('notify_channels'):
        clear(eng)
        return
    if _reset_pending(eng, _key(eng)):
        return
    _opt_out(eng, p)
    try:
        _finish_guard_notice(eng)
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator guard notice cleanup unavailable')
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
        row = _notification_state(eng).get('last', {})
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
        return bool(window and window[1] > _notification_state(eng).get('summary', 0))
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
            if not guard.get('local_only'):
                return None
            state['guard'] = {key: value for key, value in guard.items() if key != 'local_only'}
        else:
            state['guard'] = _next_guard(eng, guard, job['restore'], now)
        return dict(event='problem', reason=reason)
    if eng.state.get('critical'):
        return _journal_transition(eng, state, reason, now)
    if not reason and watch:
        if watch.get('reason') == 'grace':
            return None
        if watch.get('status') in ('manual', 'failed', 'degraded', 'unverifiable', 'cooldown'):
            reason = watch.get('reason') or watch['status']
    if reason:
        code = reason if reason in REASONS else 'operation_failed'
        if state.get('problem') == code:
            # Rebuild the local bell after /var loss without resending externally.
            p = eng.row['active']
            if 'native' in p['notify_channels'] and 'problem' in p['notify_events']:
                _restore_problem(eng, state, eng.store.read(_bell(eng), True), persist=False)
            return None
        if _ordinary_problem(code):
            _begin_warning(eng, state)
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


def _notice(eng, data, selected, state):
    """The native status bell shows the most important unresolved message."""
    key = _bell(eng)
    old = {} if _reset_pending(eng, key, True) else eng.store.read(key, True)
    if old.get('event') == 'problem':
        if data['event'] == 'recovery' and not _recovery_bell(eng, state, old):
            return False
        if selected and data['event'] in ('test', 'summary'):
            # Do not copy a proven, closed predecessor to a new file.
            retired = _prior_guard_visible(eng, state.get('guard', {}), old) and not eng.guard_pending()
            eng.store.write(key, data if retired else dict(old, notice=data), True)
            return True
        if not selected:
            eng.store.write(key, None, True)
            return True
    if selected:
        if data['event'] == 'problem':
            journal = state.get('journal')
            tx = journal.get('tx') if isinstance(journal, dict) else None
            data = _local_alert(eng, data, state, tx)
            if secondary := _secondary(old):
                data = dict(data, notice=secondary)
        eng.store.write(key, data, True)
    return True


def _dispatch(eng, action, error, zone):
    p = eng.row.get('active') or {}
    channels = p.get('notify_channels', [])
    if action == 'notify_test':
        require(channels, 'notify_disabled')
    if action in ('clear', 'remove', 'release', 'baseline') and not error:
        if action == 'clear' and 'notice_reset' in eng.state:
            _finish_clear(eng)
        elif action == 'remove' and eng.store.path('remove-notices-' + eng.key, False).exists():
            finish_removed(eng.store, eng.key)
        else:
            clear(eng)
        return {}
    _finish_clear(eng)
    if not channels:
        if action in ('activate', 'notifyapply') and not error:
            clear(eng)
        return {}
    if action in ('notifyapply', 'activate') and not error:
        _opt_out(eng, p)
    if (action != 'notify_test' and eng.row['paused']) or validate(p):
        return {}
    state = _notification_state(eng)
    resumed = state.get('journal') and not eng.state.get('critical') and action in (
        'watchdog', 'activate', 'rotate', 'scheduled', 'manual', 'restore', 'recover', 'reassign')
    if resumed:
        if eng.guard_pending() or _journal_pending(eng):
            return {}
        # A local cleanup error must not suppress a new external attempt.
        state['local_journal'] = _resume_watch(eng, state)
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
    if data and data['event'] == 'recovery' and not before.get('journal') and _ordinary_problem(reason):
        # Commit the cleanup together with removal of the incident, even
        # when recovery messages are disabled and the bell must be deleted.
        when = before.get('problem_at', before.get('since'))
        state['local_recovery'] = dict(id=eng.key, reason=reason, problem_at=when,
                                       since=before.get('since', when), closed=now,
                                       announce=selected and 'native' in channels)
        # Only a recovery observed after this transaction may replace its
        # warning. A successful journal rebuild supersedes older recoveries.
        for field, name in (('guard', 'guard_tx'), ('local_journal', 'journal_tx')):
            if tx := state.get(field, {}).get('tx'):
                state['local_recovery'][name] = tx
    if selected:
        # A crash during this attempt must not report an older success as its result.
        state.pop('last', None)
    if resumed or state != before:
        # Mark attempts before any external sends, including after process restart.
        eng.store.write(_key(eng), state)
    if not data:
        return {}
    event = data['event']
    _message(eng, data, now)
    delivered = []
    if 'native' in channels:
        try:
            written = True
            if action == 'catalog_warning':
                eng.store.write(_catalog_bell(eng), data, True)
            else:
                written = _notice(eng, data, selected, state)
                if event == 'problem' and _ordinary_problem(data['reason']):
                    state.pop('prior_warnings', None)
            if event == 'recovery' and 'local_recovery' in state:
                _forget_recovery(state)
                if not selected:
                    eng.store.write(_key(eng), state)
            if selected and written:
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

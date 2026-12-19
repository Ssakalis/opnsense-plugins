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
import ownership
from storage import BoundRecord, Deadline, identifier, require, REV

DEFAULTS = {'notify_channels': [], 'notify_events': ['problem', 'recovery'], 'notify_summary': 'off'}
CHANNELS = ('native', 'ntfy', 'gotify', 'webhook')
EVENTS = ('problem', 'recovery', 'rotation')
GATE_ALERTS = {'gate_unconfirmed', 'gate_states', 'gate_scope'}
RELAY_ALERTS = {'relay_removed', 'relay_identity_changed'}
ROTATION_ACTIONS = {'activate', 'rotate', 'scheduled', 'manual', 'restore'}
TUNNEL_ACTIONS = ROTATION_ACTIONS | {'watchdog', 'recover', 'reassign'}
JOURNAL_ALERTS = GATE_ALERTS | {'reassign_failed'}
CONFIG = Path('/conf/mullvadrotator/notifications.json')
TITLES = {
    'problem': 'Attention required', 'recovery': 'Connection verified again',
    'rotation': 'Server changed', 'summary': 'Activity summary', 'test': 'Test notification',
}
# Restrict outgoing data to this fixed vocabulary even on unexpected worker errors.
REASONS = {
    *JOURNAL_ALERTS, 'wg_device_missing', 'guard_required', 'guard_scope', 'guard_unconfirmed', 'guard_restored',
    *RELAY_ALERTS, 'ownership_unknown', 'catalog_ambiguous',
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
    return (('bell-' + key, True), ('bell-catalog-' + key, True), ('rebuilt-guard-' + key, True),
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
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        except FileNotFoundError:
            return None
        try:
            info = os.fstat(fd)
        finally:
            os.close(fd)
    return [info.st_ino, info.st_ctime_ns]


def prepare_clear(eng, *, disabled=False):
    """Bind deferred cleanup to the exact records present before the commit."""
    versions = {}
    for name, volatile in _files(eng.key):
        try:
            version = _version(eng.store, name, volatile)
        except OSError:
            if disabled:
                # The old policy already retired this file. Unlink under the
                # profile lock while no new notice can exist. If neither an
                # identity nor removal is possible, keep the policy disabled.
                eng.store.write(name, None, volatile)
                continue
            # Retry once under the profile lock. A second inconclusive lookup
            # aborts before changing history or an earlier cleanup request.
            version = _version(eng.store, name, volatile)
        if version is not None:
            versions[name] = version
    eng.state['notice_reset'] = versions


def _drop(store, key, *, versions=None, local_only=False, problems_only=False):
    """Retire each file independently. Missing or superseded files are done."""
    complete = True
    for name, volatile in _files(key):
        if (local_only and not volatile) or (versions is not None and name not in versions):
            continue
        try:
            current = _version(store, name, volatile)
            if not current or (versions is not None and current != versions.get(name)):
                continue
            replacement = None
            if problems_only and name != 'rebuilt-guard-' + key:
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
    return (isinstance(versions, dict) and name in versions
            and _version(eng.store, name, volatile) == versions[name])


def _notification_state(eng):
    return {} if _reset_pending(eng, _key(eng)) else eng.store.read(_key(eng))


def before_reenable(eng):
    """Keep the cleanup decision when activation replaces a disabled policy."""
    if not _drop(eng.store, eng.key):
        prepare_clear(eng, disabled=True)
        eng.persist()


def _removal_files(key, *, notices_only=False):
    files = {name: (name, volatile) for name, volatile in _files(key)}
    if not notices_only:
        # The profile files have the same basename in two different directories.
        files.update(durable=(key, False), runtime=(key, True), alarm=('alert-' + key, True))
    return files


def prepare_remove(eng):
    """Snapshot only this released profile's records before the model change."""
    versions = {}
    for label, (name, volatile) in _removal_files(eng.key).items():
        try:
            versions[label] = _version(eng.store, name, volatile)
        except OSError:
            # Even when a notice cannot be opened, its directory entry may
            # identify the inode. Never infer ownership from a name alone.
            path = eng.store.path(name, volatile)
            with os.scandir(path.parent) as entries:
                versions[label] = next((entry.inode() for entry in entries if entry.name == path.name), None)
    eng.store.write('remove-notices-' + eng.key, dict(id=eng.key, rev=eng.row['rev'], versions=versions))


def finish_removed(store, key, alert=None):
    """The caller confirmed model absence while holding the profile lock."""
    receipt = 'remove-notices-' + identifier(key)
    record = store.read(receipt)
    rev = record.get('rev')
    if record.get('id') != key or not isinstance(rev, str) or not REV.fullmatch(rev):
        return
    if any(_version(store, prefix + key, False) for prefix in ('journal-', 'gate-', 'guard-')):
        return
    legacy = set(record) == {'id', 'rev'}
    versions = {} if legacy else record.get('versions')
    require(isinstance(versions, dict), 'corrupt_record')
    complete = True
    for label, (name, volatile) in _removal_files(key, notices_only=legacy).items():
        prior = versions.get(label)
        if not legacy and not prior:
            continue
        try:
            current = _version(store, name, volatile)
            if not current:
                continue
            if legacy or type(prior) is int:
                # A legacy notice must strictly predate the intent. With
                # inode evidence, a shared filesystem tick is acceptable.
                intent = _version(store, receipt, False)
                if not intent or current[1] > intent[1]:
                    continue
                if (legacy and current[1] == intent[1]) or (not legacy and current[0] != prior):
                    continue
            elif current != prior:
                continue
            store.write(name, None, volatile)
        except (OSError, ValueError, Deadline):
            complete = False
            if label == 'alarm' and alert:
                alert(key, 'alert_cache_failed')
            else:
                syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator profile cleanup deferred')
    if complete:
        store.write(receipt, None)


def clear(eng):
    _drop(eng.store, eng.key)


def has_profile_records(store, key):
    records = _files(key) + (('guard-' + key, False), ('journal-' + key, False),
                             ('remove-notices-' + key, False), (key, False), (key, True))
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
    if not p.get('notify_channels') or 'problem' not in p.get('notify_events', ()):
        return False
    try:
        state = _notification_state(eng)
        if 'catalog' not in state:
            return True
        return datetime.date.fromisoformat(state['catalog']['day']).isoformat() != day
    except (OSError, KeyError, TypeError, ValueError):
        # An unreadable attempt is not evidence that the first send is still due.
        return False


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
        journal = state.get('journal') if state else None
        if state and not isinstance(journal, dict):
            journal = state.get('local_journal')
        if isinstance(journal, dict) and journal.get('lineage'):
            alert['stamp'] = _stamp(eng, journal['lineage'], tx, data['reason'], data['time'])
        return alert
    if state and 'lineage' in state and _ordinary_problem(data['reason'], state):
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
        _write_bell(eng, key, alert, state)
        if reason == 'guard_unconfirmed' and state and state.get('guard'):
            _remember_guard(eng, state['guard'], rebuilt=True)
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
        if not _owns_warning(eng, state, alarm, reason, when):
            return
    if (_rebuild(eng, _bell(eng), reason, when, state=state)
            and state.pop('prior_warnings', None) is not None and persist):
        eng.store.write(_key(eng), state)


def _guard_snapshot(guard, version):
    """Keep only the identity still on disk, even after several failed replacements."""
    if not version:
        return {}
    prior = guard.get('prior', {})
    return prior if prior.get('version') == version else dict(time=guard['time'], version=version)


def _guard_candidate(eng, guard, info):
    # Rename may change ctime. The closed temporary file keeps its inode
    # and modification time across publication in the same directory.
    from guardops import checksum
    return checksum([eng.key, guard['tx'], guard['time'], info.st_dev, info.st_ino, info.st_mtime_ns])


def _write_bell(eng, key, data, state):
    if data.get('reason') != 'guard_unconfirmed' or not state or not state.get('guard'):
        eng.store.write(key, data, True)
        return

    def bind(path):
        # A crash can occur inside replace, before the final version is known.
        # Keep the last rebuild stamp while its file may still be visible.
        name = 'rebuilt-guard-' + eng.key
        proof = eng.store.read(name, True)
        proof['candidate'] = _guard_candidate(eng, state['guard'], path.lstat())
        eng.store.write(name, proof, True)

    eng.store.write(key, BoundRecord(data, bind), True)


def _remember_guard(eng, guard, *, rebuilt=False):
    """Keep the published identity even if the later confirmation cannot update it."""
    from guardops import checksum
    try:
        version = _published_guard(eng, guard).get('version')
        if version:
            if not rebuilt:
                guard['prior'] = dict(time=guard['time'], version=version)
            # Bind the local file before any external attempt. Neither a
            # restart nor a lost delivery acknowledgement changes this proof.
            stamp = checksum([eng.key, guard['tx'], guard['time'], version])
            eng.store.write('rebuilt-guard-' + eng.key, dict(stamp=stamp), True)
            return True
    except (OSError, ValueError):
        syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator guard notice identity unavailable')


def _published_guard(eng, guard):
    """Recover only a file bound at publication or a verified local rebuild."""
    from guardops import checksum
    version = _version(eng.store, _bell(eng), True)
    if not version or not guard:
        return {}
    prior = guard.get('prior', {})
    if prior.get('version') == version:
        return prior
    proof = eng.store.read('rebuilt-guard-' + eng.key, True)
    if proof.get('stamp') == checksum([eng.key, guard['tx'], guard['time'], version]):
        return dict(time=guard['time'], version=version)
    if 'candidate' in proof:
        info = eng.store.path(_bell(eng), True).lstat()
        if ([info.st_ino, info.st_ctime_ns] == version
                and proof['candidate'] == _guard_candidate(eng, guard, info)):
            return dict(time=guard['time'], version=version)
    return {}


def _guard_warning(eng, guard, alarm, job):
    # An unrecorded attempt cannot own another warning in the same second.
    when = guard.get('time')
    if (type(when) is not int or alarm.get('event') != 'problem' or alarm.get('profile') != eng.key[:8]
            or alarm.get('reason') != 'guard_unconfirmed' or 'tx' in alarm):
        return False
    version = job.get('version')
    if 'prior' in guard and 'deferred' not in guard:
        published = _published_guard(eng, guard)
        return (bool(published) and alarm.get('time') == published['time']
                and ('version' not in job or version == published['version']))
    if 'deferred' in guard or alarm.get('time') != when:
        prior = guard.get('deferred', guard.get('prior'))
        if not prior or alarm.get('time') != prior['time'] or ('version' in job and version != prior['version']):
            return False
        version = prior['version']
    if version is None:
        # A live transaction or an older receipt has no version field.
        return 'version' not in job
    return version == _version(eng.store, _bell(eng), True)


def _forget_rebuilt_guard(eng):
    key = 'rebuilt-guard-' + eng.key
    if eng.store.path(key, True).exists():
        eng.store.write(key, None, True)


def _close_guard(eng, job):
    state = eng.store.read(_key(eng))
    guard = _guard_incident(state, job, job.get('closed', eng.now()))
    if guard and guard.get('tx') != job['restore']:
        return
    # After a crash before dispatch, reconcile can have reconstructed just
    # the local bell at the journal's original time.
    alarm = eng.store.read(_bell(eng), True)
    if _guard_warning(eng, guard, alarm, job):
        if (state.get('local_recovery', {}).get('guard_tx') == job['restore']
                and not state.get('journal') and not eng.state.get('critical')):
            # A later healthy observation supersedes this confirmed guard.
            # Replace the warning in one write, without an intervening unlink.
            state.pop('guard', None)
            _finish_recovery(eng, state, alarm, confirmed_guard=True)
            _forget_rebuilt_guard(eng)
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
            _forget_rebuilt_guard(eng)
            return
        if _local_problem(eng):
            _restore_problem(eng, state, alarm, persist=not guard)
    if guard:
        eng.store.write(_key(eng), state)
    _forget_rebuilt_guard(eng)


def guard_confirmed(eng, job):
    """Only invoked after verified PF and the durable confirmed journal phase."""
    try:
        _close_guard(eng, job)
        return
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator guard notice cleanup deferred')
    # The confirmed operational journal still exists until we return.
    from guardops import checksum
    # A clock correction can put wall time before the saved transaction.
    # Keep the original event and defer both copies until the clock catches up.
    started, now = job.get('time'), eng.now()
    receipt = dict(id=eng.key, restore=job['restore'], time=started,
                   closed=max(started, now) if type(started) is int else now)
    try:
        receipt['version'] = _version(eng.store, _bell(eng), True)
    except OSError:
        # Unlike a legacy receipt, this one must never match by content alone.
        receipt['version_unknown'] = True
        syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator guard notice identity unavailable')
    backup = None
    try:
        eng.store.write(_closed_guard(eng), dict(payload=receipt, digest=checksum(receipt)))
    except (OSError, ValueError):
        syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator guard notice receipt unavailable')
        # A failed replacement can leave an older receipt in place. Authorize
        # the fallback only for this exact file or its confirmed absence.
        try:
            receipt['replaced'] = _version(eng.store, _closed_guard(eng), False)
        except OSError:
            pass
        backup = dict(payload=receipt, digest=checksum(receipt))
    try:
        # A later confirmation can replace an unreadable receipt. Keep the
        # visible file's identity on this transaction until it is superseded.
        state = eng.store.read(_key(eng))
        guard = _guard_incident(state, job, receipt['closed'])
        if guard.get('tx') == job['restore']:
            if 'version' in receipt and 'prior' not in guard:
                guard['deferred'] = _guard_snapshot(guard, receipt['version'])
            elif 'version' in receipt:
                guard['deferred'] = _published_guard(eng, guard)
                guard.pop('prior')
            if backup:
                guard['receipt'] = backup
            eng.store.write(_key(eng), state)
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator guard notice binding unavailable')


def _guard_receipt(eng, guard):
    from guardops import checksum
    key = _closed_guard(eng)
    record = guard.get('receipt')
    if not record or _version(eng.store, key, False) not in (None, record['payload'].get('replaced')):
        record = eng.store.read(key)
    job = record.get('payload')
    require(isinstance(job, dict) and record.get('digest') == checksum(job)
            and job.get('id') == eng.key and REV.fullmatch(job.get('restore', ''))
            and (not guard or guard.get('tx') == job['restore'])
            and type(job.get('time')) is int and type(job.get('closed')) is int
            and job['time'] > 0 and job['closed'] > 0, 'corrupt_record')
    if job['closed'] < job['time']:
        # Older writers saved the raw wall time. Only repair an inversion
        # with independent proof of this exact deferred guard and bell.
        # A filter reload may have taken time before the warning was raised.
        version, warned = job.get('version'), guard.get('time')
        require(type(warned) is int and job['time'] <= warned
                and isinstance(version, list) and len(version) == 2
                and all(type(value) is int for value in version)
                and guard.get('deferred') == dict(time=warned, version=version), 'corrupt_record')
        job = dict(job, closed=warned)
    require(job['time'] <= job['closed'] <= eng.now(), 'corrupt_record')
    if job.get('version_unknown'):
        require('version' not in job, 'corrupt_record')
        job = dict(job, version=_published_guard(eng, guard).get('version'))
    return job


def _next_guard(eng, old, tx, now):
    """Carry one proven, still-visible predecessor across failed replacements."""
    # Even a first publication may lose its acknowledgement. Require
    # version evidence rather than matching a later file by timestamp.
    guard = dict(tx=tx, time=now, prior={})
    if not old:
        return guard
    if 'deferred' in old:
        if old['deferred']:
            guard['prior'] = old['deferred']
        return guard
    if 'prior' in old:
        # A receipt can describe a replacement seen at confirmation. Only
        # the publication or a local rebuild can identify our own file.
        guard['prior'] = old['prior']
        try:
            if published := _published_guard(eng, old):
                guard['prior'] = published
        except (OSError, ValueError, TypeError, KeyError):
            syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator prior guard notice unavailable')
        return guard
    try:
        # Older records and failed writes may leave only the validated receipt.
        receipt = _guard_receipt(eng, old)
        version = receipt['version'] if 'version' in receipt else _version(eng.store, _bell(eng), True)
        if version:
            guard['prior'] = _guard_snapshot(old, version)
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        try:
            if published := _published_guard(eng, old):
                guard['prior'] = published
        except (OSError, ValueError, TypeError, KeyError):
            pass
        syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator prior guard notice unavailable')
    return guard


def _finish_guard_notice(eng, state):
    key = _closed_guard(eng)
    guard = state.get('guard', {})
    present = eng.store.path(key, False).exists()
    if not present and not guard.get('receipt'):
        return state
    _close_guard(eng, _guard_receipt(eng, guard))
    if present:
        eng.store.write(key, None)
    return eng.store.read(_key(eng))


def _ordinary_problem(reason, state=None):
    if reason in GATE_ALERTS and state:
        tx = state.get('abandoned_gate')
        return isinstance(tx, str) and REV.fullmatch(tx) is not None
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
            or type(at) is not int):
        return False
    if 'stamp' in alarm or 'generation' in alarm:
        lineage, current = state.get('lineage'), state.get('generation')
        number = alarm.get('generation')
        # A failed publication can leave the gate warning of an already
        # closed generation on disk. Its exact stamp still identifies it.
        return (isinstance(lineage, str) and REV.fullmatch(lineage) is not None
                and type(current) is int and type(number) is int and 0 < number <= current
                and (_ordinary_problem(cause, state) or (cause in GATE_ALERTS and number < current))
                and alarm.get('stamp') == _stamp(eng, lineage, number, cause, at))
    # Legacy records cannot prove anything beyond their recorded cause and time.
    return _ordinary_problem(cause) and (
        ('lineage' not in state and (cause, at) == (reason, when))
        or dict(id=eng.key, reason=cause, time=at) in state.get('prior_warnings', []))


def _forget_recovery(state):
    for field in ('lineage', 'generation', 'local_recovery', 'prior_warnings', 'abandoned_gate', 'relay_warning'):
        state.pop(field, None)


def _recovery_bell(eng, state, alarm):
    pending = state.get('local_recovery', {})
    previous = state.get('local_journal')
    guard = state.get('guard', {})
    if (pending.get('guard_tx') and pending['guard_tx'] == guard.get('tx')
            and alarm.get('reason') == 'guard_unconfirmed' and not eng.guard_pending()):
        return _guard_warning(eng, guard, alarm, _guard_receipt(eng, guard))
    return (_owns_warning(eng, state, alarm, pending.get('reason'), pending.get('problem_at'))
            or (pending and previous and pending.get('journal_tx') == previous.get('tx')
                and _journal_warning(eng, alarm, previous)))


def _finish_recovery(eng, state, alarm, *, confirmed_guard=False):
    """Finish only the local half of an already committed recovery."""
    pending = state['local_recovery']
    reason, when = pending['reason'], pending['problem_at']
    closed, since = pending['closed'], pending['since']
    require(pending['id'] == eng.key and _ordinary_problem(reason, state) and type(pending['announce']) is bool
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


_WATCH_FIELDS = ('problem', 'problem_at', 'since', 'local_recovery', 'lineage', 'generation', 'prior_warnings',
                 'abandoned_gate', 'relay_warning')


def _journal_watch(journal):
    watch = journal.get('watch', {})
    return {k: watch[k] for k in _WATCH_FIELDS if k in watch}


def _journal_transition(eng, state, reason, now):
    """Keep the original watchdog incident separate while a journal takes precedence."""
    code = reason if reason in REASONS else 'operation_failed'
    tx = eng.state.get('critical_tx')
    marker = state.get('journal')
    if marker is True and tx and tx == getattr(eng, 'started_reassign', None):
        # A new root transaction proves that the previous one closed,
        # even if persisting its local cleanup failed. A console child or
        # a queued recovery of the original journal has no such proof.
        state['local_journal'] = _resume_watch(eng, state)
        marker = None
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


def _relay_stamp(eng, state, identity):
    """Keep first observations distinct from those following an aborted gate."""
    return ownership.digest([eng.key, state['commit'], state.get('abandoned_gate', 'direct'), identity,
                             state['lineage'], state['generation'], state['problem'], state['problem_at']])


def relay_identity(eng, receipt):
    """Missing ownership prevents silent retirement, never the original alert."""
    good = eng.state.get('good')
    binding = eng.state.get('relay_binding')
    commit = eng.state.get('commit')
    if (isinstance(commit, str) and REV.fullmatch(commit) and good and good == eng.state.get('managed')
            and isinstance(receipt, dict) and isinstance(receipt.get('tx'), str) and REV.fullmatch(receipt['tx'])
            and receipt.get('peer') == ownership.digest(good) and isinstance(binding, dict)
            and ownership.valid(binding.get('names'))
            and binding.get('scope') == ownership.scope(eng.row, eng.row['active'], good, commit)):
        return ownership.digest([eng.key, commit, receipt['peer'], binding['names']])
    return None


def confirmed_replacement(eng):
    """Carry one source across verified changes of the same confirmed peer."""
    prior = eng.state.get('closed')
    proof = prior.get('replaced') if isinstance(prior, dict) else None
    if (isinstance(proof, dict) and prior.get('restored_commit', prior.get('tx')) == eng.state.get('commit')
            and proof.get('target') and proof['target'] == relay_identity(eng, prior)):
        return proof
    return None


def replacement_origin(eng):
    """Keep one proven source while an earlier local relay warning is still open."""
    receipt = eng.state.get('closed')
    source = relay_identity(eng, receipt)
    if not source:
        return None
    current = dict(commit=eng.state['commit'], source=source)
    previous = confirmed_replacement(eng)
    try:
        version = _version(eng.store, _key(eng), False)
        if version:
            current['notice_version'] = version
        if previous:
            # The next reassignment may beat reconciliation. Keep the original
            # source only across a verified intermediate peer.
            state = _notification_state(eng)
            if isinstance(state.get('journal'), dict):
                # Until local cleanup succeeds the first warning may still
                # be held behind a resumed journal. Keep its outer commit.
                state = dict(_journal_watch(state['journal']), commit=state.get('commit'))
            if state.get('problem') in RELAY_ALERTS:
                when = _replacement_time(eng, state, receipt)
                if type(when) is int and when > 0:
                    return dict(previous, notice_version=version)
    except (OSError, ValueError, TypeError, KeyError):
        # An unchanged unreadable record can still need that same source.
        # Cleanup itself always requires the complete alert stamp.
        if previous and current.get('notice_version') and current['notice_version'] == previous.get('notice_version'):
            return previous
        syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator prior relay notice unavailable')
    return current


def _bind_relay(eng, state, action, *, first=False):
    """Bind an observation by the watchdog or the active-peer check in rotate."""
    if 'relay_warning' in state or not all(k in state for k in ('lineage', 'generation', 'problem_at')):
        return
    closed = eng.state.get('closed')
    identity = relay_identity(eng, closed)
    if not identity or (action != 'watchdog' and
                        getattr(eng, 'relay_diagnosis', None) != (action, state['problem'], identity)):
        return
    commit = eng.state['commit']
    if 'abandoned_gate' in state:
        if state.get('commit') != commit or closed['tx'] != state['abandoned_gate']:
            return
    elif closed.get('restored_commit', closed['tx']) != commit or (not first and state.get('commit') != commit):
        return
    # A previous rotation's notification may be missing. Only a fresh
    # incident can adopt the proven commit, never an older open warning.
    state['commit'] = commit
    state['relay_warning'] = _relay_stamp(eng, state, identity)


def _replacement_time(eng, state, receipt):
    """Match both ends of a confirmed reassignment to the original observation."""
    prior = receipt.get('replaced')
    if prior is None and state.get('problem') in GATE_ALERTS:
        # A pre-upgrade gate warning can still use the original history proof.
        last = next((row for row in reversed(eng.state.get('history', [])) if row.get('decision') == 'confirmed'), {})
        return last.get('time') if last.get('trigger') == 'reassign' else None
    if (not isinstance(prior, dict) or prior.get('commit') != state['commit'] or not prior.get('source')
            or not prior.get('target') or prior['target'] != relay_identity(eng, receipt)):
        return None
    # A later aborted gate during a pause can change the terminal transaction
    # without changing the committed peer. The stamp binds the original gate.
    if state['problem'] in RELAY_ALERTS and (not state.get('relay_warning')
            or state['relay_warning'] != _relay_stamp(eng, state, prior['source'])):
        return None
    return prior.get('time')


def _retire_gate(eng, state):
    """A verified retry may have closed without a notification worker."""
    reason = state.get('problem')
    if reason not in GATE_ALERTS | RELAY_ALERTS or not _ordinary_problem(reason, state):
        return
    receipt = eng.state.get('closed')
    closed = receipt.get('tx') if isinstance(receipt, dict) else None
    if closed and receipt.get('restored_commit') and confirmed_replacement(eng):
        closed = receipt['restored_commit']
    if not closed or closed != eng.state.get('commit') or not state.get('commit') or state['commit'] == closed:
        return
    when = _replacement_time(eng, state, receipt)
    if type(when) is int and when > 0:
        # A console recovery or missing attempt marker cannot authorize a
        # delivery. Only retire our own stamped local warning.
        state['commit'] = closed
        state['local_recovery'] = dict(id=eng.key, reason=state.pop('problem'), problem_at=state.pop('problem_at'),
                                       since=state.pop('since'), closed=when, announce=False)


def _resume_watch(eng, state):
    """Return the closed alert's identity without requiring a working bell."""
    marker = state.pop('journal', None)
    if not marker and state.get('problem') != 'reassign_failed':
        _retire_gate(eng, state)
        return None
    journal = marker if isinstance(marker, dict) else {}
    tx = journal.get('tx')
    receipt = eng.state.get('closed', {})
    closed = receipt.get('tx')
    previous = state.get('local_journal', {})
    lineage = journal.get('lineage') or previous.get('lineage')
    alert = dict(tx=tx, lineage=lineage, reason=state.pop('problem', None),
                 time=state.pop('problem_at', state.get('since')))
    if marker is True or journal.get('legacy'):
        alert['legacy'] = True
    if marker is True:
        owners = (_notice_owners(eng.state.get('pending_notice_owners'))
                  or legacy_journal_owners(eng))
        if owners:
            alert['notice_owners'] = owners
            # A failed resume may have changed only the local cause. Preserve
            # its proven owner before replacing the old local record.
            if previous.get('tx') in owners:
                alert['tx'] = previous['tx']
    state.pop('since', None)
    state.update(_journal_watch(journal))
    _retire_gate(eng, state)
    # A queued worker can find the journal already gone. Neither the old
    # commit nor a confirmed console replacement is a new recovery event.
    last = (eng.state.get('history') or [{}])[-1]
    if closed and closed == eng.state.get('commit') and (tx == closed or last.get('trigger') == 'reassign'):
        state['commit'] = closed
    return alert


def _notice_owners(owners):
    if isinstance(owners, list) and len(owners) <= 2 and all(isinstance(t, str) and REV.fullmatch(t) for t in owners):
        return owners
    return []


def legacy_journal_owners(eng):
    """0.6.13 recorded parent owners, but a direct resume left only its own ID."""
    commit = eng.state.get('commit')
    receipt = eng.state.get('closed')
    if not commit or not isinstance(receipt, dict) or receipt.get('tx') != commit:
        return []
    if 'notice_owners' in receipt:
        return _notice_owners(receipt.get('notice_owners'))
    # A rotation can carry the replacement proof forward, even in the same
    # second. Only the held reassignment discarded the previous peer.
    if not eng.row.get('active') or eng.state.get('previous'):
        return []
    proof = confirmed_replacement(eng)
    if not proof or type(proof.get('time')) is not int or proof['time'] != eng.state.get('changed'):
        return []
    try:
        alarm = eng.store.read(_bell(eng), True)
    except (OSError, ValueError):
        # Keep the candidate until both the bell and its marker are readable.
        return [commit]
    return [commit] if alarm.get('tx') == commit else []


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
        owners = alert.get('notice_owners')
        if not owners and alert.get('legacy') and not alert.get('tx'):
            # The old writer could already have retired the boolean marker
            # before failing to remove the bell. Its local marker has no ID.
            owners = eng.state.get('pending_notice_owners')
        return (owner in (alert.get('tx'), closed) or
                (owner in _notice_owners(owners) and alarm.get('reason') == alert.get('reason')
                 and type(alarm.get('time')) is int and alarm['time'] == alert.get('time')) or
                (isinstance(lineage, str) and REV.fullmatch(lineage)
                 and alarm.get('stamp') == _stamp(eng, lineage, owner, alarm.get('reason'), alarm.get('time'))))
    # Legacy alerts and explicitly reviewed orphans have no transaction.
    return ((not alert.get('tx') or alert.get('legacy')) and alarm.get('reason') == alert.get('reason')
            and type(alarm.get('time')) is int and alarm['time'] == alert.get('time'))


def _journal_pending(eng):
    return eng.store.path(eng.journal, False).exists() or eng.store.path('gate-' + eng.key, False).exists()


def journal_owners(eng, job):
    """Keep the two possible 0.6.11 owners across any number of console retries."""
    if job.get('trigger') != 'reassign' or job.get('id') != eng.key or not job.get('gate'):
        return []
    parent = job.get('parent')
    if parent and (parent.get('id'), parent.get('rev'), parent.get('gate')) == (eng.key, job['rev'], job['gate']):
        # The old writer used the current job at boot, which could already
        # be a child. Later local rebuilds carry a lineage stamp instead.
        owners = _notice_owners(parent.get('notice_owners'))
        tx = parent.get('next_rev')
        if not isinstance(tx, str) or not REV.fullmatch(tx):
            return []
        return owners if tx in owners or len(owners) == 2 else owners + [tx]
    elif not parent and job.get('abandoned_child'):
        # A canceled, unwritten child restores its flattened parent.
        return _notice_owners(job.get('notice_owners'))
    return []


def _rebuild_journal(eng, state, reason):
    job = eng.read_journal()
    tx = job['next_rev']
    marker = state.get('journal')
    journal = marker if isinstance(marker, dict) else {}
    previous = state.get('local_journal', {})
    legacy = marker is True or journal.get('legacy')
    if eng.state.get('critical_tx', None if legacy else tx) != tx:
        return
    reason = reason if reason in REASONS else 'manual_required'
    when = state.get('problem_at', state.get('since'))
    same = marker and journal.get('tx', tx) == tx and state.get('problem') == reason
    if legacy:
        # A failed console replacement may have a new ID and a new start
        # time. Its validated journal is independent evidence of a warning.
        alarm = eng.store.read(_bell(eng), True)
        if (marker is True and alarm.get('tx') in journal_owners(eng, job)
                and (alarm['tx'] == previous.get('tx') or (alarm.get('reason') == state.get('problem')
                     and type(when) is int and alarm.get('time') == when))
                and alarm.get('profile') == eng.key[:8] and alarm.get('event') == 'problem'):
            # The retained parent is still on disk after a failed attempt.
            # Bind it before publishing the child, even if that write fails.
            journal = state['journal'] = dict(tx=alarm['tx'], legacy=True, lineage=secrets.token_hex(16))
            eng.store.write(_key(eng), state)
            same = False
        if ('tx' in alarm and alarm['tx'] != tx and not _journal_warning(eng, alarm, journal)
                and not _journal_warning(eng, alarm, previous)):
            return
        same = same and type(when) is int and job['time'] <= when <= eng.now()
        if same and marker is True:
            # Bind the original transaction before publishing. Retain the
            # old format's exact cause/time if this local write fails.
            state['journal'] = dict(tx=tx, legacy=True, lineage=secrets.token_hex(16))
            eng.store.write(_key(eng), state)
    if not same:
        when = job.get('time')
        # A crash before dispatch or a failed console operation can leave
        # only a local warning. Never claim an external attempt for it.
        if previous.get('tx') != tx:
            lineage = journal.get('lineage') or previous.get('lineage') or secrets.token_hex(16)
            state['local_journal'] = dict(tx=tx, lineage=lineage, reason=reason, time=when)
            eng.store.write(_key(eng), state)
    _rebuild(eng, _bell(eng), reason, when, state=state, tx=tx)


def _journal_notice(eng, state, local):
    reason = eng.state.get('critical')
    if reason:
        if local and eng.store.path(eng.journal, False).exists():
            _rebuild_journal(eng, state, reason)
        return
    if _journal_pending(eng):
        return
    # A successful console recovery need not be a new verified connection.
    # Clear only the journal incident, without an external recovery message.
    legacy = state.get('journal') is True
    current = _resume_watch(eng, state)
    if legacy:
        # A boolean cannot distinguish a subsequent independent transaction
        # while the old bell is inaccessible. Retire that marker first.
        state['local_journal'] = current
        eng.store.write(_key(eng), state)
    alarm = eng.store.read(_bell(eng), True)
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
    if owners := eng.state.get('pending_notice_owners'):
        # Acknowledge only after both local writes, under the profile lock.
        # Do not persist unrelated changes from the in-memory engine.
        durable = eng.store.read(eng.key)
        if durable.get('pending_notice_owners') == owners:
            durable.pop('pending_notice_owners')
            eng.store.write(eng.key, durable)
            eng.state.pop('pending_notice_owners')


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
        try:
            state = _finish_guard_notice(eng, state)
        except (OSError, ValueError, TypeError, AttributeError, KeyError):
            syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator guard notice cleanup unavailable')
            state = eng.store.read(_key(eng))
        _journal_notice(eng, state, local)
    elif local:
        # Even the legacy shared problem slot needs a matching journal.
        # If dispatch never ran, the validated uncertain phase is evidence.
        from guardops import GuardChange
        job = GuardChange(eng).read()
        guard = _guard_incident(state, job, eng.now())
        if guard.get('tx') == job['restore']:
            _rebuild(eng, _bell(eng), 'guard_unconfirmed', guard.get('time'), state=state)
        elif job['phase'] == 'uncertain':
            # Bind the replacement before changing the bell, even if an old
            # guard receipt is still pending. No delivery has been attempted.
            state['guard'] = dict(_next_guard(eng, guard, job['restore'], job['time']), local_only=True)
            eng.store.write(_key(eng), state)
            _rebuild(eng, _bell(eng), 'guard_unconfirmed', job.get('time'), state=state)


def reconcile(eng):
    """Profile lock held. Restore lost bells without changing any tunnel state."""
    _finish_clear(eng)
    p = eng.row.get('active')
    if p is not None and validate(p):
        return
    if not p or not p.get('notify_channels'):
        clear(eng)
        return
    try:
        if _reset_pending(eng, _key(eng)):
            return
    except OSError:
        # An unknown version could still be the retired incident.
        return
    _opt_out(eng, p)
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
    if (not p or not p.get('notify_channels') or eng.row['paused'] or eng.state.get('critical')
            or eng.state.get('quantum_pending')):
        return False
    try:
        window = _period(eng.now(), zone, p.get('notify_summary'))
        if not window:
            return False
        last = _notification_state(eng).get('summary', 0)
        return type(last) is int and 0 <= last < window[1]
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
    if action not in TUNNEL_ACTIONS and action not in ('guard', 'guard_recover'):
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
        job = GuardChange(eng).warning()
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
    if ((state.get('abandoned_gate') or state.get('relay_warning'))
            and getattr(eng, 'started_reassign', None) != eng.state.get('commit')
            and not eng.guard_pending() and not _journal_pending(eng)):
        _retire_gate(eng, state)
    if not reason and watch:
        if watch.get('reason') == 'grace':
            return None
        if watch.get('status') in ('manual', 'failed', 'degraded', 'unverifiable', 'cooldown'):
            reason = watch.get('reason') or watch['status']
    if reason:
        code = reason if reason in REASONS else 'operation_failed'
        relay = code in RELAY_ALERTS and (
            action in ROTATION_ACTIONS or
            (not error and watch.get('status') == 'manual' and watch.get('reason') == code))
        if code in GATE_ALERTS:
            tx = getattr(eng, 'abandoned_gate', None)
            if tx and tx == eng.state.get('closed', {}).get('tx'):
                # Another verified abandonment advances the transaction even
                # if the cause, delivery result and first warning time remain.
                state['abandoned_gate'] = tx
                if eng.state.get('commit'):
                    state['commit'] = eng.state['commit']
            elif state.get('problem') != code:
                state.pop('abandoned_gate', None)
        if state.get('problem') == code:
            if relay:
                _bind_relay(eng, state, action)
            # Rebuild the local bell after /var loss without resending externally.
            p = eng.row['active']
            if 'native' in p['notify_channels'] and 'problem' in p['notify_events']:
                _restore_problem(eng, state, eng.store.read(_bell(eng), True), persist=False)
            return None
        if _ordinary_problem(code, state):
            # A confirmed recovery can precede its local cleanup. The old
            # gate transaction belongs to the closed incident alone.
            if code not in GATE_ALERTS and state.get('local_recovery'):
                state.pop('abandoned_gate', None)
            _begin_warning(eng, state)
        state.setdefault('since', now)
        state['problem_at'] = now
        state['problem'] = code
        state.pop('relay_warning', None)
        if relay:
            _bind_relay(eng, state, action, first=True)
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
        if data['event'] == 'rotation':
            # Unselected rotations leave cleanup and any secondary notice
            # to reconciliation. Never displace a different incident.
            if not selected or not _journal_warning(eng, old, state.get('local_journal', {})):
                return False
        if selected and data['event'] in ('test', 'summary'):
            # Do not copy a proven, closed predecessor to a new file.
            guard = state.get('guard', {})
            retired = (guard and old.get('reason') == 'guard_unconfirmed' and not eng.guard_pending()
                       and _guard_warning(eng, guard, old, _guard_receipt(eng, guard)))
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
        _write_bell(eng, key, data, state)
    return True


def _dispatch(eng, action, error, zone):
    p = eng.row.get('active') or {}
    channels = p.get('notify_channels', [])
    if action == 'notify_test':
        require(channels, 'notify_disabled')
    if action == 'removed':
        # Only the verified model change may retire the recorded profile
        # files. A missing receipt never authorizes a general clear.
        finish_removed(eng.store, eng.key, eng.alert)
        return {}
    if action in ('clear', 'remove', 'release', 'baseline') and not error:
        if action == 'clear' and 'notice_reset' in eng.state:
            _finish_clear(eng)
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
    resumed = state.get('journal') and not eng.state.get('critical') and action in TUNNEL_ACTIONS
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
    if data and data['event'] == 'recovery' and not before.get('journal') and _ordinary_problem(reason, before):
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
    guard_proof = False
    if 'native' in channels:
        try:
            written = True
            if action == 'catalog_warning':
                eng.store.write(_catalog_bell(eng), data, True)
            else:
                written = _notice(eng, data, selected, state)
                if event == 'problem' and _ordinary_problem(data['reason'], state):
                    state.pop('prior_warnings', None)
            if event == 'recovery' and 'local_recovery' in state:
                _forget_recovery(state)
                if not selected:
                    eng.store.write(_key(eng), state)
            if selected and written:
                delivered.append('native')
                if data.get('reason') == 'guard_unconfirmed' and state.get('guard') and action != 'catalog_warning':
                    guard_proof = _remember_guard(eng, state['guard'])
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
    if guard_proof:
        # The same version is now durable in guard.prior.
        try:
            _forget_rebuilt_guard(eng)
        except OSError:
            syslog.syslog(syslog.LOG_WARNING, 'Mullvad Rotator guard proof cleanup deferred')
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

"""Small, durable set of unresolved manual client checks, independent of history.

Called under the profile lock on writes. Readers only project an in-memory
upgrade. The checksum detects damaged or misplaced local state, not an attacker
with write access to the private state directory.
"""
import hashlib
import json
import re

LIMIT = 128
SCENARIOS = ('normal', 'silent', 'down', 'restored')
KEY = ('scenario', 'device', 'family')
HASH = re.compile('[a-f0-9]{64}')


def _hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def _seal(state, profile, faults, invalid):
    payload = dict(version=2, open=faults, invalid=invalid)
    state['client_checks'] = dict(payload, digest=_hash([profile, payload]))


def _test(row):
    return tuple(row[k] for k in KEY)


def _client(row):
    return (row.get('scenario') in SCENARIOS and row.get('device') in ('A', 'B', 'C')
            and type(row.get('family')) is int and row['family'] in (4, 6))


def _valid_saved(data, profile):
    if not isinstance(data, dict):
        return False
    payload = {k: v for k, v in data.items() if k != 'digest'}
    if (set(payload) != {'version', 'open', 'invalid'}
            or type(payload['version']) is not int or payload['version'] not in (1, 2)
            or type(payload['invalid']) is not bool or not isinstance(payload['open'], list)
            or len(payload['open']) > LIMIT or data.get('digest') != _hash([profile, payload])):
        return False
    return all(isinstance(row, dict) and _client(row)
               and set(row) == {*KEY, 'scope', 'path', 'retested'}
               and (_digest(row['scope']) or (payload['version'] == 2 and row['scope'] is None))
               and _digest(row['path']) and (row['retested'] is None or _digest(row['retested']))
               for row in payload['open'])


def _digest(value):
    return isinstance(value, str) and HASH.fullmatch(value) is not None


def _native_identity(row):
    """The native adapter has always emitted SHA-256, including before 0.6.3."""
    if row.get('manual') is not True or not all(_digest(row.get(k)) for k in ('fingerprint', 'policy_id')):
        return False
    if 'review_parts' not in row:
        # 0.6.2 and earlier, including a policy-only upgrade of a stale row.
        return 'protection_id' not in row and 'client_path' not in row
    parts = row['review_parts']
    if (not isinstance(parts, dict)
            or set(parts) != {'review_profile', 'review_interfaces', 'review_gateways',
                              'review_aliases', 'review_config', 'review_rules', 'review_nat'}
            or not all(_digest(value) for value in parts.values())
            or (row.get('protection_id') is not None and not _digest(row['protection_id']))
            or ('client_path' in row and not _digest(row['client_path']))):
        return False
    policy = {k: v for k, v in parts.items() if k not in ('review_rules', 'review_nat')}
    return row['fingerprint'] == _hash(parts) and row['policy_id'] == _hash(policy)


def _observation(row):
    if not isinstance(row, dict) or type(row.get('time')) is not int or row['time'] < 0:
        return False
    if row.get('scenario') == 'review':
        if row.get('device') != 'admin' or type(row.get('family')) is not int or row['family'] not in (4, 6):
            return False
    elif not _client(row):
        return False
    if (row.get('result') not in ('passed', 'failed', 'leak', 'untested')
            or type(row.get('revoked', False)) is not bool):
        return False

    return _native_identity(row)


def _scope(row):
    # A matching profile binding needs a retest even if a changed lease,
    # rule or alias prevents proving the exact old path. An undivided old
    # policy digest cannot exclude a match, so require a test on each path.
    return row.get('review_parts', {}).get('review_profile')


def _path(row):
    if row.get('client_path'):
        return row['client_path']
    # Protection keys include effective PF and NAT, excluding only cosmetic
    # fields. Without a saved guard retain the exact ruleset fingerprint.
    if row.get('protection_id'):
        return _hash(['protection', row['protection_id']])
    return _hash(['fingerprint', row['fingerprint']])


def _paths(row, report):
    # Older checks may have only an exact fingerprint. Never treat a
    # different protection key as matching on fingerprint alone.
    paths = {_path(row), _hash(['fingerprint', row['fingerprint']])}
    if row.get('protection_id'):
        paths.add(_hash(['protection', row['protection_id']]))
    if report.get('legacy_fingerprint'):
        paths.add(_hash(['fingerprint', report['legacy_fingerprint']]))
    return paths


def observe(state, profile, row, report=None):
    """Apply one observation in capture order, including equal timestamps."""
    if row['scenario'] == 'review' or row['result'] == 'untested':
        return
    data = state['client_checks']
    faults = data['open']
    key, path, scope = _test(row), _path(row), _scope(row)
    if row['result'] == 'passed':
        if row.get('revoked'):
            return
        paths = _paths(row, report or {})
        faults = [f for f in faults if _test(f) != key or f['path'] not in paths]
        # Testing path B can make B usable without resolving an open A.
        # Store only one alternate context per fault, never a success log.
        for f in faults:
            if _test(f) == key and f['scope'] in (None, scope):
                f['retested'] = path
    else:
        for f in faults:
            if _test(f) == key and f['path'] == path:
                f['retested'] = None
                break
        else:
            if len(faults) >= LIMIT:
                _seal(state, profile, faults, True)
                return
            faults.append(dict(zip(KEY, key), scope=scope, path=path, retested=None))
    _seal(state, profile, faults, data['invalid'])


def revoke(state, profile):
    data = state['client_checks']
    for fault in data['open']:
        fault['retested'] = None
    _seal(state, profile, data['open'], data['invalid'])


def restore(state, profile):
    """Run before ownership migration or first prune, including for paused profiles."""
    raw = state.get('records', [])
    legacy = 'client_checks' not in state
    invalid = not isinstance(raw, list)
    records = [row for row in raw if _observation(row)] if not invalid else []
    invalid = invalid or len(records) != len(raw)
    state['records'] = records
    if legacy:
        _seal(state, profile, [], invalid)
        for row in records:
            observe(state, profile, row)
    elif not _valid_saved(state['client_checks'], profile):
        _seal(state, profile, [], True)
    elif state['client_checks']['version'] == 1:
        # The 0.6.6 ledger may have outlived all its raw records. Never
        # infer which interface or rule description was included in a hash.
        old = state['client_checks']
        _seal(state, profile, [dict(f, scope=None) for f in old['open']], old['invalid'] or invalid)
    elif invalid:
        _seal(state, profile, state['client_checks']['open'], True)


def status(state, report):
    data = state['client_checks']
    path = _path(report)
    scope = _scope(report)
    paths = _paths(report, report)
    pending = [f for f in data['open']
               if f['path'] in paths or (f['scope'] in (None, scope) and f['retested'] != path
                                         and (f['family'] == 4 or report.get('ipv4_only') is not True))]
    needed = sorted({_test(f) for f in pending})
    result = dict(retests=[dict(zip(KEY, k)) for k in needed], evidence_invalid=data['invalid'])
    if any(f['scope'] is None and f['path'] not in paths for f in pending):
        result['evidence_uncertain'] = True
    return result

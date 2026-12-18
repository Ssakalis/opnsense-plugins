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
    payload = dict(version=1, open=faults, invalid=invalid)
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
            or type(payload['version']) is not int or payload['version'] != 1
            or type(payload['invalid']) is not bool or not isinstance(payload['open'], list)
            or len(payload['open']) > LIMIT or data.get('digest') != _hash([profile, payload])):
        return False
    return all(isinstance(row, dict) and _client(row)
               and set(row) == {*KEY, 'scope', 'path', 'retested'}
               and all(isinstance(row[k], str) and HASH.fullmatch(row[k]) for k in ('scope', 'path'))
               and (row['retested'] is None or
                    (isinstance(row['retested'], str) and HASH.fullmatch(row['retested'])))
               for row in payload['open'])


def _observation(row):
    if not isinstance(row, dict) or type(row.get('time')) is not int or row['time'] < 0:
        return False
    if row.get('scenario') == 'review':
        if row.get('device') != 'admin' or type(row.get('family')) is not int or row['family'] not in (4, 6):
            return False
    elif not _client(row):
        return False
    if (row.get('result') not in ('passed', 'failed', 'leak', 'untested')
            or row.get('manual', True) is not True or type(row.get('revoked', False)) is not bool):
        return False

    fingerprint, policy = row.get('fingerprint'), row.get('policy_id')
    parts = row.get('review_parts', {})
    if not isinstance(parts, dict):
        return False
    # The native PF adapter provides SHA-256 identities. Once present the
    # whole identity must be intact, including every supplied component.
    # Older opaque identities can only match the same token.
    if row.get('protection_id') is not None or any(
            isinstance(v, str) and len(v) == 64 for v in (fingerprint, policy, parts.get('review_interfaces'))):
        digests = [fingerprint, policy, *parts.values()]
        if row.get('protection_id') is not None:
            digests.append(row['protection_id'])
        return (row.get('manual') is True
                and all(isinstance(v, str) and HASH.fullmatch(v) for v in digests)
                and (not parts or set(parts) == {'review_profile', 'review_interfaces', 'review_gateways',
                                                 'review_aliases', 'review_config', 'review_rules', 'review_nat'}))
    return all(isinstance(v, str) and 0 < len(v) <= 64
               for v in (fingerprint, row.get('policy_id', fingerprint), *parts.values()))


def _scope(row):
    # A WAN lease change, a new label or a gateway-down PF reload does
    # not release a fault. Only an equal *path* can retire it. Without
    # the partitioned config hash, use the historical policy identity.
    parts = row.get('review_parts', {})
    names = ('review_profile', 'review_gateways', 'review_aliases', 'review_config')
    if all(name in parts for name in names):
        return _hash([parts[name] for name in names])
    return _hash(row.get('policy_id', row['fingerprint']))


def _policies(row, report):
    return {_scope(row), _hash(row.get('policy_id')), _hash(report.get('legacy_policy_id'))}


def _path(row):
    # Protection keys include effective PF and NAT, excluding only cosmetic
    # fields. Without a saved guard retain the exact ruleset fingerprint.
    if row.get('protection_id'):
        return _hash(['protection', row['protection_id']])
    return _hash(['fingerprint', row['fingerprint']])


def _paths(row, report):
    # Older checks may have only an exact fingerprint. Never treat a
    # different protection key as matching on fingerprint alone.
    paths = {_path(row), _hash(['fingerprint', row['fingerprint']])}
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
        policies = _policies(row, report or {})
        faults = [f for f in faults if _test(f) != key or f['path'] not in paths]
        # Testing path B can make B usable without resolving an open A.
        # Store only one alternate context per fault, never a success log.
        for f in faults:
            if _test(f) == key and f['scope'] in policies:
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
    elif invalid:
        _seal(state, profile, state['client_checks']['open'], True)


def status(state, report):
    data = state['client_checks']
    path = _path(report)
    policies = _policies(report, report)
    paths = _paths(report, report)
    needed = {_test(f) for f in data['open']
              if f['path'] in paths or (f['scope'] in policies and f['retested'] != path)}
    return dict(retests=[dict(zip(KEY, k)) for k in sorted(needed)], evidence_invalid=data['invalid'])

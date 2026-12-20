"""Validation boundary for API requests and persisted policy snapshots."""
import re
import uuid
import ipaddress

import health
import notifications
import selection
from storage import identifier, require, UUID, REV

DEFAULTS = dict(name='', server='', peer='', instance=0, interface='', source_interfaces=[],
                source_alias='', alias6='', local_alias='', gateway4='', gateway6='', uplinks=[],
                wan='', ipv6='block', schedule=True, days=list(range(1, 8)), at='04:00',
                refresh_at='03:45', attempts=3, ban_minutes=60, retention=30, **selection.DEFAULTS, **health.DEFAULTS)
# New profiles start with one relay. Persisted 0.1 policies had two roles.
DEFAULTS['multihop'] = False
DEFAULTS.update(notifications.DEFAULTS)
OPTIONAL = selection.OPTIONAL | notifications.DEFAULTS


# Only fields that cannot change the binding or exclude a running relay. New
# fields require normal activation until explicitly classified here.
SETTINGS = {
    'name', 'schedule', 'days', 'at', 'refresh_at', 'attempts', 'ban_minutes', 'retention',
    'target_ms', 'no_swap', 'prefer_owned', 'preferred_cities', 'preferred_hosts',
    'watchdog', 'interval', 'threshold', 'grace', 'cooldown', 'limit', 'retries', 'targets',
}


def settings_change(row):
    """Classify complete, validated snapshots. Notification changes need confirmation."""
    active, draft = row['active'], row['draft']
    if not active or active.keys() != draft.keys():
        return None
    fields = {k for k in active if active[k] != draft[k]}
    if not fields or fields - SETTINGS - notifications.DEFAULTS.keys():
        return None
    if fields <= SETTINGS:
        return 'settings_only'
    return 'notifications_only' if fields <= notifications.DEFAULTS.keys() else 'settings_with_notifications'


def validate(p):
    errors = selection.validate(p) | health.validate(p) | notifications.validate(p)
    for k, default in DEFAULTS.items():
        v = p.get(k)
        if type(v) is not type(default):
            errors[k] = 'invalid_type'
            continue
        if k in ('gateway6', 'alias6') and p['ipv6'] == 'ipv4_only':
            if v:
                errors[k] = 'invalid_family'
        elif k in ('server', 'peer', 'gateway4', 'gateway6'):
            if not UUID.fullmatch(v) and not (k == 'gateway6' and not v and p['ipv6'] == 'block'):
                errors[k] = 'invalid_uuid'
        elif k in ('at', 'refresh_at'):
            if not re.fullmatch(r'([01]\d|2[0-3]):[0-5]\d', v, re.ASCII):
                errors[k] = 'invalid_time'
        elif k in ('source_alias', 'alias6', 'local_alias', 'interface', 'wan'):
            if not re.fullmatch('[a-zA-Z0-9_]{1,63}', v) and not (k == 'alias6' and not v):
                errors[k] = 'invalid_name'
        elif k in ('source_interfaces', 'uplinks'):
            if not 1 <= len(v) <= 64 or not all(isinstance(s, str) and re.fullmatch('[a-zA-Z0-9_]{1,32}', s) for s in v):
                errors[k] = 'invalid_interface'
        elif k == 'days' and not health.valid_days(v):
            errors[k] = 'invalid_days'
        elif k == 'ipv6' and v not in ('block', 'tunnel', 'ipv4_only'):
            errors[k] = 'invalid_family'
        elif k == 'name' and (not v.strip() or not re.fullmatch(r'[\w. -]{1,64}', v)):
            errors[k] = 'invalid_name'
        elif k in ('instance', 'retention', 'attempts', 'ban_minutes'):
            lo, hi = {'instance': (0, 65535), 'retention': (1, 90), 'attempts': (1, 3), 'ban_minutes': (5, 1440)}[k]
            if not lo <= v <= hi:
                errors[k] = 'range'
    if not errors and p['wan'] not in p['uplinks']:
        errors['wan'] = 'uplink_required'
    return errors


def draft(data, rows):
    require(type(data) is dict and not set(data) - DEFAULTS.keys() - {'id', 'rev'}, 'invalid_request')
    p = DEFAULTS | data
    key = identifier(p.get('id') or str(uuid.uuid4()))
    rev = p.pop('rev', '')
    p['id'] = key
    old = rows.get(key, {})
    if old:
        # Older API clients cannot silently reset optional policy or alerts.
        for name in ('multihop', *OPTIONAL):
            if name not in data:
                p[name] = old['draft'][name]
    errors = validate(p)
    if errors:
        return None, errors
    require((old or not data.get('id')) and old.get('rev', '') == rev, 'revision_changed')
    for row in rows.values():
        for other in (row['draft'], row['active']):
            if not other:
                continue
            if row['id'] == key:
                if row['active']:
                    for k in ('server', 'peer', 'instance', 'interface'):
                        if p[k] != other[k]:
                            errors[k] = 'release_first'
                continue
            for k in ('server', 'peer'):
                if p[k] == other[k]:
                    errors[k] = 'already_managed'
            if {p['source_alias'], p['alias6']}.intersection({other['source_alias'], other['alias6']}) - {''}:
                errors['source_alias'] = 'source_conflict'
    return dict(id=key, rev=rev, paused=old.get('paused', True), draft=p, active=old.get('active')), errors


class ProfileRows(dict):
    """Profiles keyed by UUID and the timezone from the same config snapshot."""
    def __init__(self, timezone):
        super().__init__()
        self.timezone = timezone


def get_rows(native):
    snapshot = native('list')
    rows = ProfileRows(snapshot['timezone'])
    for row in snapshot['profiles']:
        key = identifier(row['id'])
        require(REV.fullmatch(row['rev']) and type(row['paused']) is bool, 'invalid_model')
        for p in (row['draft'], row['active']):
            if p is not None:
                require(type(p) is dict, 'invalid_policy')
                # Upgrade each snapshot in memory. Persist on the next model edit.
                p.setdefault('multihop', True)
                for name, default in OPTIONAL.items():
                    p.setdefault(name, default.copy() if isinstance(default, list) else default)
                require(set(p) == set(DEFAULTS) | {'id'} and p.get('id') == key and not validate(p), 'invalid_policy')
        rows[key] = row
    return rows


def overlap(a, b):
    # Compare collapsed disjoint ranges using a linear sweep after sorting.
    ranges = []
    for side, addresses in enumerate((a, b)):
        for address in addresses:
            net = ipaddress.ip_network(address, strict=False)
            ranges.append((net.version, int(net.network_address), int(net.broadcast_address), side))
    high = {}
    for version, start, end, side in sorted(ranges):
        if high.get((version, 1 - side), -1) >= start:
            return True
        high[version, side] = max(high.get((version, side), -1), end)
    return False

"""Role policies, peer recognition and bounded-memory pair ranking."""
import heapq
import ipaddress
import math
import random
import re
import statistics
from collections import Counter, defaultdict

from catalog import LABEL, valid_key
import quantum

EU = 'AT BE BG HR CY CZ DK EE FI FR DE GR HU IE IT LV LT LU MT NL PL PT RO SK SI ES SE'.split()
EUROPE = sorted(EU + 'AD AL BA BY CH GB IS LI MC MD ME MK NO RS RU SM UA VA XK'.split())
ROLES = ('entry', 'exit')
SINGLE_PORT = 51820
OPTIONAL = {
    'quantum': False, 'prefer_owned': False, 'ram_only': False, 'excluded_providers': [],
    'preferred_cities': [], 'preferred_hosts': [],
}
DEFAULTS = {
    'multihop': True, 'different_countries': True, 'different_providers': False, 'no_swap': True,
    'outer': 4, 'target_ms': 50, 'excluded_countries': [], **OPTIONAL
}
for _role in ROLES:
    DEFAULTS.update({
        _role + '_mode': 'include', _role + '_countries': EUROPE.copy(), _role + '_hosts': [],
        _role + '_providers': [], _role + '_cities': [], _role + '_owned': 'any',
    })
DAY = 86400
FRESH = 6 * 3600


def validate(profile):
    errors = {}
    patterns = {'countries': '[A-Z]{2}', 'cities': '[a-z0-9-]{1,16}',
                'hosts': '[a-z0-9][a-z0-9-]{0,62}', 'providers': LABEL}
    for key, default in DEFAULTS.items():
        value = profile.get(key, default)
        valid = type(value) is type(default)
        if valid and key.endswith('_mode'):
            valid = value in ('include', 'exclude')
        elif valid and key.endswith('_owned') and isinstance(default, str):
            valid = value in ('any', 'owned', 'rented')
        elif valid and isinstance(value, list):
            pattern = patterns[key.split('_')[1]]
            valid = len(value) <= 2048 and all(
                isinstance(v, str) and re.fullmatch(pattern, v) for v in value)
            if valid and key == 'excluded_providers':
                valid = all(v.strip() for v in value)
        elif valid and key == 'outer':
            valid = value in (4, 6)
        elif valid and key == 'target_ms':
            valid = 1 <= value <= 5000
        if not valid:
            errors[key] = 'invalid_' + key
    return errors


def identify(relays, fields):
    """Match literal endpoint + peer key + port. Return (h,h) for an existing single hop."""
    try:
        addr = ipaddress.ip_address(fields['serveraddress'])
        port = fields['serverport']
        key = fields['pubkey']
        if type(port) not in (str, int) or not re.fullmatch('[1-9][0-9]{0,4}', str(port)):
            raise ValueError
        port = int(port)
        valid = [r for r in relays if not r['errors']]
        entry, = [r for r in valid if r[f'ipv{addr.version}_addr_in'] == str(addr)]
        exit_relay, = [r for r in valid if r['pubkey'] == key
                       or (port == (SINGLE_PORT if entry is r else r['multihop_port'])
                           and quantum.marker(entry['pubkey'], r['pubkey']) == key)]
        if port != (SINGLE_PORT if entry is exit_relay else exit_relay['multihop_port']):
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise ValueError('unknown_peer') from None
    return entry['hostname'], exit_relay['hostname']


def _reasons(relay, role, p):
    errors = relay['errors'].copy()
    if not p['multihop']:
        role = 'entry'
        if not valid_key(relay.get('pubkey')) and 'invalid_pubkey' not in errors:
            errors.append('invalid_pubkey')
    if not relay['active']:
        errors.append('inactive')
    if role == 'entry' and not relay[f'ipv{p["outer"]}_addr_in']:
        errors.append('no_transport_ip')
    if role == 'exit' and relay['multihop_port'] is None:
        errors.append('no_multihop_port')
    if role == 'exit' and p['quantum'] and not relay['ipv4_addr_in']:
        errors.append('no_transport_ip')
    cc = relay['country_code']
    if cc in p['excluded_countries']:
        errors.append('excluded_country')
    if p['_excluded_provider_names']:
        provider = (relay.get('provider') or '').strip().casefold()
        if not provider:
            errors.append('provider_unknown')
        elif provider in p['_excluded_provider_names']:
            errors.append('excluded_provider')
    # Older, valid caches have no stboot field. Never infer it from ownership.
    if p['ram_only'] and relay.get('stboot') is not True:
        errors.append('ram_unconfirmed')
    if (cc in p[role + '_countries']) != (p[role + '_mode'] == 'include'):
        errors.append('country_filter')
    for field, attr, reason in (('cities', 'city_code', 'city_filter'),
                                ('providers', 'provider', 'provider_filter'),
                                ('hosts', 'hostname', 'host_filter')):
        if p[role + '_' + field] and relay[attr] not in p[role + '_' + field]:
            errors.append(reason)
    ownership = p[role + '_owned']
    if ownership != 'any' and relay['owned'] is not (ownership == 'owned'):
        errors.append('ownership_filter')
    return errors


def _providers_differ(a, b):
    return bool(a['provider'] and b['provider'] and a['provider'] != b['provider'])


def _conflict(a, b, p):
    if not p['multihop']:
        return '' if a['hostname'] == b['hostname'] else 'single_server_required'
    # Duplicate hostnames, keys, IPs or exit ports have already been quarantined
    # by the catalog, including duplicates of inactive relays.
    if (a['hostname'] == b['hostname'] or a['pubkey'] == b['pubkey'] or
            (a['ipv4_addr_in'] and a['ipv4_addr_in'] == b['ipv4_addr_in']) or
            (a['ipv6_addr_in'] and a['ipv6_addr_in'] == b['ipv6_addr_in'])):
        return 'distinct_relays'
    if p['different_countries'] and a['country_code'] == b['country_code']:
        return 'different_countries'
    if p['different_providers'] and not _providers_differ(a, b):
        return 'different_providers'
    return ''


def _policy(profile):
    if validate(profile):
        raise ValueError('invalid_policy')
    p = DEFAULTS | profile
    p['_excluded_provider_names'] = {name.strip().casefold() for name in p['excluded_providers']}
    return p


def _resolve(relays, pair, p):
    if not isinstance(pair, (list, tuple)) or len(pair) != 2 or not all(isinstance(h, str) for h in pair):
        raise ValueError('invalid_pair')
    index = {r['hostname']: r for r in relays if not r['errors']}
    if any(h not in index for h in pair):
        raise ValueError('unknown_pair')
    a, b = index[pair[0]], index[pair[1]]
    reasons = _reasons(a, 'entry', p)
    if p['multihop']:
        reasons += _reasons(b, 'exit', p)
    if reasons:
        raise ValueError(reasons[0])
    return a, b


def mapping(relays, pair, profile):
    p = _policy(profile)
    a, b = _resolve(relays, pair, p)
    reason = _conflict(a, b, p)
    if reason:
        raise ValueError(reason)
    return {'serveraddress': a[f'ipv{p["outer"]}_addr_in'],
            'serverport': b['multihop_port'] if p['multihop'] else SINGLE_PORT,
            'pubkey': quantum.marker(a['pubkey'], b['pubkey']) if p['quantum'] else b['pubkey']}


def allowed(relays, pair, profile):
    try:
        mapping(relays, pair, profile)
        return True
    except ValueError:
        return False


def _configured_allowed(relays, fields, profile, original_mode):
    try:
        pair = identify(relays, fields)
        p = _policy(profile)
        # Only an explicit return or rollback may use the original mode. Apply
        # the same role filters as a normal choice in that mode.
        if original_mode:
            p['multihop'] = pair[0] != pair[1]
        expected = mapping(relays, pair, p)
        return (expected['pubkey'] == fields['pubkey']
                and ipaddress.ip_address(fields['serveraddress']).version == p['outer'])
    except ValueError:
        return False


def managed_allowed(relays, fields, profile):
    """A normal restore or repair cannot change server mode or address family."""
    return _configured_allowed(relays, fields, profile, original_mode=False)


def baseline_allowed(relays, fields, profile):
    """For an explicit return or rollback only. Never used as a fallback candidate."""
    return _configured_allowed(relays, fields, profile, original_mode=True)


def _pool(relays, p, current, planned):
    old = current or (None, None)
    if not p['multihop']:
        servers = [r for r in relays if not _reasons(r, 'entry', p)
                   and (not planned or r['hostname'] != old[0])]
        return servers, servers
    pool = ([], [])
    for i, role in enumerate(ROLES):
        for r in relays:
            if _reasons(r, role, p):
                continue
            if planned and (r['hostname'] == old[i] or (p['no_swap'] and r['hostname'] in old)):
                continue
            pool[i].append(r)
    return pool


def candidates(relays, profile, current, planned=True):
    p = _policy(profile)
    entries, exits = _pool(relays, p, current, planned)
    if not p['multihop']:
        return entries
    return [a for a in entries if any(not _conflict(a, b, p) for b in exits)]


def rotation_reason(relays, profile, current, planned=True):
    p = _policy(profile)
    entries, exits = _pool(relays, p, current, planned)
    if not entries or not exits:
        if planned and current and not rotation_reason(relays, p, current, False):
            if not p['multihop']:
                return 'server_must_change'
            return 'both_hops_must_change' if not p['no_swap'] else 'both_hops_must_change_no_swap'
        return 'no_entry' if not entries else 'no_exit'
    reason = 'distinct_relays'
    for a in entries:
        for b in exits:
            conflict = _conflict(a, b, p)
            if not conflict:
                return ''
            if conflict != 'distinct_relays':
                reason = conflict
    return reason


def summary(relays, profile):
    """Enrich public catalog rows in memory for filtering and pagination in the GUI."""
    p = _policy(profile)
    countries = {}
    for r in relays:
        counts = countries.setdefault(r['country_code'], {'total': 0, 'entry': 0, 'exit': 0, 'pairs': 0})
        counts['total'] += 1
        for role in ROLES:
            reasons = _reasons(r, role, p)
            r[role + '_reasons'] = reasons
            counts[role] += not reasons
    entries = [r for r in relays if not r['entry_reasons']]
    exits = [r for r in relays if not r['exit_reasons']]
    pairs = 0
    for a in entries:
        count = sum(not _conflict(a, b, p) for b in exits) if p['multihop'] else 1
        countries[a['country_code']]['pairs'] += count
        pairs += count
    orphans = {}
    attrs = {'countries': 'country_code', 'cities': 'city_code', 'providers': 'provider', 'hosts': 'hostname'}
    for key, default in DEFAULTS.items():
        if not p['multihop'] and key.startswith('exit_'):
            continue
        if isinstance(default, list):
            attr = attrs[key.split('_')[1]]
            if key == 'excluded_providers':
                known = {(r[attr] or '').strip().casefold() for r in relays}
                missing = {v for v in p[key] if v.strip().casefold() not in known}
            else:
                missing = set(p[key]).difference(r[attr] for r in relays)
            if missing:
                orphans[key] = sorted(missing)
    def conflicts(role, eligible):
        if eligible:
            return {}
        return dict(Counter(reason for r in relays for reason in r[role + '_reasons']))

    return {'eu': EU, 'europe': EUROPE, 'countries': countries, 'pairs': pairs, 'orphans': orphans,
            'entry_conflicts': conflicts('entry', entries), 'exit_conflicts': conflicts('exit', exits),
            'reason': '' if pairs else rotation_reason(relays, p, None, False)}


def _metric(sample, now, lifetime):
    if not sample or not 0 <= now - sample['time'] <= lifetime:
        return None
    ms = sample.get('ms')
    if ms is None or not math.isfinite(ms) or ms < 0:
        return None
    return (ms, sample.get('loss') or 0, sample.get('jitter') or 0, sample['time'])


def _site(a, b):
    return a['country_code'], a['city_code'], b['country_code'], b['city_code']


def _comparable(sample, profile):
    if sample.get('quantum', False) != profile.get('quantum', False):
        return False
    for key in ('wan', 'outer', 'ipv6'):
        if key in sample and profile.get(key) != sample[key]:
            return False
    return 'targets' not in sample or set(sample['targets']) == set(profile.get('targets', ()))


def _measurements(relays, now, samples, profile):
    index = {r['hostname']: r for r in relays}
    exact, by_site = {}, defaultdict(list)
    for s in samples:
        if profile['multihop'] != (s['entry'] != s['exit']) or not _comparable(s, profile):
            continue
        a, b = index.get(s['entry']), index.get(s['exit'])
        m = _metric(s, now, 3 * DAY)
        if not m or not a or not b:
            continue
        if a['city_code'] and b['city_code']:
            by_site[_site(a, b)].append(m[0])
        key = (s['entry'], s['exit'])
        if now - m[3] <= FRESH and (key not in exact or exact[key][3] < m[3]):
            exact[key] = m
    return exact, {site: statistics.median(values) for site, values in by_site.items()}


def _preferences(relays, p):
    """Soft costs in score points per relay. Never alter hard eligibility or measured RTT."""
    hosts, cities = set(p['preferred_hosts']), set(p['preferred_cities'])
    return {
        r['hostname']: (
            (6 if p['prefer_owned'] and r['owned'] is not True else 0)
            + (4 if cities and r['city_code'] not in cities else 0)
            + (4 if hosts and r['hostname'] not in hosts else 0)
        )
        for r in relays
    }


def rank(relays, profile, current, now, history=(), blocked=None, entries=None,
         samples=(), rng=None, planned=True):
    """Return a sorted shortlist. Inputs are successful history and comparable path samples only."""
    p = _policy(profile)
    rng = rng or random.SystemRandom()
    # Avoid an OS entropy syscall per pair during reservoir tie breaking.
    ties = random.Random(rng.getrandbits(128))
    pool, exits = _pool(relays, p, current, planned)
    exact, sites = _measurements(relays, now, samples, p)
    costs = _preferences(relays, p)
    recent = defaultdict(int)
    blocked, entries = blocked or {}, entries or {}
    for event in history:
        remaining = min(7, math.ceil(7 - (now - event['time']) / DAY))
        for role in ROLES:
            host = event[role]
            recent[host] = max(recent[host], remaining)
    top, exploration, relaxation = [], None, 8
    for a in pool:
        h = a['hostname']
        observed = entries.get(h) or {}
        entry = _metric(observed, now, FRESH) if _comparable(observed, p) else None
        for b in (exits if p['multihop'] else (a,)):
            k = b['hostname']
            if _conflict(a, b, p) or blocked.get(h + '|' + k, 0) > now:
                continue
            days = max(recent[h], recent[k])
            if days > relaxation:
                continue
            if days < relaxation:
                # Do not let a better score cross a history tier.
                top, exploration, relaxation = [], None, days
            e2e = exact.get((h, k))
            site = sites.get(_site(a, b))
            measurement = e2e or entry
            ms, loss, jitter, measured = measurement or (None, None, None, None)
            estimate = None
            if e2e:
                base = ms
            elif entry:
                estimate = 0.6 * ms + 0.4 * site if site is not None else ms
                base = estimate + 10
            else:
                estimate = site
                base = (site if site is not None else 100) + 20
            penalty = 0 if not p['multihop'] or _providers_differ(a, b) else 5
            # A single-hop host appears in both positions, counting once.
            preference = (costs[h] + costs[k]) / 2
            score = (base + 2 * (loss or 0) + 0.5 * (jitter or 0) + penalty
                     + preference + 0.25 * max(0, base - p['target_ms']))
            priority = (-score, ties.random())
            if len(top) == 5 and priority <= top[0][:2] and (e2e or (exploration and priority <= exploration[:2])):
                continue
            item = (*priority, {
                'entry': h, 'exit': k, 'score': round(score, 2),
                'entry_ms': entry[0] if entry else None, 'e2e_ms': ms if e2e else None,
                'estimate_ms': round(estimate, 2) if estimate is not None else None,
                'loss': loss, 'jitter': jitter, 'time': measured, 'history_days': 7 - days,
                'provider_penalty': penalty, 'preference_penalty': preference, 'explore': False
            })
            if not e2e and (not exploration or priority > exploration[:2]):
                exploration = item
            if len(top) < 5:
                heapq.heappush(top, item)
            else:
                heapq.heappushpop(top, item)
    if exploration and exploration not in top and rng.random() < 0.05:
        exploration[2]['explore'] = True
        heapq.heapreplace(top, exploration)
    return [item[2] for item in sorted(top, reverse=True)]


def choose(ranked, rng=None):
    if not ranked:
        raise ValueError('no_eligible_pairs')
    rng = rng or random.SystemRandom()
    if ranked[-1]['explore']:
        return ranked[-1]
    best = min(r['score'] for r in ranked)
    weights = [1 / (1 + (r['score'] - best) / 10) for r in ranked]
    return rng.choices(ranked, weights=weights, k=1)[0]

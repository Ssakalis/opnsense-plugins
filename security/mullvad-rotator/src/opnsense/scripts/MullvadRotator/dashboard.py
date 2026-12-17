"""Read-only, bounded presentation data for the native OPNsense dashboard."""
from functools import cache
from ipaddress import ip_network

import catalog
import companion
import quantum
import routing
import selection
from engine import fields


def _samples(checks, now):
    """Report discrete check outcomes. Missing evidence is never a failure or success."""
    samples = []
    for check in checks:
        if not 0 <= now - check['time'] <= 86400:
            continue
        point = {k: check.get(k) for k in ('time', 'ms', 'loss', 'jitter')}
        if check.get('verified') is True:
            point['passed'] = 1
        elif check.get('status') == 'failed':
            point['passed'] = 0
        else:
            point['passed'] = None
        samples.append(point)
    return samples[-48:]


def _evidence(records, report, inventory, profile):
    # A host address is not a device. IPv6 privacy addresses, prefixes and
    # dynamic aliases cannot safely be counted as individual clients.
    source = next((a for a in inventory['aliases'] if a['name'] == profile['source_alias']), None)
    addresses = {ip_network(value) for value in report['sources'] if ':' not in value}
    count = None
    if (source and source['enabled'] and source['type'] == 'host' and addresses
            and all(a.prefixlen == 32 for a in addresses)):
        count = len(addresses)

    tests = [r for r in records if r['scenario'] in ('silent', 'down')]
    current = [r for r in tests if r['fingerprint'] == report['fingerprint']]
    latest = current[-1] if current else {}
    if routing.blocked(records, report):
        result = 'conflict'
        # A rule issue or another client may be responsible. Do not assign
        # the conflict to the last observed client without proof.
        latest = {}
    elif latest:
        result = latest['result']
    elif tests:
        result = 'outdated'
    else:
        result = 'untested'
    return dict(hosts4=count, result=result, time=latest.get('time'), family=latest.get('family'),
                device=latest.get('device'), scenario=latest.get('scenario'))


def _describe(service, row, now, relays, locations, fresh, waiting, helper):
    eng = service.engine(row)
    p = eng.p
    state, live = eng.state, eng.live
    inv = service.native('check', profile=p)
    active = bool(row['active'])
    running = active and not row['paused']
    checks = live['checks']
    check = checks[-1] if checks else {}
    watch = live.get('watchdog', {}).get('status', 'waiting') if running and p['watchdog'] else 'paused'
    guard_pending = eng.guard_pending()
    critical = bool(guard_pending or state.get('critical') or state.get('quantum_pending')
                    or service.store.path(eng.journal, False).exists())
    pending = bool(state.get('quantum_pending') or (active and row['draft'] != row['active']))
    schedule = {}
    if running and not critical:
        retry = service.refresh_state(inv['timezone']).get('retry_at') if waiting else None
        schedule = service.schedule(eng, inv['timezone'], waiting, retry)
    item = dict(
        id=row['id'], rev=row['rev'], name=p['name'], instance=p['instance'],
        multihop=p['multihop'], active=active, paused=row['paused'], pending=pending,
        status='manual' if critical or inv['issues'] else 'unverifiable',
        watchdog=watch, timezone=inv['timezone'], last_success=state.get('last_success'),
        next_run=schedule.get('next_run'), schedule_status=schedule.get('schedule_status'),
        samples=_samples(checks, now), check_time=check.get('time'), can_rotate=False,
        can_check=not (critical or inv['issues']), stale=True
    )
    if inv['issues'] or critical:
        item['rotate_block'] = 'guard_unconfirmed' if guard_pending else 'manual_required'
        return item
    peer = fields(inv, p)
    runtime = service.probes.snapshot(p, inv, peer)
    item.update(loaded=runtime.get('loaded_endpoint'), handshake=runtime.get('handshake'))
    if active and state.get('managed') != peer:
        item.update(status='manual', can_check=False, rotate_block='external_change')
        return item

    # Active policy only. A draft can have different aliases or routing.
    report = eng.review(eng.audit(p, inv), inv, profile=p, migrate=False)
    item['evidence'] = _evidence(state['records'], report, inv, p)
    issue = eng.relay_issue(relays, peer)
    if issue:
        item.update(status='manual', can_check=False, rotate_block=issue if fresh else 'catalog_stale')
        return item
    try:
        pair = selection.identify(relays, peer)
    except ValueError:
        item['rotate_block'] = 'unknown_peer' if fresh else 'catalog_stale'
        return item
    item.update(entry=locations[pair[0]], exit=locations[pair[1]])
    confirmed = live.get('confirmed_exit', {})
    if check.get('exit_status') == 'mismatch':
        item['exit_mismatch'] = True
    elif confirmed.get('host') == pair[1]:
        item['confirmed'] = confirmed.get('time')

    if not runtime.get('matches') or not runtime.get('loaded_endpoint'):
        item.update(status='runtime', rotate_block='runtime_peer')
        return item
    if active and p.get('quantum'):
        if runtime.get('quantum') is not True or runtime.get('quantum_suite') != quantum.SUITE:
            item.update(status='runtime', rotate_block='runtime_peer')
            return item
        item['quantum_suite'] = runtime['quantum_suite']
    if (check and check.get('runtime', {}).get('loaded_endpoint') == runtime['loaded_endpoint']
            and check['runtime'].get('quantum_suite') == item.get('quantum_suite')
            and 0 <= now - check['time'] <= max(600, 120 * p['interval'])):
        item['stale'] = False
        item['status'] = check['status']
    # Keep the dashboard's extra operational restrictions separate from
    # the same protection decision used for the active profile in the worker.
    reason = report.get('guard_error')
    if not reason:
        if routing.blocked(state['records'], report):
            reason = 'routing_conflict'
        elif not report['probe_safe']:
            reason = 'probe_path'
        elif not report['verified']:
            reason = 'manual_review_required'
        elif not running:
            reason = 'inactive'
        elif pending:
            reason = 'draft_pending'
        elif not fresh:
            reason = 'catalog_stale'
        elif p.get('quantum') and not helper():
            reason = 'quantum_unavailable'
        elif not selection.managed_allowed(relays, peer, p):
            reason = 'excluded_current'
    if reason:
        item['rotate_block'] = reason
    else:
        item['can_rotate'] = True
    return item


def dashboard(service):
    """No refresh, jobs, active probes or writes. Never return complete model rows."""
    now = service.now()
    rows = service.rows()
    meta, relays = service.catalog()
    locations = {
        r['hostname']: {k: r.get(k) for k in ('hostname', 'city_name', 'country_code')}
        for r in relays if not r['errors']
    }
    fresh = bool(relays) and meta.get('error') != 'catalog_stale' and 0 <= now - meta['fetched'] <= catalog.MAX_AGE
    waiting = meta['refresh_status'] in ('queued', 'running') or not fresh

    @cache
    def helper():
        # One passive trust decision for active PQ sessions in this GET only.
        return companion.status(service.store) in ('verified', 'manual')

    profiles = []
    for row in rows.values():
        try:
            item = _describe(service, row, now, relays, locations, fresh, waiting, helper)
        except (ValueError, KeyError, OSError):
            p = row['active'] or row['draft']
            item = dict(id=row['id'], name=p['name'], instance=p['instance'], status='unavailable')
        profiles.append(item)
    return dict(ok=True, profiles=profiles, now=now, catalog_ok=fresh)

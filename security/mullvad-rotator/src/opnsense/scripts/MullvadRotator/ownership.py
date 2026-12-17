"""Private, durable link from a verified commit to its two public relay identities."""
import hashlib
import json
import re

import routing
from storage import REV


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def scope(row, p, fields, commit):
    return digest([row['id'], commit, fields, {k: p[k] for k in (
        'server', 'peer', 'instance', 'interface', 'outer', 'multihop', 'quantum')}])


def valid(pair):
    return (isinstance(pair, (list, tuple)) and len(pair) == 2 and
            all(isinstance(h, str) and re.fullmatch('[a-z0-9][a-z0-9-]{0,62}', h) for h in pair))


def binding(row, p, job, relays):
    names = list(job['new'])
    by_name = {r['hostname']: r for r in relays if not r['errors']}
    return dict(scope=scope(row, p, job['target'], job['next_rev']), names=names,
                keys=[digest(by_name[h]['pubkey']) for h in names])


def legacy(row, state):
    """0.6.3/4 pinned the active UUIDs; require both durable commit records.

    Never infer a removed server from the current WireGuard configuration.
    Call before retention trimming. A GET only constructs an in-memory view.
    """
    p = row['active']
    managed = state.get('managed')
    if (not p or not managed or 'relay_binding' in state or state.get('good') != managed
            or not REV.fullmatch(state.get('commit') or '') or not state.get('last_success')
            or not state.get('success') or not state.get('history')):
        return
    last = state['success'][-1]
    profile = digest(routing.review_profile(p))
    reviewed = any(r.get('manual') and r.get('scenario') == 'review' and r.get('result') == 'passed'
                   and not r.get('revoked') and r.get('time', float('inf')) <= state['last_success']
                   and r.get('review_parts', {}).get('review_profile') == profile for r in state.get('records', ()))
    mtu = state.get('mtu')
    if not reviewed or (mtu and any(mtu.get(k) != p[k] for k in ('server', 'instance'))):
        return
    pair = [last.get('entry'), last.get('exit')]
    event = next((e for e in reversed(state['history']) if e.get('decision') == 'confirmed'), {})
    if (not valid(pair) or (pair[0] != pair[1]) != p['multihop'] or event.get('new') != pair
            or last.get('time') != state['last_success'] or event.get('time', 0) < last['time']
            or any(last.get(k) != p[k] for k in ('quantum', 'outer'))):
        return
    state['relay_binding'] = dict(scope=scope(row, p, managed, state['commit']), names=pair)


def classify(row, state, relays, values):
    """Return a reason and the set of old names unsafe to reuse."""
    p = row['active']
    if not p:
        return '', set()
    if state.get('managed') != values:
        return 'external_change', set()
    if not relays:
        return 'catalog_missing', set()
    proof = state.get('relay_binding')
    if proof is None:
        # Legacy profiles can continue ordinary strict identification. They
        # can never take the exceptional path without a historical binding.
        return '', set()
    if (not isinstance(proof, dict) or state.get('good') != values or not valid(proof.get('names'))
            or ('keys' in proof and (not isinstance(proof['keys'], list) or len(proof['keys']) != 2))
            or proof.get('scope') != scope(row, p, values, state.get('commit'))):
        return 'ownership_unknown', set()
    names = proof['names']
    address = 'ipv%d_addr_in' % p['outer']
    changed, missing = set(), set()
    for i, name in enumerate(names):
        rows = [r for r in relays if r['hostname'] == name]
        if len(rows) > 1 or (rows and rows[0]['errors']):
            return 'catalog_ambiguous', set()
        # A previous key/address showing up under a different name is not
        # evidence of retirement. Stop for operator investigation.
        key = proof.get('keys', [None, None])[i]
        if any(r['hostname'] != name and
               ((i == 0 and r[address] == values['serveraddress']) or
                (key and digest(r['pubkey']) == key) or
                (i == 1 and not p['quantum'] and r['pubkey'] == values['pubkey']))
               for r in relays):
            return 'catalog_ambiguous', set()
        if not rows:
            missing.add(name)
            continue
        r = rows[0]
        if ((key and digest(r['pubkey']) != key) or (i == 0 and r[address] != values['serveraddress'])
                or (i == 1 and not p['quantum'] and r['pubkey'] != values['pubkey'])
                or (i == 1 and p['multihop'] and str(r['multihop_port']) != str(values['serverport']))):
            changed.add(name)
    if changed:
        return 'relay_identity_changed', changed | missing
    return ('relay_removed' if missing else ''), missing

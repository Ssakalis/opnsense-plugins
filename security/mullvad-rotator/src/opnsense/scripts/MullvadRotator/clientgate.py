"""Client quarantine for a peer without a legal rollback target.

The caller owns the profile lock and, for arm/release, the short config lock.
The marker belongs to the WireGuard journal, separate from a guard change.
Only the root hook emits rules. Checking an issued command is never evidence
that the filter is active or that PF stopped matching an existing state.
"""
from functools import lru_cache
import hashlib
import ipaddress
import re
import time

import routing
from routing import gate_label as label
from storage import identifier, require, REV


def marker(key, token, plan, device, phase):
    require(isinstance(token, str) and REV.fullmatch(token) and phase in ('hold', 'opening'), 'gate_scope')
    body = ['gate-v1', identifier(key), token, phase, device, plan['lan'], *plan['sources']]
    return dict(version=1, id=key, token=token, phase=phase, device=device, lan=plan['lan'],
                sources=plan['sources'], seal=hashlib.sha256('|'.join(body).encode()).hexdigest())


def labels(key, token, plan):
    return {label(key, token, addr, reverse) for addr in plan['sources'] for reverse in (False, True)}


def address(value):
    """FreeBSD print_state uses IPv4:port and IPv6[port], without DNS."""
    try:
        if value.count(':') == 1:
            value = re.sub(r':[0-9]+$', '', value)
        else:
            value = re.sub(r'\[[0-9]+\]$', '', value)
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise ValueError('gate_states') from None


def state_ids(text, sources, lan, paths):
    """Parse both stack and wire tuples before terminating any state.

    Only an original sender pinned by the native guard is eligible. A reverse
    state or ambiguous translation involving that client needs operator review.
    PF ids are paired with creator ids as in CE's filter/lib/states.py.
    """
    require(isinstance(text, str) and (not text or text.endswith('\n')), 'gate_states')
    seen, selected = set(), []
    endpoint = r'([^ ()]+)(?: \(([^ ()]+)\))?'
    row = re.compile(r'^(\S+) \S+ ' + endpoint + r' (->|<-) ' + endpoint + r' +[^ ]+$')
    identity = re.compile(r'^ +id: ([a-f0-9]{16}) creatorid: ([a-f0-9]{8})(?: .*)?$', re.M)
    for record in re.split(r'\n(?=\S)', text) if text else ():
        parts = row.fullmatch(record.partition('\n')[0])
        ids = identity.findall(record)
        require(parts and len(ids) == 1, 'gate_states')
        state = '/'.join(ids[0])
        require(state not in seen and all(int(v, 16) for v in ids[0]), 'gate_states')
        seen.add(state)
        iface, left, left_nat, arrow, right, right_nat = parts.groups()
        sender = (left_nat or left) if arrow == '->' else (right_nat or right)
        endpoints = [address(v) for v in (left, left_nat, right, right_nat) if v]
        if address(sender) not in sources:
            require(not set(endpoints).intersection(sources), 'gate_states')
            continue
        require(sum(ip in sources for ip in endpoints) == 1, 'gate_states')
        # A floating state ('all') must still identify the ingress interface
        # or, for the translated outbound leg, one of this profile's paths.
        orig = re.findall(r'^ +origif: (\S+)$', record, re.M)
        allowed = paths if arrow == '->' else {lan}
        require(len(orig) <= 1 and (orig[0] if orig else iface) in allowed
                and (iface == 'all' or iface in allowed), 'gate_states')
        selected.append(state)
    require(len(selected) <= 128, 'gate_states')
    return selected


class ClientGate:
    def __init__(self, eng, pf=routing._pf):
        self.e, self.pf = eng, pf
        self.key = 'gate-' + identifier(eng.key)

    def pending(self):
        return self.e.store.path(self.key, False).exists()

    def plan(self, inv):
        guard = self.e.row.get('guard')
        require(guard and inv.get('guards', {}).get(self.e.key) == guard and not inv.get('issues')
                and inv.get('supported') and not inv.get('ha') and routing.client_sources(guard, inv), 'gate_scope')
        interfaces = [i for i in inv['interfaces'] if i['id'] == guard['lan'] and i['enabled']]
        require(len(interfaces) == 1, 'gate_scope')
        dev = interfaces[0]['device']
        require(re.fullmatch('[a-zA-Z][a-zA-Z0-9._-]{0,30}', dev) and
                sum(i['device'] == dev for i in inv['interfaces']) == 1, 'gate_scope')
        return guard, dev

    def snapshot(self, inv, token, *, hold, fingerprint=None):
        plan, _ = self.plan(inv)
        # One independent snapshot per checkpoint, shared by the WAN guard,
        # audit and quarantine parser to avoid mixing different PF revisions.
        pf = lru_cache(maxsize=32)(self.pf)
        require({plan['lan'], *plan['uplinks'], self.e.p['interface']} <= routing.filtered_interfaces(inv, pf),
                'gate_scope')
        enabled, rules, nat, nat_ok = routing._snapshot(pf)
        require(enabled and rules and nat_ok, 'gate_unconfirmed')
        # Translation with an implicit pass can bypass inbound filtering.
        require(not any('pass' in r.words and r.kind in ('rdr', 'binat', 'nat') for r in nat), 'gate_scope')
        require(routing.guard_loaded(self.e.key, plan, inv, pf=pf), 'gate_unconfirmed')
        expected = labels(self.e.key, token, plan)
        if hold:
            actual = routing.gate_rules(self.e.key, inv, rules)
            require({r.id.partition(':')[2] for r in actual} == expected, 'gate_unconfirmed')
        else:
            require(not any(r.id.partition(':')[2] in expected for r in rules), 'gate_unconfirmed')
        audit = routing.audit(self.e.p, inv, pf)
        require(audit['guard_plan'] == plan and not audit['errors'] and audit['probe_safe']
                and all(audit['policy'].values()), 'gate_scope')
        require(not fingerprint or audit['fingerprint'] == fingerprint, 'routing_changed')
        return plan

    def owned(self, token, inv):
        plan, device = self.plan(inv)
        saved = self.e.store.read(self.key)
        require(saved and saved == inv.get('client_gates', {}).get(self.e.key)
                and saved == marker(self.e.key, token, plan, device, saved.get('phase')), 'gate_unconfirmed')
        return saved

    def states(self, plan, inv):
        # FreeBSD pfctl's show-states path may lose the iteration error.
        # Reject a truncated or silently empty reply even with exit code 0.
        def count():
            counts = re.findall(r'^ +current entries +([0-9]+) *$', self.pf('-si') or '', re.M)
            require(len(counts) == 1, 'gate_states')
            return int(counts[0])

        interfaces = routing._index(inv['interfaces'], 'id')
        lan = interfaces[plan['lan']]['device']
        paths = {interfaces[k]['device'] for k in [self.e.p['interface'], *plan['uplinks']]}
        for _ in range(3):
            before = count()
            text = self.pf('-vvss')
            selected = state_ids(text, plan['sources'], lan, paths)
            if before == count() == len(re.findall(r'^ +id:', text, re.M)):
                return selected
        raise ValueError('gate_states')

    def check(self, job, inv):
        token = job['gate']
        require(self.owned(token, inv)['phase'] == 'hold', 'gate_unconfirmed')
        plan = self.snapshot(inv, token, hold=True, fingerprint=job['fingerprint'])
        require(not self.states(plan, inv), 'gate_states')

    def status(self, inv):
        try:
            if not self.pending():
                return 'absent'
            inv = inv or self.e.inspect()
            token = self.e.store.read(self.key)['token']
            self.check(dict(gate=token, fingerprint=None), inv)
            return 'loaded'
        except (ValueError, KeyError, TypeError, OSError):
            return 'unconfirmed'

    def reload(self, inv, record):
        current = self.e.inspect()
        require(current['revision'] == inv['revision'], 'revision_conflict')
        require(self.owned(record['token'], current) == record, 'gate_unconfirmed')
        guard = self.e.row['guard']
        require({guard['lan'], *guard['uplinks'], self.e.p['interface']}
                <= routing.filtered_interfaces(current, self.pf), 'gate_scope')
        peers = [r for r in inv['clients'] if r['uuid'] == self.e.p['peer']]
        require(len(peers) == 1, 'gate_scope')
        expected = {k: peers[0][k] for k in ('serveraddress', 'serverport', 'pubkey')}
        try:
            self.e.native('reload_gate', profile=self.e.p, revision=inv['revision'], expected=expected,
                          guard=self.e.row['guard'], routing_hash=inv['routing_hash'], marker=record)
        except Exception:
            # Even a failed reload may have modified PF. A later explicit
            # resume can prove the loaded state without reapplying a peer.
            raise ValueError('gate_unconfirmed') from None
        current = self.e.inspect()
        require(current['revision'] == inv['revision'], 'revision_conflict')
        self.owned(record['token'], current)
        return current

    def arm(self, job, inv):
        token = job['gate']
        plan, device = self.plan(inv)
        fingerprint = job['fingerprint']
        if self.pending():
            saved = self.owned(token, inv)
            # A durable marker may precede PF activation or state cleanup.
            # Retry only on an exact marker and a coherent filter snapshot.
            require(saved['phase'] == 'hold' or job['phase'] in ('opening', 'resuming'), 'gate_unconfirmed')
            if saved['phase'] == 'hold' and self.status(inv) == 'loaded':
                self.check(job, inv)
                return
        present = any(r.id.partition(':')[2] in labels(self.e.key, token, plan)
                      for r in routing._snapshot(self.pf)[1])
        require(not present or self.pending(), 'gate_unconfirmed')
        self.snapshot(inv, token, hold=present, fingerprint=fingerprint)
        record = marker(self.e.key, token, plan, device, 'hold')
        self.e.store.write(self.key, record)
        current = self.reload(inv, record)
        self.snapshot(current, token, hold=True, fingerprint=job['fingerprint'])
        # Stop new flows first. Neither a blanket flush nor an IP/network
        # wildcard is safe here. Re-read all states after the exact removals.
        deadline = time.monotonic() + 8
        for state in self.states(plan, current):
            # DHCP and VIP ownership can change without altering the config
            # revision. Recheck the live owner, loaded rules and exact state
            # under the gate before each targeted removal.
            require(time.monotonic() < deadline, 'gate_states')
            if state not in self.states(plan, current):
                continue  # the connection expired on its own
            fresh = self.e.inspect()
            require(fresh['revision'] == current['revision'], 'revision_conflict')
            require(self.owned(token, fresh) == record, 'gate_unconfirmed')
            self.snapshot(fresh, token, hold=True, fingerprint=fingerprint)
            require(time.monotonic() < deadline and self.pf('-k', 'id', '-k', state) is not None, 'gate_states')
        self.check(job, self.e.inspect())

    def retain_hold(self, job, inv):
        """Restore the request for the next filter reload, never assert PF protection."""
        token = job['gate']
        prior = inv.get('client_gates', {}).get(self.e.key)
        if not prior:
            return
        plan, device = self.plan(inv)
        hold = marker(self.e.key, token, plan, device, 'hold')
        opening = marker(self.e.key, token, plan, device, 'opening')
        # A concurrent change to another owner's marker must survive.
        if prior in (hold, opening) and (not self.pending() or self.e.store.read(self.key) == opening):
            self.e.store.write(self.key, hold)

    def release(self, job, inv):
        token = job['gate']
        require(job['phase'] in ('prepared', 'opening'), 'gate_unconfirmed')
        if self.pending():
            saved = self.owned(token, inv)
            expected = labels(self.e.key, token, saved)
            present = any(r.id.partition(':')[2] in expected for r in routing._snapshot(self.pf)[1])
            self.snapshot(inv, token, hold=present, fingerprint=job['fingerprint'])
            if saved['phase'] == 'hold':
                if job['phase'] == 'opening':
                    self.check(job, inv)
                # 'prepared' cancellation was proven by the caller to have
                # made no peer change, including when PF activation failed.
                saved = marker(self.e.key, token, self.e.row['guard'], saved['device'], 'opening')
                self.e.store.write(self.key, saved)
            fresh = self.e.inspect()
            require(fresh['revision'] == inv['revision'], 'revision_conflict')
            require(self.owned(token, fresh) == saved, 'gate_unconfirmed')
            plan = self.snapshot(fresh, token, hold=present, fingerprint=job['fingerprint'])
            if present and job['phase'] == 'opening':
                require(not self.states(plan, fresh), 'gate_states')
            inv = self.reload(fresh, saved) if present else fresh
        self.snapshot(inv, token, hold=False, fingerprint=job['fingerprint'])
        if self.pending():
            self.e.store.write(self.key, None)

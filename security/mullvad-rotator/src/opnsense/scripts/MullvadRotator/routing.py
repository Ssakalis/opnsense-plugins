"""Read-only, conservative PF checks. No shell, pf ruleset write or traffic generation."""
import hashlib
import ipaddress
import json
import re
import subprocess
from collections import Counter
from dataclasses import dataclass

ALIAS = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,30}")
LABEL = re.compile(r' label "([0-9a-fA-F-]{32,36})"')
ADDRESS = r"(! ?)?([^ ]+)"


def _pf(*args):
    try:
        completed = subprocess.run(
            ["/sbin/pfctl", *args], stdin=subprocess.DEVNULL, capture_output=True,
            env={"LC_ALL": "C", "PATH": "/bin:/sbin:/usr/bin:/usr/sbin"}, timeout=3, check=True,
        )
        # A failed anchor lookup can warn on stderr with empty stdout and exit 0.
        if '-a' in args and completed.stderr:
            return None
        if len(completed.stdout) <= 8 * 1024 * 1024:
            return completed.stdout.decode()
    except (OSError, UnicodeError, subprocess.SubprocessError):
        pass
    return None


@dataclass
class Rule:
    text: str
    id: str
    packets: int = None
    empty_anchor: bool = False

    def __post_init__(self):
        # Never use a label or description as evidence of a match.
        self.text = re.sub(r' label "[^"]*"', '', self.text)
        self.text = re.sub(r'<(\w+):[0-9*]+>', r'<\1>', self.text)
        selectors, arrow, target = self.text.partition(' -> ')
        selectors = re.sub(r'\(([A-Za-z0-9._-]+(?::network|:peer|:broadcast)?):[0-9*]+\)', r'(\1)', selectors)
        self.text = selectors + arrow + target
        self.words = self.text.split()
        self.kind = ' '.join(self.words[:2]) if self.words[0] == 'no' else self.words[0]
        self.device = self.value('on')
        self.family = 4 if 'inet' in self.words else 6 if 'inet6' in self.words else 0
        self.src, self.dst = '', ''
        if 'all' in self.words:
            self.src = self.dst = 'any'
        match = re.search(r' from ' + ADDRESS + r' to ' + ADDRESS, self.text)
        if match:
            a, b, c, d = match.groups()
            self.src, self.dst = ('!' if a else '') + b, ('!' if c else '') + d
        self.broad = bool(self.src) and not re.search(
            r' (?:proto|port|user|group|os|received-on|!received-on|tos|probability|'
            r'prio|fragment|once|divert-to|rtable|icmp-type|icmp6-type|! tagged|flags|nat-to|af-to|rdr-to)(?: |$)',
            self.text.split(' -> ')[0].replace(' flags any', '').replace(' flags S/SA', ''),
        )

    def value(self, key):
        return self.words[self.words.index(key) + 1] if key in self.words[:-1] else ''

    def covers(self, direction, device, family):
        return direction in self.words and self.device == device and self.family in (0, family)

    def routes(self, device, gateway):
        expected = f'({device} {gateway})' if gateway else device
        return bool(device) and f' route-to {expected} ' in self.text + ' '


def _rules(text, prefix=''):
    result = []
    for line in (text or '').splitlines():
        count = re.search(r'\bPackets:\s*(\d+)', line)
        if line.lstrip().startswith('[') and count and result:
            result[-1].packets = int(count[1])
        match = re.match(r'^@(\d+) (.+)$', line)
        if match:
            label = LABEL.search(line)
            rule_id = prefix + '@' + match[1] + (':' + label[1] if label else '')
            result.append(Rule(match[2], rule_id))
    return result


def _table(name, pf):
    if not isinstance(name, str) or not ALIAS.fullmatch(name):
        return None
    content = pf('-t', name, '-T', 'show')
    if content is None or len(content) > 65536:
        return None
    try:
        nets = [ipaddress.ip_network(line.strip(), strict=False)
                for line in content.splitlines() if line.strip()]
        return sorted(nets, key=lambda n: (n.version, n)) if len(nets) <= 1024 else None
    except ValueError:
        return None


def _index(rows, key='uuid'):
    return {row[key]: row for row in rows}


def filtered_interfaces(inv, pf):
    """Return only exact, unique native assignments with PF enabled on every required layer."""
    listing = pf('-v', '-s', 'Interfaces')
    if not isinstance(listing, str) or not listing.endswith('\n'):
        return set()
    seen = Counter()
    plain = set()
    for line in listing.splitlines():
        if line.strip():
            device = line.split()[0]
            seen[device] += 1
            if line == device:
                plain.add(device)
    filtered = {dev for dev in plain if seen[dev] == 1}
    devices = Counter(i['device'] for i in inv['interfaces'])
    names = Counter(i['id'] for i in inv['interfaces'])
    return {i['id'] for i in inv['interfaces']
            if names[i['id']] == devices[i['device']] == 1 and i['enabled']
            and i.get('present', True) and not i.get('skip_pf')
            and isinstance(i['device'], str) and re.fullmatch('[a-zA-Z][a-zA-Z0-9._-]{0,30}', i['device'])
            and {i['device'], *i.get('filter_layers', ())} <= filtered}


def _local_addresses(inv):
    # A configured /24 (or /64) describes one local endpoint, not 256
    # firewall addresses. Client aliases, by contrast, may describe networks.
    values = [*inv.get('local_addresses', ())]
    values.extend(a for i in inv['interfaces'] for a in i.get('addresses', ()))
    values.extend(a for s in inv['servers'] for a in s.get('tunneladdress', ()))
    values.extend(g['managed']['probe'] for g in inv.get('guards', {}).values() if g.get('managed'))
    result = set()
    for value in values:
        if not isinstance(value, str):
            raise ValueError('gate_scope')
        ip = ipaddress.ip_interface(value).ip
        result.add(ip)
        if ip.version == 6 and ip.ipv4_mapped:
            result.add(ip.ipv4_mapped)
    return result


def client_sources(plan, inv):
    """Gate sources are individually pinned hosts, never ranges or local addresses."""
    try:
        own = _local_addresses(inv)
        hosts = [ipaddress.ip_address(s) for s in plan['sources']]
        return bool(hosts) and all(ip not in own and not (ip.version == 6 and ip.ipv4_mapped)
                                   for ip in hosts)
    except (ValueError, KeyError, TypeError):
        return False


def _snapshot(pf):
    enabled = bool(re.search(r'^Status:\s+Enabled\b', pf('-si') or '', re.M))
    raw = pf('-vvsr')
    nat = pf('-vvsn')

    def parsed(lines):
        if lines is None:
            return False
        return all(not line.strip() or line.lstrip().startswith(('[', '}'))
                   or re.match(r'^@\d+ ', line) for line in lines.splitlines())

    rules, translations = _rules(raw), _rules(nat, 'nat')
    # Check the contents again on every snapshot. Unknown or unreadable anchors
    # remain in the path and cannot establish a no-translation guarantee.
    if any(r.text in ('nat-anchor "miniupnpd" all', 'rdr-anchor "miniupnpd" all',
                      'anchor "miniupnpd" all') for r in rules + translations):
        empty_nat = pf('-a', 'miniupnpd', '-sn') == ''
        if empty_nat:
            # Keep the 0.6.3 fingerprint format. In particular do not remove
            # the rdr/filter references from the ordered lists.
            translations = [r for r in translations if r.text != 'nat-anchor "miniupnpd" all']
        anchors = [r for r in rules + translations if r.text in (
            'rdr-anchor "miniupnpd" all', 'anchor "miniupnpd" all')]
        if anchors and empty_nat and pf('-a', 'miniupnpd', '-sr') == '':
            for r in anchors:
                r.empty_anchor = True
    # ACME installs wildcard references even between challenges. Check the
    # parent and children afresh. Keep all references in the review fingerprint.
    acme = [r for r in rules if r.text == 'anchor "acme-client/*" all']
    acme.extend(r for r in translations if r.text in (
        'nat-anchor "acme-client/*" all', 'rdr-anchor "acme-client/*" all'))
    if acme and all(pf('-a', name, flag) == '' for name in ('acme-client/*', 'acme-client')
                    for flag in ('-sr', '-sn', '-sA')):
        for r in acme:
            r.empty_anchor = True
    return enabled and parsed(raw), rules, translations, parsed(nat)


def _contains(token, ip):
    try:
        return ip in ipaddress.ip_network(token, strict=False)
    except ValueError:
        return True  # unresolved may match, fail closed for earlier quick rules


def _retags(rules, tag, sources):
    """PF keeps only the last tag. A different mark can defeat a WAN block."""
    for r in rules:
        if r.value('tag') not in ('', tag) and (r.kind != 'match' or any(
                _contains(r.src, ipaddress.ip_address(s)) for s in sources)):
            return r
    return None


def _managed(p, inv, tables, client):
    interfaces = _index(inv['interfaces'], 'id')
    iface = interfaces[p['interface']]
    dev = iface['device']
    gw = _index(inv['gateways']).get(p.get('gateway4'), {})
    server = _index(inv['servers']).get(p['server'], {})
    local = _index(inv['aliases'], 'name').get(p['local_alias'], {})
    destinations = tables[p['local_alias']]
    if not (server.get('interface') == dev and server.get('disableroutes')
            and re.fullmatch(r'wg[0-9]{1,5}', dev) and server.get('current') and server.get('present')
            and gw.get('enabled') and gw.get('family') == 4 and not gw.get('default')
            and gw['interface'] == p['interface'] and gw['gateway'] == server.get('gateway')
            and re.fullmatch('[A-Za-z0-9_-]{1,32}', gw.get('name', '')) and gw['name'] != '0'
            and gw['name'] not in inv.get('gateway_groups', []) and local.get('enabled')
            and local['type'] in ('host', 'network') and p['local_alias'] != p['source_alias']
            and any(n.version == 4 for n in destinations) and all(n.prefixlen for n in destinations)):
        return None
    try:
        hop = ipaddress.IPv4Address(gw['gateway'])
        addresses = [ipaddress.ip_interface(s) for s in server['tunneladdress']]
        probe, = [a for a in addresses if a.version == 4]
        if probe.network.prefixlen != 32 or len({str(probe.ip), str(hop), client}) != 3:
            return None
        if any(ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_reserved
               for ip in (probe.ip, hop)):
            return None
        bindings = [(row['id'], ipaddress.ip_interface(addr)) for row in inv['interfaces']
                    for addr in row.get('addresses', [])]
        if [(i, a) for i, a in bindings if str(a.ip) in (str(probe.ip), str(hop), client)] != [(p['interface'], probe)]:
            return None
    except ValueError:
        return None
    return dict(alias=p['source_alias'], local=p['local_alias'], probe=str(probe.ip),
                gateway=gw['name'], device=dev, next_hop=str(hop))


def _guard_plan(p, inv, tables, snapshot, tag, report):
    """Pin only an unambiguous static client, never a subnet or a changing alias."""
    enabled, rules, nat, nat_ok = snapshot
    lans, uplinks = p['source_interfaces'], p['uplinks']
    if not (enabled and rules and nat_ok and inv.get('supported') and inv.get('enabled')
            and not inv.get('ha') and not inv.get('issues') and len(lans) == 1 and p['wan'] in uplinks):
        return None
    interfaces = _index(inv['interfaces'], 'id')
    devices = set()
    for key in [*lans, *uplinks, p['interface']]:
        iface = interfaces.get(key, {})
        dev = iface.get('device')
        if not (re.fullmatch('[A-Za-z][A-Za-z0-9_]{0,31}', key) and iface.get('enabled') and dev
                and dev != 'lo0' and dev not in devices):
            return None
        devices.add(dev)
    if any(g['enabled'] and g['default'] and g['interface'] not in uplinks for g in inv['gateways']):
        return None
    aliases = _index(inv['aliases'], 'name')
    sources = {}
    try:
        for name in {p['source_alias'], p['alias6']} - {''}:
            row = aliases.get(name, {})
            if not (row.get('enabled') and row.get('type') == 'host' and row.get('hosts')):
                return None
            hosts = [ipaddress.ip_address(s) for s in row['hosts']]
            if sorted((ipaddress.ip_network(h) for h in hosts), key=lambda n: (n.version, n)) != tables[name]:
                return None
            for ip in hosts:
                if (ip.version in sources or ip.is_unspecified or ip.is_multicast or ip.is_loopback
                        or '%' in str(ip) or (ip.version == 4 and name != p['source_alias'])
                        or (ip.version == 6 and name != (p['alias6'] or p['source_alias']))):
                    return None
                sources[ip.version] = str(ip)
    except ValueError:
        return None
    if 4 not in sources or (p['alias6'] and 6 not in sources):
        return None
    plan = dict(sources=[sources[f] for f in sorted(sources)], lan=lans[0], uplinks=uplinks)
    if not client_sources(plan, inv):
        return None
    saved = inv.get('guards', {}).get(p['id'])
    if saved and any(saved.get(k) != v for k, v in plan.items()):
        return None
    if len(sources) == 1:
        managed = _managed(p, inv, tables, sources[4])
        if managed:
            plan['managed'] = managed
        elif p['ipv6'] == 'ipv4_only':
            return None
    if saved and 'managed' in saved and saved != plan:
        return None
    lan = interfaces[lans[0]]['device']
    if 'managed' in plan:
        conflict = _managed_conflict(rules, plan['managed'], lan, tag, sources[4])
        if conflict:
            code = 'dns_native_required' if _dns(conflict) else 'guard_rule_conflict'
            report('error' if saved and saved.get('managed') else 'unknown', code, lans[0], conflict)
            return None
    conflict = _retags(rules + nat, tag, sources.values()) or next((r for r in nat if tag in r.words), None)
    if conflict:
        report('error' if saved else 'unknown', 'guard_rule_conflict', lans[0], conflict)
        return None
    for r in rules:
        if tag not in r.words:
            continue
        if saved and r.broad and r.dst == 'any' and any(
                (r.kind == 'match' and r.covers('in', lan, family) and r.value('tag') == tag and r.src == source)
                or (r.kind == 'block' and 'quick' in r.words and r.src == 'any' and r.value('tagged') == tag
                    and any(r.covers('out', interfaces[u]['device'], family) for u in uplinks))
                for family, source in sources.items()):
            continue
        if 'managed' in plan and _lan_rule(r, plan['managed'], lan, tag, 'pass'):
            continue
        # A basic dual-stack guard marks traffic but leaves the gateway pass
        # to the operator. Recognise only the exact corresponding policy rule.
        if saved and 'managed' not in saved and any(
                r.kind == 'pass' and r.covers('in', lan, family) and r.family == family
                and r.broad and 'quick' in r.words and 'tagged' not in r.words and r.value('tag') == tag
                and r.src == '<%s>' % (p['source_alias'] if family == 4 else p['alias6'] or p['source_alias'])
                and r.dst == '!<%s>' % p['local_alias']
                and r.routes(interfaces[p['interface']]['device'],
                             _index(inv['gateways']).get(p.get('gateway%d' % family), {}).get('gateway'))
                for family in sources if family == 4 or p['ipv6'] == 'tunnel'):
            continue
        report('error' if saved else 'unknown', 'dns_native_required' if _dns(r) else 'guard_rule_conflict', lans[0], r)
        return None
    return plan


def _lan_rule(rule, managed, lan, tag, kind):
    return (rule.kind == kind and rule.covers('in', lan, 4) and rule.family == 4 and rule.broad
            and 'quick' in rule.words and 'tagged' not in rule.words
            and rule.src == "<%s>" % managed['alias'] and rule.dst == "!<%s>" % managed['local']
            and (not rule.value('tag') if kind == 'block' else
                 rule.value('tag') == tag and rule.routes(managed['device'], managed['next_hop'])))


def _dns(rule):
    return bool(re.search(r' to [^ ]+ port (?:= )?(?:53|domain)(?: |$)', rule.text))


def _managed_conflict(rules, managed, lan, tag, source):
    """Like the native LAN transaction, accept only one client gateway pass."""
    seen = False
    for rule in rules:
        if rule.kind != 'pass' or 'out' in rule.words or rule.family == 6 or rule.device not in ('', lan):
            continue
        if _lan_rule(rule, managed, lan, tag, 'pass'):
            if seen:
                return rule
            seen = True
            continue
        explicit = rule.src in ('<%s>' % managed['alias'], source, source + '/32')
        if not explicit and not _contains(rule.src, ipaddress.ip_address(source)):
            continue
        if _dns(rule) or rule.value('tag') == tag:
            return rule
        # The operator's one all-protocol pass to any may still be untagged
        # before initial setup. Other passes to this gateway are ambiguous.
        gateway = rule.routes(managed['device'], managed['next_hop'])
        if gateway or (explicit and rule.dst in ('any', '!<%s>' % managed['local'])):
            if seen or not explicit or not rule.broad or rule.dst not in ('any', '!<%s>' % managed['local']):
                return rule
            seen = True
    return None


def _first_guard(rules, tag, direction, device, family, source):
    for rule in rules:
        if rule.family not in (0, family) or rule.device not in ('', device):
            continue
        if ('out' if direction == 'in' else 'in') in rule.words:
            continue
        if rule.kind == 'pass' and 'quick' in rule.words:
            # Even a protocol-specific pass can bypass the mark. On egress
            # the source may already have been translated.
            if direction == 'out' or _contains(rule.src, ipaddress.ip_address(source)):
                return None, rule
        if not (rule.broad and rule.covers(direction, device, family) and rule.dst == 'any'):
            continue
        if direction == 'in':
            if rule.kind == 'match' and rule.src == source and rule.value('tag') == tag:
                return rule, None
        elif (rule.kind == 'block' and rule.src == 'any' and 'quick' in rule.words
              and rule.value('tagged') == tag):
            return rule, None
    return None, None


def _native_dns_conflict(rules, dev, family, src, tag, wg, gateway, local, networks):
    """Check only the native DNS exception described in the wizard.

    CE expands TCP/UDP into separate PF records. Require two matching passes
    immediately followed by the two unconditional fallback blocks. A broad
    local pass above those rules can route a private resolver outside WG.
    """
    local_pass = None
    checked = 0
    for pos, rule in enumerate(rules):
        if pos < checked or rule.kind != 'pass' or not rule.covers('in', dev, family):
            continue
        if (rule.src in (src, 'any', f'({dev}:network)') and rule.dst == f'<{local}>'
                and 'quick' in rule.words and (rule.broad or _dns(rule))):
            local_pass = rule
        if rule.src != src or not _dns(rule):
            continue
        try:
            address = ipaddress.ip_address(rule.dst)
        except ValueError:
            return rule
        if local_pass and any(address in net for net in networks):
            return local_pass
        group = rules[pos:pos + 4]
        if (address.version != family or address.is_multicast or address.is_unspecified or len(group) < 4
                or any({r.value('proto') for r in pair} != {'tcp', 'udp'} for pair in (group[:2], group[2:]))):
            return rule
        for index, r in enumerate(group):
            if (not r.covers('in', dev, family) or r.family != family or 'quick' not in r.words
                    or r.src != src or r.dst != rule.dst or not _dns(r) or 'tagged' in r.words
                    or r.words.count('port') != 1
                    or (index < 2 and (r.kind != 'pass' or r.value('tag') != tag or not r.routes(wg, gateway)))
                    or (index >= 2 and (r.kind != 'block' or 'tag' in r.words or 'route-to' in r.words))):
                return rule
        checked = pos + 4
    return None


def guard_loaded(profile_id, plan, inv, pf=_pf):
    """Confirm hook output in the running ruleset, independently of gateway health."""
    enabled, rules, nat, nat_ok = _snapshot(pf)
    if not enabled or not rules:
        return False
    tag = 'MV_NO_WAN_' + profile_id.replace('-', '')[:12].upper()
    if not plan:
        # A manual Pass and its WAN block can legitimately retain the same tag.
        return not any(r.kind == 'match' and r.value('tag') == tag for r in rules)
    if (not nat_ok or not {plan['lan'], *plan['uplinks']} <= filtered_interfaces(inv, pf)
            or not client_sources(plan, inv) or _retags(rules + nat, tag, plan['sources'])
            or any('anchor' in r.kind and not r.empty_anchor for r in rules + nat)):
        return False
    interfaces = _index(inv['interfaces'], 'id')
    lan = interfaces.get(plan['lan'], {}).get('device')

    for source in plan['sources']:
        family = ipaddress.ip_address(source).version
        if not lan or not _first_guard(rules, tag, 'in', lan, family, source)[0]:
            return False
        for name in plan['uplinks']:
            dev = interfaces.get(name, {}).get('device')
            if not dev or not _first_guard(rules, tag, 'out', dev, family, source)[0]:
                return False
    if 'managed' in plan:
        m = plan['managed']
        if (inv.get('guards', {}).get(profile_id) != plan
                or _table(m['alias'], pf) != [ipaddress.ip_network(plan['sources'][0])]):
            return False
        if _managed_conflict(rules, m, lan, tag, plan['sources'][0]):
            return False
        if not any(_lan_rule(a, m, lan, tag, 'pass') and _lan_rule(b, m, lan, tag, 'block')
                   for a, b in zip(rules, rules[1:])):
            return False
        gateways = [g for g in inv['gateways'] if g.get('name') == m['gateway']]
        if len(gateways) != 1:
            return False
        gw = gateways[0]
        p = dict(id=profile_id, uplinks=plan['uplinks'], wan=plan['uplinks'][0],
                 interface=gw['interface'], gateway4=gw['uuid'])
        return _probe_path(p, inv, m['probe'], (enabled, rules, nat, nat_ok), managed=m)[1]
    return True


def _probe_path(p, inv, source, snapshot, managed=None):
    """Return whether source is protected and whether it is also policy routed."""
    enabled, rules, nat, nat_ok = snapshot
    interfaces = _index(inv['interfaces'], 'id')
    family = ipaddress.ip_address(source).version
    gw = _index(inv['gateways']).get(p.get('gateway' + str(family)), {})
    wg = interfaces.get(p['interface'], {}).get('device')
    if not (enabled and rules and nat_ok and p['uplinks'] and p['wan'] in p['uplinks'] and wg
            and gw.get('enabled') and gw.get('interface') == p['interface']
            and gw.get('family') == family and not gw.get('default')):
        return False, False
    known_devices = {i['device'] for i in inv['interfaces']}
    saved = inv.get('guards', {}).get(p.get('id'), {})
    m = saved.get('managed', {})
    # A probe owned by the managed plan needs the same source, exact No NAT
    # and hook proof during diagnosis and live checks as at activation.
    if managed is None and m and family == 4:
        managed = m
    owned = (m and m.get('probe') == source and m.get('device') == wg
             and m.get('gateway') == gw.get('name') and m.get('next_hop') == gw.get('gateway')
             and saved.get('uplinks') == p['uplinks'])
    if managed and not (owned and m == managed):
        return False, False
    policy = True
    for uplink in p['uplinks']:
        interface = interfaces.get(uplink, {})
        dev = interface.get('device')
        if not dev or dev == wg or not interface.get('enabled'):
            return False, False
        # Outbound filter sees translated addresses. Require no translation for the
        # bound source, including for fallback if the gateway pass disappears.
        for rule in nat:
            if rule.empty_anchor or rule.text == 'no nat proto carp all':
                continue
            if rule.family not in (0, family) or (rule.device in known_devices and rule.device != dev):
                continue
            if 'binat' in rule.kind or rule.kind == 'nat-anchor':
                return False, False
            if rule.kind not in ('nat', 'no nat') or not _contains(rule.src, ipaddress.ip_address(source)):
                continue
            if (rule.kind == 'no nat' and rule.device == dev and rule.broad
                    and rule.src in (source, 'any') and rule.dst == 'any' and 'tagged' not in rule.words):
                if managed and rule.src != source:
                    return False, False
                break
            return False, False
        else:
            if managed:
                return False, False
        routed, guard = False, False
        for rule in rules:
            if ('in' in rule.words or rule.family not in (0, family)
                    or (rule.device in known_devices and rule.device != dev)
                    or not _contains(rule.src, ipaddress.ip_address(source))):
                continue
            if rule.empty_anchor or rule.value('proto') == 'udp':
                continue  # the only bound probes are ICMP echo and HTTPS/TCP
            if rule.kind == 'anchor' or set(rule.words) & {'dup-to', 'nat-to', 'af-to', 'rdr-to'}:
                return False, False
            if 'quick' not in rule.words:
                continue
            exact = (rule.covers('out', dev, family) and rule.broad and rule.dst == 'any'
                     and 'tagged' not in rule.words)
            if rule.kind == 'block' and exact and rule.src in (source, 'any'):
                guard = not managed or rule.src == source
                break
            if rule.kind == 'pass':
                hook = False
                if owned:
                    tag = 'MV_NO_WAN_' + p['id'].replace('-', '')[:12].upper()
                    label = hashlib.md5(f'mvr-probe:{tag}:{uplink}:{source}'.encode(), usedforsecurity=False).hexdigest()
                    hook = rule.id.endswith(':' + label)
                if (not routed and exact and (hook or (not managed and inv.get('skip_rules') is True)) and rule.src == source
                        and rule.routes(wg, gw.get('gateway'))):
                    routed = True
                else:
                    return False, False
        if not guard:
            return False, False
        policy &= routed
    return True, policy


def probe_safe(profile, inventory, source, pf=_pf):
    return (set(profile['uplinks']) <= filtered_interfaces(inventory, pf)
            and _probe_path(profile, inventory, source, _snapshot(pf))[0])


def probe_policy(profile, inventory, source, pf=_pf):
    return (set(profile['uplinks']) <= filtered_interfaces(inventory, pf)
            and _probe_path(profile, inventory, source, _snapshot(pf))[1])


def _digest(value):
    return hashlib.sha256(json.dumps(value, default=str, sort_keys=True).encode()).hexdigest()


def review_profile(p):
    return {k: p.get(k) for k in ('id', 'server', 'peer', 'interface', 'wan', 'uplinks',
            'source_interfaces', 'source_alias', 'alias6', 'local_alias', 'gateway4', 'gateway6', 'ipv6')}


def gate_label(profile_id, token, source, reverse=False):
    role = 'to:' if reverse else ''
    return hashlib.sha256(f'gate-v1:{role}{profile_id}:{token}:{source}'.encode()).hexdigest()[:32]


def gate_rules(profile_id, inv, rules):
    """Recognize only the full, first-match, literal emission of the native hook.

    Keep the raw ruleset for all live checks. A partial set, stale owner, altered
    selector, duplicate label or earlier bypass never qualifies for exclusion.
    """
    gate = inv.get('client_gates', {}).get(profile_id) or {}
    guard = inv.get('guards', {}).get(profile_id) or {}
    device = gate.get('device')
    if not (guard and device and re.fullmatch('[a-f0-9]{32}', gate.get('token', ''))
            and _index(inv['interfaces'], 'id').get(guard['lan'], {}).get('device') == device):
        return []
    expected = {}
    for source in guard['sources']:
        proto = 'inet6' if ipaddress.ip_address(source).version == 6 else 'inet'
        for reverse, scope in ((False, f'on {device} {proto} from {source} to any'),
                               (True, f'{proto} from any to {source}')):
            digest = gate_label(profile_id, gate['token'], source, reverse)
            expected[digest] = f'block drop in quick {scope}'
    found = []
    labels = set(expected)
    for rule in rules:
        digest = rule.id.partition(':')[2]
        if digest in labels:
            if rule.text != expected.pop(digest, None):
                return []
            found.append(rule)
        elif expected and 'out' not in rule.words and not rule.empty_anchor:
            if rule.kind not in ('block', 'scrub', 'no scrub'):
                return []
    return [] if expected else found


def _review_parts(relevant, inv, server, tables, rules, nat):
    """Scope human review only. Never filter the input to the live safety checks."""
    scoped = {relevant['interface'], relevant['wan'], *relevant['uplinks'], *relevant['source_interfaces']}
    owners = {}
    for row in inv['interfaces']:
        owners.setdefault(row['device'], []).append(row)
    # Only unique, nonempty device assignments can establish a foreign scope.
    foreign = {dev: rows[0] for dev, rows in owners.items()
               if dev and len(rows) == 1 and rows[0]['id'] not in scoped}
    unrelated = {row['id'] for row in foreign.values()}
    tag = 'MV_NO_WAN_' + relevant['id'].replace('-', '')[:12].upper()

    def active(rows):
        # A foreign rule may change all following @numbers. Retain the order
        # and labels of relevant rules, not transient PF numbering or counters.
        retained, references = [], set()
        for r in rows:
            devices = set(re.findall(r'\(([A-Za-z0-9._-]+)(?=[: )])', r.text))
            if (r.device in foreign and r.words.count('on') == 1
                    and r.kind in ('pass', 'block', 'nat', 'no nat')
                    and not set(r.words) & {'!', 'tag', 'tagged', 'route-to', 'reply-to', 'dup-to', 'received-on'}
                    and tag not in r.text and devices <= {r.device}):
                continue
            retained.append((r.id.partition(':')[2], r.text))
            references.update(devices)
        # A global rule may refer to a foreign dynamic address, e.g. (igb9).
        # Keep these dependencies in the live part, separate from the policy
        # digest used to remember leak reports over a gateway-down reload.
        dependencies = {dev: sorted(row.get('addresses', [])) for dev, row in foreign.items()
                        if dev in references}
        # Human-readable labels (including regenerated UUIDs) do not select
        # packets. Keep the original label-sensitive proof for audit records,
        # job revision checks and the migration from 0.6.3. Never drop rule
        # order, tags, routes or packet selectors from the protection proof.
        return _digest([retained, dependencies]), _digest([[text for _, text in retained], dependencies])

    selected_gw = {relevant['gateway4'], relevant['gateway6']}
    gateways = {row['uuid']: {k: v for k, v in row.items() if k not in ('online', 'name')}
                for row in inv['gateways'] if row['uuid'] in selected_gw
                or row.get('interface') in scoped or row.get('default')}
    # Unrelated assignments can still collide with a protected source, tunnel
    # address or gateway. Retain collisions, even on an otherwise foreign NIC.
    protected = [n for name, nets in tables.items() if name != relevant['local_alias'] for n in nets]
    bound = {addr.split('/')[0] for addr in server.get('tunneladdress', [])}
    bound.update(g.get('gateway') for g in gateways.values())

    def overlaps(value):
        try:
            address = ipaddress.ip_interface(value).ip
            return str(address) in bound or any(address in net for net in protected)
        except ValueError:
            return True

    config = inv.get('review_config') or {}
    configured = config.get('interfaces') or {}
    assignments = {}
    for row in inv['interfaces']:
        name = row['id']
        addresses = sorted(a for a in row.get('addresses', []) if name not in unrelated or overlaps(a))
        if name not in unrelated or addresses:
            assignments[name] = (row['device'], row.get('enabled'), addresses, configured.get(name))

    # Without the partitioned native view retain the full conservative digest.
    def configuration(prefix=''):
        common = [config.get('common', inv.get('routing_hash')), inv.get('skip_rules'), inv.get('nat_mode')]
        for group in ('rules', 'nat'):
            common.append([(name, digest) for name, digest in config.get(prefix + group, ())
                           if name not in unrelated])
        return _digest(common)

    aliases = {a['name']: [a.get('uuid'), a.get('type'), a.get('enabled')]
               for a in inv['aliases'] if a['name'] in tables}
    parts = {
        'review_profile': _digest(relevant),
        'review_interfaces': _digest([assignments, sorted(server.get('tunneladdress', []))]),
        'review_gateways': _digest(gateways),
        'review_aliases': _digest([tables, aliases]),
        'review_config': configuration(),
    }
    policy_id = _digest(parts)
    scope = dict(parts)
    parts['review_rules'], packet_rules = active(rules)
    parts['review_nat'], translations = active(nat)
    pinned = inv.get('guards', {}).get(relevant['id'])
    boot_policy = None
    if pinned:
        # A DHCP lease on an Internet uplink is not the binding. Keep its
        # configured interface, device, enabled flag and any collisions. All
        # client/LAN, WG and relevant foreign addresses stay in the proof.
        bindings = dict(assignments)
        try:
            paths = protected + [ipaddress.ip_interface(a).network for a in server.get('tunneladdress', [])]
            paths += [ipaddress.ip_network(row['gateway']) for key, row in gateways.items()
                      if key in selected_gw and row.get('gateway')]
        except ValueError:
            return parts, policy_id, None, None, None

        def collides(value):
            if overlaps(value):
                return True
            prefix = ipaddress.ip_interface(value).network
            return any(net.version == prefix.version and prefix.overlaps(net) for net in paths)

        for key in relevant['uplinks']:
            if key in bindings:
                dev, enabled, addresses, definition = bindings[key]
                bindings[key] = (dev, enabled, [a for a in addresses if collides(a)], definition)
        scope['review_interfaces'] = _digest([bindings, sorted(server.get('tunneladdress', []))])
        # A reload affects the whole firewall. Bind its full configuration before adding live PF.
        if inv.get('routing_hash'):
            boot_policy = _digest([inv['routing_hash'], pinned, scope])
    scope.update(review_rules=packet_rules, review_nat=translations)
    protection_id = _digest(['protection-v1', pinned, scope]) if pinned else None
    # Keep the existing review and revision identities byte-compatible.
    # A retest is specific to the actual path, even without a pinned guard.
    client_path = None
    if 'client_rules' in config and 'client_nat' in config:
        scope['review_config'] = configuration('client_')
        client_path = _digest(['client-v1', pinned, scope])
    return parts, policy_id, protection_id, client_path, boot_policy


def _migration_path(rules, boundary, dev, family, nets, local, wg, gateway):
    """A policy hash predating the protection key cannot identify live overrides."""
    for r in rules:
        if r.family not in (0, family):
            continue
        if r.device in ('', dev, wg) and 'dup-to' in r.words:
            return False
        if r.device in ('', wg) and 'in' not in r.words:
            if (r.kind == 'block' and (r.device or (r.broad and 'quick' in r.words and r.src == 'any'))
                    or 'reply-to' in r.words):
                return False
            # CE's non-quick force-gateway rule routes the firewall's own
            # traffic via the very same gateway.
            if 'route-to' in r.words:
                own = re.fullmatch(r'\(([A-Za-z0-9._-]+)\)', r.src)
                if (not own or 'quick' in r.words or r.value('route-to') != '(' + own[1]
                        or (r.device and r.device != own[1]) or (own[1] == wg and not r.routes(wg, gateway))):
                    return False
    for r in rules:
        if r is boundary:
            return True
        if ('out' in r.words or r.device not in ('', dev) or r.family not in (0, family)
                or r.kind not in ('pass', 'block') or 'quick' not in r.words):
            continue
        # A local exception may precede the gateway rule. Never assume a
        # different alias excludes the client, even if its name suggests so.
        if r.kind == 'block' and (not r.broad or (r.src == '<virusprot>' and r.dst == 'any')):
            # Port-zero restrictions and deny tables do not grant a bypass.
            continue
        destination = r.dst or r.value('to')  # DHCP rules can specify a source port.
        if (destination in (f'<{local}>', '(self)', 'self', f'({dev})', '255.255.255.255')
                and not set(r.words) & {'route-to', 'dup-to', 'reply-to', 'rdr-to', 'af-to'}):
            continue
        if any(_contains(r.src, n.network_address) for n in nets):
            return False
    return False


def audit(profile, inventory, pf=_pf):
    """Plausibility checks on the active packet path, independent of rule editor."""
    p, inv = profile, inventory
    ifaces = _index(inv['interfaces'], 'id')
    aliases = _index(inv['aliases'], 'name')
    gateways = _index(inv['gateways'])
    wg = ifaces.get(p['interface'], {}).get('device')
    tag = 'MV_NO_WAN_' + p['id'].replace('-', '')[:12].upper()
    snapshot = _snapshot(pf)
    enabled, rules, nat, nat_ok = snapshot
    findings, counters, sources = [], {}, []
    wan_guards, probe_paths = [], []
    migration_safe = True
    standard_nat = True

    def report(status, code, detail='', rule=None):
        findings.append(dict(status=status, code=code, detail=detail, id=rule.id if rule else ''))
        if rule and rule.packets is not None:
            counters[rule.id] = rule.packets

    filtered = filtered_interfaces(inv, pf)
    paths_ok = {p['interface'], *p['source_interfaces'], *p['uplinks']} <= filtered
    if not enabled or not rules or not paths_ok:
        report('error', 'pf')
    versions = {kind: sum(row['enabled'] and row['type'] == kind for row in inv.get('rules', []))
                for kind in ('mvc', 'legacy')}
    report('plausible' if sum(versions.values()) else 'unknown', 'models',
           f"MVC {versions['mvc']} · Legacy {versions['legacy']} · NAT {inv.get('nat_mode', '?')} "
           f"({sum(bool(x['enabled']) for x in inv.get('nat', []))})")
    if not p['uplinks'] or p['wan'] not in p['uplinks'] or not p['source_interfaces']:
        report('error', 'binding')
    for gateway in gateways.values():
        if gateway['enabled'] and gateway['default'] and gateway['interface'] not in p['uplinks']:
            report('error', 'uplink', gateway['interface'])
    server = _index(inv['servers']).get(p['server'], {})
    if not (wg and server.get('interface') == wg and server.get('disableroutes')):
        report('error', 'binding')
    else:
        report('plausible', 'binding', wg)

    ipv4_only = p['ipv6'] == 'ipv4_only'
    source4 = p['source_alias']
    source6 = p.get('alias6') or source4
    local = p['local_alias']
    tables = {}
    for name in sorted({source4, source6, local}):
        alias = aliases.get(name)
        if not alias or not alias['enabled']:
            report('error', 'alias', name)
        elif alias['type'] not in ('host', 'network'):
            report('unknown', 'dynamic', name)
        nets = _table(name, pf)
        if not nets:
            report('error', 'empty', name)
        tables[name] = nets or []
        if any(n.prefixlen == 0 for n in tables[name]):
            report('error', 'default', name)
    mixed_scope = ipv4_only and (p.get('alias6') or p.get('gateway6') or
                                 any(n.version == 6 for n in tables[source4]))
    if mixed_scope:
        report('error', 'scope', f'IPv6 · {source6}')
    try:
        addresses = _local_addresses(inv)
    except (ValueError, TypeError):
        addresses = set()
        report('error', 'firewall')
    if any('anchor' in r.kind and not r.empty_anchor for r in rules + nat):
        report('unknown', 'anchor')
    if any(r.device and r.device not in ('lo0', 'enc0') and r.device not in {i['device'] for i in ifaces.values()}
           for r in rules):
        report('unknown', 'groups')
    if not inv.get('skip_rules'):
        report('unknown', 'skip')
    for family in ((4,) if ipv4_only else (4, 6)):
        name = source4 if family == 4 else source6
        context = f'IPv{family} · {name}'
        src = f'<{name}>'
        dst = f'!<{local}>'
        nets = [n for n in tables[name] if n.version == family]
        sources.extend(map(str, nets))
        if not nets:
            report('error', 'scope', context)
        if not any(n.version == family for n in tables[local]):
            report('unknown', 'local', context)
        if any(a in n for a in addresses for n in nets):
            report('error', 'firewall', context)
        if any(n.prefixlen < (24 if family == 4 else 64) for n in nets):
            report('unknown', 'wide', context)
        if any(n.overlaps(m) for n, m in zip(nets, nets[1:])):
            report('unknown', 'overlap', context)
        if nets:
            report('unknown' if family == 6 else 'plausible', 'privacy' if family == 6 else 'scope', context)
        tunnel = family == 4 or p['ipv6'] == 'tunnel'
        gateway = gateways.get(p.get(f'gateway{family}'), {})
        if tunnel:
            if (not gateway.get('enabled') or gateway.get('interface') != p['interface']
                    or gateway.get('family') != family or gateway.get('default')):
                report('error', 'gateway', context)
            elif gateway.get('monitor'):
                report('unknown', 'monitor', gateway['monitor'])
        for source_if in p['source_interfaces']:
            dev = ifaces.get(source_if, {}).get('device')
            path = context + ' · ' + source_if
            if not dev or source_if in p['uplinks'] or dev == wg or not ifaces[source_if]['enabled']:
                report('error', 'binding', path)
                continue
            if tunnel:
                conflict = _native_dns_conflict(rules, dev, family, src, tag, wg, gateway.get('gateway'),
                                                local, tables[local])
                if conflict:
                    report('error', 'dns_block', path, conflict)
            incoming = [r for r in rules if r.covers('in', dev, family) and r.broad
                        and 'quick' in r.words and r.dst == dst and r.src == src
                        and 'tagged' not in r.words]
            passes = [r for r in incoming if r.kind == 'pass']
            blocks = [r for r in incoming if r.kind == 'block' and not r.value('tag')]
            passed = passes[0] if passes else None
            blocked_rule = blocks[0] if blocks else None
            migration_safe &= _migration_path(rules, passed if tunnel else blocked_rule, dev, family,
                                              nets, local, wg, gateway.get('gateway'))
            if tunnel:
                valid = (passed and passed.value('tag') == tag
                         and passed.routes(wg, gateway.get('gateway')))
                # During skip-rules a missing pass can be intentional. The adjacent
                # quick block still needs to win before any broad permission.
                could_skip = (not passed and inv.get('skip_rules') and gateway.get('online') is not True
                              and not gateway.get('monitor_disabled'))
                report('plausible' if valid else ('unknown' if could_skip else 'error'), 'pass', path, passed)
            elif passed and (not blocked_rule or rules.index(passed) < rules.index(blocked_rule)):
                report('error', 'v6pass', path, passed)
            report('plausible' if blocked_rule else 'error', 'block', path, blocked_rule)
            if passed and blocked_rule and tunnel and rules.index(passed) > rules.index(blocked_rule):
                report('error', 'order', path, passed)
            for earlier in rules:
                if earlier == blocked_rule:
                    break
                if (earlier != passed and earlier.kind == 'pass' and 'quick' in earlier.words
                        and 'out' not in earlier.words and earlier.device in ('', dev)
                        and earlier.family in (0, family) and earlier.src in (src, 'any', f'({dev}:network)')
                        and earlier.dst in (dst, 'any')):
                    report('error' if earlier.broad else 'unknown', 'shadow', path, earlier)
                    break
        saved = inv.get('guards', {}).get(p['id'])
        if tunnel or (saved and any(ipaddress.ip_address(ip).version == family for ip in saved['sources'])):
            for uplink in p['uplinks']:
                dev = ifaces.get(uplink, {}).get('device')
                path = context + ' · ' + uplink
                valid = bool(enabled and dev and dev != wg and uplink in filtered)
                found, shadow = _first_guard(rules, tag, 'out', dev, family, None) if valid else (None, None)
                wan_guards.append(dict(family=family, uplink=uplink, loaded=bool(found), id=found.id if found else ''))
                if not valid:
                    report('error', 'uplink', path)
                    continue
                if shadow:
                    report('error', 'shadow', path, shadow)
                for r in rules:
                    if ('in' not in r.words and r.device in ('', dev) and r.family in (0, family)
                            and r.value('tag') not in ('', tag)):
                        report('unknown', 'retag', path, r)
                        break
                report('plausible' if found else 'error', 'wan', path, found)
        if not tunnel:
            continue
        matched, ambiguous = None, False
        paths = {'', wg, *(ifaces.get(k, {}).get('device') for k in p['source_interfaces'])}
        if any(r.device in paths and r.family in (0, family)
               and r.kind in ('rdr', 'binat', 'no rdr', 'no binat') for r in nat):
            standard_nat = False
        for r in nat:
            if r.device not in (wg, '') or r.family not in (0, family) or r.kind not in ('nat', 'no nat'):
                continue
            if r.text == 'no nat proto carp all':
                continue
            if r.src not in (src, 'any'):
                if not ambiguous:
                    report('unknown', 'nat_order', context, r)
                ambiguous = True
                continue
            if r.dst in ('any', dst) and r.broad:
                matched = r
                break
            standard_nat = False  # an earlier narrower translation may apply first
        trans = matched.value('->') if matched else ''
        valid = matched and matched.kind == 'nat' and matched.device == wg and trans in (f'({wg})', f'({wg}:0)')
        # 0.6.2 lacks a separate live NAT digest. Without it only accept
        # the ordinary OPNsense source translation to the WG address.
        standard_nat &= bool(valid and matched.src == src and 'tagged' not in matched.words
                             and matched.text.partition(' -> ')[2] in (trans, trans + ' port 1024:65535'))
        conflict = (nat_ok and family == 4 and not ambiguous
                    and (not nat or (matched and matched.kind == 'no nat' and 'tagged' not in matched.words)))
        report('plausible' if valid and not ambiguous else ('error' if conflict else 'unknown'),
               'nat', context, matched)

    proof, policies = {}, {}
    for address in server.get('tunneladdress', []):
        try:
            ip = ipaddress.ip_interface(address).ip
        except ValueError:
            continue
        if ip.version == 4 or p['ipv6'] == 'tunnel':
            ok, policy = (_probe_path(p, inv, str(ip), snapshot)
                          if set(p['uplinks']) <= filtered else (False, False))
            probe_paths.append(dict(family=ip.version, protected=ok, routed=policy))
            proof[str(ip)] = ok
            policies[str(ip)] = policy
            report('plausible' if ok else 'unknown', 'probe', str(ip))
    report('unknown', 'manual')
    relevant = review_profile(p)
    # Do not invalidate evidence on a probe, carrier failure, rename or rotation.
    # The native hash still invalidates it on changes to configured objects.
    assignment = [{k: row[k] for k in ('id', 'device', 'addresses', 'enabled') if k in row}
                  for row in inv['interfaces']]
    binding = [{k: value for k, value in row.items() if k not in ('online', 'name')}
               for row in inv['gateways']]
    signature = [relevant, inv.get('routing_hash'), assignment, binding,
                 inv.get('skip_rules'), server.get('tunneladdress'), tables]
    legacy_policy_id = _digest(signature)
    signature.append([(r.id, r.text) for r in rules + nat])
    own = gate_rules(p['id'], inv, rules)
    reviewed_rules = [r for r in rules if r not in own] if own else rules
    parts, policy_id, protection_id, client_path, boot_policy = _review_parts(
        relevant, inv, server, tables, reviewed_rules, nat)
    plan = None if mixed_scope or not paths_ok else _guard_plan(p, inv, tables, snapshot, tag, report)
    return dict(fingerprint=_digest(parts), policy_id=policy_id, review_parts=parts, protection_id=protection_id,
                client_path=client_path, boot_policy=boot_policy, migration_safe=migration_safe, standard_nat=standard_nat,
                legacy_fingerprint=_digest(signature), legacy_policy_id=legacy_policy_id,
                errors=any(f['status'] == 'error' for f in findings),
                ipv4_only=ipv4_only, guard_plan=plan, wan_guards=wan_guards, probe_paths=probe_paths,
                unknown=True, findings=findings, counters=counters, tag=tag, sources=sources,
                probe_safe=bool(proof) and all(proof.values()), policy=policies)


def _families(audit_result):
    # Older reports have no opt-in. Only an explicit current audit can narrow review.
    return (4,) if audit_result.get('ipv4_only') is True else (4, 6)


def upgrade_records(records, report):
    """Migrate exact pre-0.6.3 proofs in memory under the caller's profile lock.

    A policy match alone preserves the leak veto over live ruleset changes.
    It must never turn a stale approval into evidence for a new ruleset.
    """
    changed = False
    legacy = report.get('legacy_fingerprint')
    if not legacy:
        return False
    for row in records:
        if row.get('fingerprint') == legacy:
            row.update(fingerprint=report['fingerprint'], policy_id=report['policy_id'],
                       review_parts=report['review_parts'])
            changed = True
        elif row.get('policy_id') and row['policy_id'] == report.get('legacy_policy_id'):
            row['policy_id'] = report['policy_id']
            changed = True
    return changed


def record(payload, audit_result, now):
    """Allowlist structured human observations only. Never copy free text, URLs or dumps."""
    if not isinstance(payload, dict) or payload.get('fingerprint') != audit_result['fingerprint']:
        raise ValueError('stale_audit')
    review = payload.get('scenario') == 'review'
    permitted = {
        'scenario': ('normal', 'silent', 'down', 'restored', 'review'),
        'device': ('admin',) if review else ('A', 'B', 'C'),
        'family': _families(audit_result), 'result': ('passed', 'failed', 'leak', 'untested'),
    }
    if (type(payload.get('family')) is not int
            or any(payload.get(k) not in choices for k, choices in permitted.items())):
        raise ValueError('invalid_observation')
    before = payload.get('counters', {})
    if before == []:  # PHP encodes empty associative arrays as [].
        before = {}
    if not isinstance(before, dict) or len(before) > 1024:
        raise ValueError('invalid_counters')
    delta = {key: value - before[key] for key, value in audit_result['counters'].items()
             if type(before.get(key)) is int and 0 <= before[key] <= value}
    return dict(time=int(now), fingerprint=audit_result['fingerprint'], manual=True, delta=delta,
                **({'client_path': audit_result['client_path']} if audit_result.get('client_path') else {}),
                policy_id=audit_result.get('policy_id', audit_result['fingerprint']),
                review_parts=audit_result.get('review_parts', {}), protection_id=audit_result.get('protection_id'),
                local=payload.get('local') is True, dns=payload.get('dns') is True,
                **{k: payload[k] for k in permitted})


def _exact(row, report):
    if row.get('protection_id') and row['protection_id'] != report.get('protection_id'):
        return False
    return bool(row.get('fingerprint') and row['fingerprint'] in (
        report['fingerprint'], report.get('legacy_fingerprint')))


def _same_policy(row, report):
    return bool((row.get('policy_id') and row['policy_id'] in (
        report.get('policy_id'), report.get('legacy_policy_id'))) or (
            row.get('protection_id') and row['protection_id'] == report.get('protection_id')))


def _latest(records, audit_result, include_runtime_changes=False):
    latest = {}
    for row in records:
        same_client_path = (row['scenario'] != 'review' and row.get('client_path')
                            and row['client_path'] == audit_result.get('client_path'))
        if not same_client_path and not _exact(row, audit_result):
            if not include_runtime_changes or not _same_policy(row, audit_result):
                continue
            # A fault follows the policy through a gateway-down reload.
            # A retest may clear it only for the path that was retested.
            if row['result'] == 'passed' and not (row.get('protection_id')
                                                  and row['protection_id'] == audit_result.get('protection_id')):
                continue
        if row.get('revoked'):
            continue
        key = (row['scenario'], row['family'], row['device'])
        # Missing evidence cannot clear a recorded fault.
        if latest.get(key) in ('failed', 'leak') and row['result'] == 'untested':
            continue
        latest[key] = row['result']
    return latest


def blocked(records, audit_result):
    if audit_result.get('retests') or audit_result.get('evidence_invalid'):
        return True
    return audit_result['errors'] or any(
        value in ('failed', 'leak') for value in _latest(records, audit_result, True).values())


def verified(records, audit_result):
    exact = _latest(records, audit_result)
    latest = _latest(records, audit_result, True)
    return (not blocked(records, audit_result)
            and all(exact.get(('review', family, 'admin')) == latest.get(('review', family, 'admin')) == 'passed'
                    for family in _families(audit_result)))


def _legacy_proof(records, report):
    """Old configuration hashes exclude live PF. Require fresh positive coverage too.

    This only admits a previously reviewed, active profile into the new
    protection scheme. No rule IDs, test results or dates are manufactured.
    """
    if not report.get('migration_safe') or not report.get('policy') or not all(report['policy'].values()):
        return False
    findings = report.get('findings', [])
    # Monitoring, privacy and the global skip option were manually reviewed.
    # An ambiguous rule, translation, group or anchor cannot be migrated.
    if any(f['status'] != 'plausible' and f['code'] not in
           ('manual', 'monitor', 'privacy', 'skip', 'models') for f in findings):
        return False
    positive = {f['code'] for f in findings if f['status'] == 'plausible'}
    if not {'binding', 'pass', 'block', 'wan', 'nat', 'probe'} <= positive:
        return False
    for family in _families(report):
        row = next((r for r in reversed(records) if r['scenario'] == 'review' and r['device'] == 'admin'
                    and r['family'] == family), None)
        if (not row or row.get('revoked') or row.get('manual') is not True or row['result'] != 'passed'
                or 'protection_id' in row or not _same_policy(row, report)
                or not re.fullmatch('[a-f0-9]{64}', row.get('fingerprint', ''))
                or not re.fullmatch('[a-f0-9]{64}', row.get('policy_id', ''))):
            return False
        old_nat = row.get('review_parts', {}).get('review_nat')
        if old_nat and old_nat != report['review_parts']['review_nat']:
            return False
        if not old_nat and not report['standard_nat']:
            return False
    return True


def reusable(records, report, saved):
    """Reuse an active binding's proof. Empty string explicitly forbids legacy migration."""
    key = report.get('protection_id')
    if (not key or report.get('guard_loaded') is not True or not report['probe_safe']
            or report.get('guard_error') or blocked(records, report)):
        return False
    last = _latest(records, report, True)
    if any(last.get(('review', f, 'admin'), 'passed') != 'passed' for f in _families(report)):
        return False
    # None denotes an old installation. An explicit revocation (empty string)
    # or a different saved key must never fall back to the old policy hash.
    return key == saved or (saved is None and _legacy_proof(records, report))


def review_status(records, report):
    """Explain missing manual evidence without disclosing configuration values."""
    latest = _latest(records, report)
    policy = _latest(records, report, True)
    result = {}
    for family in _families(report):
        key = ('review', family, 'admin')
        previous = next((r for r in reversed(records)
                         if (r['scenario'], r['family'], r['device']) == key), None)
        if key in policy and policy[key] != 'passed':
            reasons = [policy[key]]
        elif key in latest:
            reasons = [latest[key]]
        elif not previous:
            reasons = ['missing']
        else:
            before = previous.get('review_parts') or {}
            reasons = [k for k, value in report.get('review_parts', {}).items()
                       if k in before and before[k] != value] or ['changed']
        result[str(family)] = reasons
    return result

"""Synthetic pfctl -vv output following FreeBSD 15 print_rule/print_fromto.
No privileged commands or external network access. The TLS harness uses loopback.
"""
import json
import os
from pathlib import Path
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE / 'src/opnsense/scripts/MullvadRotator'))
import routing
import clientchecks

LABEL = '1c51fc8b-0fba-4631-922c-928951797e9c'
TAG = 'MV_NO_WAN_1C51FC8B0FBA'
SRC = '10.67.9.4'
PASS = (f'pass in quick on igb1 route-to (wg7 10.64.0.1) inet from <MULLVAD_CLIENTS:2> '
        f'to ! <LOCAL:2> flags S/SA keep state label "{LABEL}" tag {TAG}')
BLOCK = 'block drop in log quick on igb1 inet from <MULLVAD_CLIENTS:2> to ! <LOCAL:2>'
V6 = 'block return in quick on igb1 inet6 from <CLIENTS6:2> to ! <LOCAL:2>'
WAN = f'block drop out quick on igb0 inet all tagged {TAG}'
WAN2 = WAN.replace('igb0', 'igb2')
NAT = 'nat on wg7 inet from <MULLVAD_CLIENTS:2> to any -> (wg7:0) port 1024:65535'
POLICY = f'pass out quick on igb0 route-to (wg7 10.64.0.1) inet from {SRC} to any flags any keep state'
GUARD = f'block drop out quick on igb0 inet from {SRC} to any'
NO_NAT = f'no nat on igb0 inet from {SRC} to any'


def verbose(lines, packets):
    return ''.join(f'@{n} {line}\n  [ Evaluations: 44  Packets: {packets+n}  Bytes: 75  States: 0 ]\n'
                   '  [ Inserted: uid 0 pid 512  State Creations: 0 ]\n' for n, line in enumerate(lines))


class StaticChecks(unittest.TestCase):
    def setUp(self):
        self.p = dict(id=LABEL, server='s', peer='p', source_alias='MULLVAD_CLIENTS', alias6='CLIENTS6',
                      local_alias='LOCAL', interface='opt7', gateway4='g', gateway6='', wan='wan',
                      uplinks=['wan', 'wan2'], source_interfaces=['lan'], ipv6='block')
        self.tables = {'MULLVAD_CLIENTS': '192.0.2.10\n192.0.2.11\n',
                       'CLIENTS6': '2001:db8:2::10\n2001:db8:2::11\n',
                       'LOCAL': '192.0.2.0/24\n2001:db8:2::/64\n'}
        self.inv = dict(
            interfaces=[dict(id=k, device=v, name=k, enabled=True, up=True, addresses=[])
                        for k, v in [('wan', 'igb0'), ('wan2', 'igb2'), ('lan', 'igb1'), ('opt7', 'wg7')]],
            gateways=[dict(uuid='g', enabled=True, family=4, interface='opt7', gateway='10.64.0.1',
                           monitor='1.1.1.1', default=False, online=True)],
            servers=[dict(uuid='s', interface='wg7', disableroutes=True, tunneladdress=[SRC + '/32'])],
            aliases=[dict(name=k, type='host', enabled=True) for k in self.tables],
            rules=[dict(id='128', type='legacy', enabled=True), dict(id=LABEL, type='mvc', enabled=True)],
            nat=[dict(id='123', type='legacy', enabled=True)], skip_rules=True, routing_hash='test')
        self.lines = [WAN, WAN2, PASS, BLOCK, V6, POLICY, GUARD,
                      POLICY.replace('igb0', 'igb2'), GUARD.replace('igb0', 'igb2')]
        self.nat = [NAT, NO_NAT, NO_NAT.replace('igb0', 'igb2'), 'nat on igb0 inet all -> (igb0:0)']
        self.packets = 10

    def pf(self, *args):
        if args == ('-v', '-s', 'Interfaces'):
            return ''.join(i['device'] + '\n' for i in self.inv['interfaces']) + 'lo0 (skip)\n'
        if args == ('-si',):
            return 'Status: Enabled for 2 days'
        if args == ('-vvsr',):
            return verbose(self.lines, self.packets)
        if args == ('-vvsn',):
            return verbose(self.nat, self.packets)
        if args[0] == '-t' and args[2:] == ('-T', 'show'):
            return self.tables[args[1]]
        self.fail('unexpected pfctl command')

    def check(self):
        return routing.audit(self.p, self.inv, self.pf)

    def test_guard_pins_only_single_static_hosts_and_all_direct_uplinks(self):
        self.inv.update(supported=True, enabled=True)
        self.lines = ['pass in quick on igb1 inet from 192.0.2.10 to any']
        self.tables['MULLVAD_CLIENTS'] = '192.0.2.10\n'
        self.tables['CLIENTS6'] = '2001:db8:2::10\n'
        for alias in self.inv['aliases']:
            alias['hosts'] = self.tables[alias['name']].splitlines()
        plan = dict(sources=['192.0.2.10', '2001:db8:2::10'], lan='lan', uplinks=['wan', 'wan2'])
        self.assertEqual(self.check()['guard_plan'], plan)
        self.p['alias6'] = ''
        plan['sources'].pop()
        self.assertEqual(self.check()['guard_plan'], plan)
        self.assertTrue(self.check()['errors'])  # No automatic approval for rotation.
        for change in (dict(ha=True), dict(issues=['interface_missing']), dict(supported=False)):
            self.assertIsNone(routing.audit(self.p, self.inv | change, self.pf)['guard_plan'])
        self.lines.append('match in on igb1 inet all tag OTHER')
        self.assertIsNone(self.check()['guard_plan'])
        self.lines.pop()
        for host in ['192.0.2.11', 'example.invalid', '192.0.2.0/24', '192.0.2.10\n192.0.2.11']:
            self.inv['aliases'][0]['hosts'] = host.splitlines()
            self.assertIsNone(self.check()['guard_plan'])
        self.tables['MULLVAD_CLIENTS'] = host
        self.assertIsNone(self.check()['guard_plan'])

    def test_guard_requires_loaded_match_and_every_wan_block_even_without_gateway(self):
        plan = dict(sources=['192.0.2.10'], lan='lan', uplinks=['wan', 'wan2'])
        mark = f'match in on igb1 inet from 192.0.2.10 to any tag {TAG}'
        self.lines = [mark, WAN, WAN2, 'pass in quick on igb1 inet all']
        self.assertTrue(routing.guard_loaded(LABEL, plan, self.inv, self.pf))
        self.lines.insert(0, 'pass in quick on igb1 inet from 203.0.113.1 to any')
        self.assertTrue(routing.guard_loaded(LABEL, plan, self.inv, self.pf))
        self.assertFalse(routing.guard_loaded(LABEL, None, self.inv, self.pf))
        for change in [[WAN, WAN2], [mark, WAN], [mark.replace('.10 ', '.11 '), WAN, WAN2],
                       ['pass in quick on igb1 inet all', mark, WAN, WAN2],
                       ['pass in quick on igb1 inet proto tcp from 192.0.2.10 to any', mark, WAN, WAN2],
                       [mark, WAN, 'pass out quick on igb2 inet all', WAN2],
                       [mark, WAN, WAN2, 'pass in quick on igb1 inet all tag OTHER'],
                       [mark, WAN, WAN2.replace('quick', '')]]:
            self.lines = change
            self.assertFalse(routing.guard_loaded(LABEL, plan, self.inv, self.pf))
        self.lines = [PASS, BLOCK, WAN, WAN2]
        self.assertTrue(routing.guard_loaded(LABEL, None, self.inv, self.pf))

    def test_alias_ranges_only_conflict_with_actual_local_hosts(self):
        self.tables['MULLVAD_CLIENTS'] = '192.0.2.8/30'
        self.tables['CLIENTS6'] = '2001:db8:2::10/126'
        for local, collision in (('192.0.2.7/24', False), ('192.0.2.8/24', True),
                                 ('192.0.2.11/24', True), ('192.0.2.12/24', False),
                                 ('2001:db8:2::f/64', False), ('2001:0DB8:2::10/64', True),
                                 ('2001:db8:2::13/64', True), ('2001:db8:2::14/64', False)):
            with self.subTest(local=local):
                self.inv['local_addresses'] = [local]
                report = self.check()
                self.assertEqual(report['errors'], collision)
                self.assertEqual(any(f['code'] == 'firewall' for f in report['findings']), collision)

    def test_uplink_diagnostics_do_not_mix_families_or_interfaces(self):
        self.p['ipv6'] = 'tunnel'
        self.lines += [WAN.replace('inet', 'inet6')]
        def guards():
            return {(r['family'], r['uplink']): r['loaded'] for r in self.check()['wan_guards']}
        self.assertEqual(guards(), {(4, 'wan'): True, (4, 'wan2'): True,
                                    (6, 'wan'): True, (6, 'wan2'): False})
        self.lines.remove(WAN2)
        self.assertFalse(guards()[(4, 'wan2')])
        self.lines.insert(0, 'pass out quick on igb0 inet proto tcp all')
        self.assertFalse(guards()[(4, 'wan')])
        self.assertTrue(guards()[(6, 'wan')])

    def test_native_resolver_pairs_require_tag_destination_and_fallback(self):
        self.tables['LOCAL'] += '10.64.0.0/24\n'
        hosts = '<MULLVAD_CLIENTS:2>'
        passes = [f'pass in quick on igb1 route-to (wg7 10.64.0.1) inet proto {proto} '
                  f'from {hosts} to 10.64.0.1 port = 53 tag {TAG}' for proto in ('tcp', 'udp')]
        blocks = [f'block drop in quick on igb1 inet proto {proto} from {hosts} to 10.64.0.1 port = 53'
                  for proto in ('tcp', 'udp')]
        lines = self.lines.copy()
        self.lines = passes + blocks + lines
        self.assertFalse(self.check()['errors'])
        local_first = f'pass in quick on igb1 inet from {hosts} to <LOCAL:2>'
        for bad in ([local_first, *passes, *blocks], passes + blocks[:1],
                    passes + [blocks[0], blocks[1].replace('10.64.0.1', '10.64.0.2')],
                    [passes[0].replace(TAG, 'OTHER'), passes[1], *blocks],
                    [passes[0].replace('wg7', 'igb2'), passes[1], *blocks]):
            self.lines = bad + lines
            self.assertTrue(self.check()['errors'], bad)
            self.assertIn('dns_block', {f['code'] for f in self.check()['findings']})

    def test_clients_ab_c_scope_nat_mvc_legacy_counters(self):
        a = self.check()
        self.assertFalse(a['errors'])
        self.assertTrue(a['unknown'])
        self.assertEqual(a['sources'][:2], ['192.0.2.10/32', '192.0.2.11/32'])
        self.assertNotIn('192.0.2.12/32', a['sources'])
        self.assertEqual(a['counters']['@2:' + LABEL], 12)
        self.assertIn('MVC 1 · Legacy 1', a['findings'][0]['detail'])
        self.assertIn('nat', {x['code'] for x in a['findings'] if x['status'] == 'plausible'})
        self.assertFalse(routing.verified([], a))

    def test_second_wan_and_both_skip_behaviors(self):
        for skip in [True, False]:
            self.inv['skip_rules'] = skip
            for line in (WAN, WAN2, BLOCK):
                with self.subTest(skip=skip, line=line):
                    i = self.lines.index(line)
                    self.lines.pop(i)
                    self.assertTrue(self.check()['errors'])
                    self.lines.insert(i, line)
        self.lines.remove(PASS)
        self.assertTrue(self.check()['errors'])
        self.inv['skip_rules'] = True
        self.assertTrue(self.check()['errors'])
        self.inv['gateways'][0]['online'] = False
        result = self.check()
        self.assertFalse(result['errors'])
        self.assertIn('pass', [r['code'] for r in result['findings'] if r['status'] == 'unknown'])

    def test_gateway_down_reported_leak_survives_rule_reload(self):
        normal = self.check()
        self.lines.remove(PASS)
        self.inv['gateways'][0]['online'] = False
        down = self.check()
        self.assertEqual(normal['policy_id'], down['policy_id'])
        self.assertNotEqual(normal['fingerprint'], down['fingerprint'])
        leak = routing.record(dict(fingerprint=down['fingerprint'], family=4, device='A',
                                   scenario='down', result='leak'), down, 13)
        self.assertTrue(routing.blocked([leak], normal))

    def test_bad_evidence_is_never_an_empty_ledger(self):
        report = self.check()
        leak = routing.record(dict(fingerprint=report['fingerprint'], family=4, device='B',
                                   scenario='down', result='leak'), report, 10)
        with self.assertRaisesRegex(ValueError, 'invalid_observation'):
            routing.record(dict(leak, family=4.0), report, 11)
        state = dict(records=[leak])
        clientchecks.restore(state, LABEL)
        # Missing policy metadata from a real PF result, an incomplete row
        # and a damaged ledger all require an operator investigation.
        for raw in (dict(records=None), dict(records=[None]), dict(records=[{}]),
                    dict(records=[dict(leak, device='?')]), dict(records=[dict(leak, time=None)]),
                    dict(records=[dict(leak, policy_id='broken')]),
                    dict(records=[dict(leak, policy_id='broken', fingerprint='bad')]),
                    dict(records=[{k: v for k, v in leak.items() if k != 'policy_id'}]),
                    dict(records=[dict(leak, protection_id='invalid')]),
                    dict(client_checks=dict(state['client_checks'], open=[])),
                    dict(client_checks=dict(state['client_checks'], version=0))):
            with self.subTest(raw=raw):
                clientchecks.restore(raw, LABEL)
                clientchecks.revoke(raw, LABEL)
                clientchecks.restore(raw, LABEL)
                read = report | clientchecks.status(raw, report)
                self.assertTrue(read['evidence_invalid'])
                self.assertTrue(routing.blocked([], read))

    def test_native_legacy_evidence_requires_both_complete_manual_sha256_fields(self):
        report = self.check()
        row = dict(time=10, manual=True, scenario='normal', device='A', family=4, result='passed',
                   fingerprint=report['legacy_fingerprint'], policy_id=report['legacy_policy_id'])
        valid = dict(records=[row])
        clientchecks.restore(valid, LABEL)
        self.assertFalse(clientchecks.status(valid, report)['evidence_invalid'])
        for field in ('fingerprint', 'policy_id'):
            for value in (None, {}, 64, False, '0' * 48, 'f' * 32, 'g' * 64, '0' * 65):
                with self.subTest(field=field, value=value):
                    broken = dict(row)
                    if value is None:
                        broken.pop(field)
                    else:
                        broken[field] = value
                    state = dict(records=[broken])
                    clientchecks.restore(state, LABEL)
                    self.assertTrue(clientchecks.status(state, report)['evidence_invalid'])
                    self.assertEqual(state['records'], [])
        self.assertFalse(clientchecks._observation(dict(row, manual=1)))
        self.assertFalse(clientchecks._observation(dict(row, review_parts={})))
        self.assertFalse(clientchecks._observation(dict(row, review_parts=report['review_parts'])))

    def test_capacity_limit_and_profile_isolation(self):
        report = self.check()
        state = {}
        clientchecks.restore(state, LABEL)
        for i in range(clientchecks.LIMIT + 1):
            changed = dict(report, fingerprint=format(i, '064x'))
            row = routing.record(dict(fingerprint=changed['fingerprint'], family=4, device='A',
                                      scenario='down', result='failed'), changed, i)
            clientchecks.observe(state, LABEL, row)
        self.assertEqual(len(state['client_checks']['open']), clientchecks.LIMIT)
        clientchecks.restore(state, LABEL)
        self.assertTrue(clientchecks.status(state, report)['evidence_invalid'])
        other = {}
        clientchecks.restore(other, 'other')
        self.assertEqual(clientchecks.status(other, report), dict(evidence_invalid=False, retests=[]))

    def test_legacy_retest_order_and_pre_upgrade_path_binding(self):
        report = self.check()
        payload = dict(fingerprint=report['fingerprint'], family=4, scenario='normal', device='A')
        failed = routing.record(dict(payload, result='failed'), report, 15)
        passed = routing.record(dict(payload, result='passed'), report, 15)
        for expired, expected in (([failed, passed], False), ([passed, failed], True)):
            state = dict(records=expired)
            clientchecks.restore(state, LABEL)
            self.assertEqual(bool(clientchecks.status(state, report)['retests']), expected)
        # 0.6.3 has no protection_id. An exact old fingerprint proves the
        # scope even if the current operator also has the pinned guard key.
        failed.pop('protection_id')
        state = dict(records=[failed])
        clientchecks.restore(state, LABEL)
        current = dict(report, protection_id='c' * 64)
        self.assertTrue(clientchecks.status(state, current)['retests'])
        clientchecks.observe(state, LABEL, routing.record(dict(payload, result='passed'), current, 16))
        self.assertFalse(clientchecks.status(state, current)['retests'])

    def test_retest_changed_path_on_legacy_policy_retains_original_veto(self):
        old = self.check()
        failed = dict(time=3, manual=True, fingerprint=old['legacy_fingerprint'],
                      policy_id=old['legacy_policy_id'], result='failed', scenario='down', family=4, device='A')
        state = dict(records=[failed])
        clientchecks.restore(state, LABEL)
        self.nat[0] = NAT.replace('1024:65535', '49152:65535')
        new = self.check()
        self.assertTrue(clientchecks.status(state, new)['retests'])
        passed = routing.record(dict(failed, result='passed', fingerprint=new['fingerprint']), new, 4)
        clientchecks.observe(state, LABEL, passed, new)
        self.assertFalse(clientchecks.status(state, new)['retests'])
        self.assertTrue(clientchecks.status(state, old)['retests'])

    def test_reject_wrong_tag_protocol_gateway_inversion_and_shadow(self):
        for old, new in [(WAN, WAN.replace('tagged', '! tagged')), (WAN, WAN.replace('inet', 'inet proto tcp')),
                         (BLOCK, BLOCK + ' tagged ' + TAG), (PASS, PASS.replace('wg7', 'igb0')),
                         (BLOCK, BLOCK.replace('! ', '')), (PASS, PASS.replace(TAG, 'OTHER'))]:
            i = self.lines.index(old)
            self.lines[i] = new
            self.assertTrue(self.check()['errors'], new)
            self.lines[i] = old
        for rule in ['pass out quick on igb0 all', 'pass in quick on igb1 inet from (igb1:network:1) to any']:
            self.lines.insert(0, rule)
            self.assertTrue(self.check()['errors'])
            self.lines.pop(0)

    def test_ipv6_privacy_dynamic_vlan_and_default_network(self):
        self.assertTrue(any(f['code'] == 'privacy' for f in self.check()['findings']))
        self.tables['CLIENTS6'] = ''
        self.assertTrue(self.check()['errors'])
        self.tables['CLIENTS6'] = '::/0'
        self.assertTrue(self.check()['errors'])
        self.tables['CLIENTS6'] = '2001:db8:2::/64'
        self.assertFalse(self.check()['errors'])
        self.p['ipv6'] = 'tunnel'
        self.assertTrue(self.check()['errors'])

    def test_nat_order_tag_override_and_empty_alias(self):
        self.nat.insert(0, 'no nat on wg7 inet from <MULLVAD_CLIENTS> to any')
        self.lines.insert(0, 'match out on igb2 all tag OTHER')
        findings = [f['code'] for f in self.check()['findings'] if f['status'] == 'unknown']
        self.assertIn('nat', [r['code'] for r in self.check()['findings'] if r['status'] == 'error'])
        self.assertIn('retag', findings)
        self.tables['MULLVAD_CLIENTS'] = ''
        self.assertTrue(self.check()['errors'])

    def test_reject_commands_and_label_false_positive(self):
        self.assertIsNone(routing._table('foo; touch /tmp/foo', self.fail))
        self.lines[0] = 'block drop out quick on igb0 inet all label "tagged ' + TAG + '"'
        self.assertTrue(self.check()['errors'])
        self.assertTrue(routing.audit(self.p, self.inv, lambda *args: None)['errors'])
        self.assertFalse(routing.probe_safe(self.p, self.inv, SRC, lambda *args: None))

    def test_ipv4_only_still_requires_matching_review_and_ipv4_rules(self):
        self.p['alias6'] = ''
        self.lines.remove(V6)
        legacy = self.check()
        self.assertTrue(legacy['errors'])
        self.p['ipv6'] = 'ipv4_only'
        report = self.check()
        self.assertTrue(report['ipv4_only'])
        self.assertFalse(report['errors'])
        self.assertFalse(routing.verified([], report))
        self.assertNotEqual(report['fingerprint'], legacy['fingerprint'])
        self.assertNotEqual(report['policy_id'], legacy['policy_id'])
        review = dict(fingerprint=report['fingerprint'], scenario='review', family=4, device='admin', result='passed')
        passed = routing.record(review, report, 10)
        self.assertTrue(routing.verified([passed], report))
        self.assertFalse(routing.verified([passed], report | dict(ipv4_only=False)))
        self.assertFalse(routing.verified([passed], report | dict(ipv4_only='true')))
        self.assertFalse(routing.verified([passed | dict(fingerprint=legacy['fingerprint'])], report))
        with self.assertRaisesRegex(ValueError, 'invalid_observation'):
            routing.record(review | dict(family=6), report, 10)
        leak = routing.record(review | dict(scenario='down', device='A', result='leak'), report, 11)
        self.assertFalse(routing.verified([passed, leak], report))
        for line in (PASS, BLOCK, WAN, WAN2):
            position = self.lines.index(line)
            self.lines.remove(line)
            self.assertTrue(self.check()['errors'])
            self.lines.insert(position, line)

    def test_ipv4_only_rejects_mixed_sources_and_stale_bindings(self):
        self.p.update(ipv6='ipv4_only', alias6='')
        self.assertFalse(self.check()['errors'])
        for field, value in (('alias6', 'CLIENTS6'), ('gateway6', 'ignored')):
            self.p[field] = value
            self.assertTrue(self.check()['errors'])
            self.p[field] = ''
        self.tables['MULLVAD_CLIENTS'] = '192.0.2.10\n2001:db8:2::10\n'
        self.inv.update(supported=True, enabled=True)
        for alias in self.inv['aliases']:
            alias['hosts'] = self.tables[alias['name']].splitlines()
        self.lines = ['pass in quick on igb1 inet from 192.0.2.10 to any']
        self.assertIsNone(self.check()['guard_plan'])
        self.lines = [WAN, WAN2, PASS, BLOCK]
        self.assertIn('scope', [f['code'] for f in self.check()['findings'] if f['status'] == 'error'])

    def test_policy_requires_skip_and_no_nat_and_all_guards(self):
        self.lines.insert(0, 'pass out quick on igb0 inet proto udp from any port = 68 to any port = 67')
        self.assertTrue(routing.probe_safe(self.p, self.inv, SRC, self.pf))
        self.assertTrue(routing.probe_policy(self.p, self.inv, SRC, self.pf))
        self.inv['skip_rules'] = False
        self.assertFalse(routing.probe_safe(self.p, self.inv, SRC, self.pf))
        self.inv['skip_rules'] = True
        self.nat.remove(NO_NAT)
        self.assertFalse(routing.probe_safe(self.p, self.inv, SRC, self.pf))
        self.nat.insert(0, NO_NAT)
        self.lines.remove(GUARD)
        self.assertFalse(routing.probe_safe(self.p, self.inv, SRC, self.pf))

    def test_no_evidence_on_shadowed_or_unknown_probe_path(self):
        self.lines.remove(POLICY)
        self.assertTrue(routing.probe_safe(self.p, self.inv, SRC, self.pf))
        self.assertFalse(routing.probe_policy(self.p, self.inv, SRC, self.pf))
        for rule in ['pass out quick on igb0 inet all', 'anchor "test" out all',
                     'match out on igb0 all nat-to (igb0)']:
            self.lines.insert(0, rule)
            self.assertFalse(routing.probe_safe(self.p, self.inv, SRC, self.pf))
            self.lines.pop(0)

    def test_review_each_family_invalidation_and_absent_evidence(self):
        a = self.check()
        raw = dict(fingerprint=a['fingerprint'], family=4, device='admin', scenario='review',
                   result='passed', counters=a['counters'], secret='do not store me')
        self.inv['gateways'][0].update(online=False, name='new')
        self.inv['interfaces'][3].update(up=False, name='other')
        self.packets += 23
        b = self.check()
        self.assertEqual(a['fingerprint'], b['fingerprint'])
        records = [routing.record(raw, b, 5)]
        self.assertNotIn('secret', records[0])
        self.assertEqual(set(records[0]['delta'].values()), {23})
        self.assertFalse(routing.verified(records, b))
        records.append(routing.record(dict(raw, family=6), b, 7))
        self.assertTrue(routing.verified(records, b))
        for scenario in ('normal', 'silent', 'down', 'restored'):
            for device in ('A', 'B', 'C'):
                for family in (4, 6):
                    payload = dict(raw, scenario=scenario, family=family, device=device)
                    for result in ('leak', 'untested', 'passed'):
                        records.append(routing.record(dict(payload, result=result), b, 9))
                        self.assertEqual(routing.blocked(records, b), result != 'passed')
        self.tables['MULLVAD_CLIENTS'] += '192.0.2.12\n'
        c = self.check()
        self.assertFalse(routing.verified(records, c))
        with self.assertRaisesRegex(ValueError, 'stale_audit'):
            routing.record(raw, c, 10)
        with self.assertRaisesRegex(ValueError, 'invalid_observation'):
            routing.record(dict(raw, device='XXX'), b, 10)

    def test_exact_062_upgrade_and_leak_veto_after_renumbering(self):
        # Captured from 08207b3 with this class's unchanged fixture.
        prior = dict(fingerprint='8be5024f2a116004fb9d2054ae07f15cfe27b24832ccf10be0b5ecfa2a063b39',
                     policy_id='c0ed89306367530f5fba51cb6b16282abefe36651f8868d152bbcbeb311b7253',
                     scenario='review', device='admin', result='passed', time=10, manual=True)
        report = self.check()
        records = [dict(prior, family=f) for f in (4, 6)]
        self.assertTrue(routing.verified(records, report))
        stale = [dict(prior, fingerprint='different', family=4)]
        self.assertEqual(routing.review_status(stale, report), {'4': ['changed'], '6': ['missing']})
        routing.upgrade_records(stale, report)
        self.assertEqual(stale[0]['fingerprint'], 'different')
        self.assertFalse(routing.verified(stale + records[1:], report))
        records.append(dict(prior, family=4, scenario='down', device='A', result='leak'))
        self.assertTrue(routing.upgrade_records(records, report))
        self.assertFalse(routing.upgrade_records(records, report))
        self.assertTrue(all(r['time'] == 10 and r['fingerprint'] == report['fingerprint'] for r in records))
        self.inv['interfaces'].append(dict(id='backup', device='igb9', enabled=True, addresses=['2001:db8:9::2/64']))
        self.lines.insert(0, 'block in quick on igb9 inet all')
        self.nat.insert(0, 'nat on igb9 inet all -> (igb9:0)')
        new = self.check()
        self.assertNotEqual(report['legacy_fingerprint'], new['legacy_fingerprint'])
        self.assertTrue(routing.verified(records[:2], new))
        self.assertTrue(routing.blocked(records, new))
        self.assertFalse(routing.verified(records, new))
        self.assertFalse(routing.verified([dict(prior, family=f) for f in (4, 6)], new))
        stale[0].update(scenario='silent', device='B', result='failed')
        self.assertTrue(routing.blocked(stale, new))

    def test_review_details_by_family_and_scoped_changes(self):
        report = self.check()
        review = dict(fingerprint=report['fingerprint'], family=4, device='admin', scenario='review')
        records = []
        for result in ('untested', 'failed', 'leak', 'passed'):
            records.append(routing.record(dict(review, result=result), report, 10))
            self.assertEqual(routing.review_status(records, report), {'4': [result], '6': ['missing']})
        self.assertTrue(all(len(v) == 64 for v in records[-1]['review_parts'].values()))
        self.tables['MULLVAD_CLIENTS'] += '192.0.2.12\n'
        self.assertEqual(routing.review_status(records, self.check())['4'], ['review_aliases'])
        self.inv['interfaces'][1]['addresses'] = ['198.51.100.1/24']
        self.inv['gateways'][0]['monitor'] = '8.8.8.8'
        self.inv['routing_hash'] = 'new'
        self.p['wan'] = 'wan2'
        self.lines.append('block drop in quick on igb1 inet all')
        self.nat.append('nat on igb2 inet from any to any -> (igb2:0)')
        self.assertEqual(set(routing.review_status(records, self.check())['4']), set(records[-1]['review_parts']))

    def test_unknown_global_and_order_sensitive_rules_invalidate_review(self):
        self.inv['interfaces'].append(dict(id='opt9', device='igb9', enabled=True, addresses=[]))
        baseline = self.check()['fingerprint']
        for target, rule in [
                (self.lines, 'pass quick inet all'),
                (self.lines, 'pass in quick on uplink_group inet all'),
                (self.lines, 'pass in quick on ! igb9 inet all'),
                (self.lines, 'pass in quick on igb9 inet all tag OTHER'),
                (self.lines, 'pass in quick on igb9 route-to (wg7 10.64.0.1) inet all'),
                (self.lines, 'anchor "unknown" on igb9 all'),
                (self.nat, 'nat on igb2 inet all -> (igb2:0)'),
                (self.nat, 'nat-anchor "unknown" all')]:
            target.insert(0, rule)
            self.assertNotEqual(baseline, self.check()['fingerprint'], rule)
            target.pop(0)
        self.lines[0], self.lines[1] = self.lines[1], self.lines[0]
        self.assertNotEqual(baseline, self.check()['fingerprint'])
        self.lines[0], self.lines[1] = self.lines[1], self.lines[0]
        self.inv['interfaces'][-1]['addresses'] = ['192.0.2.10/24']
        self.assertNotEqual(baseline, self.check()['fingerprint'])
        self.inv['interfaces'][-1]['addresses'] = []
        self.lines.append('block drop in quick on igb1 inet from (igb9:network) to any')
        referenced = self.check()
        self.inv['interfaces'][-1]['addresses'] = ['203.0.113.1/24']
        self.assertNotEqual(referenced['fingerprint'], self.check()['fingerprint'])
        self.assertEqual(referenced['policy_id'], self.check()['policy_id'])
        self.inv['interfaces'].append(dict(id='opt10', device='igb9', enabled=True, addresses=[]))
        duplicate = self.check()
        self.lines.insert(0, 'block in quick on igb9 inet all')
        self.assertNotEqual(duplicate['fingerprint'], self.check()['fingerprint'])

    @unittest.skipUnless(shutil.which('php'), 'requires PHP with SimpleXML and DOM')
    def test_native_scope_legacy_mvc_nat_and_assignments(self):
        call = r"""require 'native.php';
        $root = simplexml_load_string(stream_get_contents(STDIN));
        echo json_encode([MullvadRotator\routingHash($root), MullvadRotator\reviewConfig($root)]);"""
        self.inv['interfaces'].append(dict(id='opt9', device='igb9', enabled=True, addresses=[]))

        def hashes(scope='opt9', value='initial', extra='', address='other', lan='local'):
            rule = f'<rule><interface>{scope}</interface><type>{value}</type>{extra}</rule>'
            xml = f"""<opnsense><interfaces><lan><if>igb1</if><ipaddr>{lan}</ipaddr></lan>
                <opt9><if>igb9</if><ipaddr>{address}</ipaddr></opt9></interfaces>
                <filter>{rule}</filter><nat><outbound><mode>hybrid</mode>{rule}</outbound></nat>
                <OPNsense><Firewall><Filter persisted_at="{value}">
                <rules>{rule}</rules><snatrules>{rule}</snatrules></Filter></Firewall></OPNsense></opnsense>"""
            raw = subprocess.check_output(['php', '-r', call], cwd=BASE / 'src/opnsense/scripts/MullvadRotator',
                                          input=xml, text=True, timeout=5)
            self.inv['routing_hash'], self.inv['review_config'] = json.loads(raw)
            report = self.check()
            return report['legacy_fingerprint'], report['fingerprint']

        legacy, scoped = hashes()
        changed, same = hashes(value='new', address='changed')
        self.assertNotEqual(legacy, changed)
        self.assertEqual(scoped, same)
        self.assertEqual(len(self.inv['review_config']['rules']), 2)
        self.assertEqual(len(self.inv['review_config']['nat']), 2)
        for options in [dict(lan='changed'), dict(scope='lan'), dict(scope=''), dict(scope='group'),
                        dict(scope='opt9,lan'), dict(extra='<tag>other</tag>'),
                        dict(extra='<interfacenot>1</interfacenot>')]:
            self.assertNotEqual(scoped, hashes(**options)[1], options)


class TestHTTP(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Length', str(len(self.path.encode())))
        self.end_headers()
        self.wfile.write(self.path.encode())

    def log_message(self, fmt, *args):
        pass


@unittest.skipUnless(all(shutil.which(x) for x in ('node', 'openssl', 'curl')), 'needs node, openssl and curl')
class ClientCommands(unittest.TestCase):
    def commands(self, windows):
        source = str(BASE / 'src/opnsense/www/js/mullvadrotator/routing.js')
        body = 'global.window={}; require(process.argv[1]); console.log(window.mvClientCommands(' + str(windows).lower() + '));'
        return subprocess.check_output(['node', '-e', body, source], text=True).splitlines()

    def test_curl_no_proxy_and_verified_tls_loopback(self):
        # Keep each command's TLS name and family, replace network with a private
        # certificate and loopback listener. No lookup or public packet required.
        with tempfile.TemporaryDirectory() as td:
            cert, key = str(Path(td) / 'cert.pem'), str(Path(td) / 'key.pem')
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                            '-subj', '/CN=am.i.mullvad.net', '-keyout', key, '-out', cert, '-addext',
                            'subjectAltName=DNS:am.i.mullvad.net,DNS:one.one.one.one'],
                           check=True, capture_output=True)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            linux, windows = self.commands(False), self.commands(True)
            self.assertEqual(linux[:4], [x.replace('curl.exe', 'curl') for x in windows[:4]])
            subprocess.run(['/bin/sh', '-n'], input='\n'.join(linux), text=True, check=True)
            # Stub the resolver command. No live DNS should leave this unit test.
            dig = Path(td) / 'dig'
            dig.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
            dig.chmod(0o700)
            env = dict(os.environ, PATH=td + os.pathsep + os.environ['PATH'])
            output = subprocess.check_output(['/bin/sh', '-c', linux[-1]], env=env, text=True).splitlines()
            self.assertEqual(output[:2], ['+time=3', '+tries=1'])
            self.assertRegex(output[2], r'^mv-[0-9]+-[0-9]+\.example\.org\.$')
            self.assertEqual(output[3:], ['A'])
            for cmd in linux[:4]:
                args = shlex.split(cmd)
                self.assertEqual(args[1:4], ['-q', '--noproxy', '*'])
                six = '-6' in args
                ip = '::1' if six else '127.0.0.1'
                class Loopback(HTTPServer):
                    address_family = socket.AF_INET6 if six else socket.AF_INET
                with Loopback((ip, 0), TestHTTP) as server:
                    server.socket = ctx.wrap_socket(server.socket, server_side=True)
                    server.timeout = 6
                    worker = threading.Thread(target=server.handle_request, daemon=True)
                    worker.start()
                    hostname = args[-1].split('/')[2]
                    if '--resolve' in args:
                        self.assertEqual(args[-2], 'one.one.one.one:443:' +
                                         ('[2606:4700:4700::1111]' if six else '1.1.1.1'))
                        args = args[:-3] + [args[-1]]
                    port = str(server.server_port)
                    args[-1] = args[-1].replace(hostname, hostname + ':' + port)
                    addr = '[' + ip + ']' if six else ip
                    args.extend(['--resolve', hostname + ':' + port + ':' + addr, '--cacert', cert])
                    out = subprocess.check_output(args, timeout=9, text=True)
                    self.assertEqual(out, '/json' if hostname.startswith('am.') else '/cdn-cgi/trace')
                    worker.join(8)
                    self.assertFalse(worker.is_alive())

    @unittest.skipUnless(shutil.which('pwsh'), 'requires PowerShell Core for native argument parsing')
    def test_powershell_argv_and_dns_stub(self):
        # No Windows APIs required: record PowerShell's native arguments locally.
        with tempfile.TemporaryDirectory() as td:
            shim = Path(td) / 'curl.exe'
            shim.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
            shim.chmod(0o700)
            commands = self.commands(True)
            script = "function Resolve-DnsName { param($Name,$Type,[switch]$DnsOnly,[switch]$QuickTimeout) $Name }\n"
            script += '\n'.join(commands)
            env = dict(os.environ, PATH=td + os.pathsep + os.environ['PATH'], POWERSHELL_TELEMETRY_OPTOUT='1')
            output = subprocess.check_output(['pwsh', '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script],
                                             env=env, text=True, timeout=15).splitlines()
            self.assertEqual(output[:-1], [arg for cmd in commands[:4] for arg in shlex.split(cmd)[1:]])
            self.assertRegex(output[-1], r'^mv-[a-f0-9]{32}\.example\.org\.$')

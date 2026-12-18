"""Saved basic guard, operator-managed dual-stack policy and two uplinks."""
import unittest

import test_routing as pf
import routing


class ProtectionScope(unittest.TestCase):
    def setUp(self):
        f = self.f = pf.StaticChecks()
        f.setUp()
        self.plan = dict(lan='lan', uplinks=['wan', 'wan2'], sources=['192.0.2.10', '2001:db8:2::10'])
        f.inv.update(supported=True, enabled=True, guards={pf.LABEL: self.plan})
        for alias, address in zip(f.inv['aliases'], self.plan['sources']):
            alias['hosts'] = [address]
            f.tables[alias['name']] = address + '\n'
        f.lines[:0] = [
            f'match in on igb1 inet from 192.0.2.10 to any tag {pf.TAG}',
            f'match in on igb1 inet6 from 2001:db8:2::10 to any tag {pf.TAG}',
            pf.WAN.replace(' inet ', ' inet6 '), pf.WAN2.replace(' inet ', ' inet6 '),
        ]
        self.base = self.report()
        self.assertEqual(self.plan, self.base['guard_plan'])
        self.assertTrue(self.base['guard_loaded'])
        self.assertFalse(self.base['errors'])
        self.assertTrue(self.base['probe_safe'])
        self.assertTrue(self.base['protection_id'])
        self.saved = self.base['protection_id']

    def report(self):
        return dict(self.f.check(), guard_loaded=routing.guard_loaded(pf.LABEL, self.plan, self.f.inv, self.f.pf))

    def test_basic_guard_requires_both_reviews_on_upgrade(self):
        records = []
        for family in (4, 6):
            row = routing.record(dict(fingerprint=self.base['fingerprint'], family=family,
                                      scenario='review', device='admin', result='passed'), self.base, 1)
            row.pop('protection_id')
            records.append(row)
        self.f.lines[0] += ' label "f1223344556677889900112233445566"'
        now = self.report()
        self.assertNotEqual(now['fingerprint'], self.base['fingerprint'])
        self.assertFalse(routing.reusable(records[:1], now, None))
        self.assertTrue(routing.reusable(records, now, None))
        self.assertFalse(routing.reusable(records, now, ''))
        self.assertFalse(routing.reusable(records, now, 'different'))
        records[1]['result'] = 'untested'
        self.assertFalse(routing.reusable(records, now, self.saved))

    def test_ipv6_tunnel_and_block_are_distinct(self):
        f = self.f
        f.p.update(ipv6='tunnel', gateway6='g6')
        f.inv['gateways'].append(dict(f.inv['gateways'][0], uuid='g6', family=6, gateway='fd00::1'))
        v6pass = pf.PASS.replace(' inet ', ' inet6 ').replace('MULLVAD_CLIENTS', 'CLIENTS6')
        f.lines.insert(f.lines.index(pf.V6), v6pass.replace('10.64.0.1', 'fd00::1'))
        f.nat.append(pf.NAT.replace(' inet ', ' inet6 ').replace('MULLVAD_CLIENTS', 'CLIENTS6'))
        f.inv['servers'][0]['tunneladdress'].append('fd00::7/128')
        for dev in ('igb0', 'igb2'):
            for line in (pf.POLICY, pf.GUARD):
                rule = line.replace('igb0', dev).replace(' inet ', ' inet6 ')
                f.lines.append(rule.replace(pf.SRC, 'fd00::7').replace('10.64.0.1', 'fd00::1'))
        now = self.report()
        self.assertTrue(now['guard_loaded'])
        self.assertEqual(now['guard_plan'], self.plan)
        self.assertFalse(now['errors'])
        self.assertTrue(now['probe_safe'])
        self.assertFalse(routing.reusable([], now, self.saved))
        f.lines.pop()
        lost = self.report()
        self.assertFalse(lost['probe_safe'])
        self.assertEqual(lost['probe_paths'], [dict(family=4, protected=True, routed=True),
                                               dict(family=6, protected=False, routed=False)])
        self.assertEqual({(g['family'], g['uplink']) for g in lost['wan_guards'] if g['loaded']},
                         {(4, 'wan'), (4, 'wan2'), (6, 'wan'), (6, 'wan2')})

    def test_every_family_needs_its_mark_and_each_egress_block(self):
        for i in range(6):
            with self.subTest(rule=self.f.lines[i]):
                rule = self.f.lines.pop(i)
                now = self.report()
                self.assertFalse(now['guard_loaded'])
                self.assertFalse(routing.reusable([], now, self.saved))
                self.f.lines.insert(i, rule)

    def test_native_mapping_and_each_configured_vti_layer_need_independent_proof(self):
        iface = self.f.inv['interfaces'][1]
        iface['device'] = 'ipsec42'
        iface['filter_layers'] = ['enc0']
        self.f.lines = [line.replace('igb2', 'ipsec42') for line in self.f.lines]
        self.f.nat = [line.replace('igb2', 'ipsec42') for line in self.f.nat]
        original = self.f.pf
        self.f.pf = lambda *a: original(*a) + (layer if a == ('-v', '-s', 'Interfaces') else '')
        for layer in ('', 'enc0 (skip)\n', 'enc0\nenc0\n'):
            with self.subTest(layer=layer):
                report = self.report()
                self.assertFalse(report['guard_loaded'])
                self.assertIsNone(report['guard_plan'])
                self.assertTrue(report['errors'])
                self.assertTrue(all(not r['loaded'] for r in report['wan_guards'] if r['uplink'] == 'wan2'))
        layer = 'enc0\n'
        self.assertTrue(self.report()['guard_loaded'])
        for change in (dict(skip_pf=True), dict(present=False)):
            iface.update(change)
            self.assertFalse(self.report()['guard_loaded'])
            iface.pop(next(iter(change)))
        self.f.inv['interfaces'].append(dict(iface, id='opt42'))
        self.assertFalse(self.report()['guard_loaded'])

    def test_absent_binding_or_different_guard_cannot_reuse_proof(self):
        self.f.inv['guards'].clear()
        now = self.report()
        self.assertIsNone(now['protection_id'])
        self.assertFalse(routing.reusable([], now, self.saved))
        self.f.inv['guards'][pf.LABEL] = dict(self.plan, uplinks=['wan'])
        self.assertIsNone(self.report()['guard_plan'])
        self.assertFalse(routing.reusable([], self.report(), self.saved))

    def test_monitors_counters_and_carrier_are_not_an_authorization_boundary(self):
        self.f.inv['interfaces'][1].update(up=False, addresses=['198.51.100.220/24'])
        self.f.inv['gateways'][0].update(online=False, name='WG-renamed')
        self.f.packets += 200
        now = self.report()
        self.assertNotEqual(now['counters'], self.base['counters'])
        self.assertTrue(routing.reusable([], now, self.saved))
        self.f.inv['interfaces'][1]['addresses'] = [pf.SRC + '/32']
        self.assertFalse(routing.reusable([], self.report(), self.saved))

    def test_wan_network_overlaps_client_tunnel_or_gateway(self):
        for prefix in ('192.0.2.11/24', '10.67.9.9/24', '10.64.0.7/24', '2001:db8:2::7/64'):
            with self.subTest(prefix=prefix):
                self.f.inv['interfaces'][1]['addresses'] = [prefix]
                self.assertFalse(routing.reusable([], self.report(), self.saved))

    def test_translations_device_assignments_tags_and_alias_changes_invalidate(self):
        f = self.f
        f.nat.reverse()
        self.assertFalse(routing.reusable([], self.report(), self.saved))
        f.nat.reverse()
        f.inv['interfaces'][2]['device'] = 'igb3'
        self.assertFalse(routing.reusable([], self.report(), self.saved))
        f.inv['interfaces'][2]['device'] = 'igb1'
        f.lines[-1] += ' tag UNSAFE'
        self.assertFalse(routing.reusable([], self.report(), self.saved))
        f.lines[-1] = f.lines[-1].split(' tag')[0]
        self.assertTrue(routing.reusable([], self.report(), self.saved))
        f.tables['LOCAL'] += 'fd00:ab::/64\n'
        self.assertFalse(routing.reusable([], self.report(), self.saved))

    def test_only_matching_family_and_client_can_resolve_a_fault(self):
        import clientchecks
        state = {}
        clientchecks.restore(state, pf.LABEL)
        for family, device, scenario, result in (
                (6, 'A', 'silent', 'failed'), (4, 'A', 'silent', 'passed'), (6, 'B', 'silent', 'passed'),
                (6, 'A', 'normal', 'passed'), (6, 'A', 'silent', 'untested'), (6, 'admin', 'review', 'passed')):
            row = routing.record(dict(fingerprint=self.base['fingerprint'], family=family,
                                 device=device, scenario=scenario, result=result), self.base, 1)
            clientchecks.observe(state, pf.LABEL, row)
        report = self.base | clientchecks.status(state, self.base)
        self.assertEqual(report['retests'], [dict(device='A', family=6, scenario='silent')])
        self.assertFalse(routing.reusable([], report, self.saved))
        row = dict(row, scenario='silent', device='A')
        clientchecks.observe(state, pf.LABEL, row)
        self.assertTrue(routing.reusable([], self.base | clientchecks.status(state, self.base), self.saved))

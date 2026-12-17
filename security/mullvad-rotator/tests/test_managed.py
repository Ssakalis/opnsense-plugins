"""Verify the managed guard against PF output independently of the hook renderer."""
import hashlib
import unittest

import test_routing as fixture
import routing


class ManagedGuard(unittest.TestCase):
    def setUp(self):
        f = self.f = fixture.StaticChecks()
        f.setUp()
        f.p.update(alias6='', ipv6='ipv4_only', uplinks=['wan'], instance=7)
        f.tables['MULLVAD_CLIENTS'] = '192.0.2.10\n'
        f.inv['aliases'][0]['hosts'] = ['192.0.2.10']
        f.inv['aliases'][-1]['type'] = 'network'
        f.inv['gateways'][0]['name'] = 'WG7'
        f.inv['servers'][0].update(current=True, present=True, gateway='10.64.0.1')
        f.inv['interfaces'][-1]['addresses'] = [fixture.SRC + '/32']
        self.base = dict(sources=['192.0.2.10'], lan='lan', uplinks=['wan'])
        self.plan = dict(self.base, managed=dict(alias='MULLVAD_CLIENTS', local='LOCAL',
                         probe=fixture.SRC, device='wg7', gateway='WG7', next_hop='10.64.0.1'))
        f.inv.update(enabled=True, supported=True, skip_rules=False, guards={fixture.LABEL: self.plan})
        label = hashlib.md5(f'mvr-probe:{fixture.TAG}:wan:{fixture.SRC}'.encode(), usedforsecurity=False).hexdigest()
        self.policy = fixture.POLICY + f' label "{label}"'
        self.mark = 'match in on igb1 inet from 192.0.2.10 to any tag ' + fixture.TAG
        f.lines = [self.mark, fixture.WAN, self.policy, fixture.GUARD, fixture.PASS, fixture.BLOCK]
        f.nat = ['nat-anchor "miniupnpd" all', 'no nat proto carp all', fixture.NO_NAT, fixture.NAT]
        self.anchor = ''
        self.filter_anchor = ''

    def pf(self, *args):
        if args == ('-a', 'miniupnpd', '-sr'):
            return self.filter_anchor
        if args == ('-a', 'miniupnpd', '-sn'):
            return self.anchor
        return self.f.pf(*args)

    def loaded(self):
        return routing.guard_loaded(fixture.LABEL, self.plan, self.f.inv, self.pf)

    def audit(self):
        return routing.audit(self.f.p, self.f.inv, self.pf)

    def test_exact_pins_required_for_upgrade_and_reenable(self):
        f = self.f
        f.inv['guards'][fixture.LABEL] = self.base
        f.lines = [self.mark, fixture.WAN, fixture.PASS]
        self.assertEqual(self.audit()['guard_plan'], self.plan)
        f.inv['guards'][fixture.LABEL] = dict(self.base, sources=['192.0.2.11'])
        self.assertIsNone(self.audit()['guard_plan'])
        f.inv['guards'].clear()
        self.assertIsNone(self.audit()['guard_plan'])
        f.lines = [fixture.PASS, fixture.BLOCK]
        self.assertEqual(self.audit()['guard_plan'], self.plan)
        f.lines = ['pass in quick on igb1 inet all tag ' + fixture.TAG]
        self.assertIsNone(self.audit()['guard_plan'])
        f.lines = ['pass in quick on igb1 inet from 192.0.2.10 to any']
        self.assertEqual(self.audit()['guard_plan'], self.plan)
        f.inv['interfaces'][1]['addresses'] = [fixture.SRC + '/32']
        self.assertIsNone(self.audit()['guard_plan'])
        f.inv['interfaces'][1]['addresses'] = []
        f.inv['servers'][0]['gateway'] = '10.64.0.2'
        self.assertIsNone(self.audit()['guard_plan'])

    def test_policy_requires_live_rules_and_guard_owner(self):
        f = self.f
        self.assertTrue(self.loaded())
        self.assertFalse(self.audit()['errors'])
        self.assertTrue(self.audit()['probe_safe'])
        self.assertEqual(self.audit()['guard_plan'], self.plan)
        for rule in list(f.lines):
            before = f.lines.copy()
            f.lines.remove(rule)
            self.assertFalse(self.loaded(), rule)
            f.lines = before
        for policy in [fixture.POLICY, self.policy.replace('wg7', 'wg5'), self.policy.replace('quick', '')]:
            f.lines[2] = policy
            self.assertFalse(self.loaded())
            self.assertFalse(self.audit()['policy'][fixture.SRC])
        f.lines[2] = self.policy
        f.tables['MULLVAD_CLIENTS'] += '192.0.2.11\n'
        self.assertFalse(self.loaded())
        self.assertIsNone(self.audit()['guard_plan'])
        f.inv['guards'].clear()
        self.assertFalse(self.audit()['probe_safe'])

    def test_upnp_child_must_be_readable_and_empty_in_both_rulesets(self):
        self.f.lines.append('anchor "miniupnpd" all')
        self.f.nat += ['rdr-anchor "miniupnpd" all']
        self.assertTrue(self.loaded())
        self.assertTrue(self.audit()['probe_safe'])
        self.assertFalse(any(f['code'] == 'anchor' for f in self.audit()['findings']))
        for value in (None, 'pass out quick all'):
            self.filter_anchor = value
            self.assertFalse(self.loaded())
            self.assertTrue(any(f['code'] == 'anchor' for f in self.audit()['findings']))
        self.filter_anchor = ''
        self.anchor = 'rdr on igb1 inet all -> 192.0.2.1'
        self.assertFalse(self.loaded())

    def test_no_nat_priority_and_anchor_verification(self):
        for value in [None, 'nat on igb0 inet all -> (igb0:0)']:
            self.anchor = value
            self.assertFalse(self.loaded())
            self.assertFalse(self.audit()['probe_safe'])
        self.anchor = ''
        f = self.f
        f.nat[0] = 'nat-anchor "other" all'
        self.assertFalse(self.loaded())
        f.nat.pop(0)
        self.assertTrue(self.loaded())
        f.nat.remove(fixture.NO_NAT)
        self.assertFalse(self.loaded())
        f.nat[0] = 'no nat proto tcp all'
        self.assertFalse(self.audit()['probe_safe'])

    def test_ipv4_review_survives_foreign_ipv6_and_reordering_but_never_skips_probe_guard(self):
        f = self.f
        f.inv['interfaces'][0]['addresses'] = ['198.51.100.1/24', '2001:db8:1::1/64']
        original = self.audit()
        evidence = [routing.record(dict(fingerprint=original['fingerprint'], family=4, device='admin',
                                        scenario='review', result='passed'), original, 20)]
        f.inv['interfaces'][0]['addresses'].reverse()
        f.inv['interfaces'][1]['addresses'] = ['2001:db8:9::2/64']  # unused second WAN
        f.inv['interfaces'].reverse()
        f.lines.insert(0, 'block in quick on igb2 inet from any to any')
        f.packets += 1
        current = self.audit()
        self.assertTrue(self.loaded())
        self.assertTrue(routing.verified(evidence, current))
        self.assertEqual(routing.review_status(evidence, current), {'4': ['passed']})
        f.lines.remove(fixture.GUARD)
        self.assertFalse(self.loaded())
        self.assertFalse(self.audit()['probe_safe'])
        self.assertFalse(routing.verified(evidence, self.audit()))
        self.assertEqual(routing.review_status(evidence, self.audit()), {'4': ['review_rules']})

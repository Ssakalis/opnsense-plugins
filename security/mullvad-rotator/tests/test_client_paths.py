"""Acceptance tests with the native PHP scopes and synthetic PF, clients and network."""
import json
import subprocess
import unittest

import test_routing as pf
import clientchecks
import routing
import test_clientgate as gate
import test_protected_operations as protected


def hashes(description, extra=''):
    php = r"""require 'native.php';
        $root = simplexml_load_string(stream_get_contents(STDIN));
        echo json_encode([MullvadRotator\routingHash($root), MullvadRotator\reviewConfig($root)]);"""
    xml = f"""<opnsense><interfaces><lan><if>igb1</if></lan></interfaces>
        <filter><rule><interface>lan</interface><type>pass</type>
        <descr>{description}</descr>{extra}</rule></filter></opnsense>"""
    output = subprocess.check_output(
        ['php', '-r', php], cwd=pf.BASE / 'src/opnsense/scripts/MullvadRotator',
        input=xml, text=True, timeout=5)
    return json.loads(output)


class ExtraRouting(unittest.TestCase):
    def fixture(self, case):
        test = case()
        self.addCleanup(test.doCleanups)
        test.setUp()
        return test

    def admin_only(self, t):
        t.record('review', 'admin', 'passed', report=t.success('audit'))
        audit = t.status()['audit']
        widget = t.dashboard()
        before = t.store.read(t.key)
        result = t.job('rotate')
        self.assertEqual(
            (audit['retests'], audit['verified'], widget['can_rotate'], result['status'], t.lab.actions),
            ([dict(scenario='silent', device='A', family=4)], False, False, 'error', []))
        self.assertEqual(t.lab.values, t.before)
        self.assertFalse(t.lab.exchanges)
        after = t.store.read(t.key)
        for field in ('day', 'backoff', 'managed', 'good'):
            self.assertEqual(before.get(field), after.get(field))

    def test_description_only_change_keeps_open_fault(self):
        t = self.fixture(protected.ProtectedOperations)
        inv = t.packet_filter.inv
        inv['routing_hash'], inv['review_config'] = hashes('Workstation')
        t.record('silent', 'A', 'leak', report=t.success('audit'))
        self.assertTrue(t.status()['audit']['retests'])
        early_rules = (t.packet_filter.lines.copy(), t.packet_filter.nat.copy())
        inv['routing_hash'], inv['review_config'] = hashes('Desk')
        self.assertEqual(early_rules, (t.packet_filter.lines, t.packet_filter.nat))
        self.admin_only(t)

    def test_description_round_trip_preserves_retest_but_not_write_revision(self):
        t = self.fixture(protected.ProtectedOperations)
        inv = t.packet_filter.inv

        def rename(text):
            inv['routing_hash'], inv['review_config'] = hashes(text)
            audit = t.audit(t.service.row(t.key)['active'], t.native('inventory'))
            return inv['routing_hash'], audit['fingerprint'], audit['client_path']

        original = rename('Workstation')
        t.record('silent', 'A', 'failed', report=t.success('audit'))
        changed = rename('Desk')
        self.assertNotEqual(original[0], changed[0])
        self.assertNotEqual(original[1], changed[1])
        self.assertEqual(original[2], changed[2])
        self.assertTrue(changed[2])
        self.admin_only(t)
        t.record('silent', 'A', 'passed', report=t.success('audit'))
        self.assertFalse(t.store.read(t.key)['client_checks']['open'])
        self.assertEqual(rename('Workstation'), original)
        t.record('review', 'admin', 'passed', report=t.success('audit'))
        self.assertNotIn('client_path', str(t.status()))
        self.assertNotIn('client_path', str(t.service.request('history', dict(id=t.key))))
        inv['local_addresses'] = ['198.51.100.89']
        self.assertNotIn('198.51.100.89', str(t.service.request('index', {})))
        self.assertTrue(t.dashboard()['can_rotate'])
        self.assertTrue(t.success('rotate')['verified'])

    def test_rule_ownership_and_unknown_fields_are_never_cosmetic(self):
        original = hashes('Workstation')[1]['client_rules']
        for description, extra in (('Mullvad Rotator probe', ''), ('MV_NO_WAN_1234', ''),
                                   ('Desk', '<tag>LOCAL</tag>'), ('Desk', '<newFlag>1</newFlag>'),
                                   ('Desk', '<descr>duplicate</descr>'),
                                   ('Desk', '<gateway>VPN</gateway>')):
            with self.subTest(description=description, extra=extra):
                self.assertNotEqual(original, hashes(description, extra)[1]['client_rules'])

    def test_v1_ledger_without_raw_evidence_is_uncertain_until_targeted_retest(self):
        t = self.fixture(protected.ProtectedOperations)
        t.open_fault()
        state = t.store.read(t.key)
        old = next(r for r in state['records'] if r['result'] == 'leak')
        # A 0.6.2 error imported into 0.6.6 and later evicted from history.
        old_path = clientchecks._hash(['fingerprint', t.original['legacy_fingerprint']])
        fault = dict(scenario=old['scenario'], device=old['device'], family=old['family'],
                     path=old_path, scope=clientchecks._hash(t.original['legacy_policy_id']), retested=None)
        v1 = dict(version=1, open=[fault], invalid=False)
        state['records'] = []
        state['client_checks'] = dict(v1, digest=clientchecks._hash([t.key, v1]))
        t.store.write(t.key, state)
        t.lab.rows[t.key]['paused'] = True
        t.packet_filter.inv['interfaces'][0]['addresses'] = ['198.51.100.88/24']
        audit = t.status()['audit']
        self.assertTrue(audit['evidence_uncertain'])
        self.assertFalse(audit['verified'])
        self.assertEqual(t.store.read(t.key), state)
        t.service.tick(boot=True)
        saved = t.store.read(t.key)['client_checks']
        self.assertEqual(saved['version'], 2)
        self.assertEqual(saved['open'], [dict(fault, scope=None)])
        t.service.tick(boot=True)
        self.assertEqual(t.store.read(t.key)['client_checks'], saved)
        t.lab.rows[t.key]['paused'] = False
        self.admin_only(t)
        t.record('silent', 'A', 'passed', report=t.success('audit'))
        self.assertFalse(t.status()['audit'].get('evidence_uncertain'))
        self.assertTrue(t.dashboard()['can_rotate'])
        self.assertTrue(t.success('rotate')['verified'])

    def lease_after_migration(self, version):
        t = self.fixture(protected.ProtectedOperations)
        t.open_fault()
        t.legacy(version)
        t.service.tick(boot=True)
        state = t.store.read(t.key)
        self.assertTrue(state['client_checks']['open'])
        self.assertTrue(t.status()['audit']['retests'])
        t.packet_filter.inv['interfaces'][0]['addresses'] = ['198.51.100.88/24']
        self.admin_only(t)

    def test_062_migrated_fault_survives_wan_lease(self):
        self.lease_after_migration('0.6.2')

    def test_063_wan_lease_control(self):
        self.lease_after_migration('0.6.3')

    def test_062_shortened_metadata_does_not_authorize_rotation(self):
        t = self.fixture(protected.ProtectedOperations)
        t.open_fault()
        t.legacy('0.6.2')
        state = t.store.read(t.key)
        fault = next(row for row in state['records'] if row['result'] == 'leak')
        for field in ('fingerprint', 'policy_id'):
            self.assertEqual(len(fault[field]), 64)
            fault[field] = fault[field][:48]
        t.store.write(t.key, state)
        t.service.tick(boot=True)
        audit = t.status()['audit']
        widget = t.dashboard()
        result = t.job('rotate')
        self.assertEqual((audit['evidence_invalid'] or bool(audit['retests']), audit['verified'],
                          widget['can_rotate'], result['status'], t.lab.actions),
                         (True, False, False, 'error', []))

    def test_second_wan_skip_during_hold_rejects_proof_and_release(self):
        t = self.fixture(gate.ClientGate)
        t.dual()
        # CE 26.7 kann "set skip on ipsecN" für ein IPsec-VTI erzeugen.
        # Hier ist dieses VTI der zweite zugewiesene Uplink.
        t.f.inv['interfaces'][1]['device'] = 'ipsec42'
        t.f.lines = [line.replace('igb2', 'ipsec42') for line in t.f.lines]
        t.f.nat = [line.replace('igb2', 'ipsec42') for line in t.f.nat]
        t.original = t.f.lines.copy()
        t.job['fingerprint'] = routing.audit(t.f.p, t.inspect(), t.pf)['fingerprint']
        skipped = set()

        def mockpf(*args):
            if args == ('-v', '-s', 'Interfaces'):
                return ''.join(name + (' (skip)' if name in skipped else '') + '\n'
                               for name in ('igb0', 'igb1', 'ipsec42', 'wg7'))
            return t.pf(*args)

        t.gate.pf = mockpf
        t.gate.arm(t.job, t.inspect())
        self.assertEqual(t.gate.status(None), 'loaded')
        skipped.add('ipsec42')
        status = t.gate.status(None)
        refused = False
        try:
            t.gate.release(dict(t.job, phase='opening'), t.inspect())
        except ValueError:
            refused = True
        self.assertEqual((status, refused, t.gate.pending(), 'opening' in t.calls),
                         ('unconfirmed', True, True, False))

    def test_dual_gate_rejects_firewall_address_before_reload_or_state_kill(self):
        t = self.fixture(gate.ClientGate)
        t.dual()
        # Die IPv6 des geschützten Geräts ist auch die Adresse der Firewall
        # an WAN2. Frischer Fingerabdruck der bereits kollidierenden Konfiguration.
        t.f.inv['interfaces'][1]['addresses'] = ['2001:db8:2::10/64']
        local = ('igb2 udp 2001:db8:2::10[123] -> 2001:db8:7::42[123] MULTIPLE:SINGLE\n'
                 '   id: 0111111111112222 creatorid: 5a4b3c2d\n')
        t.states = [gate.CONTROL, gate.PROBE, local]
        report = routing.audit(t.f.p, t.inspect(), t.pf)
        t.job['fingerprint'] = report['fingerprint']
        refused = False
        try:
            t.gate.arm(t.job, t.inspect())
        except ValueError:
            refused = True
        self.assertEqual((refused, local in t.states, t.calls, t.gate.status(None)),
                         (True, True, [], 'absent'))

    def test_A_matching_retest_after_rename_releases_exact_client(self):
        t = self.fixture(protected.ProtectedOperations)
        inv = t.packet_filter.inv
        inv['routing_hash'], inv['review_config'] = hashes('Workstation')
        t.record('silent', 'A', 'leak', report=t.success('audit'))
        self.assertTrue(t.status()['audit']['retests'])
        inv['routing_hash'], inv['review_config'] = hashes('Desk')
        t.lab.now += 60
        t.record('silent', 'A', 'passed', report=t.success('audit'))
        t.record('review', 'admin', 'passed', report=t.success('audit'))
        self.assertFalse(t.status()['audit']['retests'])
        self.assertTrue(t.dashboard()['can_rotate'])
        self.assertTrue(t.success('rotate')['verified'])

"""Verify automatic rules without loading a firewall or altering live state."""
from base64 import b64encode
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
from xml.etree import ElementTree as ET

PHP = shutil.which('php')
HOOK = Path(__file__).with_suffix('.php')
PROFILE = '1c51fc8b-0fba-4631-922c-928951797e9c'
TAG = 'MV_NO_WAN_1C51FC8B0FBA'
GUARD = dict(sources=['192.0.2.10'], lan='lan', uplinks=['wan'])
DUAL = dict(GUARD, sources=['192.0.2.10', '2001:db8::10'], uplinks=['wan', 'opt1'])
MANAGED = dict(alias='VPN_HOST', local='LOCAL_NETS', probe='10.64.5.8', gateway='WG_GW',
               device='wg1', next_hop='10.64.0.1')


def probe_label(uplink):
    return hashlib.md5(f'mvr-probe:{TAG}:{uplink}:{MANAGED["probe"]}'.encode()).hexdigest()


@unittest.skipUnless(PHP, 'php CLI required')
class KillSwitchHook(unittest.TestCase):
    def render(self, rows, native=False, marker=None):
        root = ET.Element('opnsense')
        if rows:
            profiles = ET.SubElement(ET.SubElement(ET.SubElement(root, 'OPNsense'), 'MullvadRotator'), 'profiles')
            for key, guard in rows:
                row = ET.SubElement(profiles, 'profile', uuid=key)
                ET.SubElement(row, 'paused').text = '1'
                if guard is not None:
                    value = guard if isinstance(guard, str) else b64encode(json.dumps(guard).encode()).decode()
                    ET.SubElement(row, 'guard').text = value
        with tempfile.TemporaryDirectory() as directory:
            if marker is not None:
                (Path(directory) / f'gate-{PROFILE}.json').write_text(json.dumps(marker))
            result = subprocess.run([PHP, str(HOOK), '--native' if native else '--capture', directory],
                                    input=ET.tostring(root, encoding='unicode'), capture_output=True, text=True, timeout=5)
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        return result.stdout if native else json.loads(result.stdout)

    def test_only_the_pinned_client_is_tagged_even_when_paused(self):
        self.assertEqual(self.render([]), [])
        self.assertEqual(self.render([(PROFILE, None)]), [])
        rules = self.render([(PROFILE, GUARD)])
        self.assertEqual(len(rules), 2)
        for priority, rule in rules:
            self.assertLess(priority, 1)
            self.assertTrue(rule['disablereplyto'])
            self.assertNotIn('gateway', rule)
            self.assertEqual(rule['ipprotocol'], 'inet')
            self.assertEqual(rule['to'], 'any')
        mark, block = (rule for _, rule in rules)
        self.assertEqual((mark['type'], mark['quick'], mark['interface'], mark['direction'], mark['from'], mark['tag']),
                         ('match', False, 'lan', 'in', '192.0.2.10', TAG))
        self.assertEqual((block['type'], block['quick'], block['interface'], block['direction'],
                          block['from'], block['tagged']), ('block', True, 'wan', 'out', 'any', TAG))

    def test_reject_entire_invalid_binding_without_affecting_other_profiles(self):
        bad = ['', 'not-base64!', 'W10=', {}, dict(GUARD, extra=True), dict(GUARD, lan='wan'),
               dict(GUARD, lan='0'), dict(GUARD, lan='lan,wan'), dict(GUARD, lan=['lan'])]
        bad.extend(dict(GUARD, sources=value) for value in [
            [], 'any', ['any'], ['192.0.2.0/24'], ['192.0.2.1\n'], ['192.0.2.1', '192.0.2.2'],
            [None], ['2001:db8::1'], ['192.0.2.1', '::/0'], [*DUAL['sources'], '2001:db8::11']])
        bad.extend(dict(GUARD, uplinks=value) for value in [
            [], 'wan', ['wan', 'wan'], ['wan', 'lan'], ['wan', None], ['wan\npass'], ['wan,opt1'],
            ['a' * 33], [f'opt{i}' for i in range(65)]])
        rows = [(PROFILE, guard) for guard in bad]
        rows.extend((key, GUARD) for key in [PROFILE.upper(), PROFILE.replace('-4', '-3'),
                                             PROFILE.replace('-9', '-7'), PROFILE + 'x'])
        self.assertEqual(self.render(rows + [(PROFILE, GUARD)]), self.render([(PROFILE, GUARD)]))

    def test_invalid_managed_extension_preserves_the_original_client_guard_only(self):
        bad = [None, [], 'invalid', {}, dict(MANAGED, extra=True), dict(MANAGED, alias=MANAGED['local']),
               dict(MANAGED, local={'nested': [[]]}), dict(MANAGED, gateway='0'), dict(MANAGED, device='igb0'),
               dict(MANAGED, probe=GUARD['sources'][0]), dict(MANAGED, probe=MANAGED['next_hop'])]
        for key in MANAGED:
            bad.append({k: v for k, v in MANAGED.items() if k != key})
            bad.extend(dict(MANAGED, **{key: value}) for value in (None, 'any\npass', ['x']))
        for key in ('probe', 'next_hop'):
            bad.extend(dict(MANAGED, **{key: value}) for value in ('::1', 'any', '10.0.0.0/8'))
        rows = [(PROFILE, dict(GUARD, managed=item)) for item in bad]
        rows.append((PROFILE, dict(DUAL, managed=MANAGED)))
        self.assertEqual(self.render(rows), self.render([(PROFILE, GUARD)] * len(bad) + [(PROFILE, DUAL)]))

    def test_skip_rules_keeps_client_and_router_blocks_on_both_uplinks(self):
        guard = dict(GUARD, managed=MANAGED, uplinks=['wan', 'opt1'])
        rules = [r for _, r in self.render([(PROFILE, guard)]) if not r.get('skip_rules_gw_down')]
        for uplink in guard['uplinks']:
            blocks = [r for r in rules if r['interface'] == uplink and r.get('type') == 'block']
            self.assertEqual({r['from'] for r in blocks}, {'any', MANAGED['probe']})
            self.assertTrue(all('gateway' not in r and r['quick'] for r in blocks))

    def test_probe_registration_is_per_uplink_and_skip_is_local_to_the_pass(self):
        guard = dict(GUARD, uplinks=['wan', 'opt1'])
        rules = self.render([(PROFILE, dict(guard, managed=MANAGED))])
        original = self.render([(PROFILE, guard)])
        self.assertEqual(rules[:len(original)], original)
        probes = rules[len(original):]
        self.assertEqual(len(probes), 6)
        for uplink in guard['uplinks']:
            entries = [(p, r) for p, r in probes if r['interface'] == uplink]
            self.assertEqual([p for p, _ in entries], [10, 10001, 10001])
            nat, passed, blocked = (r for _, r in entries)
            for rule in (nat, passed, blocked):
                self.assertEqual((rule['ipprotocol'], rule['from'], rule['to']), ('inet', MANAGED['probe'], 'any'))
            self.assertTrue(nat['nonat'])
            for rule in (passed, blocked):
                self.assertEqual(rule['direction'], 'out')
                self.assertTrue(rule['quick'])
                self.assertTrue(rule['disablereplyto'])
            self.assertEqual((passed['type'], passed['gateway'], passed['label']), ('pass', 'WG_GW', probe_label(uplink)))
            self.assertTrue(passed['skip_rules_gw_down'])
            self.assertEqual(blocked['type'], 'block')
            self.assertNotIn('gateway', blocked)
            self.assertNotIn('skip_rules_gw_down', blocked)

    @unittest.skipUnless(os.environ.get('OPNSENSE_CORE'), 'set OPNSENSE_CORE to the documented source checkout')
    def test_ce_only_passes_probe_through_the_pinned_gateway(self):
        for change in ({}, {'gateway': 'MISSING'}, {'gateway': 'WRONG_FAMILY'}, {'gateway': 'IF_ONLY'},
                       {'device': 'wg2'}, {'next_hop': '10.64.0.2'}):
            with self.subTest(change=change):
                guard = dict(GUARD, managed=dict(MANAGED, **change))
                output = self.render([(PROFILE, guard)], native=True)
                self.assertIn(f'block out quick on igb0 inet from {{any}} to {{any}} tagged {TAG}', output)
                lines = [line.split(' #')[0].split(' label ')[0] for line in output.splitlines()
                         if '10.64.5.8' in line and not line.startswith('#')]
                expected = ['no nat on igb0 inet from 10.64.5.8 to any']
                if not change:
                    expected.append('pass out quick on igb0 route-to ( wg1 10.64.0.1 ) inet from {10.64.5.8} to {any}')
                    self.assertIn(f' label "{probe_label("wan")}"', output)
                expected.append('block out quick on igb0 inet from {10.64.5.8} to {any}')
                self.assertEqual(lines, expected)

    @unittest.skipUnless(os.environ.get('OPNSENSE_CORE'), 'set OPNSENSE_CORE to the documented source checkout')
    def test_ce_renders_guards_before_user_pass_when_gateway_is_missing(self):
        output = self.render([(PROFILE, DUAL)], native=True)
        lines = [re.sub(r' label .*', '', line) for line in output.splitlines() if not line.startswith('#')]
        self.assertEqual(lines, [
            f'match in on igb1 inet from {{192.0.2.10}} to {{any}} tag {TAG}',
            f'block out quick on igb0 inet from {{any}} to {{any}} tagged {TAG}',
            f'block out quick on igb2 inet from {{any}} to {{any}} tagged {TAG}',
            f'match in on igb1 inet6 from {{2001:db8::10}} to {{any}} tag {TAG}',
            f'block out quick on igb0 inet6 from {{any}} to {{any}} tagged {TAG}',
            f'block out quick on igb2 inet6 from {{any}} to {{any}} tagged {TAG}',
            'pass in quick on igb1 inet from {192.0.2.10} to {any}',
        ])

    @unittest.skipUnless(os.environ.get('OPNSENSE_CORE'), 'set OPNSENSE_CORE to the documented source checkout')
    def test_reload_and_boot_quarantine_both_sources_before_pass_without_changing_guard(self):
        import clientgate
        for plan in [DUAL, dict(GUARD, managed=MANAGED)]:
            marker = clientgate.marker(PROFILE, 'e' * 32, plan, 'igb1', 'hold')
            reference = self.render([(PROFILE, plan)], native=True)
            for record in [marker, {}, dict(marker, phase='opening')]:
                # A torn/malformed marker or unsealed phase change must keep the block.
                current = self.render([(PROFILE, plan)], native=True, marker=record)
                rules = [line for line in current.splitlines() if not line.startswith('#')]
                prefix = [r for r in rules if not r.startswith('no nat ')][:2 * len(plan['sources'])]
                for addr, line, reverse in zip(plan['sources'], prefix[::2], prefix[1::2]):
                    family = 'inet6' if ':' in addr else 'inet'
                    self.assertTrue(line.startswith(f'block in quick on igb1 {family} from {{{addr}}} to {{any}} '), line)
                    self.assertTrue(reverse.startswith(f'block in quick {family} from {{any}} to {{{addr}}} '), reverse)
                    if record == marker:
                        self.assertIn(clientgate.label(PROFILE, marker['token'], addr, reverse=True), reverse)
                        self.assertIn(clientgate.label(PROFILE, marker['token'], addr), line)
                self.assertEqual([r for r in rules if r not in prefix],
                                 [r for r in reference.splitlines() if not r.startswith('#')])
            releasing = clientgate.marker(PROFILE, 'e' * 32, plan, 'igb1', 'opening')
            self.assertEqual(self.render([(PROFILE, plan)], native=True, marker=releasing), reference)

    def test_corrupt_marker_never_grants_access_or_affects_another_profile(self):
        other = '0' + PROFILE[1:]
        rules = self.render([(PROFILE, DUAL), (other, dict(GUARD, sources=['192.0.2.11']))],
                            marker={'phase': 'opening', 'sources': ['any']})
        blocks = [r for priority, r in rules if priority < 0 and r['type'] == 'block' and r['quick']]
        self.assertEqual([r['from'] for r in blocks[::2]], DUAL['sources'])
        self.assertEqual([r['to'] for r in blocks[1::2]], DUAL['sources'])
        self.assertTrue(all('gateway' not in r and r['direction'] == 'in' for r in blocks))

"""Verify automatic rules without loading a firewall or altering live state."""
from base64 import b64encode
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import unittest
from xml.etree import ElementTree as ET

PHP = shutil.which('php')
HOOK = Path(__file__).with_suffix('.php')
PROFILE = '1c51fc8b-0fba-4631-922c-928951797e9c'
TAG = 'MV_NO_WAN_1C51FC8B0FBA'
GUARD = dict(sources=['192.0.2.10'], lan='lan', uplinks=['wan'])
DUAL = dict(GUARD, sources=['192.0.2.10', '2001:db8::10'], uplinks=['wan', 'opt1'])


@unittest.skipUnless(PHP, 'php CLI required')
class KillSwitchHook(unittest.TestCase):
    def render(self, rows, native=False):
        root = ET.Element('opnsense')
        if rows:
            profiles = ET.SubElement(ET.SubElement(ET.SubElement(root, 'OPNsense'), 'MullvadRotator'), 'profiles')
            for key, guard in rows:
                row = ET.SubElement(profiles, 'profile', uuid=key)
                ET.SubElement(row, 'paused').text = '1'
                if guard is not None:
                    value = guard if isinstance(guard, str) else b64encode(json.dumps(guard).encode()).decode()
                    ET.SubElement(row, 'guard').text = value
        result = subprocess.run([PHP, str(HOOK)] + (['--native'] if native else []),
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

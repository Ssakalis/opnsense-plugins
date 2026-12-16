"""CLI validation tests and optional pinned OPNsense source integration."""
from base64 import b64encode
import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent / 'src/opnsense/scripts/MullvadRotator'
PHP = shutil.which('php')
CORE = os.environ.get('OPNSENSE_CORE')
PROFILE, SERVER, CLIENT, GATEWAY, OTHER = (f'11111111-2222-4333-8444-{n:012d}' for n in range(5))
SCRIPT = r"""
require 'guards.php';
[$inv, $req] = json_decode(stream_get_contents(STDIN), true);
try {
    echo MullvadRotator\authorize($inv, $req);
} catch (MullvadRotator\Refusal $e) {
    echo $e->getMessage();
}
"""


@unittest.skipUnless(PHP, 'php CLI required')
class TestAdapter(unittest.TestCase):
    def setUp(self):
        self.p = dict(id=PROFILE, server=SERVER, peer=CLIENT, gateway4=GATEWAY,
                      outer=4, ipv6='block', instance=7, interface='opt7', wan='wan',
                      uplinks=['wan'], source_interfaces=['lan'])
        fields = dict(pubkey=b64encode(b'a' * 32).decode(), serveraddress='1.1.1.1', serverport=51820)
        self.server = dict(uuid=SERVER, interface='wg7', instance=7, name='Privat', enabled=True,
                           present=True, current=True, disableroutes=True, carp=False, peers=[CLIENT],
                           tunneladdress=['10.64.0.2/32'])
        self.client = dict(uuid=CLIENT, name='Peer', enabled=True, tunneladdress=['0.0.0.0/0'], **fields)
        self.gateway = dict(uuid=GATEWAY, name='WG', family=4, gateway='10.64.0.1',
                            enabled=True, default=False, interface='opt7')
        self.inv = dict(revision='a', supported=True, enabled=True, ha=False, servers=[self.server],
                        clients=[self.client], gateways=[self.gateway],
                        interfaces=[dict(id=x, enabled=True, device=y)
                                    for x, y in [('lan', 'igb1'), ('wan', 'igb0'), ('opt7', 'wg7')]])
        self.req = dict(revision='a', profile=self.p, expected=fields)

    def verify(self, outcome):
        r = subprocess.run([PHP, '-r', SCRIPT], input=json.dumps([self.inv, self.req]),
                           cwd=SCRIPTS, capture_output=True, timeout=5, text=True, check=True)
        self.assertEqual(r.stdout, outcome)
        self.assertFalse(r.stderr)

    def test_wg7_rename_and_recreate(self):
        self.verify(SERVER)
        self.server['name'] = 'Renamed'
        self.verify(SERVER)
        self.server['uuid'] = OTHER
        self.verify('object_missing')

    def test_never_pass_empty_vhid_peer_or_noncanonical_uuid(self):
        for value in ('', '7', 7, None, SERVER + '\n', SERVER.replace('-4', '-3'), CLIENT, OTHER):
            self.p['server'] = value
            self.verify('identity_conflict' if value == CLIENT else
                        'object_missing' if value == OTHER else 'invalid_uuid')

    def test_shared_even_if_disabled(self):
        self.inv['servers'].append(dict(self.server, instance=12, interface='wg12', uuid=OTHER, enabled=False))
        self.verify('peer_shared')

    def test_no_backup_automation_or_disabled(self):
        self.inv['ha'] = True
        self.verify('ha_unsupported')
        self.inv['ha'] = False
        self.server['carp'] = True
        self.verify('carp_unsupported')
        self.server['carp'] = False
        self.server['enabled'] = False
        self.verify('admin_disabled')
        self.server.update(enabled=True, present=False)
        self.verify('wg_device_missing')
        self.server.update(present=True, current=False)
        self.verify('wg_pending_reload')

    def test_identity_conflict_and_compare_and_swap(self):
        self.inv['supported'] = False
        self.verify('unsupported_core')
        self.inv.update(supported=True, revision='b')
        self.verify('revision_conflict')
        self.req['revision'] = 'b'
        self.client['serverport'] = 53
        self.verify('peer_changed')
        self.p['instance'] = 0
        self.verify('instance_changed')

    def test_no_unsafe_routes_or_gateways(self):
        self.server['disableroutes'] = False
        self.verify('disable_routes_required')
        self.server['disableroutes'] = True
        self.gateway['interface'] = 'wan'
        self.verify('gateway_binding_4')
        self.gateway['interface'] = 'opt7'
        self.gateway['default'] = True
        self.verify('gateway_binding_4')
        self.gateway['default'] = False
        self.inv['gateway_groups'] = [self.gateway['name']]
        self.verify('gateway_binding_4')
        self.inv['gateway_groups'] = []
        self.p['ipv6'] = 'tunnel'
        self.verify('allowed_ips_6')
        self.client['tunneladdress'].append('::/0')
        self.verify('tunnel_source_6')

    def test_no_private_peer_or_bad_key(self):
        self.client['pubkey'] = 'bad'
        self.verify('invalid_peer_fields')
        for ip in ('127.0.0.1', '224.0.0.1', 'ff02::1', '10.1.1.1'):
            self.client.update(self.req['expected'], serveraddress=ip)
            self.verify('invalid_peer_fields')

    def test_ipv4_only_forbids_ipv6_client_bindings(self):
        self.p.update(ipv6='ipv4_only', alias6='', gateway6='')
        self.verify(SERVER)
        for field, value in (('alias6', 'CLIENTS6'), ('gateway6', OTHER), ('ipv6', 'off')):
            old = self.p[field]
            self.p[field] = value
            self.verify('invalid_family')
            self.p[field] = old
        self.gateway['default'] = True
        self.verify('gateway_binding_4')

    @unittest.skipUnless(CORE, 'set OPNSENSE_CORE to the documented source checkout')
    def test_core_inventory_validation_three_fields_and_configd_arguments(self):
        result = subprocess.run([PHP, str(HERE / 'test_adapter_native.php')],
                                text=True, capture_output=True, timeout=20)
        self.assertEqual((result.returncode, result.stdout.strip(), result.stderr),
                         (0, 'OK', ''))

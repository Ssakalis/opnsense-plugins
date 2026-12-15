"""Explicit opt-in. Sends a single public HTTPS GET; never exercises a peer."""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src/opnsense/scripts/MullvadRotator'))
import catalog
import selection


@unittest.skipUnless(os.environ.get('MULLVAD_ONLINE') == '1', 'requires MULLVAD_ONLINE=1')
class LiveContract(unittest.TestCase):
    def test_public_relay_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            client = catalog.Catalog(directory)
            data = client.refresh(time.time())
            self.assertEqual(data, client.load(time.time()))
            self.assertEqual(data['rejected'], 0)
            rows = data['relays']
            self.assertGreater(len(rows), 1)
            stats = selection.summary(rows, dict(entry_mode='exclude', exit_mode='exclude',
                                                 entry_countries=[], exit_countries=[]))
            self.assertGreater(stats['pairs'], 0)
            ram = sum(r['stboot'] is True for r in rows)
            ram_stats = selection.summary(rows, dict(multihop=False, ram_only=True,
                                                     entry_mode='exclude', entry_countries=[]))
            self.assertEqual(ram_stats['pairs'], sum(r['active'] and r['stboot'] is True
                                                      and bool(r['ipv4_addr_in']) for r in rows))
            print('WG', len(rows), 'active', sum(r['active'] for r in rows),
                  'countries', len(stats['countries']), 'stboot', ram, 'catalog hash', data['version'])

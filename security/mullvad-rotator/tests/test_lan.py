"""Use the real Filter model against a temporary configuration, never a live firewall."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.environ.get('OPNSENSE_CORE') and shutil.which('php'), 'requires CE core and PHP')
class ManagedLan(unittest.TestCase):
    def test_native_lan_transaction(self):
        for protocol in ('TCP', 'UDP'):
            with self.subTest(protocol=protocol):
                self.native_lan_transaction(protocol)

    def native_lan_transaction(self, protocol):
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(['php', str(Path(__file__).with_suffix('.php')), tmp, protocol],
                                    text=True, capture_output=True, timeout=30)
            self.assertEqual((result.returncode, result.stdout.strip(), result.stderr), (0, 'OK', ''))

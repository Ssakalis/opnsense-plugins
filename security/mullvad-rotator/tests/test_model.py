"""Optional native migration and profile CRUD test in temporary XML."""
import os
import shutil
import subprocess
import unittest
from pathlib import Path


class NativeProfile(unittest.TestCase):
    @unittest.skipUnless(os.environ.get('OPNSENSE_CORE') and shutil.which('php'), 'requires core checkout and PHP')
    def test_native_migrate_twice_save_edit_conflict_remove(self):
        result = subprocess.run(['php', str(Path(__file__).with_name('model.php'))], capture_output=True,
                                timeout=15, text=True)
        self.assertEqual((result.returncode, result.stdout.strip(), result.stderr), (0, 'OK', ''))

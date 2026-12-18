"""Use an unmodified core source tree and PHP CLI. No web server or real credentials."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

PHP = shutil.which('php')
CORE = os.environ.get('OPNSENSE_CORE')
SCRIPT = Path(__file__).with_suffix('.php')


@unittest.skipUnless(PHP and CORE, 'php CLI and OPNSENSE_CORE pointing at the documented checkout required')
class NativeAccessTests(unittest.TestCase):
    def run_fixture(self, scenario):
        with tempfile.TemporaryDirectory() as work:
            result = subprocess.run([PHP, str(SCRIPT), scenario, work], capture_output=True,
                                    text=True, timeout=20)
            self.assertEqual((result.returncode, result.stdout.strip(), result.stderr), (0, 'OK', ''))

    def test_native_acl_roles_job_history_and_export(self):
        self.run_fixture('acl')

    def test_session_csrf_missing_invalid_valid(self):
        self.run_fixture('csrf')

    def test_native_routes_verbs_and_fixed_actions(self):
        self.run_fixture('routes')

    def test_global_readonly_privilege(self):
        self.run_fixture('readonly')

    def test_input_size_uuid_and_request_file(self):
        self.run_fixture('input')

    def test_index_and_widget_report_only_actual_per_action_permissions(self):
        self.run_fixture('permissions')

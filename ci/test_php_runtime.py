"""Run the regression preflight with the actual PHP binary selected on PATH."""
# SPDX-License-Identifier: BSD-2-Clause
from pathlib import Path
import subprocess
import unittest


GATE = Path(__file__).with_name('php_runtime.php')


class Runtime(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.branch = subprocess.check_output(
            ['php', '-r', 'echo PHP_MAJOR_VERSION, ".", PHP_MINOR_VERSION;'], text=True).strip()

    def check_runtime(self, branch, version='5.24.1', *args):
        return subprocess.run(['php', *args, GATE, branch, version], capture_output=True, text=True, timeout=10)

    def test_exact_runtime(self):
        result = self.check_runtime(self.branch)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(self.branch + '.', result.stdout)
        self.assertIn('5.24.1', result.stdout)

    def test_wrong_php_branch_or_phalcon_version(self):
        for branch, version in [('8.5' if self.branch == '8.4' else '8.4', '5.24.1'), (self.branch, '0.0.0')]:
            with self.subTest(branch=branch, version=version):
                self.assertNotEqual(self.check_runtime(branch, version).returncode, 0)

    def test_missing_extensions(self):
        result = self.check_runtime(self.branch, '5.24.1', '-n')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('phalcon', result.stderr.lower())

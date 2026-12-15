"""Offline tests for CE discovery and the read-only compatibility gate."""
# SPDX-License-Identifier: BSD-2-Clause
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import compatibility as gate


def refs(*names):
    return ''.join('a' * 40 + '\trefs/tags/' + name + '\n' for name in names)


class Discovery(unittest.TestCase):
    def test_numeric_order_community_only(self):
        labels = ('26.7.9', '26.7.11', '26.7.3', '27.1.a', '27.1.b', '27.1.r', '27.1.r2',
                  '27.1.1-rc1', '27.4.10', '27.10', '30.7.03', '28.1.2^{}', '28.1.2/foo')
        self.assertEqual(gate.latest_tag(refs(*labels)), '26.7.11')
        self.assertEqual(gate.latest_tag(refs(*labels, '27.1')), '27.1')
        self.assertEqual(gate.latest_tag(refs('26.7', '26.7.1')), '26.7.1')

    def test_empty_and_malformed_discovery_are_errors(self):
        for invalid in ('', 'bad\trefs/tags/26.1', refs('26.4', '26.10', '27.1.r1', '27.1;exit 0')):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                gate.latest_tag(invalid)

    def test_github_actions_output_only_tag_or_empty_on_error(self):
        with patch.object(subprocess, 'run') as command, redirect_stdout(io.StringIO()) as output:
            command.return_value.stdout = refs('26.7.11', '27.1.a')
            self.assertEqual(gate.main(['discover']), 0)
            self.assertEqual(output.getvalue(), '26.7.11\n')
            self.assertEqual(command.call_args.args[0], ['git', 'ls-remote', '--tags', '--refs', gate.REMOTE])
            self.assertTrue(command.call_args.kwargs['check'])
        with patch.object(subprocess, 'run', side_effect=subprocess.TimeoutExpired('git', 60)), \
                redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()):
            self.assertNotEqual(gate.main(['discover']), 0)
            self.assertEqual(output.getvalue(), '')


class Contracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = gate.read(gate.PLUGIN, 'src/opnsense/scripts/MullvadRotator/native.php').decode()

    def test_plugin_dashboard_contract_and_multiple_reviewed_native_hashes(self):
        current = gate.native_contract(self.native)
        self.assertGreaterEqual(len(current), 9)
        self.assertGreaterEqual(len(current['scripts/wireguard/wg-service-control.php']), 2)
        self.assertFalse(set(current).intersection(gate.UI))
        gate.check_routes()

    def test_malformed_contract_never_accepted_partially(self):
        path = 'scripts/wireguard/wg-service-control.php'
        block = 'const CORE_FILES = ['
        for bad in (self.native.replace(path, '../escape'), self.native + self.native,
                    self.native.replace(block, block + " 'bad' => getenv('ALLOW'),"),
                    self.native.replace(block, block + f" '{path}' => '{'0' * 64}',"),
                    self.native.replace(block, 'const OTHER = ['), block + '\n];'):
            with self.assertRaises(ValueError):
                gate.native_contract(bad)

    def test_widget_without_required_endpoint_blocked(self):
        reader = gate.read

        def altered(root, path):
            data = reader(root, path)
            if path.endswith('/Metadata/MullvadRotator.xml'):
                data = data.replace(b'status/dashboard', b'service/rotate')
            return data

        with patch.object(gate, 'read', side_effect=altered), self.assertRaisesRegex(ValueError, 'metadata'):
            gate.check_routes()

    def test_unexpected_core_abi_edition_or_name_blocked(self):
        release = 'CORE_NAME?= opnsense\nCORE_TYPE?= community\nCORE_ABIS?= 26.7\n'
        with tempfile.TemporaryDirectory() as root:
            core = Path(root).resolve()
            path = core / 'Mk/version.mk'
            path.parent.mkdir()
            path.write_text(release)
            self.assertEqual(gate.check_version(core), '26.7')
            for old, new in (('26.7', '27.1'), ('opnsense', 'other'), ('community', 'business')):
                path.write_text(release.replace(old, new))
                with self.assertRaisesRegex(ValueError, 'Unexpected CORE'):
                    gate.check_version(core)

    def test_unknown_hash_missing_or_symlink_never_updates_contract(self):
        with tempfile.TemporaryDirectory() as root:
            core = Path(root).resolve()
            folder = core / 'src/opnsense'
            folder.mkdir(parents=True)
            digest = sha256(b'known').hexdigest()
            for name in ('adapter', 'widget'):
                (folder / name).write_bytes(b'known')
            with patch.object(gate, 'native_contract', return_value={'adapter': (digest,)}), \
                    patch.object(gate, 'UI', {'widget': digest}), patch.object(gate, 'check_version'), \
                    redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()):
                self.assertEqual(gate.main(['check', root]), 0)
                for name in ('adapter', 'widget'):
                    candidate = folder / name
                    candidate.write_bytes(b'changed')
                    self.assertNotEqual(gate.main(['check', root]), 0)
                    self.assertIn('REVIEW ' + name, output.getvalue())
                    candidate.unlink()
                    self.assertNotEqual(gate.main(['check', root]), 0)
                    candidate.symlink_to(folder / ('adapter' if name == 'widget' else 'widget'))
                    self.assertNotEqual(gate.main(['check', root]), 0)
                    candidate.unlink()
                    candidate.write_bytes(b'known')
                    self.assertEqual(gate.main(['check', root]), 0)

    @unittest.skipUnless(os.environ.get('OPNSENSE_CORE'), 'set OPNSENSE_CORE to a local CE checkout')
    def test_core_checkout(self):
        with redirect_stdout(io.StringIO()):
            gate.check(Path(os.environ['OPNSENSE_CORE']))


if __name__ == '__main__':
    unittest.main()

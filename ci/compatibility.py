#!/usr/bin/env python3
"""Discover stable CE tags and check source contracts without running checkout code."""
# SPDX-License-Identifier: BSD-2-Clause
import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import xml.etree.ElementTree as ET


REMOTE = 'https://github.com/opnsense/core.git'
PLUGIN = Path(__file__).resolve().parents[1] / 'security/mullvad-rotator'
RELEASE = re.compile(r'[1-9][0-9]\.(?:1|7)(?:\.(?:0|[1-9][0-9]{0,3}))?')

# Additional CI-only contracts, identical in core 26.7.11 and stable/26.7
# (commits in Compatibility.md). Only native.php owns the WireGuard signatures.
UI = {
    'www/js/widgets/BaseWidget.js': 'f1808ed07d6e9aeb610db8f1dd4ad329296885c2c090873afa2a53a40411bf75',
    'www/js/opnsense_widgets.js': 'f621e43b4b5adcab041c980c55c2cec5c98327f90f7a50c93d5590ca6883c10b',
    'mvc/app/controllers/OPNsense/Core/DashboardController.php':
        'da953c2017675cee8746a8b8d0c05401f45c879402700e3d2e67abd6b1b0a5af',
    'mvc/app/controllers/OPNsense/Core/Api/DashboardController.php':
        '2f1e8d799a1ebb95206a362f1cb238c304efa1a929ddb4d65b6a93d2cc538289',
    'mvc/app/controllers/OPNsense/Base/ApiControllerBase.php':
        'f0c2fef59c702f59472287ca1fd993e549625782f9179e47a0a101d12a6398eb',
    'mvc/app/controllers/OPNsense/Base/ControllerRoot.php':
        '852f9e96eee51a29340fc2e19c4218eb2bb9a212906f69a996541d967884bac9',
    'mvc/app/models/OPNsense/Core/ACL.php':
        '0c3258fd58385722dbe68746ddcc823af7e5f58d74faccf3ff351a7429c1bc85',
    'mvc/app/library/OPNsense/Core/Backend.php':
        '7a63823d49cb63c2ea2090e560e80cefeb78488d07c95e880b38f4cd2d6b8009',
    'mvc/app/library/OPNsense/Core/Type.php':
        '05652e273580230eba3c1994e1acb5eea56abaefa66ec3a42a85e35cd91af595',
}


def latest_tag(refs):
    tags = []
    for line in refs.splitlines():
        match = re.fullmatch(r'[0-9a-f]{40}\trefs/tags/(.+)', line)
        if match and RELEASE.fullmatch(match[1]):
            tags.append(match[1])
    if not tags:
        raise ValueError('No numeric stable Community Edition tag found')
    return max(tags, key=lambda version: tuple(map(int, version.split('.'))))


def discover():
    response = subprocess.run(
        ['git', 'ls-remote', '--tags', '--refs', REMOTE], capture_output=True, text=True,
        check=True, timeout=60, env={**os.environ, 'GIT_TERMINAL_PROMPT': '0'}
    )
    return latest_tag(response.stdout)


def read(root, rel):
    candidate = root / rel
    if not candidate.is_relative_to(root) or candidate.resolve() != candidate or not candidate.is_file():
        raise ValueError(f'Missing or unsafe file: {rel}')
    if candidate.stat().st_size > 4 * 1024**2:
        raise ValueError(f'Unexpected file size: {rel}')
    return candidate.read_bytes()


def native_contract(text):
    """Parse the small literal-only subset used for the CORE_FILES array."""
    blocks = re.findall(r'^const CORE_FILES\s*=\s*\[(.*?)^\];', text, re.M | re.S)
    if len(blocks) != 1:
        raise ValueError('Expected exactly one CORE_FILES declaration in native.php')
    body = re.sub(r'//[^\n]*', '', blocks[0]).strip()
    digest = r"'[0-9a-f]{64}'"
    sequence = rf'\[\s*{digest}(?:\s*,\s*{digest})*\s*,?\s*\]'
    entry = re.compile(rf"'([A-Za-z0-9_+./-]+)'\s*=>\s*({digest}|{sequence})\s*(?:,|$)")
    contract = {}
    while body:
        item = entry.match(body)
        if not item:
            raise ValueError('Unsupported native.php CORE_FILES syntax')
        path, hashes = item.groups()
        if path in contract or path in UI or any(part in ('', '.', '..') for part in path.split('/')):
            raise ValueError('Duplicate or unsafe path in native.php CORE_FILES')
        contract[path] = tuple(re.findall(r'[0-9a-f]{64}', hashes))
        body = body[item.end():].lstrip()
    if len(contract) < 9 or 'scripts/wireguard/wg-service-control.php' not in contract:
        raise ValueError('Incomplete native.php WireGuard contract')
    return contract


def check_version(core):
    source = read(core, 'Mk/version.mk').decode()
    install = read(PLUGIN, '+PRE_INSTALL').decode()
    targets = re.findall(r'opnsense-version -a\)" = ([0-9]+\.[0-9]+) \]', install)
    if len(targets) != 1:
        raise ValueError('Unknown plugin ABI in +PRE_INSTALL')
    for key, target in [('CORE_NAME', 'opnsense'), ('CORE_TYPE', 'community'), ('CORE_ABIS', targets[0])]:
        values = re.findall(rf'^{key}\s*\??=\s*(.*?)$', source, re.M)
        if values != [target]:
            raise ValueError(f'Unexpected {key}, expected {target}. Review the CE target before building.')
    return targets[0]


def check_routes():
    plugin = PLUGIN / 'src/opnsense'
    metadata = ET.fromstring(read(plugin, 'www/js/widgets/Metadata/MullvadRotator.xml'))
    widget = metadata.find('mullvadrotator')
    endpoint = '/api/mullvadrotator/status/dashboard'
    if (metadata.tag != 'metadata' or widget is None or widget.findtext('filename') != 'MullvadRotator.js'
            or [e.text for e in widget.findall('endpoints/endpoint')] != [endpoint]):
        raise ValueError('Dashboard widget metadata or required status endpoint changed')
    acl = ET.fromstring(read(plugin, 'mvc/app/models/OPNsense/MullvadRotator/ACL/ACL.xml'))
    patterns = acl.findall('page-mullvadrotator-read/patterns/pattern')
    if 'api/mullvadrotator/status/*' not in {p.text for p in patterns}:
        raise ValueError('Missing read ACL for widget status')
    for path, markers in {
        'www/js/widgets/MullvadRotator.js': ['extends BaseWidget', '/api/mullvadrotator/', 'status/dashboard'],
        'mvc/app/controllers/OPNsense/MullvadRotator/Api/StatusController.php':
            ['function dashboardAction()', "dispatchRequest('dashboard', [])", 'isPageAccessible('],
        'scripts/MullvadRotator/main.py': ["action == 'dashboard'", 'dashboard.dashboard(self)'],
        'scripts/MullvadRotator/dashboard.py': ['def dashboard('],
    }.items():
        text = read(plugin, path).decode()
        if not all(token in text for token in markers):
            raise ValueError(f'Widget integration changed: {path}')


def check(root):
    core = root.resolve(strict=True)
    print('OPNsense CE ABI', check_version(core))
    signatures = native_contract(read(PLUGIN, 'src/opnsense/scripts/MullvadRotator/native.php').decode())
    check_routes()
    print('OK  Widget metadata, ACL and dashboard route markers')
    changed = []
    for path, accepted in {**signatures, **{k: (v,) for k, v in UI.items()}}.items():
        found = hashlib.sha256(read(core, 'src/opnsense/' + path)).hexdigest()
        if found not in accepted:
            changed.append(path)
            print('REVIEW', path, 'observed sha256', found)
        else:
            print('OK ', path)
    if changed:
        raise ValueError(f'{len(changed)} unknown core file(s). Manual source review required.')
    print(f'{len(signatures)} native and {len(UI)} dashboard/API signatures match. Runtime tests still required.')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('discover', help='Print the latest numeric CE tag')
    commands.add_parser('check', help='Verify an unpacked core tree').add_argument('core', type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == 'discover':
            print(discover())
        else:
            check(args.core)
    except (OSError, ValueError, RuntimeError, ET.ParseError, subprocess.SubprocessError) as exc:
        print('Compatibility check failed:', exc, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())

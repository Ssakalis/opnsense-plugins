"""Authenticate the deployed Pages feed. Native checks run only in a disposable guest."""
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import build_opener, HTTPRedirectHandler, Request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'distribution'))
sys.path.insert(0, str(ROOT / 'security/mullvad-rotator/src/opnsense/scripts/MullvadRotator'))
import companion
import release as r

BASE = 'https://ssakalis.github.io/opnsense-plugins'


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def download(url, path, limit):
    request = Request(url + '/' + path.name, headers={'Cache-Control': 'no-cache'})
    with build_opener(NoRedirect).open(request, timeout=60) as response:
        r.require(response.status == 200, 'Unexpected HTTPS status')
        data = response.read(limit + 1)
    r.require(0 < len(data) <= limit, 'Invalid HTTPS response size')
    with path.open('xb') as output:
        output.write(data)


def signed_snapshot(directory, channel, fingerprint, commit=None):
    """Without an expected commit, discover the actual Pages state before promotion."""
    url = r.endpoint(BASE, channel)
    r.require((commit is None or re.fullmatch(r.REV, commit)) and re.fullmatch(r.HEX, fingerprint),
              'Set both the Pages commit and public key fingerprint for this channel')
    try:
        download(url, directory / r.META, 65536)
    except HTTPError as err:
        if commit is not None or err.code != 404:
            raise
        # A missing manifest beside any remaining feed file is an error.
        # A completely absent feed is still not authority to initialize a channel.
        for name in (r.SIG, r.PUB, 'meta.conf', 'data.pkg', 'packagesite.pkg'):
            try:
                download(url, directory / name, r.MAX_FILE)
            except HTTPError as missing:
                if missing.code != 404:
                    raise
            else:
                raise ValueError('Incomplete deployed feed')
        return None
    public = directory / r.PUB
    download(url, public, 16384)
    r.require(r.sha(r.read(public)) == fingerprint, 'Unexpected signing key')
    download(url, directory / r.SIG, 16384)
    r.public_bytes(public, signature=directory / r.SIG)
    # Authenticate the inventory before following any filenames from the network.
    r.run('openssl', 'dgst', '-sha256', '-verify', public, '-signature', directory / r.SIG, directory / r.META)
    manifest = json.loads(r.read(directory / r.META))
    if commit is None:
        commit = manifest['commit']
    target = r.signed_identity(manifest, channel, commit, history=True)
    files = manifest['files']
    r.require(isinstance(files, dict) and len(files) <= 18 and manifest == dict(target, files=files),
              'Unexpected signed release')
    packages = {r.filename(target, name) for name in r.packages(target)}
    for name in files.keys() - {r.PUB}:
        r.require(name in packages or r.CATALOG.fullmatch(name), 'Unexpected signed filename')
        download(url, directory / name, r.MAX_FILE)
    r.validate(directory, channel, commit, public=public, history=True)
    return manifest


# No package or catalogue files are published here. A record is *not* a
# trust anchor. Activation also needs an independent reviewed manifest hash
# and a complete signed Release matching this inventory.
HISTORY = 'feed-history'
UNCONFIRMED = {'unconfirmed': True}


INDEX = 'inventory.json'


def history_paths():
    platforms = {**r.HISTORY_PLATFORMS, (r.CE, r.ARCH): r.ABI}
    return {f'{ce}/{arch}/{channel}': (ce, abi, channel)
            for (ce, arch), abi in platforms.items() for channel in r.CHANNELS}


def history_index():
    """Only acknowledge absence on the original, pre-inventory platform."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / INDEX
        try:
            download(BASE + '/' + HISTORY, path, 65536)
        except HTTPError as error:
            if error.code == 404 and set(r.HISTORY_PLATFORMS) == {(r.CE, r.ARCH)}:
                return None
            raise
        data = r.read(path)
    entries = json.loads(data)
    paths = history_paths()
    r.require(isinstance(entries, dict) and entries and entries.keys() <= paths.keys()
              and all(isinstance(v, str) and (not v or re.fullmatch(r.HEX, v)) for v in entries.values())
              and data == r.encode(entries), 'Invalid platform inventory')
    for key in paths:
        prefix = key.rsplit('/', 1)[0]
        if prefix != f'{r.CE}/{r.ARCH}' or any(k.startswith(prefix + '/') for k in entries):
            r.require(key in entries, 'Incomplete platform inventory')
    return entries


def archived(directory, channel, *, location=None):
    """Constrain historical metadata even when only copying it through another off."""
    path = directory / r.META
    try:
        location = location or f'{r.CE}/{r.ARCH}/{channel}'
        ce, abi, expected_channel = history_paths()[location]
        r.require(channel == expected_channel, 'Wrong archive channel')
        download(f'{BASE}/{HISTORY}/{location}', path, 65536)
    except HTTPError as error:
        if error.code == 404:
            return None
        raise
    data = r.read(path)
    if data == r.encode(UNCONFIRMED):
        return UNCONFIRMED
    manifest = json.loads(data)
    target = r.signed_identity(manifest, channel, manifest['commit'], history=True, current_platform=False)
    r.require((target['ce'], target['abi']) == (ce, abi), 'Unexpected archived platform')
    files = manifest['files']
    packages = {r.filename(target, name) for name in r.packages(target)}
    r.require(isinstance(files, dict) and len(files) <= 18 and packages | {r.PUB, 'meta.conf'} <= files.keys()
              and {'data.pkg', 'packagesite.pkg'} & files.keys()
              and all((name in packages or name == r.PUB or r.CATALOG.fullmatch(name))
                      and re.fullmatch(r.HEX, digest) for name, digest in files.items())
              and data == r.encode(dict(target, files=files)), 'Invalid Pages history')
    return manifest


def observed(channel, fingerprint):
    """Read both surfaces. A normal active channel may predate the history feature."""
    with tempfile.TemporaryDirectory() as tmp:
        try:
            live = signed_snapshot(Path(tmp), channel, fingerprint)
        except HTTPError as error:
            # signed_snapshot already handles a missing manifest. At this
            # point only a required asset of an observed feed can be absent.
            if error.code == 404:
                raise ValueError('Incomplete deployed feed') from error
            raise
    with tempfile.TemporaryDirectory() as tmp:
        record = archived(Path(tmp), channel)
    r.require(not live or not record or record == live, 'Pages history and active feed disagree')
    return live, record


def recheck(channel, fingerprint, previous):
    """Revalidate both surfaces, including files and absent feeds, immediately before upload."""
    r.require(observed(channel, fingerprint) == previous, 'Deployed feed changed during validation')


def snapshot(directory, channel, commit, fingerprint):
    url = r.endpoint(BASE, channel)
    r.require(re.fullmatch(r.REV, commit), 'Expected the pinned Pages commit')
    manifest = signed_snapshot(directory, channel, fingerprint, commit)
    r.require(manifest['schema'] == 2, 'Expected both packages')
    target = {key: value for key, value in manifest.items() if key != 'files'}
    r.check_package(directory, target)
    r.check_catalog(url, directory / r.PUB, channel, target)
    return url, target


def install(root, directory, url, target):
    key = directory / r.PUB
    feed = r.repository(url, key), key, r.read(key)
    plugin = directory / r.filename(target)
    helper = directory / r.filename(target, r.PQ)
    # Fetch the plugin through native pkg too, without adding it to the system.
    with patch.object(companion, 'NAME', r.PACKAGE):
        archive = companion.fetch(root, *feed)
    r.require(r.read(archive) == r.read(plugin), 'Native plugin download mismatch')
    native = companion.pkg

    def query(*args, **kwargs):
        if args[0] == 'query' and args[-1] == r.PACKAGE:
            return native('query', '-F', plugin, args[1])
        if args[0] == 'add':
            r.require(args[:2] == ('add', '-I') and len(args) == 3 and r.read(args[2]) == r.read(helper),
                      'Native companion download mismatch')
        return native(*args, **kwargs)

    with patch.object(companion, 'repository', return_value=feed), patch.object(companion, 'pkg', query):
        store = companion.Store(root / 'config', root / 'runtime')
        companion.install(store)
        companion.recheck(store)
        r.require(companion.status(store, execution=True) == 'verified', 'Companion verification failed')


def main():
    r.require_platform()
    r.require(len(sys.argv) == 5 and sys.argv[1] == '--disposable-guest' and os.geteuid() == 0
              and not Path('/usr/local/sbin/opnsense-version').exists() and not Path('/conf/config.xml').exists()
              and r.run('/sbin/sysctl', '-n', 'kern.vm_guest') != 'none', 'Expected a disposable CI guest')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
        root = Path(tmp)
        directory = root / 'feed'
        directory.mkdir()
        url, target = snapshot(directory, *sys.argv[2:])
        install(root, directory, url, target)
        print('Verified HTTPS feed, both native downloads and companion installation',
              url, target['version'], target['commit'])


if __name__ == '__main__':
    main()

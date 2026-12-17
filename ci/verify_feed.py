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
        # Only explicit HTTPS 404s count as a new or intentionally disabled feed.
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
    target = r.identity(channel, manifest['version'], commit, manifest['tree'], companion=manifest['schema'] == 2)
    files = manifest['files']
    r.require(isinstance(files, dict) and len(files) <= 18 and manifest == dict(target, files=files),
              'Unexpected signed release')
    packages = {r.filename(target, name) for name in r.packages(target)}
    for name in files.keys() - {r.PUB}:
        r.require(name in packages or r.CATALOG.fullmatch(name), 'Unexpected signed filename')
        download(url, directory / name, r.MAX_FILE)
    r.validate(directory, channel, commit, public=public)
    return manifest


def recheck(channel, previous):
    """Match the final bytes to the authenticated manifest immediately before upload."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / r.META
        try:
            download(r.endpoint(BASE, channel), path, 65536)
        except HTTPError as error:
            if previous is None and error.code == 404:
                return
            raise
        r.require(previous is not None and r.read(path) == r.encode(previous),
                  'Deployed feed changed during validation')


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

"""Opt-in install of one matching helper from an already trusted pkg feed."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import tempfile

import quantum
from storage import require

PKG = '/usr/local/sbin/pkg'
REPO = 'SsakalisPlugins'
CONFIG = Path('/usr/local/etc/pkg/repos') / (REPO + '.conf')
KEYS = Path('/usr/local/etc/pkg/keys')
PARENT = 'os-mullvad-rotator'
NAME = 'mullvad-rotator-pq'
NOTICES = Path('/usr/local/share/doc') / NAME / 'NOTICES.txt'
ABI = 'FreeBSD:15:amd64'


def trusted(path, limit):
    attrs = path.lstat()
    require(stat.S_ISREG(attrs.st_mode) and attrs.st_uid == 0 and not attrs.st_mode & 0o022
            and 0 < attrs.st_size <= limit and path.resolve(strict=True) == path, 'quantum_repo')
    return path.read_bytes()


def repository():
    """Accept only the canonical configuration written by release.py enable."""
    raw = trusted(CONFIG, 4096)
    body = json.loads(raw.split(b': ', 1)[1].replace(b'\n  url: ', b'\n  "url": ', 1))
    url, key = body['url'], Path(body['pubkey'])
    require(key.parent == KEYS and re.fullmatch(REPO + r'-[0-9a-f]{64}\.pem', key.name)
            and re.fullmatch(r'https://[a-z0-9.-]+(?::\d{1,5})?(?:/[A-Za-z0-9][A-Za-z0-9_.-]*)*'
                             r'/26\.7/amd64/(development|stable)', url, re.ASCII), 'quantum_repo')
    expected = dict(url=url, enabled=True, mirror_type='none', signature_type='pubkey',
                    pubkey=str(key), priority=0)
    encoded = json.dumps(expected, sort_keys=True, indent=2).replace('\n  "url": ', '\n  url: ', 1)
    require(raw == (REPO + ': ' + encoded + '\n').encode(), 'quantum_repo')
    pem = trusted(key, 16384)
    require(key.name == REPO + '-' + hashlib.sha256(pem).hexdigest() + '.pem', 'quantum_repo')
    return raw, key, pem


def installable():
    if (platform.system() != 'FreeBSD' or platform.machine() != 'amd64'
            or os.path.lexists(quantum.HELPER) or os.path.lexists(NOTICES)):
        return False
    try:
        repository()
        return True
    except (OSError, ValueError, TypeError, LookupError, RecursionError):
        return False


def pkg(*args, timeout=10):
    return subprocess.check_output(
        [PKG, *args], stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env={'PATH': '/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin', 'LC_ALL': 'C'},
        text=True, timeout=timeout).strip()


def identity(archive=None, *, installed=PARENT):
    """Match the native version, ABI, plugin source commit and tree."""
    def query(fmt):
        return pkg('query', '-F', archive, fmt) if archive else pkg('query', fmt, installed)

    name, origin = (NAME, 'security/') if archive or installed == NAME else (PARENT, 'opnsense/')
    annotations = dict(row.split('=', 1) for row in query('%At=%Av').splitlines())
    version, commit, tree = (annotations['product_' + field] for field in ('version', 'hash', 'tree'))
    require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:\.a[0-9]+)?', version)
            and all(re.fullmatch(r'[0-9a-f]{40}', value) for value in (commit, tree))
            and annotations.get('product_abi') == '26.7' and annotations.get('product_arch') == 'amd64'
            and annotations.get('product_id') == name
            and query('%n|%v|%q|%o') == '|'.join((name, version, ABI, origin + name)), 'quantum_repo')
    if archive:
        require(query('%#d') == '0' and sorted(query('%Fp').splitlines()) ==
                sorted([str(quantum.HELPER), str(NOTICES)]), 'quantum_repo')
    return version, commit, tree


def fetch(root, config, configured_key, pem):
    # A fresh isolated database and only one pinned repository. Never update
    # the system's catalogs or allow another configured repo to supply files.
    repos, files = root / 'repos', root / 'files'
    for folder in (repos, files, root / 'db', root / 'cache'):
        folder.mkdir(mode=0o700)
    cfg, key = root / 'pkg.conf', root / 'key.pem'
    cfg.write_bytes(b'\n')
    key.write_bytes(pem)
    (repos / CONFIG.name).write_bytes(config.replace(os.fsencode(configured_key), os.fsencode(key)))
    opts = ('-C', cfg, '-R', repos, '-o', 'PKG_DBDIR=' + str(root / 'db'),
            '-o', 'PKG_CACHEDIR=' + str(root / 'cache'))
    pkg(*opts, 'update', '-f', '-r', REPO, timeout=60)
    pkg(*opts, 'fetch', '-U', '-y', '-o', files, '-r', REPO, NAME, timeout=120)
    archives = [file for file in files.rglob('*') if file.is_symlink() or not file.is_dir()]
    require(len(archives) == 1 and not archives[0].is_symlink() and archives[0].is_file()
            and 0 < archives[0].stat().st_size <= 16 * 1024 * 1024, 'quantum_repo')
    return archives[0]


def install():
    require(not os.path.lexists(quantum.HELPER) and not os.path.lexists(NOTICES), 'quantum_conflict')
    require(installable(), 'quantum_repo')
    error = 'quantum_repo'
    try:
        with tempfile.TemporaryDirectory(prefix='mvr-helper-', dir='/tmp') as tmp:
            expected, feed = identity(), repository()
            archive = fetch(Path(tmp), *feed)
            require(identity(archive) == expected == identity() and repository() == feed, 'quantum_repo')
            require(not os.path.lexists(quantum.HELPER) and not os.path.lexists(NOTICES), 'quantum_conflict')
            error = 'quantum_install'
            # No dependency resolution, upgrades, force, or package scripts.
            pkg('add', '-I', archive, timeout=120)
            pkg('check', '-s', NAME, timeout=30)
            require(identity(installed=NAME) == expected and quantum.available(), 'quantum_install')
    except (OSError, ValueError, TypeError, LookupError, RecursionError, subprocess.SubprocessError) as exc:
        if isinstance(exc, ValueError) and str(exc) == 'quantum_conflict':
            raise
        raise ValueError(error) from None

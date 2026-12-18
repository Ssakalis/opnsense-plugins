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
from storage import Store, require

PKG = '/usr/local/sbin/pkg'
REPO = 'SsakalisPlugins'
CONFIG = Path('/usr/local/etc/pkg/repos') / (REPO + '.conf')
KEYS = Path('/usr/local/etc/pkg/keys')
PARENT = 'os-mullvad-rotator'
NAME = 'mullvad-rotator-pq'
NOTICES = Path('/usr/local/share/doc') / NAME / 'NOTICES.txt'
ABI = 'FreeBSD:15:amd64'
DURABLE = Path('/conf/mullvadrotator')
CHECK = 'helper-check'
ERRORS = (OSError, ValueError, TypeError, LookupError, RecursionError, subprocess.SubprocessError)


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


def installable(store=None):
    if (platform.system() != 'FreeBSD' or platform.machine() != 'amd64'
            or os.path.lexists(quantum.HELPER) or os.path.lexists(NOTICES)):
        return False
    try:
        receipt = _receipt(store)
        if receipt and (not _retry_install(receipt) or _registered()):
            return False
        repository()
        return True
    except ERRORS:
        return False


def pkg(*args, timeout=10):
    return subprocess.check_output(
        [PKG, *args], stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env={'PATH': '/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin', 'LC_ALL': 'C'},
        text=True, timeout=timeout).strip()


def identity(archive=None, *, installed=PARENT, payload=False):
    """Match the native version, ABI, plugin source commit and tree."""
    def query(fmt):
        return pkg('query', '-F', archive, fmt) if archive else pkg('query', fmt, installed)

    name, origin = (NAME, 'security/') if archive or installed == NAME else (PARENT, 'opnsense/')
    # One local metadata query per package, including on status requests.
    rows = [line.split('|', 4) for line in query('%n|%v|%q|%o|%At=%Av').splitlines()]
    annotations = dict(row[4].split('=', 1) for row in rows)
    require(len(annotations) == len(rows), 'quantum_repo')
    version, commit, tree = (annotations['product_' + field] for field in ('version', 'hash', 'tree'))
    require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:\.a[0-9]+)?', version)
            and all(re.fullmatch(r'[0-9a-f]{40}', value) for value in (commit, tree))
            and annotations.get('product_abi') == '26.7' and annotations.get('product_arch') == 'amd64'
            and annotations.get('product_id') == name
            and all(row[:4] == [name, version, ABI, origin + name] for row in rows), 'quantum_repo')
    if archive or payload:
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


def _receipt(store):
    path = store.path(CHECK, False) if store else DURABLE / (CHECK + '.json')
    try:
        # lstat also catches a dangling symlink. A missing file differs from an
        # empty, truncated or malformed verification result.
        path.lstat()
    except FileNotFoundError:
        return None
    data = json.loads(trusted(path, 4096))
    require(isinstance(data, dict) and data.get('state') in ('checking', 'failed', 'verified'), 'quantum_verify')
    if data['state'] == 'verified':
        require(set(data) == {'state', 'pair', 'stamps', 'sha256'}
                and isinstance(data['sha256'], list) and len(data['sha256']) == 2
                and all(re.fullmatch('[a-f0-9]{64}', digest) for digest in data['sha256']), 'quantum_verify')
    else:
        require(set(data) <= {'state', 'operation'} and data.get('operation') in (None, 'install', 'verify'),
                'quantum_verify')
    return data


def _retry_install(receipt):
    # Older markers don't record the operation. Treat those as ambiguous.
    # Only a separate, authorized install may retry a known failed add.
    return receipt.get('operation') == 'install' and receipt['state'] in ('checking', 'failed')


def _stamp(path):
    attrs = path.lstat()
    require(stat.S_ISREG(attrs.st_mode) and attrs.st_uid == 0 and not attrs.st_mode & 0o022
            and attrs.st_nlink == 1 and 0 < attrs.st_size <= 16 * 1024 * 1024 and path.resolve(strict=True) == path
            and (path != quantum.HELPER or os.access(path, os.X_OK)), 'quantum_verify')
    return [attrs.st_dev, attrs.st_ino, attrs.st_size, attrs.st_mtime_ns, attrs.st_ctime_ns]


def _snapshot():
    return [_stamp(quantum.HELPER), _stamp(NOTICES)]


def _owner(path):
    try:
        return pkg('which', '-qo', str(path))
    except subprocess.CalledProcessError as exc:
        # pkg which returns 1 for an unregistered file. Also require an
        # independent, successful installed-package query for manual use.
        if exc.returncode != 1:
            raise
        return ''


def _registered():
    value = pkg('query', '-e', '%n == ' + NAME, '%n')
    require(value in ('', NAME), 'quantum_verify')
    return value == NAME


def _protocol():
    # Invoke only after checking file ownership and package trust.
    return subprocess.check_output([str(quantum.HELPER), 'version'], env={}, timeout=2,
                                   stderr=subprocess.DEVNULL) == b'mvr-pq-2\n'


def status(store=None, *, execution=False):
    """Read-only. Never fetch, check the package payload, repair or persist on GET."""
    if platform.system() != 'FreeBSD' or platform.machine() != 'amd64':
        return 'missing'
    try:
        receipt = _receipt(store)
    except ERRORS:
        return 'failed'
    try:
        binary, notices = os.path.lexists(quantum.HELPER), os.path.lexists(NOTICES)
        registered = _registered()
        if receipt:
            if not (registered or binary or notices) and _retry_install(receipt):
                return 'interrupted'
            if not (registered and binary and notices):
                return 'incomplete'
            if receipt['state'] != 'verified':
                return receipt['state']
        if not binary:
            if notices:
                return 'incomplete'
            return 'incompatible' if registered else 'missing'
        stamp = _stamp(quantum.HELPER)
        owner = _owner(quantum.HELPER)
        if not owner and not receipt and not notices and not registered:
            return 'manual' if _protocol() and stamp == _stamp(quantum.HELPER) else 'incompatible'
        if not registered or not notices:
            return 'incomplete'
        if owner != 'security/' + NAME or _owner(NOTICES) != owner or identity() != (pair := identity(installed=NAME)):
            return 'incompatible'
        stamps = _snapshot()
        if (not receipt or receipt['pair'] != list(pair) or receipt['stamps'] != stamps
                or not _registered_files(receipt['sha256'])):
            return 'unverified'
        if execution:
            # Hash the actual executable before a new negotiation, not at
            # every dashboard poll. Refuse replacement during inspection.
            require(_digests() == receipt['sha256']
                    and stamps == _snapshot() and receipt == _receipt(store), 'quantum_verify')
        return 'verified'
    except ERRORS:
        return 'incompatible'


def _digests():
    return [hashlib.sha256(path.read_bytes()).hexdigest() for path in (quantum.HELPER, NOTICES)]


def _registered_files(digests):
    # pkg records SHA-256 as "1$<hex>" in the reviewed FreeBSD 15 format.
    files = pkg('query', '%Fp|%Fs', NAME).splitlines()
    expected = [f'{path}|1${digest}' for path, digest in zip((quantum.HELPER, NOTICES), digests)]
    return sorted(files) == sorted(expected)


def _verify(store, expected):
    def matching_package():
        require(_registered() and _owner(quantum.HELPER) == _owner(NOTICES) == 'security/' + NAME
                and identity() == expected == identity(installed=NAME, payload=True), 'quantum_verify')

    matching_package()
    stamps = _snapshot()
    pkg('check', '-s', NAME, timeout=30)
    sums = _digests()
    # An external pkg transaction need not take our helper lock. Re-check
    # ownership and the exact installed pair before even invoking version.
    matching_package()
    require(_registered_files(sums) and stamps == _snapshot() and _protocol(), 'quantum_verify')
    matching_package()
    require(_registered_files(sums) and stamps == _snapshot(), 'quantum_verify')
    store.write(CHECK, dict(state='verified', pair=expected, stamps=stamps, sha256=sums))


def _attempt(store, *, archive=None, expected=None):
    """The worker holds the helper lock. A lost process leaves a durable veto."""
    error = 'quantum_install' if archive else 'quantum_verify'
    operation = 'install' if archive else 'verify'
    try:
        store.write(CHECK, {'state': 'checking', 'operation': operation})
        try:
            if archive:
                # No dependency resolution, upgrades, force, or package scripts.
                require(identity() == expected and not _registered()
                        and not os.path.lexists(quantum.HELPER) and not os.path.lexists(NOTICES),
                        'quantum_conflict')
                pkg('add', '-I', archive, timeout=120)
                # A subsequent integrity failure must not look like a failed
                # add, even after the operator removes the package manually.
                operation = 'verify'
                store.write(CHECK, {'state': 'checking', 'operation': operation})
            _verify(store, expected if archive else identity())
        except Exception:
            store.write(CHECK, {'state': 'failed', 'operation': operation})
            raise
    except ERRORS:
        raise ValueError(error) from None


def recheck(store):
    """An explicit local verification. Never install, fetch or delete a file."""
    require(platform.system() == 'FreeBSD' and platform.machine() == 'amd64', 'quantum_verify')
    try:
        # A package check must not change the status of an unowned laboratory
        # executable, or leave a permanent marker when there is no package.
        require(_registered(), 'quantum_verify')
    except ERRORS:
        raise ValueError('quantum_verify') from None
    _attempt(store)


def install(store):
    require(not os.path.lexists(quantum.HELPER) and not os.path.lexists(NOTICES), 'quantum_conflict')
    require(installable(store), 'quantum_repo')
    try:
        require(not _registered(), 'quantum_conflict')
        with tempfile.TemporaryDirectory(prefix='mvr-helper-', dir='/tmp') as tmp:
            expected, feed = identity(), repository()
            archive = fetch(Path(tmp), *feed)
            require(identity(archive) == expected == identity() and repository() == feed, 'quantum_repo')
            require(not os.path.lexists(quantum.HELPER) and not os.path.lexists(NOTICES)
                    and not _registered(), 'quantum_conflict')
            _attempt(store, archive=archive, expected=expected)
    except ERRORS as exc:
        if isinstance(exc, ValueError) and str(exc) in ('quantum_conflict', 'quantum_install'):
            raise
        raise ValueError('quantum_repo') from None

"""Disposable GitHub FreeBSD guest only. Check the package pair and a signed local test feed."""
import base64
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'distribution'))
sys.path.insert(0, str(ROOT / 'security/mullvad-rotator/src/opnsense/scripts/MullvadRotator'))
sys.path.insert(0, str(ROOT / 'ci'))
import companion
import hosted_sign
import release


def install_pair(base, stage, target):
    """Install both signed-feed archives in a minimal root, without appliance hooks."""
    root = base / 'pair-root'
    root.mkdir()
    # pkg -r resolves shared libraries inside its target, not in the guest.
    # Supply only the base libraries allowed by the independent archive check.
    archive = stage / release.filename(target, release.PQ)
    libraries = release.run(release.PKG, 'query', '-F', archive, '%B').splitlines()
    release.require(set(libraries) <= {'libc.so.7', 'libthr.so.3'}, 'Unexpected pair library')
    (root / 'lib').mkdir()
    for name in libraries:
        source = Path('/lib') / name
        if not source.is_file():
            source = Path('/usr/lib') / name
        shutil.copyfile(source, root / 'lib' / name)
        print('Provided FreeBSD base library for the package pair:', name)
    pkg = (release.PKG, '-r', root, '-o', 'PKG_ENABLE_PLUGINS=false', '-o', 'RUN_SCRIPTS=false')
    names = release.packages(target)
    release.run(*pkg, 'add', '-I', *(stage / release.filename(target, name) for name in names))
    rows = release.run(*pkg, 'query', '-a', '%n|%v|%q|%o').splitlines()
    release.require(sorted(rows) == sorted(release.info_line(target, name) for name in names),
                    'Installed package pair mismatch')
    scripts = Path('opnsense/scripts/MullvadRotator/main.py')
    release.require((root / 'usr/local' / scripts).read_bytes() == (ROOT / release.SOURCE / 'src' / scripts).read_bytes(),
                    'Installed plugin script mismatch')
    helper = root / companion.quantum.HELPER.relative_to('/')
    release.require(release.sha(helper.read_bytes()) == (ROOT / 'SHA256').read_text().strip(),
                    'Installed pair helper digest mismatch')
    print('Verified both package registrations and payloads in an isolated root without hooks')


def main():
    if (sys.argv[1:] != ['--disposable-guest'] or os.geteuid() != 0 or platform.system() != 'FreeBSD'
            or Path('/usr/local/sbin/opnsense-version').exists() or Path('/conf/config.xml').exists()
            or subprocess.check_output(['/sbin/sysctl', '-n', 'kern.vm_guest']).strip() == b'none'):
        sys.exit('Requires a disposable FreeBSD CI guest without OPNsense')
    os.umask(0o077)
    channel = Path('source.channel').read_text().strip()
    version = Path('source.version').read_text().strip()
    commit, tree = (Path('source.' + suffix).read_text().strip() for suffix in ('commit', 'tree'))
    target = release.identity(channel, version, commit, tree, companion=True)
    out = Path('out')
    with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
        base = Path(tmp)
        source = base / 'unsigned'
        source.mkdir()
        for name in release.packages(target):
            shutil.copyfile(out / release.filename(target, name), source / release.filename(target, name))
        manifest = release.encode(dict(target, files=release.inventory(source)))
        (source / release.META).write_bytes(manifest)
        key, public = base / 'private.pem', base / 'public.pem'
        subprocess.run(['openssl', 'genrsa', '-out', key, '3072'], check=True)
        subprocess.run(['openssl', 'rsa', '-in', key, '-pubout', '-out', public], check=True)
        hosted_sign.sign(base, channel, commit, release.sha(manifest), release.sha(public.read_bytes()),
                         base64.b64encode(key.read_bytes()))
        stage = base / 'signed'
        install_pair(base, stage, target)
        feed = release.repository(stage.as_uri(), public), public, public.read_bytes()
        plugin = stage / release.filename(target)
        native = companion.pkg
        adds = []

        def query(*args, **kwargs):
            # The guest system database remains separate from the pair installation.
            if args[0] == 'query' and args[-1] == release.PACKAGE:
                return native('query', '-F', plugin, args[1])
            if args[0] == 'add':
                adds.append(args[1])
                if len(adds) == 1:
                    # Lose the first add before it can register any files.
                    raise subprocess.CalledProcessError(1, args)
            return native(*args, **kwargs)

        with patch.object(companion, 'repository', return_value=feed), patch.object(companion, 'pkg', query):
            store = companion.Store(base / 'config', base / 'runtime')
            try:
                companion.install(store)
            except ValueError as exc:
                release.require(str(exc) == 'quantum_install', 'Unexpected installation error')
            store = companion.Store(base / 'config', base / 'restart')
            release.require(companion.status(store) == 'interrupted', 'Missing interrupted installation marker')
            try:
                companion.recheck(store)
            except ValueError as exc:
                release.require(str(exc) == 'quantum_verify', 'Unexpected verification error')
            else:
                raise ValueError('Verified a missing package')
            release.require(adds == ['-I'], 'Recheck tried to add the package')
            companion.install(store)
            companion.recheck(store)
            release.require(adds == ['-I', '-I'], 'Unexpected number of installation attempts')
            release.require(companion.status(store, execution=True) == 'verified', 'Companion verification failed')
        helper = companion.quantum.HELPER
        release.require(release.sha(helper.read_bytes()) == Path('SHA256').read_text().strip(),
                        'Installed helper digest mismatch')
        print('Verified signed local feed and native companion installation')

    # Export only the pair tested above. The disposable key and catalogue stayed in /tmp.
    (out / 'SHA256').unlink()
    os.umask(0o022)
    (out / release.META).write_bytes(manifest)
    digest = release.sha(manifest)
    release.validate(out, channel, commit, digest=digest)
    Path('manifest.sha256').write_text(digest + '\n')


if __name__ == '__main__':
    main()

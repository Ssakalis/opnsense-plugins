"""Disposable GitHub FreeBSD guest only. Sign a local test feed, install only its helper."""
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
import companion
import release


def main():
    if (sys.argv[1:] != ['--disposable-guest'] or os.geteuid() != 0 or platform.system() != 'FreeBSD'
            or Path('/usr/local/sbin/opnsense-version').exists() or Path('/conf/config.xml').exists()
            or subprocess.check_output(['/sbin/sysctl', '-n', 'kern.vm_guest']).strip() == b'none'):
        sys.exit('Requires a disposable FreeBSD CI guest without OPNsense')
    os.umask(0o077)
    version = Path('source.version').read_text().strip()
    commit, tree = (Path('source.' + suffix).read_text().strip() for suffix in ('commit', 'tree'))
    target = release.identity('stable', version, commit, tree, companion=True)
    with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
        base = Path(tmp)
        stage = base / 'feed'
        stage.mkdir()
        for name in release.packages(target):
            shutil.copyfile(Path('out') / release.filename(target, name), stage / release.filename(target, name))
        release.check_package(stage, target)
        key, public = base / 'private.pem', base / 'public.pem'
        subprocess.run(['openssl', 'genrsa', '-out', key, '3072'], check=True)
        subprocess.run(['openssl', 'rsa', '-in', key, '-pubout', '-out', public], check=True)
        subprocess.run([release.PKG, 'repo', stage, key], check=True)
        release.check_catalog(stage.as_uri(), public, 'stable', target)
        feed = release.repository(stage.as_uri(), public), public, public.read_bytes()
        plugin = stage / release.filename(target)
        native = companion.pkg

        def query(*args, **kwargs):
            # Inspect the parent archive instead of installing its OPNsense dependencies or hooks.
            if args[0] == 'query' and args[-1] == release.PACKAGE:
                return native('query', '-F', plugin, args[1])
            return native(*args, **kwargs)

        with patch.object(companion, 'repository', return_value=feed), patch.object(companion, 'pkg', query):
            companion.install()
        helper = companion.quantum.HELPER
        release.require(release.sha(helper.read_bytes()) == Path('SHA256').read_text().strip(),
                        'Installed helper digest mismatch')
        print('Verified signed local feed and native companion installation')


if __name__ == '__main__':
    main()

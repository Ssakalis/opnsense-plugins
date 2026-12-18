"""Prepare and verify the FreeBSD guest's unsigned build on the Actions runner."""
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'distribution'))
import release


def source(channel, sha):
    """Derive both runner identities from the committed Makefile and timestamp."""
    commit, tree, stamp = release.run('git', 'log', '-1', '--format=%H %T %ct').split()
    release.require(commit == sha, 'Unexpected source commit')
    makefile = release.run('git', 'show', commit + ':' + release.SOURCE + '/Makefile')
    match = re.search(r'^PLUGIN_VERSION=\s*([0-9.]+)\s*$', makefile, re.M)
    release.require(match, 'Missing plugin version')
    version = match[1] + ('.a' + stamp if channel == 'development' else '')
    return release.identity(channel, version, commit, tree, companion=True)


def expected(channel, sha):
    release.require(release.run('git', '-C', '_framework', 'rev-parse', 'HEAD') == release.FRAMEWORK,
                    'Unexpected plugins framework')
    return source(channel, sha)


def verify(directory, target, digest):
    actual = release.validate(directory, target['channel'], target['commit'], digest=digest)
    release.require(actual == target, 'Unexpected guest build identity')


if __name__ == '__main__':
    action, channel = sys.argv[1:]
    target = expected(channel, os.environ['GITHUB_SHA'])
    if action == 'prepare':
        for field in ('channel', 'commit', 'tree', 'version'):
            Path('source.' + field).write_text(target[field] + '\n')
    elif action == 'verify':
        digest = release.read(Path('manifest.sha256'), 65).decode('ascii').strip()
        verify(Path('out'), target, digest)
        print('digest=' + digest)
        print('version=' + target['version'])
    else:
        sys.exit('Expected prepare or verify')

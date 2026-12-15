"""One-purpose SSH transport for native OPNsense jobs. No agent forwarding.

Install this file independently on remote hosts. The forced SSH command binds
each key to one role and channel. Only the disposable builder runs checkout code.
"""
# SPDX-License-Identifier: BSD-2-Clause
import argparse
import hashlib
import io
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile

ROLES = ('build', 'sign', 'promote')
CHANNELS = ('development', 'stable')
LIMIT = 64 * 1024 * 1024
NAME = re.compile('[a-z0-9][a-z0-9._-]{0,100}')
PINNED = Path('/opt/opnsense-plugins/distribution/release.py')


def check(condition):
    if not condition:
        raise ValueError('Unexpected transfer data or host setup')


def request(line, role, channel):
    parts = line.split(' ')
    check(role in ROLES and channel in CHANNELS and parts[:2] == [role, channel])
    check(len(parts) == (4 if role == 'sign' else 3))
    check(re.fullmatch('[a-f0-9]{40}', parts[2]))
    if role == 'sign':
        check(re.fullmatch('[a-f0-9]{64}', parts[3]))
    return parts[2:]


def pack(directory):
    stream = io.BytesIO()
    files = sorted(directory.iterdir())
    check(1 <= len(files) <= 20)
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as tar:
        for path in files:
            meta = path.lstat()
            check(NAME.fullmatch(path.name) and stat.S_ISREG(meta.st_mode))
            check(0 < meta.st_size <= 16 * 1024 * 1024 and stream.tell() + meta.st_size < LIMIT)
            entry = tarfile.TarInfo(path.name)
            entry.size = meta.st_size
            with path.open('rb') as handle:
                tar.addfile(entry, handle)
    check(stream.tell() <= LIMIT)
    return stream.getvalue()


def unpack(data, directory):
    check(0 < len(data) <= LIMIT)
    directory.mkdir(mode=0o700)
    # Flat, bounded, uncompressed files only. Discard modes, paths and owners.
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as tar:
        for i, member in enumerate(tar):
            check(i < 20 and NAME.fullmatch(member.name) and member.type == tarfile.REGTYPE)
            check(0 < member.size <= 16 * 1024 * 1024 and not member.sparse)
            with (directory / member.name).open('xb') as f:
                f.write(tar.extractfile(member).read())
    manifest = directory / 'release.json'
    check(manifest.is_file())
    return hashlib.sha256(manifest.read_bytes()).hexdigest()


def run(argv, **kwargs):
    # stdout is reserved for the artifact. Never echo a remote error to Actions.
    return subprocess.run(argv, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=1200, **kwargs).stdout


def checkout(data, commit, work):
    bundle = work / 'source.bundle'
    bundle.write_bytes(data)
    repo = work / 'source'
    run(['git', 'clone', '--no-checkout', str(bundle), str(repo)])
    run(['git', '-C', str(repo), 'checkout', '--detach', commit])
    check(run(['git', '-C', str(repo), 'rev-parse', 'HEAD']).decode().strip() == commit)
    return repo / 'distribution/release.py'


def serve(role, channel):
    revision, *digest = request(os.environ.get('SSH_ORIGINAL_COMMAND', ''), role, channel)
    data = sys.stdin.buffer.read(LIMIT + 1)
    check(0 < len(data) <= LIMIT)
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        target, source = work / 'output', work / 'input'
        script, args = PINNED, []
        if role == 'build':
            check(not os.environ.get('REPO_SIGNING_KEY'))
            script = checkout(data, revision, work)
        else:
            actual = unpack(data, source)
            args.extend(['--input', source, '--commit', revision])
            if role == 'sign':
                check(actual == digest[0])
                args.extend(['--digest', actual])
            else:
                check(not os.environ.get('REPO_SIGNING_KEY'))
                args.extend(['--root', Path(os.environ['OPNSENSE_ORIGIN'])])
        if role != 'promote':
            args.extend(['--output', target])
        run([sys.executable, '-I', '-B', script, role, '--channel', channel, *args])
        sys.stdout.buffer.write(pack(target) if role != 'promote' else b'promoted\n')


def client(role, channel, commit, digest, source, output):
    line = ' '.join([role, channel, commit] + ([digest] if digest else []))
    request(line, role, channel)
    dest = os.environ['NATIVE_HOST']
    check(re.fullmatch('[a-z_][a-z0-9_-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*', dest))
    with tempfile.TemporaryDirectory() as temp:
        secret = Path(temp) / 'id'
        hosts = Path(temp) / 'known_hosts'
        secret.write_text(os.environ.pop('NATIVE_SSH_KEY').strip() + '\n')
        hosts.write_text(os.environ.pop('NATIVE_KNOWN_HOSTS').strip() + '\n')
        secret.chmod(0o600)
        if role == 'build':
            check(run(['git', 'rev-parse', 'HEAD']).decode().strip() == commit)
            data = run(['git', 'bundle', 'create', '-', 'HEAD'])
        else:
            data = pack(source)
        check(0 < len(data) <= LIMIT)
        reply = run(['ssh', '-F', '/dev/null', '-T', '-i', secret, '-oBatchMode=yes',
                     '-oIdentitiesOnly=yes', '-oStrictHostKeyChecking=yes',
                     '-oUserKnownHostsFile=' + str(hosts), '-oGlobalKnownHostsFile=/dev/null',
                     '-oConnectTimeout=20', '-oClearAllForwardings=yes',
                     '-oForwardAgent=no', dest, line], input=data)
        if role == 'promote':
            check(reply == b'promoted\n')
        else:
            result = unpack(reply, output)
            print('Manifest SHA-256', result)
            if 'GITHUB_OUTPUT' in os.environ:
                with open(os.environ['GITHUB_OUTPUT'], 'a') as f:
                    f.write('digest=' + result + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['serve', 'client'])
    parser.add_argument('role', choices=ROLES)
    parser.add_argument('channel', choices=CHANNELS)
    parser.add_argument('--commit')
    parser.add_argument('--digest')
    parser.add_argument('--input', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.mode == 'serve':
        serve(args.role, args.channel)
    else:
        client(args.role, args.channel, args.commit, args.digest, args.input, args.output)


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        # Remote output, paths and SSH material are never workflow commands.
        sys.exit('Native transfer failed (' + type(exc).__name__ + ')')

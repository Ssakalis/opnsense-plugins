"""Optional Mullvad ephemeral peer transport. No secret crosses the helper pipe."""
import base64
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import select
import subprocess

from catalog import valid_key
from storage import require

SUITE = 'ML-KEM-1024 + HQC-256'
MULTIHOP_MTU = 1280
HELPER = Path('/usr/local/libexec/mullvad-rotator-pq')
RUN = Path('/var/run/mullvadrotator')


def marker(entry, exit_key):
    # A deterministic, inert peer in config.xml. The relay has no matching
    # private key, even when CE reloads the template before our boot job.
    raw = hashlib.sha256(f'mvr-pq-v1|{entry}|{exit_key}'.encode('ascii')).digest()
    return base64.b64encode(raw).decode('ascii')


def available():
    from companion import status
    return status(execution=True) in ('verified', 'manual')


def multihop(p):
    return p['quantum'] and p['multihop']


def mtu_binding(p, inv, saved):
    """Keep the original across rotations. Never adopt a new server or a third MTU."""
    if saved is None and not multihop(p):
        return None, None
    server, = [r for r in inv['servers'] if r['uuid'] == p['server']]
    current = server.get('runtime_mtu')
    original = current if saved is None else saved['original']
    binding = dict(server=p['server'], instance=p['instance'], configured=server.get('mtu'), original=original)
    require(type(original) is int and MULTIHOP_MTU <= original <= 9300
            and binding['configured'] in (0, original) and current in (original, MULTIHOP_MTU)
            and (saved is None or saved == binding), 'quantum_mtu')
    return binding, current


def preflight(p, inv, guard):
    require(available(), 'quantum_unavailable')
    require(guard and guard.get('managed'), 'quantum_guard')
    peer, = [r for r in inv['clients'] if r['uuid'] == p['peer']]
    server, = [r for r in inv['servers'] if r['uuid'] == p['server']]
    require(not peer.get('has_psk', True) and set(peer['tunneladdress']) <= {'0.0.0.0/0', '::/0'},
            'quantum_conflict')
    source = [str(ipaddress.ip_interface(addr).ip) for addr in server['tunneladdress'] if ':' not in addr]
    require(len(source) == 1 and source[0].startswith('10.') and source[0] != '10.64.0.1', 'quantum_conflict')
    return source[0]


def clear_session_key(p, inv, target):
    # CE uses syncconf. When the *same* exit is retained, omitting a PSK
    # does not clear a runtime PSK. Act only on the sole, verified peer.
    peer, = [r for r in inv['clients'] if r['uuid'] == p['peer']]
    require(peer.get('has_psk') is False, 'quantum_conflict')
    device = 'wg' + str(p['instance'])
    path = '/usr/local/etc/wireguard/' + device + '.stat'
    opts = dict(env={'LC_ALL': 'C'}, timeout=4, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            loaded = subprocess.check_output(['/usr/bin/wg', 'show', device, 'peers'], **opts)
            require(loaded.split() == [target['pubkey'].encode('ascii')], 'quantum_conflict')
            subprocess.run(['/usr/bin/wg', 'set', device, 'peer', target['pubkey'], 'preshared-key', '/dev/null'],
                           stdout=subprocess.DEVNULL, check=True, **opts)
    except (OSError, subprocess.SubprocessError):
        raise ValueError('quantum_conflict') from None


def session(p, target, command):
    """Match the current public identity as well as the per-rotation endpoint."""
    try:
        record = json.loads((RUN / ('pq-' + p['id'] + '.json')).read_bytes())
        if (record['suite'] != SUITE or record['target'] != target
                or record['multi'] is not p['multihop']):
            return None
        if p['multihop']:
            os.kill(record['pid'], 0)
        local = command(['/usr/bin/wg', 'show', 'wg' + str(p['instance']), 'public-key'], 2)
        if not local or local.strip() != record['local']:
            return None
        return record
    except (OSError, KeyError, TypeError, ValueError, OverflowError):
        return None


def _line(proc, timeout):
    require(select.select([proc.stdout], [], [], timeout)[0], 'quantum_failed')
    value = proc.stdout.readline(512)
    require(value.endswith(b'\n'), 'quantum_failed')
    return value


def connect(store, p, source, target, relays, pair, recheck):
    """Negotiate in isolation. Authorize the kernel hand-off only after a fresh check."""
    index = {r['hostname']: r for r in relays if not r['errors']}
    entry, exit_relay = (index[name] for name in pair)
    require(target['pubkey'] == marker(entry['pubkey'], exit_relay['pubkey'])
            and p['multihop'] == (entry != exit_relay), 'quantum_conflict')
    request = dict(Device='wg' + str(p['instance']), Source=source, Port=target['serverport'],
                   EntryIP=target['serveraddress'], EntryKey=entry['pubkey'], ExitKey=exit_relay['pubkey'],
                   ExitIP=exit_relay['ipv4_addr_in'] if p['multihop'] else target['serveraddress'])
    # A concurrent package action must finish before this negotiation can start.
    # Do not keep the lock during the network exchange.
    with store.lock('helper', shared=True):
        require(available(), 'quantum_unavailable')
        proc = subprocess.Popen([str(HELPER)], env={'GOMAXPROCS': '2'}, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)
    done = False
    try:
        proc.stdin.write(json.dumps(request).encode('ascii') + b'\n')
        proc.stdin.flush()
        require(_line(proc, 60) == b'ready mvr-pq-2\n', 'quantum_failed')
        # Revalidate outside the configuration lock. A failed package check
        # while the helper was negotiating must veto even a ready process.
        with store.lock('helper', shared=True):
            require(available(), 'quantum_unavailable')
            with store.lock('publication', shared=True, wait=True), store.lock('config', wait=True):
                recheck()
                proc.stdin.write(b'commit\n')
                proc.stdin.close()
                receipt = json.loads(_line(proc, 32))
                local, endpoint = receipt['local'], receipt['endpoint']
                host, port = endpoint.rsplit(':', 1)
                require(receipt['suite'] == SUITE and valid_key(local) and 1 <= int(port) <= 65535
                        and (host == '127.0.0.1' if p['multihop'] else
                             ipaddress.ip_address(host.strip('[]')) == ipaddress.ip_address(request['EntryIP'])
                             and port == '51820'), 'quantum_failed')
                if not p['multihop']:
                    require(proc.wait(timeout=3) == 0, 'quantum_failed')
                store.write('pq-' + p['id'], dict(local=local, endpoint=endpoint, peer=request['ExitKey'],
                                                 target=target, multi=p['multihop'], pid=proc.pid, suite=SUITE), True)
                done = True
    except (OSError, KeyError, TypeError, subprocess.SubprocessError, json.JSONDecodeError):
        raise ValueError('quantum_failed') from None
    finally:
        if not done:
            proc.kill()
            proc.wait()
        proc.stdin.close()
        proc.stdout.close()

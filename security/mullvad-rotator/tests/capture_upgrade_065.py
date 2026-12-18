"""Regenerate the synthetic 0.6.5 capture from the repository root.

    python3 -IB security/mullvad-rotator/tests/capture_upgrade_065.py > /tmp/upgrade-065.json

Uses only the pinned local Git tree and its original offline fixtures.
The test suite consumes the JSON directly without git or the previous code.
"""
from contextlib import contextmanager
import copy
from io import BytesIO
import itertools
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tarfile
import tempfile
from unittest.mock import patch
import uuid

BASE = '0cf0accd75e1bd01a84e1afba276750c680036f9'
PLUGIN = 'security/mullvad-rotator'


@contextmanager
def original(cls):
    t = cls()
    try:
        t.setUp()
        yield t
    finally:
        t.doCleanups()


def snapshot(t):
    row = t.service.row(t.key)
    saved = dict(id=t.key, rev=row['rev'], guard=row.get('guard'), active=row['active'],
                 paused=row['paused'], state=t.store.read(t.key), time=t.lab.now, values=t.lab.values)
    if row['active'] != row['draft']:
        saved['draft'] = {k: v for k, v in row['draft'].items() if row['active'].get(k) != v}
    for prefix in ('guard-', 'journal-'):
        if data := t.store.read(prefix + t.key):
            saved[prefix + 'job'] = data
    return copy.deepcopy(saved)


def capture(paired):
    import test_quantum as pq
    with original(pq.ProtectedRotation) as t:
        t.lab.mtu = t.lab.runtime_mtu = 1396
        t.edit(quantum=paired, schedule=True, at='05:15', watchdog=True, threshold=2)
        t.assertFalse(t.review()['issues'])
        t.act('activate')
        t.lab.now += 600
        # A failed manual rescue consumes one attempt and bans the candidate.
        t.lab.fail = ['tunnel_unresponsive', 'tunnel_unresponsive', 'exit_mismatch', None]
        with t.assertRaisesRegex(ValueError, 'exit_mismatch'):
            t.act('manual', entry='gb-xxx-wg-005', exit='fi-xxx-wg-008')
        t.lab.now += 120
        t.lab.crash = 'write'
        with t.assertRaises(pq.Crash):
            t.act('rotate')
        item = snapshot(t)
        if 'native_rev' in item['journal-job']['payload']:
            item['revision'] = t.lab.rev
        t.assertTrue(item['state']['blocked'])
        t.assertEqual(item['state']['backoff']['repairs'], [t.lab.now - 120])
        return item


def scenarios():
    import test_engine as tx
    import test_guard_transaction as guard
    import test_protected_operations as pf
    import test_reassign as retired

    data = dict(commit=BASE, plugin=capture(False), pair=capture(True))
    with original(pf.ProtectedOperations) as t:
        t.record('silent', 'A', 'leak')
        t.lab.now += 3600
        t.record('review', 'admin', 'passed')
        t.success('pause')
        row = t.service.row(t.key)
        t.service.save(dict(row['draft'], rev=row['rev'], at='09:00'))
        t.assertFalse(t.status()['audit']['verified'])
        data['negative'] = snapshot(t)
    with original(guard.GuardChanges) as g:
        g.row.update(active=g.row['draft'].copy(), paused=False)
        g.failure = 'partial'
        with g.assertRaisesRegex(ValueError, 'guard_unconfirmed'):
            g.disable()
        data['guard'] = snapshot(g.t)
    with original(retired.Reassignment) as t:
        f = t.start()
        e = f.engine()
        with patch.object(e, 'install_peer', side_effect=tx.Crash), t.assertRaises(tx.Crash):
            e.run('reassign', t.args)
        f.lab.issues = ['wg_device_missing']
        with t.assertRaisesRegex(ValueError, 'wg_device_missing'):
            f.engine().recover()
        f.lab.issues = []
        f.service.resume_journal(f.key, t.args['rev'])
        f.store = f.service.store
        data['orphan'] = snapshot(f)
        t.assertNotIn('journal-job', data['orphan'])
        t.assertEqual(data['orphan']['state']['critical'], 'wg_device_missing')
    return data


def main(generate=scenarios, base=BASE):
    source = subprocess.check_output(['git', 'archive', base, PLUGIN])
    with tempfile.TemporaryDirectory() as root:
        with tarfile.open(fileobj=BytesIO(source)) as archive:
            archive.extractall(root, filter='data')
        folder = Path(root) / PLUGIN
        sys.path[:0] = [str(folder / 'tests'), str(folder / 'src/opnsense/scripts/MullvadRotator')]
        ids, revs = itertools.count(1), itertools.count(41)
        with patch.object(uuid, 'uuid4', lambda: uuid.UUID(int=next(ids), version=4)), \
                patch.object(secrets, 'token_hex', lambda size: format(next(revs), '032x')):
            print(json.dumps(generate(), indent=2, sort_keys=True))


if __name__ == '__main__':
    main()

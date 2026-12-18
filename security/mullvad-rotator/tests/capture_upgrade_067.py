"""Reproduce the 0.6.7 synthetic states with the original adapters.

Run python3 -IB security/mullvad-rotator/tests/capture_upgrade_067.py
from the repository root. Discovery reads upgrade-067.json offline.
"""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture_upgrade_065 as upgrade

BASE = 'a73e879f5f9a21056eab851e3f336781156de31d'


def mixed(phase, paired):
    import test_engine as lab
    from test_rescue import Rescue

    with upgrade.original(Rescue) as f:
        f.start(watchdog=True, multihop=True, quantum=paired)
        f.outcomes = [('healthy', 'ok')]
        f.lab.fail = ['exit_mismatch']
        eng = f.engine()
        native, advance, snapshot = eng.native, eng.stage, f.lab.snapshot
        runtime = f.before.copy()

        def apply(op, **args):
            nonlocal runtime
            result = native(op, **args)
            if op in ('apply', 'repair'):
                runtime = f.lab.values.copy()
            if phase == 'rollback' and op == 'write' and f.lab.values == f.before:
                raise lab.Crash()
            return result

        def stage(job, step):
            advance(job, step)
            if phase == 'reverted' and step == phase:
                raise lab.Crash()

        def observe(profile, inv, values):
            return snapshot(profile, inv, values) if runtime == values else dict(matches=False, quantum=False)

        with patch.object(eng, 'native', apply), patch.object(eng, 'stage', stage), \
                patch.object(f.lab, 'snapshot', observe), f.assertRaises(lab.Crash):
            eng.run('rotate', f.args)
        job = eng.read_journal()
        f.assertEqual(job['phase'], phase)
        f.assertEqual(f.lab.actions, ['write', 'apply', 'write'])
        f.assertEqual(f.lab.values, job['old'])
        f.assertEqual(runtime, job['target'])
        f.assertNotEqual(runtime, f.lab.values)
        f.assertEqual(f.gate.status(None), 'absent')
        f.store = f.service.store
        saved = upgrade.snapshot(f)
        saved.update(runtime=runtime, revision=f.lab.rev, preimage=f.lab.preimage, actions=f.lab.actions)
        if paired:
            f.assertTrue(f.lab.running)
            f.assertEqual(list(f.lab.exchanges[-1]), list(job['new']))
            saved.update(running=f.lab.running, mtu=f.lab.mtu, runtime_mtu=f.lab.runtime_mtu)
        return saved


def scenarios():
    import catalog
    import notifications
    from test_guard_transaction import GuardChanges
    from test_protected_operations import ProtectedOperations

    data = dict(commit=BASE, plugin=upgrade.capture(False), pair=upgrade.capture(True))
    with upgrade.original(ProtectedOperations) as t:
        t.record('silent', 'A', 'leak')
        t.lab.now += 3600
        t.record('review', 'admin', 'passed')
        t.success('pause')
        row = t.service.row(t.key)
        t.service.save(dict(row['draft'], rev=row['rev'], at='09:00'))
        t.assertFalse(t.status()['audit']['verified'])
        data['negative'] = upgrade.snapshot(t)
    with upgrade.original(GuardChanges) as g, patch.object(notifications, '_external', return_value=['ntfy']) as sent:
        g.enable_alerts()
        t = g.t
        notifications.dispatch(t.eng(), 'catalog_warning', error='catalog_network')
        t.lab.now += 30
        g.failure = 'partial'
        g.assertEqual(g.guard_worker(False)['error'], 'guard_unconfirmed')
        g.assertEqual(sent.call_count, 2)
        cache = catalog.Catalog(t.store.durable)
        cache.backoff.write_text(str(t.lab.now + 1800))
        t.service.cache = cache
        with t.store.lock('queue', wait=True):
            t.service.refresh_state('Europe/Berlin', reconcile=True)
        data['guard'] = dict(upgrade.snapshot(t), notified=t.store.read('notified-' + t.key),
                             refresh=t.store.read('refresh'), retry=cache.backoff.read_text())
    for phase in ('rollback', 'reverted'):
        data[phase] = {mode: mixed(phase, mode == 'pair') for mode in ('plugin', 'pair')}
    return data


if __name__ == '__main__':
    upgrade.main(scenarios, BASE)

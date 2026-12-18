"""Reproduce the 0.6.6 synthetic upgrade data with the original 8afa169 adapters.

Run python3 -IB security/mullvad-rotator/tests/capture_upgrade_066.py
from the repository root. Discovery only consumes the checked-in JSON.
"""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture_upgrade_065 as upgrade

BASE = '8afa16951a4c8998076900d3c541df083ef5b843'


def scenarios():
    import test_guard_transaction as guard
    import test_probes as probes
    import test_protected_operations as protected
    import test_reassign

    data = dict(commit=BASE, plugin=upgrade.capture(False), pair=upgrade.capture(True))
    with upgrade.original(protected.ProtectedOperations) as t:
        t.record('silent', 'A', 'leak')
        t.lab.now += 3600
        t.record('review', 'admin', 'passed')
        t.success('pause')
        row = t.service.row(t.key)
        t.service.save(dict(row['draft'], rev=row['rev'], at='09:00'))
        t.assertFalse(t.status()['audit']['verified'])
        data['negative'] = upgrade.snapshot(t)
    with upgrade.original(guard.GuardChanges) as g:
        g.row.update(active=g.row['draft'].copy(), paused=False)
        g.failure = 'partial'
        with g.assertRaisesRegex(ValueError, 'guard_unconfirmed'):
            g.disable()
        data['guard'] = upgrade.snapshot(g.t)
    with upgrade.original(probes.MeasurementProgress) as case:
        case.f.act('measure')
        data['cursors'] = case.f.store.read(case.f.key)['sample_v1']
    with upgrade.original(test_reassign.Reassignment) as t:
        f = t.start()
        f.lab.fail = ['exit_unavailable']
        t.assertEqual(t.request()['error'], 'reassign_failed')
        f.store = f.service.store
        t.assertEqual(f.gate.status(None), 'loaded')
        data['held'] = dict(upgrade.snapshot(f), revision=f.lab.rev, relays=t.relays)
    return data


if __name__ == '__main__':
    upgrade.main(scenarios, BASE)

"""Reproduce the two 0.6.5 reassignments from a local 0cf0acc source archive.

Run python3 -IB security/mullvad-rotator/tests/capture_recovery_065.py
at the repository root. CI consumes recovery-065.json directly.
"""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture_upgrade_065 as upgrade


def capture():
    import test_reassign

    result = dict(commit=upgrade.BASE)
    for name in ('plugin', 'pair'):
        with upgrade.original(test_reassign.Reassignment) as t:
            f = t.start(quantum=name == 'pair')
            f.lab.fail = ['exit_unavailable']
            t.assertEqual(t.request()['error'], 'reassign_failed')
            eng = f.engine()
            result[name] = dict(state=eng.store.read(eng.key), journal=eng.store.read(eng.journal),
                                row=eng.row, values=f.lab.values, revision=f.lab.rev,
                                time=f.lab.now, relays=t.relays)
    return result


if __name__ == '__main__':
    upgrade.main(capture)

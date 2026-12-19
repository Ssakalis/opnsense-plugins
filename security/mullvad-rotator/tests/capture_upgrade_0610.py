"""Reproduce the 0.6.10 local notice fixtures with the original offline workers.

Run python3 -IB security/mullvad-rotator/tests/capture_upgrade_0610.py at the repository root.
"""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture_upgrade_065 as upgrade

BASE = 'd1f4a558f04b28012a53b22a0825f54cf10e961e'


def capture():
    import notifications as n
    from test_guard_transaction import GuardChanges
    from test_notifications import NotificationFlow

    def snapshot(eng):
        return dict(id=eng.key, now=eng.now(), notified=eng.store.read(n._key(eng)),
                    bell=eng.store.read(n._bell(eng), True), receipt=eng.store.read(n._closed_guard(eng)))

    data = dict(commit=BASE)
    for prior in (False, True):
        with upgrade.original(NotificationFlow) as f:
            f.now = 1782583200
            e = f.eng
            n.dispatch(e, 'watchdog', 'timeout')
            if not prior:
                data['open'] = snapshot(e)
                e.store.write(n._bell(e), None, True)
                data['missing'] = snapshot(e)
                e.store.write(n._bell(e), data['open']['bell'], True)
            write = e.store.write

            def unavailable(name, *args):
                if name == n._bell(e):
                    raise PermissionError
                write(name, *args)

            with patch.object(e.store, 'write', unavailable):
                if prior:
                    f.now += 60
                    n.dispatch(e, 'watchdog', 'exit_mismatch')
                f.now += 60
                e.live['watchdog'] = dict(status='healthy')
                n.dispatch(e, 'watchdog')
            data['prior' if prior else 'pending'] = snapshot(e)
    with upgrade.original(GuardChanges) as guard:
        guard.close_with_fault('unlink', True)
        data['guard'] = snapshot(guard.t.eng())
    return data


if __name__ == '__main__':
    upgrade.main(capture, BASE)

"""Reproduce the held 0.6.10 journal and its original boolean notification marker."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture_upgrade_065 as upgrade

BASE = 'd1f4a558f04b28012a53b22a0825f54cf10e961e'


def capture():
    import notifications as n
    from test_reassign import Reassignment

    with upgrade.original(Reassignment) as case, patch.object(n, '_external', return_value=['ntfy']) as sent:
        f = case.start(notify_channels=['native', 'ntfy'])
        f.lab.fail = ['exit_mismatch']
        case.assertEqual(case.request()['error'], 'reassign_failed')
        sent.assert_called_once()
        eng = f.engine()
        case.assertEqual(eng.read_journal()['rollback_policy'], 'hold')
        profile = {k: eng.p[k] for k in ('server', 'peer', 'gateway4')}
        return dict(commit=BASE, id=f.key, profile=profile, journal=eng.store.read(eng.journal),
                    notified=eng.store.read(n._key(eng)), bell=eng.store.read(n._bell(eng), True))


if __name__ == '__main__':
    upgrade.main(capture, BASE)

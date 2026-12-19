"""Rebuild a held 0.6.10 notification with the pinned 0.6.11 writer."""
import json
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture_upgrade_065 as upgrade

BASE = '795da9e5b7e0d6c461274b6af8376c6b58153c37'


def capture():
    import notifications as n
    from test_reassign import Reassignment

    old = json.loads(Path(__file__).with_name('journal-0610.json').read_text())
    with upgrade.original(Reassignment) as case, patch.object(n, '_external', return_value=['ntfy']) as sent:
        f = case.start(notify_channels=['native', 'ntfy'])
        f.lab.fail = ['exit_mismatch']
        case.assertEqual(case.request()['error'], 'reassign_failed')
        e = f.engine()
        case.assertEqual(e.store.read(e.journal), old['journal'])
        e.store.write(e.journal, old['journal'])
        e.store.write(n._key(e), old['notified'])
        e.store.write(n._bell(e), None, True)
        f.service.tick(boot=True)
        sent.assert_called_once()
        case.assertEqual(e.store.read(n._key(e)), old['notified'])
        bell = e.store.read(n._bell(e), True)
        case.assertEqual(bell, dict(old['bell'], tx=e.read_journal()['next_rev']))
        # A failed resume changes the local reason only. The original delivery
        # and the boolean marker remain unchanged in this version.
        f.lab.now += 3601
        f.lab.fail = ['exit_mismatch']
        with case.assertRaisesRegex(ValueError, 'commit_unverified'):
            f.service.resume_journal(f.key, case.args['rev'])
        e.store.write(n._bell(e), None, True)
        f.service.tick(boot=True)
        changed = e.store.read(n._bell(e), True)
        state = e.store.read(n._key(e))
        local = state.pop('local_journal')
        case.assertEqual(state, old['notified'])
        case.assertEqual((changed['reason'], changed['tx']), ('manual_required', bell['tx']))
        case.assertNotIn('stamp', changed)
        sent.assert_called_once()
        return dict(commit=BASE, source=old['commit'], bell=bell, changed=changed, local=local)


if __name__ == '__main__':
    upgrade.main(capture, BASE)

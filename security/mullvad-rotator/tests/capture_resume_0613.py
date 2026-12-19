"""Reproduce the direct resume of a 0.6.10 journal and 0.6.11 bell on 0.6.13."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture_upgrade_065 as upgrade

BASE = 'cee5ba81247c39fc8d02e6cf01f4f38b50ed7eae'


def capture():
    from test_notice_retained import RetainedNotice

    data = dict(commit=BASE)
    for fault in ('read', 'write', 'bell'):
        with upgrade.original(RetainedNotice) as case:
            j = case.j
            previous = j.store.read(j.key)
            operation = 'read' if fault == 'read' else 'write'
            original = getattr(j.store, operation)

            def blocked(name, *args, **kwargs):
                if name == (j.bell if fault == 'bell' else j.key):
                    raise PermissionError
                return original(name, *args, **kwargs)

            with patch.object(j.store, operation, blocked):
                j.resume()
            j.assert_status(case.original)
            state = j.store.read(j.f.key)
            case.assertEqual(state['commit'], j.tx)
            case.assertNotIn('pending_notice_owners', state)
            case.assertEqual(data.setdefault('closed', state['closed']), state['closed'])
            case.assertNotIn('notice_owners', state['closed'])
            current = j.store.read(j.key)
            if fault == 'bell':
                data['local'] = current.pop('local_journal')
                case.assertEqual(current, dict(last=j.last, commit=j.tx))
            else:
                case.assertEqual(current, previous)
            j.sent.assert_called_once()
    return data


if __name__ == '__main__':
    upgrade.main(capture, BASE)

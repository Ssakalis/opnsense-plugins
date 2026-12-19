"""Generate upgrade-068.json with the unmodified 2233710 adapters.

From the repository root run python3 -IB security/mullvad-rotator/tests/capture_upgrade_068.py.
Normal test discovery needs only the captured JSON.
"""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture_upgrade_065 as upgrade

BASE = '22337100b69b54961df3ee69481a62de09cc4bc8'


def prepared(paired, charged):
    from test_engine import Crash
    from test_interrupted_return import InterruptedReturn

    t = InterruptedReturn()
    with t.interrupted(quantum=paired) as f:
        t.retire()
        offer = t.hold()
        native = t.service.native

        def stop(op, **args):
            if op == 'write':
                raise Crash()
            return native(op, **args)

        with patch.object(t.service, 'native', stop), t.assertRaises(Crash):
            if charged:
                t.replace(offer)
            else:
                with patch('engine.Engine.charge_repair', side_effect=Crash):
                    t.replace(offer)
        eng = f.engine()
        job = eng.read_journal()
        t.assertEqual(job['phase'], 'prepared')
        t.assertEqual(eng.state['critical_tx'], (job if charged else job['parent'])['next_rev'])
        t.assertEqual(job['charged_budget' if charged else 'prior_budget'], eng.budget_digest())
        t.assertEqual(f.gate.status(None), 'loaded')
        t.assertEqual(f.gate.saved, job['gate'])
        t.assertEqual((t.lab.values, t.live), (f.before, job['parent']['target']))
        t.assertEqual(t.lab.actions, ['write', 'apply', 'write'])
        f.store = f.service.store
        saved = upgrade.snapshot(f)
        saved.update(runtime=t.live, revision=t.lab.rev, preimage=t.lab.preimage,
                     actions=t.lab.actions, gate=f.gate.saved, challenge=offer['challenge'])
        if paired:
            saved.update(running=t.lab.running, mtu=t.lab.mtu, runtime_mtu=t.lab.runtime_mtu)
        return saved


def scenarios():
    # Imported only after upgrade.main has put the pinned archive first on sys.path.
    import capture_upgrade_067
    data = capture_upgrade_067.scenarios()
    data['commit'] = BASE
    for name in ('unpaid', 'charged'):
        data[name] = {mode: prepared(mode == 'pair', name == 'charged') for mode in ('plugin', 'pair')}
    return data


if __name__ == '__main__':
    upgrade.main(scenarios, BASE)

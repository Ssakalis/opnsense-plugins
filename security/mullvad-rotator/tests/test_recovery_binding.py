"""Bindings for inert post-reboot peers and pre-0.6.3 manual reviews."""
import unittest

import test_engine as base
import test_probes as network
import test_rescue as rescue


class InertPeer(unittest.TestCase):
    def marker(self, online=True, **changes):
        f = rescue.Rescue()
        self.addCleanup(f.doCleanups)
        f.start(quantum=True, watchdog=True, threshold=1, schedule=False)
        f.outcomes = [('unverifiable', 'runtime_peer')] * 2
        f.lab.running = False
        snapshot = f.lab.snapshot
        marker = dict(matches=True, interface_up=True, tx=0, handshake=0)
        marker.update(changes)
        f.lab.snapshot = lambda p, inv, target: snapshot(p, inv, target) if p['quantum'] else marker
        f.lab.entry_online = lambda *args: online
        return f

    def test_exact_inert_peer_requires_two_confirmations_and_new_session(self):
        f = self.marker()
        self.assertEqual(f.act('rotate')['decision'], 'rescued')
        self.assertEqual(f.lab.actions, ['write', 'repair'])
        self.assertEqual(len(f.lab.exchanges), 2)
        self.assertNotEqual(*f.lab.exchanges)
        self.assertEqual(f.outcomes, [])

    def test_watchdog_inert_marker_retries_current_session_before_changing(self):
        f = self.marker()
        jobs = []
        f.service.spawn = jobs.append
        f.service.tick()
        actions = {f.service.job(job)['action']: job for job in jobs}
        self.assertNotIn('rekey', actions)
        self.assertIn('watchdog', actions)
        f.service.worker(actions['watchdog'])
        self.assertEqual(f.service.job(actions['watchdog'])['status'], 'done')
        self.assertEqual(f.lab.actions, ['repair'])
        self.assertEqual(f.lab.exchanges, [f.pair, f.pair])
        self.assertEqual(len(f.engine().state['backoff']['repairs']), 1)

    def test_watchdog_does_not_replace_a_foreign_runtime_peer(self):
        f = self.marker(matches=False)
        f.act('watchdog')
        self.assertEqual(f.engine().live['watchdog']['status'], 'unverifiable')
        f.unchanged()

    def test_unknown_peer_activity_or_missing_wan_evidence_prevents_change(self):
        for changes in (dict(matches=False), dict(handshake=1), dict(handshake=None), dict(tx=None),
                        dict(interface_up=None), dict(online=False)):
            with self.subTest(**changes):
                f = self.marker(**changes)
                with self.assertRaisesRegex(ValueError, 'wan_unknown' if 'online' in changes else 'outage_unconfirmed'):
                    f.act('rotate')
                f.unchanged()

    def test_wan_monitored_or_direct_entry_response_on_correct_route(self):
        lab = network.Lab()
        online = lambda: lab.probes.entry_online(lab.p, lab.inv, network.FIELDS)
        lab.failed.add(network.ENDPOINT)
        self.assertTrue(online())
        self.assertFalse(any(c[0] == '/sbin/ping' for c in lab.calls))
        lab.inv['gateways'][0]['online'] = None
        self.assertFalse(online())
        lab.failed.clear()
        self.assertTrue(online())
        lab.routes[network.ENDPOINT] = 'wg7'
        with self.assertRaisesRegex(ValueError, 'entry_route'):
            online()


class LegacyReviews(unittest.TestCase):
    def test_boot_migrates_exact_records_once_and_keeps_component_digests_private(self):
        f = base.Transaction()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.activate()
        eng = f.eng()
        for row in eng.state['records']:
            row.pop('review_parts', None)
        eng.persist()
        f.service.kwargs['audit'] = lambda p, inv: dict(
            f.lab.audit(p, inv), fingerprint='new', legacy_fingerprint='lab', policy_id='newpolicy',
            legacy_policy_id='lab', review_parts={'review_interfaces': 'component_digest'})
        f.service.tick(boot=True)
        state = f.eng().state
        self.assertTrue(state['review_v2'])
        self.assertEqual([r['fingerprint'] for r in state['records']], ['new', 'new'])
        self.assertTrue(f.act('audit')['verified'])
        for output in (f.service.index(), f.act('audit')):
            for secret in ('review_parts', 'component_digest', 'legacy_fingerprint', 'legacy_policy_id'):
                self.assertNotIn(secret, str(output))

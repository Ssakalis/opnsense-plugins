"""Bindings for inert post-reboot peers and pre-0.6.3 manual reviews."""
import unittest
from unittest.mock import patch

import itertools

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

    def test_interrupted_repair_does_not_restart_confirmed_inert_marker(self):
        f = self.marker()
        f.lab.crash = 'repair'
        with self.assertRaises(base.Crash):
            f.act('watchdog')
        f.lab.crash = None
        self.assertEqual(f.lab.actions, ['repair'])
        f.engine().recover()
        self.assertEqual(f.lab.actions, ['repair'])
        self.assertEqual(len(f.engine().state['backoff']['repairs']), 1)
        self.assertFalse(f.engine().store.read(f.engine().journal))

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

    def after_failed_rekey(self):
        f = self.marker()
        f.outcomes = []
        f.lab.fail = ['tunnel_unresponsive']
        with self.assertRaisesRegex(ValueError, 'tunnel_unresponsive'):
            f.act('rekey')
        self.assertEqual(f.engine().state['blocked']['|'.join(f.pair)], f.lab.now + 3600)
        f.lab.now += 600
        f.lab.running = False
        f.lab.actions.clear()
        f.lab.exchanges.clear()
        f.checks.clear()
        f.outcomes = [('unverifiable', 'runtime_peer')] * 2
        return f

    def test_rekey_ban_selects_new_verified_pair_and_preserves_old_ban(self):
        f = self.after_failed_rekey()
        blocked = f.engine().state['blocked'].copy()
        self.assertTrue(f.act('watchdog')['verified'])
        self.assertEqual(f.checks[:2], [(f.before, False)] * 2)
        self.assertEqual(f.lab.actions, ['write', 'apply'])
        self.assertNotEqual(f.before, f.lab.values)
        self.assertEqual(f.checks[-1], (f.lab.values, True))
        self.assertEqual(len(f.lab.exchanges), 1)
        self.assertNotEqual(f.lab.exchanges[-1], f.pair)
        self.assertEqual(f.engine().state['backoff']['repairs'], [f.lab.now])
        self.assertEqual(f.engine().state['blocked'], blocked)
        self.assertEqual(f.engine().state['good'], f.lab.values)

    def test_inactive_listed_hop_identifies_inert_marker_but_is_never_reused(self):
        for role in (0, 1):
            with self.subTest(role=role):
                f = self.after_failed_rekey()
                load = f.lab.load
                inactive = f.pair[role]

                def inactive_catalog(*args, **kwargs):
                    result = load(*args, **kwargs)
                    for relay in result['relays']:
                        if relay['hostname'] == inactive:
                            relay['active'] = False
                    return result

                f.lab.load = inactive_catalog
                self.assertTrue(f.act('watchdog')['verified'])
                self.assertEqual(len(f.checks), 3)
                self.assertEqual(f.lab.actions, ['write', 'apply'])
                self.assertEqual(len(f.lab.exchanges), 1)
                self.assertNotIn(inactive, f.lab.exchanges[0])
                self.assertEqual(f.engine().state['backoff']['repairs'], [f.lab.now])
                self.doCleanups()

    def test_failed_pq_replacement_does_not_negotiate_the_banned_pair(self):
        f = self.after_failed_rekey()
        f.lab.fail = ['tunnel_unresponsive']
        with self.assertRaisesRegex(ValueError, 'tunnel_unresponsive'):
            f.act('watchdog')
        self.assertNotIn(f.pair, f.lab.exchanges)
        self.assertEqual(len(f.lab.exchanges), 1)
        self.assertEqual(f.lab.values, f.before)
        self.assertEqual(f.engine().state['backoff']['repairs'], [f.lab.now])
        self.assertEqual(f.engine().state['history'][-1]['rollback'], 'quantum_required')

    def test_rekey_ban_without_eligible_alternative_does_not_spend_budget(self):
        f = self.after_failed_rekey()
        f.lab.rows[f.key]['active']['interval'] = 1
        eng = f.engine()
        for a, b in itertools.product(base.ALL, repeat=2):
            eng.state['blocked'][a['hostname'] + '|' + b['hostname']] = f.lab.now + 2400
        eng.persist()
        with self.assertRaisesRegex(ValueError, 'blocked'):
            f.act('watchdog')
        f.unchanged()
        self.assertNotIn('backoff', f.engine().state)
        self.assertEqual(f.engine().live['watchdog']['reason'], 'blocked')
        self.assertEqual(f.engine().live['watchdog']['next_check'], f.lab.now + 60)
        self.assertEqual(f.engine().live['watchdog']['retry_after'], f.lab.now + 300)
        f.lab.now += 60
        f.outcomes = [('unverifiable', 'runtime_peer')] * 2
        f.act('watchdog')
        self.assertEqual(len(f.outcomes), 1)
        self.assertNotIn('backoff', f.engine().state)
        self.assertEqual(f.engine().live['watchdog']['reason'], 'blocked')
        f.unchanged()

    def test_rekey_watchdog_preflight_denials_are_free(self):
        for cause in ('entry_route', 'guard_scope', 'quantum_unavailable'):
            with self.subTest(cause=cause):
                f = self.after_failed_rekey()
                if cause == 'guard_scope':
                    f.loaded.side_effect = [True, False]
                if cause == 'entry_route':
                    f.lab.routed = False
                with patch('quantum.available', return_value=cause != 'quantum_unavailable'):
                    with self.assertRaisesRegex(ValueError, cause):
                        f.act('watchdog')
                f.unchanged()
                self.assertNotIn('backoff', f.engine().state)
                self.doCleanups()

    def test_watchdog_rechecks_runtime_and_helper_after_wan_measurements(self):
        for reason in ('runtime_peer', 'quantum_unavailable'):
            with self.subTest(reason=reason):
                f = self.after_failed_rekey()
                available = self.enterContext(patch('quantum.available', return_value=True))

                def change(*args):
                    if reason == 'runtime_peer':
                        f.lab.snapshot = lambda *args: dict(matches=False, interface_up=True)
                    else:
                        available.return_value = False
                    return {}

                f.lab.measure = change
                with self.assertRaisesRegex(ValueError, reason):
                    f.act('watchdog')
                f.unchanged()
                self.assertEqual(f.lab.exchanges, [])
                self.assertNotIn('backoff', f.engine().state)
                self.doCleanups()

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

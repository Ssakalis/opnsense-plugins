"""Profile jobs with the real audit and kill-switch parser, against synthetic PF and WG."""
from functools import partial
import random
import tempfile
import unittest
from unittest.mock import patch

import test_engine as base
import test_managed
import test_quantum
import test_routing as pf
import routing
import selection
from main import Service
from storage import Store


class ProtectedOperations(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(tempfile.TemporaryDirectory())
        self.store = Store(root + '/conf', root + '/run')
        self.lab = test_quantum.QuantumLab()
        self.shield = test_managed.ManagedGuard()
        self.shield.setUp()
        self.packet_filter = self.shield.f
        inv = self.packet_filter.inv
        inv['servers'][0].update(uuid=base.SERVER, instance=7, mtu=1280, runtime_mtu=1280)
        inv['gateways'][0]['uuid'] = base.GATEWAY
        inv['interfaces'][0]['addresses'] = ['198.51.100.10/24']
        inv.update(routing_hash='b' * 64, ha=False, nat_mode='hybrid')
        self.enterContext(patch('routing.guard_loaded', partial(routing.guard_loaded, pf=self.shield.pf)))
        self.enterContext(patch('quantum.available', return_value=True))
        self.helper = self.enterContext(patch('companion.status', return_value='verified'))
        self.enterContext(patch('quantum.connect', self.lab.connect))
        self.audit = partial(routing.audit, pf=self.shield.pf)
        self.service = Service(self.store, self.native, self.lab, self.lab, lambda: self.lab.now,
                               spawn=lambda _: None, audit=self.audit, rng=random.Random(12), alert=lambda *_: None)
        profile = dict(base.PROFILE, multihop=True, quantum=True, source_alias='MULLVAD_CLIENTS',
                       uplinks=['wan'], ipv6='ipv4_only', watchdog=True, threshold=1, schedule=False)
        # Bind the profile UUID to the synthetic hook's tag and probe rule label.
        with patch('profiles.uuid.uuid4', return_value=pf.LABEL):
            self.key = self.service.save(profile)['id']
        self.original = self.audit(self.service.row(self.key)['draft'], self.native('inventory'))
        self.assertEqual(self.original['guard_plan'], self.shield.plan)
        self.success('audit')
        self.record('review', 'admin', 'passed')
        self.success('preview')
        self.success('activate')
        self.lab.now += 600
        self.before = self.lab.values.copy()
        self.lab.actions.clear()
        self.lab.exchanges.clear()

    def native(self, op, **args):
        if op in ('write', 'apply', 'repair', 'mtu'):
            self.assertEqual(self.lab.rows[self.key]['guard'], self.shield.plan)
            self.assertTrue(self.loaded(), op)
        data = self.lab.native(op, **args)
        if op == 'put':
            self.lab.rows[args['id']]['guard'] = self.shield.plan
        if op in ('inventory', 'check'):
            data.update(self.packet_filter.inv)
        return data

    def job(self, action, **extras):
        args = dict(id=self.key, rev=self.service.row(self.key)['rev'], **extras)
        if action == 'watchdog':
            job = self.service.enqueue(action, args)
        else:
            job = self.service.request(action, args)['job']
        self.service.worker(job)
        return self.service.request('job', dict(job=job))

    def success(self, action, **extras):
        info = self.job(action, **extras)
        self.assertEqual(info['status'], 'done', info)
        return info['result']

    def record(self, scenario, device, result, *, report=None):
        self.success('record', record=dict(fingerprint=(report or self.original)['fingerprint'], family=4,
                                            scenario=scenario, device=device, result=result))

    def status(self):
        return self.service.request('index', {})['profiles'][0]['state']

    def loaded(self):
        return routing.guard_loaded(self.key, self.shield.plan, self.packet_filter.inv)

    def relabel(self):
        # Cosmetic PF metadata changes the old audit fingerprint but neither
        # the policy nor the loaded quick block's actual packet match.
        lines = self.packet_filter.lines
        lines[lines.index(pf.WAN)] += ' label "f1223344556677889900112233445566"'
        current = self.audit(self.service.row(self.key)['active'], self.native('inventory'))
        self.assertNotEqual(current['fingerprint'], self.original['fingerprint'])
        self.assertEqual(current['policy_id'], self.original['policy_id'])
        self.assertTrue(self.loaded())

    def legacy(self, version='0.6.2', *, reviewed=True):
        # Reconstruct a pre-upgrade durable record with the *prior* PF output.
        state = self.store.read(self.key)
        old = {k: state[k] for k in ('managed', 'good', 'baseline', 'mtu', 'changed', 'records')}
        for row in old['records']:
            row.pop('protection_id', None)
            if version == '0.6.2':
                row.pop('review_parts', None)
                row.update(fingerprint=self.original['legacy_fingerprint'],
                           policy_id=self.original['legacy_policy_id'])
        if not reviewed:
            old['records'] = []
        self.store.write(self.key, old)

    def dashboard(self):
        before = self.store.read(self.key)
        runtime = dict(matches=True, quantum=True, quantum_suite='ML-KEM-1024 + HQC-256',
                       loaded_endpoint='8.8.8.1:3015')
        with patch.object(self.lab, 'snapshot', return_value=runtime):
            item = self.service.request('dashboard', {})['profiles'][0]
        self.assertEqual(self.store.read(self.key), before)
        self.assertFalse({'protection_id', 'review_parts', 'proof', 'fingerprint'} & item.keys())
        return item

    def reused(self):
        status = self.status()
        self.assertTrue(status['guard_loaded'])
        audit = status['audit']
        self.assertTrue(audit['verified'])
        self.assertEqual(audit['review_basis'], 'protection')
        card = self.dashboard()
        if card['pending']:
            self.assertFalse(card['can_rotate'])
            self.assertEqual(card['rotate_block'], 'draft_pending')
        else:
            self.assertTrue(card['can_rotate'], card)
        self.assertEqual(audit['review'], {'4': ['protected']})
        self.assertFalse({'protection_id', 'boot_policy', 'review_parts', 'migration_safe', 'standard_nat'} & audit.keys())

    def rejected(self):
        status = self.status()
        self.assertFalse(status['audit']['verified'])
        card = self.dashboard()
        self.assertFalse(card['can_rotate'])
        self.assertEqual(card['rotate_block'], status['audit'].get('guard_error', 'manual_review_required'))
        for action in ('rotate', 'watchdog'):
            self.lab.fail = ['tunnel_unresponsive'] * 2
            result = self.job(action)
            self.assertEqual(result['status'], 'error', (action, result))
            self.assertIn(result['error'], ('routing_conflict', 'guard_scope', 'probe_path',
                                            'manual_review_required', 'guard_required', 'guard_rule_conflict',
                                            'dns_native_required'))
            self.assertEqual(self.lab.values, self.before)
            self.assertFalse(self.lab.actions)
            self.assertFalse(self.lab.exchanges)

    def test_widget_rejects_untrusted_pq_helper_even_with_matching_live_session(self):
        for state in ('missing', 'incompatible', 'checking', 'unverified', 'failed'):
            self.helper.return_value = state
            card = self.dashboard()
            self.assertFalse(card['can_rotate'])
            self.assertEqual(card['rotate_block'], 'quantum_unavailable')
        self.helper.return_value = 'manual'
        self.assertTrue(self.dashboard()['can_rotate'])

    def test_dashboard_blocks_removed_relay_changed_key_and_invalid_ownership(self):
        state = self.store.read(self.key)
        entry = state['relay_binding']['names'][0]
        for reason in ('relay_removed', 'relay_identity_changed', 'ownership_unknown'):
            with self.subTest(reason=reason):
                catalog = self.lab.load(self.lab.now)
                target = next(r for r in catalog['relays'] if r['hostname'] == entry)
                if reason == 'relay_removed':
                    catalog['relays'].remove(target)
                elif reason == 'relay_identity_changed':
                    target['pubkey'] = 'AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE='
                else:
                    state['relay_binding']['scope'] = 'b' * 64
                    self.store.write(self.key, state)
                with patch.object(self.lab, 'load', return_value=catalog):
                    card = self.dashboard()
                    self.assertFalse(card['can_rotate'])
                    self.assertEqual(card['rotate_block'], reason)
                    self.assertNotIn('relay_binding', card)
                    self.assertNotIn('entry', card)
                    self.assertFalse(self.lab.actions)

    def test_widget_live_guard_even_for_an_exact_manual_record(self):
        self.packet_filter.packets += 4321
        self.assertTrue(self.dashboard()['can_rotate'])
        with patch('routing.guard_loaded', return_value=False):
            self.rejected()

    def test_rotate_now_after_cosmetic_reload(self):
        self.relabel()
        self.reused()
        self.success('rotate')
        self.assertNotEqual(self.lab.values, self.before)
        self.assertEqual(self.lab.actions, ['write', 'apply'])
        self.assertTrue(self.loaded())

    def test_wan_lease_change_retains_proof_across_worker_restart(self):
        self.packet_filter.inv['interfaces'][0]['addresses'] = ['198.51.100.88/24']
        self.store.write(self.key, None, True)
        self.success('audit')
        self.reused()
        self.success('rotate')
        self.assertNotEqual(self.lab.values, self.before)

    def test_existing_063_review_allows_rotate_now_with_stalled_tunnel(self):
        self.legacy('0.6.3')
        self.relabel()
        self.reused()
        self.lab.fail = ['tunnel_unresponsive'] * 2
        self.assertEqual(self.success('rotate')['decision'], 'rescued')
        self.assertEqual(self.lab.actions, ['write', 'repair'])
        self.assertNotEqual(self.lab.values, self.before)

    def test_history_retention_does_not_expire_unchanged_active_protection(self):
        self.lab.now += self.service.row(self.key)['active']['retention'] * 86400
        self.assertFalse(self.service.request('history', dict(id=self.key))['records'])
        self.relabel()
        self.reused()
        self.success('rotate')
        self.assertFalse(self.store.read(self.key)['records'])

    def test_index_recognises_legacy_review_without_persisting_approval(self):
        self.legacy('0.6.3')
        self.relabel()
        self.store.write(self.key, None, True)
        before = self.store.read(self.key)
        self.assertNotIn('protection', before)
        self.reused()
        self.assertEqual(self.store.read(self.key), before)

    def test_first_upgrade_tick_preserves_approval_before_history_expires(self):
        self.legacy()
        self.relabel()
        reviewed = self.store.read(self.key)['records'][0]['time']
        self.lab.now = reviewed + self.service.row(self.key)['active']['retention'] * 86400 - 1
        self.service.tick(boot=True)
        self.assertEqual(self.store.read(self.key)['protection'], self.original['protection_id'])
        self.lab.now += 2
        self.service.tick(boot=True)
        self.assertFalse(self.store.read(self.key)['records'])
        self.reused()
        self.success('rotate')
        self.assertNotEqual(self.lab.values, self.before)

    def test_upgrade_tick_waits_for_live_guard_before_persisting_approval(self):
        self.legacy('0.6.3')
        position = self.packet_filter.lines.index(pf.WAN)
        self.relabel()
        lines = self.packet_filter.lines
        block = lines.pop(position)
        self.assertFalse(self.loaded())
        self.service.tick(boot=True)
        self.assertNotIn('protection', self.store.read(self.key))
        lines.insert(position, block)
        self.assertTrue(self.loaded())
        self.service.tick(boot=True)
        self.assertEqual(self.store.read(self.key)['protection'], self.original['protection_id'])

    def test_empty_runtime_after_reboot_delays_repeated_migration_attempts(self):
        self.legacy('0.6.3')
        self.lab.rows[self.key]['paused'] = True
        self.store.write(self.key, None, True)
        self.packet_filter.lines.remove(pf.WAN)
        self.service.tick(boot=True)
        self.assertEqual(self.store.read(self.key, True)['review_after'], self.lab.now + 300)
        self.packet_filter.lines.insert(1, pf.WAN)
        self.lab.now += 60
        self.service.tick()
        self.assertNotIn('protection', self.store.read(self.key))
        self.lab.now += 240
        self.service.tick()
        self.assertEqual(self.store.read(self.key)['protection'], self.original['protection_id'])

    def test_no_durable_approval_from_a_different_managed_peer(self):
        self.legacy('0.6.3')
        self.relabel()
        self.lab.values = base.BASE.copy()
        self.assertNotEqual(self.lab.values, self.before)
        self.service.tick(boot=True)
        self.assertNotIn('protection', self.store.read(self.key))
        self.assertIn('external_change', self.status()['issues'])
        self.assertEqual(self.job('rotate')['error'], 'external_change')
        self.assertFalse(self.lab.actions)

    def test_explicit_pair_after_confirmed_outage(self):
        self.relabel()
        current = selection.identify(base.ALL, self.before)
        hosts = [r['hostname'] for r in base.ALL if r['hostname'] not in current]
        entry = hosts[0]
        exit_host = next(h for h in hosts if h[:2] != entry[:2])
        self.lab.fail = ['tunnel_unresponsive'] * 2
        result = self.success('manual', entry=entry, exit=exit_host)
        self.assertEqual(result['decision'], 'rescued')
        self.assertEqual(self.lab.actions, ['write', 'repair'])
        self.assertEqual(self.lab.exchanges, [(entry, exit_host)])
        self.assertTrue(self.loaded())

    def test_watchdog_recovers_prior_062_review_without_restamping_client_records(self):
        self.record('normal', 'A', 'passed')
        self.legacy()
        self.relabel()
        before = self.service.request('history', dict(id=self.key))['records']
        self.reused()
        self.lab.fail = ['interface_down'] * 2
        self.success('watchdog')
        self.assertEqual(self.lab.actions, ['repair'])
        self.assertEqual(self.lab.exchanges, [selection.identify(base.ALL, self.before)])
        self.assertEqual(self.service.request('history', dict(id=self.key))['records'], before)
        self.assertTrue(self.loaded())

    def test_policy_only_063_upgrade_of_old_stale_review_can_repair(self):
        # 0.6.3 preserved the old fingerprint and translated only the policy
        # on the first cron tick after a PF change during the 0.6.2 upgrade.
        self.legacy()
        self.relabel()
        state = self.store.read(self.key)
        state['records'][0]['policy_id'] = self.original['policy_id']
        state['review_v2'] = True
        self.store.write(self.key, state)
        self.reused()
        self.lab.fail = ['tunnel_unresponsive'] * 2
        self.success('watchdog')
        self.assertEqual(self.lab.actions, ['repair'])

    def test_previous_activation_without_review_is_insufficient(self):
        self.legacy(reviewed=False)
        self.relabel()
        self.rejected()

    def test_effective_local_alias_change_stops_jobs_even_with_loaded_guard(self):
        self.packet_filter.tables['LOCAL'] += '203.0.113.0/24\n'
        self.assertTrue(self.loaded())
        self.rejected()

    def check_live_change(self):
        # A plausible live ruleset with the same native model hash and guard
        # still needs a new review if its packet handling actually changed.
        current = self.audit(self.service.row(self.key)['active'], self.native('inventory'))
        self.assertTrue(self.loaded())
        self.assertFalse(current['errors'])
        self.assertTrue(current['probe_safe'])
        self.assertEqual(current['policy_id'], self.original['policy_id'])
        self.assertNotEqual(current['protection_id'], self.original['protection_id'])
        self.rejected()
        self.assertEqual(self.store.read(self.key)['protection'], self.original['protection_id'])

    def test_new_live_rule_cannot_reuse_config_hash(self):
        self.packet_filter.lines.append('block out quick on wg7 inet from any to any')
        self.check_live_change()

    def test_changed_live_nat_cannot_reuse_config_hash(self):
        self.packet_filter.nat[-1] = pf.NAT.replace('1024:65535', '49152:65535')
        self.check_live_change()

    def rekey_with_stale_filter(self, *, restore=True, boot=True):
        self.lab.running = False
        self.store.write(self.key, None, True)
        self.packet_filter.lines.append('block out quick on wg7 inet from any to any')
        self.packet_filter.nat[-1] = pf.NAT.replace('1024:65535', '49152:65535')

        def native(op, **args):
            if op != 'reload_guard':
                return self.native(op, **args)
            self.assertEqual(args['guard'], self.shield.plan)
            self.assertEqual(args['routing_hash'], self.packet_filter.inv['routing_hash'])
            self.lab.actions.append(op)
            if restore:
                self.packet_filter.lines.pop()
                self.packet_filter.nat[-1] = pf.NAT
            return {}

        self.service.native = native
        jobs = []
        self.service.spawn = jobs.append
        self.service.tick(boot=boot)
        job, = jobs
        self.assertEqual(self.service.job(job)['action'], 'rekey')
        self.service.worker(job)
        return self.service.job(job)

    def test_boot_reloads_stale_filter_before_rekeying_same_pair(self):
        self.lab.now += self.service.row(self.key)['active']['retention'] * 86400
        self.packet_filter.inv['interfaces'][0]['addresses'] = ['198.51.100.88/24']
        result = self.rekey_with_stale_filter()
        self.assertEqual(result['status'], 'done', result)
        self.assertEqual(self.lab.actions, ['reload_guard', 'apply'])
        self.assertEqual(self.lab.exchanges, [selection.identify(base.ALL, self.before)])
        self.assertEqual(self.lab.values, self.before)
        self.assertFalse(self.store.read(self.key)['records'])

    def test_boot_requires_fresh_proof_after_reload(self):
        self.assertEqual(self.rekey_with_stale_filter(restore=False)['error'], 'manual_review_required')
        self.assertEqual(self.lab.actions, ['reload_guard'])
        self.assertFalse(self.lab.exchanges)
        self.assertEqual(self.store.read(self.key)['protection'], self.original['protection_id'])

    def test_boot_does_not_reload_changed_configuration(self):
        # A foreign rule may leave this profile's policy unchanged. Reload applies it globally.
        self.packet_filter.inv['review_config'] = dict(common=self.packet_filter.inv['routing_hash'])
        self.packet_filter.inv['routing_hash'] = 'c' * 64
        self.assertEqual(self.rekey_with_stale_filter()['error'], 'manual_review_required')
        self.assertFalse(self.lab.actions)
        self.assertFalse(self.lab.exchanges)

    def test_upgrade_captures_boot_policy_from_verified_guard_without_history(self):
        state = self.store.read(self.key)
        state.pop('boot_policy')
        state['records'] = []
        self.store.write(self.key, state)
        jobs = []
        self.service.spawn = jobs.append
        self.service.tick()
        for job in jobs:
            self.service.worker(job)
        self.assertEqual(self.rekey_with_stale_filter()['status'], 'done')
        self.assertEqual(self.lab.actions, ['reload_guard', 'apply'])

    def test_upgrade_does_not_learn_boot_policy_from_stale_rules(self):
        state = self.store.read(self.key)
        state.pop('boot_policy')
        self.store.write(self.key, state)
        self.assertEqual(self.rekey_with_stale_filter()['error'], 'manual_review_required')
        self.assertFalse(self.lab.actions)
        self.assertFalse(self.lab.exchanges)

    def test_boot_respects_revoked_protection(self):
        self.record('normal', 'A', 'leak')
        self.assertEqual(self.rekey_with_stale_filter()['error'], 'routing_conflict')
        self.assertFalse(self.lab.actions)
        self.assertFalse(self.lab.exchanges)

    def test_periodic_rekey_does_not_reload_stale_filter(self):
        self.lab.rows[self.key]['active']['watchdog'] = False
        self.assertEqual(self.rekey_with_stale_filter(boot=False)['error'], 'manual_review_required')
        self.assertFalse(self.lab.actions)
        self.assertFalse(self.lab.exchanges)

    def reject_modified_upgrade(self):
        current = self.audit(self.service.row(self.key)['active'], self.native('inventory'))
        self.assertEqual(current['policy_id'], self.original['policy_id'])
        self.assertNotEqual(current['protection_id'], self.original['protection_id'])
        self.assertFalse(self.status()['audit']['verified'])
        self.service.tick(boot=True)
        self.assertFalse(self.store.read(self.key).get('protection'))
        self.rejected()

    def test_legacy_rejects_direct_client_quick_pass_before_policy(self):
        self.legacy()
        self.packet_filter.lines.insert(4, 'pass in quick on igb1 inet from 192.0.2.10 to any')
        self.reject_modified_upgrade()

    def test_legacy_rejects_unknown_alias_quick_pass_before_policy(self):
        self.legacy('0.6.3')
        self.packet_filter.lines.insert(4, 'pass in quick on igb1 inet from <OTHER> to any')
        self.reject_modified_upgrade()

    def test_legacy_rejects_new_tunnel_block(self):
        self.legacy('0.6.3')
        self.packet_filter.lines.append('block out quick on wg7 inet from any to any')
        self.reject_modified_upgrade()

    def test_legacy_rejects_effective_nat_port_change(self):
        self.legacy()
        self.packet_filter.nat[-1] = pf.NAT.replace('1024:65535', '49152:65535')
        self.reject_modified_upgrade()

    def test_legacy_rejects_preceding_translations_and_dns_redirects(self):
        self.legacy()
        for rule in ('no nat on wg7 inet proto tcp from <MULLVAD_CLIENTS> to any port = 443',
                     'rdr pass on igb1 inet proto udp from 192.0.2.10 to any port = 53 -> 192.0.2.1 port 53',
                     'binat on wg7 inet from 192.0.2.10 to any -> 10.1.1.15'):
            with self.subTest(rule=rule):
                self.packet_filter.nat.insert(3, rule)
                self.reject_modified_upgrade()
                self.packet_filter.nat.pop(3)

    def test_legacy_automatic_ce_firewall_rules_preserve_review(self):
        # CE 26.7 filter.lib.inc, dnsmasq.inc. Source port selectors and
        # (self) destinations are common before the user LAN rules.
        self.legacy('0.6.3')
        self.packet_filter.lines[4:4] = [
            'block drop quick inet proto tcp from any to any port = 0',
            'block drop in quick inet from <virusprot:0> to any',
            'pass in quick on igb1 inet proto tcp from any to (self:4) port = 443',
            'pass in quick on igb1 inet proto udp from any port = 68 to 255.255.255.255 port = 67',
            'pass in quick on igb1 inet proto udp from any port = 68 to (self:1) port = 67',
            'pass out on wg7 route-to (wg7 10.64.0.1) inet from (wg7:1) to any',
            'pass out route-to (igb0 10.1.1.1) inet from (igb0:1) to ! (igb0:network:1)',
            'pass out on enc0 all', 'pass in quick on lo0 all',
        ]
        self.reused()
        self.success('rotate')

    def test_legacy_local_rule_with_external_redirection_requires_review(self):
        self.legacy('0.6.3')
        self.packet_filter.lines.insert(4, 'pass in quick on igb1 route-to (igb0 10.1.1.1) inet from any to (self:1)')
        self.reject_modified_upgrade()

    def test_legacy_wg_route_change_stops_jobs(self):
        self.legacy('0.6.3')
        self.packet_filter.lines.append('pass out on wg7 route-to (igb0 10.1.1.1) inet from (wg7:1) to any')
        self.reject_modified_upgrade()

    def test_legacy_unscoped_egress_route_override_stops_jobs(self):
        self.legacy('0.6.3')
        self.packet_filter.lines.insert(4, f'pass out quick route-to (igb0 10.1.1.1) inet from {pf.SRC} to any')
        self.reject_modified_upgrade()

    def test_legacy_inbound_duplication_stops_jobs(self):
        self.legacy('0.6.3')
        self.packet_filter.lines.insert(4, 'match in on igb1 dup-to (igb0 10.1.1.1) inet from any to any')
        self.reject_modified_upgrade()

    def test_re_enrollment_cannot_resurrect_a_revoked_manual_review(self):
        eng = self.service.engine(self.service.row(self.key))
        eng.revoke_protection()
        eng.persist()
        self.rejected()
        self.lab.fail = []
        self.record('review', 'admin', 'passed')
        self.success('rotate')

    def test_unchanged_protection_applies_to_country_draft_after_history_expiry(self):
        self.lab.now += self.service.row(self.key)['active']['retention'] * 86400
        row = self.lab.rows[self.key]
        row['draft'] = dict(row['active'], entry_countries=['DE'])
        self.reused()
        self.assertTrue(self.status()['pending'])
        self.assertEqual(self.lab.values, self.before)
        row['draft']['local_alias'] = 'CLIENTS6'
        self.assertFalse(self.status()['audit']['verified'])

    def test_approved_uplink_cannot_claim_the_protected_client(self):
        self.packet_filter.inv['interfaces'][0]['addresses'] = ['192.0.2.10/24']
        self.rejected()

    def test_failed_client_check_survives_wan_lease_change(self):
        self.record('down', 'B', 'failed')
        self.packet_filter.inv['interfaces'][0]['addresses'] = ['198.51.100.88/24']
        self.rejected()

    def test_recorded_leak_blocks_both_after_cosmetic_reload(self):
        self.record('silent', 'A', 'leak')
        self.relabel()
        self.rejected()

    def test_passing_retest_on_changed_nat_does_not_clear_original_leak(self):
        self.record('silent', 'A', 'leak')
        self.assertFalse(self.status()['audit']['verified'])
        changed = pf.NAT.replace('1024:65535', '49152:65535')
        self.packet_filter.nat[-1] = changed
        new = self.success('audit')
        self.assertEqual(new['policy_id'], self.original['policy_id'])
        self.record('silent', 'A', 'passed', report=new)
        self.record('review', 'admin', 'passed', report=new)
        self.assertTrue(self.status()['audit']['verified'])
        self.packet_filter.nat[-1] = pf.NAT
        self.rejected()
        self.packet_filter.nat[-1] = changed
        self.assertTrue(self.status()['audit']['verified'])

    def test_unknown_effective_nat_cannot_reuse_old_policy_id(self):
        self.legacy()
        self.packet_filter.nat[-1] = pf.NAT.replace('(wg7:0)', '(igb0:0)')
        self.assertTrue(self.loaded())
        self.rejected()

    def test_cleared_evidence_does_not_leave_reusable_approval(self):
        self.success('clear')
        self.relabel()
        self.success('audit')
        self.rejected()

    def test_withdrawn_review_cannot_reappear_on_relabel(self):
        self.record('review', 'admin', 'untested')
        self.relabel()
        self.rejected()

    def test_withdrawal_survives_return_to_original_labels(self):
        position = self.packet_filter.lines.index(pf.WAN)
        self.relabel()
        self.record('review', 'admin', 'untested', report=self.success('audit'))
        self.packet_filter.lines[position] = pf.WAN
        self.rejected()
        report = self.status()['audit']
        self.assertEqual(report['fingerprint'], self.original['fingerprint'])
        self.assertEqual(report['review'], {'4': ['untested']})

    def test_missing_gateway_pass_blocks_without_blame_on_still_loaded_wan(self):
        self.packet_filter.inv['skip_rules'] = True
        self.packet_filter.inv['gateways'][0]['online'] = False
        self.packet_filter.lines.remove(pf.PASS)
        self.packet_filter.lines.remove(self.shield.policy)
        self.assertEqual(self.status()['audit']['guard_error'], 'probe_path')
        self.rejected()

    def test_unloaded_wan_guard_blocks_both(self):
        self.packet_filter.lines.remove(pf.WAN)
        self.assertFalse(self.loaded())
        self.rejected()

    def check_guard_loss_during_confirmation(self, action):
        self.relabel()
        self.reused()
        check = self.lab.check
        self.lab.fail = ['tunnel_unresponsive'] * 2

        def drop_guard_on_confirmation(*args, **kwargs):
            result = check(*args, **kwargs)
            if not self.lab.fail:
                self.packet_filter.lines.remove(pf.GUARD)
            return result

        self.lab.check = drop_guard_on_confirmation
        job = self.job(action)
        self.assertEqual(job['status'], 'error')
        self.assertEqual(job['error'], 'guard_scope')
        self.assertFalse(self.loaded())
        self.assertEqual(self.lab.values, self.before)
        self.assertFalse(self.lab.actions)
        self.assertFalse(self.lab.exchanges)

    def test_rotate_rechecks_live_guard_after_confirming_outage(self):
        self.check_guard_loss_during_confirmation('rotate')

    def test_watchdog_rechecks_live_guard_after_confirming_outage(self):
        self.check_guard_loss_during_confirmation('watchdog')

    def test_earlier_quick_pass_blocks_both(self):
        self.packet_filter.lines.insert(0, 'pass out quick on igb0 inet all')
        self.assertFalse(self.loaded())
        self.rejected()

    def test_legacy_reassignment_requires_review_of_same_owned_instance(self):
        state = self.store.read(self.key)
        state.pop('relay_binding')
        self.store.write(self.key, state)
        row = self.service.row(self.key)
        self.assertIn('relay_binding', self.service.engine(row).state)
        for key in ('peer', 'server', 'instance', 'interface'):
            with self.subTest(key=key):
                row = self.service.row(self.key)
                row['active'][key] = {'instance': 14, 'interface': 'opt14'}.get(key, base.OTHER)
                self.assertNotIn('relay_binding', self.service.engine(row).state)
        state['records'][0]['time'] = state['last_success'] + 5
        self.store.write(self.key, state)
        self.assertNotIn('relay_binding', self.service.engine(self.service.row(self.key)).state)

    def open_fault(self, result='leak'):
        self.record('silent', 'A', result)
        self.lab.now += 3600
        self.record('review', 'admin', 'passed')
        self.assertFalse(self.status()['audit']['verified'])

    def assert_client_veto(self):
        before = self.store.read(self.key)
        self.assertFalse(self.status()['audit']['verified'])
        self.assertFalse(self.dashboard()['can_rotate'])
        self.rejected()
        state = self.store.read(self.key)
        for key in ('day', 'backoff', 'managed', 'good'):
            self.assertEqual(state.get(key), before.get(key))
        report = self.status()['audit']
        self.assertEqual(report['retests'], [dict(scenario='silent', device='A', family=4)])
        self.assertNotIn('client_checks', self.status())

    def test_leak_retention_and_boot(self):
        self.open_fault()
        self.lab.now += self.service.row(self.key)['active']['retention'] * 86400 - 3600 + 1
        self.assertEqual(self.store.run.parent, self.store.durable.parent)
        self.assertEqual(self.store.run.name, 'run')
        for path in self.store.run.glob('*.json'):
            path.unlink()
        self.service.tick(boot=True)
        self.assert_client_veto()

    def test_leak_history_cap(self):
        self.open_fault()
        for _ in range(198):
            self.lab.now += 60
            self.record('normal', 'A', 'passed')
        self.assertFalse(self.status()['audit']['verified'])
        self.lab.now += 60
        self.record('normal', 'A', 'passed')
        self.assertEqual(len(self.store.read(self.key)['records']), 200)
        self.assert_client_veto()

    def test_clear_and_admin_only_do_not_resolve_failed_client_test(self):
        self.open_fault('failed')
        self.success('clear')
        self.assertFalse(self.service.request('history', dict(id=self.key))['records'])
        self.lab.now += 60
        self.record('review', 'admin', 'passed')
        self.assert_client_veto()

    def test_correct_retest_allows_rotation(self):
        self.open_fault()
        self.record('silent', 'A', 'passed')
        self.record('review', 'admin', 'passed')
        self.assertTrue(self.status()['audit']['verified'])
        self.assertTrue(self.dashboard()['can_rotate'])
        self.assertTrue(self.success('rotate')['verified'])

    def test_retest_needs_device_scenario_and_same_path_even_at_same_time(self):
        self.open_fault()
        self.record('silent', 'A', 'passed')
        self.record('silent', 'A', 'failed')
        self.record('silent', 'B', 'passed')
        self.record('silent', 'A', 'untested')
        self.record('restored', 'A', 'passed')
        self.record('review', 'admin', 'passed')
        self.relabel()
        self.assert_client_veto()
        self.lab.fail = []
        self.record('silent', 'A', 'passed', report=self.success('audit'))
        self.record('review', 'admin', 'passed', report=self.success('audit'))
        self.assertTrue(self.success('rotate')['verified'])

    def test_open_fault_survives_nat_return_after_clear_and_dhcp_change(self):
        self.open_fault()
        self.success('clear')
        self.packet_filter.nat[-1] = pf.NAT.replace('1024:65535', '49152:65535')
        report = self.success('audit')
        self.record('silent', 'A', 'passed', report=report)
        self.record('review', 'admin', 'passed', report=report)
        self.assertTrue(self.status()['audit']['verified'])
        self.packet_filter.nat[-1] = pf.NAT
        self.packet_filter.inv['interfaces'][0]['addresses'] = ['198.51.100.88/24']
        self.record('review', 'admin', 'passed', report=self.success('audit'))
        self.assert_client_veto()

    def test_guard_down_different_path_test_cannot_clear_previous_leak(self):
        self.packet_filter.inv['skip_rules'] = True
        self.packet_filter.inv['gateways'][0]['online'] = False
        previous = self.packet_filter.lines.copy()
        self.packet_filter.lines.remove(pf.PASS)
        self.packet_filter.lines.remove(self.shield.policy)
        self.record('down', 'B', 'leak', report=self.success('audit'))
        self.success('clear')
        self.packet_filter.inv['gateways'][0]['online'] = True
        self.packet_filter.lines[:] = previous
        self.record('review', 'admin', 'passed', report=self.success('audit'))
        self.assertFalse(self.status()['audit']['verified'])
        self.record('down', 'B', 'passed', report=self.success('audit'))
        self.assertTrue(self.status()['audit']['verified'])
        self.packet_filter.inv['gateways'][0]['online'] = False
        self.packet_filter.lines.remove(pf.PASS)
        self.packet_filter.lines.remove(self.shield.policy)
        self.assertEqual(self.success('audit')['retests'], [dict(scenario='down', family=4, device='B')])

    def test_notification_draft_retains_active_legacy_review_without_promotion(self):
        self.legacy('0.6.3')
        self.relabel()
        row = self.lab.rows[self.key]
        row['draft'] = dict(row['active'], notify_channels=['native'])
        before = self.store.read(self.key)
        runtime = dict(matches=True, quantum=True, quantum_suite='ML-KEM-1024 + HQC-256',
                       loaded_endpoint='8.8.8.1:3015')
        with patch.object(self.lab, 'snapshot', return_value=runtime):
            state = self.status()
        self.assertEqual(state['active_review']['review_basis'], 'protection')
        self.assertFalse(state['audit']['verified'])
        self.assertEqual(state['actions']['rotate'], '')
        self.assertEqual(state['actions']['repair'], 'draft_pending')
        self.assertEqual(state['actions']['manual'], 'draft_pending')
        self.assertEqual(self.dashboard()['rotate_block'], 'draft_pending')
        self.assertEqual(before, self.store.read(self.key))
        self.assertTrue(self.success('rotate')['verified'])
        self.assertEqual(self.service.row(self.key)['active']['notify_channels'], [])

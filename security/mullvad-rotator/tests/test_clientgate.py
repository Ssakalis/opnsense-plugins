"""Client quarantine with a real PF parser, separate hook, state and disk lifetimes."""
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import test_managed
import test_routing as fw
import clientgate
import routing
from storage import Store

TCP = ('all tcp 93.184.216.34:443 <- 192.0.2.10:53510   ESTABLISHED:ESTABLISHED\n'
       '   [512 + 17]  [65000 + 4]\n'
       '   age 00:01:10, expires in 23:59:50, 2:2 pkts, 102:204 bytes\n'
       '   id: 0123456789abcdef creatorid: 5a4b3c2d route-to: 10.64.0.1@wg7\n'
       '   origif: igb1\n')
DNS = ('all udp 10.67.9.4:21314 (192.0.2.10:6432) -> 10.64.0.1:53    MULTIPLE:SINGLE\n'
       '   id: 9876543210fedcba creatorid: 5a4b3c2d\n   origif: wg7\n')
V6 = ('igb1 udp 2001:db8:3::1[53] <- 2001:db8:2::10[58912]    MULTIPLE:SINGLE\n'
      '   id: 0111111111111111 creatorid: 5a4b3c2d\n')
CONTROL = TCP.replace('192.0.2.10', '192.0.2.100').replace('0123456789abcdef', '0123456789abcdee')
PROBE = TCP.replace('192.0.2.10', fw.SRC).replace('0123456789abcdef', '0123456789abcdea')
TOKEN = 'd' * 32


class ClientGate(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.store = Store(directory / 'conf', directory / 'run')
        self.e = SimpleNamespace(key=fw.LABEL, store=self.store, inspect=self.inspect, native=self.native)
        self.gate = clientgate.ClientGate(self.e, self.pf)
        self.failure = None
        self.skip = False
        self.calls = []
        self.states = [CONTROL, TCP, PROBE, DNS]
        self.fixture = test_managed.ManagedGuard()
        self.fixture.setUp()
        self.f = self.fixture.f
        self.start(self.fixture.plan)

    def start(self, guard):
        self.f.lines.insert(0, 'scrub in all fragment reassemble')
        self.f.inv.update(guards={fw.LABEL: guard}, revision='rev1',
                          clients=[dict(uuid='p', serverport=51820, serveraddress='192.0.2.123', pubkey='test')])
        self.e.row = dict(guard=guard)
        self.e.p = self.f.p
        self.job = dict(gate=TOKEN, fingerprint=routing.audit(self.f.p, self.inspect(), self.pf)['fingerprint'],
                        phase='prepared')
        self.original = self.f.lines.copy()

    def inspect(self):
        gates = {fw.LABEL: self.store.read(self.gate.key)} if self.gate.pending() else {}
        return self.f.inv | dict(client_gates=gates)

    def native(self, op, **args):
        self.assertEqual(op, 'reload_gate')
        self.assertEqual(self.inspect()['client_gates'][fw.LABEL], args['marker'])
        self.assertEqual(args['revision'], self.f.inv['revision'])
        self.assertEqual(args['guard'], self.e.row['guard'])
        self.render()
        if self.failure == 'lost':
            raise TimeoutError()

    def render(self):
        record = self.store.read(self.gate.key)
        self.calls.append(record['phase'])
        if self.failure == 'ignore':
            return
        self.f.lines = self.original.copy()
        if record['phase'] == 'hold':
            for addr in record['sources']:
                family = 'inet6' if ':' in addr else 'inet'
                tag = clientgate.label(fw.LABEL, record['token'], addr)
                line = f'block drop in quick on igb1 {family} from {addr} to any label "{tag}"'
                self.f.lines.insert(1, line)
                reverse = clientgate.label(fw.LABEL, record['token'], addr, reverse=True)
                self.f.lines.insert(2, f'block drop in quick {family} from any to {addr} label "{reverse}"')
        if self.failure == 'partial':
            self.f.lines.pop(1)
        if self.failure == 'shadow':
            self.f.lines.insert(0, 'pass in quick on igb1 inet proto udp from 192.0.2.10 to any')
        if self.failure == 'wan':
            self.f.lines.remove(fw.WAN)

    def pf(self, *args):
        if args == ('-v', '-s', 'Interfaces'):
            listing = self.f.pf(*args)
            return listing.replace('igb1\n', 'igb1 (skip)\n') if self.skip else listing
        if args == ('-si',):
            return f'Status: Enabled for 3 days\nState Table    Total    Rate\n  current entries            {len(self.states)}   \n'
        if args == ('-vvss',):
            return '' if self.failure == 'truncated' else ''.join(self.states)
        if args[:3] == ('-k', 'id', '-k'):
            self.assertTrue(self.gate.pending())
            self.assertIn('block drop in quick on igb1', self.f.lines[1])
            self.calls.append(args[3])
            if self.failure != 'survives':
                self.states = [s for s in self.states if args[3].split('/')[0] not in s]
            return ''
        return self.fixture.pf(*args) if self.f is self.fixture.f else self.f.pf(*args)

    def dual(self):
        f = self.f = fw.StaticChecks()
        f.setUp()
        f.inv.update(supported=True, enabled=True)
        for alias in f.inv['aliases'][:2]:
            addr = f.tables[alias['name']].splitlines()[0]
            f.tables[alias['name']] = addr
            alias['hosts'] = [addr]
        guard = dict(sources=['192.0.2.10', '2001:db8:2::10'], lan='lan', uplinks=['wan', 'wan2'])
        f.lines[:0] = ['match in on igb1 inet from 192.0.2.10 to any tag ' + fw.TAG,
                       'match in on igb1 inet6 from 2001:db8:2::10 to any tag ' + fw.TAG,
                       fw.WAN.replace('inet', 'inet6'), fw.WAN2.replace('inet', 'inet6')]
        self.start(guard)
        self.states.append(V6)

    def test_persistent_hold_before_exact_state_removal_and_verified_release(self):
        self.gate.arm(self.job, self.inspect())
        self.assertEqual(self.calls, ['hold', '0123456789abcdef/5a4b3c2d', '9876543210fedcba/5a4b3c2d'])
        self.assertEqual(self.states, [CONTROL, PROBE])
        self.assertEqual(self.gate.status(None), 'loaded')
        self.gate.arm(self.job, self.inspect())
        self.assertEqual(len(self.calls), 3)
        before = self.store.path(self.gate.key, False).read_bytes()
        self.gate = clientgate.ClientGate(self.e, self.pf)
        self.f.lines = []
        self.assertEqual(self.gate.status(None), 'unconfirmed')
        self.render()  # boot filter rebuilt independently of the worker
        self.gate.check(self.job, self.inspect())
        self.assertEqual(before, self.store.path(self.gate.key, False).read_bytes())
        with self.assertRaisesRegex(ValueError, 'gate_unconfirmed'):
            self.gate.release(dict(self.job, phase='applied'), self.inspect())
        self.job['phase'] = 'opening'
        self.gate.release(self.job, self.inspect())
        self.assertEqual(self.f.lines, self.original)
        self.assertEqual(self.gate.status(None), 'absent')
        self.gate.release(self.job, self.inspect())
        self.assertEqual(self.calls.count('opening'), 1)

    def test_complete_dual_source_guard_and_each_wan(self):
        self.dual()
        self.gate.arm(self.job, self.inspect())
        self.assertEqual(self.states, [CONTROL, PROBE])
        self.assertEqual(self.gate.status(None), 'loaded')
        for line in list(self.f.lines):
            if line.startswith('block drop in quick') or ' tagged ' in line:
                i = self.f.lines.index(line)
                self.f.lines.pop(i)
                self.assertEqual(self.gate.status(None), 'unconfirmed', line)
                self.f.lines.insert(i, line)
        self.gate.release(dict(self.job, phase='opening'), self.inspect())
        self.assertEqual(self.f.lines, self.original)

    def test_both_wan_orders_require_unique_filtered_bindings_before_hold(self):
        self.dual()
        plan = self.e.row['guard']
        for order in (['wan', 'wan2'], ['wan2', 'wan']):
            plan['uplinks'] = self.f.p['uplinks'] = order
            for device in ('igb0', 'igb2'):
                for replacement in ('', device + ' (skip)\n', device + '\n' + device + '\n',
                                    device + ' (unknown)\n', 'igb9\n'):
                    with self.subTest(order=order, device=device, replacement=replacement):
                        def pf(*args):
                            result = self.pf(*args)
                            if args == ('-v', '-s', 'Interfaces'):
                                return result.replace(device + '\n', replacement)
                            return result

                        self.gate.pf = pf
                        report = routing.audit(self.f.p, self.inspect(), pf)
                        self.assertTrue(report['errors'])
                        self.assertFalse(report['probe_safe'])
                        self.assertIsNone(report['guard_plan'])
                        self.assertFalse(routing.guard_loaded(fw.LABEL, plan, self.inspect(), pf))
                        self.assertFalse(routing.probe_safe(self.f.p, self.inspect(), fw.SRC, pf))
                        self.job['fingerprint'] = report['fingerprint']
                        with self.assertRaisesRegex(ValueError, 'gate_scope'):
                            self.gate.arm(self.job, self.inspect())
                        self.assertFalse(self.gate.pending())
                        self.assertEqual(self.calls, [])

    def test_filter_loss_on_hold_reload_never_kills_a_state_or_releases(self):
        self.dual()

        def pf(*args):
            output = self.pf(*args)
            if self.calls and args == ('-v', '-s', 'Interfaces'):
                return output.replace('igb2\n', 'igb2 (skip)\n')
            return output

        self.gate.pf = pf
        with self.assertRaisesRegex(ValueError, 'gate_scope'):
            self.gate.arm(self.job, self.inspect())
        self.assertEqual(self.gate.status(None), 'unconfirmed')
        with self.assertRaisesRegex(ValueError, 'gate_scope'):
            self.gate.release(dict(self.job, phase='opening'), self.inspect())
        self.assertEqual(self.store.read(self.gate.key)['phase'], 'hold')
        self.assertEqual(self.calls, ['hold'])
        self.assertEqual(self.states, [CONTROL, TCP, PROBE, DNS, V6])

    def test_all_local_addresses_are_ineligible_on_any_interface(self):
        self.dual()
        inv = self.f.inv
        for iface in inv['interfaces']:
            for address in ('192.0.2.10/24', '2001:0DB8:0002:0:0:0:0:10/64'):
                with self.subTest(iface=iface['id'], address=address):
                    iface['addresses'] = [address]
                    with self.assertRaisesRegex(ValueError, 'gate_scope'):
                        self.gate.arm(self.job, self.inspect())
            iface['addresses'] = []
        for vip in ('192.0.2.10', '::ffff:192.0.2.10', '2001:db8:2::10', 'corrupt'):
            inv['local_addresses'] = [vip]
            with self.assertRaisesRegex(ValueError, 'gate_scope'):
                self.gate.arm(self.job, self.inspect())
        inv['local_addresses'] = ['192.0.2.1/24', '2001:db8:2::1/64']
        inv['servers'].append(dict(uuid='second', tunneladdress=['192.0.2.10/32']))
        with self.assertRaisesRegex(ValueError, 'gate_scope'):
            self.gate.arm(self.job, self.inspect())
        self.assertEqual(self.calls, [])
        self.assertFalse(self.gate.pending())
        inv['servers'][-1]['tunneladdress'] = ['192.0.2.100/32']
        self.gate.arm(self.job, self.inspect())
        self.assertEqual(self.states, [CONTROL, PROBE])
        self.assertEqual(self.gate.status(None), 'loaded')

    def test_dhcp_during_state_read_prevents_first_removal(self):
        self.dual()

        def pf(*args):
            data = self.pf(*args)
            if args == ('-vvss',):
                self.f.inv['interfaces'][1]['addresses'] = ['192.0.2.10/24']
            return data

        self.gate.pf = pf
        with self.assertRaisesRegex(ValueError, 'gate_scope'):
            self.gate.arm(self.job, self.inspect())
        self.assertEqual(self.calls, ['hold'])
        self.assertEqual(self.states, [CONTROL, TCP, PROBE, DNS, V6])
        self.assertEqual(self.gate.status(None), 'unconfirmed')

    def test_new_vip_stops_further_state_removals(self):
        self.dual()

        def pf(*args):
            data = self.pf(*args)
            if args[0] == '-k':
                self.f.inv['local_addresses'] = ['2001:0db8:2:0::10']
            return data

        self.gate.pf = pf
        with self.assertRaisesRegex(ValueError, 'gate_scope'):
            self.gate.arm(self.job, self.inspect())
        self.assertEqual(self.calls, ['hold', '0123456789abcdef/5a4b3c2d'])
        self.assertEqual(self.states, [CONTROL, PROBE, DNS, V6])
        self.assertEqual(self.gate.status(None), 'unconfirmed')

    def test_partial_or_ambiguous_reload_precedes_state_effects(self):
        self.dual()
        for failure in ('partial', 'shadow', 'ignore', 'wan', 'lost'):
            with self.subTest(failure=failure):
                self.failure = failure
                self.f.lines = self.original.copy()
                self.store.write(self.gate.key, None)
                with self.assertRaises(ValueError):
                    self.gate.arm(self.job, self.inspect())
                self.assertEqual(self.gate.status(None), 'unconfirmed')
                self.assertEqual(self.states, [CONTROL, TCP, PROBE, DNS, V6])
                self.assertTrue(self.gate.pending())

    def test_empty_kernel_reply_is_not_an_empty_table(self):
        self.failure = 'truncated'
        with self.assertRaisesRegex(ValueError, 'gate_states'):
            self.gate.arm(self.job, self.inspect())
        self.assertEqual(self.gate.status(None), 'unconfirmed')
        self.assertEqual(self.states, [CONTROL, TCP, PROBE, DNS])

    def test_skipped_pf_or_nat_implicit_pass_never_touches_states(self):
        self.skip = True
        with self.assertRaisesRegex(ValueError, 'gate_scope'):
            self.gate.arm(self.job, self.inspect())
        self.skip = False
        self.f.nat.insert(0, 'rdr pass on igb1 inet from any to any -> 10.64.0.1')
        with self.assertRaisesRegex(ValueError, 'gate_scope'):
            self.gate.arm(self.job, self.inspect())
        self.assertFalse(self.calls)

    def test_ownership_safety_and_limits(self):
        with patch.object(self.store, 'write', side_effect=OSError('full')), self.assertRaises(OSError):
            self.gate.arm(self.job, self.inspect())
        self.assertFalse(self.calls)
        self.states[1] = TCP.replace('origif: igb1', 'origif: igb2')
        with self.assertRaisesRegex(ValueError, 'gate_states'):
            self.gate.arm(self.job, self.inspect())
        self.assertEqual(self.calls, ['hold'])
        self.gate.release(self.job, self.inspect())
        self.states[1] = TCP
        self.failure = 'survives'
        with self.assertRaisesRegex(ValueError, 'gate_states'):
            self.gate.arm(self.job, self.inspect())
        self.assertEqual(self.gate.status(None), 'unconfirmed')
        self.states = [CONTROL, PROBE]
        with self.assertRaisesRegex(ValueError, 'gate_unconfirmed'):
            self.gate.release(dict(self.job, gate='a' * 32, phase='opening'), self.inspect())
        self.f.tables['MULLVAD_CLIENTS'] = '192.0.2.12'
        self.assertEqual(self.gate.status(None), 'unconfirmed')
        self.assertTrue(self.gate.pending())

    def test_unparseable_ambiguous_or_incomplete_state_tables_are_not_empty(self):
        for text in (None, 'unreadable', TCP.split('   id:')[0], TCP.replace('abcdef', 'xyz'),
                     TCP + TCP, TCP[:-1], TCP.replace('<-', '->'), DNS.replace('192.0.2.10', '??'),
                     DNS.replace('10.67.9.4', '192.0.2.10'),
                     ''.join(TCP.replace('0123456789abcdef', f'{n:016x}') for n in range(1, 130))):
            with self.assertRaisesRegex(ValueError, 'gate_states'):
                clientgate.state_ids(text, ['192.0.2.10'], 'igb1', {'wg7'})

    def test_uncertain_release_can_resume_only_its_own_opening(self):
        self.gate.arm(self.job, self.inspect())
        self.job['phase'] = 'opening'
        self.failure = 'ignore'
        with self.assertRaisesRegex(ValueError, 'gate_unconfirmed'):
            self.gate.release(self.job, self.inspect())
        self.assertEqual(self.gate.status(None), 'unconfirmed')
        self.failure = 'lost'
        with self.assertRaisesRegex(ValueError, 'gate_unconfirmed'):
            self.gate.release(self.job, self.inspect())
        self.assertTrue(self.gate.pending())
        self.assertEqual(self.f.lines, self.original)
        self.gate.release(self.job, self.inspect())
        self.assertFalse(self.gate.pending())
        self.assertEqual(self.calls.count('opening'), 2)

    def test_pq_reboot_can_reclose_exact_opening_before_negotiation(self):
        for fail in ('ignore', 'lost'):
            with self.subTest(fail=fail):
                self.job['phase'] = 'prepared'
                self.gate.arm(self.job, self.inspect())
                self.job['phase'] = 'opening'
                self.failure = fail
                with self.assertRaisesRegex(ValueError, 'gate_unconfirmed'):
                    self.gate.release(self.job, self.inspect())
                self.failure = None
                self.job['phase'] = 'resuming'
                with self.assertRaisesRegex(ValueError, 'gate_unconfirmed'):
                    self.gate.arm(dict(self.job, gate='a'*32), self.inspect())
                self.gate.arm(self.job, self.inspect())
                self.assertEqual(self.gate.status(None), 'loaded')
                self.gate.release(dict(self.job, phase='opening'), self.inspect())

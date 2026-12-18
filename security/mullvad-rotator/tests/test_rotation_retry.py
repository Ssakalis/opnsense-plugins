"""Reproduce shortlist starvation through the real selection and transaction code."""
import copy
import random
import unittest

import test_engine as base
from test_selection import row, A, B
import catalog
import selection


class RotationRetry(unittest.TestCase):
    def start(self, exit_fault=False, **filters):
        f = base.Transaction()
        f.setUp()
        self.addCleanup(f.doCleanups)
        count = 9 if exit_fault else 2
        self.pool = catalog.parse([row(i, 'de', provider='A') for i in range(1, count + 1)] +
                                  [row(i, 'ch', provider='B') for i in range(count + 1, 12)])
        f.lab.load = lambda now, allow_stale=False: dict(version=f.lab.version, relays=self.pool, fetched=now)
        f.service.kwargs['rng'] = random.Random(314)
        policy = dict(different_providers=True, entry_countries=['DE'], exit_countries=['CH'], attempts=2)
        if exit_fault:
            policy['preferred_hosts'] = [self.pool[9]['hostname']]
        else:
            f.lab.measure = lambda p, inv, entries, now: {
                r['hostname']: dict(time=now, ms=10 if r['hostname'] == A else 20,
                                    sent=3, received=3, loss=0, jitter=0) for r in entries}
        self.assertEqual(selection.summary(self.pool, policy)['pairs'], 18)
        self.assertTrue(f.edit(**(policy | filters))['ok'])
        f.setup_review()
        if not exit_fault:
            f.act('measure')
        ranked = f.act('preview')['ranked']
        self.assertEqual(len(ranked), 5)
        if exit_fault:
            self.assertEqual({r['exit'] for r in ranked}, {self.pool[9]['hostname']})
        else:
            self.assertEqual({r['entry'] for r in ranked}, {A})
        return f

    def test_failed_entry_or_exit_reranks_all_18_pairs(self):
        for fault in ('tunnel_unresponsive', 'exit_mismatch'):
            with self.subTest(fault=fault):
                f = self.start(exit_fault=fault == 'exit_mismatch')
                f.lab.fail = [fault, None]
                self.assertTrue(f.act('activate')['verified'])
                first, restored, retry = [selection.identify(self.pool, v) for v in f.lab.attempts]
                self.assertEqual(restored, (A, A))
                if fault == 'exit_mismatch':
                    self.assertEqual((first[1], retry[1]), tuple(r['hostname'] for r in self.pool[9:]))
                else:
                    self.assertEqual((first[0], retry[0]), (A, B))
                self.assertIn('|'.join(first), f.eng().state['blocked'])
                self.assertEqual(f.eng().state['history'][-2]['rollback'], 'exit_confirmed')
                self.doCleanups()

    def test_single_eligible_entry_and_banned_alternatives_stay_excluded(self):
        for banned in (False, True):
            with self.subTest(banned=banned):
                f = self.start(entry_hosts=[] if banned else [A])
                if banned:
                    engine = f.eng()
                    engine.state['blocked'] = {B + '|' + r['hostname']: f.lab.now + 600 for r in self.pool[2:]}
                    engine.persist()
                f.lab.fail = ['tunnel_unresponsive', None]
                f.act('activate')
                first, _, retry = [selection.identify(self.pool, v) for v in f.lab.attempts]
                self.assertEqual(first[0], A)
                self.assertEqual(retry[0], A)
                self.assertNotEqual(first, retry)
                self.doCleanups()

    def test_scheduled_retry_measures_only_eligible_entries_and_books_once(self):
        f = self.start()
        f.act('activate')
        f.lab.now += 86400
        f.lab.attempts.clear()
        additions = catalog.parse([row(i, 'de', provider='A') for i in (12, 13)])
        self.pool.extend(additions)
        f.lab.version = 'new'
        banned = additions[-1]['hostname']
        eng = f.eng()
        eng.state['blocked'] = {banned + '|' + r['hostname']: f.lab.now + 600
                                for r in self.pool if r['country_code'] == 'CH'}
        eng.persist()
        # A second native profile is visible in every inventory check. The
        # model fixture rejects any write not addressed to the first instance.
        second = copy.deepcopy(f.lab.rows[f.key])
        second['id'] = base.OTHER
        for key in ('active', 'draft'):
            second[key].update(id=base.OTHER, instance=4, interface='opt4', source_alias='CONTROL',
                               server='67710000-0000-4000-8000-000000000001',
                               peer='67710000-0000-4000-8000-000000000002')
        f.lab.rows[base.OTHER] = copy.deepcopy(second)
        f.service.kwargs['audit'] = lambda p, inv: (
            dict(sources=['10.0.0.44/32']) if p['id'] == base.OTHER else f.lab.audit(p, inv))
        measured = []

        def measure(p, inv, candidates, now):
            measured.extend(r['hostname'] for r in candidates)
            return {r['hostname']: dict(ms=10 * (i + 1), time=now, sent=3, received=3, loss=0)
                    for i, r in enumerate(candidates)}

        f.lab.measure = measure
        f.lab.fail = ['tunnel_unresponsive', None]
        self.assertTrue(f.act('scheduled')['verified'])
        self.assertNotIn(banned, measured)
        self.assertEqual(len(measured), 2)
        first, _, retry = [selection.identify(self.pool, v) for v in f.lab.attempts]
        self.assertEqual([first[0], retry[0]], measured)
        self.assertEqual(len(f.eng().state['success']), 2)
        with self.assertRaisesRegex(ValueError, 'already_ran'):
            f.act('scheduled')
        self.assertEqual(len(f.lab.attempts), 3)
        self.assertEqual(f.lab.rows[base.OTHER], second)

    def test_mixed_failures_prioritize_the_latest_failed_hop(self):
        f = self.start(attempts=3, preferred_hosts=['ch-xxx-wg-003'])
        f.lab.fail = ['exit_mismatch', None, 'tunnel_unresponsive', None]
        self.assertTrue(f.act('activate')['verified'])
        first, _, second, _, third = [selection.identify(self.pool, v) for v in f.lab.attempts]
        self.assertNotEqual(first[1], second[1])
        self.assertNotIn(third[0], (first[0], second[0]))
        self.assertNotIn(third[1], (first[1], second[1]))

    def test_no_retry_after_changed_revision_catalog_or_missing_restore_confirmation(self):
        for fault in ('revision_conflict', 'catalog_changed', 'path_only', 'interface_down', 'runtime_peer'):
            with self.subTest(fault=fault):
                f = self.start()
                check = f.lab.check

                def checked(*args, **kwargs):
                    result = check(*args, **kwargs)
                    if len(f.lab.attempts) == 2:
                        if fault == 'revision_conflict':
                            f.lab.rev += 1
                        if fault == 'catalog_changed':
                            f.lab.version = 'changed'
                        if fault == 'path_only':
                            result['exit_status'] = 'unchecked'
                    return result

                f.lab.check = checked
                failure = fault if fault in ('interface_down', 'runtime_peer') else 'tunnel_unresponsive'
                f.lab.fail = [failure, None]
                with self.assertRaisesRegex(ValueError, failure if fault == 'path_only' else fault):
                    f.act('activate')
                self.assertEqual(len(f.lab.attempts), 2)
                self.assertEqual(f.lab.values, base.BASE)
                self.doCleanups()

    def scheduled_failures(self, first, second, *, many_entries=False, sparse=False, seed=2):
        f = self.start(exit_fault=many_entries, attempts=3)
        f.edit(preferred_hosts=[])
        for relay in self.pool:
            relay['active'] = False
        self.pool.extend(catalog.parse([row(12, provider='A'), row(13, 'ch', provider='B')]))
        f.lab.version = 'initial'
        f.setup_review()
        self.assertTrue(f.act('activate')['verified'])
        old = f.lab.values.copy()
        f.lab.now += 86400
        f.lab.attempts.clear()
        for relay in self.pool:
            relay['active'] = True
        f.lab.version = 'follow'
        if sparse:
            # Three independent pairs remain. A fourth apparent entry shares
            # the exits' provider, including a different case and whitespace.
            self.pool.extend(catalog.parse([row(14, provider='A'), row(15, provider=' b ')]))
            entries = [A, B, self.pool[-2]['hostname']]
            exits = [r['hostname'] for r in self.pool[2:11]]
            allowed = set(zip(entries, exits))
            eng = f.eng()
            eng.state['blocked'] = {a + '|' + b: f.lab.now + 600 for a in entries for b in exits
                                    if (a, b) not in allowed}
            eng.persist()
            current = selection.identify(self.pool, old)
            self.assertEqual({r['hostname'] for r in selection.candidates(
                self.pool, eng.p, current, blocked=eng.state['blocked'], now=f.lab.now)}, set(entries))
        f.lab.measure = lambda p, inv, entries, now: {
            r['hostname']: dict(time=now, ms=10, sent=3, received=3, loss=0, jitter=0)
            for r in entries}
        f.service.kwargs['rng'] = random.Random(seed)
        f.lab.fail = [first, None, second, None]
        write, reservations = f.store.write, []

        def observe(key, data, volatile=False):
            if key == f.key and not volatile and data.get('day') != f.store.read(key).get('day'):
                reservations.append(data['day'])
            write(key, data, volatile)

        f.store.write = observe
        self.assertTrue(f.act('scheduled')['verified'])
        self.assertEqual(len(f.lab.attempts), 5)
        self.assertEqual(f.lab.attempts[1::2], [old, old])
        self.assertEqual(len(reservations), 1)
        attempts = [selection.identify(self.pool, v) for v in f.lab.attempts[::2]]
        self.assertEqual(len(set(attempts)), 3)
        self.assertTrue(all('|'.join(pair) in f.eng().state['blocked'] for pair in attempts[:2]))
        if sparse:
            self.assertEqual(set(attempts), allowed)
        return attempts

    def test_scheduled_mixed_failures_with_only_one_eligible_third_pair(self):
        faults = ('tunnel_unresponsive', 'exit_mismatch')
        for seed in (2, 8, 21, 76):
            for first, second in (faults, faults[::-1]):
                with self.subTest(first=first, seed=seed):
                    self.scheduled_failures(first, second, sparse=True, seed=seed)

    def test_no_swap_excludes_the_only_reverse_pair_after_rollback(self):
        for no_swap in (True, False):
            with self.subTest(no_swap=no_swap):
                f = self.start()
                hosts = [A, self.pool[2]['hostname']]
                f.edit(entry_countries=['DE', 'CH'], exit_countries=['DE', 'CH'],
                       entry_hosts=hosts, exit_hosts=hosts, no_swap=no_swap)
                f.setup_review()
                f.lab.fail = ['exit_mismatch', None]
                if no_swap:
                    with self.assertRaisesRegex(ValueError, 'exit_mismatch'):
                        f.act('activate')
                    self.assertEqual(len(f.lab.attempts), 2)
                else:
                    self.assertTrue(f.act('activate')['verified'])
                    first, _, retry = [selection.identify(self.pool, v) for v in f.lab.attempts]
                    self.assertEqual(first[::-1], retry)
                self.assertEqual(f.lab.attempts[1], base.BASE)

    def test_mixed_exit_and_entry_faults(self):
        first, second, third = self.scheduled_failures('exit_mismatch', 'tunnel_unresponsive')
        self.assertNotEqual(first[1], second[1])
        self.assertNotEqual(second[0], third[0])
        self.assertNotEqual(first[1], third[1])

    def test_mixed_entry_and_exit_faults(self):
        first, second, third = self.scheduled_failures('tunnel_unresponsive', 'exit_mismatch', many_entries=True)
        self.assertNotEqual(first[0], second[0])
        self.assertNotEqual(second[1], third[1])
        self.assertNotEqual(first[0], third[0])

    def test_repeat_faults_stay_with_their_role(self):
        for fault, role in (('exit_mismatch', 1), ('tunnel_unresponsive', 0)):
            with self.subTest(fault=fault):
                attempts = self.scheduled_failures(fault, fault, many_entries=role == 0)
                self.assertEqual(len({pair[role] for pair in attempts}), 3)
                self.doCleanups()

    def test_only_one_pair_left_then_no_retry(self):
        f = self.start(attempts=3)
        f.edit(entry_hosts=[A], exit_hosts=[self.pool[2]['hostname']])
        f.setup_review()
        f.lab.fail = ['exit_mismatch', None]
        with self.assertRaisesRegex(ValueError, 'exit_mismatch'):
            f.act('activate')
        self.assertEqual(len(f.lab.attempts), 2)
        self.assertEqual(f.lab.values, base.BASE)

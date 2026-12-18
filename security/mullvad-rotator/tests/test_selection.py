"""Offline fixtures model the public wg-tools JSON shape. No real relay keys or traffic."""
import base64
import gzip
import io
import json
import random
import ssl
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src/opnsense/scripts/MullvadRotator'))
import catalog
import selection

NOW = 9_000_000
DAY = 86400
WORLD = dict(entry_mode='exclude', exit_mode='exclude', entry_countries=[], exit_countries=[])


def row(n, cc='de', **kwargs):
    # Synthetic public literals required for strict validation, never dialled.
    return dict({
        'type': 'wireguard', 'hostname': f'{cc}-xxx-wg-{n:03}',
        'country_code': cc, 'country_name': 'Example', 'city_code': 'xxx',
        'city_name': 'Sample, XX', 'provider': 'Provider-' + str(n % 2),
        'active': True, 'owned': n % 2 == 0,
        'ipv4_addr_in': '8.8.8.' + str(n), 'ipv6_addr_in': '2001:4860::' + str(n),
        'pubkey': base64.b64encode(bytes([n]) * 32).decode(),
        'multihop_port': 3000 + n
    }, **kwargs)


FIXTURE = [row(1), row(2), row(3, 'ch'), row(4, 'at'), row(5, 'us'), row(6, 'jp'),
           row(7, 'au'), row(8, 'ar'), row(9, 'za'), row(10, 'de', active=False)]
A, B, C, D, E, F, G, H, I, OFF = [r['hostname'] for r in FIXTURE]


class Reply(io.BytesIO):
    def __init__(self, rows=FIXTURE, *, data=None, status=200, encoding='identity', url=catalog.URL):
        super().__init__(json.dumps(rows).encode() if data is None else data)
        self.headers = {'Content-Encoding': encoding}
        self.status, self.url = status, url

    def geturl(self):
        return self.url


class Transport:
    calls = 0

    def open(self, request, timeout):
        self.calls += 1
        self.request, self.timeout = request, timeout
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


class CatalogTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.transport = Transport()
        self.client = catalog.Catalog(directory.name, self.transport)

    def download(self, response, now=NOW):
        self.transport.response = response
        return self.client.refresh(now)

    def test_worldwide_inactive_non_wg_optional_unknown(self):
        rows = FIXTURE + [row(11, 'ng', owned=None, provider=None, city_name=None), {'type': 'bridge'}]
        data = self.download(Reply(rows))
        self.assertEqual(len(data['relays']), 11)
        self.assertEqual(data['rejected'], 0)
        self.assertFalse(data['relays'][9]['active'])
        self.assertIsNone(data['relays'][-1]['owned'])
        self.assertEqual(self.transport.request.full_url, catalog.URL)
        self.assertEqual(self.transport.timeout, 10)
        self.assertEqual(self.client.cache.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.client.load(NOW + 1), data)

    def test_stboot_requires_explicit_boolean_and_changes_version(self):
        data = self.download(Reply([row(1, stboot=True), row(2, stboot=False), row(3)]))
        relays = data['relays']
        self.assertIs(relays[0]['stboot'], True)
        self.assertIs(relays[1]['stboot'], False)
        self.assertIsNone(relays[2]['stboot'])
        for malformed in (1, 'true', [], {'verified': True}):
            with self.assertRaisesRegex(ValueError, 'catalog_invalid_rows'):
                self.download(Reply([row(1, stboot=malformed), row(2), row(3)]), NOW + 1)
            self.assertEqual(self.client.load(NOW + 1), data)
        updated = self.download(Reply([row(1, stboot=False), row(2, stboot=False), row(3)]), NOW + 2)
        self.assertNotEqual(data['version'], updated['version'])

    def test_gzip_and_truncation(self):
        body = gzip.compress(json.dumps(FIXTURE).encode())
        self.download(Reply(data=body, encoding='gzip'))
        for data in [body[:-2], body + body, b'not gzip']:
            with self.assertRaises(ValueError):
                self.download(Reply(data=data, encoding='gzip'))

    def test_maximum_before_after_decompression(self):
        with patch.object(catalog, 'WIRE_LIMIT', 8):
            with self.assertRaisesRegex(ValueError, 'size'):
                self.download(Reply())
        with patch.object(catalog, 'DATA_LIMIT', 10):
            with self.assertRaisesRegex(ValueError, 'size'):
                self.download(Reply(data=gzip.compress(b'a' * 100), encoding='gzip'))

    def test_public_literals_only(self):
        for addr in ('127.0.0.1', '0.0.0.0', '10.1.1.1', '224.0.0.1', '169.254.1.1',
                     '100.64.0.1', '8.8.8.8%bad', 'router.test', '192.0.2.1', 'fc00::1',
                     'fe80::2', '::ffff:8.8.8.8', '2002:0101::1', 'ff02::1', '::1'):
            with self.subTest(addr=addr), self.assertRaises(ValueError):
                catalog.public_ip(addr, 6 if ':' in addr else 4)

    def test_invalid_key_port_booleans_labels_and_allowlist(self):
        for field, value in [
            ('pubkey', 'abc'), ('pubkey', base64.b64encode(bytes(32)).decode()),
            ('pubkey', base64.b64encode(bytes([1]) + bytes(31)).decode()),
            ('multihop_port', 0), ('multihop_port', True), ('multihop_port', 65536),
            ('owned', 1), ('active', 'true'), ('hostname', '../etc'),
            ('provider', '<script>alert(1)</script>'), ('city_code', []),
        ]:
            with self.subTest(field=field, value=value):
                parsed = catalog.parse([row(1, secret='never', **{field: value})])[0]
                self.assertIn('invalid_' + field, parsed['errors'])
                self.assertNotIn('secret', parsed)
                self.assertNotIn('<script>', json.dumps(parsed))

    def test_duplicate_identity_quarantines_all(self):
        for field in ('hostname', 'pubkey', 'ipv4_addr_in', 'ipv6_addr_in', 'multihop_port'):
            raw = row(1)
            rows = catalog.parse([raw, row(2, **{field: raw[field]})])
            self.assertTrue(all('duplicate_' + field in r['errors'] for r in rows))

    def test_high_bit_aliases_same_key(self):
        raw = row(1)
        equivalent = bytes([1]) * 31 + bytes([129])
        conflict = row(3, pubkey=base64.b64encode(equivalent).decode())
        rows = catalog.parse([raw, conflict])
        self.assertTrue(all('duplicate_pubkey' in r['errors'] for r in rows))

    def test_incomplete_content_length_and_unsupported_encoding(self):
        reply = Reply()
        reply.headers['Content-Length'] = '90000'
        with self.assertRaisesRegex(ValueError, 'size'):
            self.download(reply)
        with self.assertRaisesRegex(ValueError, 'encoding'):
            self.download(Reply(encoding='br'))

    def test_empty_schema_shrink_malformed_keep_previous(self):
        good = self.download(Reply())
        for rows in [[], {}, [{'type': 'bridge'}], [{'active': True}], FIXTURE[:5],
                     FIXTURE + [row(11, pubkey='?')], [row(12, multihop_port=None)]]:
            with self.assertRaises(ValueError):
                self.download(Reply(rows), NOW + 100)
            self.assertEqual(self.client.load(NOW + 101), good)

    def test_first_single_only_catalog_and_preserve_known_exit_ports(self):
        no_ports = [dict(r, multihop_port=None) for r in FIXTURE]
        single = self.download(Reply(no_ports))
        self.assertGreater(selection.summary(single['relays'], dict(multihop=False))['pairs'], 0)
        self.assertEqual(selection.summary(single['relays'], dict(multihop=True))['reason'], 'no_exit')
        with self.assertRaisesRegex(ValueError, 'catalog_shrunk'):
            self.download(Reply([dict(r, active=i < 2) for i, r in enumerate(no_ports)]))
        good = self.download(Reply())
        with self.assertRaisesRegex(ValueError, 'catalog_shrunk'):
            self.download(Reply(no_ports))
        self.assertEqual(self.client.load(NOW), good)

    def test_tls_failure_timeout_redirect_http_and_corruption(self):
        with self.assertRaisesRegex(ValueError, 'missing'):
            self.client.load(NOW)
        good = self.download(Reply())
        for response in [ssl.SSLError(), TimeoutError(), Reply(url='https://invalid/'),
                         Reply(status=302), Reply(status=500), Reply(data=b'{')]:
            with self.assertRaises(ValueError):
                self.download(response, NOW + 1)
            self.assertEqual(self.client.load(NOW + 1), good)
        self.client.cache.write_bytes(b'{}')
        with self.assertRaisesRegex(ValueError, 'corrupt'):
            self.client.load(NOW)

    def test_rate_limit_backoff_429_persists(self):
        err = urllib.error.HTTPError(catalog.URL, 429, '', {'Retry-After': '122'}, io.BytesIO())
        with self.assertRaisesRegex(ValueError, 'rate_limit'):
            self.download(err)
        self.client = catalog.Catalog(self.client.directory, self.transport)
        with self.assertRaisesRegex(ValueError, 'rate_limit'):
            self.download(Reply(), NOW + 121)
        self.assertEqual(self.transport.calls, 1)
        self.download(Reply(), NOW + 122)
        self.assertEqual(self.transport.calls, 2)

    def test_cache_72h_expiry_and_backward_clock(self):
        good = self.download(Reply())
        self.assertEqual(self.client.load(NOW + 72 * 3600), good)
        for t in (NOW - 1, NOW + 72 * 3600 + 1):
            with self.assertRaisesRegex(ValueError, 'stale'):
                self.client.load(t)
            self.assertEqual(self.client.load(t, allow_stale=True), good)

    def test_new_removed_countries_and_hosts(self):
        self.download(Reply())
        policy = dict(entry_countries=['CH', 'DE'], entry_hosts=[C, A])
        new = [r for r in FIXTURE if r['country_code'] != 'ch'] + [row(11, 'ng'), row(12)]
        data = self.download(Reply(new), NOW + 1)
        summary = selection.summary(data['relays'], policy)
        self.assertEqual(summary['orphans']['entry_countries'], ['CH'])
        self.assertEqual(summary['orphans']['entry_hosts'], [C])
        self.assertEqual(summary['countries']['NG']['entry'], 0)
        self.assertEqual(selection.summary(data['relays'], {})['countries']['DE']['entry'], 3)
        self.assertEqual(policy['entry_hosts'], [C, A])


class SelectionTests(unittest.TestCase):
    def setUp(self):
        self.rows = catalog.parse(FIXTURE)
        self.rng = random.Random(12)

    def ranked(self, p=None, current=None, **kw):
        # Positive scoring fixtures describe measurements on the current catalogue.
        if 'samples' in kw:
            index = {r['hostname']: r for r in self.rows}
            kw['samples'] = [
                dict(s, path_id=selection.path_identity(index[s['entry']], index[s['exit']], p or {}))
                for s in kw['samples']
            ]
        return selection.rank(self.rows, p or {}, current, NOW, rng=self.rng, **kw)

    def pairs(self, *args, **kw):
        return {(r['entry'], r['exit']) for r in self.ranked(*args, **kw)}

    def allowed(self, pair, policy):
        return selection.allowed(self.rows, pair, policy)

    def test_de_both_entry_only_exit_only_neither(self):
        for entry in [True, False]:
            for exit_ok in [True, False]:
                with self.subTest(entry=entry, exit=exit_ok):
                    p = dict(entry_countries=['CH'] + ['DE'] * entry, exit_countries=['CH'] + ['DE'] * exit_ok)
                    self.assertEqual(self.allowed((A, C), p), entry)
                    self.assertEqual(self.allowed((C, A), p), exit_ok)

    def test_europe_eu_and_de_only(self):
        self.assertEqual(len(set(selection.EU)), 27)
        self.assertIn('CH', selection.EUROPE)
        self.assertNotIn('CH', selection.EU)
        self.assertIn('DE', selection.EU)
        self.assertNotIn('JP', selection.EUROPE)
        p = dict(entry_countries=['DE'], exit_countries=['DE'])
        self.assertEqual(selection.summary(self.rows, p)['reason'], 'different_countries')
        p['different_countries'] = False
        self.assertEqual(self.pairs(p), {(A, B), (B, A)})
        self.assertFalse(self.allowed((A, A), p))
        self.assertFalse(self.allowed((A, OFF), p))

    def test_empty_positive_negative_lists(self):
        self.assertFalse(self.pairs(dict(entry_countries=[])))
        conflicts = selection.summary(self.rows, dict(entry_countries=[]))
        self.assertEqual(conflicts['entry_conflicts']['country_filter'], len(self.rows))
        self.assertEqual(conflicts['exit_conflicts'], {})
        self.assertEqual(selection.summary(self.rows, dict(exit_countries=[]))['reason'], 'no_exit')
        self.assertTrue(self.allowed((I, H), WORLD))
        self.assertFalse(self.allowed((I, H), dict(WORLD, entry_countries=['ZA'])))

    def test_city_provider_ownership_host_and_conflict(self):
        p = dict(entry_owned='rented', entry_cities=['xxx'], entry_hosts=[A, B],
                 exit_providers=['Provider-1'], exit_hosts=[C])
        self.assertEqual(self.pairs(p), {(A, C)})
        p['different_providers'] = True
        self.assertEqual(selection.summary(self.rows, p)['reason'], 'different_providers')
        p['entry_cities'] = ['yyy']
        self.assertEqual(selection.summary(self.rows, p)['reason'], 'no_entry')

    def test_optional_filters_default_off_and_validate_types(self):
        self.assertFalse(any(selection.OPTIONAL.values()))
        invalid = dict(prefer_owned='true', ram_only=1, preferred_hosts=['../a'],
                       preferred_cities=['<x>'], excluded_providers=[' '])
        self.assertEqual(set(selection.validate(invalid)), set(invalid))
        with self.assertRaisesRegex(ValueError, 'invalid_policy'):
            self.ranked({'excluded_providers': ['<b>']})
        for multi in (False, True):
            p = dict(multihop=multi)
            a, b = [selection.rank(self.rows, policy, None, NOW, rng=random.Random(42))
                    for policy in (p, p | selection.OPTIONAL)]
            self.assertEqual(a, b)
            self.assertTrue(a)
            self.assertTrue(all(r['preference_penalty'] == 0 for r in a))

    def test_ram_requires_stboot_on_each_hop_including_legacy_cache(self):
        self.rows[0]['stboot'] = True
        self.rows[1]['stboot'] = False
        del self.rows[2]['stboot']
        self.rows[3]['stboot'] = True
        ram = {'ram_only': True}
        self.assertTrue(self.allowed((B, C), {}))
        self.assertFalse(self.allowed((B, C), ram))
        self.assertEqual(self.pairs(ram), {(A, D), (D, A)})
        self.assertEqual(self.pairs(dict(ram, multihop=False)), {(A, A), (D, D)})
        self.assertFalse(self.allowed((A, C), ram))
        self.assertFalse(self.allowed((D, B), ram))
        self.assertEqual(selection.summary(self.rows, ram)['pairs'], 2)
        for r in (self.rows[1], self.rows[2]):
            self.assertIn('ram_unconfirmed', r['entry_reasons'])
            self.assertIn('ram_unconfirmed', r['exit_reasons'])
        previous = selection.mapping(self.rows, (A, C), {})
        self.assertFalse(selection.managed_allowed(self.rows, previous, ram))
        self.assertFalse(selection.baseline_allowed(self.rows, previous, ram))
        self.assertFalse(self.ranked(dict(ram, entry_hosts=[B]), planned=False))

    def test_provider_identity_shared_by_preview_manual_restore_and_penalty(self):
        pair = A, C
        self.rows[0]['provider'] = 'Provider'
        policy = dict(entry_hosts=[A], exit_hosts=[C], different_providers=True)
        expected = selection.mapping(self.rows, pair, {})
        for value in (' provider ', 'PROVIDER', None, '  '):
            with self.subTest(value=value):
                self.rows[2]['provider'] = value
                self.assertEqual(selection.summary(self.rows, policy)['pairs'], 0)
                self.assertEqual(self.ranked(policy), [])
                with self.assertRaisesRegex(ValueError, 'different_providers'):
                    selection.mapping(self.rows, pair, policy)
                self.assertFalse(selection.managed_allowed(self.rows, expected, policy))
                soft = dict(policy, different_providers=False)
                self.assertEqual(self.ranked(soft)[0]['provider_penalty'], 5)
        self.rows[2]['provider'] = '  Another  '
        policy.update(entry_providers=[' PROVIDER '], exit_providers=['another'])
        summary = selection.summary(self.rows, policy)
        self.assertEqual(summary['pairs'], 1)
        self.assertNotIn('entry_providers', summary['orphans'])
        self.assertNotIn('exit_providers', summary['orphans'])
        self.assertEqual(self.rows[2]['provider'], '  Another  ')
        self.assertEqual(self.ranked(policy)[0]['provider_penalty'], 0)
        self.assertEqual(selection.mapping(self.rows, pair, policy), expected)
        self.assertTrue(selection.managed_allowed(self.rows, expected, policy))
        denied = dict(policy, excluded_providers=['Another'])
        self.assertEqual(selection.summary(self.rows, denied)['pairs'], 0)
        self.assertFalse(selection.baseline_allowed(self.rows, expected, denied))

    def test_provider_exclusion_wins_on_both_hops_and_unknown(self):
        policy = dict(excluded_providers=[' PROVIDER-1 '])
        self.assertEqual(self.pairs(policy), {(B, D), (D, B)})
        self.assertEqual(self.pairs(dict(policy, multihop=False)), {(B, B), (D, D)})
        self.assertFalse(self.ranked(dict(policy, entry_providers=['Provider-1'])))
        for pair in ((A, D), (D, A), (C, B), (A, A)):
            active = dict(multihop=pair[0] != pair[1])
            old = selection.mapping(self.rows, pair, active)
            self.assertFalse(selection.managed_allowed(self.rows, old, active | policy))
            self.assertFalse(selection.baseline_allowed(self.rows, old, active | policy))
            with self.assertRaisesRegex(ValueError, 'excluded_provider'):
                selection.mapping(self.rows, pair, active | policy)
        self.rows[1]['provider'] = None
        self.assertTrue(self.allowed((B, D), {}))
        self.assertFalse(self.ranked(policy, planned=False))
        summary = selection.summary(self.rows, policy)
        self.assertNotIn('excluded_providers', summary['orphans'])
        self.assertIn('provider_unknown', self.rows[1]['entry_reasons'])
        self.assertIn('excluded_provider', self.rows[0]['exit_reasons'])

    def test_soft_preferences_score_once_per_path_without_biasing_rtt(self):
        self.rows[1]['city_code'] = 'ber'
        self.rows[2]['owned'] = None
        preferences = dict(prefer_owned=True, preferred_cities=['ber'], preferred_hosts=[B])
        single = dict(multihop=False, entry_hosts=[A, B, C])
        samples = [dict(entry=h, exit=h, ms=42, time=NOW) for h in (A, B, C)]
        best, *other = self.ranked(single | preferences, samples=samples)
        self.assertEqual((best['entry'], best['score'], best['preference_penalty']), (B, 42, 0))
        self.assertEqual(len(other), 2)
        for item in other:
            self.assertEqual((item['score'], item['preference_penalty'], item['e2e_ms']), (56, 14, 42))
        multi = dict(entry_hosts=[B], exit_hosts=[C])
        candidate, = self.ranked(multi | preferences, samples=[dict(entry=B, exit=C, ms=42, time=NOW)])
        self.assertEqual((candidate['score'], candidate['preference_penalty']), (49, 7))
        self.assertTrue(self.allowed((A, A), single | preferences))
        self.assertFalse(self.allowed((B, B), dict(single | preferences, excluded_countries=['DE'])))
        self.assertFalse(self.allowed((B, B), dict(single | preferences, entry_owned='rented')))

    def test_preferred_hosts_never_bypass_history_or_blocks_and_keep_orphans(self):
        profile = dict(multihop=False, entry_hosts=[A, B], preferred_hosts=[A, 'missing'],
                       preferred_cities=['gone'], excluded_providers=['UnknownCompany'])
        self.assertEqual(self.pairs(profile, history=[dict(entry=A, exit=A, time=NOW)]), {(B, B)})
        self.assertEqual(self.pairs(profile, blocked={A + '|' + A: NOW + 100}), {(B, B)})
        self.assertEqual(self.pairs(profile, current=(A, A)), {(B, B)})
        orphans = selection.summary(self.rows, profile)['orphans']
        self.assertEqual(orphans['preferred_hosts'], ['missing'])
        self.assertEqual(orphans['preferred_cities'], ['gone'])
        self.assertEqual(orphans['excluded_providers'], ['UnknownCompany'])

    def test_exclusion_wins_manual_watchdog_baseline(self):
        p = dict(excluded_countries=['DE'])
        self.assertFalse(self.allowed((A, C), p))
        with self.assertRaisesRegex(ValueError, 'excluded_country'):
            selection.mapping(self.rows, (C, A), p)
        for planned in [True, False]:
            self.assertEqual(self.pairs(p, planned=planned), {(C, D), (D, C)})
        baseline = selection.mapping(self.rows, (A, C), {})
        self.assertFalse(selection.baseline_allowed(self.rows, baseline, p))

    def test_multihop_exact_mapping_both_families(self):
        for family in [4, 6]:
            mapped = selection.mapping(self.rows, (A, D), dict(outer=family))
            self.assertEqual(mapped, {'serveraddress': FIXTURE[0][f'ipv{family}_addr_in'],
                                      'serverport': 3004, 'pubkey': FIXTURE[3]['pubkey']})
            self.assertEqual(selection.identify(self.rows, mapped), (A, D))
            with self.assertRaises(ValueError):
                selection.identify(self.rows, dict(mapped, serverport=51820))

    def test_existing_single_hop_not_rotation_fallback(self):
        fields = dict(serveraddress=FIXTURE[0]['ipv4_addr_in'], serverport='51820', pubkey=FIXTURE[0]['pubkey'])
        self.assertEqual(selection.identify(self.rows, fields), (A, A))
        self.assertTrue(selection.baseline_allowed(self.rows, fields, {}))
        self.assertFalse(self.allowed((A, A), dict(different_countries=False)))
        for delta in [dict(serverport=53), dict(pubkey=''), dict(serveraddress='127.0.0.1')]:
            with self.assertRaises(ValueError):
                selection.identify(self.rows, dict(fields, **delta))

    def test_missing_port_role_eligibility(self):
        self.rows = catalog.parse([row(1, multihop_port=None), row(3, 'ch')])
        self.assertTrue(self.allowed((A, C), {}))
        self.assertFalse(self.allowed((C, A), {}))
        selection.summary(self.rows, {})
        self.assertIn('no_multihop_port', self.rows[0]['exit_reasons'])

    def test_new_hops_no_swap_and_small_pool(self):
        self.assertEqual(self.pairs(current=(A, C)), {(B, D), (D, B)})
        p = dict(entry_hosts=[A, C], exit_hosts=[A, C])
        self.assertFalse(self.pairs(p, (A, C)))
        self.assertEqual(selection.rotation_reason(self.rows, p, (A, C)), 'both_hops_must_change_no_swap')
        p['no_swap'] = False
        self.assertEqual(self.pairs(p, (A, C)), {(C, A)})

    def test_history_roles_soft_only_blocked_hard(self):
        history = [dict(entry=A, exit=C, time=NOW - 2 * DAY), dict(entry=D, exit=B, time=NOW - 5 * DAY)]
        self.assertEqual(self.pairs(history=history), {(B, D), (D, B)})
        rows = self.ranked(history=history, blocked={B + '|' + D: NOW + 50})
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['history_days'], 5)
        self.assertEqual(rows[0]['entry'], D)
        self.assertFalse(self.ranked(dict(entry_countries=[]), history=history))
        self.assertEqual(self.pairs(history=history, blocked={B + '|' + D: NOW}), {(B, D), (D, B)})

    def test_isolate_failed_roles_before_relaxing_history_never_bans(self):
        policy = dict(entry_hosts=[A, B], exit_hosts=[C, D])
        history = [dict(entry=A, exit=D, time=NOW - DAY)]
        kwargs = dict(avoid_entries={B}, avoid_exits={C}, history=history)
        # The mixed retry can use A+D despite a softer recency preference.
        self.assertEqual(self.pairs(policy, **kwargs), {(A, D)})
        banned = {A + '|' + D: NOW + 60}
        self.assertEqual(self.pairs(policy, blocked=banned, **kwargs), {(A, C)})
        self.assertEqual(self.pairs(policy, blocked=banned, prefer_exit=True, **kwargs), {(B, D)})
        self.assertEqual(self.pairs(policy, blocked=banned, exclude={(A, C), (B, D), (B, C)}, **kwargs), set())

    def test_loss_unknown_and_jitter(self):
        entries = {A: dict(ms=15, time=NOW, loss=35, jitter=9),
                   B: dict(ms=21, time=NOW, loss=0, jitter=2),
                   C: dict(ms=None, time=NOW, loss=100)}
        best = self.ranked(entries=entries)[0]
        self.assertEqual(best['entry'], B)
        self.assertEqual(best['score'], 32)
        self.assertIsNone(best['e2e_ms'])
        unknown = self.ranked(dict(entry_hosts=[C]), entries=entries)[0]
        self.assertIsNone(unknown['entry_ms'])
        self.assertIsNone(unknown['estimate_ms'])

    def test_full_loss_keeps_count_and_does_not_win_over_partial_reply(self):
        p = dict(multihop=False, entry_hosts=[A, B])
        entries = {A: dict(time=NOW, ms=None, sent=3, received=0, loss=100, jitter=None),
                   B: dict(time=NOW, ms=10, sent=3, received=1, loss=66.67, jitter=0)}
        first, second = self.ranked(p, entries=entries)
        self.assertEqual((first['entry'], first['score']), (B, 153.34))
        self.assertEqual((second['entry'], second['score']), (A, 337.5))
        self.assertEqual((second['loss'], second['sent'], second['received']), (100, 3, 0))
        self.assertIsNone(second['entry_ms'])
        self.assertIsNone(second['estimate_ms'])
        self.assertIsNone(second['e2e_ms'])
        entries[A]['time'] = NOW - DAY
        stale = self.ranked(dict(p, entry_hosts=[A]), entries=entries)[0]
        self.assertIsNone(stale['loss'])
        self.assertIsNone(stale['sent'])

    def test_ages_and_sample_sizes_separate_tunnel_from_wan_even_when_icmp_filtered(self):
        p = dict(multihop=False, entry_hosts=[A])
        entries = {A: dict(time=NOW - 30, ms=9, sent=3, received=2, loss=33.33, jitter=1)}
        sample = dict(entry=A, exit=A, time=NOW - 300, ms=19, sent=6, received=6, loss=0)
        best = self.ranked(p, samples=[sample], entries=entries)[0]
        self.assertEqual((best['entry_ms'], best['entry_time'], best['entry_received']), (9, NOW - 30, 2))
        self.assertEqual((best['e2e_ms'], best['time'], best['received'], best['loss']), (19, NOW - 300, 6, 0))
        filtered = dict(sample, ms=None, loss=100, received=0)
        best = self.ranked(p, samples=[filtered], entries=entries)[0]
        self.assertEqual((best['e2e_ms'], best['loss'], best['received']), (None, 100, 0))
        self.assertEqual(best['estimate_ms'], 9)
        for key, value in (('multihop', True), ('quantum', True), ('wan', 'wan2'), ('outer', 6),
                           ('ipv6', 'tunnel'), ('targets', ['google'])):
            with self.subTest(context=key):
                changed = dict(entries[A], **{key: value})
                other = self.ranked(p, entries={A: changed})[0]
                self.assertIsNone(other['entry_ms'])
                self.assertIsNone(other['loss'])

    def test_e2e_preferred_formula_stale_site_not_two_wan_pings(self):
        sample = dict(entry=A, exit=D, time=NOW, ms=40, loss=2, jitter=4)
        entries = {A: dict(ms=85, time=NOW), D: dict(ms=100, time=NOW)}
        p = dict(entry_hosts=[A], exit_hosts=[D])
        best = self.ranked(p, samples=[sample], entries=entries)[0]
        self.assertEqual(best['score'], 46)
        self.assertIsNone(best['estimate_ms'])
        stale = self.ranked(p, samples=[dict(sample, time=NOW-DAY)], entries=entries)[0]
        self.assertIsNone(stale['e2e_ms'])
        self.assertEqual(stale['estimate_ms'], 67)
        gone = self.ranked(p, samples=[dict(sample, time=NOW-4*DAY)], entries=entries)[0]
        self.assertEqual(gone['estimate_ms'], 85)

    def test_incomparable_paths_discard_samples(self):
        sample = dict(entry=A, exit=D, time=NOW, ms=50, targets=['quad9', 'google'], outer=6)
        profile = dict(entry_hosts=[A], exit_hosts=[D], outer=6, targets=['quad9', 'google'])
        self.assertEqual(self.ranked(profile, samples=[sample])[0]['e2e_ms'], 50)
        for changed in [dict(targets=['google', 'cloudflare']), dict(outer=4)]:
            best = self.ranked(profile | changed, samples=[sample])[0]
            self.assertIsNone(best['e2e_ms'])
            self.assertIsNone(best['estimate_ms'])

    def test_exact_and_site_samples_require_the_original_ordered_hops_and_context(self):
        # Freeze the proof at measurement time. Never regenerate it from the candidate catalogue.
        for multi, outer in ((False, 4), (False, 6), (True, 4), (True, 6)):
            p = dict(multihop=multi, outer=outer, ipv6='block', wan='wan', quantum=False,
                     targets=['cloudflare', 'quad9'], entry_hosts=[A], exit_hosts=[D])
            exit_index = 3 if multi else 0
            sample = dict(entry=A, exit=D if multi else A, time=NOW, ms=40, loss=0)
            proof = selection.path_identity(self.rows[0], self.rows[exit_index], p)
            self.assertRegex(proof, '^[0-9a-f]{64}$')

            def ranked(data=sample, rows=self.rows, now=NOW, **changed):
                result, = selection.rank(rows, p | changed, None, now, samples=[data], rng=self.rng)
                return result['e2e_ms'], result['estimate_ms']

            self.assertEqual(ranked(), (None, None))
            sample['path_id'] = proof
            self.assertEqual(ranked(), (40, None))
            self.assertEqual(ranked(now=NOW + selection.FRESH + 1), (None, 40))
            self.assertEqual(ranked(now=NOW + 3 * DAY + 1), (None, None))
            self.assertEqual(ranked(targets=p['targets'][::-1]), (40, None))
            self.assertEqual(ranked(entry_hosts=[B]), (None, 40))
            self.assertEqual(ranked(rows=[dict(r, city_name='Renamed') for r in self.rows]), (40, None))
            for key, value in (('wan', 'wan2'), ('outer', 10 - outer), ('ipv6', 'tunnel'),
                               ('targets', ['google', 'quad9']), ('quantum', True),
                               ('multihop', not multi)):
                with self.subTest(multi=multi, outer=outer, changed=key):
                    self.assertEqual(ranked(**{key: value}), (None, None))
            for hop in {0, exit_index}:
                attrs = ['pubkey', f'ipv{outer}_addr_in']
                if multi and hop == exit_index:
                    attrs.append('multihop_port')
                for key in attrs:
                    with self.subTest(multi=multi, outer=outer, hop=hop, changed=key):
                        rows = self.rows.copy()
                        rows[hop] = dict(rows[hop], **{key: row(11)[key]})
                        self.assertEqual(ranked(rows=rows), (None, None))
                        self.assertEqual(ranked(rows=rows, entry_hosts=[B]), (None, None))
            if multi:
                swapped = dict(sample, entry=D, exit=A)
                self.assertEqual(ranked(swapped, entry_hosts=[D], exit_hosts=[A]), (None, None))

    def test_pq_multihop_v6_entry_uses_v4_exit_endpoint(self):
        p = dict(multihop=True, outer=6, quantum=True, entry_hosts=[A], exit_hosts=[D])
        proof = selection.path_identity(self.rows[0], self.rows[3], p)
        sample = dict(entry=A, exit=D, time=NOW, ms=40, loss=0, quantum=True, path_id=proof)
        before, = selection.rank(self.rows, p, None, NOW, samples=[sample])
        self.assertEqual(before['e2e_ms'], 40)
        self.rows[3]['ipv4_addr_in'] = row(11)['ipv4_addr_in']
        after, = selection.rank(self.rows, p, None, NOW, samples=[sample])
        self.assertEqual((after['e2e_ms'], after['estimate_ms']), (None, None))

    def test_hard_filters_apply_to_exploration(self):
        samples = [dict(entry=A, exit=host, time=NOW, ms=10) for host in (C, D, E, F, G, H)]
        profile = dict(WORLD, entry_hosts=[A], excluded_countries=['AR'])
        with patch.object(self.rng, 'random', return_value=0.01):
            ranked = self.ranked(profile, samples=samples)
        self.assertEqual(len(ranked), 5)
        self.assertEqual(ranked[-1]['exit'], I)
        self.assertTrue(ranked[-1]['explore'])
        self.assertEqual(selection.choose(ranked, self.rng), ranked[-1])

    def test_no_direct_exit_measurement_in_score(self):
        profile = dict(entry_hosts=[A], exit_hosts=[D])
        entries = {D: dict(ms=1, time=NOW, loss=1, jitter=1)}
        self.assertEqual(self.ranked(profile, entries=entries), self.ranked(profile))

    def test_shortlist_reproducible_weighted_random(self):
        rows = self.ranked(WORLD)
        self.assertEqual(len(rows), 5)
        self.assertEqual(rows, selection.rank(self.rows, WORLD, None, NOW, rng=random.Random(12)))
        self.assertEqual(selection.choose(rows, random.Random(13)), selection.choose(rows, random.Random(13)))
        with self.assertRaises(ValueError):
            selection.choose([])

    def test_input_validation(self):
        p = dict(entry_countries=['de'], exit_mode='all', no_swap=1, outer='6',
                 target_ms=0, entry_hosts=['..'], exit_owned='false')
        self.assertEqual(set(selection.validate(p)), set(p))
        self.assertFalse(self.allowed((A, C), p))

    def test_single_mode_requires_explicit_boolean_and_matching_hosts(self):
        self.assertIs(selection.DEFAULTS['multihop'], True)
        for value in (0, 1, None, 'false'):
            self.assertEqual(selection.validate({'multihop': value}), {'multihop': 'invalid_multihop'})
        single = dict(multihop=False)
        self.assertTrue(self.allowed((A, A), single))
        self.assertFalse(self.allowed((A, C), single))
        self.assertFalse(self.allowed((A, A), dict(multihop=True)))
        self.assertFalse(self.allowed((A, A), {}))
        self.assertFalse(self.allowed((OFF, OFF), single))
        with self.assertRaisesRegex(ValueError, 'single_server_required'):
            selection.mapping(self.rows, (A, C), single)

    def test_single_mapping_outer_ip_own_key_and_fixed_port(self):
        self.rows = catalog.parse([row(1, multihop_port=None), row(2, ipv6_addr_in=None), row(3, 'ch', pubkey='?')])
        for family in [4, 6]:
            single = dict(multihop=False, outer=family)
            fields = selection.mapping(self.rows, (A, A), single)
            self.assertEqual(fields, dict(serveraddress=FIXTURE[0][f'ipv{family}_addr_in'],
                                          serverport=51820, pubkey=FIXTURE[0]['pubkey']))
            self.assertEqual(selection.identify(self.rows, fields), (A, A))
            self.assertFalse(self.allowed((C, C), single))
        self.assertFalse(self.allowed((B, B), dict(multihop=False, outer=6)))
        self.assertEqual(selection.mapping(self.rows, (B, B), dict(multihop=False))['serverport'], 51820)

    def test_single_filters_summary_no_exit_dependency(self):
        single = dict(multihop=False, entry_owned='rented', entry_countries=['CH', 'DE'],
                      entry_providers=['Provider-1'], entry_hosts=[A, B, C], entry_cities=['xxx'],
                      exit_countries=[], exit_hosts=['missing'], different_providers=True, different_countries=True)
        self.assertEqual(self.pairs(single), {(A, A), (C, C)})
        single['excluded_countries'] = ['CH']
        stats = selection.summary(self.rows, single)
        self.assertEqual(stats['pairs'], 1)
        self.assertEqual(stats['countries']['DE'], dict(total=3, entry=1, exit=1, pairs=1))
        self.assertEqual(stats['orphans'], {})
        self.assertEqual(self.rows[0]['exit_reasons'], [])
        self.assertIn('excluded_country', self.rows[2]['entry_reasons'])
        self.assertEqual([r['hostname'] for r in selection.candidates(self.rows, single, None)], [A])
        self.assertFalse(self.allowed((C, C), single))
        self.assertEqual(self.pairs(single, planned=False), {(A, A)})

    def test_single_planned_change_history_and_temporary_ban(self):
        single = dict(multihop=False, entry_countries=['DE'])
        self.assertEqual(self.pairs(single, current=(A, A)), {(B, B)})
        blocked = {B + '|' + B: NOW + 100}
        self.assertEqual(self.pairs(single, current=(A, A), blocked=blocked), set())
        history = [dict(entry=C, exit=B, time=NOW - DAY)]
        self.assertEqual(self.pairs(single, history=history), {(A, A)})
        single['entry_hosts'] = [A]
        self.assertEqual(selection.rotation_reason(self.rows, single, (A, A)), 'server_must_change')
        self.assertEqual(selection.rotation_reason(self.rows, single, (A, A), planned=False), '')
        self.assertEqual(selection.candidates(self.rows, single, (A, A)), [])
        self.assertEqual(self.pairs(single, current=(A, A), planned=False), {(A, A)})
        self.assertEqual(selection.summary(self.rows, single | {'entry_countries': []})['reason'], 'no_entry')

    def test_single_metrics_separate_from_multihop_site(self):
        # A and B have the same location, so the mode distinction matters.
        single = dict(multihop=False, entry_hosts=[A])
        multi = dict(multihop=True, entry_hosts=[A], exit_hosts=[B], different_countries=False)
        sample = dict(entry=A, exit=B, time=NOW, ms=50)
        self.assertIsNone(self.ranked(single, samples=[sample])[0]['estimate_ms'])
        sample['exit'] = A
        best = self.ranked(single, samples=[sample])[0]
        self.assertEqual(best['score'], 50)
        self.assertEqual(best['provider_penalty'], 0)
        self.assertEqual(best['e2e_ms'], 50)
        self.assertIsNone(self.ranked(multi, samples=[sample])[0]['estimate_ms'])

    def test_explicit_baseline_either_mode_always_obeys_country_policy(self):
        single = dict(multihop=False)
        multi = dict(multihop=True)
        original_single = selection.mapping(self.rows, (A, A), single)
        original_multi = selection.mapping(self.rows, (A, C), multi)
        self.assertTrue(selection.baseline_allowed(self.rows, original_single, multi))
        self.assertTrue(selection.baseline_allowed(self.rows, original_multi, single))
        self.assertFalse(selection.baseline_allowed(self.rows, original_single, multi | {'entry_countries': []}))
        self.assertFalse(selection.baseline_allowed(self.rows, original_multi, single | {'exit_countries': []}))
        for fields, p in ((original_single, multi), (original_multi, single)):
            self.assertFalse(selection.baseline_allowed(self.rows, fields, p | {'excluded_countries': ['DE']}))
            self.assertFalse(selection.baseline_allowed(self.rows, fields, p | {'outer': 6}))
            self.assertFalse(self.allowed(selection.identify(self.rows, fields), p))

    def test_managed_restore_and_repair_never_change_mode_or_family(self):
        single = dict(multihop=False)
        multi = dict(multihop=True)
        for pair, p, other in [((A, A), single, multi), ((A, C), multi, single)]:
            fields = selection.mapping(self.rows, pair, p)
            self.assertTrue(selection.managed_allowed(self.rows, fields, p))
            self.assertFalse(selection.managed_allowed(self.rows, fields, other))
            self.assertFalse(selection.managed_allowed(self.rows, fields, p | {'outer': 6}))
            self.assertFalse(selection.managed_allowed(self.rows, fields, p | {'excluded_countries': ['DE']}))
            self.assertFalse(selection.managed_allowed(self.rows, fields | {'serverport': 1}, p))

"""Deterministic FreeBSD command fixtures. No network or appliance required."""
from contextlib import contextmanager
from datetime import datetime
import json
from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import patch
from zoneinfo import ZoneInfo

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src/opnsense/scripts/MullvadRotator"))

import health
import probes


NOW = 1776000000
ENDPOINT = "45.142.26.2"
EXIT = "de-fra-wg-001"
FIELDS = {"serveraddress": ENDPOINT, "serverport": 3012, "pubkey": "public"}
FAIL = {"status": "failed", "reason": "tunnel_unresponsive"}


class CalendarTests(unittest.TestCase):
    zone = "Europe/Berlin"

    def stamp(self, date, fold=0):
        return int(datetime.fromisoformat(date).replace(tzinfo=ZoneInfo(self.zone), fold=fold).timestamp())

    def test_spring_gap_first_real_minute(self):
        p = {"at": "02:37"}
        now = self.stamp("2026-03-29T01:59")
        self.assertFalse(health.due(p, None, now, self.zone))
        self.assertEqual(health.next_run(p, None, now, self.zone), now + 60)
        self.assertTrue(health.due(p, None, now + 60, self.zone))

    def test_autumn_fold_once_and_reboot(self):
        p = {"at": "02:37", "days": [7]}
        first = self.stamp("2026-10-25T02:37")
        second = self.stamp("2026-10-25T02:37", 1)
        self.assertTrue(health.due(p, "", first, self.zone))
        recorded = health.day(first, self.zone)
        self.assertFalse(health.due(p, recorded, second, self.zone))
        self.assertTrue(health.due(p, "", second, self.zone))
        self.assertEqual(health.next_run(p, recorded, second, self.zone), self.stamp("2026-11-01T02:37"))

    def test_clock_correction_and_skip_old_dates(self):
        now = self.stamp("2026-08-03T08:00")
        self.assertFalse(health.due({}, "2026-08-04", now, self.zone))
        self.assertEqual(health.next_run({}, "2026-08-04", now, self.zone), self.stamp("2026-08-05T04:00"))
        self.assertTrue(health.due({}, "2020-03-01", now, self.zone))
        self.assertFalse(health.due({}, "2026-08-03", now, self.zone))

    def test_disabled_and_weekdays(self):
        now = self.stamp("2026-08-03T08:00")
        self.assertFalse(health.due({"days": [2]}, "", now, self.zone))
        self.assertIsNone(health.next_run({"schedule": False}, "", now, self.zone))
        self.assertFalse(health.due({"schedule": False}, "", now, self.zone))

    def test_retry_matches_only_the_same_valid_weekly_slot_and_date(self):
        now = self.stamp("2026-06-29T21:01")
        plan = dict(days=[1, 7], at="21:00")
        retry = dict(day="2026-06-29", days=[7, 1], at="21:00", error="entry_route", retry_at=now + 240)
        for days in ([7, 1], [1, 7], [1, 7, 7]):
            self.assertEqual(health.schedule(plan, None, dict(retry, days=days), now, self.zone),
                             dict(schedule_status="retry", retry_at=now + 240, schedule_error="entry_route"))
        for change in (dict(day="2026-06-28"), dict(at="20:59"), dict(days=[1])):
            self.assertEqual(health.schedule(plan, None, dict(retry, **change), now, self.zone),
                             dict(schedule_status="ready"))

    def test_malformed_retry_days_cannot_stop_a_valid_rotation(self):
        now = self.stamp("2026-06-29T21:01")
        plan = dict(days=[1, 7], at="21:00")
        retry = dict(day="2026-06-29", at="21:00", error="entry_route", retry_at=None)
        self.assertEqual(health.schedule(plan, None, retry, now, self.zone), dict(schedule_status="ready"))
        for days in (None, [], "17", [True, 7], [1.0, 7], [1, "7"], [1, [7]], [0, 7], [1, 8], [1, 7] * 4):
            with self.subTest(days=days):
                self.assertEqual(health.schedule(plan, None, dict(retry, days=days), now, self.zone),
                                 dict(schedule_status="ready"))


class Decisions(unittest.TestCase):
    p = {"watchdog": True}

    def test_grace_cooldown_rate_limit_and_recovery(self):
        state = health.decide(self.p, {"changed": NOW - 115}, FAIL, NOW)
        self.assertEqual(state["reason"], "grace")
        for i in range(3):
            state = health.decide(self.p, state, FAIL, NOW + 100 * (i + 1))
            self.assertEqual(state["repair"], i == 2)
        state = health.attempted(self.p, state, NOW + 300)
        state = health.decide(self.p, state, FAIL, NOW + 1199)
        self.assertEqual(state["status"], "cooldown")
        state = health.attempted(self.p, state, NOW + 1200)
        self.assertEqual(state["resume"], NOW + 3000)
        state = health.attempted(self.p, state, NOW + 3000)
        state = health.decide(self.p, state, FAIL, NOW + 3001)
        self.assertFalse(state["repair"])
        self.assertEqual(state["status"], "manual")
        state = health.decide(self.p, state, {"status": "healthy", "reason": "ok"}, NOW + 3300)
        self.assertEqual(state["streak"], 0)
        self.assertEqual(state["status"], "healthy")
        self.assertEqual(state["next_check"], NOW + 3600)

    def test_uncertainty_interrupts_negative_sequence(self):
        state = health.decide(self.p, {"failures": 2}, {"status": "unverifiable", "reason": "wan_down"}, NOW)
        self.assertEqual(state["failures"], 0)
        self.assertFalse(health.decide(self.p, state, FAIL, NOW + 300)["repair"])
        self.assertEqual(health.decide({}, state, FAIL, NOW + 300)["status"], "paused")

    def test_clock_correction_does_not_open_limit(self):
        state = {"repairs": [NOW + n for n in (30, 600, 900)]}
        self.assertEqual(health.decide(self.p, state, FAIL, NOW)["status"], "manual")

    def test_no_injected_targets_or_out_of_range(self):
        for invalid in (["google", "http://127.0.0.1"], ["google", "google"], [{"a": 0}], "any"):
            self.assertIn("targets", health.validate({"targets": invalid}))
        self.assertIn("interval", health.validate({"interval": True}))
        self.assertIn("limit", health.validate({"limit": 999}))


class Lab:
    """Synthetic command transport. Never calls a real system binary."""
    def __init__(self):
        self.p = dict(health.DEFAULTS, server="s", peer="c", instance=7, interface="opt7",
                      wan="wan", uplinks=["wan"], ipv6="block", outer=4)
        self.inv = {
            "enabled": True, "ha": False,
            "servers": [{"uuid": "s", "interface": "wg7", "carp": False, "enabled": True, "peers": ["c"],
                         "tunneladdress": ["10.1.1.9/32", "fd00::7/128"]}],
            "clients": [{"uuid": "c", "enabled": True}],
            "interfaces": [{"id": "opt7", "device": "wg7", "enabled": True,
                            "addresses": ["10.1.1.9/32", "fd00::7/128"]},
                           {"id": "wan", "device": "igb0", "enabled": True,
                            "addresses": ["198.51.100.10/24", "2001:db8::1/64"]}],
            "gateways": [{"interface": "wan", "enabled": True, "family": 4, "online": True}],
        }
        self.calls = []
        self.now, self.hs, self.rx, self.tx = NOW, NOW, 0, 0
        self.key = "public"
        self.endpoint = f"{ENDPOINT}:3012"
        self.failed = set()
        self.ip = "45.142.26.3"
        self.verdict = {"mullvad_exit_ip": True, "mullvad_exit_ip_hostname": EXIT}
        self.alive, self.tcp, self.deltas = True, False, True
        self.protected, self.policy = True, True
        self.routes = {}
        self.probes = probes.Probes(
            command=self.command, fetch=self.fetch, tcp=self.connect, clock=lambda: self.now,
            sleep=lambda seconds: setattr(self, "now", self.now + seconds),
            safe=lambda *args: self.protected, policy=lambda *args: self.policy,
        )

    def command(self, args, timeout):
        self.calls.append(args)
        if args[0] == sys.executable:
            return self.ip
        if args[0] == "/sbin/ifconfig":
            return "igb0 wg1 wg7" if self.alive else "igb0 wg1"
        if args[0] == probes.WG:
            assert args[1:3] == ["show", "wg7"]
            data = {"latest-handshakes": self.hs, "transfer": f"{self.rx}\t{self.tx}", "endpoints": self.endpoint}
            return f"{self.key}\t{data[args[-1]]}\n"
        if args[0] == "/sbin/route":
            return f" interface: {self.routes.get(args[-1], 'igb0')}\n flags: <UP,GATEWAY>\n"
        if args[0] == "/sbin/ping":
            count = int(args[args.index("-c") + 1])
            lost = args[-1] in self.failed
            if self.deltas and not lost:
                self.rx += 20
                self.tx += 30
            data = "" if lost else "".join(f"64 bytes from {args[-1]}: time={ms} ms\n" for ms in [11, 12, 400][:count])
            return data + f"{count} packets transmitted, {0 if lost else count} packets received, ...\n"
        raise AssertionError("unexpected command")

    def fetch(self, src, dest):
        self.calls.append(["https", src, dest])
        self.tx += 400
        self.rx += 2000
        return self.verdict

    def connect(self, src, dest):
        self.calls.append(["tcp", src, dest])
        if self.tcp:
            self.rx += 32
            self.tx += 32
        return self.tcp

    def check(self, **kwargs):
        return self.probes.check(self.p, self.inv, FIELDS, EXIT, **kwargs)

    def sent(self):
        return [call for call in self.calls if call[0] in ("tcp", "/sbin/ping", "https")]


class ExitSocketTests(unittest.TestCase):
    def setUp(self):
        self.sock = self.enterContext(patch.object(socket, "socket")).return_value
        self.sock.__enter__.return_value = self.sock
        self.tls = self.enterContext(patch.object(probes.ssl, "create_default_context")).return_value

    def test_limit_only_large_connected_segments_before_tls(self):
        response = self.enterContext(patch.object(probes.http.client, "HTTPResponse"))
        reply = response.return_value.__enter__.return_value
        reply.status, reply.getheader.return_value, reply.read.return_value = 200, "identity", b'{}'
        for mss in (1340, 1180, 1000):
            with self.subTest(mss=mss):
                self.sock.reset_mock()

                def negotiated(level, option):
                    self.sock.bind.assert_called_once_with(("10.1.1.9", 0))
                    self.sock.connect.assert_called_once_with((ENDPOINT, 443))
                    self.assertEqual((level, option), (socket.IPPROTO_TCP, socket.TCP_MAXSEG))
                    return mss

                def handshake(sock, server_hostname):
                    self.assertIs(sock, self.sock)
                    self.assertEqual(server_hostname, probes.CHECK_HOST)
                    sock.getsockopt.assert_called_once()
                    if mss > 1180:
                        sock.setsockopt.assert_called_once_with(socket.IPPROTO_TCP, socket.TCP_MAXSEG, 1180)
                    else:
                        sock.setsockopt.assert_not_called()
                    return self.tls

                self.sock.getsockopt.side_effect = negotiated
                self.tls.wrap_socket.side_effect = handshake
                self.assertEqual(probes._fetch("10.1.1.9", ENDPOINT), {})

    def test_mss_error_fails_closed_without_tls_or_retry(self):
        lab = Lab()
        lab.probes.fetch = probes._fetch
        for negotiated in (OSError("cannot read MSS"), 0, 1340):
            with self.subTest(negotiated=negotiated):
                self.sock.reset_mock()
                self.sock.getsockopt.side_effect = [negotiated]
                self.sock.setsockopt.side_effect = OSError("cannot limit TCP segment")
                result = lab.check(verify_exit=True)
                self.assertFalse(result["verified"])
                self.assertEqual(result["reason"], "exit_unavailable")
                self.tls.wrap_socket.assert_not_called()
                self.sock.connect.assert_called_once_with((lab.ip, 443))
                self.sock.__exit__.assert_called_once()

    def test_connectivity_only_probe_does_not_change_mss(self):
        self.assertTrue(probes._tcp("10.1.1.9", ENDPOINT))
        self.sock.getsockopt.assert_not_called()
        self.sock.setsockopt.assert_not_called()


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.lab = Lab()

    def test_partial_or_mixed_runtime_read_never_proves_ownership(self):
        lab = self.lab
        self.assertTrue(lab.probes.snapshot(lab.p, lab.inv, FIELDS)["matches"])
        for field, response in (("latest-handshakes", None), ("latest-handshakes", "other 0"),
                                ("latest-handshakes", "public -1"), ("transfer", None),
                                ("transfer", "public 1"), ("transfer", "public 1 -2"),
                                ("transfer", "other 0 0"), ("transfer", "public ? ?")):
            with self.subTest(field=field, response=response):
                def command(args, timeout):
                    return response if args[-1] == field else lab.command(args, timeout)

                with patch.object(lab.probes, "command", command):
                    runtime = lab.probes.snapshot(lab.p, lab.inv, FIELDS)
                self.assertFalse(runtime["matches"])
                self.assertFalse(runtime.get("quantum"))

    def test_hybrid_suite_requires_current_session_and_loaded_endpoint(self):
        lab = self.lab
        profile = dict(lab.p, quantum=True, multihop=True)
        lab.inv["servers"][0]["runtime_mtu"] = 1280
        binding = dict(suite="ML-KEM-1024 + HQC-256", peer=lab.key, endpoint=lab.endpoint, local="SENSITIVE")
        for session in (None, dict(binding, endpoint="127.0.0.1:12345"), binding):
            with patch("quantum.session", return_value=session):
                result = lab.probes.snapshot(profile, lab.inv, FIELDS)
            self.assertNotIn("SENSITIVE", json.dumps(result))
            if session is binding:
                self.assertTrue(result["quantum"])
                self.assertEqual(result["quantum_suite"], binding["suite"])
            else:
                self.assertNotIn("quantum_suite", result)
        self.assertNotIn("quantum_suite", lab.probes.snapshot(lab.p, lab.inv, FIELDS))
        lab.inv["servers"][0]["runtime_mtu"] = 1420
        with patch("quantum.session", return_value=binding):
            self.assertFalse(lab.probes.snapshot(profile, lab.inv, FIELDS)["matches"])
            single = dict(profile, multihop=False)
            self.assertTrue(lab.probes.snapshot(single, lab.inv, FIELDS)["quantum"])

    def test_endpoint_key_port_and_same_second_confirmed(self):
        for key, endpoint in (("other", f"{ENDPOINT}:3012"), ("public", f"{ENDPOINT}:3013"),
                              ("public", "45.142.26.3:3012")):
            lab = Lab()
            lab.key, lab.endpoint = key, endpoint
            self.assertEqual(lab.check()["reason"], "runtime_peer")
            self.assertFalse(lab.sent())
        lab = self.lab
        out = lab.check(verify_exit=True, before={"loaded_endpoint": "45.1.1.1:3013", "tx": 99999},
                        since=NOW + 0.9)
        self.assertTrue(out["verified"])
        self.assertEqual(out["exit_status"], "confirmed")
        self.assertEqual(out["ms"], 12)
        self.assertEqual(out["jitter"], 1)
        self.assertGreater(out["rx_delta"], 0)
        self.assertNotIn(FIELDS["pubkey"], json.dumps(out))
        self.assertEqual(lab.sent()[-1], ["https", "10.1.1.9", lab.ip])
        self.assertFalse(any("dump" in call for call in lab.calls))

    def test_unchanged_handshake_and_no_transfer_not_accepted(self):
        lab = self.lab
        self.assertFalse(lab.check(since=NOW, before={"loaded_endpoint": lab.endpoint, "handshake": NOW})["verified"])
        lab.deltas = False
        self.assertEqual(lab.check()["reason"], "counter_deltas")

    def test_delayed_handshake(self):
        lab = self.lab
        lab.hs = NOW - 200
        lab.probes.sleep = lambda seconds: setattr(lab, "hs", NOW)
        self.assertTrue(lab.check(since=NOW)["verified"])

    def test_idle_handshake_alone_never_repaired(self):
        self.lab.hs = NOW - 1800
        out = self.lab.check()
        self.assertEqual(out["status"], "degraded")
        self.assertEqual(out["reason"], "handshake_stale")
        self.assertNotIn("https", [c[0] for c in self.lab.calls])

    def test_admin_off_vs_hung_interface(self):
        lab = self.lab
        lab.alive = False
        lab.inv["servers"][0]["enabled"] = False
        self.assertEqual(lab.check()["reason"], "admin_disabled")
        self.assertFalse(lab.calls)
        lab.inv["servers"][0]["enabled"] = True
        self.assertEqual(lab.check()["reason"], "interface_down")
        self.assertEqual(lab.check()["status"], "failed")
        lab.inv["ha"] = True
        self.assertEqual(lab.check()["status"], "unverifiable")

    def test_no_proof_no_tunnel_packets(self):
        for mode in ("policy", "protected", "unknown_device"):
            lab = Lab()
            if mode == "unknown_device":
                lab.routes["1.1.1.1"] = "wg4"
            else:
                setattr(lab, mode, False)
            self.assertEqual(lab.check(verify_exit=True)["reason"], "probe_path")
            self.assertFalse(lab.sent())

    def test_source_must_belong_only_to_selected_interface(self):
        for duplicate in (True, False):
            lab = Lab()
            if duplicate:
                lab.inv["interfaces"][1]["addresses"].append("10.1.1.9/32")
            else:
                lab.inv["interfaces"][0]["addresses"].clear()
            self.assertEqual(lab.check()["reason"], "probe_path")
            self.assertFalse(lab.sent())

    def test_no_wan_route_or_monitor_down(self):
        lab = self.lab
        lab.inv["gateways"][0]["online"] = False
        self.assertEqual(lab.check()["reason"], "wan_down")
        lab.inv["gateways"][0]["online"] = True
        lab.routes[ENDPOINT] = "wg1"
        self.assertEqual(lab.check()["reason"], "entry_route")
        self.assertFalse(lab.sent())

    def test_one_target_or_icmp_filtered(self):
        lab = self.lab
        lab.failed.add("1.1.1.1")
        self.assertEqual(lab.check()["reason"], "partial_loss")
        lab.failed.add("9.9.9.9")
        lab.tcp = True
        out = lab.check()
        self.assertEqual(out["reason"], "icmp_filtered")
        self.assertTrue(out["verified"])
        self.assertIsNone(out["ms"])

    def test_stalled_peer_and_uncertain_wan(self):
        lab = self.lab
        lab.failed.update(("1.1.1.1", "9.9.9.9", ENDPOINT))
        self.assertEqual(lab.check()["status"], "degraded")
        lab.hs = 0
        self.assertEqual(lab.check()["status"], "failed")
        lab.inv["gateways"] = []
        self.assertEqual(lab.check()["reason"], "wan_unknown")

    def test_dual_stack_and_outer_family_separate(self):
        lab = self.lab
        lab.p["ipv6"] = "tunnel"
        out = lab.check()
        self.assertTrue(out["verified"])
        self.assertEqual(set(out["families"]), {"4", "6"})
        self.assertEqual({call[-2] for call in lab.sent()}, {"10.1.1.9", "fd00::7"})
        lab.failed.update(("2606:4700:4700::1111", "2620:fe::fe"))
        self.assertEqual(lab.check()["reason"], "family_unreachable")

    def test_exit_mismatch_dns_offline_and_private_response(self):
        lab = self.lab
        lab.verdict = {"mullvad_exit_ip": False, "ip": ENDPOINT}
        self.assertEqual(lab.check(verify_exit=True)["status"], "failed")
        lab.verdict = {"mullvad_exit_ip": True, "mullvad_exit_ip_hostname": "dk-cph-wg-001"}
        self.assertEqual(lab.check(verify_exit=True)["exit_status"], "mismatch")
        lab.verdict = {"mullvad_exit_ip": True}
        self.assertEqual(lab.check(verify_exit=True)["exit_status"], "unavailable")
        lab.ip = None
        self.assertEqual(lab.check(verify_exit=True)["reason"], "exit_dns")
        lab.ip = "127.0.0.1"
        lab.calls.clear()
        self.assertEqual(lab.check(verify_exit=True)["status"], "unverifiable")
        self.assertFalse(any(c[0] == "https" for c in lab.sent()))

    def test_exit_requires_its_own_peer_transfer(self):
        lab = self.lab
        lab.probes.fetch = lambda source, dest: lab.verdict
        result = lab.check(verify_exit=True)
        self.assertFalse(result["verified"])
        self.assertEqual(result["exit_status"], "unavailable")

    def test_exit_schema_and_no_public_ip_in_result(self):
        for malformed in (None, {}, {"mullvad_exit_ip": 1}, {"mullvad_exit_ip": "true"},
                          {"mullvad_exit_ip": True, "mullvad_exit_ip_hostname": "<script>"}):
            self.assertEqual(probes.exit_verdict(malformed, EXIT), ("unavailable", None))
        self.lab.verdict.update(ip="8.8.8.8", mullvad_exit_ip_hostname=EXIT + ".relays.mullvad.net")
        result = self.lab.check(verify_exit=True)
        self.assertTrue(result["verified"])
        self.assertNotIn("8.8.8.8", json.dumps(result))

    def test_daily_country_visits_cover_every_host_in_30_days(self):
        for count in (24, 25, 30, 50):
            pool = [{"hostname": f"host-{i}-{n}", "country_code": f"C{i:02}"}
                    for i in range(count) for n in range(10)]
            for start in (0, 7, 81, NOW // 86400):
                with self.subTest(count=count, start=start):
                    seen = set()
                    for day in range(start, start + 30):
                        chosen = probes.sample(pool, day)
                        self.assertEqual(chosen, probes.sample(pool[::-1], day))
                        self.assertEqual(len(chosen), 24)
                        self.assertEqual(len({r["country_code"] for r in chosen}), 24)
                        seen.update(r["hostname"] for r in chosen)
                    self.assertEqual(len(seen), len(pool))

    def test_small_changed_and_uneven_pools_never_reuse_old_targets(self):
        self.assertEqual(probes.sample([], NOW), [])
        pool = [{"hostname": f"{cc}-{i}", "country_code": cc}
                for cc, size in (("SE", 1), ("AT", 8), ("DE", 100), ("FR", 129)) for i in range(size)]
        for day in range(40):
            chosen = probes.sample(pool, day)
            self.assertEqual(len({r["hostname"] for r in chosen}), 24)
            self.assertEqual({r["country_code"] for r in chosen}, {"DE", "AT", "SE", "FR"})
        allowed = pool[3:9]
        self.assertCountEqual(probes.sample(allowed, NOW), allowed)

    def test_measurement_distinguishes_local_failure_no_reply_and_no_probe(self):
        lab = self.lab
        hosts = [dict(country_code="SE", hostname="entry", ipv4_addr_in=ENDPOINT)]
        measure = lambda: lab.probes.measure(lab.p, lab.inv, hosts, NOW)["entry"]
        lab.failed.add(ENDPOINT)
        missed = measure()
        self.assertEqual(missed.get("sent"), 3)
        self.assertEqual((missed["received"], missed["ms"], missed["loss"]), (0, None, 100))
        with patch.object(lab.probes, "_ping", return_value=None):
            broken = measure()
        self.assertEqual((broken["probe_status"], broken["sent"], broken["loss"]), ("error", None, None))
        with patch.object(lab.probes, "_ping", return_value=[10]):
            partial = measure()
        self.assertEqual((partial["received"], partial["ms"], partial["loss"]), (1, 10, 66.67))
        lab.routes[ENDPOINT] = "wg7"
        skipped = measure()
        self.assertEqual((skipped["probe_status"], skipped["sent"], skipped["loss"]), ("skipped", 0, None))
        self.assertEqual(len(lab.sent()), 1)

    def test_deadline_and_four_workers_bound_the_entry_measurement(self):
        lab = self.lab
        rows = [dict(hostname=f"host-{i}", country_code="DE", ipv4_addr_in=f"45.142.26.{i}")
                for i in range(1, 50)]
        with patch.object(probes, "ThreadPoolExecutor", wraps=probes.ThreadPoolExecutor) as pool:
            results = lab.probes.measure(lab.p, lab.inv, rows, NOW)
            pool.assert_called_once_with(max_workers=4)
        self.assertEqual(len(results), 24)
        self.assertEqual(sum(r["sent"] for r in results.values()), 72)
        ticks = iter([0, 44, 44.75])
        lab.probes.monotonic = lambda: next(ticks)
        with patch.object(lab.probes, "_ping", return_value=[]) as ping:
            lab.probes.measure(lab.p, lab.inv, rows[:1], NOW)
        self.assertEqual(ping.call_count, 1)
        self.assertEqual(ping.call_args.args[2:], (3, 0.25))

    def test_rotating_stratified_sample_bounded_wan_measurements(self):
        rows = [{"hostname": f"relay{i}", "country_code": "DE" if i < 50 else "SE",
                 "ipv4_addr_in": f"45.142.26.{i}"} for i in range(1, 51)]
        today = probes.sample(rows, NOW)
        self.assertEqual(len(today), 24)
        self.assertNotEqual(today, probes.sample(rows, NOW + 1))
        self.assertIn("SE", [r["country_code"] for r in today])
        lab = self.lab
        result = lab.probes.measure(lab.p, lab.inv, rows, NOW)
        self.assertEqual(len(result), 24)
        self.assertEqual(len(lab.sent()), 24)
        self.assertEqual({call[-2] for call in lab.sent()}, {"198.51.100.10"})
        self.assertEqual({row["ms"] for row in result.values()}, {12})

    def test_deadline_is_rechecked_after_generation_lock_before_route_and_ping(self):
        lab = self.lab
        rows = [dict(country_code="SE", hostname="entry", ipv4_addr_in=ENDPOINT)]
        for times, expected in (([45], []), ([0, 45], [1.5]), ([44, 44.75], [1, 0.25])):
            with self.subTest(generation_lookup_seconds=times):
                clock = 0
                ticks = iter(times)
                lab.probes.monotonic = lambda: clock

                @contextmanager
                def start():
                    nonlocal clock
                    clock = next(ticks)
                    yield

                with patch.object(lab.probes, 'command', wraps=lab.command) as command:
                    result = lab.probes.measure(lab.p, lab.inv, probes.ProbeBatch(rows, start), NOW)
                self.assertEqual([call.args[1] for call in command.call_args_list], expected)
                self.assertEqual(result['entry']['sent'], 3 if len(expected) == 2 else 0)

    def test_budget_and_unsafe_entry_skip(self):
        lab = self.lab
        rows = [{"hostname": "bad", "country_code": "DE", "ipv4_addr_in": "10.3.4.5"}]
        self.assertIsNone(lab.probes.measure(lab.p, lab.inv, rows, NOW)["bad"]["ms"])
        rows[0]["ipv4_addr_in"] = ENDPOINT
        ticks = iter([0, 46])
        lab.probes.monotonic = lambda: next(ticks)
        self.assertIsNone(lab.probes.measure(lab.p, lab.inv, rows, NOW)["bad"]["ms"])
        self.assertFalse(lab.sent())


class MeasurementProgress(unittest.TestCase):
    """Use the real job and probe adapter against an isolated command model."""
    def setUp(self):
        import test_engine as core

        f = self.f = core.Transaction()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.network = Lab()
        self.create_pool(28)
        f.lab.load = self.load
        f.lab.measure = self.measure
        self.assertTrue(f.edit(multihop=False)['ok'])

    def create_pool(self, count):
        import base64
        import hashlib
        import catalog
        import selection
        from test_selection import row

        codes = sorted(selection.EUROPE[:count], key=lambda code: code != "DE")
        pool = []
        for number, country in enumerate((cc for cc in codes for _ in range(10)), 1):
            if number == 1:
                pool.append(row(1))
                continue
            key = hashlib.sha256(f"synthetic-{number}".encode()).digest()
            pool.append(row(1, country.lower(), hostname=f"{country.lower()}-xxx-wg-{number:03}",
                            pubkey=base64.b64encode(key).decode(), multihop_port=3000 + number,
                            ipv4_addr_in=f"45.142.{number // 250}.{1 + number % 250}", ipv6_addr_in=None))
        self.pool = catalog.parse(pool)
        self.assertTrue(all(not r['errors'] for r in self.pool))

    def load(self, now, allow_stale=False):
        if self.f.lab.stale and not allow_stale:
            raise ValueError('catalog_stale')
        return dict(version=self.f.lab.version, relays=self.pool, fetched=now)

    def measure(self, profile, inv, rows, now):
        self.network.now = now
        self.network.calls.clear()
        return self.network.probes.measure(profile, self.network.inv, rows, now)

    def test_weekly_measurements(self):
        f = self.f
        names, countries = set(), set()
        for visit in range(52):
            f.lab.now = (20770 + 7 * visit) * 86400
            if visit % 3 == 0:
                f.restart()
                self.pool.reverse()
            result = f.act('measure')
            self.assertEqual(len(result), 24)
            names.update(result)
            countries.update(host[:2] for host in result)
            self.assertEqual(len(self.network.sent()), 24)
            self.assertEqual({call[call.index('-c') + 1] for call in self.network.sent()}, {'3'})
        self.assertEqual((len(countries), len(names)), (28, 280))
        self.assertEqual(names, {r['hostname'] for r in self.pool})
        self.assertFalse(f.lab.actions)

    def test_daily_measurements_and_irregular_runs(self):
        f = self.f
        self.create_pool(30)
        for start, intervals in ((20770, [1]), (20919, [7, 0, 3, 5, 2])):
            with self.subTest(start=start):
                f.lab.now = start * 86400
                names = set()
                for visit in range(30):
                    self.pool.reverse()
                    result = f.act('measure')
                    self.assertEqual(len(result), 24)
                    names.update(result)
                    f.lab.now += intervals[visit % len(intervals)] * 86400
                self.assertEqual(len(names), 300)

    def test_cursor_survives_catalogue_change_but_old_addresses_are_not_reused(self):
        f = self.f
        measured = f.act('measure')
        entry = next(h for h in measured if not h.startswith('de-'))
        f.edit(entry_hosts=[entry])
        self.assertEqual(f.act('preview')['ranked'][0]['entry_ms'], 12)
        server = next(r for r in self.pool if r['hostname'] == entry)
        server['ipv4_addr_in'] = "45.142.27.2"
        f.lab.version = "new"
        self.assertIsNone(f.act('preview')['ranked'][0]['entry_ms'])
        before = f.store.path(f.key, False).read_bytes()
        f.act('measure')
        self.assertEqual(self.network.sent()[0][-1], "45.142.27.2")
        # No sample cursor required if the entire eligible pool fits.
        self.assertEqual(before, f.store.path(f.key, False).read_bytes())

    def test_wan_requires_complete_identity_but_survives_catalogue_reordering(self):
        f = self.f
        server = self.pool[1]
        host = server['hostname']
        self.assertTrue(f.edit(entry_hosts=[host])['ok'])
        self.assertEqual(f.act('measure')[host]['ms'], 12)
        server['city_name'] = 'Display only'
        self.pool.reverse()
        f.lab.version = 'new'
        self.assertEqual(f.act('preview')['ranked'][0]['entry_ms'], 12)
        for field in ('relay', 'wan', 'outer', 'multihop', 'ipv6', 'targets', 'quantum'):
            with self.subTest(missing=field):
                eng = f.eng()
                del eng.live['entries'][host][field]
                self.assertIsNone(eng.rank(self.pool, None, False)[0]['entry_ms'])
        server['pubkey'] = self.pool[0]['pubkey']
        self.pool.pop(0)
        f.lab.version = 'rekey'
        self.assertIsNone(f.act('preview')['ranked'][0]['entry_ms'])

    def test_multihop_progress_and_de_filter_are_independent_of_single_hop(self):
        f = self.f
        allowed = ['DE', 'AT', 'CH']
        self.assertTrue(f.edit(entry_countries=allowed)['ok'])
        single = set(f.act('measure'))
        self.assertEqual(len(single), 24)
        self.assertTrue(f.edit(multihop=True, exit_countries=['CH'])['ok'])
        # Swiss entries cannot form a two-country path with a Swiss exit.
        eligible = {r['hostname'] for r in self.pool if r['country_code'] in ('DE', 'AT')}
        self.assertEqual(set(f.act('measure')), eligible)
        self.assertTrue(f.edit(exit_countries=['BE'])['ok'])
        self.assertEqual(set(f.act('measure')), single)
        self.assertEqual(sorted(f.store.read(f.key)['sample_v1'].values()), [1, 1])
        f.restart()
        self.assertTrue(f.edit(multihop=False)['ok'])
        self.assertEqual(single | set(f.act('measure')), {
            r['hostname'] for r in self.pool if r['country_code'] in allowed})
        self.assertEqual(sorted(f.store.read(f.key)['sample_v1'].values()), [1, 2])

    def test_catalogue_changed_mid_measurement_discards_batch(self):
        f = self.f
        measurements = f.act('measure')
        before = f.store.path(f.key, False).read_bytes()

        def refresh(*args):
            f.lab.version = 'new'
            return self.measure(*args)

        f.lab.measure = refresh
        with self.assertRaisesRegex(ValueError, 'catalog_changed'):
            f.act('measure')
        self.assertEqual(before, f.store.path(f.key, False).read_bytes())
        self.assertEqual(set(measurements), set(f.eng().live['entries']))

    def test_no_progress_from_preview_interruption_or_second_worker(self):
        import test_engine as core
        f = self.f
        first = set(f.act('measure'))
        state = f.store.path(f.key, False).read_bytes()
        f.act('preview')
        f.service.index()
        f.service.request('dashboard', {})
        with patch.object(f.lab, 'measure', side_effect=core.Crash):
            with self.assertRaises(core.Crash):
                f.act('measure')
        f.restart()
        job = f.service.request('measure', dict(id=f.key, rev=f.eng().row['rev']))['job']
        with f.store.lock(f.key):
            f.service.worker(job)
        self.assertEqual(f.service.job(job)['error'], 'busy')
        self.assertEqual(f.store.path(f.key, False).read_bytes(), state)
        again = set(f.act('measure'))
        self.assertFalse(first & again)

    def test_worker_progress_after_partial_send_but_not_local_errors_or_full_timeout(self):
        f = self.f
        first = probes.sample(self.pool, 0)
        next_names = {r['hostname'] for r in probes.sample(self.pool, 1)}
        first_names = {r['hostname'] for r in first}
        self.assertNotEqual(first_names, next_names)
        # A local command timeout is not evidence that all three probes were sent.
        with patch.object(self.network.probes, '_ping', return_value=None):
            errors = f.act('measure')
        self.assertEqual(set(errors), first_names)
        self.assertEqual({r['probe_status'] for r in errors.values()}, {'error'})
        self.assertNotIn('sample_v1', f.store.read(f.key))
        f.restart()
        with patch.object(self.network.probes, 'monotonic', side_effect=[0] + [45] * 24):
            skipped = f.act('measure')
        self.assertEqual(set(skipped), first_names)
        self.assertFalse(self.network.calls)
        self.assertNotIn('sample_v1', f.store.read(f.key))
        # One complete transmission, even without replies, commits exactly one visit.
        self.network.routes = {r['ipv4_addr_in']: 'wg7' for r in first[1:]}
        self.network.failed.add(first[0]['ipv4_addr_in'])
        job = f.service.request('measure', dict(id=f.key, rev=f.eng().row['rev']))['job']
        f.service.worker(job)
        self.assertEqual(f.service.job(job)['status'], 'done')
        self.assertEqual([c[-1] for c in self.network.sent()], [first[0]['ipv4_addr_in']])
        self.assertEqual(list(f.store.read(f.key)['sample_v1'].values()), [1])
        f.restart()
        self.network.routes.clear()
        self.assertEqual(set(f.act('measure')), next_names)
        self.assertEqual(list(f.store.read(f.key)['sample_v1'].values()), [2])

    def test_only_fresh_allowed_entries_after_filter_or_catalogue_change(self):
        f = self.f
        first = f.act('measure')
        allowed = sorted(first)[:2]
        f.edit(entry_hosts=allowed)
        self.pool = [r for r in self.pool if r['hostname'] != allowed[-1]]
        f.lab.version = 'changed'
        self.assertEqual(set(f.act('measure')), {allowed[0]})
        engine = f.eng()
        engine.state['blocked'] = {'|'.join([allowed[0]] * 2): f.lab.now + 600}
        engine.persist()
        self.network.calls.clear()
        self.assertEqual(f.act('measure'), {})
        self.assertFalse(self.network.sent())
        f.lab.stale = True
        with self.assertRaisesRegex(ValueError, 'catalog_stale'):
            f.act('measure')
        self.assertFalse(self.network.sent())

    def test_wan_context_and_profile_are_independent(self):
        import test_engine as core
        f = self.f
        first = set(f.act('measure'))
        f.edit(wan='wan2')
        result = f.act('measure')
        self.assertFalse(self.network.sent())
        self.assertEqual(set(result), first)
        f.edit(wan='wan')
        again = set(f.act('measure'))
        self.assertFalse(first & again)
        second = core.Transaction()
        second.setUp()
        self.addCleanup(second.doCleanups)
        second.lab.load, second.lab.measure = self.load, self.measure
        self.assertTrue(second.edit(multihop=False)['ok'])
        self.assertEqual(set(second.act('measure')), first)


if __name__ == "__main__":
    unittest.main()

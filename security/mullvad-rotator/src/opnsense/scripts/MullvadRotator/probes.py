"""FreeBSD probes. No wg dump, proxy, shell, configurable URL or fallback route."""
from collections import defaultdict
from contextlib import contextmanager, nullcontext
from concurrent.futures import ThreadPoolExecutor
import http.client
from ipaddress import ip_address, ip_interface
import json
import re
import socket
import ssl
import statistics
import subprocess
import sys
import time

from catalog import public_ip
import health
import quantum

CHECK_HOST = "am.i.mullvad.net"
EXIT_MAXSEG = 1180
WG = "/usr/bin/wg"


class ProbeBatch(list):
    """Eligible rows plus permission to launch work on their catalogue generation."""
    def __init__(self, rows, start):
        super().__init__(rows)
        self.start = start


def _command(argv, timeout, start=nullcontext):
    try:
        with start() as remaining:
            if remaining is not None:
                timeout = min(timeout, remaining)
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, env={"LC_ALL": "C"})
        with proc:
            try:
                output, _ = proc.communicate(timeout=timeout)
            except BaseException:
                proc.kill()
                raise
        # ping returns 2 if all probes were sent but none returned.
        if proc.returncode == 0 or (argv[0] == "/sbin/ping" and proc.returncode == 2):
            return output.decode("ascii", "replace")
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _bound(source, dest):
    family = socket.AF_INET if ip_address(source).version == 4 else socket.AF_INET6
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(2)
        sock.bind((source, 0))
        sock.connect((dest, 443))
        return sock
    except OSError:
        sock.close()
        raise


def _tcp(source, dest):
    try:
        with _bound(source, dest):
            return True
    except OSError:
        return False


def _fetch(source, dest):
    # Connect to the checked numeric address only. Retain the real name for TLS.
    ctx = ssl.create_default_context()
    with _bound(source, dest) as sock:
        # FreeBSD can keep the WAN MSS even when PF routes this socket through
        # a 1280-byte WireGuard tunnel. Limit the connected socket before TLS.
        mss = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG)
        if mss <= 0:
            return None
        if mss > EXIT_MAXSEG:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, EXIT_MAXSEG)
        with ctx.wrap_socket(sock, server_hostname=CHECK_HOST) as stream:
            request = f"GET /json HTTP/1.1\r\nHost: {CHECK_HOST}\r\nConnection: close\r\n\r\n"
            stream.sendall(request.encode("ascii"))
            with http.client.HTTPResponse(stream) as response:
                response.begin()
                if response.status != 200 or response.getheader("Content-Encoding", "identity") != "identity":
                    return None
                raw = response.read(16385)
                if len(raw) > 16384:
                    return None
                return json.loads(raw)


def exit_verdict(payload, expected):
    """No public address retained, used as an identity, or compared to a relay IP."""
    if type(payload) is not dict or type(payload.get("mullvad_exit_ip")) is not bool:
        return "unavailable", None
    if not payload["mullvad_exit_ip"]:
        return "mismatch", None
    host = payload.get("mullvad_exit_ip_hostname")
    # Positive attribution to the service alone cannot prove a particular exit.
    if not isinstance(host, str) or not expected:
        return "unavailable", None
    host = host.lower().rstrip(".").removesuffix(".relays.mullvad.net")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", host):
        return "unavailable", None
    if host == expected:
        return "confirmed", host
    if re.fullmatch(r"[a-z]{2}-[a-z0-9]+-wg-[0-9]+", host):
        return "mismatch", host
    return "unavailable", None


def sample(rows, visit):
    """Select the visit-th batch from the currently eligible country/host pool."""
    countries = defaultdict(list)
    for row in rows:
        countries[row["country_code"]].append(row)
    if not countries:
        return []
    codes = sorted(countries)
    # Allocate complete rounds while skipping exhausted countries. Any
    # remaining slots rotate among countries with at least one host left.
    rounds, slots, remaining = 0, 24, codes
    while remaining and slots >= len(remaining):
        slots -= len(remaining)
        rounds += 1
        remaining = [code for code in remaining if len(countries[code]) > rounds]
    offsets = {code: visit * min(rounds, len(countries[code])) for code in codes}
    extra = []
    if remaining:
        cycles, start = divmod(visit * slots, len(remaining))
        for i, code in enumerate(remaining):
            offsets[code] += cycles + (i < start)
        extra = (remaining[start:] + remaining[:start])[:slots]
    for bucket in countries.values():
        bucket.sort(key=lambda row: row["hostname"])
    picked = []
    for slot in range(rounds + 1):
        for code in codes if slot < rounds else extra:
            bucket = countries[code]
            if slot < len(bucket):
                picked.append(bucket[(offsets[code] + slot) % len(bucket)])
    return picked


def stats(times, sent, now):
    median = statistics.median(times) if times else None
    return {
        "time": int(now), "ms": median,
        "sent": sent, "received": len(times) if sent is not None else None,
        "probe_status": ("error" if sent is None else "skipped" if not sent else
                         "no_reply" if not times else "partial" if len(times) < sent else "complete"),
        "loss": round(100 * (sent - len(times)) / sent, 2) if sent else None,
        "jitter": statistics.median(abs(t - median) for t in times) if times else None,
    }


def _find(items, key, value):
    found = [i for i in items if i[key] == value]
    if len(found) != 1:
        raise ValueError("identity")
    return found[0]


def _server(p, inv):
    server = _find(inv["servers"], "uuid", p["server"])
    if (server["interface"] != f'wg{p["instance"]}' or not re.fullmatch(r"wg[0-9]+", server["interface"])
            or _find(inv["interfaces"], "id", p["interface"])["device"] != server["interface"]):
        raise ValueError("identity")
    return server


def _source(addresses, family):
    for address in addresses:
        ip = ip_interface(address).ip
        if (ip.version == family and not (ip.is_link_local or ip.is_loopback or ip.is_multicast
                                          or ip.is_unspecified or ip.is_reserved)):
            return str(ip)
    raise ValueError("no_source")


class Probes:
    def __init__(self, command=_command, fetch=_fetch, tcp=_tcp, clock=time.time,
                 monotonic=time.monotonic, sleep=time.sleep, safe=None, policy=None):
        self.command, self.fetch, self.tcp = command, fetch, tcp
        self.clock, self.monotonic, self.sleep = clock, monotonic, sleep
        if safe is None or policy is None:
            import routing
            safe = safe or routing.probe_safe
            policy = policy or routing.probe_policy
        self.safe, self.policy = safe, policy

    def _launch(self, args, timeout, start):
        if self.command is _command:
            return _command(args, timeout, start)
        with start() as remaining:
            return self.command(args, min(timeout, remaining) if remaining is not None else timeout)

    def _via(self, dest, timeout=1.5, start=nullcontext):
        family = "-inet" if ip_address(dest).version == 4 else "-inet6"
        raw = self._launch(["/sbin/route", "-n", "get", family, dest], timeout, start)
        if not raw or "REJECT" in raw or "BLACKHOLE" in raw:
            return None
        found = re.search(r"^\s*interface:\s+([^\s]+)\s*$", raw, re.MULTILINE)
        return found.group(1) if found else None

    def _wan(self, p, inv, dest, timeout=1.5, start=nullcontext):
        family = p["outer"]
        dest = public_ip(dest, family)
        wan = _find(inv["interfaces"], "id", p["wan"])
        if not wan.get("up", True):
            raise ValueError("wan_down")
        if (not wan["enabled"] or wan["device"].startswith("wg") or
                self._via(dest, timeout, start) != wan["device"]):
            raise ValueError("entry_route")
        monitor = [g.get("online") for g in inv["gateways"]
                   if g["interface"] == wan["id"] and g["enabled"] and g["family"] == family]
        if False in monitor:
            raise ValueError("wan_down")
        return _source(wan["addresses"], family), True in monitor

    def route(self, profile, inventory, fields):
        try:
            self._wan(profile, inventory, fields["serveraddress"])
            return True
        except (ValueError, KeyError, TypeError):
            return False

    def entry_online(self, profile, inventory, fields):
        """Positive WAN evidence before recovering a known inert peer."""
        entry = fields["serveraddress"]
        source, online = self._wan(profile, inventory, entry)
        return online or bool(self._ping(source, entry, 2, 4))

    def _ping(self, source, dest, count, timeout, *, start=nullcontext):
        family = ip_address(source).version
        dest = public_ip(dest, family)
        text = self._launch(["/sbin/ping", f"-{family}", "-n", "-c", str(count),
                             "-i", "0.4", "-t", "3", "-W", "1200", "-S", source, dest], timeout, start)
        if not text:
            return None
        # Reject partial runs, local command errors and duplicates.
        summary = re.search(rf"^{count} packets transmitted, (\d+) packets? received", text, re.MULTILINE)
        if not summary:
            return None
        unique = "\n".join(line for line in text.splitlines() if "(DUP!)" not in line)
        values = re.findall(r"\btime[=<]([0-9]+(?:\.[0-9]+)?)\s*ms", unique)
        if len(values) != int(summary.group(1)) or len(values) > count:
            return None
        return [float(rtt) for rtt in values]

    def measure(self, profile, inventory, candidates, now):
        deadline = self.monotonic() + 45

        @contextmanager
        def guarded_start():
            # Checking the shared catalogue may itself consume the remaining
            # budget. Recheck inside the lock immediately before each launch.
            with candidates.start():
                remaining = deadline - self.monotonic()
                if remaining <= 0:
                    raise ValueError('probe_deadline')
                yield remaining

        start = guarded_start if isinstance(candidates, ProbeBatch) else nullcontext

        def run(row):
            dest = row[f'ipv{profile["outer"]}_addr_in']
            try:
                remaining = deadline - self.monotonic()
                if remaining > 0:
                    source, _ = self._wan(profile, inventory, dest, min(1.5, remaining), start)
                    remaining = deadline - self.monotonic()
                    if remaining > 0:
                        times = self._ping(source, dest, 3, min(4, remaining), start=start)
                        return row["hostname"], stats(times or [], 3 if times is not None else None, self.clock())
            except ValueError as exc:
                if str(exc).startswith("catalog_"):
                    raise
            return row["hostname"], stats([], 0, self.clock())

        with ThreadPoolExecutor(max_workers=4) as pool:
            # Engine supplies a profile-specific batch. Bound every caller,
            # including direct diagnostics with a larger candidate list.
            batch = sample(candidates, 0) if len(candidates) > 24 else candidates
            return dict(pool.map(run, batch))

    def snapshot(self, profile, inventory, fields):
        runtime = {"handshake": None, "rx": None, "tx": None, "loaded_endpoint": None,
                   "matches": False, "interface_up": None}
        try:
            server = _server(profile, inventory)
            device = server["interface"]
            listing = self.command(["/sbin/ifconfig", "-l", "-u"], 2)
            if not listing or not listing.strip():
                return runtime
            runtime["interface_up"] = device in listing.split()
            if not runtime["interface_up"]:
                return runtime

            binding = None
            if profile.get("quantum"):
                if profile["multihop"] and server.get("runtime_mtu") != quantum.MULTIHOP_MTU:
                    return runtime
                binding = quantum.session(profile, fields, self.command)
                if not binding:
                    return runtime
            expected = binding["peer"] if binding else fields["pubkey"]

            def show(item, columns):
                text = self.command([WG, "show", device, item], 2)
                if text is None:
                    raise ValueError("runtime_unavailable")
                parts = text.split()
                if len(parts) != columns + 1 or parts[0] != expected:
                    raise ValueError("runtime_peer")
                return parts[1:]

            endpoint, = show("endpoints", 1)
            host, port = endpoint.rsplit(":", 1)
            ip = ip_address(host.strip("[]"))
            port = int(port)
            if not 1 <= port <= 65535:
                return runtime
            runtime["loaded_endpoint"] = f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"
            # A matching endpoint alone cannot authorize recovery. Each
            # independent wg response must identify the same, single peer.
            counts = show("latest-handshakes", 1) + show("transfer", 2)
            if any(not re.fullmatch(r"[0-9]{1,20}", n) or int(n) >= 1 << 64 for n in counts):
                return runtime
            runtime["handshake"], runtime["rx"], runtime["tx"] = map(int, counts)
            if binding:
                runtime["matches"] = binding["endpoint"] == runtime["loaded_endpoint"]
            else:
                runtime["matches"] = ip == ip_address(fields["serveraddress"]) and port == int(fields["serverport"])
            if binding and runtime["matches"]:
                runtime.update(quantum=True, quantum_suite=binding["suite"])
        except (ValueError, TypeError, KeyError):
            runtime["matches"] = False
        return runtime

    def _path(self, p, inv, source, targets):
        # A source bind by itself does not select a route on FreeBSD.
        owners = [iface["id"] for iface in inv["interfaces"]
                  if any(str(ip_address(addr.split("/", 1)[0].split("%", 1)[0])) == source
                         for addr in iface.get("addresses", []))]
        if owners != [p["interface"]] or not self.safe(p, inv, source):
            return False
        via = [self._via(dest) for dest in targets]
        if not all(via):
            return False
        device = _server(p, inv)["interface"]
        if all(route == device for route in via):
            return True
        uplinks = {_find(inv["interfaces"], "id", key)["device"] for key in p["uplinks"]}
        return all(route in uplinks | {device} for route in via) and self.policy(p, inv, source)

    def _exit(self, p, inv, source, expected):
        # Bound getaddrinfo independently of the system resolver's retry policy.
        query = ("import socket; print(socket.getaddrinfo('am.i.mullvad.net',443,"
                 "socket.AF_INET,socket.SOCK_STREAM)[0][4][0])")
        answer = self.command([sys.executable, "-I", "-c", query], 3)
        if not answer:
            return "unavailable", None, "exit_dns"
        try:
            dest = public_ip(answer.strip(), 4)
            if not self._path(p, inv, source, [dest]):
                return "unavailable", None, "probe_path"
            verdict, host = exit_verdict(self.fetch(source, dest), expected)
            return verdict, host, "exit_" + verdict
        except (ValueError, OSError, http.client.HTTPException, RecursionError):
            return "unavailable", None, "exit_unavailable"

    def _family(self, p, inv, source, targets):
        """One short cycle. A single filtered target is not a tunnel failure."""
        if not self._path(p, inv, source, targets):
            raise ValueError("probe_path")
        with ThreadPoolExecutor(max_workers=3) as pool:
            batches = list(pool.map(lambda dest: self._ping(source, dest, 3, 4), targets))
        if any(batch is None for batch in batches):
            raise ValueError("ping_unavailable")
        times = [rtt for batch in batches for rtt in batch]
        if times:
            return times, "partial_loss" if any(len(batch) < 3 for batch in batches) else "ok"
        if not self._path(p, inv, source, targets):
            raise ValueError("probe_path")
        with ThreadPoolExecutor(max_workers=3) as pool:
            tcp = list(pool.map(lambda dest: self.tcp(source, dest), targets))
        return [], "icmp_filtered" if any(tcp) else "unreachable"

    def check(self, profile, inventory, fields, exit_host, before=None, since=None, verify_exit=False):
        """Bound active tunnel test, with optional post-change exit attribution.

        Counter deltas must belong to the same *loaded* peer on both snapshots.
        In particular a pre-switch total for the old peer is not comparable.
        """
        p = {**health.DEFAULTS, **profile}
        inv = inventory
        result = dict(stats([], 0, self.clock()), verified=False, exit_status="unchecked",
                      exit_host=None, runtime={}, families={})

        def finish(status, reason):
            return dict(result, status=status, reason=reason, time=int(self.clock()))

        try:
            if health.validate(p):
                return finish("unverifiable", "invalid_health_settings")
            server = _server(p, inv)
            peer = _find(inv["clients"], "uuid", p["peer"])
            if (not inv["enabled"] or not server["enabled"] or not peer["enabled"] or
                    not _find(inv["interfaces"], "id", p["interface"])["enabled"]):
                return finish("unverifiable", "admin_disabled")
            if inv["ha"] or server["carp"] or peer["uuid"] not in server["peers"]:
                return finish("unverifiable", "identity")
            entry = fields["serveraddress"]
            wan_source, online = self._wan(p, inv, entry)
            sources = {family: _source(server["tunneladdress"], family)
                       for family in ((4, 6) if p["ipv6"] == "tunnel" else (4,))}
            for attempt in range(p["retries"] + 1):
                if attempt:
                    self.sleep(2)
                start = result["runtime"] = self.snapshot(p, inv, fields)
                if start["interface_up"] is False:
                    if not all(self.safe(p, inv, src) for src in sources.values()):
                        return finish("unverifiable", "probe_path")
                    if not online and not self._ping(wan_source, entry, 2, 4):
                        return finish("unverifiable", "wan_unknown")
                    return finish("failed", "interface_down")
                if not start["matches"] or start["tx"] is None:
                    if attempt < p["retries"]:
                        continue
                    return finish("unverifiable", "runtime_peer")
                times, outcomes = [], {}
                for family, source in sources.items():
                    dests = [health.TARGETS[name][family] for name in p["targets"]]
                    rtts, reason = self._family(p, inv, source, dests)
                    times.extend(rtts)
                    outcomes[str(family)] = reason
                result["families"] = outcomes
                result.update(stats(times, 3 * len(outcomes) * len(p["targets"]), self.clock()))
                end = result["runtime"] = self.snapshot(p, inv, fields)
                if not end["matches"] or end["tx"] is None:
                    return finish("unverifiable", "runtime_changed")
                if not self.route(p, inv, fields):
                    return finish("unverifiable", "entry_route")
                rx, tx = end["rx"] - start["rx"], end["tx"] - start["tx"]
                if min(rx, tx) < 0:
                    return finish("unverifiable", "counter_reset")
                result.update(rx_delta=rx, tx_delta=tx)
                # Same-second handshake is admissible for a new peer. For
                # an unchanged endpoint do not accept a pre-existing handshake.
                handshake = end["handshake"]
                age = int(self.clock()) - handshake
                fresh = bool(handshake and 0 <= age <= 180)
                if since is not None:
                    fresh &= handshake >= int(since)
                    if before and before.get("loaded_endpoint") == end["loaded_endpoint"]:
                        fresh &= handshake > (before.get("handshake") or 0)
                all_failed = all(v == "unreachable" for v in outcomes.values())
                partial = "unreachable" in outcomes.values()
                if not partial and rx and tx and fresh:
                    break
                if attempt < p["retries"]:
                    continue
                if all_failed:
                    if not online and not self._ping(wan_source, entry, 2, 4):
                        return finish("unverifiable", "wan_unknown")
                    if rx == 0 and not fresh and age >= 0:
                        return finish("failed", "tunnel_unresponsive")
                    return finish("degraded", "targets_unreachable")
                if partial:
                    return finish("degraded", "family_unreachable")
                if not rx or not tx:
                    return finish("unverifiable", "counter_deltas")
                return finish("degraded", "handshake_stale")
            if verify_exit:
                status, host, reason = self._exit(p, inv, sources[4], exit_host)
                if status == "unavailable":
                    result.update(exit_status=status)
                    return finish("unverifiable", reason)
                # Reconfirm that even the HTTPS request moved bytes on this
                # peer, after DNS and the second route/PF proof.
                last = result["runtime"] = self.snapshot(p, inv, fields)
                if (not last["matches"] or last["tx"] is None or
                        last["rx"] <= end["rx"] or last["tx"] <= end["tx"]):
                    result.update(exit_status="unavailable")
                    return finish("unverifiable", "exit_unavailable")
                result.update(exit_status=status, exit_host=host)
                if status == "mismatch":
                    return finish("failed", reason)
            result["verified"] = True
            if "icmp_filtered" in outcomes.values():
                return finish("degraded", "icmp_filtered")
            if "partial_loss" in outcomes.values():
                return finish("degraded", "partial_loss")
            if result["ms"] is not None and result["ms"] > p.get("target_ms", 50):
                return finish("degraded", "slow")
            return finish("healthy", "ok")
        except (ValueError, KeyError, TypeError, OSError) as exc:
            code = str(exc)
            known = {"entry_route", "wan_down", "no_source", "probe_path", "identity", "ping_unavailable"}
            return finish("unverifiable", code if code in known else "probe_error")

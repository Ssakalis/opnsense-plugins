# os-mullvad-rotator

[Deutsch](README.md) · [Build and install](docs/Build.md) · [Test report](docs/Tests.md)

Independent BSD-2-Clause community plugin for OPNsense CE 26.7. No official affiliation with Mullvad or OPNsense. **0.3.0 is a development build for an isolated lab.** Native FreeBSD package installation, live WireGuard changes and client leak checks remain unverified.

Use an existing, dedicated Mullvad WireGuard instance with one enabled, exclusive peer and an assigned interface. The plugin generates no keys and stores no account or administrator credentials. Multiple profiles use separate UUIDs, revisions, locks, recovery journals and evidence.

| Mode | Selection | Managed fields in the existing peer |
|---|---|---|
| **Single-hop** · default for new profiles | One server selected by entry filters | That server's address and public key, UDP 51820 |
| **Multihop** · optional per profile | Distinct entry and exit servers | Entry address, exit multihop port and exit public key |

The multihop port can reveal the exit. A failed selection never switches modes automatically. When upgrading from 0.1.0, saved drafts and active policies without an explicit mode retain multihop. Changes to **Profiles → Multihop** take effect after preview and successful activation.

**Selecting clients here does not route them.** The GUI reads native objects and PF state. Configure aliases, rules, NAT, DNS, gateways and policy routing in OPNsense. The plugin does not change those controls or the default route. A router probe cannot establish that a client's kill switch works.

## Optional features in 0.3.0

Add the [dashboard widget](docs/Widget.md) to review observed tunnel checks. Enable [notifications](docs/Notifications.md) per profile for the OPNsense bell, ntfy, Gotify or a webhook. Configure [provider exclusions, RAM-only filters and location preferences](docs/Selection.md) under **Servers and countries**. Under **Profiles**, the [Mullvad helpers](docs/Mullvad.md) match an existing peer locally and calculate optional in-tunnel DNS filter addresses. The configuration file stays in your browser. Existing profiles keep their current mode and have all new options disabled until selected.

For private builds and native updates, see [signed package channels](../../distribution/README.md) and [CI setup](../../ci/README.md). No public feed or production signing key is supplied.

## Safe lab setup

1. Use independent management access, a snapshot, two WireGuard instances and a control client. For CE 26.7 amd64, sign in to [GitHub Actions](https://github.com/Ssakalis/opnsense-plugins/actions/workflows/manual-package.yml) and [download the unsigned package](../../ci/README.md#manual-download) within seven days of a successful run. Check the package contents and SHA-256 against the selected run. Install with `pkg add ./os-mullvad-rotator-0.3.0.pkg` on the test firewall only. See [Build](docs/Build.md) for local builds and upgrades.
2. Open **VPN → Mullvad Rotator → Profiles**. Select the instance by UUID, its peer and the assigned interface. Leave **Multihop** off for one server or select it for two hops. Check Disable Routes, inner Allowed IPs, dedicated gateways per family, entry uplink, all possible WANs, source interfaces, protected alias, separate IPv6 scope and local destinations. Keep schedule and watchdog disabled during commissioning. Save the draft.
3. In **Servers and countries**, fetch the catalog. Review the European allowlist for a single server or separate lists for entry and exit. Global exclusions apply in both modes. Empty include lists allow nothing. Scheduled rotation changes the single server or both multihop relays. Germany has no special treatment.
4. Set up static leases for A and B in MULLVAD_CLIENTS. Keep C outside. Preserve local restrictions. On each source network, place specific VPN DNS handling and narrow local exceptions before the tagged nonlocal WG gateway pass, followed immediately by the corresponding unconditional nonlocal block. Use quick inbound rules before broad passes. Block that tag outbound on every direct uplink, source and destination any. Check WG source NAT and test both gateway failure modes. Either tunnel IPv6 fully or block external IPv6 for every protected source. An IPv4 list cannot cover temporary IPv6 addresses. Consider a separate VLAN.
5. Protect firewall-originated probes independently. See the [English operator summary](docs/Health.md#english-operator-summary). Run the routing audit and resolve contradictions. In the isolated lab, test fresh IPv4, IPv6, DNS and permitted local connections on A/B and C. Repeat with a silent tunnel, a down gateway after rule recalculation, and restored service. Inspect counters and the paths on both uplinks. Failures may expose your WAN IP. Use harmless data. Document actual evidence separately from manual configuration review for each family.
6. Run **Check only**, optionally measure servers or entries over WAN, then **Preview**. Only after completing the checks, confirm **Apply rules and switch now**. Public IP changes can disrupt sessions. Compare the configured and loaded peer, recent handshake, increasing counters, external exit and the untouched control tunnel. Test reload, WAN changes and reboot. Enable scheduling and watchdog only after acceptance. A saved draft requires another explicit, verified activation.

## Operation

The shared catalog refresh defaults to 03:45 and rotation to 04:00 local time. New selection stops after 72 hours without a valid refresh. Active sampling uses up to 24 WAN entries and never adds two WAN pings as end-to-end latency. The preferred target is 50 ms. The watchdog defaults to five-minute checks when enabled. It confirms three failed cycles, waits through grace and cooldown, then uses a scoped re-sync before considering a replacement. No hard restart is implemented. Unsupported service hashes, HA, a missing interface, unresolved probe routing and ambiguous identity block automatic peer writes.

Manual evidence expires with retention or relevant configuration changes. Configuration backups can contain private keys. Protect them and the recovery directory under `/conf/mullvadrotator`. The plugin contacts the public catalog, candidate entries, approved probe targets and the Mullvad connection check. There is no telemetry. If a transaction is unresolved, preserve the native configuration and recovery files together. Never force a global reload or flush states. Before uninstalling, pause and verify the current connection or explicitly release with an eligible baseline.

Run `sh tools/check.sh` for offline tests. See [API](docs/API.md), [native adapter](docs/Adapter.md), [routing](docs/Routing.md), [lab plan](docs/Lab.md), [operations](docs/Operations.md), [change log](CHANGELOG.md) and [upstream review plan](docs/Upstream.md). Detailed field and lab instructions are in German. The web interface supports both languages. The plugin has not been submitted to OPNsense.

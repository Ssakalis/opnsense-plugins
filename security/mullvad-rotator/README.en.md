# os-mullvad-rotator

[Deutsch](README.md) · [Signed installation](../../distribution/README.md#stable-channel-installation) · [Build and install](docs/Build.md) · [Test report](docs/Tests.md)

Independent BSD-2-Clause community plugin for OPNsense CE 26.7 amd64. No official affiliation with Mullvad or OPNsense. This guide covers **version 0.6.18**. Check the verified package channel for the installable version. See the [test report](docs/Tests.md) for live results and limitations.

Select an existing tunnel or choose **Create tunnel** in the toolbar to add a disabled WireGuard peer and instance. Load a Mullvad `.conf` or enter the device private key and the Mullvad server public key manually. The wizard requires HTTPS and Web Crypto with X25519. It derives the instance public key locally before sending the private key directly to OPNsense. If derivation fails, the wizard stops before the first POST. Protect the native configuration and its backups. Verify both entries in **VPN → WireGuard** before enabling them. Rotation requires a dedicated instance with one enabled, exclusive peer and an assigned interface.

| Mode | Selection | Peer with quantum resistance off |
|---|---|---|
| **Single-hop** · default for new profiles | One server selected by entry filters | That server's address and public key, UDP 51820 |
| **Multihop** · optional per profile | Distinct entry and exit servers | Entry address, exit multihop port and exit public key |

The multihop port can reveal the exit. A failed selection never switches modes automatically. When upgrading from 0.1.0, saved drafts and active policies without an explicit mode retain multihop. Changes to **Profiles → Multihop** take effect after preview and successful activation.

**Saving a draft leaves client routes unchanged.** Configure aliases, pass rules, NAT, DNS, gateways and policy routing in OPNsense. The setup shortcut can prefill a draft with a detected tunnel, its mode and countries. New GUI drafts start with scheduling off. Existing settings stay unchanged.

**Missing an IPv4 gateway?** The tunnel wizard suggests an address. Enable WireGuard and apply the changes. Assign and enable its interface, then click **Apply** again in **VPN → WireGuard**. Reload the Rotator and select the detected tunnel. Profiles can create the matching non-upstream system gateway after confirmation. Review and apply it in System → Gateways. Existing gateways are preserved.

**For clients without usable IPv6**, explicitly select **Profiles → IPv6 policy → IPv4 only · no IPv6 protection**. Use only IPv4 sources and leave the IPv6 alias and gateway empty. IPv6 traffic can bypass the VPN in this mode. For dual-stack clients, keep **Block external IPv6** or choose **Tunnel IPv6** and configure the corresponding rules.

## Optional kill switch for one client

In **Routing and kill switch**, review the fixed IPv4 address, an optional fixed IPv6 address for the same client, the source LAN and every direct uplink. Changing this setting requires the plugin configuration privilege, **Firewall: Rules** and **Firewall: NAT: Source NAT**. Confirm the change separately to reload the filter.

Basic protection marks packets from those addresses as they enter the LAN interface. The mark survives source NAT. A quick outbound block on each selected uplink drops marked packets. Pausing rotation leaves this protection in place.

For a single IPv4 address, the plugin can restrict an existing LAN pass to nonlocal destinations, add an adjacent block and protect the router probe path. To extend basic protection, select **Check full protection**. Review the proposed changes before choosing **Complete protection**. **The LAN rules remain in place after disabling the kill switch.**

**Test on the client.** Existing connection states can remain valid. Try fresh connections with a silent tunnel and after recalculating rules without the gateway. Other addresses, including temporary IPv6 addresses, need separate protection. Before uninstalling, set up and verify independent protection. The next filter reload cannot regenerate the blocks without the plugin.

## Repair an unresponsive tunnel

An active profile can have a failed or unverified connection. Use **Watchdog → Check only · no repair** to inspect the path. To change servers on an active, unpaused profile, open **Rotation → Active rules**. Choose **Rotate now** for automatic selection, which changes both servers in multihop mode. For a specific server, choose **Switch to this server**. In multihop mode, select both entry and exit, then choose **Switch to this pair**. You can keep one hop when selecting the pair manually. Review the confirmation before proceeding. The public IP can change.

With a healthy tunnel, these controls perform a normal rotation. If the tunnel fails, they check the outage twice before attempting one replacement. Recovery requires a saved and loaded kill switch. The rules remain in place throughout the switch and any rollback. With quantum resistance enabled, the helper negotiates a new session. Check the replacement exit, tunnel and protected clients before relying on connectivity. A WAN outage or an uncertain route requires separate diagnosis.

The optional watchdog tries to restore the current connection first if the current target remains eligible. If that fails, it can select an eligible alternative. Manual and watchdog recovery share the cooldown and hourly limit. Scheduled rotations still require a working tunnel.

**New in 0.6.18.** If OPNsense loads the filter before WireGuard has its addresses, the Rotator can restore the last confirmed PQ tunnel at startup. This requires an unchanged approved configuration and an active kill switch. Upgrade both packages, resume the profile and wait for the first successful [protection check](docs/Health.md) before rebooting.

**Since 0.6.17.** The API accepts ISO weekdays in any order. Both `[6, 7]` and `[7, 6]` mean Saturday and Sunday. Reordering the same days preserves due rotations, retry deadlines and attempt counts. Skipped rotations stay skipped.

**Since 0.6.16.** When the Rotator first adopts a working connection without changing the peer, it waits for the next scheduled time. An interval edit moves the next watchdog check relative to the last cycle, while an existing repair wait stays in effect.

If applying a draft detects a missing or changed active relay, the status bell can clear the matching warning after a verified reassignment, even while paused. [Fresh installation and operating checks](docs/Lab.md#abnahme-0616)

**Since 0.6.13.** A corrupt or unwritable alarm cache no longer changes the result of a watchdog check, scheduled rotation or recovery. With a one-minute interval, the next watchdog check can start after 60 seconds. If the system log shows `alert_cache_failed`, check local storage.

The status bell matches an intervening warning to the relay that was replaced. The service reconciles old warnings after profile removal, re-enabling notifications or a clock correction during filter confirmation. It also checks the origin of journal warnings carried over from earlier versions. [Test cases and upgrade paths](docs/Lab.md#abnahme-0613)

**Since 0.6.12.** A due watchdog check can run even if the service cannot record an attempt to send a catalogue warning or daily summary. After a successful, confirmed relay replacement, the bell clears the warning from the aborted attempt or displays the selected recovery notice. After successive confirmed filter changes, the bell shows any outstanding watchdog warning again. [Test cases and upgrade paths](docs/Lab.md#abnahme-0612)

Before clearing history the service checks which alerts belong to it. If storage remains unreadable, preserve the files and investigate the storage problem. A restored warning from 0.6.10 needs a verified match to the original operation before it can be cleared. Finish all pending operations before upgrading. [Notifications and storage failures](docs/Notifications.md)

**Since 0.6.11.** A storage error can leave an old warning visible after you opt out of local alerts or release a profile. When storage recovers, the service retries the cleanup. It preserves open warnings across repeated changes of cause and intervening recovery jobs. A local retry never resends external notifications or repeats a completed tunnel operation.

**Since 0.6.10.** If a write error leaves a watchdog warning in the status bell after the tunnel recovers, the next reconciliation retries the local update. Newer warnings remain intact and external notifications are not sent again.

**Since 0.6.9.** The service rechecks client isolation before cancelling a prepared replacement, retains retry deadlines across temporary write failures and handles local alerts separately from external delivery. Rule and package checks clear stale WAN results.

**Since 0.6.8.** After an interrupted rollback the saved and running peers can differ. Follow the [recovery procedure](docs/Operations.md) to check the temporary client block and verify the return path. Keep affected clients independently isolated if the block is unconfirmed. The watchdog can keep running when catalogue status cannot be saved. Relative retry delays start on response receipt. Local alerts recover independently after reboot. Changing the catalogue clears stale WAN results from the active view.

**Since 0.6.7.** Renaming a rule or changing a WAN lease preserves an open client failure. A general review cannot clear it. Repeat the indicated test for the same device, address family and path. After an interrupted operation inspect automation and the client traffic block separately. Keep affected clients offline when the block is unconfirmed.

**Since 0.6.5.** If the status says **Protection unconfirmed**, keep affected clients offline. Check pending firewall changes, saved settings and loaded rules under **Routing and kill switch** before confirming **Reconcile protection**. Repeat the client failure test. If a relay disappears from the catalogue, review the previous assignment and replacement under **Rotation**. Reassignment requires proof of the managed peer and your explicit confirmation.

A scheduled switch waits for a pending catalogue update. **Overview** shows the last successful update and retry time. If only notification settings are pending, apply them separately to enable repairs again.

**Since 0.6.4.** You can rotate manually, select a specific server or use the watchdog without repeating the manual configuration review when the Rotator can verify unchanged protection and the active kill switch. Before changing the peer, the service checks the loaded rules again. A missing block, a changed protected source, an unresolved leak or a critical recovery state prevents a switch. If **Switch blocked** appears, read the reason under **Rotation → Active rules**. Use **Check routing** for a rule conflict or **Overview** for an interrupted operation. The prompt about a possible public IP change still applies to manual switches.

Lab package names are `os-mullvad-rotator-0.6.18.pkg` and optionally `mullvad-rotator-pq-0.6.18.pkg`. Check the signed channel separately. After an interrupted removal isolate affected clients independently and [confirm the package state at the console](docs/Operations.md#package-maintenance). Do not remove lock files.

For 0.6.18, start with a clean installation in the [isolated lab](docs/Lab.md#abnahme-0618). Keep independent console access and a recoverable snapshot. Earlier unpublished builds are outside this test scope.

After a paired upgrade compare the version, commit and source tree of both packages. If verification is pending, use **VPN → Mullvad Rotator → Profiles → Quantum resistance → Recheck package** with configuration and firmware privileges. Wait for **Package verified** before resuming PQ. [Troubleshooting a partial installation](docs/Helper.en.md). Standard WireGuard works independently.

When upgrading from 0.6.2, 0.6.3, 0.6.4, 0.6.5, 0.6.6, 0.6.7, 0.6.8, 0.6.9, 0.6.10, 0.6.11, 0.6.12, 0.6.13 or 0.6.14, pause automation, keep the kill switch on and [update the installed packages together](../../distribution/README.md#5-register-install-and-update-in-opnsense). Reload the UI and check **Routing and kill switch → A** before resuming. An exact match preserves the prior review. For a changed rule snapshot, the earlier policy must match and the current protection, routing and NAT must all be verifiable. If the earlier data cannot establish this, inspect the findings for each affected family and record the actual **Manual configuration review** once under **Local manual evidence**. Blocking external IPv6 still requires an IPv6 review. The IPv4-only policy covers no IPv6 traffic.

## Experimental quantum resistance

Standard rotation works without the helper. [What does it access and why does it need root?](docs/Helper.en.md) · [Current source code](https://github.com/Ssakalis/opnsense-plugins/tree/main/security/mullvad-rotator/pq)

**Profiles → Quantum resistance** defaults to off. One switch enables ML-KEM-1024 and HQC-256 together for each relay. Test it on an isolated tunnel with independent management access. Check the [test report](docs/Tests.md) for the tested configurations.

**The Rotator handles the tunnel MTU automatically.** Applying quantum-resistant multihop sets the running tunnel's MTU to **1280 bytes**. Saving or previewing a draft leaves it unchanged. Applying a switch to single-hop or turning off quantum resistance restores the original value. The MTU saved in WireGuard stays unchanged. If you previously set it to 1280 manually, the Rotator has no record of an earlier value.

**Upgrading from 0.5.x with quantum resistance enabled?** The setting persists. An existing session still uses ML-KEM-1024 alone. Pause automation, update both packages from the same release, verify the helper and reapply the profile in a maintenance window. Reapplying resumes the profile. Check the new session as described below.

1. Under **Profiles → Quantum resistance**, choose **Install helper** and confirm. This installs only `mullvad-rotator-pq` and leaves your draft unchanged. It requires configuration and firmware installation privileges and a [signed SsakalisPlugins repository](../../distribution/README.md#stable-channel-installation) with the same version and commit as the installed plugin. For manual lab setup, [install the FreeBSD helper](docs/Build.md#optional-freebsd-helper) from the same reviewed commit and reload the page. For an existing package pair with pending verification, confirm **Recheck package** first.
2. Use a dedicated instance with one Mullvad IPv4 tunnel address in `10.0.0.0/8`, only default routes as Allowed IPs and no static preshared key. Check that the full managed IPv4 kill switch is loaded.
3. Select **Quantum resistance**. Choose **Multihop** if desired. Save the draft, check routing and preview the selection. Only apply the change when a tunnel interruption is safe.
4. In **Overview → Runtime and checks**, look for **Session matched · ML-KEM-1024 + HQC-256**. Check the latest handshake, traffic counters and confirmed exit separately. Test new connections and failures from the client. Multihop requires a separate key exchange with each relay.

The native peer keeps a placeholder public key so that a reload cannot silently restore standard WireGuard. A failed first activation can leave traffic blocked. If the placeholder was saved, automation stops until you explicitly apply the draft again. After a successful activation, running profiles retry at the minute check if policy and routing checks permit. A paused profile needs a new preview and explicit reapplication, which resumes it. To switch back, turn off quantum resistance, save and apply. Verify the tunnel before releasing it, removing the kill switch, downgrading or uninstalling.

## Other options

Add the [dashboard widget](docs/Widget.md) to review observed tunnel checks. Enable [notifications](docs/Notifications.md) per profile for the OPNsense bell, ntfy, Gotify or a webhook. Configure [provider exclusions, RAM-only filters and location preferences](docs/Selection.md) under **Servers and countries**. Under **Profiles**, the [Mullvad helpers](docs/Mullvad.md) match an existing peer locally and calculate optional in-tunnel DNS filter addresses. The configuration file stays in your browser. Existing profiles keep their current mode and have all new options disabled until selected.

## Signed installation

Start with [GitHub Releases](https://github.com/Ssakalis/opnsense-plugins/releases) and [register the stable channel](../../distribution/README.md#stable-channel-installation) using an independently confirmed public key fingerprint. In **System → Firmware → Plugins**, install only `os-mullvad-rotator` for standard rotation. Leave the experimental helper off outside an isolated lab.

For a lab installation of both packages check version, commit and tree against the same signed release. If verification is pending, confirm **VPN → Mullvad Rotator → Profiles → Quantum resistance → Recheck package** with configuration and firmware privileges.

## Safe lab setup

1. Use independent management access, a snapshot, two WireGuard instances and a control client. Follow the signed installation above. For separate build tests of `os-mullvad-rotator-0.6.18.pkg` only, [download and verify the unsigned lab package](../../ci/README.md#manual-download) within seven days of a successful run. Follow the [installation and registration steps](docs/Build.md#exercise-the-lifecycle-in-an-isolated-vm) on the isolated test firewall.
2. Open **VPN → Mullvad Rotator → Profiles**. Use a detected tunnel or select the instance, peer and assigned interface manually. Leave **Multihop** off for one server or select it for two hops. Check Disable Routes, inner Allowed IPs, dedicated gateways per family, entry uplink, all possible WANs, source interfaces, protected alias, applicable IPv6 settings and local destinations. Keep schedule and watchdog disabled during commissioning. Save the draft.
3. In **Servers and countries**, fetch the catalog. Review the countries for a single server or separate entry and exit lists. Expand **Advanced server filters** to scroll, search or clear long lists. Global exclusions apply in both modes. Empty include lists allow nothing. Scheduled rotation changes the single server or both multihop relays. Germany has no special treatment.
4. For the manual multi-client lab, set up static leases for A and B in MULLVAD_CLIENTS. Keep C outside. For the optional single-client switch, use a separate host alias with just the intended IP. Preserve local restrictions. On each source network, place specific VPN DNS handling and narrow local exceptions before the tagged nonlocal WG gateway pass, followed immediately by the corresponding unconditional nonlocal block. Use quick inbound rules before broad passes. Block that tag outbound on every direct uplink, source and destination any. Check WG source NAT and test both gateway failure modes. For clients with IPv6, either tunnel it fully or block it externally. An IPv4 list cannot cover temporary IPv6 addresses. Consider a separate VLAN.
5. Protect firewall-originated probes independently. See the [English operator summary](docs/Health.md#english-operator-summary). Run the routing audit and resolve contradictions. In the isolated lab, test fresh IPv4, DNS, permitted local connections and any available IPv6 paths on A/B and C. Repeat with a silent tunnel, a down gateway after rule recalculation, and restored service. Inspect counters and the paths on both uplinks. Failures may expose your WAN IP. Use harmless data. Document actual evidence separately from manual configuration review for each family in scope.
6. Run **Check only**, optionally measure servers or entries over WAN, then **Preview**. Only after completing the checks, confirm **Apply rules and switch now**. Public IP changes can disrupt sessions. Compare the configured and loaded peer, recent handshake, increasing counters, external exit and the untouched control tunnel. Test reload, WAN changes and reboot. Enable scheduling and watchdog only after acceptance.

## Change the schedule without switching servers

Since 0.6.2, you can open **Rotation**, clear **Schedule rotations** and click **Save settings**. The change takes effect immediately. Paused profiles stay paused. You can also save changes to the watchdog or preferred latency this way. Catalog updates run independently. An enabled watchdog can still switch servers after a failure.

If you enable or change the schedule after today's selected time, the Rotator waits for the next scheduled date. Check **Overview → Next rotation**.

Check all tabs before saving. Changes to country filters, routing or tunnel mode still require a draft, review and explicit confirmation. If you want to keep the current connection, leave **Apply and switch now** unconfirmed.

## Switch from Europe to worldwide multihop

1. In the active profile, open **Servers and countries**. Under **Entry and exit**, click **Worldwide** and confirm the preset and country count.
2. Click **Save and review**. If the selection is already saved, click **Review draft** in the toolbar. The Rotator checks routing and shows a preview under **Rotation** without changing the tunnel.
3. Resolve any findings under **Routing and kill switch**. If manual evidence is missing, verify and record it, then repeat **Review draft**.
4. Check the proposed server pairs and confirm **Apply and switch now**. A new public IP may interrupt connections.

**No shared selection?** Separate lists open automatically if they differ, either rule uses **All except** or **Exclude both** contains countries. Set both rules to **Only selected** and choose **Worldwide** for each role. Check any exclusions and advanced filters. Choosing **Worldwide** under **Exclude both** would block the entire catalog.

Until activation succeeds, scheduled rotations use the previous filters and **Rotate now** is unavailable in the web interface. To switch back after a test, select **Europe** and repeat the save, review and activation steps.

## Operation

The shared catalog refresh defaults to 03:45 and scheduled rotations to 04:00 local time when enabled. New selection stops after 72 hours without a valid refresh. Active sampling uses up to 24 WAN entries and never adds two WAN pings as end-to-end latency. The preferred target is 50 ms. The watchdog defaults to five-minute checks when enabled. It confirms three failed cycles, waits through grace and cooldown, then uses a scoped re-sync before considering a replacement. No hard restart is implemented. Unsupported service hashes, HA, a missing interface, unresolved probe routing and ambiguous identity block automatic peer writes.

The log holds at most 200 manual observations per profile for the configured retention period. An active profile with a saved and verified kill switch can keep a separate digest of the reviewed protection beyond that limit. The Rotator rechecks that protection before using the approval. This never renews a practical client test. Clearing history also clears the saved approval. Review the configuration again before resuming changes.

Configuration backups can contain private keys. Protect them and the recovery directory under `/conf/mullvadrotator`. The plugin contacts the public catalog, candidate entries, approved probe targets and the Mullvad connection check. There is no telemetry. If a transaction is unresolved, preserve the native configuration and recovery files together. Never force a global reload or flush states. Before uninstalling, pause and verify the current connection or explicitly release with an eligible baseline.

Run `sh tools/check.sh` for offline tests. See [API](docs/API.md), [native adapter](docs/Adapter.md), [routing](docs/Routing.md), [lab plan](docs/Lab.md), [operations](docs/Operations.md), [change log](CHANGELOG.md) and [upstream review plan](docs/Upstream.md). Detailed field and lab instructions are in German. The web interface supports both languages. The plugin has not been submitted to OPNsense.

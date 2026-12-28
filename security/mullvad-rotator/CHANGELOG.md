# Changelog

## 0.6.18 · tunnel recovery after reboot

- Restore the last confirmed PQ relay or relay pair when OPNsense loaded the firewall rules before WireGuard acquired its addresses. Startup recovery can reload the filter once if the approved policy is unchanged and the kill switch is active. It verifies protection again before reconnecting.
- After upgrading both packages, resume the profile and let the scheduler complete a successful protection check before rebooting. This saves the policy fingerprint required for the reload.

## 0.6.17 · weekly rotation schedules

- Treat the same ISO weekdays in any order as one weekly schedule. Saving settings or activating a draft with the same peer preserves an open rotation, a skipped slot and the retry limit for that date.
- Validate weekday values before comparing them. Keep the original day order in stored profiles.
- Ignore an empty `<vip/>` placeholder when checking local firewall addresses. Incomplete VIP entries and addresses that overlap a protected client still block the operation.
- Read the system time zone with the profile list. An idle scheduler tick no longer collects the full network inventory. Checks under the profile lock and before changes remain in place.
- Recognize empty `acme-client/*` filter and translation anchors after checking the parent and wildcard rulesets on every audit. An unreadable or populated anchor still blocks verification.

## 0.6.16 · first activation and watchdog timing

- Skip an elapsed rotation slot when adopting an unchanged peer. Keep later slots and the catch-up behavior of an already active plan.
- Associate an active relay diagnosis during draft activation with the verified peer. Clear the matching warning after confirmed reassignment.
- Anchor interval changes to the last watchdog cycle and preserve repair waits. Use the same deadline for the overview and scheduler.
- Test fresh installations of the plugin and its optional companion. Earlier unpublished builds are outside the current acceptance scope.

## 0.6.15 · worker handoff and notification recovery

- Free a failed worker reservation after verifying that the job never started. Preserve active jobs and catalogue backoff.
- Recognize a replaced active relay even when a manual or scheduled operation detected the problem before the watchdog.
- Recheck profile removal after a lost reply. Finish only the recorded cleanup when the model confirms removal.
- Track a second local filter warning independently of its external delivery result.
- Retain the identity of a warning from a direct resume on 0.6.13 through later rotations.

## 0.6.14 · worker startup and local cleanup

- Report a failed worker launch as a job error. Let the next due check run without waiting for the normal worker timeout. Keep catalogue retry limits and genuine reservations.
- Retire the warning for the first replaced relay after verifying the old and new peers, including while paused.
- Retry cleanup of recorded local files after profile removal and a restart. Preserve new owners, ongoing transactions and job results.
- Protect newer status files when file metadata is unavailable during filter confirmation.
- Keep the evidence for an inherited journal warning across further rotations without repeating delivery.

## 0.6.13 · worker results and local alerts

- Preserve worker results and the next watchdog check when the temporary alarm cache fails. A failed cache cleanup also leaves a completed profile removal intact.
- Clear an intervening relay warning only after confirming that the affected peer was replaced.
- Retain cleanup requests across profile removal and prevent retired alerts from returning when notifications are enabled again.
- Reconcile confirmed filter changes after a backward clock adjustment. Keep the original time of an outstanding watchdog warning.
- Identify a journal warning restored by 0.6.11 before a confirmed console replacement supersedes the original transaction. Local reconciliation does not repeat external delivery.

## 0.6.12 · watchdog scheduling and local warnings

- Keep a due watchdog check from waiting behind repeated failures to record a catalogue warning or daily summary.
- Retire the warning from an aborted relay replacement after a verified retry succeeds. Keep unresolved client protection warnings visible.
- Verify which records belong to the old history before clearing it. Preserve alerts created after the reset.
- Track the original warning through successive confirmed filter changes. Restore any outstanding watchdog warning with its original time.
- Match legacy alerts to a verified open peer journal from 0.6.10 before restoring the status bell. Local reconciliation preserves the first delivery result.

## 0.6.11 · local alerts after storage failures

- Retry local cleanup after opting out or completing a profile action. Handle profile and catalogue alerts independently.
- Preserve open watchdog warnings across recovery jobs and retire resolved alerts without repeating completed tunnel actions.
- Retain the identity and original timing of an incident through repeated changes of cause and failed writes. Local retries do not trigger another external delivery.

## 0.6.10 · watchdog recovery in the OPNsense status bell

- Retry a failed local update or removal after the watchdog confirms recovery. Preserve newer warnings and avoid repeating external notifications.

## 0.6.9 · client isolation during recovery and reliable retry deadlines

- Verify the original client hold and existing connections before retiring a prepared replacement. Keep the recorded repair budget across interruptions.
- Retain received catalogue deadlines when a storage path fails. Validate HTTP dates, including the time zone, before accepting an absolute deadline.
- Restore the previous local alert after a confirmed filter change. Record delivery attempts before contacting selected channels and keep local failures independent.
- Invalidate stale WAN rows when an audit or helper installation changes the active measurement context.

## 0.6.8 · interrupted peer rollback and independent catalogue recovery

- Check the saved peer and the running session separately after a rollback. Block the affected client while a return remains unsafe and verify the selected recovery before reopening traffic.
- Keep watchdog checks running when the catalogue status cannot be saved. Count relative HTTP 429 delays from response receipt.
- Rebuild local catalogue and protection alerts independently without repeating external delivery.
- Keep WAN measurements visible only for the matching profile, revision and relay catalogue.

## 0.6.7 · client checks, recovery and package maintenance

- Keep unresolved client checks across cosmetic changes. Recheck uncertain legacy evidence and validate filtering on each uplink before modifying client states.
- Recover interrupted peer changes only with a verified configuration, runtime and client block. Retain the original repair charge.
- Isolate catalogue failures from watchdogs and distinguish recurring protection incidents. Refresh authorized actions after helper checks.
- Preserve active history during draft measurements. Score only matching relay paths and advance sampling after actual probes.
- Keep package maintenance across uncertain removal. Preserve verified publication history when switching platform.

## 0.6.6 · client protection and interrupted operations

- Retain unresolved client failures independently of history and require a matching retest. Check surviving evidence before the first retention pass after upgrade.
- When there is no safe rollback target, require a verified client traffic block before replacing a peer. Distinguish the blocked operation from loaded rules. Recheck the journal and the verified path before completing recovery.
- Reevaluate the current day after a catalogue refresh, count consecutive failures and restore local warnings after a reboot.
- Use active policy and action permissions for the main page and widget. Confirm before discarding wizard inputs.
- Track entry and exit failures separately. Advance latency samples with measurement runs.
- Require a trusted reference for reactivating a disabled package channel. Distinguish interrupted helper installation from package verification.
- Installation remains passive. After a paired upgrade, confirm **Recheck package** when required before resuming PQ. Inspect and retest any uncertain client history. Use the [isolated lab](docs/Lab.md) before deployment.

## 0.6.5 · protection recovery and reliable rotation

- Journal filter changes separately from WireGuard. Recheck loaded protection on each uplink after a failed change. Block dependent operations until an uncertain result is reconciled. Preserve valid evidence after a proven refusal without changes.
- Keep the selected profile, form and revision together. Confirm the tunnel identity before writing. Explain which saved drafts block repair and offer a separate notification update.
- Count repair cycles immediately before the first possible intervention. If the current pair is blocked after a failed quantum session, recheck the outage and use only an eligible replacement. Block a failed or incomplete helper installation pending authorized verification.
- Offer an explicit replacement for a removed relay only with proof of the managed identity and active protection. Verify the replacement path and exit.
- Coordinate shared catalogue updates with daily rotations. Retry transient preflight failures within the same local day. Reserve the day before the first possible mutation.
- Apply consistent rotation checks on the dashboard and main page. Distinguish WAN blocks, protected probes and confirmed paths. Clarify DNS requirements for each supported routing setup.
- Prefer independent alternatives after a confirmed rollback. Normalize provider comparisons, rotate measurement samples fairly across countries and keep measured losses when no replies arrive.
- Check authenticated channel versions before promotion. Report the source version separately from the verified stable feed. Preserve the native model format and existing profile state.

## 0.6.4 · reuse routing reviews for unchanged protection

- Manual rotation, explicit server selection and watchdog recovery can use an existing review when the Rotator verifies the same protection and the saved kill switch is active.
- Recheck the active rules before changing a peer. A missing block, a changed protected source, an unresolved leak or a critical recovery state still prevents a switch.
- Show a blocking reason beside the affected rotation controls. Keep the warning about a possible public IP change.
- Put **Rotate now** ahead of the schedule for active profiles. Stack labels above values on narrow screens and allow wide tables to scroll inside their own section.

## 0.6.3 · repair a failed tunnel with the kill switch on

- Use **Rotate now** or manual server selection for both normal switches and recovery. Confirm a tunnel outage twice before using a replacement. Keep the kill switch active during the switch and any rollback.
- Share repair limits with the optional watchdog, which first retries the existing connection before choosing an eligible alternative. Scheduled rotation still requires a working path.
- Negotiate a fresh session on every protected hop when quantum resistance is enabled. Verify the replacement path and expected exit before accepting it.
- Show profile and tunnel state separately. Explain missing or outdated manual checks per IP family. Preserve matching reviews across unrelated interface and rule changes. Require an exact match before carrying forward a 0.6.2 review.

## 0.6.2 · save settings without switching servers

- Save schedule, watchdog and other operating preferences without switching servers or resuming a paused profile. A new schedule skips times that have already passed.
- Keep server filters, routing and tunnel changes behind a separate review and explicit switch.

## 0.6.1 · automatic tunnel MTU

- Set the running tunnel's MTU to 1280 bytes for quantum-resistant multihop. Keep the saved WireGuard MTU unchanged.
- Restore the original MTU when switching to a single hop or disabling quantum resistance. On failure, roll back the MTU change and stop if a conflicting edit prevents safe recovery.

## 0.6.0 · hybrid key exchange

- Keep the existing **Quantum resistance** switch off by default. When enabled, require both ML-KEM-1024 and HQC-256 on each hop. A missing component stops the exchange.
- Show the negotiated algorithms in the overview and dashboard only when the current session matches. Check reachability and exit identity separately.
- Upgrade the optional helper and plugin together. The new helper interface is `mvr-pq-2`. Renegotiate [sessions from 0.5.x](README.en.md#experimental-quantum-resistance) before relying on hybrid protection.
- Build the helper with Go and a C compiler for the PQClean HQC implementation. Standard rotation still works without the helper.

## 0.5.1 · stable channel

- Limit outgoing TCP segments on the HTTPS exit check after connecting. FreeBSD can otherwise use the WAN path size for a policy-routed probe and reject the TLS handshake on a tunnel with MTU 1280.
- Keep TLS validation, exit identity checks and fail-closed behavior unchanged. The optional helper uses the same source as 0.5.0.

## 0.5.0 · stable channel

- Add a [signed package channel](../../distribution/README.md#stable-channel-installation) for CE 26.7 amd64. The plugin and optional helper use the same source commit. See the [live test report](docs/Tests.md) for limitations.
- Add experimental [quantum resistance](README.en.md#experimental-quantum-resistance) for single-hop and multihop. New and upgraded profiles start with it off.
- Negotiate temporary session keys with each relay. Multihop uses a separate shared secret for each hop.
- Require a [separate FreeBSD helper](docs/Build.md#optional-freebsd-helper) and the full managed IPv4 kill switch. Show the requested policy and the current session check separately.
- Offer **Install helper** in the profile when a signed SsakalisPlugins repository is configured and permissions allow it. Installation requires a matching package and explicit confirmation. Unsaved edits are preserved.
- Block automatic fallback to standard WireGuard. To return to it, explicitly disable quantum resistance and apply the change before releasing the tunnel or uninstalling the plugin.

## 0.4.5 · development build

- Open the native WireGuard setup form directly from **Create tunnel** in the toolbar.
- Select **Europe**, **EU** or **Worldwide** for both multihop roles together when their country lists match and neither role excludes countries.
- **Save and review** checks routing and previews changes to an active profile without switching servers. For an existing draft, choose **Review draft**. Applying the draft still requires confirmation.
- Preserve completed checks when the draft is unchanged. Prevent **Rotate now** in the web interface from using the previous filters while a new selection awaits activation.

## 0.4.4 · development build

- Let the [dashboard widget](docs/Widget.md) adjust its height automatically. A saved height could hide everything below the profile selector. The width remains adjustable.
- Round the displayed latency, loss and jitter values.

## 0.4.3 · development build

- Derive the instance public key from the imported private key in the browser. Without HTTPS and Web Crypto support for X25519, the wizard stops before creating the peer or instance.
- Explain how to [repair a missing instance public key](docs/GUI.md) and [apply WireGuard again after interface assignment](docs/Gateway.md) so the Rotator can detect the tunnel and offer gateway creation.

## 0.4.2 · development build

- Import optional PersistentKeepalive and verify the newly created disabled WireGuard objects before selecting them in a draft.
- Explain the automatic router probe rule without suggesting a global gateway setting change.
- Added a [guided setup](docs/Schnellstart.md) for a single IPv4 client, European multihop, outage tests and daily rotation.

## 0.4.1 · development build

- The tunnel wizard proposes a WireGuard IPv4 gateway. After interface assignment, Profiles can create a matching non-upstream system gateway with a separate confirmation. Existing gateways are preserved.
- Added an explicit **IPv4 only** policy for clients without usable IPv6. IPv6 can bypass the VPN in this mode. The default remains **Block external IPv6**. IPv4 review, client tests and a protected router probe path are still required.
- A kill switch pinned to one IPv4 address can stay enabled while switching between **Block external IPv6** and **IPv4 only** if the binding remains unchanged. Review the new policy before activation.
- Added optional setup for a single IPv4 client. After confirmation the plugin can restrict an existing LAN pass, add an adjacent block and protect the router probe path without changing global firewall options. The LAN rules remain after disabling the switch. Kill switch changes now require **Firewall: NAT: Source NAT** as well as **Firewall: Rules** and plugin configuration rights.
- Updated router probe checks to recognize an empty `miniupnpd` NAT anchor and the CARP exemption. A populated or unreadable anchor before the tunnel source's No-NAT rule still prevents verification.
- Rounded jitter values for display in the rotation preview.

## 0.4.0 · development build

- Refresh changed JavaScript files on a normal page reload after a plugin update, even when the OPNsense core version stays the same.
- Added an optional wizard to create a disabled instance and peer in native WireGuard over HTTPS. Existing tunnels remain selectable. The wizard never applies a global WireGuard reload.
- Added a separate, opt-in kill switch for one fixed IPv4 address and an optional fixed IPv6 address on one LAN. Confirming a change reloads the firewall filter. The plugin marks matching packets and blocks them on the selected uplinks without adding a pass rule. Pausing rotation leaves the block in place.
- Added a setup shortcut for a recognized, dedicated Mullvad tunnel. It fills in a local draft with the current mode and countries. New GUI drafts start with scheduling off. Existing settings remain unchanged.
- Restored scrolling in multi-select lists. Added search and clear controls to server filters. Advanced filters expand when saved selections need attention.
- Test new connections from the client after verifying existing states. Removing the plugin removes the rule generator. Arrange independent protection before uninstalling.

## 0.3.0 · development build

- Added the optional native dashboard widget with per-profile state, short-term trends and permission-aware actions.
- Added opt-in OPNsense bell, ntfy, Gotify and webhook delivery, with test notifications and daily or weekly summaries.
- Added optional provider exclusions, RAM-only filtering, and preferences for ownership, cities and specific servers.
- Added a local browser assistant to match an existing peer and a calculator for in-tunnel Mullvad DNS filtering.
- Existing profiles keep their mode and skip the new features until explicitly configured.

## 0.2.0 · development build

- New profiles default to single-hop WireGuard on UDP 51820. The relay supplies both the endpoint address and the public key. Selection uses entry filters, global exclusions and the configured outer IP family.
- Multihop remains available per profile. Drafts and active policies saved by 0.1.0 without a mode retain multihop when loaded. An explicit mode change follows the normal preview and activation process.
- Manual single-hop selection takes one hostname. The API and history retain the two-host representation, with the same hostname in both positions for a direct connection.
- Updated the build, upgrade and lab checks for both modes. Native FreeBSD package installation, real tunnel changes and client leak tests are still pending.

## 0.1.0 · development build

- Added an independent OPNsense CE 26.7 MVC plugin for a dedicated, existing Mullvad WireGuard peer.
- Added worldwide relay discovery, explicit country sets, guarded entry sampling, ranked multihop selection and a local scheduler.
- Added staged profile activation, revision checks, targeted peer updates, recovery journals and bounded health repairs.
- Added German and English views, separate ACLs, a read-only routing assistant and per-device manual evidence.
- Added synthetic failures, native model and controller fixtures, client command checks and an isolated VM acceptance plan.

Native package and on-wire acceptance pending.

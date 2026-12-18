# What does the helper do?

**Standard rotation works without the helper, including multihop.** `mullvad-rotator-pq` is a separate program developed by this community project. It negotiates additional keys for experimental quantum resistance. The feature is off by default. Use an isolated lab for testing.

**Since 0.6.0**, one switch enables ML-KEM-1024 and HQC-256 together. The helper combines both results into an additional key for each relay, following the [Mullvad app protocol](https://github.com/mullvad/mullvadvpn-app/tree/main/talpid-tunnel-config-client). If a relay returns only one of the two required values, the helper aborts the exchange. An existing 0.5.x connection needs a fresh negotiation.

[0.6.3 source](https://github.com/Ssakalis/opnsense-plugins/tree/e6f7135bbf35fd0e6f7fe5d5b0ae099288d4191f/security/mullvad-rotator/pq) · [Stable 0.6.3](https://github.com/Ssakalis/opnsense-plugins/releases/tag/opnsense-stable-e6f7135bbf35fd0e6f7fe5d5b0ae099288d4191f) · [Test report](Tests.md) · [Deutsch](Helper.md)

## What happens during installation?

After you confirm, the Rotator downloads the matching package from the signed repository. It checks the version, platform, source revision and file list. The package contains the executable `/usr/local/libexec/mullvad-rotator-pq` and license notices for the [project code](../LICENSE) and bundled components in `NOTICES.txt`. It adds no startup service. Installation leaves your profile and running tunnel unchanged.

### Package status and verification from 0.6.5

After installing or upgrading both packages, check their version, ABI, `product_hash` and `product_tree` against the same signed release. Keep automation paused and the kill switch enabled. If verification is pending, confirm **VPN → Mullvad Rotator → Profiles → Quantum resistance → Recheck package** with configuration and firmware privileges. Resume PQ only after **Package verified**. Check the live session and client path separately.

| Status | Next step |
| --- | --- |
| Helper missing | Standard WireGuard needs no action. For a PQ lab, confirm installation separately if needed. |
| Installation interrupted | Wait for any running job. With no helper registration or files left after an aborted installation, use **Install helper** to explicitly retry from the trusted signed feed. |
| Installation incomplete | Keep the files and verification state intact. Diagnose and repair the partial installation before rechecking. |
| Manual installation · lab only | This applies only to an unregistered local executable with no package traces. Check its provenance yourself. It must be executable, owned by root and protected from writes by others. |
| Package check pending | Wait for a running job. After an interruption inspect the installation and choose **Recheck package**. |
| Package not yet verified | After a paired upgrade or installation outside the GUI, check the package pair and choose **Recheck package**. |
| Package verified | Before a new PQ negotiation the Rotator rechecks file identity and the SHA-256 digest of the program. |
| Package incompatible or verification failed | Inspect both packages, their files and provenance. Correct discrepancies manually using a trusted source. Then choose **Recheck package**. |

Before `pkg add`, the Rotator records a persistent block. Approval requires matching package ownership, version, ABI, commit, source tree, file list, `pkg check -s` and both SHA-256 digests. Only then does the Rotator run `version` as root and require `mvr-pq-2`. This call neither opens a network connection nor reads a private key. Only for manual lab installations can the overview repeat the local protocol test after checking file security and package ownership.

A pending or failed operation blocks further PQ calls even after reboot. Updating starts no installation and leaves the tunnel alone. **Recheck package** performs no download or installation. A PQ profile never falls back to ordinary WireGuard on failure.

### Recover an interrupted installation from 0.6.6

Use the independent management connection, wait for the worker and keep affected clients offline. Inspect package records on the local console.

```sh
pkg query '%n %v %q %At=%Av' os-mullvad-rotator mullvad-rotator-pq
pkg info -l mullvad-rotator-pq
pkg which /usr/local/libexec/mullvad-rotator-pq
pkg which /usr/local/share/doc/mullvad-rotator-pq/NOTICES.txt
```

An unregistered package may cause these queries to fail. Check the file paths separately. A database error cannot establish that a package is absent. Only a recorded installation attempt with neither registration nor files permits **Install helper** again. The retry checks the signed feed and exact package pair from scratch. A mere verification request cannot trigger it.

For incomplete files, inconsistent ownership or an ambiguous older marker, inspect the [signed package pair](../../../distribution/README.md#5-register-install-and-update-in-opnsense) and restore the matching installation under administrator control. Never overwrite unknown files, delete the verification marker or run the program manually to diagnose it. If the origin is unclear, stop and restore a consistent isolated snapshot. After repair reload the page and confirm **Recheck package**.

## Why does it need root?

To establish a session with quantum resistance enabled, the helper reads the selected interface's local WireGuard configuration, including its private device key. It uses this key to authenticate to Mullvad over WireGuard. After the Rotator rechecks the configuration and protection rules, the helper passes the new session keys locally to `wg setconf`. These privileges allow it to change the live connection.

**What leaves the firewall?** The helper contacts the selected Mullvad relays over UDP port 51820. Inside a temporary WireGuard tunnel, it sends the public device and session keys and the public keys for ML-KEM-1024 and HQC-256 to the configuration service at `10.64.0.1:1337`. The private device key stays on the firewall. The helper has no telemetry of its own.

- **Single hop.** The helper exits after handing the keys to WireGuard.
- **Multihop.** The helper reaches the exit through the entry. Each relay negotiates a separate additional key. Both see the same public device and session keys and can correlate requests. The helper stays active for the session, forwarding encrypted WireGuard packets over a local UDP connection on `127.0.0.1`.

Since 0.6.1, the Rotator adjusts the running tunnel's MTU to 1280 bytes for quantum-resistant multihop. The MTU saved in WireGuard stays unchanged.

A failed activation can leave the test client without internet access. Before removing the helper, disable quantum resistance on each affected profile, apply the change and verify regular WireGuard connectivity. [Setup and recovery](../README.en.md#experimental-quantum-resistance)

## How can I verify it?

Use the [release](https://github.com/Ssakalis/opnsense-plugins/releases) matching your package version and commit. The following example and checksums apply only to Stable 0.6.3.

For the exact 0.6.3 code, open the source archive attached to the [release](https://github.com/Ssakalis/opnsense-plugins/releases/tag/opnsense-stable-e6f7135bbf35fd0e6f7fe5d5b0ae099288d4191f) containing `mullvad-rotator-pq-0.6.3.pkg`. Look under `security/mullvad-rotator/pq`. The current [exchange code](https://github.com/Ssakalis/opnsense-plugins/blob/e6f7135bbf35fd0e6f7fe5d5b0ae099288d4191f/security/mullvad-rotator/pq/exchange.go) uses Go’s `crypto/mlkem` and the [bundled PQClean HQC code](https://github.com/Ssakalis/opnsense-plugins/tree/e6f7135bbf35fd0e6f7fe5d5b0ae099288d4191f/security/mullvad-rotator/pq/internal/hqc). You can also inspect the [installer](https://github.com/Ssakalis/opnsense-plugins/blob/e6f7135bbf35fd0e6f7fe5d5b0ae099288d4191f/security/mullvad-rotator/src/opnsense/scripts/MullvadRotator/companion.py), the [Rotator integration](https://github.com/Ssakalis/opnsense-plugins/blob/e6f7135bbf35fd0e6f7fe5d5b0ae099288d4191f/security/mullvad-rotator/src/opnsense/scripts/MullvadRotator/quantum.py) and the [WireGuard handoff](https://github.com/Ssakalis/opnsense-plugins/blob/e6f7135bbf35fd0e6f7fe5d5b0ae099288d4191f/security/mullvad-rotator/pq/main.go). The source links point to the exact 0.6.3 release commit.

Compare the SHA-256 of your download with its entry under `files` in the verified signed manifest `release.json` for that release. Check the [repository key independently](../../../distribution/README.md#stable-channel-installation).

```sh
sha256 -q mullvad-rotator-pq-0.6.3.pkg
```

On a firewall with the package installed, check its version, files and integrity without running the helper.

```sh
pkg info mullvad-rotator-pq
pkg info -l mullvad-rotator-pq
pkg check -s mullvad-rotator-pq
sha256 -q /usr/local/libexec/mullvad-rotator-pq
```

If a check fails, stop and verify the installation before opening the Rotator. [Build the helper locally](Build.md#optional-freebsd-helper)

### SHA-256 for Stable 0.6.3 on FreeBSD amd64

- Package `mullvad-rotator-pq-0.6.3.pkg` · `513e2597d41527c4cb7fe70a065ecb475dd16a9c70de61b66f72a58fec2b1973`
- Extracted executable · `e728541e9d2cb36297658fa619fc6ef071914203cd2442d91fc5584e3a8720b5`

### Archived checksums for 0.6.2

[Stable 0.6.2](https://github.com/Ssakalis/opnsense-plugins/releases/tag/opnsense-stable-44618d9303c7ccd4299f8889994a441730779e30) · Source [0.6.2](https://github.com/Ssakalis/opnsense-plugins/tree/44618d9303c7ccd4299f8889994a441730779e30/security/mullvad-rotator/pq)

The executable is identical to the one in 0.6.1. The package checksums differ because each package includes its version and source commit.

- Package `mullvad-rotator-pq-0.6.2.pkg` · `7081639fa21c209538008d2a633720a3c5b1797885d91107b4d2bd98d3c3bed9`
- Extracted executable · `e728541e9d2cb36297658fa619fc6ef071914203cd2442d91fc5584e3a8720b5`

### Archived checksums for 0.6.1

[Stable 0.6.1](https://github.com/Ssakalis/opnsense-plugins/releases/tag/opnsense-stable-9efdfdafb3c62fbd4b074af6c1e31df7b01f68c5)

Three FreeBSD builds and the installed helper matched byte for byte. The [0.6.1 live test](Tests.md#live-test-mit-061) covered single-hop and multihop with both algorithms.

- Package `mullvad-rotator-pq-0.6.1.pkg` · `65b128de88c94686084acb091f450d868cb9051af3fb3021d2ffacb1841eb304`
- Extracted executable · `e728541e9d2cb36297658fa619fc6ef071914203cd2442d91fc5584e3a8720b5`

### Archived checksums for 0.6.0

[Stable 0.6.0](https://github.com/Ssakalis/opnsense-plugins/releases/tag/opnsense-stable-c92eb359cdeb3d1001972b1021ecf8cd2dd90e31) · Source [0.6.0](https://github.com/Ssakalis/opnsense-plugins/tree/c92eb359cdeb3d1001972b1021ecf8cd2dd90e31/security/mullvad-rotator/pq)

- Package `mullvad-rotator-pq-0.6.0.pkg` · `f948b0a903023f1ce0a72819babce69e597228bc92812a9a8dfdf57d63dbec23`
- Extracted executable · `e728541e9d2cb36297658fa619fc6ef071914203cd2442d91fc5584e3a8720b5`

### Archived checksums for Stable 0.5.1 only

[0.5.1 source](https://github.com/Ssakalis/opnsense-plugins/tree/a85779ad3bf54a645882886233eed07dec8f660d/security/mullvad-rotator/pq) · [Signed 0.5.1 release](https://github.com/Ssakalis/opnsense-plugins/releases/tag/opnsense-stable-a85779ad3bf54a645882886233eed07dec8f660d)

The [0.5.1 live test](Tests.md#live-test-mit-051) covered ML-KEM-1024 alone. These SHA-256 values apply only to that release on FreeBSD amd64.

- Package `mullvad-rotator-pq-0.5.1.pkg` · `522b3fc98498abd6c7db8a9a66943edce9cb2582bd8d32c4f2cfb27c8c75b46d`
- Extracted executable · `a860a1e73c97f90b00f4d9b3f47057f285a4cfa5afb619c11ec718b1464384c8`

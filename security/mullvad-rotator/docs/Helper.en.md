# What does the helper do?

**Standard rotation works without the helper, including multihop.** `mullvad-rotator-pq` is a separate program developed by this community project. It negotiates additional keys for experimental quantum resistance. The feature is off by default. A [live 0.5.1 test](Tests.md) confirmed key exchange with both relays and the expected HTTPS exit at MTU 1280. With the tunnel down, new IPv4 connections from one client to the test host timed out on ports 80 and 443. Use an isolated lab for testing.

[Read the 0.5.1 source](https://github.com/Ssakalis/opnsense-plugins/tree/a85779ad3bf54a645882886233eed07dec8f660d/security/mullvad-rotator/pq) · [Signed release](https://github.com/Ssakalis/opnsense-plugins/releases/tag/opnsense-stable-a85779ad3bf54a645882886233eed07dec8f660d) · [Deutsch](Helper.md)

## What happens during installation?

After you confirm, the Rotator downloads the matching package from the signed repository. It checks the version, platform, source revision and file list. The package contains the executable `/usr/local/libexec/mullvad-rotator-pq` and the license notices in `NOTICES.txt`. It adds no startup service. Installation leaves your profile and running tunnel unchanged.

To finish installation through the profile, the Rotator runs the helper as root with `version`. Opening the overview can repeat this check even with quantum resistance off. In the published code, this call prints the interface identifier `mvr-pq-1` without reading a private key or opening a network connection.

## Why does it need root?

To establish a session with quantum resistance enabled, the helper reads the selected interface's local WireGuard configuration, including its private device key. It uses this key to authenticate to Mullvad over WireGuard. After the Rotator rechecks the configuration and protection rules, the helper passes the new session keys locally to `wg setconf`. These privileges allow it to change the live connection.

**What leaves the firewall?** The helper contacts the selected Mullvad relays over UDP port 51820. Inside a temporary WireGuard tunnel, it sends the public device key, public session key and public ML-KEM-1024 key to the configuration service at `10.64.0.1:1337`. The private device key stays on the firewall. The helper has no telemetry of its own.

- **Single hop.** The helper exits after handing the keys to WireGuard.
- **Multihop.** The helper reaches the exit through the entry. Each relay negotiates a separate additional key. Both see the same public device and session keys and can correlate requests. The helper stays active for the session, forwarding encrypted WireGuard packets over a local UDP connection on `127.0.0.1`.

A failed activation can leave the test client without internet access. Before removing the helper, disable quantum resistance on each affected profile, apply the change and verify regular WireGuard connectivity. [Setup and recovery](../README.en.md#experimental-quantum-resistance)

## How can I verify it?

Inspect the [installer](https://github.com/Ssakalis/opnsense-plugins/blob/a85779ad3bf54a645882886233eed07dec8f660d/security/mullvad-rotator/src/opnsense/scripts/MullvadRotator/companion.py), [Rotator integration](https://github.com/Ssakalis/opnsense-plugins/blob/a85779ad3bf54a645882886233eed07dec8f660d/security/mullvad-rotator/src/opnsense/scripts/MullvadRotator/quantum.py), [key exchange](https://github.com/Ssakalis/opnsense-plugins/blob/a85779ad3bf54a645882886233eed07dec8f660d/security/mullvad-rotator/pq/exchange.go) and [WireGuard handoff](https://github.com/Ssakalis/opnsense-plugins/blob/a85779ad3bf54a645882886233eed07dec8f660d/security/mullvad-rotator/pq/main.go). The links point to the exact source revision for Stable 0.5.1 under the [BSD-2-Clause license](https://github.com/Ssakalis/opnsense-plugins/blob/a85779ad3bf54a645882886233eed07dec8f660d/security/mullvad-rotator/LICENSE).

**Before installation**, download `mullvad-rotator-pq-0.5.1.pkg` from the release and compare the SHA-256 digest using `sha256 -q mullvad-rotator-pq-0.5.1.pkg` on FreeBSD.

`522b3fc98498abd6c7db8a9a66943edce9cb2582bd8d32c4f2cfb27c8c75b46d`

On a firewall with the package installed, check its version, files and integrity without running the helper.

```sh
pkg info mullvad-rotator-pq
pkg info -l mullvad-rotator-pq
pkg check -s mullvad-rotator-pq
sha256 -q /usr/local/libexec/mullvad-rotator-pq
```

**Executable SHA-256** for Stable 0.5.1 on FreeBSD amd64

`a860a1e73c97f90b00f4d9b3f47057f285a4cfa5afb619c11ec718b1464384c8`

This digest covers only the extracted executable for this version. If either digest differs, stop the installation. If already installed, avoid reopening the Rotator until you have verified the installation. Use these checks alongside [signature verification with an independently confirmed key](../../../distribution/README.md#stable-channel-installation). [Build the helper locally](Build.md#optional-freebsd-helper) · [GitHub build workflow](https://github.com/Ssakalis/opnsense-plugins/blob/a85779ad3bf54a645882886233eed07dec8f660d/.github/workflows/quantum.yml)

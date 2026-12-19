# Build and test os-mullvad-rotator

Test version 0.6.17 targets **OPNsense Community 26.7 amd64**. For a signed installation follow the [stable channel instructions](../../../distribution/README.md#stable-channel-installation). The procedures below cover isolated lab builds and acceptance tests.
The [release notes](https://github.com/opnsense/changelog/blob/master/community/26.7/26.7)
and [build settings](https://github.com/opnsense/tools/blob/master/config/26.7/build.conf)
specify FreeBSD 15.1, PHP 8.5 and Python 3.13. Check the actual patch levels
on the lab system before testing.

```sh
opnsense-version -a
opnsense-version -v
freebsd-version -ku
php -v
python3 -V
```

[Core 26.7](https://github.com/opnsense/core/blob/532c909592b6baa3dc690ca6c2f8fcdbdf91862b/Mk/version.mk)
already supplies configd, PHP/Phalcon, Python, the flock utility and
[WireGuard integration](https://github.com/opnsense/core/blob/532c909592b6baa3dc690ca6c2f8fcdbdf91862b/src/opnsense/service/conf/actions.d/actions_wireguard.conf).
The default setup requires no additional daemon, pip installation or legacy
`os-wireguard` package. Use the same architecture for builder and lab firewall.

## Download a lab package

For CE 26.7 amd64, [download and verify the single .pkg](../../../ci/README.md#manual-download) from a successful GitHub Actions run. The temporary artifact expires after seven days. The hosted builder uses FreeBSD 15.1 and the pinned plugins framework below. It checks the archive without executing OPNsense hooks. Keep the independent installation and network tests below.

## Optional FreeBSD helper

The experimental **Quantum resistance** option requires a separate executable. With a matching [signed SsakalisPlugins feed](../../../distribution/README.md) already enabled, choose **Profiles → Install helper** and confirm. The installer fetches only `mullvad-rotator-pq` through an isolated native pkg catalog, checks the version, commit, tree, ABI and file list against the installed plugin and adds it without package scripts. This does not save a draft or enable quantum resistance. Both configuration and firmware privileges are required. No package feed is enabled by default.

[Review the helper’s permissions, network traffic and executable digest](Helper.en.md) before installation. If the matching pair was installed outside the GUI, check its version, ABI, commit and tree. For a pending verification confirm **VPN → Mullvad Rotator → Profiles → Quantum resistance → Recheck package** before enabling PQ.

### Manual alternative

Build the 0.6.17 helper on a trusted FreeBSD 15.1 amd64 builder with Go 1.27.5 and the system C compiler. Use the same reviewed commit as the plugin. Go provides `crypto/mlkem` and cgo builds the bundled PQClean HQC-256 code. Start in `security/mullvad-rotator`. The first run downloads Go modules.

```sh
set -eu
cd pq
export CGO_ENABLED=1 CC=/usr/bin/cc GOTOOLCHAIN=local GOWORK=off GOENV=off
out=$(mktemp -d /tmp/mvr-build.XXXXXXXX)
go mod download
go mod verify
go test -mod=readonly ./...
go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w' -o "$out/mullvad-rotator-pq" .
test "$("$out/mullvad-rotator-pq" version)" = mvr-pq-2
sha256 "$out/mullvad-rotator-pq"
```

Alternatively, open a successful [FreeBSD quantum transport](https://github.com/Ssakalis/opnsense-plugins/actions/workflows/quantum.yml) push run for that commit. Within seven days, extract `mullvad-rotator-pq` and `SHA256` from `mullvad-rotator-pq-freebsd-amd64-<commit>`. Use a trusted build source. A matching digest alone cannot authenticate a download.

Use only a clean lab appliance with no existing helper, package records or verification marker. For a partial installation use [package recovery](Helper.en.md) instead. Copy the executable over SSH to `/root/mullvad-rotator-pq` on the isolated CE 26.7 amd64 lab appliance. Compare `sha256 -q /root/mullvad-rotator-pq` against the original build digest. Only after a match, install it as root.

```sh
dest=/usr/local/libexec/mullvad-rotator-pq
test ! -e "$dest" && test ! -L "$dest" &&
    install -o root -g wheel -m 0755 /root/mullvad-rotator-pq "$dest"
```

Reload the GUI and follow the [profile procedure](../README.en.md#experimental-quantum-resistance). A successful build alone leaves live negotiation, the OPNsense lifecycle and client failure handling unverified. A manually installed helper is outside pkg management. When upgrading, review its compatibility separately. Before removing it, turn off quantum resistance on every affected profile, apply the changes and verify regular WireGuard connectivity.

## Check small displays

From the repository root, use the PHP and core setup for `ci/check.sh`. With Playwright 1.62.1 available to Node and a local Chromium executable, run the following additional offline check.

```sh
CHROMIUM=/usr/bin/chromium node security/mullvad-rotator/tests/mobile.cjs
```

The test renders the native Volt form and loads the checked-out CE theme and scripts. It supplies synthetic API responses. It checks all eight tabs, table scrolling, keyboard access to scrollable regions, the weekday selector and tunnel setup. Repeat with each supported core checkout. This only tests the Chromium layout. Check native iOS selectors, zoom and Safari separately on a phone.

## Create the package locally

Use a disposable OPNsense 26.7 build VM with Git and the native tools.
Run the build as root so that the package files have the correct ownership.
Start in `security/mullvad-rotator`. The following example uses a fresh
checkout of the [plugins framework](https://github.com/opnsense/plugins/blob/79dbe8caaa0445850861a360923566638a10ec7f/Mk/plugins.mk).
The commit is pinned for repeatability.

```sh
git clone --branch stable/26.7 --single-branch https://github.com/opnsense/plugins.git /usr/plugins-rotator
git -C /usr/plugins-rotator checkout --detach 79dbe8caaa0445850861a360923566638a10ec7f
python3 -B tests/test_package.py -v
sh tools/build.sh /usr/plugins-rotator
pkg info -l -F work/pkg/os-mullvad-rotator-0.6.17.pkg
```

The helper stages a copy under the framework's `security` directory,
excludes Python bytecode, runs `make package`, inspects the archive and
prints its SHA-256 digest. It does not install the package or start services.
Build only from a reviewed, clean source tree. **Every regular file under
`src/` can enter the package**, including locally created files. Keep
configuration exports, test data and credentials outside that directory.

With the plugin already in a clean `opnsense/plugins` checkout at
`security/mullvad-rotator`, the native equivalent is `make package` from that
directory. The framework generates the manifest, file list, version file
and registration hooks. The `install` target alone only copies files and
skips package registration. For a full distribution build see
[opnsense/tools](https://github.com/opnsense/tools).

## Optional historical fixtures

Current acceptance starts with a [fresh installation](#exercise-the-lifecycle-in-an-isolated-vm). The regular tests read the checked-in JSON. The following commands document how those historical files were created. Only archival reproduction needs older source revisions.

### Reproduce the 0.6.5 upgrade fixture

The regular offline tests use the captured JSON. To reproduce it, start at
the repository root with the original `0cf0accd75e1bd01a84e1afba276750c680036f9`
commit already available locally. The script runs only its synthetic fixtures
from a temporary Git archive. It needs no package installation or signing key.

```sh
set -eu
capture=$(mktemp)
trap 'rm -f "$capture"' EXIT
python3 -IB security/mullvad-rotator/tests/capture_upgrade_065.py > "$capture"
cmp "$capture" security/mullvad-rotator/tests/upgrade-065.json
```

Expect identical bytes. Separate the [package solver checks](../../../distribution/README.md)
and the native installation and network checks below from these state migrations.

### Reproduce recovery and upgrade data through 0.6.8

Use the repository root with `0cf0acc`, `8afa16951a4c8998076900d3c541df083ef5b843`, `a73e879f5f9a21056eab851e3f336781156de31d` and `22337100b69b54961df3ee69481a62de09cc4bc8` in the local object database. CI reads only the captured synthetic data. Generated files must compare byte for byte.

```sh
set -eu
tests=security/mullvad-rotator/tests
tmp=$(mktemp -d)
for pair in upgrade_065 recovery_065 upgrade_066 upgrade_067 upgrade_068
do
    python3 -IB "$tests/capture_$pair.py" > "$tmp/$pair"
    python3 -IB "$tests/capture_$pair.py" > "$tmp/$pair.repeat"
    cmp "$tmp/$pair" "$tmp/$pair.repeat"
    cmp "$tmp/$pair" "$tests/$(echo "$pair" | tr _ -).json"
done
```

### Reproduce the 0.6.10 notification fixture

Use the repository root with `d1f4a558f04b28012a53b22a0825f54cf10e961e` available locally. Run `capture_upgrade_0610.py` and `capture_journal_0610.py` twice each. The original fixture covers notification records, including a missing local alert for an open timeout. The separate `journal-0610.json` fixture retains an open peer journal. Both use the historical writer. The offline checks in `test_notice_upgrade.py` and `test_notice_legacy.py` read the committed data. Always finish pending operations before an appliance upgrade.

```sh
set -eu
tests=security/mullvad-rotator/tests
tmp=$(mktemp -d)
for kind in upgrade journal
do
    python3 -IB "$tests/capture_${kind}_0610.py" > "$tmp/$kind"
    python3 -IB "$tests/capture_${kind}_0610.py" > "$tmp/$kind.repeat"
    cmp "$tmp/$kind" "$tmp/$kind.repeat"
    cmp "$tmp/$kind" "$tests/$kind-0610.json"
done
```

### Reproduce the retained 0.6.11 bell

The 0.6.11 writer at `795da9e5b7e0d6c461274b6af8376c6b58153c37` rebuilds the volatile warning from the synthetic `journal-0610.json` in an isolated directory. The durable marker remains a boolean. The bell contains the transaction ID and no later generation stamp. The regular tests read `retained-0611.json` without Git history. With the writer commit available locally, run from the repository root.

```sh
set -eu
tests=security/mullvad-rotator/tests
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
python3 -IB "$tests/capture_retained_0611.py" > "$tmp/bell"
python3 -IB "$tests/capture_retained_0611.py" > "$tmp/repeat"
cmp "$tmp/bell" "$tmp/repeat"
cmp "$tmp/bell" "$tests/retained-0611.json"
```

### Reproduce the direct resume from 0.6.13

Use the original writer at `cee5ba81247c39fc8d02e6cf01f4f38b50ed7eae` with `OPNSENSE_CORE` set as above. The fixture records the result of a direct resume with an interrupted notification update. The tests preserve the volatile files across the upgrade and also exercise their loss.

```sh
set -eu
tests=security/mullvad-rotator/tests
tmp=$(mktemp -d)
python3 -IB "$tests/capture_resume_0613.py" > "$tmp/resume"
python3 -IB "$tests/capture_resume_0613.py" > "$tmp/repeat"
cmp "$tmp/resume" "$tmp/repeat"
cmp "$tmp/resume" "$tests/resume-0613.json"
```

## Exercise the lifecycle in an isolated VM

Start with a fresh, isolated CE installation. Take a VM snapshot and an encrypted configuration backup. Keep console
access independent of the test tunnel. Transfer the downloaded or locally built package
to the VM, compare its digest with the builder output and inspect its contents.
Local packages are unsigned. Confirm their provenance before installing.

```sh
sha256 ./os-mullvad-rotator-0.6.17.pkg
pkg info -l -F ./os-mullvad-rotator-0.6.17.pkg
pkg add ./os-mullvad-rotator-0.6.17.pkg &&
    /usr/local/opnsense/scripts/firmware/register.php install os-mullvad-rotator
pkg info -l os-mullvad-rotator
configctl configd actions | grep mullvadrotator
```

The `register.php` command registers the installed plugin with OPNsense.
Confirm that **System → Firmware → Plugins** lists it without a misconfiguration warning.

For the optional pair, inspect `mullvad-rotator-pq-0.6.17.pkg` from the same
verified build. Check its digest and package metadata before installing the
[matching helper](#optional-freebsd-helper). A different commit or source tree
means the packages do not belong together, even if both show the same version.

1. On a clean configuration, check **VPN → Mullvad Rotator** and the three
   privileges under **System → Access**. Verify there are no active
   profiles and that the existing WireGuard peers have not changed.
2. Check that `/usr/local/etc/cron.d/mullvadrotator.cron` contains one
   root invocation per minute. [FreeBSD cron](https://github.com/opnsense/src/blob/stable/26.7/usr.sbin/cron/cron/database.c)
   picks up file additions and removals. Each tick checks the enabled state
   and due time internally. Pausing all profiles leaves this single idle
   check. No per-profile jobs, user cron entries or crontab edits are needed.
3. On the first test with **no profiles**, run `configctl mullvadrotator tick`
   twice and verify no rotation or WireGuard reload. On a configured system
   this command can perform real work. The startup hook invokes
   `configctl mullvadrotator recover` before the core starts cron.
4. Follow the [0.6.17 lab procedure](Lab.md#abnahme-0617) on a fresh installation.
   Test the plugin alone and the matching package pair separately. Compare the
   package versions, ABI, commit and tree with the approved build. An identical
   version number alone cannot verify the origin of a package. A blank draft
   should default to single-hop on UDP 51820 with scheduling and quantum resistance
   off and **Block external IPv6** selected. Check the first adoption of an unchanged
   tunnel, its next rotation, replacement of an unavailable active relay and a
   watchdog interval change. Reboot and compare the profile, peer, MTU, pause state,
   client protection and schedule. Verify that only one cron entry remains.
   With the matching helper installed, confirm **Package verified** before enabling
   PQ and test recovery of a real session. Keep an independent console and control tunnel.
   Check the [isolated recovery plan](Lab.md) for interrupted jobs separately.
5. Check `/usr/local/etc/inc/plugins.inc.d/mullvadrotator.inc` with `php -l`.
   Use a saved lab draft with one fixed IPv4 source on a single LAN and
   optionally one fixed IPv6 source. In **Routing and kill switch**, review
   all direct uplinks and confirm the filter reload. Changing the switch
   requires plugin configuration rights, **Firewall: Rules** and **Firewall: NAT: Source NAT**.
   For one IPv4 client, also test the proposed LAN pass and block and the
   generated No NAT, gateway pass and outbound block for the router probe.
   Check the inbound mark and quick outbound block on each uplink after a
   reload and reboot, including while rotation is paused. Inspect existing
   states and test fresh client connections with the tunnel up, silent and
   unavailable after gateway recalculation. Also test a separate control client.
6. Resolve pending recovery and confirm the temporary client block has been
   safely released. Never remove state files to bypass a failed check.
   Before removal, turn off quantum resistance on affected profiles,
   apply and verify the standard connection. Arrange and verify independent protection for the
   client, then turn off the plugin kill switch. Without the plugin hook,
   the next filter reload cannot regenerate the WAN blocks or probe rules.
   Both native LAN rules remain. Review them against the backup. Pause all profiles,
   finish recovery and restore any desired WireGuard baseline explicitly.
   Run `pkg delete os-mullvad-rotator`. After successful removal, run
   `/usr/local/opnsense/scripts/firmware/register.php remove os-mullvad-rotator`.
   Confirm the cron file, startup and firewall hooks, configd actions, UI and volatile
   job directory have disappeared. Existing WireGuard settings remain as
   last applied.

The pre-install and pre-deinstall hooks create a maintenance marker and
wait for the exclusive lock on `/var/run/mullvadrotator/install.lock`.
The worker holds that lock in shared mode while executing. After the workers
drain, an upgrade discards transient job handles and queue entries so that
a child blocked at startup cannot leave a stale job behind. The framework
restarts configd, runs model migrations and refreshes plugin caches before
the post-install hook reopens the gate. If the upgrade is interrupted,
verify the package files and complete the installation before resuming work.
Avoid killing an active worker or bypassing the gate.

Removal retains the OPNsense model and the root-only recovery data in
`/conf/mullvadrotator`. Treat both as sensitive. Reinstallation may load
existing profiles. Review their state before reconnecting the lab network.
To revert the entire test environment, restore the pre-test snapshot,
including both configuration and recovery data.

See [upstream review notes](Upstream.md) before proposing a contribution.


For optional native updates, follow the [signed repository guide](../../../distribution/README.md) and [automation instructions](../../../ci/README.md). Before switching channels, check the installed version, compare the pinned public key out of band and verify the lab feed using the native client.

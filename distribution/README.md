# Signed OPNsense package feeds

[Deutsche Installationsanleitung](../security/mullvad-rotator/README.md#installation-aus-dem-stable-kanal) · [Publishing via GitHub Actions](../ci/README.md#signed-downloads-on-github-releases)

## Stable channel installation

The community repository `SsakalisPlugins` targets **OPNsense CE 26.7 amd64**. Start in an isolated lab with independent console access and an encrypted backup. Check the [test report](../security/mullvad-rotator/docs/Tests.md) for the versions and scenarios exercised on OPNsense.

1. Check the [public stable manifest](https://ssakalis.github.io/opnsense-plugins/26.7/amd64/stable/release.json) for the actual deployed version and commit. In [Ssakalis/opnsense-plugins Releases](https://github.com/Ssakalis/opnsense-plugins/releases), locate the stable release tagged `opnsense-stable-<40-character-commit>` matching that commit. For a deployed 0.6.15 build, the archive would be `os-mullvad-rotator-0.6.15.pkg`. Download `public.pem` and the tagged source archive. Review `distribution/release.py` from that exact revision. Transfer the reviewed script and the public key to the appliance as `/root/release.py` and `/root/public.pem`.
2. Obtain the SHA-256 fingerprint of the exact public PEM through an independent trusted contact with the maintainer. Never use a private signing key on a client. Stop if the release, trusted fingerprint or signed feed is unavailable.
3. In a root `sh` shell replace the placeholder below with the independently confirmed 64 lowercase hexadecimal characters. The tool appends the channel path to the project URL. The complete stable feed URL is `https://ssakalis.github.io/opnsense-plugins/26.7/amd64/stable/`.

```sh
set -eu
PIN='REPLACE_WITH_CONFIRMED_SHA256'
python3 -I -B /root/release.py enable --channel stable \
  --url https://ssakalis.github.io/opnsense-plugins \
  --public-key /root/public.pem --fingerprint "$PIN"
pkg update -f -r SsakalisPlugins
pkg install --dry-run --yes -r SsakalisPlugins os-mullvad-rotator
```

The last command previews the transaction. Keep `--dry-run` with `--yes` to avoid installing packages during this check.

4. Check the verified version and proposed changes. Stop on any error or mismatch. Under **System → Firmware → Status**, check for updates. Under **Plugins**, install `os-mullvad-rotator` only. Reload the page, open **VPN → Mullvad Rotator** and follow the [profile guide](../security/mullvad-rotator/README.en.md#safe-lab-setup).

**Misconfigured after a shell installation?** The firmware UI registers installed plugins automatically. Direct `pkg` commands skip that step. If `pkg query '%n %v %R' os-mullvad-rotator` shows the expected version from `SsakalisPlugins`, run the following command as root and reload **System → Firmware → Plugins**. This registers the installed plugin without reinstalling it or switching the tunnel.

```sh
/usr/local/opnsense/scripts/firmware/register.php install os-mullvad-rotator
```

The separately packaged `mullvad-rotator-pq` is for experimental lab tests only. It negotiates additional WireGuard session keys with Mullvad. [Review permissions, network connections and source code](../security/mullvad-rotator/docs/Helper.en.md). Quantum resistance defaults to off. After installing a package pair outside the plugin, check the installed version, commit and tree of both packages. For pending verification confirm **VPN → Mullvad Rotator → Profiles → Quantum resistance → Recheck package** using configuration and firmware privileges. See [updates](#5-register-install-and-update-in-opnsense) and [removing a feed](#6-switch-rotate-recover-and-remove).

## Optional self-hosted command line workflow

The following four stages describe an independent alternative for operators who run their own infrastructure. The [GitHub Actions workflow](../ci/README.md#signed-downloads-on-github-releases) uses temporary FreeBSD guests and GitHub hosting. For self-hosting use the [release tool](release.py), reviewed code, dedicated accounts, Python 3.13, OpenSSL and physical absolute paths. The example hostnames below are placeholders.

| Stage | Authority | Result |
| --- | --- | --- |
| Build | Disposable OPNsense VM, root, no signing keys or origin access | Both packages and an unsigned manifest |
| Sign | Isolated FreeBSD signer, unprivileged user with a channel-specific private key | Native RSA-signed pkg catalogues and a detached SHA-256/RSA release signature |
| Promote | Separate FreeBSD HTTPS origin, unprivileged owner of its document directory with a pinned public key | Verified immutable snapshot and an atomic change of channel pointer |
| Enable | Test appliance administrator with an independently authenticated SHA-256 public key fingerprint | One native pkg repository and a local public key |

In this self-hosted workflow only the `promote` command updates the private origin. Building, signing and testing locally leave public feeds unchanged.

## 1. Prepare trust and channels

Use independent signing accounts and keys for each channel. For self-hosting keep the private key on a dedicated, access-controlled signing host or offline VM. Never reuse that key for [hosted signing](../ci/README.md#provision-each-channel-in-isolation). Keep private keys out of Git, CI artifacts, builders and web directories. The native pkg signer needs a noninteractive key. Use encrypted storage, network isolation, owner-only permissions and an offline encrypted backup. Keep a trusted operator copy of the public PEM and distribute its SHA-256 independently of the feed.

Run once in a **new empty directory** owned by the signing user. Generate keys only when establishing a real private lab or publication process.

```sh
umask 077
mkdir /secure/signer/development || exit 1
cd /secure/signer/development || exit 1
openssl genrsa -out private.pem 4096
openssl rsa -in private.pem -pubout -out public.pem
chmod 0400 private.pem
sha256 -q public.pem
```

The fingerprint is the lowercase 64-digit SHA-256 of the exact public PEM file including its final newline. The public key must use the canonical OpenSSL RSA public PEM format and at least 3072 bits. For stable releases repeat the process in a separate account and directory. Install an audited read-only copy of `release.py` at `/opt/opnsense-plugins/distribution/release.py` on both signer and origin. Prevent the automation account from replacing this script or its parent directories.

Version 0.6.15 is a test build. These examples describe the ordering before any release decision.

| Channel | Package version example | Intended use |
| --- | --- | --- |
| development | `0.6.15.a1780000000` | Lab builds. The suffix uses the source commit's Unix timestamp. |
| stable | `0.6.15` | Reviewed, separately built and signed release from an approved commit. Test on the target appliance before relying on automation. |

Both channels use the same package name. The hosted version check supports three decimal components and an optional `.a` followed by a 9 or 10 digit positive Unix timestamp. It compares all components numerically, with alpha builds before the stable version of the same base. Verify the following examples using FreeBSD pkg. Expect `<` on all three lines.

```sh
pkg version -t 0.6.14 0.6.15.a1780000000
pkg version -t 0.6.15.a1780000000 0.6.15
pkg version -t 0.6.14 0.6.15
```

[GitHub Releases and Pages](../ci/README.md#signed-downloads-on-github-releases) enforce independent advancement checks with the same version ordering. A development build of the next release needs a higher base version than the last stable package. Bump the plugin version for every stable release. The self-hosted origin rejects older or changed equal-version snapshots. Repeat promotion of the identical signed snapshot is idempotent.

For hosted feeds, follow the [Pages deployment record procedure](../ci/README.md#record-and-verify-the-last-deployment). Disabling a channel removes the packages and catalogue while retaining its last manifest for comparison. An archived manifest provides no installation source. Before reactivation verify the previous deployment against independent records. A reviewed higher version remains necessary for a changed build.

## 2. Build from a reviewed commit

On a disposable OPNsense 26.7 builder with Git, pkg, PHP 8.5, Python 3.13, Go 1.27.5, `/usr/bin/cc` and `/usr/bin/readelf`, start at the clean root of this collection. The framework must be a Git checkout at the pinned revision. The builder needs access to the Go module proxy and checksum service. The companion build in `security/mullvad-rotator/pq/package.sh` runs with a temporary module cache, the local Go toolchain, pinned module versions and `CGO_ENABLED=1` for the PQClean HQC implementation. It includes notices for the target dependency graph. Signer, origin and client do not need Go. Run the tests and [lab procedure](../security/mullvad-rotator/docs/Lab.md) before considering a candidate for stable publication.

```sh
set -eu
git clone --branch stable/26.7 --single-branch https://github.com/opnsense/plugins.git /usr/plugins
git -C /usr/plugins checkout --detach 79dbe8caaa0445850861a360923566638a10ec7f
export PLUGINSDIR=/usr/plugins
git rev-parse HEAD
python3 -I -B distribution/release.py build --channel development --output /tmp/unsigned
for f in /tmp/unsigned/*.pkg; do pkg info -l -F "$f"; done
sha256 -q /tmp/unsigned/release.json
```

The tool archives the committed plugin and framework from Git, uses native make and pins the package annotations to the exact source commit and tree. The output directory must be new. Inspect the package contents, install scripts, version, architecture and manifest before approval. A build digest binds the approved files to the signer request. A compromised builder could submit malicious contents and a matching digest. Use trusted disposable builders and review the artifact independently. Supply the approved digest and source commit over a trusted path separate from the artifact upload.

## 3. Sign and verify

Transfer only the unsigned artifact directory to the signer. Set `COMMIT` and `DIGEST` from the independent approval record. Set the key paths on the host. A blocked or failed check must leave the live feed unchanged.

```sh
set -eu
export REPO_SIGNING_KEY=/secure/signer/development/private.pem
export REPO_PUBLIC_KEY=/secure/signer/development/public.pem
tool=/opt/opnsense-plugins/distribution/release.py
python3 -I -B "$tool" sign --channel development --input /tmp/unsigned \
  --commit "$COMMIT" --digest "$DIGEST" --output /tmp/signed
python3 -I -B "$tool" verify --channel development --input /tmp/signed --commit "$COMMIT"
```

The signer validates the build digest, exact filenames and SHA-256 hashes, package ABI, origin, version and OPNsense annotations. It runs `pkg repo` with the private RSA key. The detached signature on the canonical `release.json` binds channel, source, package and all catalogue files. Native pkg clients authenticate catalogue signatures with their pinned key and check the package hash from the catalogue. The separate release signature protects the stage-to-stage transfer. Both signer and origin use fresh local pkg databases to authenticate and query the generated catalogue over `file://`. They install nothing.

Release manifest schema 2 requires both packages. They share the version, ABI, commit and tree. The signer checks the companion's compressed archive, both native manifests and the exact two regular files owned by `root:wheel`. The executable uses mode 0755 and the notices use 0644. The companion carries no installation scripts or dependencies. The existing transport limits remain 16 MiB per archive and 64 MiB total. Install the updated release tool on the signer, origin and clients before enabling the new feed. Verification and upgrades still accept previously signed plugin-only schema 1 snapshots.

## 4. Promote to a private HTTPS server

Provision an empty dedicated `/srv/opnsense` owned by the origin account with read access for the HTTPS server. The web server may follow the two channel symlinks within this directory. Disable directory listing, writes, script execution and access to dot paths. Use a valid TLS chain trusted by the appliance, restrict access to the lab and avoid long-lived caching of catalogue metadata. The origin must support local filesystem locks, directory synchronization, symlinks and atomic rename. Provide an independently authenticated public key on the origin. Transfer **every** flat file from the signed directory, preserving the bytes and filenames.

```sh
set -eu
export REPO_PUBLIC_KEY=/secure/pins/development.pem
tool=/opt/opnsense-plugins/distribution/release.py
python3 -I -B "$tool" verify --channel development --input /tmp/signed --commit "$COMMIT"
python3 -I -B "$tool" promote --channel development --input /tmp/signed \
  --commit "$COMMIT" --root /srv/opnsense
readlink /srv/opnsense/26.7/amd64/development
```

Serve the directory under a base such as `https://packages.example.org/opnsense`. The two client paths end in `/26.7/amd64/development` or `/26.7/amd64/stable`. A detached, signed snapshot is validated in private staging on the target filesystem. An exclusive origin lock serializes publishers. A final symlink rename exposes the complete new feed. Old immutable snapshots remain alongside the pointer for investigation and recovery. Archive or remove unreferenced snapshots during maintenance after checking both live symlink targets. Clients with stale metadata should refresh with `pkg update -f -r SsakalisPlugins` before retrying.

## 5. Register, install and update in OPNsense

On the isolated appliance, place the reviewed tool and independently authenticated public PEM outside the web root. Set `PIN` to the approved fingerprint. Use one channel at a time. Avoid installing multiple repo definitions for the same plugin. Confirm an independent management route and back up the appliance first.

```sh
set -eu
python3 -I -B /root/release.py enable --channel development \
  --url https://packages.example.org/opnsense \
  --public-key /root/development.pem --fingerprint "$PIN"
pkg update -f -r SsakalisPlugins
pkg rquery -U -r SsakalisPlugins '%n %v %q %o'
pkg install --dry-run --yes -r SsakalisPlugins os-mullvad-rotator
```

Expect one `os-mullvad-rotator` from `opnsense/os-mullvad-rotator` and one `mullvad-rotator-pq` from `security/mullvad-rotator-pq`, both at the chosen version and `FreeBSD:15:amd64`. Older feeds contain only the plugin. The helper checks HTTPS, the pin, the native signature, channel version form and package identity before atomically writing `/usr/local/etc/pkg/repos/SsakalisPlugins.conf`. It stores the public key in `/usr/local/etc/pkg/keys/`. It leaves other repositories unchanged. Repeating enable with the same inputs is safe. An existing foreign configuration blocks activation.

For post-quantum profiles use the Rotator's optional transport installation. To inspect the transaction in a shell, run `pkg install -n -r SsakalisPlugins mullvad-rotator-pq`. Before enabling the feature verify that both packages came from the same release. A separate raw binary from a CI artifact does not establish that provenance.

In **System → Firmware → Status**, use **Check for updates**. In **System → Firmware → Plugins**, find `os-mullvad-rotator` and install the verified version. Check community or development plugin filters if hidden. For a shell installation, review the proposal and register the plugin after a successful install.

```sh
pkg install -r SsakalisPlugins os-mullvad-rotator &&
    /usr/local/opnsense/scripts/firmware/register.php install os-mullvad-rotator
pkg query '%n %v %R' os-mullvad-rotator
```

Confirm the version and repository, then reload the plugin list. Follow the [plugin guide](../security/mullvad-rotator/README.en.md) to commission a profile. No profile is activated by repository registration.

For upgrades, pause automation, keep the kill switch enabled, finish jobs and resolve any journal first. Keep an independent management path and a current backup. Do not remove the plugin to upgrade it. Run **Check for updates**, inspect the transaction, then apply the firmware update in a maintenance window. For a CLI preview run `pkg upgrade -n -r SsakalisPlugins os-mullvad-rotator`. Check the installed version, firmware job log, model migration, active peer, control tunnel, routing and client tests afterwards.

**Release available but the update is missing?** Compare the version and commit in the [public stable manifest](https://ssakalis.github.io/opnsense-plugins/26.7/amd64/stable/release.json) with the signed GitHub release. The [maintainer publishes the package channel separately](../ci/README.md#signed-package-channels-on-github-pages). If it still lists an older version, wait for that deployment. Keep the existing key and kill switch in place.

If the optional helper is installed, preview both packages together with `pkg upgrade -n -r SsakalisPlugins os-mullvad-rotator mullvad-rotator-pq`. Confirm that both come from the same release. A 0.5.x session needs a fresh [key exchange](../security/mullvad-rotator/README.en.md#experimental-quantum-resistance) to use the hybrid mode in 0.6.15.

After upgrading both packages, compare their installed versions, ABI and source annotations using `pkg query '%n %v %q %At=%Av' os-mullvad-rotator mullvad-rotator-pq`. Confirm that `product_hash` and `product_tree` agree with the signed release. If verification is pending, use **VPN → Mullvad Rotator → Profiles → Quantum resistance → Recheck package** with configuration and firmware privileges. Resume PQ only after **Package verified**. A recheck performs no installation. For missing or partial installations use the [recovery instructions](../security/mullvad-rotator/docs/Helper.en.md). Standard WireGuard operates without the helper.

**Optional automatic updates** are provided by the native scheduler. Under **System → Settings → Cron**, add **Firmware update check** to check only or **Automatic firmware update** for unattended application. Leave parameters empty and select a maintenance window. This OPNsense job covers the entire eligible system, can restart services and may reboot. It does not pause plugin profiles for you. Use the manual review path where these effects or unattended upgrades are unacceptable. The repository helper creates no cron job. See the [26.7 firmware actions](https://github.com/opnsense/core/blob/532c909592b6baa3dc690ca6c2f8fcdbdf91862b/src/opnsense/service/conf/actions.d/actions_firmware.conf), [package discovery](https://github.com/opnsense/core/blob/532c909592b6baa3dc690ca6c2f8fcdbdf91862b/src/opnsense/scripts/firmware/query.sh) and [maintenance script](https://github.com/opnsense/core/blob/532c909592b6baa3dc690ca6c2f8fcdbdf91862b/src/etc/rc.firmware.subr).

## 6. Switch, rotate, recover and remove

- **Switch channel** by rerunning enable with the new channel, key and fingerprint, then refreshing the pkg catalogue. Inspect the upgrade plan. If the desired channel has an older version, wait for a newer build or plan an explicit lab migration. Switching does not downgrade an installed package.
- **Rotate keys** in a maintenance window. Distribute the replacement pin out of band. On the origin only, set `REPO_PREVIOUS_PUBLIC_KEY` to the authenticated old public key and `REPO_PUBLIC_KEY` to the new one. Promote a higher version signed with the replacement key. Unset the previous pin and rerun enable on clients with the new public key. Older pins reject the new feed until updated.
- **Suspected key compromise** requires disabling the feed on clients immediately, suspending publishing, isolating the origin and investigating installed packages from trusted media. Treat a compromised signer as a security incident. Replace trust through an independent path. Offline backups and independent inventory are essential.
- **Failed release** should be replaced by a corrected, higher version from a reviewed source. If a rollback is required, restore an independently verified appliance snapshot. A successful repository switch does not undo package hooks, migrations or changes already applied by clients. Signed catalogues alone do not rule out replay by an attacker controlling the origin.
- **Disable** with `python3 -I -B /root/release.py disable`. This removes the managed configuration and public key. Installed packages stay in place. Remove a previously configured global automatic firmware job separately only if it is no longer desired. Disable this feed before an OPNsense ABI change and recheck compatibility before enabling again.
- **Uninstall the plugin** only after pausing profiles and returning management to OPNsense, following [operations and recovery](../security/mullvad-rotator/docs/Operations.md). Use **System → Firmware → Plugins** or review `pkg delete -n os-mullvad-rotator` before interactive removal. After a successful shell removal, run `/usr/local/opnsense/scripts/firmware/register.php remove os-mullvad-rotator` to update the firmware list. Verify that unrelated interfaces and package sources remain intact.

## Test the trust chain

From the repository root, run `python3 -B -m unittest discover -s distribution/tests -v`. The optional native pkg test uses `/usr/local/sbin/pkg` or an explicit trusted `PKG_TEST_BINARY`. It creates a synthetic package for the local host ABI, signs and verifies a temporary feed, imports it using an isolated database, promotes it in a temporary directory, then checks failures. Keys are temporary. Tests do not install packages or contact any remote feed.

The same test runs 24 upgrade simulations with synthetic packages for `FreeBSD:15:amd64`. It compares 0.6.3, 0.6.4, 0.6.5, 0.6.6, 0.6.7, 0.6.8, 0.6.9, 0.6.10, 0.6.11, 0.6.12, 0.6.13 and 0.6.14 with the Makefile version using `pkg version -t`, builds a temporary signed catalogue and registers old metadata in disposable databases. Each `pkg upgrade -n -U` plan must select exactly the requested plugin or package pair. The database must still show the original versions. On macOS and Linux this checks the package protocol and solver.

Two more plans keep the installed 0.6.15 version even when the candidate has a different commit and tree. The identity check must reject those mismatched archives. A solver result of “up to date” cannot establish package provenance. Test any later signed build from a clean predecessor snapshot and verify its source, signature, commit and tree separately.

The fixtures omit executable payloads and hooks. Profile retention, MTU, PQ session recovery and actual installation with hooks require the [separate CE lab](../security/mullvad-rotator/docs/Lab.md#abnahme-0615). Verify two boots per upgrade path even after a successful FreeBSD installation without hooks.

Before publishing, repeat the full workflow on an isolated native builder, signer, HTTPS origin and CE VM. Confirm the unsigned artifact is rejected, a wrong pin leaves the old client configuration unchanged, damaged catalogues fail native verification, a stale promotion leaves the previous pointer intact, and a higher version appears in firmware. Exercise one manual upgrade and one scheduled firmware cycle, reboot, a controlled key change, channel switching, disable and removal. Record exact versions and logs. A completed native appliance run is still pending.


### Historical platform records

Offline or disabled channels do not reset version order. A transport failure aborts website generation before replacing the output. Only a fresh authorized first activation or a verified previous deployment can establish the starting point. The [operator procedure](../ci/README.md#record-and-verify-the-last-deployment) explains how to preserve the manifest inventory during a platform change, check the exact signed package pair and recover a damaged record. Retired manifests are history only. CE 26.7 amd64 remains the target.

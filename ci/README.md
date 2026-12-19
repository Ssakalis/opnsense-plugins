# Regression checks and native package automation

A normal push runs isolated checks against pinned CE sources. Signing, publishing downloads and deploying Pages require manual actions on main. No workflow changes a firewall. For installation see the [signed stable channel](../distribution/README.md#stable-channel-installation).

## Local verification

From the repository root, provide Python 3.12 or 3.13, PHP CLI 8.4 or 8.5 with Phalcon 5.24.1, DOM, SimpleXML, gettext, ctype, posix and PDO, Node 24, npm, PowerShell Core, curl, OpenSSL and git. The primary Linux test setup is documented in the [test report](../security/mullvad-rotator/docs/Tests.md). Use a separate machine for lab builds.

```sh
npm ci --prefix ci --ignore-scripts --no-audit --no-fund
export OPNSENSE_CORE=/absolute/path/to/reviewed/core
export NODE_PATH="$PWD/ci/node_modules"
bash ci/check.sh
python3 site/build.py site-build
```

Set `PKG_TEST_BINARY` to an absolute, trusted FreeBSD pkg executable to include the isolated signed repository experiment. It uses a fresh database and ephemeral keys. Other distribution tests still run when pkg is unavailable. The plugin suite fails the CI gate on any unexpected skip. The two public API tests are opt-in. See [compatibility checks](Compatibility.md) for running the independent CE contract detector.

## GitHub Actions

| Workflow | Trigger | Result |
| --- | --- | --- |
| Plugin checks | Push, pull request, Tuesday 04:36 UTC or manual | Latest stable CE source comparison, two pinned offline suites, local documentation build. Only manual runs with the export checkbox selected upload a documentation artifact. |
| FreeBSD quantum transport | Push, pull request or [manual](https://github.com/Ssakalis/opnsense-plugins/actions/workflows/quantum.yml) | [Separate experimental helper](../security/mullvad-rotator/docs/Build.md#optional-freebsd-helper) for FreeBSD amd64 with SHA-256 digest. Artifacts expire after seven days. Pull requests run tests only. |
| Download Mullvad Rotator | Manual on main, or a main push changing this workflow or its build script with `[build-pkg]` in the head commit message | Single unsigned lab package in GitHub Actions for seven days |
| Native packages | Manual on main by a repository administrator | Build the plugin and optional helper. Optionally sign both packages or publish [GitHub downloads](#signed-downloads-on-github-releases). |
| Publish documentation | Manual, main only, explicit publish checkbox and Pages switch | Static documentation and [selected signed channels](#signed-package-channels-on-github-pages) |

The workflow files live in `.github/workflows/`. Third-party actions use full commit IDs. The untrusted PR path has read-only repository access. It receives no deployment credentials. The latest upstream source is only inspected as data. A mismatch stops the release. Review its impact before updating any reference. The PHP fixtures run only with the two reviewed sources.

### Manual download

Open [Download Mullvad Rotator](https://github.com/Ssakalis/opnsense-plugins/actions/workflows/manual-package.yml) while signed in. Choose a successful run and compare its commit with the matching **Plugin checks** results. Click the package link in the job summary. The artifact is a single `.pkg` and expires after seven days. Maintainers can choose **Run workflow → main** to build a fresh copy. Anyone signed in to GitHub can download public repository artifacts. Downloaded copies can outlive the retention period.

The workflow uses a disposable FreeBSD 15.1 amd64 guest with native `make`, `pkg` and the pinned OPNsense 26.7 plugins framework. It compares all packaged source files, checks metadata and hook syntax, and compares SHA-256 across the guest, runner and upload. It has read-only repository access, uses no signing keys or deployment hosts, and leaves package feeds and Pages untouched. A successful build establishes package integrity. Installation, routing and failover still require [appliance tests](../security/mullvad-rotator/docs/Lab.md).

The FreeBSD guest installs both packages from its temporary test feed into a minimal root with `pkg -r`. It copies only the base libraries declared by the helper and allowed by the archive check (`libc.so.7` and `libthr.so.3`) from the guest. Dependency checks remain active. The test checks both registrations, the installed plugin entry point and the helper digest. Package scripts and plugins stay disabled in this root. Separately, the guest exercises the helper installer, its interrupted state and verification against the plugin archive. Appliance hooks and reboots require a fresh installation in the [OPNsense lab](../security/mullvad-rotator/docs/Lab.md#abnahme-0617).

The 0.6.17 source is a test build. The two seven-day lab artifacts in `quantum.yml` use the version of the verified package pair. The three upload and summary conditions remain restricted to pushes to `test/mullvad-rotator-0.6.17`. A source version change alone does not authorize an upload from another branch. Moving this permission requires a separate review of all three conditions.

Take a snapshot and an encrypted backup of an isolated CE test machine with independent console access. Transfer the downloaded file to `/tmp` using SCP or SFTP. In the OPNsense root shell, check the following for a 0.6.17 test build.

```sh
opnsense-version -a
uname -m
sha256 -q /tmp/os-mullvad-rotator-0.6.17.pkg
pkg info -l -F /tmp/os-mullvad-rotator-0.6.17.pkg
```

Proceed only for CE `26.7`, `amd64`, the exact digest in the successful run summary and a trusted source. A checksum cannot authenticate an unsigned package. Use a clean test installation. For startup and removal checks follow the [lifecycle procedure](../security/mullvad-rotator/docs/Build.md).

```sh
pkg add /tmp/os-mullvad-rotator-0.6.17.pkg &&
    /usr/local/opnsense/scripts/firmware/register.php install os-mullvad-rotator
pkg info os-mullvad-rotator
```

Reload the GUI and open **VPN → Mullvad Rotator**. A clean install leaves rotation and the optional kill switch off. Check that the package includes `/usr/local/etc/inc/plugins.inc.d/mullvadrotator.inc`. The kill switch requires **Firewall: Rules** and **Firewall: NAT: Source NAT** in addition to the plugin configuration privilege. Review any proposed LAN changes before confirming the filter reload. Verify selective routing and protection with fresh connections from test clients before enabling rotation.

### Provision each channel in isolation

The hosted workflow runs on GitHub Actions. Temporary FreeBSD 15.1 amd64 guests perform the native build and signing in separate jobs. Maintainers need no persistent VM, SSH server or external package host. The [self-hosted command line workflow](../distribution/README.md#optional-self-hosted-command-line-workflow) remains available separately.

1. Protect main. Review workflow changes, pinned actions and signing code before authorizing a run. Restrict changes to `opnsense-*` tags. For stable releases create the environments `opnsense-stable-sign` and `opnsense-stable-release`. For development use `opnsense-development-sign` and `opnsense-development-release`.
2. Limit each environment to main and require explicit owner approval. With one owner, allow that owner to approve their own run. When a second trusted reviewer is available, require independent approval and prevent self-review. Apply the same review policy to `github-pages`.
3. Use a distinct signing key per channel. Follow the [key format and fingerprint instructions](../distribution/README.md#1-prepare-trust-and-channels) on a trusted offline machine. Keep an encrypted backup. For hosted signing, store the Base64 representation of the private PEM only as the environment secret `PKG_SIGNING_KEY_B64` in the matching **sign** environment. Base64 is reversible. Keep the key out of repository secrets, build jobs, logs, artifacts and release assets.
4. Set `OPNSENSE_STABLE_SHA256` or `OPNSENSE_DEVELOPMENT_SHA256` as a repository variable using the 64 lowercase hexadecimal SHA-256 characters of the exact public PEM. Distribute this fingerprint independently of the download source. The release and Pages jobs need only public verification material.

### Enable selected jobs

| Repository variable | Effect only when set to `true` |
| --- | --- |
| OPNSENSE_SIGN | Allow a manually requested signing job |
| OPNSENSE_RELEASES | Allow a separately confirmed GitHub Release from the current signed build |
| OPNSENSE_PAGES | Allow the separate, manually confirmed Pages workflow |

An administrator starts **Actions → Native packages → Run workflow → main** and selects **stable** or **development**. Choose **build** to run the plugin checks and the reusable **FreeBSD quantum transport** workflow for the two unsigned native packages. Choose **sign** to add signature and catalogue verification without creating a release. Leave the publication checkbox clear for both. Rerun the whole workflow on retry so the artifact and manifest digest belong to the same run and attempt.

Artifacts in a public repository may be downloadable even when publication is disabled. Use a private repository for embargoed code. No secrets belong in artifacts, checkout history or logs.

### Signed downloads on GitHub Releases

1. Confirm the expected version in the plugin Makefile and review the exact main commit. Enable `OPNSENSE_SIGN` and `OPNSENSE_RELEASES`. For a separately approved release candidate select **Native packages → main → stable → github-release** and check **Publish verified packages to GitHub Releases**. Both the original actor and anyone retrying must have [administrator permissions](https://docs.github.com/en/rest/collaborators/collaborators#get-repository-permissions-for-a-user).
2. Before approving signing, inspect the checks, source commit, package names, version and unsigned manifest digest. The signer checks the approved build, prepares the signed native catalogue and signs the manifest. The runner verifies the result against the channel key and unsigned package bytes.
3. Review the signed artifact before approving the separate release job. The publisher verifies the signed feed again, reserves a new tag `opnsense-<channel>-<40-character-commit>` and [creates a release](https://cli.github.com/manual/gh_release_create) with both packages, catalogues, public key and signed manifest. Development builds are prereleases. Publishing downloads leaves Pages unchanged.

The release job lists the full GitHub release history for the selected channel, including prereleases. It verifies tag targets, public key pins, signatures and file hashes before comparing versions for the same CE and ABI. An authenticated empty list for the channel allows first publication. A strictly higher version advances the channel. The same canonical signed manifest, including commit, tree and every file digest, completes without uploading again. Lower versions and changed builds sharing a version fail. A different signing key also stops the job. The hosted workflow has no rollback or key change override. Use a reviewed higher version for corrections.

The workflow serializes runs per channel and checks main, administrator permissions and the release list again before reserving a tag. A tag collision stops publication. If an upload failed after tag creation, inspect the tag and any draft before continuing. Use a new reviewed commit and package version for a replacement. The workflow never overwrites an existing release.

### Signed package channels on GitHub Pages

Choose **GitHub Actions** as the Pages source. Protect the `github-pages` environment as described above. Every deployment replaces the entire site, including both feeds.

| Repository variable | Value |
| --- | --- |
| `OPNSENSE_PAGES_STABLE` | Exact lowercase 40-character commit from a published stable release, or `off` |
| `OPNSENSE_PAGES_DEVELOPMENT` | Exact lowercase 40-character commit from a published development release, or `off` |

**For documentation only, set both values to `off`.** Missing or malformed values abort generation. Setting a previously enabled channel to `off` removes it at the next deployment. For ordinary documentation updates keep both selections unchanged. The job checks both enabled channels before uploading a single artifact. The reviewed commit may be newer than the packages it documents.

To promote a build after a successful stable release, set [the repository variable](https://github.com/Ssakalis/opnsense-plugins/settings/variables/actions) `OPNSENSE_PAGES_STABLE` to the full commit from the published `opnsense-stable-<commit>` tag. A later documentation commit can have a different SHA. Retain the current development channel selection unless you intend to change it. For a stable-only site the development selection is `off`. Confirm the public key fingerprint above. Enable `OPNSENSE_PAGES` and manually confirm **Publish documentation** on main. The job downloads assets from the pinned release in this repository. It checks the tag, signing key, signature, channel, commit and complete file set again. A failure prevents upload of the entire site.

#### Record and verify the last deployment

Maintain an independent deployment log per channel, CE and ABI. **Only after a successful Pages deployment and verification** record the deployment ID, source commit, version and SHA-256 of the exact signed `release.json` (including its final newline). Preserve these records across deactivation. A build artifact, a newer staged GitHub Release or the current site alone cannot establish what was last deployed. For an existing installation, reconcile the last successful protected Pages deployment with its approved Release and signing key before using the workflow. Stop if that history is ambiguous.

An administrator enters a fresh reference in the **prior_stable** and **prior_development** fields on **Publish documentation**. The protected environment reviewer checks both inputs against the independent records. To compute a reference, download the corresponding Release assets on a trusted host, confirm the independently pinned public key, then run the following in the downloaded directory.

```sh
openssl dgst -sha256 public.pem
openssl dgst -sha256 -verify public.pem -signature release.sig release.json
openssl dgst -sha256 release.json
```

| Channel state | Corresponding workflow input |
| --- | --- |
| Keeping, advancing or re-enabling a channel | The 64 lowercase hex characters of the **last successfully deployed** manifest hash. An identical signed manifest or a strictly newer version is allowed. |
| Removing a channel or keeping it disabled | Select `off` and retain the signing key fingerprint. Enter the previous manifest hash if available. A missing or mismatched record against that input leaves the channel unconfirmed. Leave the field blank for a channel that was never published. |
| First activation with no live or archived feed | `init:<target-manifest-sha256>` on a fresh dispatch. First establish independently that the channel is new. For legacy sites without stored history, review all previous successful deployments before authorizing that exact target. HTTP 404 alone grants no permission. |
| Emergency removal left an unconfirmed record | After recovering independent evidence, use `restore:<previous-commit>:<previous-manifest-sha256>:<target-manifest-sha256>` on a fresh dispatch. The previous Release must verify fully. The normal version check still applies. Without evidence keep the channel off. |

The site stores the canonical manifest separately under `feed-history/<CE>/<architecture>/<channel>/release.json`. This directory contains no installable catalogue or packages. Deactivation retains the record even through repeated documentation deployments. For activation, an archived manifest must match both the independent reference and all authenticated files from the exact previous GitHub Release. An active feed must verify over HTTPS. Both channels are checked again before upload. A conflict, incomplete response, bad signature, changed key or network failure stops activation. Explicit removal of a damaged feed instead leaves an unconfirmed record. A failed deployment never advances the independent log.

Treat a timeout on either channel as an incomplete observation. The staged site is discarded. Retry the complete build with fresh evidence, even when the channel was off. If an earlier tool persisted an unconfirmed record for a channel which may never have been used, keep it off. Check the independent log, historical deployment artifacts, audit history and signed Releases. Only use the restoration procedure when a real previous deployment can be proved. Neither initialization nor a fabricated predecessor can resolve this special case. Proving that nothing was ever deployed requires a separately reviewed administrative correction outside this workflow.

Before changing CE or architecture, build and verify `feed-history/inventory.json` on the original platform. Preserve each prior CE, architecture and ABI in `HISTORY_PLATFORMS` and retain the new platform there before any switch back. The inventory includes both channels. A digest identifies canonical manifest bytes, an empty string records absence. Paths come only from the reviewed platform list. The inventory cannot authorize an installation. Each retired record must match the pinned key, exact signed Release and complete asset set on both reads. Restore a missing or damaged history from independently verified deployment evidence before switching. Never copy a retired active feed into a new deployment.

The Pages concurrency group serializes generation and deployment. Retry the whole workflow after reviewing the actual live state. Start a new dispatch for initialization or recovery. Separate workflows still permit a newer GitHub Release to await Pages approval. No deployment grants permission to roll back. After a plugins framework change, review each previous pin before adding it to `HISTORICAL_FRAMEWORKS` in `distribution/release.py`. Only authenticated historical comparisons and exact Pages rebuilds may use retired pins. All new candidates require the current pin.

Review the selected commit and approve the deployment. Check the version and commit in the [public manifest](https://ssakalis.github.io/opnsense-plugins/26.7/amd64/stable/release.json). Run [Verify published FreeBSD feed](https://github.com/Ssakalis/opnsense-plugins/actions/workflows/verify-feed.yml) on main for `stable` to verify the catalogue and both packages. Follow the [stable installation guide](../distribution/README.md#stable-channel-installation) with an independently confirmed public key fingerprint. Test the plugin in an isolated lab. The [optional helper](../security/mullvad-rotator/README.en.md#experimental-quantum-resistance) remains experimental and disabled by default.

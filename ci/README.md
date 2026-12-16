# Regression checks and native package automation

The workflows are ready for a private lab. A normal push runs the isolated checks once per pinned CE source. Website publication, automatic native builds, signing and package publication each require explicit configuration. No workflow changes a firewall. A protected branch, reviewed changes to workflows and a trusted administrator for the build hosts are essential.

## Local verification

From the repository root, provide Python 3.13, PHP CLI 8.4 with Phalcon 5.24.1, DOM, SimpleXML, gettext, ctype, posix and PDO, Node 24, npm, PowerShell Core, curl, OpenSSL and git. The primary Linux test setup is documented in the [test report](../security/mullvad-rotator/docs/Tests.md). Use a separate machine for lab builds.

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
| Native packages | Manual on main, or relevant main pushes when enabled | Build on OPNsense, optionally sign and promote a single channel |
| Publish documentation | Manual, main only, explicit publish checkbox and Pages switch | Static GitHub Pages site |

The workflow files live in `.github/workflows/`. Third-party actions use full commit IDs. The untrusted PR path has read-only repository access. It receives no deployment credentials. The latest upstream source is only inspected as data. A mismatch stops the release. Review its impact before updating any reference. The PHP fixtures run only with the two reviewed sources.

### Manual download

Open [Download Mullvad Rotator](https://github.com/Ssakalis/opnsense-plugins/actions/workflows/manual-package.yml) while signed in. Choose a successful run and compare its commit with the matching **Plugin checks** results. Click the package link in the job summary. The artifact is a single `.pkg` and expires after seven days. Maintainers can choose **Run workflow → main** to build a fresh copy. Anyone signed in to GitHub can download public repository artifacts. Downloaded copies can outlive the retention period.

The workflow uses a disposable FreeBSD 15.1 amd64 guest with native `make`, `pkg` and the pinned OPNsense 26.7 plugins framework. It compares all packaged source files, checks metadata and hook syntax, and compares SHA-256 across the guest, runner and upload. It has read-only repository access, uses no signing keys or deployment hosts, and leaves package feeds and Pages untouched. A successful build establishes package integrity. Installation, routing and failover still require [appliance tests](../security/mullvad-rotator/docs/Lab.md).

Take a snapshot and an encrypted backup of an isolated CE test machine with independent console access. Transfer the downloaded file to `/tmp` using SCP or SFTP. In the OPNsense root shell, check the following for 0.5.0.

```sh
opnsense-version -a
uname -m
sha256 -q /tmp/os-mullvad-rotator-0.5.0.pkg
pkg info -l -F /tmp/os-mullvad-rotator-0.5.0.pkg
```

Proceed only for CE `26.7`, `amd64`, the exact digest in the successful run summary and a trusted source. A checksum cannot authenticate an unsigned package. Use a clean test installation. For upgrades follow the [lifecycle procedure](../security/mullvad-rotator/docs/Build.md).

```sh
pkg add /tmp/os-mullvad-rotator-0.5.0.pkg
pkg info os-mullvad-rotator
```

Reload the GUI and open **VPN → Mullvad Rotator**. A clean install leaves rotation and the optional kill switch off. Check that the package includes `/usr/local/etc/inc/plugins.inc.d/mullvadrotator.inc`. The kill switch requires **Firewall: Rules** and **Firewall: NAT: Source NAT** in addition to the plugin configuration privilege. Review any proposed LAN changes before confirming the filter reload. Verify selective routing and protection with fresh connections from test clients before enabling rotation.

### Provision each channel in isolation

First follow the [native repository procedure](../distribution/README.md) to verify each host manually. Use separate infrastructure, SSH credentials and signing keys for development and stable. The Linux runner connects over SSH to three roles. Native pkg and the signing key stay on the FreeBSD side. Never grant a build job access to a production firewall.

1. Prepare an ephemeral, clean CE 26.7 amd64 builder with git, native package tools and the pinned plugins framework in `/usr/plugins`. Package staging needs root on this disposable machine. The builder executes reviewed code from the exact commit. Reset the VM after every job. Do not retain any secrets there.
2. On the FreeBSD signer, provision an unprivileged account with read access to that channel's signing key and public key. On the origin, provision another account with write access only to the intended web tree and read access to the pinned public key. Give the origin no signing key. Keep the two channels' roots separate for independent access control. Map each corresponding channel URL to its own root in the web server.
3. On all three hosts install the reviewed [transport script](transport.py) as `/opt/opnsense-plugins/ci/transport.py` and Python 3.13. On signer and origin also install the reviewed [release tool](../distribution/release.py) as `/opt/opnsense-plugins/distribution/release.py`. Use root-owned, non-writable scripts. The signer and origin run these pinned copies. Install updates manually after review.
4. Configure one SSH forced command per role and channel. Disable interactive access, forwarding and user-controlled environment settings. Pin the verified host key independently of the connection. For each host write a small root-owned wrapper, for example on the development **signer**:

```sh
#!/bin/sh
set -eu
export PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export REPO_PUBLIC_KEY=/secure/development/public.pem
export REPO_SIGNING_KEY=/secure/development/private.pem
exec /usr/local/bin/python3 -I -B /opt/opnsense-plugins/ci/transport.py serve sign development
```

For the builder omit both key variables and use `serve build development`. For the origin omit the private key, set `OPNSENSE_ORIGIN=/srv/development` to the pre-created HTTPS document root and use `serve promote development`. For stable substitute stable in the role's command and paths. Keep each wrapper outside the document root. Example authorized_keys entry, replacing the placeholder with that role's unique SSH public key:

```text
restrict,command="/opt/opnsense-plugins/transport-wrapper" ssh-ed25519 REPLACE_WITH_ROLE_PUBLIC_KEY
```

The client sends a self-contained Git bundle of HEAD and reachable history only to the builder. Review repository history before opting in. The signer receives the unsigned flat artifact, channel, commit and the SHA-256 of the manifest from the build job output. The origin receives a signed flat feed, channel and commit. Tar transfer rejects links, nested paths and oversized inputs. A transfer is limited to 64 MiB. Stage output is isolated in temporary directories.

### Enable selected jobs

Protect main and create GitHub environments named `opnsense-development-build`, `opnsense-development-sign`, `opnsense-development-publish` and the corresponding three `opnsense-stable-*` names. Restrict deployments to main. Require independent reviewers for signing and promotion. Block self-approval. Each environment gets a variable `NATIVE_HOST` containing user@host, secret `NATIVE_KNOWN_HOSTS` containing the verified OpenSSH host entry and secret `NATIVE_SSH_KEY` containing the private transport key for only that forced command. Never place the package signing key in GitHub.

| Repository variable | Effect only when set to `true` |
| --- | --- |
| OPNSENSE_AUTOBUILD | Relevant pushes to main automatically build unsigned development artifacts on the native builder |
| OPNSENSE_SIGN | Allow manual sign and promote runs to reach the signing environment |
| OPNSENSE_PUBLISH | Allow an explicitly requested promote run to reach the origin |
| OPNSENSE_PAGES | Allow the separate, manually confirmed Pages workflow |

Start with **Actions → Native packages → Run workflow → main → development → build**. Inspect the artifact, commit and manifest digest. Select **sign** for an offline signed feed. Select **promote** only to update the live feed. Each run starts a new build. Review the current run's digest and package before granting the signing approval. Check the signed feed again before approving the origin. Disabled switches skip the corresponding stages. For retries rerun the entire workflow to keep artifacts and digests on the same attempt. An older or equal version cannot replace a different published build. Update the version before the next release.

GitHub artifacts on a public repository may be downloadable even when publication is disabled. Use a private repository or local procedure for embargoed code, private builds and documentation. No secrets belong in artifacts, checkout history or logs. For the site choose GitHub Actions in the repository Pages settings, protect the github-pages environment and enable only the Pages switch. The website contains relative static files. It can also be hosted privately without GitHub Pages.

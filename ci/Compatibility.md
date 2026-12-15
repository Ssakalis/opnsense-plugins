# OPNsense CE source compatibility

The checker reads a local [opnsense/core](https://github.com/opnsense/core) tree and this collection’s plugin source. It needs Python 3.9 or later and the standard library. The optional discovery command requires Git and HTTPS access to GitHub. No firewall, API credentials, signing key or package server is involved.

## Run from the repository root

Run the offline tests and check an existing, unpacked CE source tree. Set `OPNSENSE_CORE` to include the integration test in the suite.

```sh
export OPNSENSE_CORE=/path/to/core
python3 -m unittest discover -s ci -v
python3 ci/compatibility.py check "$OPNSENSE_CORE"
```

To investigate the newest CE tag manually, use a fresh, disposable checkout. A checkout of the Core repository is sufficient. Keep the compatibility check on an unprivileged runner isolated from the builder and the signer.

```sh
set -eu
tag=$(python3 ci/compatibility.py discover)
root=$(mktemp -d)
git clone --branch "$tag" --single-branch --depth 1 https://github.com/opnsense/core.git "$root/core"
git -C "$root/core" rev-parse HEAD
python3 ci/compatibility.py check "$root/core"
```

`discover` reads tags from the fixed GitHub URL. It prints only the newest numeric Community Edition tag, for example `26.7.11`. Comparison is numeric, so patch 11 follows patch 9. The accepted series are YY.1 and YY.7, with optional numeric patch level. Business Edition series, development tags and release candidates are ignored. Network failure or a missing candidate aborts discovery. Capture the resolved commit as well as the tag for each review.

## What the check covers

| Area | Source and policy |
| --- | --- |
| Edition and ABI | `Mk/version.mk` must declare Community Edition, `opnsense` and the ABI enforced by the plugin’s [install hook](../security/mullvad-rotator/+PRE_INSTALL). |
| WireGuard | The checker parses the literal `CORE_FILES` list in the [native adapter](../security/mullvad-rotator/src/opnsense/scripts/MullvadRotator/native.php). Every SHA-256 must match one of the values allowed for that file by the runtime. No PHP is executed. |
| Dashboard and status API | Additional SHA-256 checks in [compatibility.py](compatibility.py) cover widget loading and lifecycle, dashboard page and metadata handling, controller bases, ACL, configd backend and UUID type helpers. These checks are specific to CI. |
| Plugin integration | The local widget’s metadata, required status endpoint, read ACL, JS class, PHP action and Python dispatch must agree. These are static checks. The [plugin tests](../security/mullvad-rotator/docs/Tests.md) exercise behaviour separately. |

The reference trees are [26.7.11](https://github.com/opnsense/core/tree/92892df20aa292957c5609b75c0d7c2bfd29ada6) and [stable/26.7](https://github.com/opnsense/core/tree/532c909592b6baa3dc690ca6c2f8fcdbdf91862b). Both have nine accepted native signatures and nine matching dashboard/API signatures. The two reviewed WireGuard service script variants remain in the native adapter.

## Responding to a failed check

1. Keep the last reviewed build in place. A missing file, symlink in a checked path, unexpected ABI or unknown signature causes a nonzero exit. The report lists differing files and their observed hashes.
2. Compare each changed upstream file with the previously reviewed commit. Review UUID targeting, effects on unrelated tunnels, ACLs, CSRF, metadata discovery, router probes and job control. A formatting change can also invalidate a signature.
3. If the behaviour is understood, update the relevant source contract through a reviewed change and add regression coverage. The tool never writes signatures, edits the plugin, builds, signs, deploys or publishes anything.
4. Repeat [native package checks](../security/mullvad-rotator/docs/Build.md) and [isolated VM acceptance](../security/mullvad-rotator/docs/Lab.md) before asserting support. A matching source report covers the checked paths only. Actual installation, dashboard operation, WireGuard runtime and failover require separate evidence.

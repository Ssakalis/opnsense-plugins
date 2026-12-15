# Contributing

Issues and pull requests in German or English are welcome. Read the [security policy](SECURITY.md) before sharing logs or configuration details.

## Suggest a change

Open an issue for a new plugin or a change to firewall behaviour. Include the use case, affected OPNsense edition and version, and the expected outcome. For a bug, include reproducible steps with synthetic data. Label the checks you ran and anything still untested.

## Submit a plugin

1. Use the category layout of [opnsense/plugins](https://github.com/opnsense/plugins). A directory such as `security/mullvad-rotator` contains the plugin Makefile, package description, license, source under `src/`, tests and operator documentation.
2. Keep the installation passive. Document permissions, external destinations, stored data, upgrade steps and safe removal. Avoid changes to unrelated services.
3. Include offline tests and separate opt-in integration checks. Keep fixtures and build artifacts outside `src/`. The native package framework installs regular files in that directory.
4. Update the collection index and the plugin's changelog, version and build instructions. Retain all applicable copyright notices and identify any third-party code and its license.

## Check a Mullvad Rotator change

From the repository root, run `git diff --check` and `sh security/mullvad-rotator/tools/check.sh`. Review the [test prerequisites](security/mullvad-rotator/docs/Tests.md) and report any skips. For rotation changes, test both server modes, a failed activation and recovery with a second, unaffected WireGuard instance. Use the [isolated lab plan](security/mullvad-rotator/docs/Lab.md) before claiming operational compatibility.

Contributions to this collection follow the applicable BSD-2-Clause license. Proposing a plugin to OPNsense is a separate process. See the [upstream checklist](security/mullvad-rotator/docs/Upstream.md).

# Preparing an OPNsense contribution

The independent project uses the repository name `Ssakalis/opnsense-plugins`.
No issue or pull request has been submitted to OPNsense. Source version 0.6.6
targets Community 26.7. A future proposal
needs a fresh review against the latest `opnsense/plugins` **master** branch
and its matching core.

## How this plugin follows the example

The [Hello world module and plugin guide](https://docs.opnsense.org/development/examples/helloworld.html)
and [reference plugin](https://github.com/opnsense/plugins/tree/master/devel/helloworld)
describe the main integration points. The paths below are relative to
`security/mullvad-rotator/src/opnsense`.

| Integration point | Implementation |
| --- | --- |
| Vendor and module | `OPNsense/MullvadRotator`, with its own `//OPNsense/MullvadRotator` model mount |
| Settings | `mvc/app/models/OPNsense/MullvadRotator/Rotator.php`, `Rotator.xml` and `Migrations/` |
| Page and forms | `IndexController.php` loads `forms/profile.xml`. The Volt view renders the standard base form. |
| API | Dedicated settings, service and status controllers under `mvc/app/controllers/OPNsense/MullvadRotator/Api/` use the framework backend and require POST for changes. |
| Menu and access | `Menu/Menu.xml` and `ACL/ACL.xml` in the model directory separate page and status access, settings and operational actions. |
| Service actions | `service/conf/actions.d/actions_mullvadrotator.conf` exposes fixed commands. The backend lives in `scripts/MullvadRotator/`. |
| Packaging | The plugin-level Makefile includes `../../Mk/plugins.mk`. The framework maps `src/` into `/usr/local/` and generates the package scripts and file list. |

Two design choices deserve specific review. The settings API distinguishes
drafts from active policies and checks revisions. It uses dedicated actions
instead of exposing a generic model setter. The example's separate daemon
configuration template has no equivalent here. Core already owns WireGuard
configuration generation. PHP adapters use OPNsense model APIs for settings
and peer updates, and the worker has no reason to parse `config.xml`.
Have upstream reviewers inspect the client traffic block, state handling and filter hook at boot and on reload. Exercise interrupted upgrades with active and paused profiles on both supported core revisions.
Review the policy encoding, model constraints and migration strategy before
settling on an upstream schema.

## Proposed review sequence

The [contribution rules](https://github.com/opnsense/plugins/blob/master/CONTRIBUTING.md)
ask for an issue and time to discuss scope before work is submitted.
Search current issues and PRs again before posting. Related historical
discussions include [routing changes](https://github.com/opnsense/plugins/issues/3046)
and [multiple tunnels](https://github.com/opnsense/plugins/issues/3280).
Ask whether a provider-specific plugin belongs in the collection and
whether a reusable component would serve more users.

1. Propose a small read-only catalog and diagnostics page for the existing
   WireGuard service. Include model, ACL, configd action, package metadata,
   a synthetic relay fixture and validation tests. Keep writes and scheduling
   out of this first review.
2. If maintainers agree, propose explicit profile binding and manual changes
   separately. Document the minimal fields changed, conflict handling,
   rollback, backup restoration and privilege boundaries. Include appliance
   tests for two simultaneous tunnels, single-hop and multihop field
   mappings, mode changes, legacy profiles and configuration drift.
3. Review rotation, due-time checks, watchdog, interrupted transactions
   and package removal in a later change. Keep route diagnostics and other
   optional features separable. Each proposed change should build and be
   usable independently.

Before submitting, choose a human maintainer who accepts ongoing support
and add a real `PLUGIN_MAINTAINER` contact. The current development
Makefile inherits `N/A`. Verify BSD 2-Clause licensing and attribution,
PSR-12, gettext coverage including dynamic UI strings, test fixtures,
package contents and the matching framework's lint and style checks.
Record native VM results and identify any unverified paths. The plugin
ships source only. A future service binary must be available in FreeBSD
ports and distributed through package dependencies. Do not bundle binaries.

Use the current [pull request template](https://github.com/opnsense/plugins/blob/master/.github/pull_request_template.md)
and link the accepted scope discussion. A human contributor must review the
changes, complete the acknowledgements and describe the actual extent of AI
assistance. For this prototype, OpenAI Codex (GPT-6) generated implementation
code, tests, packaging and documentation. Update that description to match
the submitted subset.

## Draft issue for maintainer discussion

**Subject** — security/mullvad-rotator — read-only Mullvad relay diagnostics for WireGuard

Administrators using an existing WireGuard tunnel with Mullvad currently
need to compare the provider's relay list with a peer's public key and
endpoint manually. A stale record or a mismatched endpoint can make a
tunnel unusable.

Would a small plugin under VPN be appropriate for this use case? The
proposed first change would fetch the public relay catalog, validate entries,
show freshness and compare them with a selected local peer. It would use
the existing WireGuard service, a restricted MVC/API page and configd.
It would require no Mullvad account credentials or additional daemon.
It would leave WireGuard, firewall, NAT and routing settings untouched.

A larger prototype also explores manual and scheduled rotation of
single-hop and multihop peers with health checks. Those features need separate review and
would stay outside the initial proposal. Would maintainers prefer a
provider-neutral interface, another category or an independently maintained
plugin? What size and test coverage would make an initial review practical?

OpenAI Codex (GPT-6) assisted with the prototype's code, tests, packaging
and documentation. A human maintainer and support contact still need to be
confirmed before submission.

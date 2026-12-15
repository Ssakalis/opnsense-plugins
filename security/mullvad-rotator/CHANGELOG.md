# Changelog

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

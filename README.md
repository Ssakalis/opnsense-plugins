# OPNsense Community Plugins

[Deutsch](#deutsch) · [English](#english) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [BSD-2-Clause](LICENSE)

## Deutsch

Diese Sammlung enthält unabhängige Plugins für OPNsense. Jedes Plugin hat ein eigenes Verzeichnis unter seiner Kategorie, eine eigene Versionsnummer, Tests und eine Anleitung zum Paketbau.

| Plugin | Funktion | Ziel und Stand |
| --- | --- | --- |
| [os-mullvad-rotator](security/mullvad-rotator/README.md) | Serverwechsel für bestehende Mullvad-WireGuard-Tunnel, Zeitplan, Watchdog und ein Assistent für selektives Routing | OPNsense CE 26.7 · [0.4.0](security/mullvad-rotator/CHANGELOG.md) · **Laborversion** |

### Neu in 0.4.0

- Neue Tunnel lassen sich im Rotator anlegen. Instanz und Peer erscheinen deaktiviert unter **VPN → WireGuard**.
- Der [Kill Switch](security/mullvad-rotator/docs/Routing.md) sperrt auf Wunsch den direkten WAN-Zugang einer festen IPv4-Adresse und optional einer festen IPv6-Adresse. Er bleibt auch bei pausierter Rotation aktiv.
- Die [Profileinrichtung](security/mullvad-rotator/docs/GUI.md) erkennt geeignete Tunnel und übernimmt auf Wunsch deren Modus und Länder in den Entwurf. Neue Entwürfe in der Weboberfläche starten ohne Zeitplan. Bestehende Profile bleiben unverändert.
- Mehrfachauswahlen lassen sich wieder scrollen. Lange Serverlisten sind durchsuchbar. Erweiterte Serverfilter lassen sich aufklappen.

Die [Paketkanäle](distribution/README.md) und die [Dokumentationsseite](ci/README.md) lassen sich getrennt betreiben. Der Quellstand enthält keine produktiven Signierschlüssel oder aktivierten Veröffentlichungen.

### Mullvad Rotator ausprobieren

Für eine isolierte **OPNsense CE 26.7 auf amd64** kannst du das unsignierte Laborpaket direkt bei [GitHub Actions](https://github.com/Ssakalis/opnsense-plugins/actions/workflows/manual-package.yml) herunterladen. Melde dich auf GitHub an, öffne einen erfolgreichen Lauf und klicke auf die `.pkg`-Datei. Der Download bleibt sieben Tage verfügbar. [Prüfsumme und manuelle Installation](ci/README.md#manual-download) benötigen keine zusätzliche Paketquelle.

Neue Profile verwenden einen Server. Für getrennte Entry- und Exit-Server im Menü **VPN → Mullvad Rotator → Profile** die Option **Multihop** einschalten. Profile aus 0.1.0 behalten Multihop. Eine Änderung wird erst nach Vorschau und erfolgreicher Aktivierung wirksam.

Die Auswahl eines Quellalias routet keine Geräte. Richte Freigaben, NAT, DNS und Gateways in OPNsense ein. Erst wenn du den Kill Switch gesondert bestätigst, lädt OPNsense die Filterregeln neu. Vor dem Einsatz sind die native Installation und der Ausfalltest mit echten Clients noch im isolierten Labor zu prüfen.

[Einrichtung](security/mullvad-rotator/docs/GUI.md) · [Routing und Kill Switch](security/mullvad-rotator/docs/Routing.md) · [Testbericht](security/mullvad-rotator/docs/Tests.md) · [Laborplan](security/mullvad-rotator/docs/Lab.md)

## English

This collection hosts independent community plugins for OPNsense. Each category contains self-contained plugin directories with versioned source, build instructions and tests.

| Plugin | Purpose | Target and status |
| --- | --- | --- |
| [os-mullvad-rotator](security/mullvad-rotator/README.en.md) | Rotate an existing Mullvad WireGuard peer, schedule checks and review selective routing | OPNsense CE 26.7 · [0.4.0](security/mullvad-rotator/CHANGELOG.md) · **Lab build** |

New profiles use a single server. Enable **VPN → Mullvad Rotator → Profiles → Multihop** for separate entry and exit servers. Existing 0.1.0 profiles retain multihop. Preview and verify each mode change before enabling automation. Configure policy routing in OPNsense. Version 0.4.0 can prefill a new draft from a detected tunnel. New GUI drafts start with scheduling off. Existing settings stay unchanged. Server filters now support scrolling and search.

The optional [kill switch](security/mullvad-rotator/docs/Routing.md) blocks direct WAN access for one fixed IPv4 address and an optional fixed IPv6 address on one LAN. Confirming a change reloads the firewall filter. The blocks remain independent of rotation. Native installation and real client failure tests are pending.

### Optional features and distribution

The [widget](security/mullvad-rotator/docs/Widget.md) reports observed samples, with separate evidence for client failure tests. [Notifications](security/mullvad-rotator/docs/Notifications.md) are disabled by default. [Mullvad helpers](security/mullvad-rotator/docs/Mullvad.md) work locally. The [signed package repositories](distribution/README.md), [workflow setup](ci/README.md) and [CE compatibility checks](ci/Compatibility.md) are available for private lab use. Build the documentation offline with `python3 site/build.py site-build`. Publication requires operator setup.

### Get the source and run offline checks

For an isolated **OPNsense CE 26.7 amd64** lab, sign in to [GitHub Actions](https://github.com/Ssakalis/opnsense-plugins/actions/workflows/manual-package.yml) and open a successful run. Its unsigned `.pkg` download expires after seven days. [Verify and install the package](ci/README.md#manual-download) without adding a package repository.

If you have the source archive, extract it, open `security/mullvad-rotator` and run `sh tools/check.sh`. A clone follows the public default branch, which may have an earlier version. Check `PLUGIN_VERSION` in the Makefile before building.

```sh
git clone https://github.com/Ssakalis/opnsense-plugins.git
cd opnsense-plugins/security/mullvad-rotator
sh tools/check.sh
```

The check script reports skipped optional checks. See the [test environment](security/mullvad-rotator/docs/Tests.md) for the full suite. Follow the [build guide](security/mullvad-rotator/docs/Build.md) on an isolated OPNsense builder to create a package. This repository distributes source code.

## License and affiliation

The collection uses the [BSD 2-Clause License](LICENSE). Keep the [plugin copyright notice](security/mullvad-rotator/LICENSE) with copies of Mullvad Rotator. OPNsense and Mullvad are names of their respective owners. This independent project has no official affiliation with either project.

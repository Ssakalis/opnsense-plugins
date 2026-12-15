# OPNsense Community Plugins

[Deutsch](#deutsch) · [English](#english) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [BSD-2-Clause](LICENSE)

## Deutsch

Diese Sammlung enthält unabhängige Plugins für OPNsense. Jedes Plugin hat ein eigenes Verzeichnis unter seiner Kategorie, eine eigene Versionsnummer, Tests und eine Anleitung zum Paketbau.

| Plugin | Funktion | Ziel und Stand |
| --- | --- | --- |
| [os-mullvad-rotator](security/mullvad-rotator/README.md) | Serverwechsel für bestehende Mullvad-WireGuard-Tunnel, Zeitplan, Watchdog und ein Assistent für selektives Routing | OPNsense CE 26.7 · [0.2.0](security/mullvad-rotator/CHANGELOG.md) · **Laborversion** |

### Mullvad Rotator ausprobieren

Neue Profile verwenden einen Server. Für getrennte Entry- und Exit-Server im Menü **VPN → Mullvad Rotator → Profile** die Option **Multihop** einschalten. Profile aus 0.1.0 behalten Multihop. Eine Änderung wird erst nach Vorschau und erfolgreicher Aktivierung wirksam.

Die Auswahl eines Quellalias routet keine Geräte. Firewall-Regeln, NAT, DNS und Gateways werden in OPNsense eingerichtet. Vor dem Einsatz sind die native Installation und der Ausfalltest mit echten Clients noch im isolierten Labor zu prüfen.

[Einrichtung](security/mullvad-rotator/docs/GUI.md) · [Routing und Kill Switch](security/mullvad-rotator/docs/Routing.md) · [Testbericht](security/mullvad-rotator/docs/Tests.md) · [Laborplan](security/mullvad-rotator/docs/Lab.md)

## English

This collection hosts independent community plugins for OPNsense. Each category contains self-contained plugin directories with versioned source, build instructions and tests.

| Plugin | Purpose | Target and status |
| --- | --- | --- |
| [os-mullvad-rotator](security/mullvad-rotator/README.en.md) | Rotate an existing Mullvad WireGuard peer, schedule checks and review selective routing | OPNsense CE 26.7 · [0.2.0](security/mullvad-rotator/CHANGELOG.md) · **Lab build** |

New profiles use a single server. Enable **VPN → Mullvad Rotator → Profiles → Multihop** for separate entry and exit servers. Existing 0.1.0 profiles retain multihop. Preview and verify each mode change before enabling automation. Configure routing and leak protection separately in OPNsense. Native installation and real client failure tests are pending.

### Get the source and run offline checks

```sh
git clone https://github.com/Ssakalis/opnsense-plugins.git
cd opnsense-plugins/security/mullvad-rotator
sh tools/check.sh
```

The check script reports skipped optional checks. See the [test environment](security/mullvad-rotator/docs/Tests.md) for the full suite. Follow the [build guide](security/mullvad-rotator/docs/Build.md) on an isolated OPNsense builder to create a package. This repository distributes source code.

## License and affiliation

The collection uses the [BSD 2-Clause License](LICENSE). Keep the [plugin copyright notice](security/mullvad-rotator/LICENSE) with copies of Mullvad Rotator. OPNsense and Mullvad are names of their respective owners. This independent project has no official affiliation with either project.

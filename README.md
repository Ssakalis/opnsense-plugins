# OPNsense Community Plugins

[Deutsch](#deutsch) · [English](#english) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [BSD-2-Clause](LICENSE)

## Deutsch

Diese Sammlung enthält unabhängige Plugins für OPNsense. Jedes Plugin hat ein eigenes Verzeichnis unter seiner Kategorie, eine eigene Versionsnummer, Tests und eine Anleitung zum Paketbau.

| Plugin | Funktion | Ziel und Stand |
| --- | --- | --- |
| [os-mullvad-rotator](security/mullvad-rotator/README.md) | Serverwechsel für bestehende Mullvad-WireGuard-Tunnel, Zeitplan, Watchdog und ein Assistent für selektives Routing | OPNsense CE 26.7 · [0.5.0](security/mullvad-rotator/CHANGELOG.md) · **Laborversion** |

### Neu in 0.5.0

Für Single-Hop und Multihop gibt es unter **Profile** die experimentelle [Quantenresistenz](security/mullvad-rotator/docs/GUI.md#quantenresistenz-im-labor). Sie bleibt standardmäßig aus und erfordert ein separates FreeBSD-Hilfsprogramm sowie den vollständigen IPv4-Kill Switch. Die Einrichtung zunächst an einem eigenen Testtunnel durchführen.

Mit einer passenden signierten Paketquelle lässt sich das [Hilfsprogramm direkt im Profil installieren](security/mullvad-rotator/docs/GUI.md#hilfsprogramm-installieren). Eine öffentliche Paketquelle ist noch nicht verfügbar. Im Labor ist die manuelle Installation möglich.

### Seit 0.4.5

Für Entry und Exit lässt sich jetzt [eine gemeinsame Länderauswahl](security/mullvad-rotator/docs/GUI.md#von-europa-auf-weltweite-server-umstellen) treffen. **Speichern und prüfen** startet die Routingprüfung und zeigt die Vorschau. Die neuen Filter gelten erst nach erfolgreicher Übernahme.

### Seit 0.4.4

Das [Dashboard-Widget](security/mullvad-rotator/docs/Widget.md) passt seine Höhe automatisch an den Inhalt an und zeigt gerundete Messwerte. Die Breite lässt sich im Dashboard ändern.

### Seit 0.4.3

Beim [Tunnelimport](security/mullvad-rotator/docs/GUI.md) leitet der Browser den öffentlichen Schlüssel der WireGuard-Instanz lokal ab. Dafür braucht er HTTPS und Web Crypto mit X25519.

### Seit 0.4.2

Der [Schnellstart](security/mullvad-rotator/docs/Schnellstart.md) führt vom WireGuard-Import bis zum Ausfalltest und zur täglichen Europa-Rotation. Beim Import lässt sich das Keepalive-Intervall übernehmen.

### Seit 0.4.1

Für reine IPv4-Geräte gibt es jetzt die [IPv6-Richtlinie **Nur IPv4**](security/mullvad-rotator/docs/GUI.md). In diesem Modus prüft der Rotator nur IPv4. IPv6-Verkehr kann das VPN umgehen. Die Voreinstellung **Externes IPv6 sperren** bleibt erhalten.

### Funktionen seit 0.4.0

- Neue Tunnel lassen sich im Rotator anlegen. Instanz und Peer erscheinen deaktiviert unter **VPN → WireGuard**.
- Der [Kill Switch](security/mullvad-rotator/docs/Routing.md) sperrt auf Wunsch den direkten WAN-Zugang einer festen IPv4-Adresse und optional einer festen IPv6-Adresse. Er bleibt auch bei pausierter Rotation aktiv.
- Die [Profileinrichtung](security/mullvad-rotator/docs/GUI.md) erkennt geeignete Tunnel und übernimmt auf Wunsch deren Modus und Länder in den Entwurf. Neue Entwürfe in der Weboberfläche starten ohne Zeitplan. Bestehende Profile bleiben unverändert.
- Mehrfachauswahlen lassen sich wieder scrollen. Lange Serverlisten sind durchsuchbar. Erweiterte Serverfilter lassen sich aufklappen.

Die [Paketkanäle](distribution/README.md) und die [Dokumentationsseite](ci/README.md) lassen sich getrennt betreiben. Für GitHub sind [signierte Downloads](ci/README.md#signed-downloads-on-github-releases) und [Paketquellen auf Pages](ci/README.md#signed-package-channels-on-github-pages) vorbereitet. Der Quellstand enthält keine produktiven Signierschlüssel oder aktivierten Veröffentlichungen.

### Mullvad Rotator ausprobieren

Für eine isolierte **OPNsense CE 26.7 auf amd64** kannst du das unsignierte Laborpaket direkt bei [GitHub Actions](https://github.com/Ssakalis/opnsense-plugins/actions/workflows/manual-package.yml) herunterladen. Melde dich auf GitHub an, öffne einen erfolgreichen Lauf und klicke auf die `.pkg`-Datei. Der Download bleibt sieben Tage verfügbar. [Prüfsumme und manuelle Installation](ci/README.md#manual-download) benötigen keine zusätzliche Paketquelle.

Neue Profile verwenden einen Server. Für getrennte Entry- und Exit-Server im Menü **VPN → Mullvad Rotator → Profile** die Option **Multihop** einschalten. Profile aus 0.1.0 behalten Multihop. Eine Änderung wird erst nach Vorschau und erfolgreicher Aktivierung wirksam.

Die Auswahl eines Quellalias routet keine Geräte. Richte Freigaben, NAT, DNS und Gateways in OPNsense ein. Für einen einzelnen IPv4-Client kann der Rotator eine vorhandene LAN-Freigabe anpassen, eine Sperre direkt darunter ergänzen und die Routerprobe absichern. Erst wenn du den Kill Switch gesondert bestätigst, lädt OPNsense die Filterregeln neu. Die LAN-Regeln bleiben nach dem Ausschalten bestehen. Vor dem Einsatz sind die native Installation und der Ausfalltest mit echten Clients noch im isolierten Labor zu prüfen.

[Einrichtung](security/mullvad-rotator/docs/GUI.md) · [Routing und Kill Switch](security/mullvad-rotator/docs/Routing.md) · [Testbericht](security/mullvad-rotator/docs/Tests.md) · [Laborplan](security/mullvad-rotator/docs/Lab.md)

## English

This collection hosts independent community plugins for OPNsense. Each category contains self-contained plugin directories with versioned source, build instructions and tests.

| Plugin | Purpose | Target and status |
| --- | --- | --- |
| [os-mullvad-rotator](security/mullvad-rotator/README.en.md) | Rotate an existing Mullvad WireGuard peer, schedule checks and review selective routing | OPNsense CE 26.7 · [0.5.0](security/mullvad-rotator/CHANGELOG.md) · **Lab build** |

New profiles use a single server. Enable **VPN → Mullvad Rotator → Profiles → Multihop** for separate entry and exit servers. Existing 0.1.0 profiles retain multihop. Preview and verify each mode change before enabling automation. Configure policy routing in OPNsense. The plugin can prefill a new draft from a detected tunnel. New GUI drafts start with scheduling off. Existing settings stay unchanged. Server filters now support scrolling and search.

For clients that only use IPv4, choose **IPv4 only** under **Profiles → IPv6 policy**. This mode leaves IPv6 outside the VPN and the checks. The default remains **Block external IPv6**.

The optional [kill switch](security/mullvad-rotator/docs/Routing.md) blocks direct WAN access for one fixed IPv4 address and an optional fixed IPv6 address on one LAN. For a single IPv4 client it can also update an existing LAN pass, add an adjacent block and protect the router probe path. Confirming a change reloads the firewall filter. The LAN rules remain after disabling the switch. Native installation and real client failure tests are pending.

### Optional features and distribution

Version 0.5.0 adds experimental [quantum resistance](security/mullvad-rotator/README.en.md#experimental-quantum-resistance) for single-hop and multihop. It defaults to off and requires a separate FreeBSD helper and full IPv4 kill switch protection. Use a dedicated test tunnel.

With a matching signed package repository, choose **Install helper** under **Profiles**. No public feed has been published yet. [Manual installation](security/mullvad-rotator/docs/Build.md#optional-freebsd-helper) is also supported for lab use.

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

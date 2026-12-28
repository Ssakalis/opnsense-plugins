# OPNsense Community Plugins

[Deutsch](#deutsch) · [English](#english) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [BSD-2-Clause](LICENSE)

## Deutsch

Diese Sammlung enthält unabhängige Plugins für OPNsense. Jedes Plugin hat ein eigenes Verzeichnis unter seiner Kategorie, eine eigene Versionsnummer, Tests und eine Anleitung zum Paketbau.

| Plugin | Funktion | Ziel und Quellstand |
| --- | --- | --- |
| [os-mullvad-rotator](security/mullvad-rotator/README.md) | Serverwechsel für bestehende Mullvad-WireGuard-Tunnel, Zeitplan, Watchdog und ein Assistent für selektives Routing | OPNsense CE 26.7 amd64 · [0.6.18](security/mullvad-rotator/CHANGELOG.md) |

[Über den signierten Stable-Kanal installieren](security/mullvad-rotator/README.md#installation-aus-dem-stable-kanal) · [GitHub Releases](https://github.com/Ssakalis/opnsense-plugins/releases) · [Schnellstart für ein Gerät](security/mullvad-rotator/docs/Schnellstart.md)

Vor der ersten Installation den Fingerabdruck des öffentlichen Schlüssels über einen unabhängigen, vertrauenswürdigen Kontakt bestätigen. Der [Live-Test mit 0.6.0](security/mullvad-rotator/docs/Tests.md) dokumentiert Single-Hop und Multihop mit ML-KEM-1024 und HQC-256 und den IPv4-Ausfalltest für einen Client.

### Version 0.6.18

Lädt OPNsense beim Start die Firewallregeln zu früh, kann der Rotator den letzten bestätigten PQ-Tunnel nach erneuter Schutzprüfung wiederherstellen. Nach dem Update von Plugin und PQ-Helfer das Profil fortsetzen und vor dem Neustart die erste erfolgreiche [Schutzprüfung](security/mullvad-rotator/docs/Health.md) abwarten.

### Seit 0.6.17

Übermittelt ein API-Client dieselben ISO-Wochentage in anderer Reihenfolge, bleibt der Wochenplan erhalten. Ein noch offener Serverwechsel kann am selben Tag stattfinden. Auch die Wartezeit bis zum nächsten Versuch bleibt bestehen. Die [Laborabnahme](security/mullvad-rotator/docs/Lab.md#abnahme-0617) beginnt mit einer Neuinstallation.

### Seit 0.6.16

Bei der ersten Übernahme eines unveränderten Tunnels gilt der nächste künftige Rotationstermin. Nach einem bestätigten Ersatz verschwindet die zugehörige Warnung auch dann, wenn der Dienst den Fehler beim Übernehmen eines Entwurfs bemerkt hat. Nach einer Änderung des Watchdog-Intervalls zeigt die Übersicht sofort den neu berechneten Prüftermin. Die [Laborabnahme](security/mullvad-rotator/docs/Lab.md#abnahme-0616) beginnt mit einer Neuinstallation.

Seit 0.6.13 blockiert ein Fehler am lokalen Alarmvermerk die nächste Watchdog-Prüfung nicht mehr. Die Statusglocke berücksichtigt auch eine Zwischenprüfung vor dem Serverwechsel, eine zurückgestellte Uhr und übernommene Warnungen. Der [Testbericht](security/mullvad-rotator/docs/Tests.md) trennt die Offline-Prüfungen von der offenen Laborabnahme.

Seit 0.6.12 prüft der Watchdog den Tunnel auch dann, wenn der Dienst den Zustellversuch für einen Kataloghinweis oder eine Tageszusammenfassung nicht speichern kann. Gelingt ein erneut bestätigter Serverwechsel, verschwindet die Warnung des abgebrochenen Versuchs. Offene Probleme bleiben sichtbar.

Seit 0.6.11 gleicht der Dienst die Statusglocke nach einem Speicherfehler auch dann ab, wenn du Meldungen abgewählt hast, sich die Ursache mehrfach geändert hat oder ein Wiederherstellungsvorgang dazwischenkam. Der Abgleich wiederholt weder den externen Versand noch abgeschlossene Tunnelaktionen. Vor der Rückkehr zum offenen Vorgang prüft der Dienst die Clientsperre erneut. Nach Regel- und Paketprüfungen zeigt die Oberfläche nur noch gültige aktive Messungen.

Bei einer unterbrochenen Rücknahme können der gespeicherte und der laufende Peer voneinander abweichen. Die [Betriebsanleitung](security/mullvad-rotator/docs/Operations.md) erklärt, wie sich die temporäre Clientsperre und der weitere Rückweg prüfen lassen. Ohne bestätigte Sperre die betroffenen Geräte unabhängig isolieren. Der Watchdog kann auch bei einem Schreibfehler am Katalogstatus weiterlaufen. Relative HTTP-Wartezeiten gelten ab Antwortempfang. Nach dem Neustart werden lokale Warnungen getrennt wiederhergestellt. Ein Katalogwechsel entfernt veraltete WAN-Messwerte aus der aktiven Ansicht.

### Seit 0.6.7

Eine umbenannte Regel und ein geänderter WAN-Lease heben einen offenen Clientbefund nicht auf. Bei einer unsicheren Zuordnung nach dem Update ist ein gezielter neuer Test erforderlich. Wiederhole die angezeigte Prüfung am betroffenen Gerät. Bei einer unterbrochenen Wiederherstellung den [Sperrstatus und die nächsten Schritte](security/mullvad-rotator/docs/Operations.md) prüfen. Nach einem gemeinsamen Update mit dem optionalen PQ-Helfer bei ausstehender Prüfung vor der Wiederaufnahme **VPN → Mullvad Rotator → Profile → Quantenresistenz → Paket erneut prüfen** wählen.

### Seit 0.6.5

Der Rotator prüft nach unterbrochenen Filteränderungen den tatsächlichen Schutz. Bei unbestätigtem Schutz bleiben Änderungen gesperrt. Die Tagesrotation wartet auf laufende Katalogabrufe, und bei entfernten Relays ist eine geprüfte Neuzuordnung möglich. Die [Änderungsliste](security/mullvad-rotator/CHANGELOG.md) beschreibt den Quellstand. Für die Installation gilt die separat freigegebene Version im signierten Paketkanal.

### Seit 0.6.4

Bei nachweislich unverändertem Schutz und aktivem Kill Switch gilt die bisherige [manuelle Konfigurationsprüfung](security/mullvad-rotator/docs/Routing.md#6-prüfung-und-freigabe) auch für den nächsten Serverwechsel und den Watchdog. Vor jedem Eingriff prüft der Rotator die geladenen Regeln erneut. Bei einer Sperre steht der Grund direkt an den Schaltflächen.

### Seit 0.6.3

Mit **Jetzt rotieren** oder einer manuellen Serverwahl kannst du auch [einen ausgefallenen Tunnel reparieren](security/mullvad-rotator/docs/GUI.md#ausgefallenen-tunnel-reparieren). Der Rotator prüft den Ausfall zweimal und lässt den Kill Switch eingeschaltet. Der optionale Watchdog versucht zuerst, die bisherige Verbindung wiederherzustellen. Die Oberfläche zeigt den Profilstatus und den Tunnelzustand getrennt. Bei veralteten Nachweisen zeigt die Regelprüfung, für welche IP-Familie du die Konfiguration erneut prüfen musst.

### Seit 0.6.2

Den [Zeitplan ohne Serverwechsel ändern](security/mullvad-rotator/docs/GUI.md#zeitplan-ohne-serverwechsel-ändern). Unter **Rotation** den Haken bei **Rotationen planen** entfernen und **Einstellungen speichern** wählen. Auch Änderungen am Watchdog und an der bevorzugten Latenz lassen die aktuelle Verbindung bestehen.

### Seit 0.6.1

Für [Multihop mit Quantenresistenz](security/mullvad-rotator/docs/GUI.md#profil-umstellen) passt der Rotator die Tunnel-MTU automatisch auf **1280 Byte** an. Beim Wechsel zu Single-Hop oder beim Ausschalten der Quantenresistenz stellt er den ursprünglichen Wert wieder her.

### Seit 0.6.0

Der Schalter **Quantenresistenz** aktiviert jetzt ML-KEM-1024 und HQC-256 gemeinsam. Bei Multihop gilt das für beide Server. Unter **Übersicht** lässt sich das Verfahren für die laufende Sitzung prüfen. Wer die Funktion bereits nutzt, muss beim [Update von 0.5.x](security/mullvad-rotator/docs/Operations.md#quantenresistenz-ab-050) auch den Helfer aktualisieren und die Sitzung neu aushandeln.

### Seit 0.5.1

Der Rotator prüft den Mullvad-Ausstieg mit kleineren TCP-Segmenten, damit die HTTPS-Prüfung auch bei einer Tunnel-MTU von 1280 funktioniert.

### Seit 0.5.0

Für Single-Hop und Multihop gibt es unter **Profile** die experimentelle [Quantenresistenz](security/mullvad-rotator/docs/GUI.md#quantenresistenz-im-labor). Sie bleibt standardmäßig aus und erfordert ein separates FreeBSD-Hilfsprogramm sowie den vollständigen IPv4-Kill Switch. Die Einrichtung zunächst an einem eigenen Testtunnel durchführen.

Mit einer passenden signierten Paketquelle lässt sich das [Hilfsprogramm direkt im Profil installieren](security/mullvad-rotator/docs/GUI.md#hilfsprogramm-installieren). Quantenresistenz nur im isolierten Labor testen. [Was macht das Hilfsprogramm?](security/mullvad-rotator/docs/Helper.md) · [Aktueller Quellcode](https://github.com/Ssakalis/opnsense-plugins/tree/main/security/mullvad-rotator/pq)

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

Die Veröffentlichung [signierter Downloads](ci/README.md#signed-downloads-on-github-releases) und der [Paketkanäle auf Pages](ci/README.md#signed-package-channels-on-github-pages) erfolgt in getrennten Schritten über GitHub Actions.

### Mullvad Rotator ausprobieren

Für die Installation [SsakalisPlugins einrichten](security/mullvad-rotator/README.md#installation-aus-dem-stable-kanal) und unter **System → Firmware → Plugins** nach `os-mullvad-rotator` suchen. Für die normale Rotation genügt dieses Paket. Das [unsignierte Testpaket](ci/README.md#manual-download) ist nur für isolierte Laborversuche gedacht.

Neue Profile verwenden einen Server. Für getrennte Entry- und Exit-Server im Menü **VPN → Mullvad Rotator → Profile** die Option **Multihop** einschalten. Profile aus 0.1.0 behalten Multihop. Eine Änderung wird erst nach Vorschau und erfolgreicher Aktivierung wirksam.

Die Auswahl eines Quellalias routet keine Geräte. Richte Freigaben, NAT, DNS und Gateways in OPNsense ein. Für einen einzelnen IPv4-Client kann der Rotator eine vorhandene LAN-Freigabe anpassen, eine Sperre direkt darunter ergänzen und die Routerprobe absichern. Erst wenn du den Kill Switch gesondert bestätigst, lädt OPNsense die Filterregeln neu. Die LAN-Regeln bleiben nach dem Ausschalten bestehen. Beim Live-Test mit 0.6.0 scheiterten neue Verbindungen eines IPv4-Clients zum Prüfziel auf TCP-Port 80 und 443, solange die WireGuard-Schnittstelle ausgeschaltet war. Prüfe den Schutz für deine eigenen Geräte und Ausfallszenarien im Labor.

[Einrichtung](security/mullvad-rotator/docs/GUI.md) · [Routing und Kill Switch](security/mullvad-rotator/docs/Routing.md) · [Testbericht](security/mullvad-rotator/docs/Tests.md) · [Laborplan](security/mullvad-rotator/docs/Lab.md)

## English

This collection hosts independent community plugins for OPNsense. Each category contains self-contained plugin directories with versioned source, build instructions and tests.

| Plugin | Purpose | Target and source version |
| --- | --- | --- |
| [os-mullvad-rotator](security/mullvad-rotator/README.en.md) | Rotate an existing Mullvad WireGuard peer, schedule checks and review selective routing | OPNsense CE 26.7 amd64 · [0.6.18](security/mullvad-rotator/CHANGELOG.md) |

[Install from the signed stable channel](distribution/README.md#stable-channel-installation) · [GitHub Releases](https://github.com/Ssakalis/opnsense-plugins/releases)

Confirm the public key fingerprint through an independent trusted contact before registering the feed. Under **System → Firmware → Plugins** install only `os-mullvad-rotator` for standard rotation.

New profiles use a single server. Enable **VPN → Mullvad Rotator → Profiles → Multihop** for separate entry and exit servers. Existing 0.1.0 profiles retain multihop. Preview and verify each mode change before enabling automation. Configure policy routing in OPNsense. The plugin can prefill a new draft from a detected tunnel. New GUI drafts start with scheduling off. Existing settings stay unchanged. Server filters now support scrolling and search.

For clients that only use IPv4, choose **IPv4 only** under **Profiles → IPv6 policy**. This mode leaves IPv6 outside the VPN and the checks. The default remains **Block external IPv6**.

The optional [kill switch](security/mullvad-rotator/docs/Routing.md) blocks direct WAN access for one fixed IPv4 address and an optional fixed IPv6 address on one LAN. For a single IPv4 client it can also update an existing LAN pass, add an adjacent block and protect the router probe path. Confirming a change reloads the firewall filter. The LAN rules remain after disabling the switch. In the [0.6.0 live test](security/mullvad-rotator/docs/Tests.md), one IPv4 client could not open new connections to the test target on TCP ports 80 and 443 while the WireGuard interface was down. Test your own clients and failure scenarios in a lab.

### Optional features and distribution

The experimental [Quantum resistance](security/mullvad-rotator/README.en.md#experimental-quantum-resistance) switch enables ML-KEM-1024 and HQC-256 together on each hop. It defaults to off and requires a matching FreeBSD helper and full IPv4 kill switch protection. Use a dedicated test tunnel. If you used this feature in 0.5.x, upgrade both packages together and negotiate a new session.

**Version 0.6.18.** If OPNsense loads the firewall rules too early at boot, the Rotator can restore the last confirmed PQ tunnel after checking protection again. Upgrade both packages, resume the profile and wait for the first successful [protection check](security/mullvad-rotator/docs/Health.md) before rebooting.

**Since 0.6.17.** An API client can send the same ISO weekdays in any order. A rotation due today stays due and a pending retry keeps its deadline. The [lab procedure](security/mullvad-rotator/docs/Lab.md#abnahme-0617) starts with a clean installation.

**Since 0.6.16.** When you first adopt an unchanged tunnel, rotation starts at the next future slot. A confirmed relay replacement clears its warning even if the service detected the problem while applying a draft. Saving a new watchdog interval immediately updates the next check in the overview. The [lab procedure](security/mullvad-rotator/docs/Lab.md#abnahme-0616) starts with a clean installation.

**Since 0.6.13.** A failure in the local alarm cache no longer delays the next watchdog check. The status bell accounts for intervening checks before a relay change, clock corrections and warnings carried over from earlier versions. The [test report](security/mullvad-rotator/docs/Tests.md) lists offline checks and outstanding lab work.

**Since 0.6.12.** A due watchdog check can run even when the service cannot record an attempt to send a catalogue warning or daily summary. A successful, confirmed relay replacement clears the warning from the aborted attempt. Unresolved problems remain visible.

**Since 0.6.11.** When storage recovers, the service updates the status bell even after you opt out, the cause changes repeatedly or a recovery job intervenes. It avoids resending notifications and repeating completed tunnel operations. It rechecks the client hold before cancelling a prepared replacement. After an interrupted rollback the saved and running peers can differ. Follow the [recovery procedure](security/mullvad-rotator/docs/Operations.md) to check the temporary client block and verify the return path. Keep affected clients independently isolated if the block is unconfirmed. The watchdog can keep running when catalogue status cannot be saved. Relative retry delays start on response receipt. Local alerts recover independently after reboot. Changing the catalogue clears stale WAN results from the active view.

Source version 0.6.7 retains unresolved client failures across rule renames and WAN lease changes. Uncertain matches require a new targeted test. Repeat the indicated test on the affected device. Inspect blocked operations and client protection separately. After a paired update with the optional PQ helper, use **VPN → Mullvad Rotator → Profiles → Quantum resistance → Recheck package** if verification is pending before resuming.

Since 0.6.5 the Rotator checks protection after interrupted filter changes, coordinates catalogue updates with scheduled rotation and supports explicit replacement of a removed relay. Check the separately approved signed feed for package availability.

Since 0.6.4, manual rotation and the optional watchdog can reuse a previous configuration review when the Rotator verifies unchanged protection and an active kill switch. It checks the loaded rules before changing a peer and shows blocking conditions beside the rotation controls.

Since 0.6.3, **Rotate now** and manual server selection can [repair an unresponsive tunnel](security/mullvad-rotator/README.en.md#repair-an-unresponsive-tunnel). The Rotator checks the outage twice and keeps the kill switch enabled. The optional watchdog tries the existing connection first. The interface distinguishes an active profile from a verified connection and identifies the IP families that need review.

Since 0.6.2, you can [save the schedule without switching servers](security/mullvad-rotator/README.en.md#change-the-schedule-without-switching-servers). Under **Rotation**, clear **Schedule rotations** and choose **Save settings**. The watchdog operates independently.

Starting with 0.6.1, the Rotator automatically sets the tunnel MTU to **1280 bytes** for quantum-resistant multihop. Switching to a single hop or turning off quantum resistance restores the original value.

With a matching signed package repository, choose **Install helper** under **Profiles** only for an isolated lab test. [Helper permissions and connections](security/mullvad-rotator/docs/Helper.en.md) · [Current source code](https://github.com/Ssakalis/opnsense-plugins/tree/main/security/mullvad-rotator/pq). [Manual installation](security/mullvad-rotator/docs/Build.md#optional-freebsd-helper) is also supported in the lab.

The [widget](security/mullvad-rotator/docs/Widget.md) reports observed samples, with separate evidence for client failure tests. [Notifications](security/mullvad-rotator/docs/Notifications.md) are disabled by default. [Mullvad helpers](security/mullvad-rotator/docs/Mullvad.md) work locally. Maintainers can review the [signed package workflow](ci/README.md#signed-downloads-on-github-releases) and [CE compatibility checks](ci/Compatibility.md). Build the documentation offline with `python3 site/build.py site-build`.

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

# os-mullvad-rotator

[English](README.en.md) · [Installation](#installation-aus-dem-stable-kanal) · [Schnellstart für ein Gerät](docs/Schnellstart.md) · [Einrichtung](docs/GUI.md) · [Testbericht](docs/Tests.md) · [Paket bauen](docs/Build.md)

Unabhängiges Community-Plugin für OPNsense CE 26.7 amd64. Keine offizielle Zugehörigkeit zu OPNsense oder Mullvad. BSD-2-Clause. Diese Anleitung gilt für **Version 0.6.18**. Welche Version installierbar ist, zeigt der geprüfte Paketkanal. Der [Testbericht](docs/Tests.md) dokumentiert die Ergebnisse und Grenzen der Live-Prüfung.

Für die Rotation einen bestehenden Mullvad-Tunnel auswählen oder im Rotator [einen neuen Tunnel anlegen](docs/GUI.md). OPNsense speichert neue Instanzen und Peers zunächst deaktiviert unter **VPN → WireGuard**. Für den Betrieb sind eine eigene WireGuard-Instanz, ein aktiver exklusiver Peer und ein zugewiesenes Interface erforderlich. Ein neuer Entwurf bleibt inaktiv.

| Modus | Serverauswahl | Peer bei ausgeschalteter Quantenresistenz |
|---|---|---|
| **Single-Hop** · Standard für neue Profile | Ein Server nach den Entry-Filtern | IP und öffentlicher Schlüssel dieses Servers, UDP 51820 |
| **Multihop** · optional je Profil | Getrennte Server für Entry und Exit | IP des Entry, Multihop-Port und öffentlicher Schlüssel des Exit |

Der Multihop-Port kann den Exit erkennen lassen. Ein Profil wechselt bei einem Fehler nicht selbstständig den Modus. Beim Update von 0.1.0 bleiben bestehende Entwürfe und aktive Regeln ohne Modusangabe auf Multihop. Eine Änderung unter **Profile → Multihop** wird erst nach Vorschau und erfolgreicher Aktivierung wirksam.

**Das Speichern eines Entwurfs ändert keine Client-Routen.** Freigaben, NAT, Aliase, DNS, Gateways und Systemrouten bleiben in OPNsense. Die [Ersteinrichtung](docs/GUI.md) kann einen erkannten Tunnel samt Modus und Ländern übernehmen. Neue Entwürfe in der Weboberfläche starten ohne Zeitplan. Bestehende Profile behalten ihre Einstellungen.

**Profil aktiv, aber keine Verbindung?** Unter **Watchdog → Nur prüfen · ohne Reparatur** den Tunnel testen. Unter **Rotation → Aktive Regeln** auf **Jetzt rotieren** klicken oder einen zulässigen Server bzw. ein Paar auswählen und den Wechsel bestätigen. Die [Reparatur bei Ausfall](docs/GUI.md#ausgefallenen-tunnel-reparieren) ist in diese Aktionen integriert. Bei einem zulässigen Ziel versucht der optionale Watchdog zuerst die bestehende Verbindung erneut. Der Kill Switch muss bereits geladen sein und bleibt eingeschaltet. Fehlt ein Nachweis, zeigt die [Regelprüfung](docs/Routing.md#6-prüfung-und-freigabe) die betroffene IP-Familie und den Grund.

**Neu in 0.6.18.** Lädt OPNsense die Filterregeln, bevor WireGuard seine Adressen hat, kann der Rotator beim Start den letzten bestätigten PQ-Tunnel wiederherstellen. Dazu müssen die freigegebene Konfiguration unverändert und der Kill Switch aktiv sein. Nach dem gemeinsamen Paketupdate das Profil fortsetzen und vor einem Neustart die erste erfolgreiche [Schutzprüfung](docs/Health.md) abwarten.

**Seit 0.6.17.** Die Reihenfolge der ISO-Wochentage in der API spielt für den Wochenplan keine Rolle. `[6, 7]` und `[7, 6]` stehen beide für Samstag und Sonntag. Offene Termine, Wiederholungsfristen und die Zahl der Versuche bleiben beim Umsortieren erhalten. Ein bereits übersprungener Termin bleibt übersprungen.

**Seit 0.6.16.** Übernimmt der Rotator eine bestehende Verbindung erstmals ohne Peerwechsel, wartet er bis zum nächsten geplanten Termin. Bei einer Intervalländerung zählt die letzte Watchdog-Prüfung. Eine laufende Reparaturwartezeit bleibt erhalten.

Erkennt der Rotator beim Übernehmen eines Entwurfs einen entfernten oder geänderten aktiven Server, kann die Statusglocke die zugehörige Warnung nach bestätigter Neuzuweisung auch während einer Pause aufheben. [Neuinstallation und Betriebsprüfung](docs/Lab.md#abnahme-0616)

**Seit 0.6.13.** Ist der flüchtige Alarmvermerk beschädigt oder nicht beschreibbar, bleibt das Ergebnis von Watchdog, Tagesrotation und Wiederherstellung erhalten. Bei einem Prüfintervall von einer Minute kann der nächste Watchdog nach 60 Sekunden starten. Bei `alert_cache_failed` im Systemprotokoll den lokalen Speicher prüfen.

Die Statusglocke ordnet eine Zwischenwarnung dem abgelösten Server zu. Nach dem Entfernen eines Profils oder dem erneuten Einschalten der Meldungen gleicht der Dienst alte Warnungen ab. Das gilt auch nach einer Uhrkorrektur beim Filterabschluss und bei eindeutig zugeordneten Journalwarnungen aus früheren Versionen. [Testfälle und Upgradepfade](docs/Lab.md#abnahme-0613)

**Seit 0.6.12.** Kann der Dienst den Zustellversuch für einen Kataloghinweis oder eine Tageszusammenfassung nicht speichern, bleibt der fällige Watchdog einsatzbereit. Gelingt ein erneut bestätigter Serverwechsel, entfernt der Dienst die Warnung des abgebrochenen Versuchs oder zeigt die gewählte Entwarnung an. Nach mehreren bestätigten Filteränderungen zeigt die Statusglocke offene Watchdog-Warnungen wieder an. [Testfälle und Upgradepfade](docs/Lab.md#abnahme-0612)

Beim Leeren des Verlaufs prüft der Dienst, welche Meldungen zum bisherigen Verlauf gehören. Bleibt der Speicher unlesbar, die Ursache klären und die Dateien unverändert lassen. Eine aus 0.6.10 übernommene Warnung darf nur bei eindeutiger Zuordnung zum alten Vorgang verschwinden. Vor dem Update alle offenen Vorgänge abschließen. [Hinweise zu Meldungen und Speicherfehlern](docs/Notifications.md)

**Seit 0.6.11.** Wer lokale Meldungen abwählt oder ein Profil aus der Verwaltung entlässt, kann bei einem Speicherfehler noch eine alte Warnung sehen. Sobald der Speicher wieder verfügbar ist, holt der Dienst die Bereinigung nach. Auch nach mehreren Ursachenwechseln oder einem Wiederherstellungsvorgang bleiben offene Warnungen erhalten. Der Abgleich wiederholt weder den externen Versand noch abgeschlossene Tunnelaktionen.

**Seit 0.6.10.** Bleibt nach der Erholung des Tunnels eine Watchdog-Warnung wegen eines Schreibfehlers sichtbar, aktualisiert der Dienst die Statusglocke beim nächsten Abgleich. Neuere Warnungen bleiben erhalten. Externe Nachrichten werden dabei nicht erneut versendet.

**Seit 0.6.9.** Vor dem Abbruch eines vorbereiteten Ersatzes prüft der Dienst die Clientsperre erneut. Er bewahrt empfangene Wartefristen bei vorübergehenden Schreibfehlern und trennt lokale Hinweise vom externen Versand. Nach Regel- und Paketprüfungen verschwinden ungültige WAN-Werte aus der aktiven Ansicht.

**Seit 0.6.8.** Bei einer unterbrochenen Rücknahme können der gespeicherte und der laufende Peer voneinander abweichen. Die [Betriebsanleitung](docs/Operations.md) erklärt, wie sich die temporäre Clientsperre und der weitere Rückweg prüfen lassen. Ohne bestätigte Sperre die betroffenen Geräte unabhängig isolieren. Der Watchdog kann auch bei einem Schreibfehler am Katalogstatus weiterlaufen. Relative HTTP-Wartezeiten gelten ab Antwortempfang. Nach dem Neustart werden lokale Warnungen getrennt wiederhergestellt. Ein Katalogwechsel entfernt veraltete WAN-Messwerte aus der aktiven Ansicht.

**Seit 0.6.7.** Das Umbenennen einer Regel oder eine neue WAN-Adresse heben einen offenen Clientbefund nicht auf. Auch ein allgemeines Review genügt dafür nicht. Wiederhole die angezeigte Prüfung für dasselbe Gerät, dieselbe IP-Familie und denselben Pfad. Bei einer unterbrochenen [Wiederherstellung](docs/Operations.md) die Automatik und die Sperre des tatsächlichen Clientverkehrs getrennt prüfen. Ist die Sperre unbestätigt, betroffene Geräte offline halten.

**Seit 0.6.5.** Bei **Schutz unbestätigt** die betroffenen Clients offline halten. Unter **Routing und Kill Switch** die gespeicherten und geladenen Regeln sowie ausstehende Firewall-Änderungen kontrollieren. Erst dann **Schutz abgleichen** bestätigen. Die Anzeige allein belegt keinen bestandenen Ausfalltest. Bei einem aus dem Katalog entfernten Relay unter **Rotation** die bisherige Zuordnung und das neue Ziel prüfen. Ein Wechsel erfordert einen eindeutigen Eigentumsnachweis und deine Bestätigung.

Die [Tagesrotation](docs/Health.md#zeit-und-grenzen) wartet auf einen laufenden Katalogabruf. Unter **Übersicht** siehst du die letzte erfolgreiche Aktualisierung und den nächsten Versuch. Bei einer offenen Benachrichtigungsänderung zuerst die Meldungseinstellungen übernehmen, damit auch die Reparatur wieder verfügbar ist.

**Seit 0.6.4.** Wenn der Rotator den unveränderten Schutz und den geladenen Kill Switch nachweist, musst du die manuelle Konfigurationsprüfung für **Jetzt rotieren**, eine gezielte Serverwahl oder den Watchdog nicht wiederholen. Vor jedem Eingriff prüft der Dienst die aktuellen Regeln. Den manuellen Serverwechsel bestätigst du weiterhin wegen der möglichen neuen öffentlichen IP.

Ab 0.6.2 lässt sich die [Rotation ohne Serverwechsel ausschalten](docs/GUI.md#zeitplan-ohne-serverwechsel-ändern). Unter **Rotation** den Haken bei **Rotationen planen** entfernen und **Einstellungen speichern** wählen. Katalogabruf und Watchdog behalten ihre eigenen Einstellungen.

Für den [Wechsel von Europa auf weltweite Server](docs/GUI.md#von-europa-auf-weltweite-server-umstellen) unter **Server und Länder** die Auswahl ändern und **Speichern und prüfen** wählen. Bei bereits gespeichertem Entwurf oben **Entwurf prüfen** wählen.

**Fehlt ein IPv4-Gateway?** Der Assistent schlägt beim Anlegen eine Adresse vor. Nach der Interface-Zuweisung kann der Rotator das [System-Gateway anlegen](docs/Gateway.md). Vorhandene Gateways bleiben bestehen.

**Für reine IPv4-Geräte** unter **Profile → IPv6-Richtlinie** ausdrücklich **Nur IPv4 · kein IPv6-Schutz** wählen. Nur IPv4-Quellen angeben und IPv6-Quellalias und IPv6-Gateway leer lassen. IPv6-Verkehr kann in diesem Modus das VPN umgehen. Bei Geräten mit IPv6 die Voreinstellung **Externes IPv6 sperren** oder **IPv6 tunneln** verwenden und die [passenden Regeln](docs/Routing.md) einrichten.

## Optionaler Kill Switch für einen Client

Unter **Routing und Kill Switch** die feste IPv4-Adresse, bei Bedarf eine feste IPv6-Adresse desselben Geräts, das Quell-LAN und alle direkten Internet-Uplinks prüfen. Zusätzlich zum Konfigurationsrecht des Plugins sind **Firewall: Rules** und **Firewall: NAT: Source NAT** erforderlich. Erst die gesonderte Bestätigung löst das Neuladen der Filterregeln aus.

Der Basisschutz markiert Pakete der ausgewählten Adressen am LAN. Die Markierung bleibt bei der Adressübersetzung erhalten. Eine ausgehende Sperre mit **Quick** blockiert markierte Pakete auf jedem gewählten Uplink, auch bei pausierter Rotation.

Für eine einzelne IPv4-Adresse kann der Rotator eine vorhandene LAN-Freigabe auf nicht lokale Ziele begrenzen, eine passende Sperre direkt darunter ergänzen und den Weg der Routerprobe absichern. Bei vorhandenem Basisschutz **Vollständigen Schutz prüfen** wählen. Vor **Schutz vervollständigen** die vorgeschlagenen Änderungen prüfen. **Die LAN-Regeln bleiben nach dem Ausschalten bestehen.**

**Schutz am Client prüfen.** Bestehende Verbindungszustände können weiter gelten. Neue Verbindungen bei stummem Tunnel und nach einer Neuberechnung ohne Gateway testen. Weitere Adressen und wechselnde IPv6-Adressen separat absichern. Vor der Deinstallation einen unabhängigen Schutz einrichten und testen. Ohne das Plugin fehlen seine Sperren beim nächsten Laden der Regeln. Siehe [Routing und Ausfalltests](docs/Routing.md).

## Optionale Quantenresistenz

Für die normale Rotation brauchst du das Hilfsprogramm nicht. [Welche Daten verarbeitet es und wozu braucht es root?](docs/Helper.md) · [Aktueller Quellcode](https://github.com/Ssakalis/opnsense-plugins/tree/main/security/mullvad-rotator/pq)

**Profile → Quantenresistenz** ist standardmäßig aus. Ein Schalter aktiviert ML-KEM-1024 und HQC-256 gemeinsam. Bei Multihop handelt der Helfer mit jedem Server einen eigenen Zusatzschlüssel aus. Für die [Einrichtung im Labor](docs/GUI.md#quantenresistenz-im-labor) muss der vollständige IPv4-Kill Switch geladen sein.

**Die MTU passt der Rotator automatisch an.** Bei Multihop mit Quantenresistenz setzt er sie beim Übernehmen für den laufenden Tunnel auf **1280 Byte**. Beim Wechsel zu Single-Hop oder beim Ausschalten der Quantenresistenz stellt er den ursprünglichen Wert wieder her. Die in WireGuard gespeicherte MTU bleibt unverändert.

**Update von 0.5.x mit aktiver Quantenresistenz.** Die Einstellung bleibt erhalten. Plugin und Helfer aus demselben Release installieren, den Helfer verifizieren und die [Sitzung neu aushandeln](docs/Operations.md#quantenresistenz-ab-050). Eine alte Sitzung verwendet nur ML-KEM-1024.

Die Option ist experimentell und nur für isolierte Labortests vorgesehen. Unter **Profile → Quantenresistenz → Hilfsprogramm installieren** das Paket aus der signierten Quelle `SsakalisPlugins` bestätigen. Der Entwurf bleibt unverändert. Bei einem bereits installierten Paketpaar den Prüfstatus kontrollieren und bei Bedarf **Paket erneut prüfen** bestätigen. Die [Installationsanleitung](docs/GUI.md#hilfsprogramm-installieren) erklärt die Voraussetzungen und die manuelle Installation im Labor.

**Ein Fehler kann die Verbindung sperren.** Den Versuch mit einem eigenen Testtunnel durchführen. Vor der Rückgabe an WireGuard, einem Downgrade oder der Deinstallation die Option ausschalten, den Entwurf übernehmen und die Verbindung prüfen.

## Weitere Optionen

| Wunsch | Einrichtung |
| --- | --- |
| Tunnel auf der Startseite beobachten | [Lobby → Dashboard → Bearbeiten → Mullvad Rotator](docs/Widget.md). Die vier Diagramme zeigen vorhandene Proben, einschließlich Lücken. |
| Bei Störungen und Erholung informiert werden | Im Profil [Benachrichtigungen](docs/Notifications.md) öffnen. Für lokale Meldungen die OPNsense-Statusglocke wählen. Externe Kanäle benötigen eine auf der Firewall hinterlegte Zielkonfiguration. |
| Eigene Hardware, Standorte oder bestimmte Server bevorzugen | Unter **Server und Länder → Optionale Filter und Präferenzen** die [Gewichtung oder Ausschlüsse](docs/Selection.md) wählen. |
| Einen vorhandenen Tunnel abgleichen oder DNS-Filter berechnen | Im Reiter **Profile** die [lokalen Mullvad-Hilfen](docs/Mullvad.md) aufklappen. Die Datei bleibt im Browser. DNS wird weiterhin manuell pro geschützter Quelle eingerichtet. |
| Signierte Updates beziehen | Den [Stable-Kanal](#installation-aus-dem-stable-kanal) einrichten. Vor einem Update Automatik pausieren und den [Aktualisierungsplan](../../distribution/README.md#5-register-install-and-update-in-opnsense) prüfen. |

Ohne Auswahl erzeugen die Neuerungen keinen externen Versand und ändern keine Filter. Bei Updates aus älteren Versionen werden fehlende Felder beim Lesen ergänzt. Beim nächsten Speichern gelten sie für den Entwurf. Neue Regeln erst nach Prüfung und Vorschau aktivieren.

## Installation aus dem Stable-Kanal

1. **Vorbereiten.** Für OPNsense CE 26.7 amd64 eine verschlüsselte Sicherung erstellen und den Zugriff auf die Konsole sicherstellen. Zuerst im isolierten Testnetz arbeiten.
2. **Version prüfen.** Unter [GitHub Releases](https://github.com/Ssakalis/opnsense-plugins/releases) prüfen, ob ein Release für 0.6.18 mit dem Tag `opnsense-stable-<40-stelliger Commit>` und dem Paket `os-mullvad-rotator-0.6.18.pkg` vorliegt. Vor der Installation die separate Freigabe im Stable-Kanal abwarten. Die Datei `public.pem` und das Quellarchiv dieses Tags herunterladen. Das Skript `distribution/release.py` aus diesem Archiv vor der Verwendung prüfen. Nur das geprüfte Skript und den öffentlichen Schlüssel als `/root/release.py` und `/root/public.pem` auf die Firewall kopieren.
3. **Schlüssel bestätigen.** Den SHA-256-Fingerabdruck der öffentlichen PEM-Datei über einen unabhängigen, vertrauenswürdigen Kontakt mit dem Herausgeber abgleichen. Ohne diese Bestätigung abbrechen. Die Firewall braucht keinen privaten Signierschlüssel.
4. **Paketquelle einrichten.** Den Platzhalter durch den bestätigten Fingerabdruck ersetzen, 64 Hexadezimalzeichen in Kleinschreibung. In der OPNsense-Shell als root die folgenden Befehle in `sh` ausführen. Die vollständige Paketquelle lautet `https://ssakalis.github.io/opnsense-plugins/26.7/amd64/stable/`. Das Skript ergänzt den Pfad automatisch.

```sh
set -eu
PIN='BESTAETIGTEN_SHA256_WERT_EINSETZEN'
python3 -I -B /root/release.py enable --channel stable \
  --url https://ssakalis.github.io/opnsense-plugins \
  --public-key /root/public.pem --fingerprint "$PIN"
pkg update -f -r SsakalisPlugins
pkg install --dry-run --yes -r SsakalisPlugins os-mullvad-rotator
```

Die letzte Zeile zeigt mit `--dry-run` nur die Vorschau. `--yes` bestätigt diese Vorschau ohne Rückfrage.

5. **Installieren.** Nur wenn Signaturprüfung und Vorschau erfolgreich sind und die gewünschte Version angezeigt wird, unter **System → Firmware → Status** nach Updates suchen. Unter **Plugins** nur `os-mullvad-rotator` installieren. Die Weboberfläche neu laden und [ein Gerät einrichten](docs/Schnellstart.md). Das separate Hilfsprogramm für Quantenresistenz bleibt uninstalliert.

Bei einer Laborinstallation beider Pakete Version, Commit und Quellbaum mit demselben signierten Release vergleichen. Bei ausstehender Prüfung unter **VPN → Mullvad Rotator → Profile → Quantenresistenz → Paket erneut prüfen** mit Konfigurations- und Firmware-Rechten bestätigen.

**„Falsch konfiguriert“ nach der Shell-Installation?** Die Weboberfläche registriert Plugins automatisch. Wer `pkg` direkt verwendet, muss diesen Schritt selbst ausführen. Wenn `pkg query '%n %v %R' os-mullvad-rotator` die erwartete Version aus `SsakalisPlugins` zeigt, als root die Registrierung nachholen und **System → Firmware → Plugins** neu laden. Eine Neuinstallation oder ein Tunnelwechsel ist dafür nicht nötig.

```sh
/usr/local/opnsense/scripts/firmware/register.php install os-mullvad-rotator
```

Fehlt das Release oder ist die Paketquelle noch nicht erreichbar, die Installation unterbrechen. Bei einer abweichenden Version oder Signatur die Ursache klären. Die [Anleitung zur Paketquelle](../../distribution/README.md) beschreibt Updates und das Entfernen der Quelle.

## Neuinstallation von 0.6.18 im Labor

Für die [Abnahme](docs/Lab.md#abnahme-0618) eine frische OPNsense-Installation mit unabhängiger Konsole und wiederherstellbarem Snapshot verwenden. Frühere unveröffentlichte Testpakete gehören nicht zur Installationsbasis.

Die Quellversion ist keine Freigabe. Für die isolierte Abnahme heißen die vorgesehenen Pakete `os-mullvad-rotator-0.6.18.pkg` und optional `mullvad-rotator-pq-0.6.18.pkg`. Ein abgebrochener Ausbau kann die Paketwartung über einen Neustart hinweg sperren. Betroffene Clients unabhängig isolieren. An der Konsole den [Ausgang der Paketänderung prüfen](docs/Operations.md#paketwartung-ab-067). Niemals eine Sperrdatei entfernen.

## Wartung einer signierten Installation

Wenn der signierte Stable-Kanal bereits eingerichtet ist, die Konfiguration sichern, laufende Aufträge und offene Rücknahmen abschließen und die Profile pausieren. Den Kill Switch eingeschaltet lassen. Unter **System → Firmware → Status** nach Updates suchen. Die angebotenen Änderungen vor dem Update prüfen. Bei installiertem Hilfsprogramm müssen `os-mullvad-rotator` und `mullvad-rotator-pq` aus demselben Release stammen.

**Das Release ist da, aber die Aktualisierung fehlt?** Version und Commit im [öffentlichen Paketkatalog](https://ssakalis.github.io/opnsense-plugins/26.7/amd64/stable/release.json) mit dem GitHub-Release vergleichen. Der Herausgeber veröffentlicht den Stable-Kanal in einem eigenen Schritt. Steht dort noch die Vorgängerversion, die Freigabe abwarten. Die eingerichtete Paketquelle und den vertrauenswürdigen Schlüssel beibehalten.

**Nach dem gemeinsamen Paketupdate** Version, Commit und Quellbaum von Plugin und Helfer vergleichen. Bei ausstehender Prüfung unter **VPN → Mullvad Rotator → Profile → Quantenresistenz → Paket erneut prüfen** mit Konfigurations- und Firmware-Rechten bestätigen. Erst bei **Paket verifiziert** das PQ-Profil wieder aufnehmen. [Hilfe bei einer unterbrochenen Installation](docs/Helper.md). Normaler WireGuard-Betrieb bleibt unabhängig.

Das Update übernimmt vorhandene offene Prüfbefunde. Was ältere Versionen bereits gelöscht haben, lässt sich daraus nicht rekonstruieren. Bei Unsicherheit die [Clienttests im isolierten Labor](docs/Lab.md) wiederholen. Keine ältere Version über offene Sperren oder Journale installieren.

Beim Wechsel von 0.6.3, 0.6.4, 0.6.5, 0.6.6, 0.6.7, 0.6.8, 0.6.9, 0.6.10, 0.6.11, 0.6.12, 0.6.13 oder 0.6.14 bleiben die Profile und Zeitpläne erhalten. Die Installation löst keinen Tunnelwechsel aus. Nach der Aktualisierung die Weboberfläche neu laden. Vor dem Fortsetzen der Profile die geladenen Sperren auf allen Uplinks und die [Nachweise](docs/Routing.md#6-prüfung-und-freigabe) kontrollieren. Wurde die geschützte Quelle geändert oder lässt sich der frühere Prüfstand nicht mehr sicher zuordnen, die betroffenen IP-Familien erneut prüfen. Eine fehlende Sperre zuerst wiederherstellen. Die [Aktualisierungsanleitung](../../distribution/README.md#5-register-install-and-update-in-opnsense) beschreibt die Paketvorschau.

## Manuelle Erstinstallation

**Nur für das isolierte Labor.** Dieser Weg verwendet ein unsigniertes Testpaket ohne Paketquelle.

1. Im isolierten Testnetz einen Snapshot und ein verschlüsseltes Konfigurationsbackup anlegen. Den Konsolenzugriff unabhängig vom VPN sicherstellen.
2. Bei GitHub anmelden und unter [Download Mullvad Rotator](https://github.com/Ssakalis/opnsense-plugins/actions/workflows/manual-package.yml) einen erfolgreichen Lauf öffnen. Den geprüften Commit und den zugehörigen Lauf **Plugin checks** vergleichen. Die unsignierte `.pkg`-Datei innerhalb von sieben Tagen herunterladen. Dazu ist keine Paketquelle erforderlich.
3. Die Datei per SCP oder SFTP nach `/tmp` auf der Test-Firewall kopieren. In der OPNsense-Shell als root prüfen.

```sh
opnsense-version -a
uname -m
sha256 -q /tmp/os-mullvad-rotator-0.6.18.pkg
```

Nur fortfahren, wenn OPNsense CE `26.7` und `amd64` angezeigt werden, die Herkunft vertrauenswürdig ist und die Prüfsumme exakt mit **SHA-256** im gewählten Lauf übereinstimmt. Jeder neue Build kann eine andere Prüfsumme haben.

```sh
pkg add /tmp/os-mullvad-rotator-0.6.18.pkg &&
    /usr/local/opnsense/scripts/firmware/register.php install os-mullvad-rotator
pkg info os-mullvad-rotator
```

Weboberfläche neu laden und **VPN → Mullvad Rotator** öffnen. Bei der Erstinstallation bleibt die Automatik aus. Für Updates und den lokalen Paketbau gilt die [Bauanleitung](docs/Build.md).

## Kürzester sicherer Einstieg

1. Zwei isolierte WireGuard-Instanzen und Kontrollgerät C vorbereiten. Das Plugin wie oben beschrieben im Labor installieren.
2. Unter **Profile** den erkannten Tunnel übernehmen oder Instanz und Peer manuell auswählen. Für einen einzelnen Server **Multihop** ausgeschaltet lassen. Für zwei Hops den Schalter einschalten. UUIDs, zugewiesenes Interface, Disable Routes, Einzelgateways, Quellalias, LAN/VLANs, lokale Ziele, alle Uplinks und IPv6-Richtlinie prüfen. Zeitplan und Watchdog während der Einrichtung ausschalten. Entwurf speichern.
3. Unter **Server und Länder** den Katalog abrufen. Die Länderauswahl für den Server bzw. für Entry und Exit prüfen. Unter **Erweiterte Serverfilter** lassen sich lange Listen scrollen, durchsuchen und leeren. Profilweite Ausschlüsse gelten in beiden Modi. Deutschland wird wie jedes andere Land behandelt. Speichern.
4. [Regeln für die geschützten Geräte, Kontrollgerät C, DNS und IPv6](docs/Routing.md) sowie den separaten [Prüfpfad der Firewall](docs/Health.md) einrichten. Stufe A lesen, Fehler beheben, Stufen B und C im [Labor](docs/Lab.md) durchführen. Ein Fehlversuch kann die WAN-IP offenlegen. Nur harmlose Daten verwenden. Ergebnisse und manuelle Prüfung der gewählten IP-Familien getrennt dokumentieren.
5. **Watchdog → Nur prüfen**, optional unter **Rotation** die Server bzw. Entries über WAN messen, dann **Vorschau**. Erst nach Abnahme **Regeln mit sofortigem Wechsel anwenden** bestätigen. Eine neue öffentliche IP kann bestehende Verbindungen unterbrechen. Geladenen Endpoint, bestätigten Exit, A/B/C und Kontrolltunnel erneut prüfen. Erst danach Zeitplan und Watchdog nach Bedarf aktivieren und die neuen Einstellungen geprüft übernehmen.

Voreingestellt sind der Katalogabruf um 03:45 und bei eingeschalteter Planung die Rotation um 04:00 Ortszeit, sieben Tage weiche Historie, bevorzugt 50 ms und bis zu drei Versuche. Der separat zuschaltbare Watchdog prüft alle fünf Minuten. Reparaturen erfordern drei negative Zyklen und eine Bestätigung. Das [Prüfprotokoll](docs/Routing.md#6-prüfung-und-freigabe) unterliegt der Aufbewahrungsfrist. Der Rotator bewahrt für ein aktives, geschütztes Profil die Freigabe der geprüften Konfiguration separat auf. Für Einschränkungen bei HA, fehlendem Laufzeitgerät und unbekannten Core-Ständen siehe [Kompatibilität](docs/Adapter.md).

## Weiterführend

- [Felder und Bedienung](docs/GUI.md), [Filter, Wertung und Primärquellen](docs/Selection.md), [HTTP-API und ACL](docs/API.md)
- [Betrieb, Datenschutz, Speicherorte und Rücknahme](docs/Operations.md), [VM- und Netzwerktests](docs/Lab.md)
- [Testergebnisse und offene Prüfungen](docs/Tests.md), [Änderungen](CHANGELOG.md), [Lizenz](LICENSE)
- [Vorbereitung einer möglichen offiziellen Einreichung](docs/Upstream.md) nach dem [OPNsense-Beispiel](https://docs.opnsense.org/development/examples/helloworld.html). Es liegt keine Einreichung bei OPNsense vor.

Für die lokalen kostenfreien Tests `sh tools/check.sh` verwenden. Optionale Abhängigkeiten und Online-Tests sind im Testbericht getrennt beschrieben.

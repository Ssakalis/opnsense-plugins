# os-mullvad-rotator

[English](README.en.md) · [Einrichtung](docs/GUI.md) · [Testbericht](docs/Tests.md) · [Paket bauen](docs/Build.md)

Unabhängiges Community-Plugin für OPNsense CE 26.7. Keine offizielle Zugehörigkeit zu OPNsense oder Mullvad. BSD-2-Clause. **Version 0.3.0 ist ein Entwicklungsstand für ein isoliertes Labor.** Der Paketbau auf FreeBSD, der reale WireGuard-Wechsel und das Verhalten bei Ausfall stehen zur praktischen Abnahme aus.

Das Plugin rotiert die Server eines bereits funktionierenden Mullvad-Tunnels. Pro Profil sind eine eigene WireGuard-Instanz, ein aktiver exklusiver Peer und ein zugewiesenes Interface erforderlich. Ein neuer Entwurf bleibt inaktiv.

| Modus | Serverauswahl | Verwaltete Werte im vorhandenen Peer |
|---|---|---|
| **Single-Hop** · Standard für neue Profile | Ein Server nach den Entry-Filtern | IP und öffentlicher Schlüssel dieses Servers, UDP 51820 |
| **Multihop** · optional je Profil | Getrennte Server für Entry und Exit | IP des Entry, Multihop-Port und öffentlicher Schlüssel des Exit |

Der Multihop-Port kann den Exit erkennen lassen. Ein Profil wechselt bei einem Fehler nicht selbstständig den Modus. Beim Update von 0.1.0 bleiben bestehende Entwürfe und aktive Regeln ohne Modusangabe auf Multihop. Eine Änderung unter **Profile → Multihop** wird erst nach Vorschau und erfolgreicher Aktivierung wirksam.

**Eine Auswahl im Plugin routet keinen Client.** Der Assistent unter **VPN → Mullvad Rotator** erstellt eine Anleitung und prüft den geladenen Zustand. Firewall, NAT, Aliase, DNS, Gateways, Systemrouten und PF-States verwaltet der Administrator weiterhin nativ. Weder statische Prüfungen noch der Tunneltest vom Router bestätigen den Ausfallschutz der Clients.

## Optionale Erweiterungen in 0.3.0

| Wunsch | Einrichtung |
| --- | --- |
| Tunnel auf der Startseite beobachten | [Lobby → Dashboard → Bearbeiten → Mullvad Rotator](docs/Widget.md). Die vier Diagramme zeigen vorhandene Proben, einschließlich Lücken. |
| Bei Störungen und Erholung informiert werden | Im Profil [Benachrichtigungen](docs/Notifications.md) öffnen. Für lokale Meldungen die OPNsense-Statusglocke wählen. Externe Kanäle benötigen eine auf der Firewall hinterlegte Zielkonfiguration. |
| Eigene Hardware, Standorte oder bestimmte Server bevorzugen | Unter **Server und Länder → Optionale Filter und Präferenzen** die [Gewichtung oder Ausschlüsse](docs/Selection.md) wählen. |
| Einen vorhandenen Tunnel abgleichen oder DNS-Filter berechnen | Im Reiter **Profile** die [lokalen Mullvad-Hilfen](docs/Mullvad.md) aufklappen. Die Datei bleibt im Browser. DNS wird weiterhin manuell pro geschützter Quelle eingerichtet. |
| Signierte Updates beziehen | Die [Paketquellen](../../distribution/README.md) sind für getrennte Kanäle vorbereitet. Vor der ersten Nutzung eine eigene geprüfte Quelle und den unabhängig bestätigten öffentlichen Schlüssel einrichten. |

Ohne Auswahl erzeugen die Neuerungen keinen externen Versand und ändern keine Filter. Bei Updates aus 0.1.0 oder 0.2.0 werden fehlende Felder beim Lesen ergänzt. Beim nächsten Speichern gelten sie für den Entwurf. Neue Regeln erst nach Prüfung und Vorschau aktivieren.

## Kürzester sicherer Einstieg

1. Zwei isolierte WireGuard-Instanzen, unabhängigen Managementzugang, Snapshot und Kontrollgerät C vorbereiten. Auf einem OPNsense-26.7-Builder im Plugin-Verzeichnis `sh tools/build.sh /usr/plugins` mit einem passenden Plugins-Checkout ausführen. Paket und Prüfsumme kontrollieren. Nur im Labor mit `pkg add ./os-mullvad-rotator-0.3.0.pkg` installieren. [Vollständiger Ablauf](docs/Build.md).
2. Unter **Profile** die Instanz und ihren Peer auswählen. Für einen einzelnen Server **Multihop** ausgeschaltet lassen. Für zwei Hops den Schalter einschalten. UUIDs, zugewiesenes Interface, Disable Routes, Einzelgateways, Quellalias, LAN/VLANs, lokale Ziele, alle Uplinks und IPv6-Richtlinie prüfen. Zeitplan und Watchdog während der Einrichtung ausschalten. Entwurf speichern.
3. Unter **Server und Länder** den Katalog abrufen. Die europäische Positivliste für den Server bzw. die getrennten Listen für Entry und Exit anpassen. Profilweite Ausschlüsse gelten in beiden Modi. Deutschland wird wie jedes andere Land behandelt. Speichern.
4. [Regeln für A und B, Kontrollgerät C, DNS und IPv6](docs/Routing.md) sowie den separaten [Prüfpfad der Firewall](docs/Health.md) einrichten. Stufe A lesen, Fehler beheben, Stufen B und C im [Labor](docs/Lab.md) durchführen. Ein Fehlversuch kann die WAN-IP offenlegen. Nur harmlose Daten verwenden. Ergebnisse und manuelle Prüfung beider Familien getrennt dokumentieren.
5. **Watchdog → Nur prüfen**, optional unter **Rotation** die Server bzw. Entries über WAN messen, dann **Vorschau**. Erst nach Abnahme **Regeln mit sofortigem Wechsel anwenden** bestätigen. Eine neue öffentliche IP kann bestehende Verbindungen unterbrechen. Geladenen Endpoint, bestätigten Exit, A/B/C und Kontrolltunnel erneut prüfen. Erst danach Zeitplan und Watchdog nach Bedarf aktivieren und die neuen Einstellungen geprüft übernehmen.

Standards sind Katalog 03:45, Rotation 04:00 Ortszeit, sieben Tage weiche Historie, bevorzugt 50 ms und bis zu drei Versuche. Der separat zuschaltbare Watchdog prüft alle fünf Minuten. Reparaturen erfordern drei negative Zyklen und eine Bestätigung. Nachweise laufen mit der Aufbewahrung ab und müssen erneuert werden. Für Einschränkungen bei HA, fehlendem Laufzeitgerät und unbekannten Core-Ständen siehe [Kompatibilität](docs/Adapter.md).

## Weiterführend

- [Felder und Bedienung](docs/GUI.md), [Filter, Wertung und Primärquellen](docs/Selection.md), [HTTP-API und ACL](docs/API.md)
- [Betrieb, Datenschutz, Speicherorte und Rücknahme](docs/Operations.md), [VM- und Netzwerktests](docs/Lab.md)
- [Testergebnisse und offene Prüfungen](docs/Tests.md), [Änderungen](CHANGELOG.md), [Lizenz](LICENSE)
- [Vorbereitung einer möglichen offiziellen Einreichung](docs/Upstream.md) nach dem [OPNsense-Beispiel](https://docs.opnsense.org/development/examples/helloworld.html). Es liegt keine Einreichung bei OPNsense vor.

Für die lokalen kostenfreien Tests `sh tools/check.sh` verwenden. Optionale Abhängigkeiten und Online-Tests sind im Testbericht getrennt beschrieben.

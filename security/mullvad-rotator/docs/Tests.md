# Testbericht für 0.3.0

Stand laut Testumgebung am 15. Dezember 2026. **Kein Produktivnachweis.** Getestet wurden Quellcode, temporäre Modelle, der gerenderte Inhalt der Seite, Skripte und öffentliche API-Verträge. Es gab keinen Zugriff auf eine produktive Firewall, keinen echten WireGuard-Wechsel und keinen praktischen Leak-Test.

## Kompatibilitätsmatrix

| Umfeld | Kombination | Nachweis |
|---|---|---|
| Ziel CE 26.7.11 | FreeBSD 15.1, PHP 8.5, Python 3.13 laut Buildvorgaben | VM, Paket, Laufzeit und Netzwerk offen |
| Linux x86-64, Debian 13 | Core 26.7.11, Commit `92892df20aa292957c5609b75c0d7c2bfd29ada6`, PHP 8.4.28 CLI, Phalcon 5.24.1, Python 3.13.5, Node 24.22.3, jsdom 26.1.0 | 161 Plugin-Offline-Tests und 29 DOM-Tests bestanden |
| Gleiches Linux-Testsystem | Core stable/26.7, Commit `532c909592b6baa3dc690ca6c2f8fcdbdf91862b`, gleiche Werkzeuge | 161 Plugin-Offline-Tests und 29 DOM-Tests bestanden |
| Plugins stable/26.7 | `79dbe8caaa0445850861a360923566638a10ec7f`, bmake unter Linux, GNU find mit BSD-Optionsanpassung, Zielwerte 26.7/85/313/amd64, Platzhalter für die Build-Revision | install und metadata in temporärem Staging. 41 Dateien einschließlich Versionsdatei. plist stimmt exakt überein. Paket-Hooks erzeugt und mit sh geprüft. Zusätzlicher Paketversuch mit Linux-ABI in temporärem Verzeichnis. Keine Installation auf dem Host. |
| Öffentliche APIs unter Linux | Python 3.13.5, TLS mit Zertifikatsprüfung | 2 getrennte Online-Tests bestanden |
| Alle weiteren CE-Stände, Business Edition, CARP und HA | Kein Laufzeittest | Keine Freigabe. Unbekannte Service-Signaturen sperren das Schreiben. |

Die wiederholte Ausführung derselben Tests gegen zwei Stände zählt in der folgenden Tabelle nur einmal. Das Testprogramm entdeckt 163 Python-Testfälle im Plugin. Davon sind die beiden externen Tests im Offline-Lauf absichtlich ausgenommen. Einzelne Tests starten PHP, PowerShell oder lokale HTTPS-Gegenstellen.

| Bereich | Anzahl bestanden | Geprüfte Grenzen |
|---|---:|---|
| test_selection | 44 | Feed-Schema, ungültige Zeilen, TLS, 429, Größen, Cache, dynamische Länder und Hosts, alle DE-Kombinationen, Europa/EU, Single-Hop ohne Multihop-Port, getrennte Modi bei Wiederherstellung und Auswahl, Rollen, Scoring, Messalter, Geschichte und gewichtete Auswahl |
| test_adapter | 8 | Beide Originalmodelle. Temporäre XML, native Validierung, Speichern und erneutes Einlesen, nur drei Feldänderungen. Andere Instanz unverändert. Gezielte configd-Argumente mit abgefangenem Transport. Keine laufenden Tunnel. |
| test_model | 1 | Migration und Wiederholung, Speichern, Änderung, Revisionskonflikt und Entfernen im nativen Modell |
| test_engine | 39 | Benachrichtigungen ohne Tunnelwechsel, opt-in nach Upgrade, lokaler Konfigurationsabgleich, geplanter Bericht, Versandfehler, Wechsel zwischen Single-Hop und Multihop, Kompatibilität mit alten Profilen, manuelle Wahl, Messauftrag, Transportfamilie, Reparatur im aktiven Modus. Passiver Start, Entwurf, Vorschau, Aktivierung, falscher Exit, externer Dienst offline, Wiederherstellung, Parallelität und begrenzte Versuche. Simulierte Prozessabbrüche an den sechs Journalphasen sowie beim Schreiben, Anwenden, Prüfen und Commit. Flüchtiger Speicher wird beim Wiederanlauf verworfen. |
| test_probes | 24 | Eingespeiste FreeBSD-Ausgaben, keine Übertragung ohne Nachweis, Zählerdifferenzen, Handshake, IPv6, Einzelausfälle, Watchdog, Grenzwerte, Uhrkorrektur, DST und Neustart |
| test_routing | 12 | Synthetische PF-Ausgaben, MVC/Legacy, A/B/C-Adressumfang, NAT, Multi-WAN, beide Skip-rules-Verhalten, DNS-Kommandos, manuelle Nachweise. curl mit geprüften lokalen TLS-Gegenstellen, PowerShell Core 7.6.9 unter Linux mit Testbefehlen. Keine echte Windows-Netzstrecke. |
| test_acl | 5 | Native Router, Session, Security, ACL und Dispatcher mit Testidentitäten und Backend-Doppel. Alle 23 Endpunkte einschließlich verbotener Rollen, HTTP-Methoden, CSRF, readonly und Eingabegrenzen |
| ui.test.cjs | 15 | Benachrichtigungsoptionen, Profillinks, Testversand, Übernahme ohne Serverwechsel. Moduswahl, aktive und entworfene Einstellungen, manuelle Single-Hop-Jobs. Native PHP-Formulare und Volt mit lokaler Übersetzungshilfe gerendert, JS über jsdom und synthetische Antworten geprüft. DE/EN, Bedienung, Filter/Pagination, Text-Escaping, Fehler, manuelle Nachweise, Doppelklick |
| test_dashboard | 7 | Minimierte Ausgabe, unveränderte Konfiguration, Ausfall- und Prüfstand, Widerspruch beim Exit, Alter und Umfang der Stichproben |
| test_notifications | 14 | Native SystemStatus-Erfassung, lokale Testmeldungen, Versandgrenzen, Deduplizierung, Zusammenfassungen, TLS- und Zielprüfungen mit Testdoppel |
| widget.test.cjs | 6 | Native BaseWidget-Klasse und jQuery, fehlende Berechtigungen, Zeitüberschreitung, verzögerte Antworten, Profilwahl und Bestätigung |
| mullvad.test.cjs | 8 | Alle 63 VPN-internen DNS-Filterkombinationen, lokale Zuordnung, IPv6-Formate, Abbruch, keine Dateiübertragung |
| test_package | 7 | Abgleich der Paketversion und Anleitungen. Temporäre Paket-Hooks, Shell-Syntax, zentrale Sperre, Upgrade/Entfernung, Wartungsmodus, Cron und Boot-Hook |

[Einzelne Testnamen und Ergebnisse](Test-results.txt) sind den Testläufen entnommen. Offline wird keine Mullvad-Verbindung benötigt. Die verwendeten Relay-Daten und Instanzen sind synthetisch. Keine fiktiven Werte werden in den Produktivcode geladen.

## Sammlung und Paketverteilung

Pro Core-Stand wurden zusätzlich 31 Tests ausgeführt. 16 prüfen Versionssuche, Quellkontrakte, SSH-Rollentrennung und begrenzte Dateiübertragung. 10 prüfen die Paketquelle einschließlich eines echten lokalen pkg-Katalogs. 3 Python- und 2 JavaScript-Tests prüfen die Dokumentationsseite. Insgesamt sind es je Stand 221 bestandene Offline-Tests. Die beiden separaten HTTPS-Tests wurden einmal durchgeführt.

- `actionlint` 1.7.12 akzeptierte die drei Workflows. Die Versionssuche ergab 26.7.11. Je neun WireGuard- und Dashboard/API-Signaturen stimmten auf beiden Referenzständen. GitHub Actions und produktive SSH-Verbindungen wurden nicht ausgeführt.
- Der lokale Versuch mit bmake und einer unter Linux gebauten Version von FreeBSD pkg nutzte einen temporären Git-Stand, eine angepasste find-Aufrufsyntax und ein temporäres RSA-Testschlüsselpaar. Der Harness ersetzte die Plattform- und ABI-Prüfung nur im Laborprozess. Der ausgelieferte Code verlangt FreeBSD für den Paketbetrieb. Erzeugung, Signierung, Prüfung und Umschaltung eines lokalen Katalogs sowie `pkg update` mit isolierter Datenbank wurden für beide Kanäle erprobt. Linux-Artefakte eignen sich nicht für OPNsense und liegen keinem Download bei.
- Keine Meldungen an echte Empfänger. Für ntfy, Gotify und Webhook wurden Transport und Antworten kontrolliert nachgestellt. Die native Glocke wurde in der Core-Statussammlung mit lokalen Testdateien geprüft. Tatsächlicher Empfang, Dashboard und Versand in der installierten Weboberfläche bleiben Teil der VM-Abnahme.
- Das Widget wurde in Chromium mit den hellen und dunklen CE-Stilen bei 450 und 320 Pixel Fensterbreite geprüft. Die Abbildungen zeigen Labordaten. Die Dokumentationsseite wurde lokal erstellt. Links, Suche und Mobilansicht wurden überprüft. Es wurde kein Webserver veröffentlicht.

Für den vollständigen Durchlauf siehe [CI](../../../ci/README.md), [Quellkontrakte](../../../ci/Compatibility.md) und [signierte Paketquellen](../../../distribution/README.md). Der optionale Test mit echtem pkg benötigt `PKG_TEST_BINARY`. Das Protokoll enthält nur Testergebnisse, keine Schlüssel.

## Wiederholen

Im Plugin-Verzeichnis auf einem isolierten Entwicklungssystem ausführen. Für die Vollprüfung sind PHP CLI mit Phalcon, DOM, SimpleXML, gettext, ctype und posix, curl, OpenSSL, PowerShell Core, Node und jsdom erforderlich. Das Hauptskript meldet übersprungene optionale Prüfungen. Es installiert nichts. `OPNSENSE_CORE` muss auf ein vertrauenswürdiges ausgechecktes Core-Verzeichnis mit `src/` zeigen. Die Tests laden daraus ausführbaren PHP-Code. Keine echten Konfigurationsdateien verwenden.

```sh
sh tools/check.sh
git clone https://github.com/opnsense/core.git /tmp/mv-core
npm install --prefix /tmp/mv-js --ignore-scripts --no-audit --no-fund jsdom@26.1.0
export NODE_PATH=/tmp/mv-js/node_modules
export OPNSENSE_CORE=/tmp/mv-core
for commit in 532c909592b6baa3dc690ca6c2f8fcdbdf91862b 92892df20aa292957c5609b75c0d7c2bfd29ada6
do
    git -C /tmp/mv-core checkout --detach "$commit"
    PYTHON=python3.13 sh tools/check.sh
done
```

Der folgende Lauf ruft nur die beiden öffentlichen HTTPS-Endpunkte ab. Er sendet keine Konto- oder Konfigurationsdaten. Beim Test lieferte der Katalog 564 WireGuard-Relays aus 50 Ländern, davon 512 aktiv und 564 mit stboot-Angabe true. Der Connection Check lieferte HTTP 200 und ein boolesches Feld, ohne Exit-Hostname. Dies belegt weder einen VPN-Pfad noch die Attribution eines bestimmten Exit.

```sh
MULLVAD_ONLINE=1 python3 -B -m unittest discover -s tests -p '*_live.py' -v
```

## Verbleibende Abnahme

Es stand ein Linux-Container ohne FreeBSD, OPNsense-VM, KVM-Gerät oder Testabonnement zur Verfügung. Die [Paketkommandos und Soll-Ergebnisse](Build.md) und der [Laborplan mit Clientbefehlen](Lab.md) sind vor einem Einsatz separat auszuführen. Offen bleiben insbesondere installierter Webserver mit Theme und echter Anmeldung, configd und Cron samt Upgrade/Reboot, korrekte Prüfsummen nach Paketbau, aktive PF-Regeln beider Verwaltungswege, gebundene Routerproben, tatsächliche Exit-Attribution, stummer Tunnel, Gateway-down und Rückkehr. Bei laufendem Kontrollverkehr A/B, C, DNS, IPv6, beide WANs, bestehende States, Default-Routen und den zweiten WG-Tunnel pro Szenario messen. Bis dahin lautet der praktische Schutzstatus **nicht geprüft**.

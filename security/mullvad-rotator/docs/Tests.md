# Testbericht für 0.2.0

Stand laut Testumgebung am 15. Dezember 2026. **Kein Produktivnachweis.** Getestet wurden Quellcode, temporäre Modelle, der gerenderte Inhalt der Seite, Skripte und öffentliche API-Verträge. Es gab keinen Zugriff auf eine produktive Firewall, keinen echten WireGuard-Wechsel und keinen praktischen Leak-Test.

## Kompatibilitätsmatrix

| Umfeld | Kombination | Nachweis |
|---|---|---|
| Ziel CE 26.7.11 | FreeBSD 15.1, PHP 8.5, Python 3.13 laut Buildvorgaben | VM, Paket, Laufzeit und Netzwerk offen |
| Linux x86-64, Debian 13 | Core 26.7.11, Commit `92892df20aa292957c5609b75c0d7c2bfd29ada6`, PHP 8.4.28 CLI, Phalcon 5.24.1, Python 3.13.5, Node 24.22.3, jsdom 26.1.0 | 128 Offline-Tests und 12 DOM-Tests bestanden |
| Gleiches Linux-Testsystem | Core stable/26.7, Commit `532c909592b6baa3dc690ca6c2f8fcdbdf91862b`, gleiche Werkzeuge | 128 Offline-Tests und 12 DOM-Tests bestanden |
| Plugins stable/26.7 | `79dbe8caaa0445850861a360923566638a10ec7f`, bmake unter Linux, GNU find mit BSD-Optionsanpassung, Zielwerte 26.7/85/313/amd64, Platzhalter für die Build-Revision | install und metadata in temporärem Staging. 35 Dateien einschließlich Versionsdatei. plist stimmt exakt überein. Paket-Hooks erzeugt und mit sh geprüft. Kein pkg create und keine Installation auf dem Host. |
| Öffentliche APIs unter Linux | Python 3.13.5, TLS mit Zertifikatsprüfung | 2 getrennte Online-Tests bestanden |
| Alle weiteren CE-Stände, Business Edition, CARP und HA | Kein Laufzeittest | Keine Freigabe. Unbekannte Service-Signaturen sperren das Schreiben. |

Die wiederholte Ausführung derselben Tests gegen zwei Stände zählt in der folgenden Tabelle nur einmal. Das Testprogramm entdeckt 130 Python-Testfälle. Davon sind die beiden externen Tests im Offline-Lauf absichtlich ausgenommen. Einzelne Tests starten PHP, PowerShell oder lokale HTTPS-Gegenstellen.

| Bereich | Anzahl bestanden | Geprüfte Grenzen |
|---|---:|---|
| test_selection | 38 | Feed-Schema, ungültige Zeilen, TLS, 429, Größen, Cache, dynamische Länder und Hosts, alle DE-Kombinationen, Europa/EU, Single-Hop ohne Multihop-Port, getrennte Modi bei Wiederherstellung und Auswahl, Rollen, Scoring, Messalter, Geschichte und gewichtete Auswahl |
| test_adapter | 8 | Beide Originalmodelle. Temporäre XML, native Validierung, Speichern und erneutes Einlesen, nur drei Feldänderungen. Andere Instanz unverändert. Gezielte configd-Argumente mit abgefangenem Transport. Keine laufenden Tunnel. |
| test_model | 1 | Migration und Wiederholung, Speichern, Änderung, Revisionskonflikt und Entfernen im nativen Modell |
| test_engine | 33 | Wechsel zwischen Single-Hop und Multihop, Kompatibilität mit alten Profilen, manuelle Wahl, Messauftrag, Transportfamilie, Reparatur im aktiven Modus. Passiver Start, Entwurf, Vorschau, Aktivierung, falscher Exit, externer Dienst offline, Wiederherstellung, Parallelität und begrenzte Versuche. Simulierte Prozessabbrüche an den sechs Journalphasen sowie beim Schreiben, Anwenden, Prüfen und Commit. Flüchtiger Speicher wird beim Wiederanlauf verworfen. |
| test_probes | 24 | Eingespeiste FreeBSD-Ausgaben, keine Übertragung ohne Nachweis, Zählerdifferenzen, Handshake, IPv6, Einzelausfälle, Watchdog, Grenzwerte, Uhrkorrektur, DST und Neustart |
| test_routing | 12 | Synthetische PF-Ausgaben, MVC/Legacy, A/B/C-Adressumfang, NAT, Multi-WAN, beide Skip-rules-Verhalten, DNS-Kommandos, manuelle Nachweise. curl mit geprüften lokalen TLS-Gegenstellen, PowerShell Core 7.6.9 unter Linux mit Testbefehlen. Keine echte Windows-Netzstrecke. |
| test_acl | 5 | Native Router, Session, Security, ACL und Dispatcher mit Testidentitäten und Backend-Doppel. Alle 21 Endpunkte einschließlich verbotener Rollen, HTTP-Methoden, CSRF, readonly und Eingabegrenzen |
| ui.test.cjs | 12 | Moduswahl, aktive und entworfene Einstellungen, manuelle Single-Hop-Jobs. Native PHP-Formulare und Volt mit lokaler Übersetzungshilfe gerendert, JS über jsdom und synthetische Antworten geprüft. DE/EN, Bedienung, Filter/Pagination, Text-Escaping, Fehler, manuelle Nachweise, Doppelklick |
| test_package | 7 | Abgleich der Paketversion und Anleitungen. Temporäre Paket-Hooks, Shell-Syntax, zentrale Sperre, Upgrade/Entfernung, Wartungsmodus, Cron und Boot-Hook |

[Einzelne Testnamen und Ergebnisse](Test-results.txt) sind den Testläufen entnommen. Offline wird keine Mullvad-Verbindung benötigt. Die verwendeten Relay-Daten und Instanzen sind synthetisch. Keine fiktiven Werte werden in den Produktivcode geladen.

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

Der folgende Lauf ruft nur die beiden öffentlichen HTTPS-Endpunkte ab. Er sendet keine Konto- oder Konfigurationsdaten. Beim Test lieferte der Katalog 564 WireGuard-Relays aus 50 Ländern, davon 512 aktiv und keine verworfene Zeile. Der Connection Check lieferte HTTP 200 und ein boolesches Feld, ohne Exit-Hostname. Dies belegt weder einen VPN-Pfad noch die Attribution eines bestimmten Exit.

```sh
MULLVAD_ONLINE=1 python3 -B -m unittest discover -s tests -p '*_live.py' -v
```

## Verbleibende Abnahme

Es stand ein Linux-Container ohne FreeBSD, OPNsense-VM, KVM-Gerät oder Testabonnement zur Verfügung. Die [Paketkommandos und Soll-Ergebnisse](Build.md) und der [Laborplan mit Clientbefehlen](Lab.md) sind vor einem Einsatz separat auszuführen. Offen bleiben insbesondere installierter Webserver mit Theme und echter Anmeldung, configd und Cron samt Upgrade/Reboot, korrekte Prüfsummen nach Paketbau, aktive PF-Regeln beider Verwaltungswege, gebundene Routerproben, tatsächliche Exit-Attribution, stummer Tunnel, Gateway-down und Rückkehr. Bei laufendem Kontrollverkehr A/B, C, DNS, IPv6, beide WANs, bestehende States, Default-Routen und den zweiten WG-Tunnel pro Szenario messen. Bis dahin lautet der praktische Schutzstatus **nicht geprüft**.

# Optionale Mullvad-Hilfen

Unter **VPN → Mullvad Rotator → Profile** stehen der lokale Abgleich und der DNS-Rechner zur Verfügung. Beide arbeiten ausschließlich im Browser. Die getrennte Funktion [Neuen WireGuard-Tunnel anlegen](GUI.md) speichert nach Bestätigung auch den privaten Schlüssel in der nativen WireGuard-Konfiguration.

## Eine WireGuard-Datei einem vorhandenen Tunnel zuordnen

1. Einen funktionierenden Mullvad-Tunnel mit eigener OPNsense-Instanz, aktivem exklusivem Peer, **Disable Routes** und zugewiesenem Interface vorbereiten. WireGuard muss aktiviert sein. Nach Änderungen in OPNsense die Seite neu laden.
2. Unter **Server und Länder** den Katalog abrufen. Dann ein **Neues Profil** oder einen noch inaktiven Entwurf öffnen. Die Hilfe steht auf unterstützten Einzel-Firewalls mit aktuellem Katalog und sicherem Browserkontext (HTTPS) zur Verfügung.
3. **Optional · WireGuard-Einstellungen importieren** öffnen. Eine lokale Textdatei mit der Endung `.conf` auswählen. Am besten zuvor eine **bereinigte Kopie** im eigenen Editor anlegen. Nur die folgenden drei Zeilen werden benötigt. Die Platzhalter durch die bereits vorhandenen Werte aus dem Abschnitt `[Peer]` ersetzen.

   ```ini
   [Peer]
   PublicKey = <öffentlicher Peer-Schlüssel des Servers>
   Endpoint = <numerische Serveradresse>:<UDP-Port>
   ```

   Bei IPv6 lautet die übliche Schreibweise `[IPv6-Adresse]:Port`. Auch das Format des Mullvad-Generators ohne Klammern wird erkannt. Zulässig sind genau ein Peer, eine Endpoint-Zeile und ein öffentlicher Peer-Schlüssel. Die Dateigröße ist auf 64 KiB begrenzt. Keine ZIP-Archive oder Hostnamen verwenden.

4. Vorgeschlagene Instanz und Peer anhand beider UUIDs prüfen. Die äußere IP-Familie und Single-Hop bzw. Multihop werden aus der Übereinstimmung mit dem bestehenden Peer ermittelt. **In Entwurf übernehmen** und die Rückfrage bestätigen. Dies setzt die lokale Auswahl für Instanz, Peer, zugewiesenes Interface, Transportfamilie und Modus. Bei anderer Instanz oder Zuweisung müssen die Gateways für den Entwurf erneut gewählt werden.
5. Die bisherigen Länderlisten bleiben erhalten. Nur wenn ausdrücklich angekreuzt, wird die Positivliste der jeweiligen Rolle auf das erkannte Land beschränkt. Im Single-Hop bleibt die inaktive Exit-Auswahl unberührt. Bei Länderkonflikten ist das Kästchen gesperrt. Enge Länderlisten können einen planmäßigen Wechsel verhindern. Einzelserver-, Eigentums-, Betreiber- und weitere Filter weiterhin prüfen.
6. Quellalias, lokale Ziele, Gateways, WANs und IPv6-Richtlinie kontrollieren. **Entwurf speichern**, anschließend [Routing prüfen](Routing.md), den [Labortest](Lab.md) dokumentieren und eine **Vorschau** erstellen. Die Auswahl der nächsten Verbindung richtet sich nach den Profilregeln. Der gefundene Server wird nicht festgeschrieben. Eine Aktivierung erfordert weiterhin die ausdrückliche Bestätigung und eine erfolgreiche Prüfung.

### Datenschutz und Grenzen des Abgleichs

Der Browser liest die ausgewählte Datei lokal in einen temporären Puffer. Ausgewertet werden nur die öffentlichen Felder `PublicKey` und `Endpoint` des Peer-Abschnitts. Der Vergleich nutzt SHA-256 über die normalisierte öffentliche Endpoint-Adresse, den Port und den öffentlichen Peer-Schlüssel, jeweils durch `|` getrennt. Das Inventar liefert diesen Vergleichswert nur zu mit dem Mullvad-Katalog identifizierten Peers. Der Abgleich verifiziert keine private Geräteidentität und keine Kontoberechtigung.

Dateiname, Dateitext, Schlüssel und lokaler Vergleichswert werden durch den Import weder hochgeladen noch in den Entwurf, das Protokoll oder den Browserspeicher geschrieben. Die Anwendung überschreibt ihren temporären Dateipuffer nach dem Vergleich. Browser, Erweiterungen oder Betriebssystem können Kopien behalten. Deshalb ist die bereinigte Kopie auf einem vertrauenswürdigen Administrationsgerät vorzuziehen. Die Hilfe installiert keine Schlüssel, führt keine Befehle aus und ändert weder native WireGuard-Felder noch DNS oder Routen.

Bei **Kein eindeutiger aktiver Treffer** die native Zuordnung und den aktuellen Server prüfen. Eine ältere Konfiguration kann nach einer Rotation auf einen anderen Endpoint zeigen. Ein gemeinsam verwendeter Peer, ein zweiter aktiver Peer, nicht übernommene WireGuard-Änderungen, inaktive Relays oder eine mehrdeutige Zuordnung verhindern die Übernahme. Bei bestehenden aktiven Profilen, auch wenn pausiert, bleibt der Import geschlossen. Die manuelle Auswahl bleibt verfügbar.

## DNS-Filter für geschützte Geräte

**Optional · Mullvad-DNS-Filter** berechnet eine VPN-interne IPv4-Adresse aus den gewählten Kategorien. Ohne Auswahl wird keine Adresse vorgeschlagen. Die Auswahl ist flüchtig. **Adresse kopieren** übernimmt nur diese Adresse in die Zwischenablage. Bei einem gespeicherten Entwurf mit aktivem WG-Gateway erscheinen zusätzlich die Regelvorschläge für jedes Quellinterface.

| Filter | Wert |
| --- | ---: |
| Werbung | 1 |
| Tracker | 2 |
| Malware | 4 |
| Erwachseneninhalte | 8 |
| Glücksspiel | 16 |
| Soziale Medien | 32 |

Die Summe ergibt das letzte Oktett im Muster `100.64.0.<Summe>`. Werbung, Tracker und Malware ergeben beispielsweise `100.64.0.7`. Alle sechs Filter zusammen ergeben `100.64.0.63`. Die Filter arbeiten auf Domain-Ebene und können erwünschte Ziele blockieren oder Inhalte übersehen.

### DNS ausfallsicher einrichten

- Vorher Konflikte mit vorhandenen Routen, Provider-CGNAT und anderen Netzen im Bereich `100.64.0.0/10` ausschließen. Die Berechnung belegt keine Erreichbarkeit. Die Adresse ausschließlich **durch den vorgesehenen Tunnel** verwenden.
- Die [DNS-Regeln](Routing.md) zuerst einrichten. Für den geschützten Quellalias vor allgemeinen lokalen Ausnahmen TCP und UDP 53 zum gewählten DNS-Ziel über das WG-Gateway mit **Set local tag** zulassen. Direkt darunter eine unabhängige Sperre für dasselbe Ziel und dieselben Quellen anlegen. Auf allen direkten Uplinks ausgehend das Tag sperren. Lokale Segmentierung beibehalten.
- Nur den geschützten Geräten, etwa A und B, per lokaler Konfiguration oder eigener DHCP-Zuordnung die geprüfte Adresse geben. Kontrollgerät C und globale Firewall-DNS-Einstellungen unverändert lassen. Die IPv4-Adresse deckt DNS über IPv6, andere Resolver, DoT oder browserinternes DoH nicht automatisch ab.
- DNS-Verkehr und Pfad im [Praxistest](Lab.md) vor, während und nach beiden Ausfallszenarien prüfen. Die bereits eingestellten DNS-Server dokumentieren, damit die Änderung gezielt rückgängig gemacht werden kann.

## English operator summary

Under **VPN → Mullvad Rotator → Profiles**, both helpers are optional and collapsed. The browser can compare one local WireGuard peer against a dedicated, existing, active native peer using the current relay catalogue. Use HTTPS and a redacted `.conf` containing only `[Peer]`, `PublicKey` and `Endpoint` with a literal address and port. The maximum size is 64 KiB. No file data or keys are uploaded. The match identifies a public server tuple. It cannot verify the device's private identity. Review the UUIDs and confirm **Use in draft**. Only the unsaved binding, interface, outer family and mode change. Reselect gateways if the binding changes. A separate checkbox can narrow eligible countries. Save, review routing, test and preview before activation.

**Optional · Mullvad DNS filters** calculates one of 63 internal VPN resolver addresses locally. Selection is temporary. Check for overlap with carrier or local networks before using the result. Route TCP and UDP port 53 to this address only from protected clients through the dedicated WireGuard gateway with its tag, followed by an independent block before local exceptions. Block tagged traffic on every WAN. Test DNS, IPv6 and failure handling on clients. No automatic DNS or firewall edits are made.

## Quellen

- [Mullvad wg-tools, Erzeugung der Konfigurationsdateien](https://github.com/mullvad/wg-tools/blob/c85b7ed35bdb6e0bd38fa24481819088fa6a68c5/wg-mullvad.py#L133-L180)
- [Mullvad, alle 63 VPN-internen DNS-Filterkombinationen](https://github.com/mullvad/dns-blocklists/blob/600cf7fa26fb9996c22e6c9df93831726f2511b1/COMBINATIONS.md)
- [Mullvad, Filterlisten und Einstellung der öffentlichen verschlüsselten DNS-Server](https://github.com/mullvad/dns-blocklists/blob/600cf7fa26fb9996c22e6c9df93831726f2511b1/README.md)

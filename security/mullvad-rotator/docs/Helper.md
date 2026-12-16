# Was macht das Hilfsprogramm?

**Für die normale Rotation mit einem oder zwei Servern brauchst du es nicht.** `mullvad-rotator-pq` ist ein separates Programm aus diesem Community-Projekt. Es handelt zusätzliche Schlüssel für die experimentelle Quantenresistenz aus. Die Funktion ist standardmäßig aus. Beim [Live-Test mit 0.5.1](Tests.md) funktionierten der Schlüsselaustausch mit beiden Servern, die HTTPS-Prüfung und der IPv4-Ausfalltest für einen Client. Bitte nur im isolierten Labor testen.

[Quellcode von 0.5.1 ansehen](https://github.com/Ssakalis/opnsense-plugins/tree/a85779ad3bf54a645882886233eed07dec8f660d/security/mullvad-rotator/pq) · [Signiertes Release](https://github.com/Ssakalis/opnsense-plugins/releases/tag/opnsense-stable-a85779ad3bf54a645882886233eed07dec8f660d) · [English](Helper.en.md)

## Was passiert bei der Installation?

Nach deiner Bestätigung lädt der Rotator das passende Paket aus der signierten Quelle. Er prüft unter anderem Version, Plattform, Quellstand und Dateiliste. Das Paket enthält die ausführbare Datei `/usr/local/libexec/mullvad-rotator-pq` und die Lizenzhinweise `NOTICES.txt`. Es richtet keinen eigenen Autostart ein. Die Installation lässt das Profil und den laufenden Tunnel unverändert.

Zum Abschluss der Installation über das Profil startet der Rotator den Helfer als root mit `version`. Beim Öffnen der Übersicht kann er diese Prüfung wiederholen, auch bei ausgeschalteter Quantenresistenz. Im veröffentlichten Code gibt dieser Aufruf nur die Schnittstellenkennung `mvr-pq-1` aus. Er liest keinen privaten Schlüssel und öffnet keine Netzwerkverbindung.

## Warum benötigt es root?

Erst für den Verbindungsaufbau mit aktivierter Option liest der Helfer die lokale WireGuard-Datei der ausgewählten Instanz einschließlich des privaten Geräteschlüssels. Er braucht diesen Schlüssel, um sich über WireGuard bei Mullvad auszuweisen. Nach erneuter Prüfung durch den Rotator übergibt er die neuen Sitzungsschlüssel lokal an `wg setconf`. Diese Rechte erlauben ihm, die laufende Verbindung zu ändern.

**Welche Daten verlassen die Firewall?** Der Helfer kontaktiert die ausgewählten Mullvad-Server über UDP-Port 51820. Über einen temporären WireGuard-Tunnel sendet er an den Konfigurationsdienst `10.64.0.1:1337` die öffentlichen Schlüssel des Geräts, der Sitzung und des Schlüsselaustauschs mit ML-KEM-1024. Der private Geräteschlüssel bleibt auf der Firewall. Der Helfer enthält keine eigene Telemetrie.

- **Ein Server.** Nach der Übergabe der Schlüssel beendet sich der Helfer.
- **Multihop.** Der Helfer erreicht den Ausstieg über den Einstieg. Jeder Server erhält einen eigenen zusätzlichen Schlüssel. Beide sehen dieselben öffentlichen Geräte- und Sitzungsschlüssel und können die Anfragen einander zuordnen. Der Helfer bleibt für die Sitzung aktiv und leitet verschlüsselte WireGuard-Pakete über eine lokale UDP-Verbindung auf `127.0.0.1` weiter.

Bei einem Fehler kann der Internetzugang des Testgeräts gesperrt bleiben. Vor dem Entfernen des Helfers die Option in allen betroffenen Profilen ausschalten, die Änderung übernehmen und die normale Verbindung prüfen. [Einrichtung und Rückkehr zu WireGuard](GUI.md#quantenresistenz-im-labor)

## Wie kann ich das prüfen?

Der öffentliche Code zeigt die [Paketinstallation](https://github.com/Ssakalis/opnsense-plugins/blob/a85779ad3bf54a645882886233eed07dec8f660d/security/mullvad-rotator/src/opnsense/scripts/MullvadRotator/companion.py), den [Aufruf durch den Rotator](https://github.com/Ssakalis/opnsense-plugins/blob/a85779ad3bf54a645882886233eed07dec8f660d/security/mullvad-rotator/src/opnsense/scripts/MullvadRotator/quantum.py), den [Schlüsselaustausch](https://github.com/Ssakalis/opnsense-plugins/blob/a85779ad3bf54a645882886233eed07dec8f660d/security/mullvad-rotator/pq/exchange.go) und die [Übergabe an WireGuard](https://github.com/Ssakalis/opnsense-plugins/blob/a85779ad3bf54a645882886233eed07dec8f660d/security/mullvad-rotator/pq/main.go). Die Links zeigen den Quellstand von Stable 0.5.1 unter der [BSD-2-Clause-Lizenz](https://github.com/Ssakalis/opnsense-plugins/blob/a85779ad3bf54a645882886233eed07dec8f660d/security/mullvad-rotator/LICENSE).

**Vor der Installation** kannst du das Paket `mullvad-rotator-pq-0.5.1.pkg` aus dem Release herunterladen und seine SHA-256-Prüfsumme mit `sha256 -q mullvad-rotator-pq-0.5.1.pkg` auf FreeBSD vergleichen.

`522b3fc98498abd6c7db8a9a66943edce9cb2582bd8d32c4f2cfb27c8c75b46d`

Auf einer Firewall mit installiertem Paket zeigen diese Befehle die Version, die Dateien und ihre Integrität. Sie starten den Helfer nicht.

```sh
pkg info mullvad-rotator-pq
pkg info -l mullvad-rotator-pq
pkg check -s mullvad-rotator-pq
sha256 -q /usr/local/libexec/mullvad-rotator-pq
```

**SHA-256 der ausführbaren Datei** für Stable 0.5.1 auf FreeBSD amd64

`a860a1e73c97f90b00f4d9b3f47057f285a4cfa5afb619c11ec718b1464384c8`

Der Wert gilt nur für die entpackte Datei dieser Version. Bei einer Abweichung die Installation abbrechen. Falls der Helfer bereits installiert ist, den Rotator erst nach Klärung wieder öffnen. Die Prüfsummen ergänzen die [Signaturprüfung mit unabhängig bestätigtem Schlüssel](../README.md#installation-aus-dem-stable-kanal). [So lässt sich der Helfer selbst bauen](Build.md#optional-freebsd-helper) · [Build auf GitHub](https://github.com/Ssakalis/opnsense-plugins/blob/a85779ad3bf54a645882886233eed07dec8f660d/.github/workflows/quantum.yml)

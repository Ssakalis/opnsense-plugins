# Was macht das Hilfsprogramm?

**Für die normale Rotation mit einem oder zwei Servern brauchst du es nicht.** `mullvad-rotator-pq` ist ein separates Programm aus diesem Community-Projekt. Es handelt zusätzliche Schlüssel für die experimentelle Quantenresistenz aus. Die Funktion ist standardmäßig aus. Beim [Live-Test mit 0.5.0](Tests.md) gelang der Schlüsselaustausch mit beiden Servern. Die anschließende HTTPS-Prüfung scheiterte bei MTU 1280. Bitte nur im isolierten Labor testen.

[Quellcode von 0.5.0 ansehen](https://github.com/Ssakalis/opnsense-plugins/tree/2c2387f2b66195d7d4386b5de1eff5fd4805a1fe/security/mullvad-rotator/pq) · [Signiertes Release](https://github.com/Ssakalis/opnsense-plugins/releases/tag/opnsense-stable-2c2387f2b66195d7d4386b5de1eff5fd4805a1fe) · [English](Helper.en.md)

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

Der öffentliche Code zeigt die [Paketinstallation](https://github.com/Ssakalis/opnsense-plugins/blob/2c2387f2b66195d7d4386b5de1eff5fd4805a1fe/security/mullvad-rotator/src/opnsense/scripts/MullvadRotator/companion.py), den [Aufruf durch den Rotator](https://github.com/Ssakalis/opnsense-plugins/blob/2c2387f2b66195d7d4386b5de1eff5fd4805a1fe/security/mullvad-rotator/src/opnsense/scripts/MullvadRotator/quantum.py), den [Schlüsselaustausch](https://github.com/Ssakalis/opnsense-plugins/blob/2c2387f2b66195d7d4386b5de1eff5fd4805a1fe/security/mullvad-rotator/pq/exchange.go) und die [Übergabe an WireGuard](https://github.com/Ssakalis/opnsense-plugins/blob/2c2387f2b66195d7d4386b5de1eff5fd4805a1fe/security/mullvad-rotator/pq/main.go). Die Links zeigen den Quellstand von Stable 0.5.0 unter der [BSD-2-Clause-Lizenz](https://github.com/Ssakalis/opnsense-plugins/blob/2c2387f2b66195d7d4386b5de1eff5fd4805a1fe/security/mullvad-rotator/LICENSE).

**Vor der Installation** kannst du das Paket `mullvad-rotator-pq-0.5.0.pkg` aus dem Release herunterladen und seine SHA-256-Prüfsumme mit `sha256 -q mullvad-rotator-pq-0.5.0.pkg` auf FreeBSD vergleichen.

`cb5cb7729240b1eb90dbd98f42887d8838ab05eee8c801eb084ad0b816e40566`

Auf einer Firewall mit installiertem Paket zeigen diese Befehle die Version, die Dateien und ihre Integrität. Sie starten den Helfer nicht.

```sh
pkg info mullvad-rotator-pq
pkg info -l mullvad-rotator-pq
pkg check -s mullvad-rotator-pq
sha256 -q /usr/local/libexec/mullvad-rotator-pq
```

**SHA-256 der ausführbaren Datei** für Stable 0.5.0 auf FreeBSD amd64

`a860a1e73c97f90b00f4d9b3f47057f285a4cfa5afb619c11ec718b1464384c8`

Der Wert gilt nur für die entpackte Datei dieser Version. Bei einer Abweichung die Installation abbrechen. Falls der Helfer bereits installiert ist, den Rotator erst nach Klärung wieder öffnen. Die Prüfsummen ergänzen die [Signaturprüfung mit unabhängig bestätigtem Schlüssel](../README.md#installation-aus-dem-stable-kanal). [So lässt sich der Helfer selbst bauen](Build.md#optional-freebsd-helper) · [Build auf GitHub](https://github.com/Ssakalis/opnsense-plugins/blob/2c2387f2b66195d7d4386b5de1eff5fd4805a1fe/.github/workflows/quantum.yml)

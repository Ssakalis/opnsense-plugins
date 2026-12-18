# Was macht das Hilfsprogramm?

**Für die normale Rotation mit einem oder zwei Servern brauchst du es nicht.** `mullvad-rotator-pq` ist ein separates Programm aus diesem Community-Projekt. Es handelt zusätzliche Schlüssel für die experimentelle Quantenresistenz aus. Die Funktion ist standardmäßig aus. Bitte nur im isolierten Labor testen.

**Ab 0.6.0** aktiviert ein Schalter ML-KEM-1024 und HQC-256 gemeinsam. Der Helfer kombiniert die Ergebnisse beider Verfahren für jeden Server zu einem Zusatzschlüssel. Er folgt dabei dem [Protokoll der Mullvad-App](https://github.com/mullvad/mullvadvpn-app/tree/main/talpid-tunnel-config-client). Liefert ein Server nur einen der beiden benötigten Werte, bricht der Helfer die Aushandlung ab. Eine laufende Sitzung aus 0.5.x muss neu ausgehandelt werden.

[Quellcode von 0.6.3](https://github.com/Ssakalis/opnsense-plugins/tree/e6f7135bbf35fd0e6f7fe5d5b0ae099288d4191f/security/mullvad-rotator/pq) · [Stable 0.6.3](https://github.com/Ssakalis/opnsense-plugins/releases/tag/opnsense-stable-e6f7135bbf35fd0e6f7fe5d5b0ae099288d4191f) · [Testbericht](Tests.md) · [English](Helper.en.md)

## Was passiert bei der Installation?

Nach deiner Bestätigung lädt der Rotator das passende Paket aus der signierten Quelle. Er prüft unter anderem Version, Plattform, Quellstand und Dateiliste. Das Paket enthält die ausführbare Datei `/usr/local/libexec/mullvad-rotator-pq` und die Lizenzhinweise für den [Projektcode](../LICENSE) und die eingebundenen Komponenten in `NOTICES.txt`. Es richtet keinen eigenen Autostart ein. Die Installation lässt das Profil und den laufenden Tunnel unverändert.

### Paketstatus und Nachprüfung ab 0.6.5

Nach Installation oder Aktualisierung beider Pakete Version, ABI, `product_hash` und `product_tree` mit demselben signierten Release vergleichen. Die Automatik pausiert und den Kill Switch aktiviert lassen. Bei ausstehender Prüfung unter **VPN → Mullvad Rotator → Profile → Quantenresistenz → Paket erneut prüfen** mit Konfigurations- und Firmware-Rechten bestätigen. Erst bei **Paket verifiziert** das PQ-Profil wieder aufnehmen. Laufende Sitzung und Clientpfad separat prüfen.

| Anzeige | Nächster Schritt |
| --- | --- |
| Hilfsprogramm fehlt | Für normalen WireGuard-Betrieb nichts tun. Für einen PQ-Labortest bei Bedarf die Installation separat bestätigen. |
| Installation unterbrochen | Laufenden Auftrag abwarten. Fehlen nach einem abgebrochenen Installationsversuch sowohl Paketregistrierung als auch Dateien, über **Hilfsprogramm installieren** ausdrücklich einen neuen Versuch aus der vertrauenswürdigen signierten Quelle bestätigen. |
| Installation unvollständig | Dateien und Prüfstatus erhalten. Die Teilinstallation vor der Nachprüfung untersuchen und reparieren. |
| Manuelle Installation · nur im Labor | Nur für eine lokale, unregistrierte Programmdatei ohne Paketspuren. Herkunft selbst prüfen. Die Datei muss root gehören, ausführbar und vor Schreibzugriffen anderer geschützt sein. |
| Paketprüfung nicht abgeschlossen | Einen laufenden Auftrag abwarten. Nach einem Abbruch den installierten Stand kontrollieren und **Paket erneut prüfen** wählen. |
| Paket noch nicht verifiziert | Nach einem gemeinsamen Upgrade oder einer Installation außerhalb der GUI das Paketpaar kontrollieren und **Paket erneut prüfen** wählen. |
| Paket verifiziert | Vor jeder neuen PQ-Aushandlung prüft der Rotator die Dateibindung und den SHA-256-Wert des Programms erneut. |
| Paket inkompatibel oder Prüfung fehlgeschlagen | Beide Pakete, Dateien und Herkunft prüfen. Abweichungen manuell aus vertrauenswürdiger Quelle beheben. Erst dann **Paket erneut prüfen** wählen. |

Vor `pkg add` setzt der Rotator einen dauerhaften Sperrvermerk. Zur Freigabe müssen Paketzuordnung, Version, ABI, Commit, Quellbaum, Dateiliste, `pkg check -s` und beide SHA-256-Werte stimmen. Erst dann ruft der Rotator als root `version` auf und erwartet `mvr-pq-2`. Dieser Aufruf öffnet keine Netzwerkverbindung und liest keinen privaten Schlüssel. Nur bei manueller Laborinstallation kann die Übersicht den lokalen Protokolltest nach Prüfung von Dateisicherheit und Paketzuordnung wiederholen.

Ein ungeklärter oder fehlgeschlagener Vorgang sperrt weitere PQ-Aufrufe auch nach Neustart. Das Update startet keine Installation und ändert keinen Tunnel. **Paket erneut prüfen** führt weder Download noch Neuinstallation aus. Ein bestehendes PQ-Profil wechselt bei einem Fehler nicht selbstständig auf gewöhnliches WireGuard.

### Unterbrochene Installation ab 0.6.6 beheben

Den unabhängigen Managementzugang verwenden, den laufenden Auftrag abwarten und betroffene Clients offline halten. Die Paketzuordnung an der lokalen Konsole prüfen.

```sh
pkg query '%n %v %q %At=%Av' os-mullvad-rotator mullvad-rotator-pq
pkg info -l mullvad-rotator-pq
pkg which /usr/local/libexec/mullvad-rotator-pq
pkg which /usr/local/share/doc/mullvad-rotator-pq/NOTICES.txt
```

Bei fehlender Registrierung können die Abfragen fehlschlagen. Beide Dateipfade separat prüfen. Ein Datenbankfehler belegt kein fehlendes Paket. Nur bei dokumentiertem Installationsversuch ohne Registrierung und ohne Dateien steht **Hilfsprogramm installieren** erneut zur Verfügung. Beim neuen Versuch prüft der Rotator die signierte Paketquelle und das passende Paketpaar von Grund auf. Eine reine Nachprüfung kann diesen Versuch nicht auslösen.

Bei unvollständigen Dateien, unklarer Zuordnung oder einem mehrdeutigen älteren Prüfvermerk das [signierte Paketpaar](../../../distribution/README.md#5-register-install-and-update-in-opnsense) kontrollieren und die passende Installation administrativ wiederherstellen. Keine fremden Dateien überschreiben, keine Sperrvermerke löschen und den Helfer nicht zur Diagnose ausführen. Bei unklarer Herkunft abbrechen und einen konsistenten isolierten Snapshot wiederherstellen. Nach der Reparatur die Seite neu laden und **Paket erneut prüfen** bestätigen.

## Warum benötigt es root?

Erst für den Verbindungsaufbau mit aktivierter Option liest der Helfer die lokale WireGuard-Datei der ausgewählten Instanz einschließlich des privaten Geräteschlüssels. Er braucht diesen Schlüssel, um sich über WireGuard bei Mullvad auszuweisen. Nach erneuter Prüfung durch den Rotator übergibt er die neuen Sitzungsschlüssel lokal an `wg setconf`. Diese Rechte erlauben ihm, die laufende Verbindung zu ändern.

**Welche Daten verlassen die Firewall?** Der Helfer kontaktiert die ausgewählten Mullvad-Server über UDP-Port 51820. Über einen temporären WireGuard-Tunnel sendet er an den Konfigurationsdienst `10.64.0.1:1337` die öffentlichen Schlüssel des Geräts und der Sitzung sowie die öffentlichen Schlüssel für ML-KEM-1024 und HQC-256. Der private Geräteschlüssel bleibt auf der Firewall. Der Helfer enthält keine eigene Telemetrie.

- **Ein Server.** Nach der Übergabe der Schlüssel beendet sich der Helfer.
- **Multihop.** Der Helfer erreicht den Ausstieg über den Einstieg. Jeder Server erhält einen eigenen zusätzlichen Schlüssel. Beide sehen dieselben öffentlichen Geräte- und Sitzungsschlüssel und können die Anfragen einander zuordnen. Der Helfer bleibt für die Sitzung aktiv und leitet verschlüsselte WireGuard-Pakete über eine lokale UDP-Verbindung auf `127.0.0.1` weiter.

Ab 0.6.1 stellt der Rotator bei Multihop mit Quantenresistenz die MTU des laufenden Tunnels auf 1280 Byte. Die in WireGuard gespeicherte MTU bleibt unverändert.

Bei einem Fehler kann der Internetzugang des Testgeräts gesperrt bleiben. Vor dem Entfernen des Helfers die Option in allen betroffenen Profilen ausschalten, die Änderung übernehmen und die normale Verbindung prüfen. [Einrichtung und Rückkehr zu WireGuard](GUI.md#quantenresistenz-im-labor)

## Wie kann ich das prüfen?

Wähle das [Release](https://github.com/Ssakalis/opnsense-plugins/releases) mit derselben Paketversion und demselben Commit wie deine Installation. Das folgende Beispiel und die Prüfsummen gelten nur für Stable 0.6.3.

Den genauen Quellstand findest du im Quellarchiv des [Stable 0.6.3](https://github.com/Ssakalis/opnsense-plugins/releases/tag/opnsense-stable-e6f7135bbf35fd0e6f7fe5d5b0ae099288d4191f) mit dem Paket `mullvad-rotator-pq-0.6.3.pkg` unter `security/mullvad-rotator/pq`. Für den [Schlüsselaustausch](https://github.com/Ssakalis/opnsense-plugins/blob/e6f7135bbf35fd0e6f7fe5d5b0ae099288d4191f/security/mullvad-rotator/pq/exchange.go) nutzt der Helfer Go mit `crypto/mlkem` und den [mitgelieferten HQC-Code von PQClean](https://github.com/Ssakalis/opnsense-plugins/tree/e6f7135bbf35fd0e6f7fe5d5b0ae099288d4191f/security/mullvad-rotator/pq/internal/hqc). Außerdem kannst du die [Paketinstallation](https://github.com/Ssakalis/opnsense-plugins/blob/e6f7135bbf35fd0e6f7fe5d5b0ae099288d4191f/security/mullvad-rotator/src/opnsense/scripts/MullvadRotator/companion.py), den [Aufruf durch den Rotator](https://github.com/Ssakalis/opnsense-plugins/blob/e6f7135bbf35fd0e6f7fe5d5b0ae099288d4191f/security/mullvad-rotator/src/opnsense/scripts/MullvadRotator/quantum.py) und die [Übergabe an WireGuard](https://github.com/Ssakalis/opnsense-plugins/blob/e6f7135bbf35fd0e6f7fe5d5b0ae099288d4191f/security/mullvad-rotator/pq/main.go) prüfen. Die Links zeigen auf den genauen Quellstand von 0.6.3.

Gleiche den SHA-256-Wert des Downloads mit dem Eintrag unter `files` im signaturgeprüften Manifest `release.json` dieses Releases ab. Dazu den [Fingerabdruck des Schlüssels unabhängig bestätigen](../README.md#installation-aus-dem-stable-kanal).

```sh
sha256 -q mullvad-rotator-pq-0.6.3.pkg
```

Auf einer Firewall mit installiertem Paket zeigen diese Befehle die Version, die Dateien und ihre Integrität. Sie starten den Helfer nicht.

```sh
pkg info mullvad-rotator-pq
pkg info -l mullvad-rotator-pq
pkg check -s mullvad-rotator-pq
sha256 -q /usr/local/libexec/mullvad-rotator-pq
```

Bei einer Abweichung die Installation abbrechen und den Rotator erst nach Klärung wieder öffnen. [So lässt sich der Helfer selbst bauen](Build.md#optional-freebsd-helper)

### SHA-256 für Stable 0.6.3 auf FreeBSD amd64

- Paket `mullvad-rotator-pq-0.6.3.pkg` · `513e2597d41527c4cb7fe70a065ecb475dd16a9c70de61b66f72a58fec2b1973`
- Entpackte Programmdatei · `e728541e9d2cb36297658fa619fc6ef071914203cd2442d91fc5584e3a8720b5`

### Archivierte Prüfsummen für 0.6.2

[Stable 0.6.2](https://github.com/Ssakalis/opnsense-plugins/releases/tag/opnsense-stable-44618d9303c7ccd4299f8889994a441730779e30) · Quellcode [0.6.2](https://github.com/Ssakalis/opnsense-plugins/tree/44618d9303c7ccd4299f8889994a441730779e30/security/mullvad-rotator/pq)

Die ausführbare Datei ist mit der in 0.6.1 identisch. Die Pakete haben unterschiedliche Prüfsummen, weil sie die jeweilige Version und den Quellstand enthalten.

- Paket `mullvad-rotator-pq-0.6.2.pkg` · `7081639fa21c209538008d2a633720a3c5b1797885d91107b4d2bd98d3c3bed9`
- Entpackte Programmdatei · `e728541e9d2cb36297658fa619fc6ef071914203cd2442d91fc5584e3a8720b5`

### Archivierte Prüfsummen für 0.6.1

[Stable 0.6.1](https://github.com/Ssakalis/opnsense-plugins/releases/tag/opnsense-stable-9efdfdafb3c62fbd4b074af6c1e31df7b01f68c5)

Drei FreeBSD-Builds und das installierte Hilfsprogramm stimmten bytegenau überein. Im [Live-Test mit 0.6.1](Tests.md#live-test-mit-061) funktionierten Single-Hop und Multihop mit beiden Verfahren.

- Paket `mullvad-rotator-pq-0.6.1.pkg` · `65b128de88c94686084acb091f450d868cb9051af3fb3021d2ffacb1841eb304`
- Entpackte Programmdatei · `e728541e9d2cb36297658fa619fc6ef071914203cd2442d91fc5584e3a8720b5`

### Archivierte Prüfsummen für 0.6.0

[Stable 0.6.0](https://github.com/Ssakalis/opnsense-plugins/releases/tag/opnsense-stable-c92eb359cdeb3d1001972b1021ecf8cd2dd90e31) · Quellcode [0.6.0](https://github.com/Ssakalis/opnsense-plugins/tree/c92eb359cdeb3d1001972b1021ecf8cd2dd90e31/security/mullvad-rotator/pq)

- Paket `mullvad-rotator-pq-0.6.0.pkg` · `f948b0a903023f1ce0a72819babce69e597228bc92812a9a8dfdf57d63dbec23`
- Entpackte Programmdatei · `e728541e9d2cb36297658fa619fc6ef071914203cd2442d91fc5584e3a8720b5`

### Archivierte Prüfsummen nur für Stable 0.5.1

[Quellcode von 0.5.1](https://github.com/Ssakalis/opnsense-plugins/tree/a85779ad3bf54a645882886233eed07dec8f660d/security/mullvad-rotator/pq) · [Signiertes Release 0.5.1](https://github.com/Ssakalis/opnsense-plugins/releases/tag/opnsense-stable-a85779ad3bf54a645882886233eed07dec8f660d)

Der [Live-Test mit 0.5.1](Tests.md#live-test-mit-051) prüfte ausschließlich ML-KEM-1024. Diese SHA-256-Werte gelten nur für dieses Release auf FreeBSD amd64.

- Paket `mullvad-rotator-pq-0.5.1.pkg` · `522b3fc98498abd6c7db8a9a66943edce9cb2582bd8d32c4f2cfb27c8c75b46d`
- Entpackte Programmdatei · `a860a1e73c97f90b00f4d9b3f47057f285a4cfa5afb619c11ec718b1464384c8`

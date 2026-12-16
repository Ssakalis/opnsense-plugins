# WireGuard-Adapter für OPNsense Community

## Prüfumfang und Zielstände

Stand der Recherche am 15. Dezember 2026 war die CE-Linie 26.7. In den
[Core-Tags](https://github.com/opnsense/core/tags) war 26.7.11 der neueste
stabile CE-Tag, 27.1 erschien dort als Vorschau. Die
[Build-Vorgaben](https://github.com/opnsense/tools/blob/e5ba29b1bcd55cb89a4587d5790dbebc0d9f9856/config/26.7/build.conf)
nennen FreeBSD 15.1, PHP 8.5 und Python 3.13. Die tatsächlich installierten
Revisionen sind vor dem Labortest zu protokollieren.

| Quelle | Commit | Tatsächliche Prüfung |
| --- | --- | --- |
| [Core stable/26.7](https://github.com/opnsense/core/tree/532c909592b6baa3dc690ca6c2f8fcdbdf91862b) | 532c909592b6baa3dc690ca6c2f8fcdbdf91862b | Codeanalyse und Offline-Test der Originalmodelle |
| [Core 26.7.11](https://github.com/opnsense/core/tree/92892df20aa292957c5609b75c0d7c2bfd29ada6) | 92892df20aa292957c5609b75c0d7c2bfd29ada6 | Vergleich und gleicher Offline-Test |
| [Plugins stable/26.7](https://github.com/opnsense/plugins/tree/79dbe8caaa0445850861a360923566638a10ec7f) | 79dbe8caaa0445850861a360923566638a10ec7f | Struktur und Paketrahmen |
| CE 26.7.11p1 auf FreeBSD 15.1 | siehe [Live-Test](Tests.md) | Stable-Update, gezielter WireGuard-Wechsel und IPv4-Ausfalltest mit einem Client geprüft |

Diese Prüfung ist keine Produktionsfreigabe. Der Adapter akzeptiert nur
FreeBSD und das Produkt `opnsense` der Serie 26.7 mit den in
`native.php` festgehaltenen SHA-256-Werten für Modelle, Feldtypen, Aktion,
Dienst und Vorlagen. Bei `unsupported_core` bleiben die Verwaltungsaktionen
gesperrt. Selbst ein Kommentar in einer angepassten Quelldatei kann das
auslösen. Vor einer Erweiterung der Liste den geänderten Code prüfen und
den VM-Test wiederholen. Keine Prüfsumme vor Ort umgehen. Die Prüfung
setzt eine intakte, zur Installation passende configd-Konfiguration voraus.

## Serverauswahl ab Version 0.2.0

Neue Profile beginnen mit Single-Hop. Das Feld `multihop` legt fest, wie
der Worker die drei verwalteten Peer-Felder belegt. Beide Modi verwenden dieselbe WireGuard-Instanz und
denselben dedizierten Peer. Die äußere Transportfamilie `outer` bestimmt
die Wahl zwischen `ipv4_addr_in` und `ipv6_addr_in`.

| Profilmodus | `serveraddress` | `serverport` | `pubkey` |
| --- | --- | --- | --- |
| Single-Hop (`multihop: false`) | IP des gewählten Servers | UDP 51820 | Public Key desselben Servers |
| Multihop (`multihop: true`) | IP des Entry | `multihop_port` des Exit | Public Key des Exit |

Für Single-Hop gelten die Filter `entry_*` und die profilweiten Ausschlüsse
`excluded_countries`. Bei der manuellen Wahl genügt `entry`. Intern
bezeichnet `(host, host)` genau einen Server. Der externe Check soll
denselben Host bestätigen. Für Multihop sind zwei unterschiedliche Relays
und ein gültiger Multihop-Port Pflicht. Fehlt ein zulässiges Paar, bleibt
der geplante Wechsel aus. Ein automatisches Ausweichen auf UDP 51820
findet dabei nicht statt. In gespeicherten Profilen aus Version 0.1.0
bedeutet ein fehlendes Feld `multihop` weiterhin Multihop.

Im Labor beide Modi separat prüfen. Bei einem Moduswechsel vor der
Aktivierung den Entwurf und die Vorschau kontrollieren. Danach den geladenen
Endpoint mit der Tabelle und die extern bestätigte Identität mit dem
erwarteten Server bzw. Exit vergleichen. Der Offline-Test des Adapters
ersetzt diese Überprüfung auf einer OPNsense-VM nicht.

## Quantenresistenz

Die Tabelle beschreibt die normale Zuordnung. Bei [aktivierter Quantenresistenz](GUI.md#quantenresistenz-im-labor) bleiben Adresse und Port in OPNsense erhalten. Als öffentlichen Peer-Schlüssel speichert der Adapter einen aus einem Hash abgeleiteten Platzhalter. Damit kann ein Neuladen der nativen Konfiguration keine gewöhnliche Verbindung zum Mullvad-Server herstellen. Den Platzhalter während der Verwaltung durch den Rotator nicht durch den öffentlichen Server-Schlüssel ersetzen.

Das separate Hilfsprogramm liest nach ausdrücklicher Aktivierung den ursprünglichen privaten Instanzschlüssel lokal aus der von OPNsense erzeugten Datei `/usr/local/etc/wireguard/wgN.conf`. Es nutzt einen WireGuard-Tunnel im Arbeitsspeicher für den Schlüsselaustausch über gRPC. Ab 0.6.0 verlangt es pro Server ML-KEM-1024 und HQC-256. Gemäß [Mullvads Protokoll](https://github.com/mullvad/mullvadvpn-app/blob/main/talpid-tunnel-config-client/proto/ephemeralpeer.proto) bildet es den 32-Byte-Zusatzschlüssel für WireGuard aus dem ML-KEM-Geheimnis und dem SHA-256-Hash des 64-Byte-HQC-Geheimnisses per XOR. Private Schlüssel und ausgehandelte Geheimnisse gehören weder in die Rotator-API noch in den Profilzustand oder das Protokoll.

Bei Single-Hop läuft die Nutzverbindung direkt über WireGuard im Kernel. Bei Multihop verwenden beide Server denselben temporären öffentlichen Geräteschlüssel. Für jeden Server handelt das Hilfsprogramm ein eigenes gemeinsames Geheimnis aus. Der Kernel verbindet sich für den Exit über einen lokalen UDP-Endpunkt mit dem Hilfsprogramm, das den Entry-Tunnel im Userspace betreibt. Ein lokaler Endpoint in der Laufzeitansicht ist hier beabsichtigt. Ein gewöhnlicher WireGuard-Handshake oder eine bestätigte Exit-IP allein belegt den zusätzlichen Schlüsselaustausch nicht.

Ab 0.6.1 speichert der Rotator bei Multihop mit Quantenresistenz die ursprüngliche MTU des laufenden WireGuard-Interfaces und setzt sie für diesen Modus auf 1280 Byte. Die zusätzliche Kapselung braucht Platz. Die MTU im nativen Instanzmodell bleibt unverändert. Bei einem Wiederaufbau setzt der Rotator die MTU erneut. Beim Wechsel zu Single-Hop oder zum normalen WireGuard stellt er den ursprünglichen Wert wieder her.

Die [Mullvad-Architektur](https://github.com/mullvad/mullvadvpn-app/blob/main/docs/architecture.md#quantum-resistant-tunnels--multihop) beschreibt die beiden Aushandlungen. Der [Testbericht](Tests.md) dokumentiert die geprüften Versionen und Szenarien.

## Was die native Schnittstelle tatsächlich macht

* Die [WireGuard-API](https://docs.opnsense.org/development/api/core/wireguard.html)
  trennt Instanzen und Peers. Der lokale Worker greift ohne HTTP-Login über
  [Server und Client](https://github.com/opnsense/core/tree/532c909592b6baa3dc690ca6c2f8fcdbdf91862b/src/opnsense/mvc/app/models/OPNsense/Wireguard)
  auf `servers.server` und `clients.client` zu. Die UUID-Schlüssel von
  `iterateItems()` sind die Referenzen. `peers` enthält Peer-UUIDs.
  `ServerField::actionPostLoadingEvent()` leitet aus `instance` das flüchtige
  Feld `interface` ab. Nummer 7 ergibt beispielsweise `wg7`. Die
  Interface-Zuweisung wie `opt7` ist wiederum ein eigener Schlüssel.
  Änderungen an der Zuordnung sperren den Eingriff. Namen dienen der
  Anzeige. Ein umbenanntes Objekt bleibt über seine UUID identifizierbar.
* Prüfen, ob WireGuard, Instanz, Peer und Zuweisung aktiv sind, genau ein
  aktiver Peer zugeordnet ist und ihn keine weitere Instanz referenziert.
  `Disable Routes` muss gesetzt sein. Pro innerer Familie braucht der
  Tunnel eine Adresse, die passende Allowed-IP-Standardroute und ein
  aktiviertes, an das WG-Interface gebundenes Einzelgateway mit passender
  IP-Familie und ohne Upstream-Markierung. Die äußere IP-Familie betrifft
  ausschließlich den Transport zum Entry. CARP sowie erkannte XMLRPC- und
  pfsync-Konfigurationen sind in dieser Version vom Schreiben ausgeschlossen,
  auch auf dem Master. Bei extern synchronisierten, lokal nicht erkennbaren
  Installationen die Automatik ausgeschaltet lassen.
* Der Python-Worker ordnet den bestehenden Peer anhand der validierten
  Katalogdaten zu und prüft Regeln und Wege. PHP vergleicht unter der
  [nativen Sperre](https://github.com/opnsense/core/blob/532c909592b6baa3dc690ca6c2f8fcdbdf91862b/src/opnsense/mvc/app/library/OPNsense/Core/Config.php)
  die Revision der relevanten Objekte und die erwarteten Felder erneut.
  Ein zusätzlicher lesender Hash erkennt Änderungen beim Wechsel der
  Dateisperre. Geschrieben wird nur über `Client`, `validate()`,
  `serializeToConfig()` und `Config::save()`. Der Core validiert auch die
  kombinierte Eindeutigkeit von Public Key, Adresse und Port. Vor dem
  Speichern vergleicht der Adapter den restlichen Peer-Teilbaum einschließlich
  der fremden Peers, ausgenommen automatisch vergebene Modell-Metadaten.
  Bei `model_side_effect` den Zustand und etwaige ausstehende native
  Migrationen prüfen.
* `endpoint` ist flüchtig. Auch bei einer IPv6-Adresse bleibt die IP ein
  einzelner Wert ohne Port. Das
  [Core-Template](https://github.com/opnsense/core/tree/532c909592b6baa3dc690ca6c2f8fcdbdf91862b/src/opnsense/service/templates/OPNsense/Wireguard)
  hängt den Port an. Der [Parser von wg](https://github.com/opnsense/src/blob/e1641336108b71e17998fb284fbc8eaa9b18ffab/contrib/wireguard-tools/config.c)
  trennt ein ungeklammertes Literal am letzten Doppelpunkt. Die Eignung des
  äußeren IPv6-Pfads muss im Labor gesondert bestätigt werden.
* Der [allgemeine ServiceController](https://github.com/opnsense/core/blob/532c909592b6baa3dc690ca6c2f8fcdbdf91862b/src/opnsense/mvc/app/controllers/OPNsense/Wireguard/Api/ServiceController.php)
  registriert Interfaces und ruft nach dem Template-Reload eine ungefilterte
  Rekonfiguration auf. Der Adapter überspringt diesen Controller. Er fordert
  über [configd](https://docs.opnsense.org/development/backend/configd.html)
  zunächst `template reload OPNsense/Wireguard` an. Dieser Schritt kann die
  generierten Dateien **aller Instanzen** aktualisieren. Keine parallelen
  manuellen Änderungen vornehmen und ausstehende native Änderungen zuerst
  regulär abschließen.
* Nach einer erneuten Prüfung ruft der Adapter
  [wireguard configure](https://github.com/opnsense/core/blob/532c909592b6baa3dc690ca6c2f8fcdbdf91862b/src/opnsense/service/conf/actions.d/actions_wireguard.conf)
  mit genau einer validierten Instanz-UUID auf. Das
  [Dienstskript](https://github.com/opnsense/core/blob/532c909592b6baa3dc690ca6c2f8fcdbdf91862b/src/opnsense/scripts/wireguard/wg-service-control.php)
  erhält `-a configure`. Ein leeres Argument könnte alle Instanzen betreffen,
  ein anderer ungültiger Wert den VHID-Pfad auslösen. Ausschließlich
  kanonische UUIDv4 in Kleinschreibung mit belegter Mitgliedschaft im
  Modell erreichen den Aufruf. Der UUID-Zweig überspringt andere Instanzen
  und die globale Bereinigung. Der Core sperrt die Statusdatei der Instanz.
  Bei geändertem Dateihash führt er auf dem vorhandenen Gerät
  `wg syncconf` aus, wendet Adresse, MTU und Flags erneut an und kann die
  im Instanzmodell konfigurierte Gateway-Hostroute erneut anfordern.
* Der [Stand 26.7.11](https://github.com/opnsense/core/blob/92892df20aa292957c5609b75c0d7c2bfd29ada6/src/opnsense/scripts/wireguard/wg-service-control.php)
  setzt das Interface-Flag erst nach einer eventuellen Neueinrichtung.
  Im untersuchten Stable-Stand geschieht das vorher. Bei fehlendem Gerät
  oder abweichendem Hash für Tunneladressen, MTU und Gateway könnte der
  Core Adressen entfernen, die Interface-Einrichtung und das Routing
  erneut anstoßen und den Filter global neu laden. Der Adapter sperrt diese
  Fälle vorab mit `wg_device_missing` oder `wg_pending_reload`. Im Labor
  gezielt das betreffende Interface und ausstehende native Änderungen
  prüfen. Niemals die Statusdatei löschen oder editieren, um einen Aufruf
  zu erzwingen.
* Bei einem defekten bestehenden Gerät kann `configure` wegen identischer
  Prüfsummen wirkungslos bleiben. Für die Reparatur ohne Serverwechsel nutzt
  der Worker die auf eine UUID eingeschränkte Aktion `wireguard start`.
  Der Start-Zweig ruft auch bei identischem Hash `wg_start` mit
  `wg syncconf` auf. Ein harter Neustart ist nicht implementiert.
  Der Erfolg hängt von den anschließenden [Datenpfadprüfungen](Health.md)
  ab. Ein OK von configd belegt nur den erfolgreichen Aufruf.

Zwischen Prüfung und Betriebssystemaktion besteht ein Restfenster für
externe Eingriffe, etwa das Entfernen eines Geräts. Das native API bietet
keine gemeinsame Transaktion für Modell, Template, Kernel und PF. Die
Modellsperre bleibt während configd und der Netzwerkproben frei. Bei
`revision_conflict`, `peer_changed` oder `external_change` die Automatik
pausiert lassen, die aktuelle Instanz- und Peer-Zuordnung prüfen und nach
Klärung erneut prüfen und freigeben. Änderungen hinterlassen native
Konfigurationsrevisionen. Deren Backups enthalten sensible Schlüssel und
müssen wie die Firewall-Konfiguration geschützt werden.

## Reproduzierbare Quellenprüfung

Im Plugin-Verzeichnis mit PHP CLI, DOM, SimpleXML, gettext, ctype und
Phalcon ausführen. Die Integration verwendet das Originalmodell mit einer
temporären synthetischen Konfiguration. Der Test ruft lokale PHP-Klassen
aus der angegebenen Core-Kopie auf. Nur vertrauenswürdige Quellen verwenden.

```sh
git clone --branch stable/26.7 --single-branch https://github.com/opnsense/core.git /tmp/mv-core
export OPNSENSE_CORE=/tmp/mv-core
for rev in 532c909592b6baa3dc690ca6c2f8fcdbdf91862b 92892df20aa292957c5609b75c0d7c2bfd29ada6
do
    git -C "$OPNSENSE_CORE" checkout --detach "$rev" || exit 1
    python3 -m unittest discover -s tests -p test_adapter.py -v || exit 1
done
```

Offline ausgeführt unter Debian 13 mit PHP 8.4.28 und Phalcon 5.24.1.
Pro Quellstand bestanden acht Tests, darunter native Modellvalidierung,
Zurückweisung einer Kollision, Speichern und erneutes Laden einer
synthetischen Konfiguration, Erhalt von PSK und Kontrollpeer und Prüfung
der configd-Argumente mit ausgetauschtem Transport. Kein echter
configd-Aufruf, kein WireGuard-Gerät und keine FreeBSD-Paketinstallation.
Ohne `OPNSENSE_CORE` wird der Quelltest übersprungen.

## English operator notes

The target is OPNsense CE 26.7 on FreeBSD 15.1 with PHP 8.5 and Python
3.13. The two exact source revisions and offline test command are listed
above. Neither has a production qualification. The runtime checks the
Community version and hashes of the service, configd action, templates
and model definitions. A mismatch blocks writes. Complete pending native
changes first. Use a dedicated standalone instance with Disable Routes,
one active exclusive peer, assigned interface and per-family non-upstream
gateways. HA is unsupported.

Version 0.2.0 defaults new profiles to single-hop (`multihop: false`). Use the
`entry_*` filters and global country exclusions. Supply only `entry` for a
manual choice. The internal pair `(host, host)` represents one relay.
Its transport IP, UDP port 51820 and public key identify the peer. Multihop
uses the entry IP and the distinct exit's multihop port and public key.
Multihop never falls back to single-hop during selection. A missing
`multihop` flag in a saved 0.1.0 profile means true. Verify both modes
separately in the lab, including the loaded endpoint and confirmed exit.

Only the selected peer's address, port and public key can change. OPNsense
records native configuration revisions, including sensitive data in backups.
The template reload may regenerate files for all instances. The subsequent
configure call is restricted to the verified server UUID. In-place repair
uses targeted start to run syncconf even on an unchanged hash. The adapter
refuses a missing device or stale interface hash to avoid a core-triggered
routing and filter reload. No destructive restart is offered. Avoid concurrent
manual maintenance. There is no single system transaction across configd,
the model, PF and the kernel. Any conflict requires rechecking the native
assignment, actual live peer and active policy before resuming automation.

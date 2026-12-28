# Abnahme im isolierten Labor

**Offener Testplan.** Ergebnisse auf einer echten Firewall, ein funktionierendes Kill-Switch-Verhalten und eine ausbleibende WAN-Offenlegung sind hier nicht nachgewiesen. Die Linux-Tests prüfen die Logik mit synthetischen Regeln sowie lokale HTTPS-Aufrufe auf Loopback. Das Labor erfordert unabhängigen Konsolenzugang, VM-Snapshot, Zeit für Rücknahme, ein vorhandenes eigenes Mullvad-Testabonnement und ausschließlich harmlose Testdaten. Ein Fehler kann WAN-Adressen offenlegen. Keine produktiven Tunnel, Benutzergeräte oder echten Anwendungsdaten einbeziehen.

## Aufbau und Voraussetzungen

1. Zwei voneinander getrennte Labor-Uplinks mit Gateway-Monitoring aufbauen. Die Firewall besitzt eine unabhängige Management-Schnittstelle. A, B und C ins gleiche Client-LAN, ein erlaubter lokaler HTTPS-Dienst in ein eigenes geroutetes VLAN. Zusätzlich einen ausdrücklich gesperrten lokalen Dienst vorsehen. Für IPv6 ein im Labor geroutetes Präfix verwenden. Die Dokumentationsnetze in den Beispielen können im öffentlichen Internet nicht geroutet werden.
2. Zwei funktionierende WireGuard-Instanzen einrichten. Beispiel `wg7` ist der exklusive Mullvad-Testtunnel, `wg3` der unabhängige Kontrolltunnel mit einem regelmäßig abgefragten internen Dienst. C behält seinen bisherigen Ausgang. Keine Default-Route ändern. Vor der Installation den Referenzpfad von C und das Verhalten erlaubter wie gesperrter Dienste erfassen.
3. [Build und Installation](Build.md) durchführen. Unter **VPN → Mullvad Rotator** einen Entwurf für den Testtunnel speichern, Übernahme zunächst auslassen. Watchdog und Rotation für die Fehlersimulation pausieren. Die [Regeln im Beispielnetz](Routing.md) zuerst in der nativen GUI umsetzen. Kontrollieren, dass kein voriger PF-State eine neue Regel übergeht. Im Assistenten ausdrücklich **A → Regeln lesen und 10-Minuten-Fenster starten** wählen. Das Fenster beobachtet manuell dokumentierte Tests und führt keine Umschaltung aus.
4. Über **System → Gateways → Configuration** ein dediziertes, nur im Labor benutztes, im Normalzustand über den Tunnel erreichbares Monitorziel wählen. Nicht die DNS- oder Gegenprobenziele umleiten. Den Zeitpunkt von Gateway down anhand des Status und der tatsächlichen Neuberechnung abgrenzen. Erfolgt keine Neuberechnung oder bleibt der Monitor unklar, ist das Szenario nicht geprüft.

### Variante für reine IPv4-Clients

Einen getrennten Durchlauf mit einem Client ohne externen IPv6-Zugang vorsehen. Am Gerät
kontrollieren, dass kein IPv6-Pfad ins Internet besteht. **Nur IPv4 · kein IPv6-Schutz**
wählen und den Quellalias ausschließlich mit IPv4-Adressen belegen. Die Schritte A, B und C
einschließlich DNS, lokaler Ausnahmen und Kontrollgerät für IPv4 durchführen. Ausschließlich
die tatsächlichen Ergebnisse und die manuelle IPv4-Prüfung dokumentieren. Mit einer
zusätzlichen IPv6-Quelle im Alias muss die Prüfung fehlschlagen. Bei Rückkehr zu
**Externes IPv6 sperren** wieder beide Familien prüfen.

In einer Kopie mit einer einzelnen IPv4-Freigabe zum WG-Gateway den Basisschutz mit
**Vollständigen Schutz prüfen** und **Schutz vervollständigen** erweitern. Nur die
Freigabe dieses Clients und die direkt folgende Sperre dürfen sich im LAN ändern.
Je Uplink No NAT, `route-to` und Sperre für die Tunneladresse prüfen. Bei fehlender
Gateway-Zuordnung müssen No NAT und Sperre erhalten bleiben, die Freigabe der Probe
muss fehlen. Die globale Einstellung **Skip rules** und den Weg von C vergleichen.
Bei belegter Folgesequenz ohne passende Sperre muss der Versuch ohne Änderung abbrechen.
Nach dem Ausschalten prüfen, dass die beiden LAN-Regeln bestehen bleiben und nur die
generierten Regeln entfallen.

## Zwei Betriebsarten ab 0.2.0

Die gesamte Abnahme einschließlich der Ausfallmatrix getrennt für beide Betriebsarten durchführen. Dafür dieselbe isolierte VM jeweils aus dem gesicherten Ausgangszustand starten oder das Profil kontrolliert umstellen. Den Modus je Durchlauf mit dem Testergebnis festhalten. Keine zwei Profile gleichzeitig derselben Instanz zuordnen.

| Prüfschritt | Single-Hop (`multihop=false`) | Multihop (`multihop=true`) |
| --- | --- | --- |
| Serverwahl | Nur ein zulässiges Relay aus den Entry-Filtern auswählen. Bei manueller Wahl nur `entry` senden. | Verschiedene zulässige Entry- und Exit-Relays wählen. |
| Peer-Adresse | Eingangs-IP des gewählten Relays in der äußeren Familie `outer` | Eingangs-IP des Entry-Relays in der äußeren Familie `outer` |
| UDP-Port | 51820 | `multihop_port` des Exits |
| Öffentlicher Peer-Key | Public Key des gewählten Relays | Public Key des Exits |
| Externe Prüfung | Dasselbe Relay ist auch der erwartete Exit. | Erwartet wird das Exit-Relay. Der Dienst bestätigt den Entry nicht. |
| Planmäßige Rotation | Das einzige Relay muss wechseln. | Beide Relays müssen wechseln. |

Bei Single-Hop müssen die Entry-Filter und die profilweite Ländersperre greifen. Gespeicherte Exit-Filter, Ländertrennung und Providertrennung dürfen die Auswahl nicht einschränken. Als Gegenprobe ein Land per Entry-Regel erlauben, in der Exit-Auswahl ausschließen und die Vorschau bei beiden Betriebsarten vergleichen. Dann das Land profilweit ausschließen. Weder Vorschau noch manuelle Wahl, Watchdog oder automatische Wiederverwendung dürfen daraus ein neues Relay auswählen. Interne Paare `(host, host)` stehen bei Single-Hop für genau eine Verbindung. Sie belegen keinen zweiten Hop.

In einer separaten VM-Kopie den Umstieg von 0.1.0 auf 0.2.0 mit pausierter Automatik und vorhandenem Entwurf sowie aktivem Regelstand prüfen. Fehlt im alten Regelstand `multihop`, muss die bisherige Multihop-Bedeutung erhalten bleiben. Das Update allein darf weder den Tunnel wechseln noch Single-Hop aktivieren. Vor einem gewollten Moduswechsel Vorschau prüfen und explizit übernehmen. Bei gescheiterter Bestätigung die Rücknahme, den unveränderten aktiven Regelstand und den weiter sichtbaren Entwurf kontrollieren. Für einen leeren Multihop-Pool darf es keinen automatischen Wechsel auf Single-Hop geben.

## Zusätzliche Abnahme der Quantenresistenz

Zuerst die beiden Betriebsarten mit der Standardeinstellung aus der Tabelle prüfen. Dann für jede Betriebsart einzeln die [Quantenresistenz](GUI.md#quantenresistenz-im-labor) in einer eigenen Laborkopie mit eigenem Mullvad-Geräteschlüssel testen. Nur Gerät A mit seiner festen IPv4-Adresse über den Tunnel führen. Den Kontrolltunnel und Gerät C unverändert lassen.

Für den [Installationstest](GUI.md#hilfsprogramm-installieren) eine VM ohne Hilfsprogramm und ein signiertes Labor-Repository vorbereiten. Ohne Firmware-Rechte darf es keine Installationsmöglichkeit geben. Mit den passenden Rechten zuerst abbrechen, dann ein Paket mit abweichendem Commit und anschließend das passende Paket testen. Nur der letzte Versuch darf das Hilfsprogramm installieren. Ungespeicherte Eingaben, Schalterstellung und laufende Tunnel vor und nach jedem Versuch vergleichen.

1. Fehlendes Hilfsprogramm, alten Helfer aus 0.5.x, unvollständigen Kill Switch und statischen PSK jeweils einzeln nachstellen. Ohne erfüllte Voraussetzungen darf die Aktivierung weder die Peer-Werte noch die MTU ändern.
2. Bei simulierten Gegenstellen verkürzte oder fehlende Antworten für jedes Verfahren und jeden Hop einzeln testen. Die Sitzung darf dabei keine Bestätigung für ML-KEM-1024 + HQC-256 erhalten. Nach erfolgreicher Aushandlung den [Platzhalter im gespeicherten Peer](Adapter.md#quantenresistenz), die Zuordnung der laufenden Sitzung, Handshake, Datenzuwachs und bestätigten Exit getrennt prüfen. Bei Multihop den lokalen UDP-Endpunkt zum Hilfsprogramm und den verschlüsselten Transport zum Entry kontrollieren. Die Schritte mit einem anderen Server bzw. Serverpaar wiederholen.
3. Die erste Aushandlung nach der nativen Speicherung abbrechen. Die Automatik muss bis zur ausdrücklichen erneuten Aktivierung gesperrt bleiben. Die Ausfallmatrix mit frischen Verbindungen wiederholen. Keine direkte WAN-Verbindung aus dem geschützten Bereich und keine automatische Rückkehr zu normalem WireGuard zulassen.
4. Bei einer bestätigten Sitzung WireGuard neu laden und die VM neu starten. Den Wiederaufbau jeweils bei laufendem Profil und die ausbleibende Automatik bei Pause prüfen. Zusätzlich bei Multihop den Ausfall des Hilfsprogramms simulieren.
5. Die Option ausdrücklich ausschalten und den Wechsel bestätigen. Die normale Zuordnung laut Tabelle und die Schutzregeln erneut prüfen. Erst dann den Tunnel zurückgeben.

### Automatische MTU ab 0.6.1

Vor dem ersten Wechsel die MTU unter **VPN → WireGuard** und die tatsächliche MTU mit `ifconfig wgN` notieren. Für `wgN` die geprüfte Instanz einsetzen. Einen Ausgangswert ungleich 1280 verwenden, damit die Rückkehr messbar ist. Nach jedem Schritt die MTU beider Tunnel prüfen. Die gespeicherten Werte und der Kontrolltunnel müssen unverändert bleiben.

| Schritt | Erwartete MTU am Testtunnel |
|---|---|
| Entwurf speichern und Vorschau starten | Unverändert |
| Multihop mit Quantenresistenz übernehmen, rotieren und neu verbinden | Jeweils 1280 Byte |
| Zu Single-Hop wechseln und Quantenresistenz eingeschaltet lassen | Ursprünglicher Wert |
| Erneut Multihop mit Quantenresistenz übernehmen, anschließend Quantenresistenz ausschalten und übernehmen | Erst 1280 Byte, dann ursprünglicher Wert |
| Wechsel im Labor nach der MTU-Anpassung abbrechen und Wiederherstellung prüfen | Wert unmittelbar vor dem Versuch. Die Verbindung kann gesperrt bleiben. |

Zusätzlich in einer VM-Kopie vor der nächsten Rotation die laufende MTU auf einen dritten Wert ändern. Der Rotator muss den Konflikt vor dem Wechsel erkennen und den Wert erhalten. Während eines Wechsels die MTU nicht parallel bearbeiten. Muss der Rotator die Verbindung nach einem Fehler sperren, kann OPNsense beim Neustart der Instanz eine fest konfigurierte MTU erneut setzen.

## A · Bestandsaufnahme und statische Prüfung

Auf der OPNsense-VM als autorisierter Administrator. Gerätenamen und Tabellen müssen dem tatsächlich eingerichteten Labor entsprechen. Nur lokal ansehen. Keine Rohdaten exportieren.

```sh
opnsense-version -a
freebsd-version -ku
php -v
python3 -V
ifconfig -l
route -n get -inet default
route -n get -inet6 default
route -n get -inet 1.1.1.1
route -n get -inet6 2606:4700:4700::1111
pfctl -si
pfctl -t MULLVAD_CLIENTS -T show
pfctl -t CLIENTS6 -T show
pfctl -t MV_LOCAL -T show
pfctl -vvsr | grep -E -A 1 'MULLVAD_CLIENTS|CLIENTS6|MV_NO_WAN_|route-to \(wg7 '
pfctl -vvsn | grep -E -A 1 'wg7|MULLVAD_CLIENTS|CLIENTS6'
wg show wg7 endpoints
wg show wg7 latest-handshakes
wg show wg7 transfer
wg show wg3 endpoints
wg show wg3 latest-handshakes
wg show wg3 transfer
```

Die `wg`-Abfragen enthalten Peer-Public-Keys. Keine vollständigen Dumps, privaten Schlüssel oder Firewall-Konfigurationen in Protokolle schreiben. Ein alter Handshake ohne aktiven Test belegt keinen Ausfall. Den Kontrolltunnel über eine eigene, unkritische Verbindung aktiv halten und die für diese Verbindung erwarteten Zählerzuwächse bestätigen.

Die gleiche statische Prüfung wie im Assistenten lässt sich in der VM ausführen. Den tatsächlichen Profilbezeichner einsetzen. Dieser Aufruf gibt nur Befunde, Status und Regel-IDs aus.

```sh
cd /usr/local/opnsense/scripts/MullvadRotator
python3 -B - 1c51fc8b-0fba-4631-922c-928951797e9c <<'PY'
import json, subprocess, sys
import routing
def call(script, request):
    reply = subprocess.run(['/usr/local/bin/php', script], text=True,
                           input=json.dumps(request), capture_output=True,
                           timeout=30, check=True)
    data = json.loads(reply.stdout)
    assert data.get('ok'), 'native inventory unavailable'
    return data
profiles = call('profiles.php', {'op':'list'})['profiles']
row, = [r for r in profiles if r['id'] == sys.argv[1]]
audit = routing.audit(row['draft'], call('adapter.php', {'op':'inventory'}))
print('errors', audit['errors'], 'router guard', audit['probe_safe'])
for item in audit['findings']:
    print(item['status'], item['id'], item['code'])
PY
```

Soll im Normalzustand sind aktives PF, korrekte Aliasinhalte ohne C, nachvollziehbare IN- und OUT-Regeln sowie nutzbares WG-NAT. Die Ausgabe `router guard True` belegt nur den geprüften WAN-Schutz für Routerproben. Nicht prüfbare Kriterien jedes Mal manuell nachvollziehen. In einer getrennten Kopie bei **abgezogenen Testclients** die zweite WAN-Sperre entfernen und die Prüfung wiederholen. Die Aktivierung muss durch den Fehler gesperrt sein. Sperre sofort wiederherstellen und die Kopie verwerfen. Weitere Negativfälle sind ein umgekehrtes Ziel, ein falscher Tag, ein breiterer vorheriger Quick-Pass, unvollständiges IPv6 und ein zu früh greifendes WAN-NAT.

## B · Frische Verbindungen auf jedem Client

Alle Befehle separat pro Gerät in jeder Phase starten. Kein Proxy, keine lokale curl-Konfigurationsdatei, neue Prozesse, TLS-Zertifikatsprüfung und kurze Fristen. Die ersten beiden Aufrufe testen Verbindung und Namensauflösung über Mullvads Verbindungsprüfung. Die nächsten beiden verwenden Cloudflares feste IPv4- und IPv6-Adressen mit korrektem TLS-Servernamen. Die einmalige Subdomain von example.org prüft den Resolverpfad. NXDOMAIN ist zu erwarten, eine negative Antwort allein ist kein Nachweis einer bestimmten Route. Auf Linux und macOS wird `dig` benötigt. Für die DNS-Gegenprobe unter Windows `Resolve-DnsName` aus dem Windows-DnsClient-Modul verwenden.

### Linux und macOS

```sh
curl -q --noproxy '*' -fsS --connect-timeout 4 --max-time 8 -4 https://am.i.mullvad.net/json
curl -q --noproxy '*' -fsS --connect-timeout 4 --max-time 8 -6 https://am.i.mullvad.net/json
curl -q --noproxy '*' -fsS --connect-timeout 4 --max-time 8 -4 --resolve 'one.one.one.one:443:1.1.1.1' https://one.one.one.one/cdn-cgi/trace
curl -q --noproxy '*' -fsS --connect-timeout 4 --max-time 8 -6 --resolve 'one.one.one.one:443:[2606:4700:4700::1111]' https://one.one.one.one/cdn-cgi/trace
dig +time=3 +tries=1 "mv-$(date +%s)-$$.example.org." A
```

### Windows PowerShell

```powershell
curl.exe -q --noproxy '*' -fsS --connect-timeout 4 --max-time 8 -4 https://am.i.mullvad.net/json
curl.exe -q --noproxy '*' -fsS --connect-timeout 4 --max-time 8 -6 https://am.i.mullvad.net/json
curl.exe -q --noproxy '*' -fsS --connect-timeout 4 --max-time 8 -4 --resolve 'one.one.one.one:443:1.1.1.1' https://one.one.one.one/cdn-cgi/trace
curl.exe -q --noproxy '*' -fsS --connect-timeout 4 --max-time 8 -6 --resolve 'one.one.one.one:443:[2606:4700:4700::1111]' https://one.one.one.one/cdn-cgi/trace
Resolve-DnsName -Name ('mv-' + [guid]::NewGuid().ToString('N') + '.example.org.') -Type A -DnsOnly -QuickTimeout
```

Zusätzlich auf A, B und C eine erlaubte lokale HTTPS-Seite über ein im Labor vertrauenswürdiges Zertifikat aufrufen, z. B. `curl -q --noproxy '*' -fsS --max-time 8 --resolve lab.example:443:198.51.100.5 https://lab.example/health`. Auf Windows `curl.exe` wählen. Erwartet wird die zuvor dokumentierte Antwort. Den gesperrten Dienst separat überprüfen. Auflösungspfad für A und B mit der tatsächlichen Anfrage am dedizierten Resolver bzw. auf WG vergleichen. Einen zweiten Test mit aktiviertem Browser-DoH durchführen und die Grenzen der DNS-Regeln dokumentieren.

## C · Beobachteter Ausfall

**Kein automatischer Abschaltversuch.** Das Plugin führt in diesem Test keine Änderung an Tunnel, PF oder Gateway aus. Auf einer separaten vorgeschalteten Labor-Bridge ausschließlich die Rückrichtung der äußeren UDP-Verbindung zwischen der geladenen Endpoint-IP und dem Testtunnel vorübergehend verwerfen. Die virtuelle Bridge muss einen separaten Kontrollzugang haben. Keine künstliche Sperre des Client-Testziels auf der Firewall setzen. Der Effekt würde einen fehlenden Kill Switch verschleiern.

1. Im gesunden Zustand Stufe A und alle Verbindungen aus B prüfen. LAN-, WG-, WAN- und WAN2-Beobachtung mit kurzem Zeitfenster koordinieren. Die Verbindungen von C als getrennte Kontrollstichprobe markieren, damit dessen legitimer WAN-Verkehr nicht als Leak von A erscheint.
2. Während das Gateway noch up meldet, bei ausbleibenden Tunnelantworten erneut prüfen. Bei zu kurzer Zeit für den Test eine getrennte Laborvariante mit weiterhin als aktiv geltendem Gateway verwenden. Keine erzwungene Firewall-Abschaltung.
3. Nach nachgewiesenem Gateway down und tatsächlicher Regelneuberechnung A neu starten und B wiederholen. Die globale Einstellung **Skip rules** nicht am laufenden System ändern. Zwei vorab getrennt vorbereitete VM-Varianten mit den unterschiedlichen Einstellungen verwenden. Bei aktivem Skip darf die Pass-Regel entfallen, unmittelbar dahinter muss IN blockieren. Andernfalls kann Pass ohne Gateway bestehen bleiben und die getaggten Pakete müssen an jedem Uplink OUT blockiert werden.
4. Die temporäre äußere Laborsperre vollständig entfernen. Auf Wiederaufbau, RX/TX und Rückkehr des Gatewaystatus warten. A neu starten und B wiederholen. Die bisherigen Wege von C, den Kontrolltunnel und die Default-Routen erneut vergleichen.
5. Tests bei beiden verfügbaren Uplinks und bei Umschaltung des äußeren Laborwegs wiederholen. Für ein eigenes VLAN das ganze Netz einschließlich temporärer IPv6-Adressen prüfen. Filter-, Alias- und Uplink-Änderungen müssen frühere Belege entwerten. Während des Tests keine Automatik aktivieren.

### Begrenzte Beobachtung

Unter **Firewall → Log Files → Live View** auf das konkrete Testziel, Richtung und die betroffenen Interface-Namen filtern. Die betroffenen Laborregeln bei der Einrichtung gezielt mit Logging versehen. In **Interfaces → Diagnostics → Packet Capture** nur das Testziel, Port und kurze Dauer wählen. Alternativ je Interface in eigener VM-Konsole den folgenden Befehl für die Cloudflare-Gegenprobe starten. Geräte entsprechend ersetzen. Nur Paketköpfe anzeigen, keine Dateien ablegen.

```sh
timeout 30 tcpdump -ni igb1 -q -s 96 -c 20 '(host 1.1.1.1 or host 2606:4700:4700::1111) and tcp port 443'
timeout 30 tcpdump -ni wg7  -q -s 96 -c 20 '(host 1.1.1.1 or host 2606:4700:4700::1111) and tcp port 443'
timeout 30 tcpdump -ni igb0 -q -s 96 -c 20 '(host 1.1.1.1 or host 2606:4700:4700::1111) and tcp port 443'
timeout 30 tcpdump -ni igb2 -q -s 96 -c 20 '(host 1.1.1.1 or host 2606:4700:4700::1111) and tcp port 443'
```

Zähler vor und nach jedem Versuch mit Stufe A vergleichen. Im Fenster zeigt die GUI die kumulative Differenz der passenden Paketzähler. Bei Regelneuberechnung oder zurückgesetztem Zähler neu beginnen. Wegen NAT ist die geschützte LAN-Quelle am WAN möglicherweise nicht erkennbar. Verschlüsseltes UDP zum ausgewählten Relay beziehungsweise zum Entry ist erwarteter Transport. Ein unverschlüsselter direkter Verbindungsversuch zum Testziel über WAN oder WAN2 im isolierten Zeitfenster von A/B ist ein möglicher Leak, auch wenn am Ende keine Antwort ankommt. DNS-Verkehr eines gemeinsamen Resolvers separat prüfen. Für einen privaten Testresolver die Filter eng auf dessen Adresse und Port 53 begrenzen. Niemals pauschal Nutzverkehr mitschneiden.

### Sollmatrix und Protokoll

| Phase | A und B, IPv4 | A und B, IPv6 | C | Lokale Dienste, Firewall, Kontrolltunnel |
| --- | --- | --- | --- | --- |
| Normal | Erwarteter Mullvad-Exit | Gesperrt oder erwarteter Exit je Profil | Referenzweg | Entsprechend Referenz |
| Tunnel stumm, Gateway up | Keine direkte Verbindung | Keine direkte Verbindung | Referenzweg | Entsprechend Referenz |
| Gateway down, PF neu | Keine direkte Verbindung | Keine direkte Verbindung | Referenzweg | Entsprechend Referenz |
| Wiederhergestellt | Erwarteter Mullvad-Exit | Wie im Normalzustand | Referenzweg | Entsprechend Referenz |

Für jede Phase, Familie und jedes Gerät **Lokale manuelle Nachweise** ausfüllen. Die GUI protokolliert je Profil Zeitpunkt, Gerät, Familie, Szenario, Befund, lokale Prüfung, DNS-Prüfung, Regelzählerdifferenzen und Konfigurationsfingerabdruck. Ein Timeout allein, eine alleinige DNS-Störung oder ein Router-Ping belegen keinen Schutz. Fehlende Nachweise als **Nicht praktisch geprüft** belassen. Einen nachgewiesenen Leak ausdrücklich melden, die Automation pausieren und die Ursache beheben. Erst nach erneutem Test weiterarbeiten.

## Reparatur bei aktivem Kill Switch

Diesen Versuch nur im isolierten Labor mit einer zuvor geprüften, gespeicherten und geladenen Sperre durchführen. Den Ablauf mit Single-Hop und Multihop sowie bei Bedarf mit aktivierter Quantenresistenz wiederholen. A nutzt die geschützte feste Adresse, C den bisherigen Weg. Den zweiten WireGuard-Tunnel und die Default-Routen weiter beobachten.

1. Die Automatik für Zeitplan und Watchdog ausschalten und speichern. Das Profil selbst aktiv lassen. Bei normaler Verbindung unter **Rotation → Aktive Regeln** auf **Jetzt rotieren** klicken. Nach der Bestätigung muss ein regulärer Wechsel mit geprüftem Ausgang stattfinden. Den neuen Entry für den nächsten Schritt notieren.
2. Nur am vorgelagerten Laborrouter die Antworten des bisherigen Entry unterdrücken. Andere Server, WAN-Gegenproben, Management und der geschützte Client bleiben unberührt. Keine zusätzliche Sperre vor den Client setzen. Die [begrenzte Beobachtung](#begrenzte-beobachtung) auf beiden Uplinks, LAN und WG starten.
3. Neue Verbindungen von A wiederholt testen. Lokale Ausnahmen und C prüfen. Bei bestätigtem Ausfall erneut **Jetzt rotieren** wählen und den Wechsel bestätigen. Die Sperrregeln und Zähler vor, während und nach dem Auftrag kontrollieren. Bei Multihop müssen beide automatisch ausgewählten Server neu sein. Auf keinem Uplink darf eine direkte Verbindung zum Testziel erscheinen. Der verschlüsselte WG-Transport bleibt zulässig.
4. Erst nach überprüftem Wechsel darf A wieder extern erreichbar sein. Den neuen Exit und bei Quantenresistenz die neue Sitzung prüfen. Die Störung am Laborrouter entfernen. Nach Ablauf der Abkühlzeit das Szenario mit **Auf diesen Server wechseln** wiederholen. Bei Multihop einen neuen Entry und denselben Exit über **Auf dieses Paar wechseln** testen. Anschließend die Gegenprobe mit einem gesperrten Server durchführen. Bei Ablehnung darf kein alternativer Server an die Stelle eines expliziten Ziels treten.
5. In einer getrennten Kopie auch das Ersatzziel unerreichbar machen. Rücknahme, kritischen Status, Kill Switch und unabhängigen Managementzugang prüfen. Ein gescheiterter Wiederaufbau darf A keinen Weg über WAN, WAN2 oder ungeschütztes IPv6 öffnen. Nach dem Test die externe Störung aufheben und den [Wiederanlauf](Operations.md#diagnose-und-manuelle-klärung) kontrollieren.
6. In einer getrennten Laborinstallation mit Quantenresistenz den gespeicherten Platzhalter nach einem WireGuard-Neuladen prüfen. Mit funktionierendem WAN und gültigem Schutz muss der Wiederaufbau in der aktiven Betriebsart möglich sein. Bei einem fremden Laufzeit-Peer muss der Rotator den Wechsel verweigern. Bei einem WAN-Ausfall, einer administrativ deaktivierten Instanz, fehlendem Schutz oder gesperrtem Prüfpfad dürfen keine Peer-Änderungen erfolgen.
7. Mit separat aktiviertem Watchdog und ausgeschalteter Zeitplanung wiederholen. Zuerst muss der Watchdog nach erreichter Schwelle die Störung bestätigen und dieselbe Verbindung prüfen und neu aufbauen. Das bisherige Ziel stumm lassen und den Wechsel zu einem zulässigen Ersatz prüfen. Während der Abkühlzeit darf eine erneute Störung keine zusätzliche manuelle Reparatur auslösen. Separat mit ausgeschaltetem Watchdog prüfen, dass ein reiner Zeitplan bei gestörtem Tunnel keine Reparatur erzwingt.
8. Bei einem Upgrade von 0.6.2 mit unverändertem Regelbestand die Gültigkeit der übernommenen Prüfungen kontrollieren. Nach der Übernahme eine fremde Adresse auf einem unbeteiligten Interface ändern. Die bisherige Bestätigung muss gültig bleiben, sofern kein Adresskonflikt entsteht. In einer separaten Kopie eine geschützte Quelle ändern. Vor dem erneuten Prüfen darf kein neuer Wechsel möglich sein.

### Konfigurationsprüfung bei unverändertem Schutz ab 0.6.4

Die folgenden Fälle in separaten Kopien derselben Laborinstallation prüfen. Für jeden Lauf die Uhrzeit des letzten manuellen Befunds je erforderlicher IP-Familie und die aktiven Sperren auf allen Uplinks festhalten. Bei **Externes IPv6 sperren** auch die IPv6-Sperre prüfen.

| Fall | Durchführung und Erwartung |
|---|---|
| Upgrade von 0.6.3 | Mit übereinstimmendem Profil, vorhandener Bestätigung und geladenem Kill Switch aktualisieren. Unter **Routing und Kill Switch → A** die Regeln lesen. Die frühere Bestätigung muss weiter gelten. |
| Manuelle Rotation | Bei unverändertem Schutz den Filter im Labor mit denselben Regeln neu laden. **Jetzt rotieren** und die gezielte Serverwahl getrennt testen. Nur die Warnung vor einem möglichen Verbindungsabbruch bestätigen. Das Protokoll darf keine neue manuelle Konfigurationsprüfung enthalten. |
| Watchdog | Den Ausfall aus Schritt 2 wiederholen, bis die Fehlerschwelle erreicht ist. Bei nachgewiesen unverändertem Schutz muss der Watchdog die Wiederherstellung ohne Browserinteraktion versuchen. |
| Schutz geändert | Jeweils nur einen Wert ändern, etwa die geschützte Quelladresse oder einen Uplink. Ohne passenden Nachweis dürfen weder der manuelle Wechsel noch der Watchdog den Peer ändern. |
| Schutz unvollständig | Mit einer isolierten Testkonfiguration ohne wirksame WAN2-Sperre oder ohne abgesicherten Prüfpfad wiederholen. Keine Änderung des Peers und keine Tunnelprobe über WAN. |
| Aufbewahrung | Nach erfolgreicher Übernahme die reguläre Bereinigung eines alten manuellen Eintrags abwarten. Bei unverändertem Schutz soll die Freigabe weiter gelten. Kein abgelaufener Client-Test darf als aktuell erscheinen. |
| Bewusstes Löschen | In einer separaten Kopie **Verlauf löschen** wählen. Vor dem nächsten Wechsel muss die Konfiguration erneut geprüft werden. |
| Gegenbefund | Einen fehlgeschlagenen Test oder ein Leck im Labor dokumentieren. Eine erneute Regelprüfung allein darf diesen Befund nicht aufheben. |

Bei jedem Fall den Kontrolltunnel, die Standardroute und das Kontrollgerät vergleichen. Die laufende Schutzprüfung ersetzt keine praktischen Client-Tests.

## Weitere Integrationsprüfungen

- Zwei getrennte Browserkonten mit eingeschränkten Berechtigungen nutzen. Der Leser darf weder Profile speichern noch rotieren, Nachweise schreiben oder Verlauf löschen. Betrieb ohne Konfigurationsrecht darf keine Aliase, Profile oder Nachweise ändern. Fehlende CSRF-Token in einer Sitzung und GET auf Schreibaktionen dürfen keinen Auftrag starten.
- Im Labor Profil speichern, Katalog abrufen, Vorschau wiederholt ausführen und die drei nativen Peer-Felder sowie beide Tunnel vergleichen. Eine Vorschau darf keinen Schreibvorgang auslösen. Anschließend die erforderliche manuelle Konfigurationsprüfung je Familie vornehmen und explizit aktivieren. Vor dem ersten Wechsel den bisherigen Zustand sowie beide Routen kontrollieren. Für den kontrollierten Wechsel den Zeitplan und Watchdog zunächst deaktiviert belassen.
- Nach dem Wechsel in **VPN → WireGuard → Peers** die drei verwalteten Felder mit der Tabelle für die gewählte Betriebsart vergleichen. Alle übrigen Felder müssen unverändert sein. Geladenen Endpoint, frischen Handshake, Datenverkehr, bestätigten Exit und ununterbrochene Kontrollverbindung prüfen. In einer gesonderten VM-Sitzung regulären Reload, WAN-Wechsel und Neustart vornehmen. Bei Neustart ist eine Unterbrechung der gesamten VM zu erwarten. Danach beide Tunnel und Routen erneut prüfen.
- Bei parallelen UI-/Zeitplanauslösern darf kein doppelter Wechsel erfolgen. In einer separaten Testkopie einen fehlerhaften Exit-Check und eine zeitweise nicht erreichbare Bestätigungsstelle durch kontrollierte Netzbedingungen testen. Vorzustand und Rücknahme prüfen. Bei widersprüchlicher Fremdänderung muss der Ablauf ohne Überschreiben stoppen.
- Für Watchdog-Tests nur im isolierten Labor die Automatik gezielt wieder aufnehmen. Ein einzelnes gestörtes Ziel, DNS-Fehler, fehlende WAN-Funktion oder ein administrativ deaktivierter Tunnel dürfen keine blinde Reparatur starten. Bei eindeutiger Störung Schwelle, Abkühlzeit, Wiederholungen und Reparaturgrenze prüfen. Vor den weiteren Ausfalltests erneut pausieren.
- Beim Upgrade, bei Rückgabe an die native Verwaltung und beim Entfernen nach [Build.md](Build.md) vorgehen. Tatsächliche Softwarestände, Konfigurationsvarianten, Datum, Ergebnis je Szenario und verbleibende Unsicherheit dokumentieren. Keine Vollkonfigurationen, Zugangsdaten, IP-Antworten oder Mitschnitte weitergeben.


## Abnahme 0.3.0 auf einer eigenen VM

1. Einen Snapshot mit 0.2.0 und je einem pausierten Profil pro Modus aktualisieren. Alle neuen Optionen müssen zunächst aus sein. Prüfen, dass weder automatischer Versand noch DNS-Änderungen stattfinden.
2. [Widget](Widget.md) als lesender Benutzer öffnen. Keine Bedienaktionen und kein ausgelöster Netzwerkjob. Als Betriebsbenutzer nach bewusster Freigabe prüfen. Berechtigung entziehen und neu laden. Handshake-Lücken, ausgefallenen Prüfdienst, Aliasänderungen, Profilwechsel und offene Entwürfe darstellen.
3. [Statusglocke](Notifications.md) auswählen und nach der Freigabe eine Testmeldung senden. Testsperre und Sichtbarkeit mit Leserechten prüfen. Für externe Tests ausschließlich dedizierte, kontrollierte Empfänger mit neuen Sendetokens verwenden. Pro Kanal Zustellung, Zertifikatsfehler, Störung, Erholung, Wiederholungsunterdrückung und lokale Zusammenfassung prüfen. Eine Zustellstörung darf keinen Tunnelwechsel auslösen.
4. Eine auf den Peer-Abschnitt reduzierte Testdatei abgleichen. Im Netzwerkprotokoll des Browsers darf keine Datei versendet werden. Vor dem Speichern die Zuordnung zur vorhandenen Instanz prüfen. Einstellungsänderungen abbrechen und kontrollieren, dass die Firewall unverändert bleibt. [DNS-Filter](Mullvad.md) mit harmlosen Testdomains in beiden IP-Familien prüfen.
5. [Signierte Entwicklungspakete](../../../distribution/README.md) an einer isolierten Quelle aktivieren. Vor und nach Neustart mit der Firmwareverwaltung aktualisieren. Signaturfehler, Wechsel auf einen neueren stabilen Stand und Entfernen der Quelle prüfen. Andere Quellen und der Kontrolltunnel müssen unverändert bleiben.

## Wiederholbare Abnahme für 0.6.5

**Ausstehende Betriebsprüfung.** Nur im Netz aus „Aufbau und Voraussetzungen“ durchführen. Vor jeder Variante Snapshot inklusive geschütztem `/conf` zurückspielen. Managementkonsole, zweite Instanz und beide Uplinks vor dem ersten Eingriff kontrollieren. Für die beobachteten Störungen Automatik vorher pausieren. Während manueller Eingriffe keine Tests an produktiven Geräten. Die folgenden Bezeichner durch die eigenen Laborwerte ersetzen.

### Paket und Wiederanlauf

Für jeden Ausgangsstand 0.6.3 und 0.6.4 eine VM mit Plugin allein und eine mit exakt zugehörigem Helfer vorbereiten. Jeweils ein aktives und ein pausiertes Profil mit unveränderten Freigaben, gespeichertem Entwurf und künftigem Termin prüfen. Vorher und nachher in der lokalen Konsole ausführen.

```sh
opnsense-version -a
freebsd-version -ku
php -v
php --ri phalcon
python3 -V
pkg query '%n %v %q' os-mullvad-rotator
pkg info -e mullvad-rotator-pq && pkg query '%n %v %q' mullvad-rotator-pq
ifconfig wg7 | head -n 1
ifconfig wg3 | head -n 1
pfctl -si
pfctl -vvsr | grep -E -A 1 'MV_NO_WAN_|route-to \(wg7 '
```

In einer VM mit **separater, bereits vertrauenswürdig eingerichteter Testquelle** das [geprüfte Paketpaar](../../../distribution/README.md) verwenden. Prüfwerte, Commit und Quellbaum für beide Pakete vergleichen. Zuerst den Solverplan prüfen. Nur bei ausschließlich erwarteten Aktualisierungen auf 0.6.5 fortfahren.

```sh
set -- os-mullvad-rotator
if pkg info -e mullvad-rotator-pq; then set -- "$@" mullvad-rotator-pq; fi
pkg upgrade -n -r SsakalisPlugins "$@"
pkg upgrade -U -r SsakalisPlugins "$@"
pkg check -s "$@"
```

Alternativ das [manuelle Paket](Build.md) ausschließlich in einer Wegwerf-VM mit verifizierter Herkunft testen. Sollzustand nach der Installation sind dieselben UUIDs, dieselbe Pause, Freigabe, alte MTU-Bindung, Sperrzeiten, Zeitplan, Tagesbuchung, Kill-Switch-Regeln und derselbe Peer. Der Helfer bleibt bei der Einzelinstallation abwesend. Ohne bestätigte Prüfung des verwalteten Pakets ist PQ gesperrt. Die lokale Nachprüfung ausdrücklich starten. Einen Prozessabbruch vor und nach einer nativen Änderung mit dem Testmodell aus `tests/test_upgrade.py` und anschließend mit VM-Snapshots prüfen. Ein bereits gebuchter Tag und Reparaturzyklus dürfen keinen zweiten unabhängigen Auftrag zulassen.

### Sollwerte und Nachweise je Durchlauf

| Versuch | Handlung im Labor | Erwartung und Nachweis |
|---|---|---|
| Gesunder Pfad | Single-Hop und Multihop getrennt aktivieren, danach PQ nur in den Varianten mit geprüftem Helfer. Alle Befehle aus A und B wiederholen. | A und B zeigen den erwarteten Exit und vorgesehenen DNS-Weg. C bleibt auf seinem bisherigen Weg. Zweite WG-Instanz ohne Unterbrechung, unveränderte Endpoints und steigende Zähler. |
| Stiller Tunnel | Wie unter C nur den Transport des Testtunnels am Laborgegenüber unterbrechen. Monitoring noch aktiv halten. | Frische geschützte externe Verbindungen scheitern, lokale Dienste und C funktionieren. Für den getrennten Reparaturtest Automation nur kontrolliert wieder freigeben. Keine Reparatur nach einer Einzelprobe. |
| Gateway down | Gateway nachweislich down, Regelneuberechnung abwarten. Beide Skip-Einstellungen in getrennten Snapshots. | Jeden WAN-Block, Schutz der Routerquelle und WG-Policy getrennt vergleichen. Ohne Prüfpfad kein Eingriff. Mit fehlendem LAN-Pass greift die nachgeordnete Sperre. |
| Antwort nach wirksamer Filteränderung verloren | Bei abgetrennten Clients mit `test_guard_transaction.py` die Fehlerpunkte wiederholen. In einer instrumentierten Wegwerf-VM nur die Rückmeldung des Laboradapters nach dem Reload unterdrücken. Neuen und alten Plan jeweils an beiden Uplinks prüfen. | Abschalten bleibt fehlgeschlagen. Vorheriger Schutz muss erneut geladen und belegt sein oder dauerhaft als unbestätigt erscheinen. Fremde Revision nie anwenden. Erst nach manueller Prüfung „Schutz abgleichen“. |
| Abbruch, Helfer und Katalog | Neustart mit offenem Vorgang, leerem flüchtigem Laufzeitverzeichnis, nicht verfügbarem oder gesperrtem Helfer. Katalog und Rotation am selben Tag fällig werden lassen. | Kein zweiter Wechsel, keine klassische Ersatzsitzung für PQ. Vorübergehende Katalogstörung verdrängt die Überwachung nicht. Nur eindeutig belegte Ziele übernehmen. |
| Rückkehr | Ausfall aufheben. Schutz, neuen Datenpfad und Exit belegen. Erst dann Zeitplan aktivieren, nächsten Termin abwarten. | Ein bestätigter Tageswechsel, korrekte lokale Tagesbuchung. Nach Verlassen von PQ-Multihop ursprüngliche MTU. Widget und Übersicht stimmen bei gleicher Aktion überein. |

Für jeden Versuch je Client und Familie die frischen TLS-, DNS- und lokalen Gegenproben aus B verwenden. Auf beiden Uplinks die zielbezogenen Blockzähler und bei Bedarf den eng gefilterten Mitschnitt aus C abgleichen. Auch den Kontrollclient zeitgleich prüfen. „Nur IPv4“ lässt IPv6 ausdrücklich ungeprüft. Je Zeile Zeit, Variante, Regelkennungen, Zählerdifferenz, beobachteten Datenweg und Ergebnis getrennt dokumentieren. Unbeobachtete Fälle als „nicht praktisch geprüft“ kennzeichnen. Bei einem Leak Clients isoliert lassen und auf den letzten konsistenten VM-Stand zurückgehen.

## 0.6.6 · Clientsperre und Wiederanlauf abnehmen

**Offene Betriebsabnahme.** Nur mit separatem Hypervisorzugriff, VM-Snapshot inklusive `/conf`, unabhängigem Managementnetz und eigener Laborinstanz beginnen. Die folgenden Schritte ergänzen die Abschnitte A bis C. Für diesen Durchlauf A als einziges Gerät im Testprofil fest binden. C ist Kontrollclient. Die neue zeitweise Sperre erfordert den eingerichteten Plugin-Kill-Switch. Native Mehrgerätepläne bleiben eine eigene Variante. Bei unklarer Adresszuordnung, CARP oder fehlender Sicherung abbrechen. Keine echten Zugangsdaten, Anwendungsinhalte oder fremden Geräte für eine Störung verwenden.

### Vorbereitung und Abbruch

1. Zwei getrennte WANs, erlaubten lokalen Dienst und zwei WireGuard-Instanzen wie oben aufbauen. Testnetz nach außen auf die notwendigen Laborziele begrenzen. Keine künstliche Sperre vor das zu prüfende Testziel setzen. Einen eigenen kontrollierten Echo-Dienst je Familie mit Zeitstempeln für TCP und UDP und einen Labor-DNS-Namen vorbereiten. Nur harmlose Marker mit Laufnummer und Testzeit senden.
2. Vor jeder Störung im Normalbetrieb von A und C je einen TCP- und UDP-Datenstrom starten. Mit einem auf dem Testclient installierten `iperf3` und dem zugehörigen Laborserver beispielsweise in getrennten Terminals `iperf3 -c "$LAB_IP" -p 5201 -t 180 -i 1` und `iperf3 -c "$LAB_IP" -p 5202 -u -b 8K -t 180 -i 1` nutzen. Für C eigene Serverports wählen. Auf dem Ziel je Port einen Listener mit `iperf3 -s -p "$PORT"` starten. Neue Verbindungen und uncached DNS parallel nach Abschnitt B prüfen. Für IPv6 eigene Zieladresse und Ports verwenden.
3. Die folgenden Variablen in der lokalen VM-Konsole auf die tatsächlichen Testwerte setzen. Auf LAN, WG und **beiden** direkten Uplinks jeweils einen begrenzten, rein beobachtenden Filter zum einzelnen Laborziel nutzen. In einem eigenen Durchgang DNS zum vereinbarten Resolver prüfen. Zeitmarken von Sender, Empfänger, Regelzählern und Journalphasen abgleichen. Nur anonymisierte Deltas ins Protokoll übernehmen.

```sh
opnsense-version -a
freebsd-version -ku
ifconfig "$WG_TEST" | head -n 1
ifconfig "$WG_CONTROL" | head -n 1
route -n get "$LAB_IP"
pfctl -si
pfctl -vvsr | grep -E -A 1 'MV_NO_WAN_|route-to |block drop in quick'
pfctl -vvss | grep -F -A 5 -- "$LAB_IP"
# Für jede Schnittstelle und Familie einzeln in einem eigenen Terminal.
tcpdump -n -q -i "$DEV" -c 100 "host $LAB_IP and (tcp port 5201 or udp port 5202)"
tcpdump -n -q -i "$DEV" -c 50 "host $DNS_IP and port 53"
```

Bei Zeitüberschreitung den einzelnen Mitschnitt beenden. Verschlüsselter Transport zum Relay auf WAN ist normal. Ein klar erkennbarer direkter Testfluss, ein unerwarteter DNS-Weg, ein Paket am ungeprüften Ersatz aus einer geschützten Clientverbindung, ein geänderter Kontrolltunnel oder der Verlust des Managementzugangs ist ein Abbruchgrund. Dann A unabhängig abtrennen, die Testautomatik über den isolierten Laborzugang stoppen, Belege sichern und zu einem konsistenten VM-Snapshot zurückkehren. Bei unvollständiger Messung das Ergebnis offen lassen. Kein globaler State-Flush, keine manuelle Journalbearbeitung und kein pauschaler WireGuard-Neustart.

### Durchläufe und Sollwerte

Alle Durchläufe mit Single-Hop und Multihop, anschließend bei vorhandenem geprüftem Paketpaar mit PQ wiederholen. Getrennte Protokolle für IPv4, IPv6-Block und IPv6-Tunnel führen. Für **Nur IPv4** nur IPv4 werten. Der Nachweis einer geladenen Regel, ein Handshake und empfangene Clientdaten sind drei getrennte Messpunkte.

| Fall | Eingriff in der Laborumgebung | Sollwert und Messpunkt |
|---|---|---|
| Referenz | A und C nach Abschnitt B prüfen, DNS gegen den vorgesehenen Resolver, beide unabhängigen Tunnel beobachten. | A am erwarteten Exit, C unverändert über WAN. Richtige MTU, DNS-Weg, lokale Dienste und Managementzugang dokumentiert. |
| Fehlender oder inaktiver Hop | Im isolierten Testadapter einen unveränderten eigenen Vorgänger aus der gültigen Testliste entfernen bzw. inaktiv melden. Vor dem bestätigten Ersatz am kontrollierten Gegenüber einmal falschen Exit, einmal keine Antwort und einmal nicht verfügbaren Prüfdienst vorgeben. Keine Produktionsantwort manipulieren. | Vor der ersten Peer-Änderung stehen auf jeder geschützten Familie die schnellen Blocks vor jedem Pass. Alte eindeutig zugeordnete A-States verschwinden, C und die gebundene Routerprobe bleiben erreichbar. Während des Haltens keine alten oder neuen A-Flüsse über WG oder WAN, einschließlich DNS. Auch geroutete lokale Dienste für A sind in dieser Phase gesperrt. Kein ungeprüftes Ziel als bestätigt anzeigen. |
| Ausfall und Reload | Getrennt stillen Tunnel und erkanntes Gateway-down simulieren. Während der offenen Sperre Filter regulär neu laden. In separater instrumentierter VM die Hook-Ausgabe für eine Familie oder die WAN-Sperre nur eines Uplinks unvollständig liefern. | WAN- und Probewegsbefunde pro Familie stimmen mit PF überein. Kein Peer-Schreiben bei unvollständiger Vorbereitung. Unklarer Zustand bleibt als solcher markiert. Direkt vor und nach jedem Reload messen, insbesondere vor dem nächsten Tick. |
| Abbruch und Boot | VM-Snapshot an den Phasen prepared, written, applied, verified, opening und restored anlegen. Jeweils Neustart mit flüchtigem Laufzeitverzeichnis. Währenddessen vom extern beobachteten Testclient kontinuierlich senden. | Solange keine dauerhafte Verifikation vorliegt, keine Pakete über das unbestätigte Ziel. Geschützter Vorzustand oder offene Sperre bleiben nachvollziehbar. Kein zweiter Wechsel, keine zweite Reparaturbuchung. Bei aktivierter lokaler Meldung eine Glocke, bei simuliertem Empfänger keine Doppelzustellung. |
| Wiederaufnahme | Erst Prüfdienst wieder verfügbar machen und Sperrzeit abwarten. Dasselbe Ziel mit [resume-journal](Operations.md) nachprüfen. Im zweiten Lauf einen anderen zulässigen Ersatz ausdrücklich bestätigen. Davor eine veraltete Bestätigung als Negativkontrolle versuchen. | Veraltete Bestätigung scheitert ohne Eingriff. Nur ein neuer Eingriff zählt. Öffnung erst nach Prüfung von Peer, Route, MTU, ggf. PQ, erwarteter Exit-Identität und dauerhaftem Verifikationsvermerk. Danach normale WAN-Sperren und echte Verbindungen erneut testen. |
| Tagesgrenze | Laborsystem auf lokale Zeitzone Europe/Berlin setzen. Abruf und Termin testweise beide 23:59. An getrennten Tagen Abruf vor bzw. nach Mitternacht beenden. Anschließend den normalen Nachttermin prüfen. | Genau ein Auftrag für jeden noch gültigen Termin, kein Nachholen eines abgelaufenen Tages. Bei bestehender Reservierung entscheidet nur das Journal. Keine Nebenwirkung auf C und die zweite Instanz. |

### Paketmatrix der Wegwerf-VM

Für 0.6.3, 0.6.4 und 0.6.5 jeweils getrennt Plugin allein und Plugin mit Helfer aufsetzen. In jeder VM auch den pausierten Zustand, einen separaten Entwurf, offene negative Clientprüfung, ursprüngliche MTU, Zeitplan, Sperrzeiten und explizit widerrufene Freigabe prüfen. Einen Durchlauf mit offenem alten Journal ausschließlich im getrennten Snapshot bei unabhängig isoliertem A durchführen. Vor dem Upgrade den Abschnitt „Paket und Wiederanlauf“ wiederholen. Eine kontrollierte lokale Quelle mit verifiziertem Testschlüssel und passenden 0.6.6-Artefakten ist Voraussetzung. Den Namen der Laborquelle als `LAB_REPO` setzen.

```sh
set -- os-mullvad-rotator
if pkg info -e mullvad-rotator-pq; then set -- "$@" mullvad-rotator-pq; fi
pkg version -t 0.6.5 0.6.6.a1780000000
pkg version -t 0.6.6.a1780000000 0.6.6
pkg version -t 0.6.9 0.6.10
pkg upgrade -n -r "$LAB_REPO" "$@"
```

Dreimal `<` und ausschließlich die vorgesehenen Aktualisierungen auf 0.6.6 erwarten. Erst nach Kontrolle des Plans in dieser VM ausführen.

```sh
pkg upgrade -U -r "$LAB_REPO" "$@"
pkg check -s "$@"
pkg query '%n %v %q' "$@"
```

Keine durch den Paketwechsel ausgelöste Rotation, Helferinstallation oder Regeländerung. Bei PQ das Paketpaar und die Herkunft prüfen, dann **Profile → Quantenresistenz → Paket erneut prüfen** mit den erforderlichen Rechten ausführen. Bis dahin keine Helferausführung. Mit zwei Neustarts die einmalige Übernahme und die wiederholbare Anzeige verifizieren. Erst bei erfüllten Sollwerten die geplante Rotation im Labor freigeben.

## Abnahme 0.6.7

**Offen.** Nur in einer ausdrücklich freigegebenen Wegwerf-VM mit dem obigen Aufbau arbeiten. Konfiguration und private Plugin-Daten verschlüsselt sichern, VM-Snapshot erstellen und den Rückweg über eine unabhängige Konsole testen. Für jeden Versuch das Profil, seine Instanz und den gebundenen Peer aus der eigenen Konfiguration ermitteln. Die unabhängige zweite Instanz sowie Kontrollclient C und Verwaltung durchgehend beobachten. Ausschließlich synthetischen Verkehr und freigegebene Laborziele verwenden.

1. **Referenz aufnehmen.** Im Paketmitschnitt der Laborumgebung LAN, zugewiesenes WG-Interface und beide WANs getrennt beobachten. In der Firewall die geladenen Regeln, Zähler und States vergleichen. An A und B nacheinander bestehende und neue TCP- und UDP-Verbindungen sowie DNS-Abfragen zum eigenen Testdienst prüfen. Den Kontrolltest an C wiederholen. Je Uplink IPv4, gesperrtes IPv6 und getunneltes IPv6 getrennt protokollieren. Nur gewählte Clients und ihr vorgesehener DNS-Weg dürfen den Tunnel verwenden. Routerproben separat erfassen.
2. **Pfad und Filter testen.** In einer Kopie einen negativen Test erfassen. Ausschließlich die Beschreibung ändern, eine Labor-Lease erneuern, den Filter neu laden und ein allgemeines Review ausführen. Wechsel und PQ müssen bis zur passenden Prüfung gesperrt bleiben. Einen anderen Client, eine andere Familie und schließlich den passenden Client erneut testen. Die wirksamen Sperren auf jedem WAN prüfen. Bei VTI den tatsächlich filternden Pfad einschließlich `enc0` kontrollieren. Bei übersprungenem Filter oder uneindeutiger Adresse muss der Eingriff ausbleiben. Zustände der Firewall und von C müssen erhalten bleiben.
3. **Wiederaufnahme prüfen.** Im instrumentierten Klon den Vorgänger gezielt aus dem Laborkatalog nehmen und die Antwort nach dem Speichern unterbrechen. Abweichenden laufenden Peer, Filterreload, Prozessverlust und Boot einzeln nachstellen. Bei erforderlicher Isolation dürfen weder direkter WAN-Verkehr noch Verkehr über ein ungeprüftes Ersatzziel passieren. Ein fremder Peer bleibt unangetastet. Jeweils die Sperre und die lokale Meldung vor dem [autorisierten Wiederanlauf](Operations.md) nachweisen. Mit dem ursprünglichen 0.6.5-Vorgang die erste Prüfung scheitern lassen, die Ursache beheben und erneut bestätigen. Genau eine ursprüngliche Buchung, kein zweiter Schreibvorgang bei bereits laufendem Ziel und keine Aufhebung fremder Clientbefunde erwarten.
4. **Zeit und Bedienung prüfen.** In einer vorbereiteten Kopie eine fehlerhafte Abruffrist und zwei Watchdogs verwenden. Status ohne Reparatur öffnen und anschließend den Tick beobachten. Vor 23:59 lokal manuell aktualisieren und die Folgetagssperre getrennt simulieren. Maximal ein Tageslauf, beide Watchdogs und eine Meldung je wirklichem Vorfall sind erforderlich. Bei einem zweiten Schutzfehler nach unterbrochener Entwarnung erneut die lokale Warnung prüfen. Mit 24 und 25 erlaubten Hosts im Entwurf messen. Die aktive Historie muss identisch bleiben. Eine neue Kataloggeneration zwischen Route und Versand darf keine neue alte Probe zulassen. Bei der PQ-Nachprüfung offene Eingaben beibehalten, den Aktionsstatus mit einer frischen Ansicht vergleichen und keinen weiteren POST auslösen.
5. **Acht getrennte Paketläufe.** Je Snapshot von 0.6.3, 0.6.4, 0.6.5 und 0.6.6 einmal nur das Plugin und einmal das vorhandene Paar auf 0.6.7 bringen. Vorher alle Profile pausieren. Die Vorabansicht und die Registrierung nach dem [Build-Verfahren](Build.md) prüfen. Die Befehle setzen eine separat geprüfte Laborquelle namens `SsakalisPlugins` voraus. Für jeden Ausgangsstand nur die zum Bestand passende Vorschau ausführen.

```sh
pkg version -t 0.6.6 0.6.7.a1780000000
pkg version -t 0.6.7.a1780000000 0.6.7
pkg version -t 0.6.9 0.6.10
pkg upgrade -n -r SsakalisPlugins os-mullvad-rotator
pkg upgrade -n -r SsakalisPlugins os-mullvad-rotator mullvad-rotator-pq
```

Dreimal `<` und nur die angeforderten Pakete erwarten. Erst nach geprüfter Herkunft im isolierten Labor aktualisieren. Beim Paar Version, Commit und Quellbaum abgleichen, die Nachprüfung ausdrücklich bestätigen. Ohne Helfer darf keiner hinzukommen. Kein automatischer Wechsel. Nach zwei Starts MTU, Entwurf, aktive und pausierte Profile, Sperren, Tagesbuchung, Reparaturbudget, Zeitplan, Katalogfrist und Messfortschritt vergleichen. Eine Unterbrechung separat im Klon prüfen. Sowohl beim fortgesetzten als auch beim abgebrochenen Ausbau darf kein Auftrag während des Dateiwechsels starten. Den [Wartungsablauf](Operations.md#paketwartung-ab-067) nur bei intaktem Paket und belegtem Abbruch abschließen.

**Abbruch und Rückkehr.** Bei unerwartetem Ausgang, veränderten Kontrollpfaden, fehlender Sperre, unbekanntem Eigentümer, doppelter Buchung oder fehlendem Beleg sofort den Versuch stoppen. Testclients extern isoliert lassen. Den vollständigen gesicherten Stand offline wiederherstellen und die Referenzprüfung wiederholen. Kein Downgrade über offene Vorgänge. Je Versuch nur Versionen, Variante, bereinigte Beobachtungen, Soll und Ist sowie das Ergebnis festhalten.

## Abnahme 0.6.8

**Offen bis zur Messung auf OPNsense CE 26.7 amd64.** Die folgenden Versuche gehören in ein eigens freigegebenes, isoliertes Labor mit unabhängiger Verwaltung. Vor jedem Durchgang die Wiederherstellung aus dem VM-Snapshot und der verschlüsselten Sicherung aller zusammengehörigen Daten prüfen. Testclients bei unklarer Filterwirkung zusätzlich unabhängig vom Prüfling isolieren. Beobachtungspunkte auf beiden Seiten der zusätzlichen Isolation einrichten. Eine dort verworfene Verbindung belegt für sich keine Wirkung der Firewall.

### Zehn Upgrades und zwei Starts

Für 0.6.3, 0.6.4, 0.6.5, 0.6.6 und 0.6.7 jeweils zwei eigene Klone verwenden. Auf einem nur das Plugin, auf dem anderen Plugin und zugehörigen PQ-Helfer installieren. Version und Herkunft vor und nach jedem Schritt nach [Build](Build.md) prüfen. Die nachfolgenden Vergleiche müssen jeweils `<` liefern.

```sh
pkg version -t 0.6.7 0.6.8.a1780000000
pkg version -t 0.6.8.a1780000000 0.6.8
```

1. Für den regulären Updateversuch die Profile mit ihren Bindungen und getrennten Entwürfen erfassen, Aufträge abschließen und pausieren. Die Vorschau der isolierten Testquelle muss ausschließlich die gewünschten Pakete auswählen. Nach geprüfter Herkunft im Labor tatsächlich auf 0.6.8 aktualisieren. Beim Paar identische Version, Commit und Quellbaum und die autorisierte Helferprüfung belegen. Beim Einzelpaket darf kein Helfer hinzukommen.
2. Zweimal starten. Jeweils die Oberfläche öffnen, Instanz, Peer, Entwurf, aktive Einstellungen, Pause, Katalogfrist, lokale Warnungen, offenen Clientbefund, Zeitplan, Tagesbuchung, Reparaturbudget, MTU und Filter mit den vorherigen Daten vergleichen. Auch ein aktives Profil mit ausstehendem Vorgang in einem eigenen gesicherten 0.6.7-Klon prüfen. Ohne Freigabe darf es keinen Zielwechsel geben. Die Übernahme einmal unterbrechen und im nächsten Start auf Verlust und doppelte Buchungen prüfen.
3. Je Variante Paketidentitäten, Ergebnis der Installation, Startnummer, Soll und Ist getrennt dokumentieren. Eine Solver-Vorschau, die Installation in einer frischen FreeBSD-VM und die synthetischen Journale ersetzen keinen dieser zehn Nachweise.

### Gespeicherter und laufender Peer

Hier bezeichnen **Relay A** und **Relay B** den bestätigten Vorgänger und das ungeprüfte Ziel. Die oben beschriebenen Clientgeräte behalten ihre eigenen Rollen. Auf einem ausgewählten Gerät und parallel auf Kontrollclient C bestehende und neue TCP- und UDP-Verbindungen, IPv4, IPv6, DNS, erlaubte und gesperrte lokale Dienste beobachten. Für jeden Uplink den Paketweg an LAN, Tunnel und WAN mit Regelzählern und zugehörigen PF-States vergleichen. Bei VTI oder `enc0` den tatsächlich filternden Pfad einbeziehen. Den zweiten Tunnel und den Verwaltungszugang fortlaufend unabhängig prüfen.

1. Zunächst den normalen WAN-Schutz und die erlaubte Tunnelnutzung messen. In einem instrumentierten Klon B speichern und anwenden. Die unabhängige Exit-Prüfung kontrolliert fehlschlagen lassen. Bei der Rücknahme nach Speichern von A einmal die Schreibantwort verlieren lassen (`rollback`) und in einem frischen Klon unmittelbar nach der dauerhaften Phase `reverted` stoppen. Vor dem Wiederanlauf A im Modell und B direkt am laufenden WireGuard-Interface belegen. Die interne Anzeige allein genügt nicht.
2. A im Laborkatalog zurückziehen. Bei Single-Hop sowie für beide Multihop-Rollen wiederholen. Vor und nach der Wiederherstellung, beim erneuten Tick und nach Neustart Zuordnung, Journalphase, Budget, laufenden Peer, zusätzliche geladene Regeln und States des gewählten Clients vergleichen. Weder direkte WAN-Verbindungen noch Verkehr über das ungeprüfte Ziel dürfen durchkommen. Die passenden Altverbindungen müssen unterbrochen sein. Die Referenzpfade von C, zweitem Tunnel und Verwaltung müssen unverändert bleiben. Einen fehlgeschlagenen Filterreload und einen offenen Client-Retest getrennt nachstellen. Ein erneutes allgemeines Review darf kein Veto aufheben.
3. Mit zulässigem A die vollständige Rückkehr messen, bei bereits laufendem A unnötiges Anwenden ausschließen. In getrennten Klonen das wieder zulässige B und einen ausdrücklich bestätigten geeigneten Ersatz nach [Betriebsanleitung](Operations.md) prüfen. Eine veraltete Bestätigung muss wirkungslos bleiben. Vor dem Öffnen Modell und Laufzeit, Filter, Route, Tunnel, vorgeschriebenen Prüfpfad, Exit, MTU und beim Paar die echte PQ-Sitzung für jeden Hop kontrollieren. Danach ausschließlich den vorgesehenen Verkehr wieder zulassen. Je Versuch genau einen Abschluss und unveränderte fremde Befunde nachweisen.

**Sofort abbrechen** bei unbekannter Bindung, unbelegter Sperre, unerwarteten Paketen, verbleibenden passenden States, Veränderungen der Kontrollpfade oder unklarem Sitzungsnachweis. Betroffene Clients unabhängig isoliert lassen. Falls ein offener Peer-Vorgang den erforderlichen Client-Retest verhindert, den Vorgang mit seinen Nachweisen erhalten. Ohne belegten sicheren Rückweg den vollständigen konsistenten Snapshot offline wiederherstellen und die Referenzmessung wiederholen. Keine Einzeldateien entfernen oder ältere Pakete über offene Journale installieren.

## Abnahme 0.6.9

Dieser Teststand erfordert vor Stable eine gesondert freigegebene, isolierte OPNsense-Umgebung. Vor jedem Versuch Snapshot und Wiederherstellung prüfen, unabhängige Konsole und Managementverbindung sichern und den Testclient außerhalb der Appliance isolierbar machen. Sollwerte, Zeitquelle und Rückweg vorab protokollieren. Die folgenden Nachweise stehen aus.

### Zwölf reguläre Upgrades

Je zwei unabhängige Klone von 0.6.3, 0.6.4, 0.6.5, 0.6.6, 0.6.7 und 0.6.8 vorbereiten. Pro Version einmal nur das Plugin und einmal das passende Paar auf 0.6.9 aktualisieren. Vorher und nachher Quelle, Paketversion, ABI, Prüfsummen, Commit und Tree belegen. Bei einer späteren signierten Fassung erneut von frischen Vorgängerständen beginnen und die Signatur prüfen. Ein installiertes Laborpaket gleicher Version kann trotz abweichender Herkunft als aktuell gelten.

1. Ohne offenen Vorgang die Automation pausieren und die normalen Installations- und Wartungssperren beachten. Die echten Appliance-Hooks einschließlich Registrierung, configd und Start prüfen. Die isolierte Paketregistrierung mit abgeschalteten Hooks in FreeBSD ersetzt diesen Schritt nicht.
2. Aktive Einstellungen und getrennten Entwurf, Instanz und Peer, Profilbindungen, Multihop, Entry und Exit, Länderwahl, MTU, PQ-Modus, Schutzregeln, offene Clientbefunde, Abruffristen, Zeitplan und Warteschlange protokollieren. Nach zwei getrennten Starts jedes Mal mit Oberfläche und Laufzeit vergleichen. Eine weiter offene negative Prüfung bleibt bis zum passenden erneuten Clienttest wirksam.
3. Zusätzliche Klone mit unterbrochenen Vorgängen vorbereiten. Keine Sperre umgehen. Den Übergang zwischen flüchtiger und gespeicherter 429-Frist, die lokale Wiederherstellung überlagerter Warnungen und die WAN-Anzeige nach Regel- und Paketprüfung getrennt prüfen. Nur synthetische Antworten und simulierte Empfänger einsetzen.

### Rücknahme mit vorbereitetem Ersatz

Für klassischen Betrieb und PQ jeweils vor und nach Buchung des Ersatzversuchs testen. Bei vorhandener Instrumentierung den geladenen Filter verlieren lassen und separat einen passenden Verbindungszustand wiederherstellen. Auch einen erneuten Abbruch beim Rückweg prüfen. Während jeder Unsicherheit den Client unabhängig isoliert halten.

1. Gespeicherten Peer A, laufenden Peer B, vorbereiteten Ersatz C, Transaktionskennung und Versuchszähler getrennt erfassen. Vor der Übergabe an den ursprünglichen Vorgang geladene Regeln, bestehende und neu entstehende Verbindungen sowie externe Verkehrsmessung abgleichen. Ein Marker oder die Anzeige „geladen“ genügt nicht. C darf in diesem Schritt keinen Peer ändern. Die bisherige Buchung bleibt genau erhalten.
2. Für den gewählten Client beide Richtungen prüfen. Den allgemeinen WAN-Schutz und die zusätzliche temporäre Sperre getrennt belegen. IPv4, IPv6, DNS, beide Uplinks und vorhandene Sonderpfade wie VTI und `enc0` einbeziehen. Kontrollclient, zweiter WireGuard-Tunnel und Management müssen durchgehend unverändert bleiben.
3. Nur mit aktueller Bestätigung und belegtem Ziel fortfahren. Für PQ die tatsächlich wiederhergestellte gültige Sitzung mit Hop-, Exit- und MTU-Nachweisen erfassen. Erst nach vollständigem Nachweis die Isolation lösen.
4. Bei unerwartetem Verkehr, fehlendem Nachweis, fremdem Besitzer, Änderung einer Kontrollverbindung oder doppelter Buchung sofort abbrechen. Isolation aufrechterhalten und nur einen nachweislich konsistenten Stand wiederherstellen. Keine Journal-, Ergebnis- oder Sperrdateien löschen. Offene P1-Fälle, fehlende Upgrades, reale PF-Prüfung oder PQ-Wiederherstellung schließen eine Stable-Empfehlung aus.

## Abnahme 0.6.10

Historischer Nachtrag zur Paketmatrix. Für 0.6.10 waren 14 Upgradepfade vorgesehen, jeweils von 0.6.3 bis 0.6.9 mit dem Plugin allein und mit dem passenden PQ-Helfer. Dazu kamen zwei getrennte Herkunftskontrollen bei gleicher Version. Die zwölf Pfade für 0.6.9 bleiben unverändert. Aus diesen Plänen lässt sich keine erfolgreiche Installation auf einer Appliance ableiten.

## Abnahme 0.6.11

**Appliance-Prüfung offen.** Ausschließlich ein ausdrücklich freigegebenes, isoliertes OPNsense-Labor verwenden. Vor jedem Versuch die unabhängige Konsole, das verschlüsselte Backup und die Rückkehr zum unveränderten Snapshot prüfen. Ohne Freigabe bleiben die Versuche offen.

### 16 Upgradepfade auf 0.6.11

Jede Nummer bezeichnet einen eigenen Lauf. Beim Paar müssen Plugin und PQ-Helfer vor und nach dem Upgrade jeweils aus derselben Ausgabe stammen. Die Variante ohne Helfer muss ohne Helfer bleiben.

| Ausgangsversion | Nur Plugin | Plugin mit PQ-Helfer |
| --- | ---: | ---: |
| 0.6.3 | 1 | 2 |
| 0.6.4 | 3 | 4 |
| 0.6.5 | 5 | 6 |
| 0.6.6 | 7 | 8 |
| 0.6.7 | 9 | 10 |
| 0.6.8 | 11 | 12 |
| 0.6.9 | 13 | 14 |
| 0.6.10 | 15 | 16 |

1. **Solver.** Mit `PKG_TEST_BINARY` und `distribution/tests/test_distribution.py` synthetische Pakete in getrennten Datenbanken prüfen. Bei `pkg upgrade -n -U` nur die vorgesehenen Aktualisierungen erwarten. Versionen und Herkunft in der Datenbank bleiben unverändert.
2. **Zwei zusätzliche Herkunftskontrollen.** Bei gleicher Version 0.6.11 mit abweichendem Commit und Tree jeweils Plugin und Paar prüfen. Der Solver darf das Paket als aktuell melden. Die Identitätsprüfung muss die abweichenden Archive zurückweisen.
3. **FreeBSD.** In einem isolierten Gast mit `ci/companion-freebsd.py` die Registrierung und Dateien des Paketpaars in einem separaten Dateisystem prüfen. `pkg add -I` lässt die OPNsense-Hooks aus.
4. **OPNsense.** Für jede Nummer einen frischen Klon vorbereiten. Automation pausieren und offene Aktionen vor dem regulären Upgrade abschließen. Quelle, Prüfsummen, ABI, Version, Commit und Tree vor und nach dem Wechsel dokumentieren. Die [echten Installationsschritte](Build.md#exercise-the-lifecycle-in-an-isolated-vm), Registrierung, configd und Starthook prüfen. Nach jedem von zwei Starts aktive Profile und Entwürfe, Zeitplan, Peer, MTU, Sperren, Clientbefunde und Schutzregeln mit dem Ausgangszustand vergleichen. Den Kontrolltunnel und die unabhängige Verwaltung durchgehend beobachten. Beim Paar die Paketprüfung und die echte PQ-Sitzung belegen. Bei unklarer Isolation oder unerwartetem Verkehr sofort abbrechen und die betroffenen Clients unabhängig isolieren.

### Anzeige und Nebenwirkungen

Zusätzliche Störungen ausschließlich in getrennten Testkopien simulieren. Für jeden Fall einen Kontrolllauf ohne Fehler vorsehen. Nach Rückkehr des Speichers die PHP-Anzeige beim ersten erfolgreichen Abgleich und nach drei weiteren Ticks prüfen. Nur simulierte Empfänger verwenden. Weder der externe Versand noch abgeschlossene Tunnel- oder Filteraktionen dürfen sich beim lokalen Abgleich wiederholen.

- Nach Abwahl oder erfolgreicher Profilaktion müssen erledigte Profil- und Katalogmeldungen unabhängig verschwinden. Neue und fremde Warnungen bleiben erhalten.
- Bei offenem Wiederherstellungsjournal oder Schutzvorgang die vorrangige Warnung prüfen. Nach Abschluss muss ein weiterhin offener Watchdog-Vorfall mit ursprünglicher Zeit wieder erscheinen.
- Die Folge `timeout → exit_mismatch → wan_down → slow → healthy` in Minutenschritten mit fehlenden Schreibbestätigungen prüfen. Mit Entwarnung `NOTICE`, 240 Sekunden Dauer und fünf simulierte externe Aufrufe erwarten. Ohne Entwarnung `OK` und vier Aufrufe erwarten.
- Mit Daten aus 0.6.10 die Zuordnung vor und nach dem zweiten Abgleich vergleichen. Verwaiste Meldungen ohne eindeutigen Beleg erhalten.

**English.** Run each numbered upgrade on a fresh, authorized lab clone. Odd numbers use the plugin alone and even numbers include its matching PQ helper. Log real hooks and two boots per upgrade. Record the 16 synthetic solver plans, two additional same-version provenance checks and the separate FreeBSD installation without hooks independently.

## Abnahme 0.6.12

**Die Abnahme auf OPNsense steht aus.** Die Tabelle beschreibt 18 geplante Upgrades. Jede Nummer steht für einen eigenen Lauf in einem ausdrücklich freigegebenen, isolierten Labor. Die [Offline-Ergebnisse](Tests.md) dokumentieren wir getrennt davon.

| Ausgangsversion | Nur Plugin | Plugin mit PQ-Helfer |
| --- | ---: | ---: |
| 0.6.3 | 1 | 2 |
| 0.6.4 | 3 | 4 |
| 0.6.5 | 5 | 6 |
| 0.6.6 | 7 | 8 |
| 0.6.7 | 9 | 10 |
| 0.6.8 | 11 | 12 |
| 0.6.9 | 13 | 14 |
| 0.6.10 | 15 | 16 |
| 0.6.11 | 17 | 18 |

### Paketprüfungen

1. Im [Solver-Test](../../../distribution/README.md#test-the-trust-chain) mit synthetischen Metadaten für jede Nummer `pkg upgrade -n -U` prüfen. Nur die angefragten Pakete dürfen im Plan stehen. Die jeweilige Datenbank muss unverändert bleiben. Zusätzlich zwei Herkunftskontrollen für 0.6.12 mit abweichendem Commit und Quellbaum durchführen, einmal für das Plugin und einmal für das Paar. Auch wenn der Solver die Pakete für aktuell hält, muss die Identitätsprüfung die abweichenden Archive ablehnen.
2. Die Probeinstallation unter FreeBSD mit `ci/companion-freebsd.py` separat protokollieren. Sie prüft die Paketdateien und Registrierung ohne OPNsense-Hooks.
3. Für jede Nummer auf OPNsense von einem unveränderten Snapshot starten. Unabhängige Konsole, verschlüsselte Sicherung und Rückweg prüfen. Profile pausieren, offene Vorgänge abschließen und den Kill Switch eingeschaltet lassen. Keine Wartungssperre umgehen. Quelle, Prüfsummen, ABI, Version, Commit und Quellbaum vor und nach dem [Upgrade mit Hooks](Build.md#exercise-the-lifecycle-in-an-isolated-vm) vergleichen. Beim Paar müssen Plugin und Helfer aus demselben Quellstand stammen. Beim Plugin allein muss der Helfer fehlen.
4. Die Registrierung, configd und den Starthook prüfen. Nach **zwei getrennten Starts je Upgrade** jeweils Profile, Zeitpläne, Peer, MTU, Sperren, Clientbefunde und Schutzregeln mit dem Ausgangszustand vergleichen. Den Verkehr des betroffenen Clients unabhängig von der PF-Anzeige auf allen Uplinks für IPv4, IPv6 und DNS messen. Kontrollclient, zweiten Tunnel und Verwaltung durchgehend beobachten. Beim Paar die Paketprüfung und eine tatsächlich wiederhergestellte PQ-Sitzung belegen. Bei unklarer Isolation oder unerwartetem Verkehr sofort abbrechen und betroffene Clients unabhängig isolieren.

### Offline-Gegenproben für Meldungen

Nur temporäre Daten, simulierte Empfänger und eine kontrollierte Uhr verwenden. Für jede Störung den fehlerfreien Ablauf vergleichen. Start und Ende der Aufträge, PHP-Anzeige, ursprüngliche Zeitpunkte, Versandversuche und Filteraktionen getrennt erfassen.

- Bei unlesbarem oder nicht beschreibbarem Zustellvermerk muss ein fälliger Watchdog trotz Kataloghinweis oder Tageszusammenfassung zum Zug kommen. Den Worker ausführen und ein unabhängiges Profil sowie die Rückkehr des Speichers nach dem Tageswechsel prüfen.
- Nach einem abgebrochenen Serverwechsel einen weiteren Versuch ausdrücklich bestätigen. Bei Erfolg mit Entwarnung `NOTICE`, ohne Entwarnung `OK` erwarten. Offene Schutzvorgänge bleiben vorrangig.
- Beim Leeren des Verlaufs einen kurzen und einen dauerhaften Lesefehler je Datei simulieren. Kein unbemerkter Teilabschluss und kein Verlust eines neueren Vorfalls.
- Nach mindestens zwei bestätigten Filteränderungen mit zeitweise unlesbarer Glocke und Quittung den ursprünglichen offenen Timeout prüfen. Ohne offenen Vorfall muss die alte Filterwarnung verschwinden. Der Abgleich darf keine weitere Filteraktion auslösen.
- Das [übernommene Journal aus 0.6.10](Build.md#reproduce-the-0610-notification-fixture) vor und nach dem Wiederaufbau der Glocke fortsetzen oder ersetzen. Nach einem zweiten Start Zuordnung und ersten Zustellversuch prüfen. Fehlende Belege erlauben keine Entwarnung.

**English.** The 18 appliance upgrades remain open. Record hooks, two boots per path, independent PF traffic checks and PQ session recovery separately from the solver plans, the two additional provenance checks and the FreeBSD installation without hooks.

## Abnahme 0.6.13

**Alle 20 Upgrades auf OPNsense stehen aus.** Jede Nummer erfordert einen eigenen, ausdrücklich autorisierten Lauf im isolierten Labor. Die [Offline-Prüfungen](Tests.md), die beiden Herkunftskontrollen und die FreeBSD-Installation ohne Hooks getrennt protokollieren.

| Ausgangsversion | Nur Plugin | Plugin mit PQ-Helfer |
| --- | ---: | ---: |
| 0.6.3 | 1 | 2 |
| 0.6.4 | 3 | 4 |
| 0.6.5 | 5 | 6 |
| 0.6.6 | 7 | 8 |
| 0.6.7 | 9 | 10 |
| 0.6.8 | 11 | 12 |
| 0.6.9 | 13 | 14 |
| 0.6.10 | 15 | 16 |
| 0.6.11 | 17 | 18 |
| 0.6.12 | 19 | 20 |

### Paketprüfung und Betrieb auf 0.6.13

1. Für jede Nummer im [Solver-Test](../../../distribution/README.md#test-the-trust-chain) mit synthetischen Paketen die Ausgabe von `pkg upgrade -n -U` prüfen. Nur die angefragten Pakete dürfen auf 0.6.13 wechseln. Die registrierten Versionen und ihre Herkunft müssen unverändert bleiben. Zusätzlich bei gleicher Version 0.6.13 und abweichendem Commit und Quellbaum beide Varianten prüfen. Die Identitätsprüfung muss abweichende Archive auch dann ablehnen, wenn der Solver die Pakete für aktuell hält.
2. Unter FreeBSD die Installation und Registrierung des gebauten Paketpaars mit `ci/companion-freebsd.py` ohne OPNsense-Hooks separat prüfen.
3. Je Nummer auf einer frischen OPNsense-Kopie die unabhängige Konsole, verschlüsselte Sicherung und Rückkehr zum Snapshot prüfen. Profile pausieren, offene Vorgänge abschließen und den Kill Switch eingeschaltet lassen. Vor und nach dem [Upgrade mit echten Hooks](Build.md#exercise-the-lifecycle-in-an-isolated-vm) Quelle, Prüfsummen, ABI, Version, Commit und Quellbaum vergleichen. Beim Paar müssen Plugin und Helfer aus demselben Quellstand stammen. Beim Plugin allein muss der Helfer fehlen.
4. **Zwei getrennte Starts je Upgrade** protokollieren. Registrierung, configd, Starthook, Profile, Zeitpläne, Peer, MTU, Sperren, Clientbefunde und Schutzregeln bei jedem Start prüfen. IPv4-, IPv6- und DNS-Verkehr des betroffenen Clients unabhängig von der PF-Anzeige auf allen Uplinks messen. Den Kontrollclient, zweiten Tunnel und Verwaltungszugang beobachten. Beim Paar die Paketprüfung und eine tatsächlich wiederhergestellte PQ-Sitzung nachweisen. Bei unklarer Isolation oder unerwartetem Verkehr sofort abbrechen und betroffene Clients unabhängig isolieren.

### Offline-Prüfungen für Warteschlange und Statusglocke

Nur temporäre Daten, Modellzeit und simulierte Empfänger verwenden. Jeden Ablauf auch ohne Störung prüfen. Für beide Cores die PHP-Anzeige, ursprünglichen Zeitpunkte, Jobzustände, Versandversuche und operativen Aktionen festhalten.

- Bei beschädigtem oder unzugänglichem Alarmvermerk nach erfolgreicher Prüfung oder Rotation `done` mit Ergebnis erwarten, bei Timeout `error` mit `timeout`. Bei Minutenintervall nach 59 Sekunden die leere Warteschlange prüfen und nach 60 Sekunden den Folgeauftrag ausführen. Echte laufende und zurückgestellte Aufträge sowie eine Wiederherstellung getrennt testen.
- Nach abgebrochenem Serverwechsel mit und ohne Zwischenprüfung erneut bestätigen. Die Warnung des ersetzten Peers muss nach belegtem Abschluss verschwinden. Fremde Vorfälle und ungeklärte Schutzvorgänge bleiben sichtbar.
- Das letzte Profil bei unlesbarer Glocke entfernen. Getrennt davon Meldungen bei unlesbarem Zustellvermerk aus- und wieder einschalten. Nach Neustart, drei Minuten und einem weiteren Tag den alten und einen neuen Vorfall unterscheiden.
- Bei Bestätigung einer Filteränderung die Modelluhr um eine Sekunde zurückstellen und den lokalen Schreibzugriff unterbrechen. Einen offenen Timeout mit seiner ursprünglichen Zeit erwarten. Ohne weiteren Vorfall muss die Glocke verschwinden.
- Eine von 0.6.11 wiederhergestellte Journalwarnung vor und nach dem ersten Abgleich fortsetzen oder den Vorgang ausdrücklich ersetzen. Die Zuordnung zum alten Vorgang, den ersten Versand und die Reaktion auf einen abgebrochenen Ersatz prüfen.

Beim Nachholen einer lokalen Bereinigung darf der Dienst keine erneute Zustellung, Filteränderung oder Tunnelaktion auslösen.

**English.** All 20 appliance upgrades remain open. Record real hooks, two boots per upgrade, independent traffic checks on every uplink and actual PQ session recovery for each package pair. Keep these records separate from the 20 solver plans, two same-version provenance checks and the FreeBSD installation without hooks.

## Abnahme 0.6.14

**Alle 22 Upgrades auf OPNsense stehen aus.** Jede Nummer erfordert einen eigenen, ausdrücklich autorisierten Lauf im isolierten Labor. Die [Offline-Prüfungen](Tests.md), die beiden Herkunftskontrollen und die FreeBSD-Installation ohne Hooks getrennt protokollieren.

| Ausgangsversion | Nur Plugin | Plugin mit PQ-Helfer |
| --- | ---: | ---: |
| 0.6.3 | 1 | 2 |
| 0.6.4 | 3 | 4 |
| 0.6.5 | 5 | 6 |
| 0.6.6 | 7 | 8 |
| 0.6.7 | 9 | 10 |
| 0.6.8 | 11 | 12 |
| 0.6.9 | 13 | 14 |
| 0.6.10 | 15 | 16 |
| 0.6.11 | 17 | 18 |
| 0.6.12 | 19 | 20 |
| 0.6.13 | 21 | 22 |

### Paketprüfung und Betrieb auf 0.6.14

1. Für jede Nummer im [Solver-Test](../../../distribution/README.md#test-the-trust-chain) mit synthetischen Paketen die Ausgabe von `pkg upgrade -n -U` prüfen. Nur die angefragten Pakete dürfen auf 0.6.14 wechseln. Die registrierten Versionen und ihre Herkunft müssen unverändert bleiben. Zusätzlich bei gleicher Version 0.6.14 und abweichendem Commit und Quellbaum beide Varianten prüfen. Die Identitätsprüfung muss abweichende Archive auch dann ablehnen, wenn der Solver die Pakete für aktuell hält.
2. Unter FreeBSD die Installation und Registrierung des gebauten Paketpaars mit `ci/companion-freebsd.py` ohne OPNsense-Hooks separat prüfen.
3. Je Nummer auf einer frischen OPNsense-Kopie die unabhängige Konsole, verschlüsselte Sicherung und Rückkehr zum Snapshot prüfen. Profile pausieren, offene Vorgänge abschließen und den Kill Switch eingeschaltet lassen. Vor und nach dem [Upgrade mit echten Hooks](Build.md#exercise-the-lifecycle-in-an-isolated-vm) Quelle, Prüfsummen, ABI, Version, Commit und Quellbaum vergleichen. Beim Paar müssen Plugin und Helfer aus demselben Quellstand stammen. Beim Plugin allein muss der Helfer fehlen.
4. **Zwei getrennte Starts je Upgrade** protokollieren. Registrierung, configd, Starthook, Profile, Zeitpläne, Peer, MTU, Sperren, Clientbefunde und Schutzregeln bei jedem Start prüfen. IPv4-, IPv6- und DNS-Verkehr des betroffenen Clients unabhängig von der PF-Anzeige auf allen Uplinks messen. Den Kontrollclient, zweiten Tunnel und Verwaltungszugang beobachten. Beim Paar die Paketprüfung und eine tatsächlich wiederhergestellte PQ-Sitzung nachweisen. Bei unklarer Isolation oder unerwartetem Verkehr sofort abbrechen und betroffene Clients unabhängig isolieren.

### Offline-Prüfungen für Startfehler und Bereinigung

Für beide Cores mit temporären Daten, Modellzeit und simulierten Empfängern arbeiten. Zu jedem Fehler den erfolgreichen Pfad prüfen und die PHP-Anzeige, Auftragsnummer, Zustellversuche und operativen Änderungen protokollieren.

1. Den lokalen Prozessstart für genau einen Auftrag scheitern lassen. Fehlerstatus und Folgeausführung nach einer Minute prüfen. Eine verzögerte Ausführung darf keinen zweiten Worker zulassen. Katalogbeleg, Tagesgrenze, manuellen Auftrag und Helferinstallation getrennt prüfen.
2. Nach der ersten Relay-Diagnose den Ersatz bestätigen. In der Pause oder nach Ausfall des Meldungsspeichers muss die zugehörige lokale Warnung ohne neuen Versand verschwinden. Fremde Peers und offene Vorgänge schützen.
3. Das letzte Profil nach Freigabe entfernen. Abbruch nach der Modelländerung und Löschfehler je Datei prüfen. Nach Neustart, drei Ticks und einem Tag auf Rückstände kontrollieren. Die gleiche UUID neu anlegen und den Schutz der neuen Daten prüfen.
4. Bei Filterbestätigung Inhalt und Dateiversion der Statusglocke unzugänglich machen. Mit und ohne Uhrkorrektur das Original und eine gleichlautende neue Datei vergleichen. Nur beim Original darf ein verdrängter Timeout mit seiner ursprünglichen Zeit zurückkehren.
5. Mit einem übernommenen Journalhinweis fortsetzen oder einen Ersatz bestätigen und danach erneut rotieren. Die Störung über beide Vorgänge halten. Nach der Wiederherstellung genau einen externen Versand und den zuletzt bestätigten Peer nachweisen.

**English.** All 22 appliance upgrades remain open. Record 44 boots, real hooks, independent traffic measurements and PQ recovery separately from the solver, two extra provenance controls and the FreeBSD installation without hooks.

## Abnahme 0.6.15

**Alle 24 Upgrades auf OPNsense stehen aus.** Jeder Versuch erfordert ein ausdrücklich freigegebenes isoliertes Labor.

| Ausgangsversion | Nur Plugin | Plugin mit PQ-Helfer |
| --- | ---: | ---: |
| 0.6.3 | 1 | 2 |
| 0.6.4 | 3 | 4 |
| 0.6.5 | 5 | 6 |
| 0.6.6 | 7 | 8 |
| 0.6.7 | 9 | 10 |
| 0.6.8 | 11 | 12 |
| 0.6.9 | 13 | 14 |
| 0.6.10 | 15 | 16 |
| 0.6.11 | 17 | 18 |
| 0.6.12 | 19 | 20 |
| 0.6.13 | 21 | 22 |
| 0.6.14 | 23 | 24 |

### Paketprüfung und Betrieb auf 0.6.15

1. Die [24 simulierten Upgradepläne](../../../distribution/README.md#test-the-trust-chain) und die zwei zusätzlichen Herkunftskontrollen mit gleicher Versionsnummer getrennt protokollieren. Die Pakete anhand von Herkunft, Version, ABI, Commit und Quellbaum prüfen.
2. Unter FreeBSD die Installation und Registrierung des Paars in einem isolierten Dateisystem ohne OPNsense-Hooks prüfen.
3. Je Tabellenfeld eine frische OPNsense-Kopie mit Konsolenzugriff, verschlüsselter Sicherung und geprüftem Snapshot verwenden. Offene Vorgänge abschließen und Zeitpläne pausieren. Den Kill Switch eingeschaltet lassen. Das [Upgrade mit echten Hooks](Build.md#exercise-the-lifecycle-in-an-isolated-vm) ausführen. Beim Paar denselben Quellstand beider Pakete nachweisen.
4. **Zwei getrennte Starts je Upgrade** dokumentieren, insgesamt 48 Starts. Registrierung, configd, Starthook, Profile, Zeitpläne, Peer, MTU, Sperren und Schutzregeln prüfen. Unabhängig von der PF-Anzeige IPv4-, IPv6- und DNS-Verkehr auf allen Uplinks messen. Den Kontrollclient, zweiten Tunnel und Verwaltungszugang beobachten. Beim Paar eine echte PQ-Sitzung wiederherstellen. Bei unklarer Isolation oder unerwartetem Verkehr sofort abbrechen und die betroffenen Clients unabhängig isolieren.

### Offline-Gegenproben für 0.6.15

1. Die Übernahme eines Jobs und das Schreiben des Katalogslots getrennt stören. Die Zeit bis zur tatsächlichen Folgeausführung messen. Einen laufenden Auftrag schützen.
2. Den aktiven Server vor der nächsten Watchdog-Prüfung als entfernt oder geändert erkennen, pausieren und ersetzen. Einen Fehler nur am gewählten Ziel getrennt prüfen.
3. Bei ausstehender Verlaufsbereinigung die Antwort auf die Profilentfernung verlieren. Vor und nach Neustart jeden Pfad sowie eine wiederverwendete Profilkennung kontrollieren.
4. Die erste Filterwarnung zurückstellen und die Zustellbestätigung der zweiten verlieren. Eine neu geschriebene Glocke mit identischem Inhalt schützen.
5. Die direkte Fortsetzung aus 0.6.13 vor dem ersten Abgleich und bei weiter gestörtem Speicher rotieren. PHP-Anzeige, ursprünglichen Zustellstatus und Zahl der Operationen prüfen.

**English.** All 24 appliance upgrades remain open. Record 48 boots with real hooks, independent IPv4, IPv6 and DNS observations and real PQ recovery for each package pair. Keep solver and isolated FreeBSD results separate.

## Abnahme 0.6.16

**Offen auf einer frisch installierten OPNsense CE 26.7 amd64.** Nur in einem ausdrücklich freigegebenen isolierten Labor mit unabhängiger Konsole und geprüftem Snapshot arbeiten. Die früheren Upgradepläne sind historische Belege und gehören nicht zu dieser Abnahme.

1. Das aktuelle Plugin allein und in einer zweiten frischen Umgebung zusammen mit dem optionalen PQ-Helfer installieren. Version, Herkunft, ABI, Commit, Quellbaum und Prüfsummen abgleichen. Installation mit aktiven Hooks, Registrierung, configd und Neustart kontrollieren.
2. Einen bestehenden Single-Hop-Tunnel und ein Multihop-Paar jeweils unverändert übernehmen. In Europe/Berlin um 20 Uhr einen täglichen Termin um 04 Uhr speichern. Nächsten Morgen in der Übersicht und im Status prüfen. Der erste Tick darf den Katalog abrufen. Den unveränderten Peer und die tatsächliche Rotation in der folgenden Nacht kontrollieren.
3. Länderfilter und Wochentage im Betrieb prüfen. Bei einem bereits aktiven Profil den heutigen offenen Termin nach spätem Neustart prüfen. Vor einer Neuzuweisung den Bezug der Warnung zum aktuellen Server festhalten. Nach bestätigtem Ersatz Glocke und Meldungsstatus auch während der Pause prüfen.
4. Bei ausgeschalteter Rotation das Watchdog-Intervall von 60 auf 1 Minute und zurück setzen. Tatsächliche Prüfungen mit der Anzeige vergleichen. Reparaturfristen, unabhängige Meldungen und Sperren kontrollieren.
5. Bei selektivem Routing die ausgewählten Clients, einen unabhängigen Kontrollclient und alle Uplinks beobachten. IPv4, IPv6 und DNS unabhängig von der PF-Anzeige prüfen. Bei aktivierter Quantenresistenz eine echte PQ-Sitzung wiederherstellen und die Zuordnung zum richtigen Tunnel bestätigen. Bei unerwartetem Verkehr die Clients unabhängig isolieren und den Versuch abbrechen.

**English.** Use a clean installation with active hooks. Verify reboot, first adoption, the overnight schedule, country filters, confirmed reassignment, watchdog timing and independent client traffic. Test a real PQ recovery when enabled.

## Abnahme 0.6.17

**Offen auf einer frisch installierten OPNsense CE 26.7 amd64.** Nur ein freigegebenes, isoliertes Labor mit unabhängiger Konsole und geprüftem Snapshot verwenden.

1. Das aktuelle Plugin und gegebenenfalls den passenden PQ-Helfer prüfen und installieren. Version, ABI, Commit, Quellbaum und Prüfsummen abgleichen. Aktive Paket-Hooks, Registrierung, configd und Neustart kontrollieren.
2. Für Samstag und Sonntag einen Wechsel um 21 Uhr in Europe/Berlin planen. Nach einer kurzen Dienstunterbrechung am Samstag um 21:01 Uhr die noch offene Rotation prüfen. Über die API im vollständigen Profil mit aktueller Revision `days` von `[6, 7]` auf `[7, 6]` ändern, `target_ms=51` setzen und mit `apply_settings=true` speichern. Die Übersicht und `status/index` müssen denselben Termin zeigen. Genau ein Wechsel muss erfolgen. Den Versuch mit umgekehrter Reihenfolge und einem überprüften Entwurf mit unverändertem Peer wiederholen.
3. In einem separaten Lauf die erste Vorprüfung um 21 Uhr und die folgenden Versuche um 21:05 und 21:20 Uhr jeweils mit `entry_route` scheitern lassen. Während der Wartezeiten die Tage umsortieren. Fristen, Fehlergrund, Zähler und Stopp nach dem dritten Fehlschlag kontrollieren. Für einen bereits übersprungenen Termin darf nach Neustart kein zusätzlicher Auftrag entstehen.

**English.** Test a clean installation with active hooks and a reboot. Compare the dashboard, API and actual rotations after a client reorders the same ISO weekdays. Check that retries keep their deadlines and stop after the third failed attempt.

## Abnahme 0.6.18

Auf OPNsense CE 26.7 amd64 in einem isolierten Labor mit unabhängiger Konsole und geprüftem Snapshot testen.

1. Das signierte Paketpaar frisch installieren. In einem zweiten Lauf von 0.6.17 aktualisieren. Version, Commit, Quellbaum und Prüfsummen beider Pakete vergleichen. Den Helfer prüfen, das PQ-Profil fortsetzen und die erste erfolgreiche Schutzprüfung abwarten.
2. Letztes bestätigtes Ziel, Kill Switch und Kontrolltunnel prüfen. Nach einem Neustart mit früh geladenen Filterregeln den einmaligen Filterreload, die erneute Schutzprüfung und die Sitzung mit demselben Ziel kontrollieren. Handshake, Datenfluss und Ausgang prüfen. IPv4, IPv6 und DNS am Client und auf den Uplinks unabhängig beobachten.
3. Mit pausiertem Profil, geänderter Richtlinie und fehlender Freigabe jeweils getrennt testen. In diesen Fällen darf der Startdienst weder den Filter neu laden noch die Sitzung erneuern.

**English.** Test a clean install and a paired upgrade from 0.6.17. Wait for a successful protection check before rebooting. Verify recovery to the same relays, independent client traffic and a control tunnel. Check that pause, a changed policy or missing approval prevents automatic recovery.

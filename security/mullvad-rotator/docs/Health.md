# Prüfpfad, Zeitplan und Watchdog

## Betriebsart und erwarteter Exit ab Version 0.2.0

Multihop ist optional. Bei gespeicherten Profilständen aus 0.1.0 ohne das Feld `multihop` bleibt Multihop aktiv. Der Watchdog wechselt bei einem Ausfall nie selbstständig die Betriebsart.

| Profil | Auswahl und geladener Peer | Erwarteter Host beim Exit-Check |
| --- | --- | --- |
| Single-Hop (`multihop=false`) | Manuell nur den Entry wählen. Für die Serverauswahl gelten die Filter `entry_*`, die globalen Länderausschlüsse und die äußere IP-Familie `outer`. Adresse und Public Key stammen vom gewählten Server, der UDP-Port ist 51820. | Derselbe Server. Der interne Eintrag `(host, host)` steht für ein einziges Relay. |
| Multihop (`multihop=true`) | Zwei verschiedene Relays wählen. Die Adresse stammt vom Entry, der Multihop-Port und der Public Key vom Exit. | Der gewählte Exit. Den Entry über die geladene Endpoint-Adresse kontrollieren. |

In beiden Betriebsarten prüft der Dienst den WAN-Weg zum Entry und den Datenweg durch den Tunnel getrennt. Auch im Single-Hop-Modus kann die öffentliche Ausgangs-IP von der Eingangs-IP des Servers abweichen. Nach einem Wechsel der Betriebsart im Labor den geladenen Peer und die externe Bestätigung prüfen und den Client-Ausfalltest wiederholen. Im [Live-Test mit 0.6.0](Tests.md) bestätigten Client und Rotator bei Single-Hop und Multihop mit hybrider Quantenresistenz den erwarteten Ausstieg. Der kontrollierte Ausfalltest erfolgte bei Multihop.

## Voraussetzungen auf der Firewall

Die Client-Policy und der Weg eines lokal gestarteten Tests sind zwei getrennte Dinge. Der Dienst liest die erste geeignete Adresse jeder benötigten Familie aus **VPN → WireGuard → Instances → Tunnel Address**. Die Adresse muss im Laufzeitinventar eindeutig der gewählten Schnittstelle gehören. Er bindet ICMP, TCP und den Exit-Check an diese Quellen. Vor jeder Gruppe von Proben müssen die Kernelroute und die geladenen PF-Regeln einen zulässigen Weg ergeben. Die Quelle allein erzwingt auf FreeBSD keine Ausgangsschnittstelle.

**Automatische Einrichtung für eine IPv4-Adresse.** Enthält der bestätigte
[Kill-Switch-Plan](Routing.md) die Routerprobe, erzeugt der Rotator die Regeln aus
Schritt 2 und 3 für die angezeigte Tunneladresse. Die ausgehende Freigabe gilt nur bei
passendem IPv4-Gateway, WG-Gerät und nächstem Hop. Fehlt die Zuordnung, bleiben No NAT
und die ausgehende Sperre bestehen. Der Rotator setzt `skip_rules_gw_down` ausschließlich
für die eigene Freigabe. Die globale Einstellung bleibt unverändert. Die geladenen
Regeln prüfen und keine Duplikate anlegen.

1. Das WAN für den äußeren Transport muss im Profil stehen und Teil der vollständigen Uplink-Liste sein. Die Kernelroute zur öffentlichen Entry-IP muss über dieses reale Gerät führen. Das gilt auch bei IPv6-Transport eines reinen IPv4-Tunnels. Der Monitor des WAN darf keinen Ausfall melden.
2. Für Routerverkehr aus jeder benutzten Tunnel-IP eine eigene ausgehende Regelgruppe planen. Je direktem Uplink und Familie muss die übersetzungsfreie Quelle erhalten bleiben. Eine frühere passende WAN-NAT-Regel verhindert diesen Nachweis. Vor dem Anlegen einer spezifischen No-NAT-Ausnahme die wirksame Reihenfolge prüfen. Kein pauschales Ausschalten von NAT.
3. Im üblichen Fall zeigt die Kernelroute zum Testziel auf einen Internet-Uplink. Dann auf **jedem** möglichen direkten Uplink Floating Pass Quick OUT, Quelle die einzelne Tunnel-IP, Ziel any, alle Protokolle mit dem dedizierten WG-Gateway der Familie einrichten. Die aktive Regel muss ein eindeutiges `route-to` mit dem WG-Gerät und seiner Gateway-Adresse enthalten. Direkt darunter Floating Block Quick OUT derselben Quelle zu any ohne Gateway. Bei einer fehlenden Pass-Regel muss die Sperre greifen. Wenn die Pass-Regel bei Gateway-Ausfall ohne Gateway aktiv bleiben könnte, sperrt der Prüfer diese Variante. Keine Änderung der globalen Option „Skip rules“ durch das Plugin. Für solche Installationen eine andere überprüfbare Routing-Variante im Labor planen.
4. Eine bereits über das ausgewählte WG-Gerät laufende Kernelroute kann den Nachweis der ausgehenden Gatewayregel für das konkrete Ziel ersetzen. Die WAN-Sperren und NAT-Prüfungen bleiben erforderlich. Keine allgemeine Route zu den Testzielen erzwingen. Eine solche Route kann den Zugang anderer Clients oder Dienste verändern. Vorher besonders DNS-Ziele und Gateway-Monitorrouten prüfen.
5. „Nur prüfen“ ausführen. Bei `probe_path` die Stufe A und die aktiven Regeln durchgehen. Nicht auflösbare frühere Regeln, Anker oder NAT-Konflikte können die Prüfung verhindern. Eine manuelle Bestätigung ersetzt die Sicherheitsprüfung für die Proben nicht. Bei einer Änderung der Routing- oder Firewallkonfiguration die Labortests wiederholen. Regel-Snapshot, Verbindungsaufbau und Auswertung sind keine atomare Operation. Während der Prüfung keine Regeln, States oder Routen bearbeiten.

Die CARP-Regel `no nat proto carp all` gilt nicht für ICMP- und TCP-Proben.
Steht der NAT-Anker `miniupnpd` vor der No-NAT-Regel für die Tunneladresse,
muss er beim Prüfen nachweislich leer sein. Ein belegter oder nicht lesbarer Anker an dieser
Stelle verhindert die Freigabe. Die Prüfung ändert weder NAT noch globale Firewall-Optionen.

Die Routergruppe schützt ausschließlich Proben der Firewall. Für die ausgewählten Clients sind die **zusätzlichen** Regeln aus dem Einrichtungsassistenten nötig. Weder ein erfolgreicher Router-Ping noch ein von Mullvad bestätigter Exit beweisen den Kill Switch der Clients.

## Feste externe Ziele

| Zweck | Ziele | Umfang und Weg |
| --- | --- | --- |
| Entry-Messung | Validierte aktive, zulässige Entry-Adressen aus dem Katalog | Je Ziel 3 ICMP-Echos über die geprüfte WAN-Route, gebunden an eine WAN-Adresse. Maximal 24 Entries und 4 parallele Prozesse, 45 Sekunden Budget. Der [Messfortschritt](Selection.md) richtet sich nach den tatsächlichen Läufen. |
| WAN-Gegenprobe | Geladener Entry | Bei negativem Befund ohne bestätigtes aktives WAN-Monitoring bis zu 2 ICMP-Echos über WAN. Keine Antwort bedeutet fehlende Gewissheit. |
| Cloudflare | `1.1.1.1`, `2606:4700:4700::1111` | Im Tunnel, standardmäßig ausgewählt |
| Quad9 | `9.9.9.9`, `2620:fe::fe` | Im Tunnel, standardmäßig ausgewählt |
| Google | `8.8.8.8`, `2001:4860:4860::8888` | Im Tunnel, optional |
| Exit-Bestätigung | `https://am.i.mullvad.net/json` | Über IPv4 im Tunnel. Die feste Domain wird vom Systemresolver aufgelöst. Dessen Anfrage kann gemäß lokaler DNS-Konfiguration WAN nutzen. Die Verbindungsadresse muss öffentlich und der Prüfpfad für sie nachweisbar sein. TLS mit Zertifikatsprüfung und festem Servernamen, keine Redirects oder Proxy-Umgebungsvariablen, Antwort bis 16 KiB. |

Pro konfigurierter innerer Familie und ausgewähltem Ziel laufen drei ICMP-Echos. Erst bei komplett ausbleibenden Antworten derselben Familie folgt je Ziel ein TCP-Verbindungsversuch an Port 443 ohne HTTP-Nutzdaten. Es werden mindestens zwei verschiedene Anbieter gewählt. Bei unklarem oder negativem Ergebnis greifen die konfigurierten Wiederholungen mit 2 Sekunden Abstand. Wiederholungen innerhalb eines Zyklus zählen für die Schwelle zusammen als ein Befund. Normale Watchdog-Zyklen senden keine laufenden Exit-Abfragen.

Latenz ist der Median der beantworteten Echos in Millisekunden. Schwankung ist die mediane absolute Abweichung davon. Verlust ist die Zahl unbeantworteter Echos geteilt durch alle gesendeten Echos in Prozent. Ein fehlender Ping-Median bleibt unbekannt. TCP-Antworten liefern keine künstlichen ICMP-Laufzeiten. Eine verfehlte Präferenz von beispielsweise 50 ms kennzeichnet einen langsamen Tunnel und löst keine Reparatur aus.

Die Betreiber der Ziele können jeweils die öffentliche Quell-IP und den Abrufzeitpunkt sehen. Beim Katalog und der Entry-Messung ist dies typischerweise die WAN-IP, bei funktionierendem Prüfpfad für Tunnelverkehr ist es die Exit-IP. Die externe IP des Check-Dienstes wird weder gespeichert noch als Relay-Identität verwendet.

## Befunde und Reaktion

| Code | Bedeutung und nächster Schritt |
| --- | --- |
| `ok` | Geladener Key, Endpoint und Port passen. Aktive Antworten, ansteigende RX- und TX-Zähler und aktueller Handshake sind vorhanden. |
| `partial_loss`, `icmp_filtered`, `slow` | Datenweg belegt, einzelne Antworten fehlen, nur TCP antwortet oder Latenz liegt über der Präferenz. Keine automatische Reparatur. |
| `admin_disabled`, `identity`, `runtime_peer` | Konfiguration, Zuordnung und aktiven Peer überprüfen. Manuelle Deaktivierung respektieren. Bei einer abweichenden geladenen Konfiguration die Ursache vor jedem erneuten Versuch klären. |
| `wan_down`, `wan_unknown`, `entry_route` | Uplink, Monitor und Route zum Entry überprüfen. Ohne belastbare WAN-Gegenprobe keine automatische Störungsdiagnose. |
| `probe_path`, `no_source`, `ping_unavailable` | Regeln, Schnittstellenadressen und lokale Systemwerkzeuge prüfen. Keine ersatzweise VPN-Probe über WAN. |
| `handshake_stale`, `counter_deltas`, `counter_reset` | Handshake oder Zähler erlauben keinen vollständigen Nachweis. Ein alter Handshake bei ansonsten funktionierendem Tunnel reicht für eine Reparatur nicht aus. |
| `family_unreachable`, `targets_unreachable` | Nur eine Familie gestört oder Gegenindizien beim Peer. Routing, Sperren und Zielauswahl je Familie prüfen. |
| `interface_down`, `tunnel_unresponsive` | Administrativ aktive, aber heruntergefahrene Laufzeitschnittstelle oder alle ICMP- und TCP-Proben negativ bei ausbleibendem Empfang, altem oder fehlendem Handshake und bestätigtem WAN. Die separaten Modell- und Sicherheitssperren bleiben wirksam. |
| `exit_dns`, `exit_unavailable` | DNS-Fehler, Dienst nicht erreichbar, Format unbrauchbar, Host fehlt oder kein zusätzlicher Übertragungsnachweis. Ein neuer Wechsel wird ohne notwendige Bestätigung nicht übernommen. |
| `exit_mismatch` | Der Dienst bestätigt keinen Mullvad-Exit oder meldet einen anderen eindeutigen WireGuard-Host. Wiederherstellung und tatsächlich geladenen Peer prüfen. |
| `grace`, `repair_cooldown`, `repair_limit` | Schonfrist, wachsende Sperrzeit oder Stundenlimit. Weiter beobachten. Bei erreichter Grenze Ursachen manuell prüfen. |

Der Worker liest für genau das ausgewählte Gerät `wg show wgN endpoints`, `latest-handshakes` und `transfer`. Er fordert keinen Schlüssel-Dump an. Die Deltas werden am geladenen Peer vor und nach den Proben bestimmt. Der Handshake darf höchstens 180 Sekunden alt sein. Bei einem neuen Peer-Key muss der Zeitstempel außerdem mindestens die Sekunde des Wechsels erreichen. Bei einem reinen Endpoint-Wechsel mit unverändertem Schlüssel darf WireGuard die Sitzung weiterverwenden. Der Altersgrenzwert, der geladene Endpoint, die Datenpfadprüfung und die Exit-Bestätigung gelten weiterhin. Eine zweite Momentaufnahme nach der Exit-Abfrage muss erneut RX- und TX-Zuwachs zeigen. Paralleler Nutzverkehr kann Zähler verändern. Zähler sind ergänzende Indizien und ersetzen weder die Pfadprüfung noch die positiven Antworten.

Beim [Mullvad Connection Check](https://mullvad.net/en/check) prüft der Worker `mullvad_exit_ip` als echten booleschen Wert. Er vergleicht den erwarteten Host mit `mullvad_exit_ip_hostname`, sofern vorhanden, und akzeptiert auch das Suffix `.relays.mullvad.net`. Ein positiver Dienstbefund ohne eindeutig zuordenbaren Host belegt keine konkrete Exit-Auswahl. Der Dienst kann den Entry nicht bestätigen. Der Online-Schematest prüft genau den öffentlichen Vertrag ohne echte Firewall und ohne Mullvad-Zugang. Die Variante mit bestätigtem Host bleibt ein VM-Test.

## Manuelle Reparatur bei Ausfall

Unter **Rotation → Aktive Regeln** prüfen [Jetzt rotieren und die manuelle Serverwahl](GUI.md#ausgefallenen-tunnel-reparieren) die bisherige Verbindung. Bei intaktem Tunnel erfolgt der reguläre Wechsel. Für eine Reparatur müssen zwei Prüfungen den Ausfall bestätigen. Ein alter Handshake, ein langsamer Tunnel oder ein fehlgeschlagenes Einzelziel reichen dafür nicht. Bei WAN-Ausfall, fehlendem Nachweis des Prüfpfads oder administrativer Abschaltung bleibt der Peer unverändert.

Für den Wechsel zählt ein wiederholt stummer Tunnel oder ein ausgefallenes Laufzeitinterface bei administrativ aktiver, eindeutig zugeordneter Instanz. Bei aktivierter Quantenresistenz darf auch ein zweifach festgestellter, exakt zugeordneter inaktiver Platzhalter bei nachweislich funktionierendem WAN den Wiederaufbau auslösen. Ein unbekannter Laufzeit-Peer bleibt gesperrt.

Für manuelle Wechsel und den Watchdog prüft der Dienst direkt vor einer Änderung, ob der zuvor bestätigte Schutz weiterhin gilt. Bei nachweislich unverändertem Schutz und aktivem Kill Switch ist keine erneute [manuelle Konfigurationsprüfung](Routing.md#6-prüfung-und-freigabe) nötig. Der Prüfpfad, Sperren auf jedem Uplink und offene Fehler bleiben entscheidend. Ein fehlgeschlagener Test oder ein dokumentiertes Leck lässt sich durch einen erneuten Abruf der Regeln nicht beseitigen.

Der gespeicherte Kill Switch muss geladen bleiben. Watchdog und manuelle Reparatur teilen sich Abkühlzeit und Stundenlimit. Bei manueller Reparatur wird ein Ersatzziel versucht. Der unabhängig aktivierbare Watchdog versucht nach Erreichen der Fehlerschwelle und der erneuten Bestätigung zunächst, die bisherige Verbindung wiederherzustellen. Bei fortbestehender Störung kann er ein zulässiges Ersatzziel wählen. Die geplante Rotation setzt weiterhin einen funktionierenden Tunnel voraus. Bei aktivierter Quantenresistenz handelt der Helfer die neue Sitzung für jeden beteiligten Hop aus. Der Ersatz muss im aktiven Modus zulässig sein. Erst ein bestätigter Datenweg zum erwarteten Ausgang gilt als Erfolg. Bei fehlender Bestätigung Job, Rücknahme und Regeln prüfen. Bei kritischem Status die [manuelle Klärung](Operations.md#diagnose-und-manuelle-klärung) durchführen.

Nach einem Neustart versucht der Startdienst bei laufenden PQ-Profilen, die Sitzung mit dem letzten bestätigten Serverpaar neu aufzubauen. OPNsense kann die Filterregeln laden, bevor WireGuard seine Adressen hat. Weichen nur die geladenen Regeln von der Freigabe ab, kann der Startdienst bei erkanntem Platzhalter, unveränderter geprüfter Richtlinie und aktivem Kill Switch den Systemfilter einmal neu laden. Danach müssen die Schutzprüfungen erneut bestehen. Eine fehlende Freigabe oder ein offener Clientfehler blockiert den Wiederaufbau weiterhin.

Nach einem Update speichert der Minutendienst bei der ersten erfolgreichen Schutzprüfung des aktiven Profils den Stand der Firewall- und Routingkonfiguration. Vor einem Neustart die Prüfung abwarten. Fehlt dieser Nachweis oder hat sich die Konfiguration geändert, lädt der Rotator den Filter nicht automatisch neu. Der normale Minutentakt löst diesen Filterreload ebenfalls nicht aus.

Bei eingeschaltetem Watchdog gelten nach dem Startversuch auch für den inaktiven Platzhalter dessen Prüfintervall, Fehlerschwelle und Reparaturlimit.

Ab 0.6.5 prüft der Watchdog vor dem Wiederaufbau die Sperrzeit des bisherigen Zieles. Ist es gesperrt, wählt er nach zwei übereinstimmenden Ausfallbefunden direkt einen zulässigen Ersatz. Die alte Sperre bleibt bestehen. Scheitert der Ersatz eines gesperrten PQ-Zieles, wird höchstens dessen inaktiver Platzhalter wieder geladen. Die Kill-Switch-Regeln bleiben bestehen. Ohne zulässiges Ziel laufen die Proben weiter, die nächste automatische Auswahl wartet mindestens fünf Minuten. Bei Fehlern am Helfer, unklarem WAN oder ausgefallenem Exit-Prüfdienst erfolgt kein automatischer Wechsel auf Verdacht.

Ein weiterhin gelistetes, inaktives Relay kann den vorhandenen Platzhalter identifizieren. Für den Ersatz kommen ausschließlich aktive Relays infrage. Fehlt das bisherige Relay im Katalog oder stimmt seine Identität nicht mehr, stoppt die Automatik. Die Zuordnung dann im Profil prüfen.

Die erste mögliche Änderung bucht genau einen Reparaturvorgang im dauerhaften Zustand. Ein bereits begonnener Eingriff zählt auch nach Prozessabbruch. Die Wiederherstellung desselben Ziels mit anschließender Ersatzwahl zählt zusammen einmal. Eine abgelehnte Vorprüfung verbraucht kein Budget. Ein offener Benachrichtigungsentwurf erlaubt die normale Rotation eines intakten Tunnels. Vor einer manuellen Reparatur zuerst die Benachrichtigungen ohne Tunnelwechsel übernehmen. Der Watchdog verwendet die aktive Richtlinie.

## Zeit und Grenzen

Die lokale OPNsense-Zeitzone bestimmt Kalendertag und Wochentage. Eine durch Sommerzeit übersprungene Uhrzeit wird zur nächsten existierenden Minute desselben Tages fällig. In einer doppelten Stunde gilt die erste Gelegenheit. Ein gespeicherter bereits ausgeführter oder zukünftiger Kalendertag verhindert eine Wiederholung nach Neustart oder Uhrkorrektur. Ältere Tage werden ausgelassen. Bei spätem Start kann der heutige Termin noch fällig sein.

Die Reihenfolge der ISO-Wochentage spielt für den Zeitplan keine Rolle. Wird am Samstag um 21:01 Uhr die Auswahl von `[6, 7]` auf `[7, 6]` umsortiert, bleibt eine offene Rotation von 21 Uhr fällig. Ist die Vorprüfung bereits um 21 Uhr gescheitert, bleibt der nächste Versuch für 21:05 Uhr geplant. Scheitert er ebenfalls, bleibt der letzte Versuch für 21:20 Uhr vorgesehen. Eine Umordnung hebt den anschließenden Stopp für diesen Termin nicht auf.

Bei der Erstaktivierung mit unverändertem Peer merkt sich der Rotator einen bereits erreichten Termin für genau diesen Zeitplan. Dazu verwendet er die Vorgangszeit und die lokale Zeitzone. Ein späterer Wiederanlauf überspringt keinen neu fälligen Morgen. Die Übernahme belegt weder einen Wechseltag noch einen erfolgreichen Serverwechsel. Wurde der Peer tatsächlich gewechselt, gilt die normale Tagesbuchung.

Beim [Ändern des Zeitplans](GUI.md#zeitplan-ohne-serverwechsel-ändern) über **Einstellungen speichern** überspringt der Rotator einen bereits verstrichenen Termin. Wer beispielsweise am Montag um 10:00 Uhr die tägliche Rotation für 04:00 Uhr einschaltet, sieht als nächsten Termin Dienstag um 04:00 Uhr. Der Katalogabruf läuft unabhängig vom Rotationsplan.

Ab 0.6.5 teilen sich die aktiven Profile einen Katalogabruf. Maßgeblich ist der früheste eingestellte Abruftermin, standardmäßig 03:45 Uhr. Ein vorheriger manueller Abruf lässt diesen Termin bestehen. Steht ein Tageswechsel an und ist der Katalog unbrauchbar, fordert der Dienst schon vorher einen Abruf an. Die **Übersicht** zeigt Abrufstatus, letzten Erfolg und gegebenenfalls den nächsten Versuch. Gesundheitsprüfungen, Meldungen und die Wiederherstellung offener Vorgänge laufen unabhängig weiter.

Ab 0.6.6 prüft der Dienst direkt nach dem Abruf, welche Profile noch im gültigen lokalen Tagesfenster liegen. So kann er bei gleicher Einstellung von 23:59 Uhr für Abruf und Rotation noch vor Mitternacht wechseln. Ein gleichzeitiger Watchdog oder Tagesbericht kann zuerst fertig werden. Die Warteschlange fasst gleiche Aufträge zusammen. Liegt der erste mögliche Eingriff erst nach Mitternacht oder hat sich die Zeitzone geändert, verfällt der alte Auftrag. Das Journal eines bereits gebuchten Eingriffs bleibt maßgeblich. Eine frühere Uhrzeit bietet mehr Spielraum für die Prüfungen und für Wiederholungen.

Scheitert der Abruf, bleibt ein geprüfter Stand mit höchstens 72 Stunden Alter verwendbar. Bei fehlendem, zu altem, in der Zukunft datiertem oder beschädigtem Stand bleibt die Auswahl gesperrt. Nach einem Abruffehler gibt es am selben Kalendertag bis zu zwei automatische Wiederholungen nach fünf und weiteren 15 Minuten. Ein längeres `Retry-After` bei HTTP 429 gilt auch für manuelle Abrufe und über Mitternacht hinweg. Nach ausgeschöpften Versuchen kann ein manueller erfolgreicher Abruf die Tagesrotation noch am selben Tag ermöglichen.

Ab 0.6.7 behält der Dienst den Tagesabruf auch dann bei, wenn ein manueller Abruf wenige Sekunden vor dem Termin fertig wurde. Eine noch laufende Aktualisierung bleibt gemeinsam. Reicht eine Abruffrist bis mindestens Mitternacht des Folgetags, berücksichtigt der Dienst auch vollständig betroffene weitere Kalendertage. Nur ein fälliger Wechsel ohne verwendbaren Katalog erzeugt die Tageswarnung.

Ab 0.6.8 zählt ein `Retry-After` in Sekunden ab Empfang der HTTP-429-Antwort. Ein HTTP-Datum bezeichnet den angegebenen Zeitpunkt. Die Mindestwartezeit beträgt 60 Sekunden. Bei fehlender, unverständlicher oder mehr als 365 Tage vorausliegender Angabe wartet der Dienst 15 Minuten. Die späteste gültige Frist aus Antwort, Retry-Datei und Abrufstatus gilt auch für manuelle und schon eingereihte Abrufe. `manual_after` zeigt diese Untergrenze. Der Tagesplan kann den automatischen Versuch weiter verschieben. Ein HTTP 429 ändert das Alter des letzten geprüften Katalogs nicht.

Ab 0.6.9 gilt auch ein älteres HTTP-Datum im Format `Tue Jul  7 08:00:00 2026` als UTC. Eine unvollständige Angabe ohne belegbare Zeitzone löst die Wartezeit von 15 Minuten aus. Scheitert die erste Prüfung des Auftrags nach Empfang eines HTTP 429, prüft der Worker vor dem Abschluss erneut, wem der Abruf gehört. Die empfangene Frist beginnt dabei kein zweites Mal.

Bei einem Speicherfehler kann die Frist unter `/var/run/mullvadrotator` in einer eigenen Datei `retry-<Auftrags-ID>.json` verbleiben. Der nächste Worker berücksichtigt sie auch nach Verlust der flüchtigen Auftragsdatei. Nur ein passender dauerhafter Abrufstatus erlaubt die Übernahme. Beim nächsten schreibenden Abgleich gilt die späteste gültige Frist. Die passende Zwischendatei entfällt erst nach erfolgreicher Übernahme oder Ablauf. Die reine Anzeige verändert keine Dateien.

**Betriebsgrenze bei Speicherausfall.** Fehlt die Bestätigung des Auftrags oder lässt sich der neue Abrufstatus nicht speichern, setzt der Dienst neue Abrufe aus. Speicher und Schreibrechte möglichst vor einem Neustart wiederherstellen und die angezeigte Mindestfrist prüfen. Bei einem Neustart vor der dauerhaften Übernahme kann die flüchtige Kopie verloren gehen. Ohne erhaltene Frist lässt sich die Antwort nicht rekonstruieren. Ein übrig gebliebener laufender Abruf zählt dann als unterbrochen. Für die automatischen Versuche gelten die normalen Wartezeiten und Tagesgrenzen. Im Zweifel die bekannte Anbieterfrist vor einem manuellen Abruf abwarten.

Bei `refresh_write_failed` im Systemprotokoll kann der Dienst den gemeinsamen Abrufstatus nicht speichern. Freien Speicher und Schreibrechte für `/conf/mullvadrotator` prüfen. Bekannte Wartezeiten bleiben wirksam. Der nächste Zeittakt gleicht den Status erneut ab. Solange sich ein neuer Auftrag oder eine nötige Reparaturfrist nicht speichern lässt, bleibt der Abruf gesperrt. Unabhängige Watchdogs laufen weiter, wenn ihre eigene Warteschlange und ihr Zustand beschreibbar sind. Für Änderungen am Peer gelten weiterhin alle bisherigen Prüfungen.

Bei `corrupt_record` im Abrufstatus sind der gespeicherte Zustand oder die Auftragsdaten unklar. Der Dienst setzt den Abruf aus und bewahrt die Daten zur Prüfung. Den Speicher prüfen und bei Bedarf auf eine konsistente Sicherung zurückgreifen. Keine Auftragsdateien löschen oder Fristen von Hand ändern.

Bei `catalog_retry_invalid` kann der Dienst die Katalogfrist nicht eindeutig lesen. Der Zeitstempel darf höchstens zehn Dezimalstellen haben und maximal 365 Tage in der Zukunft liegen. Die Übersicht und die Watchdogs arbeiten weiter. Der nächste Zeittakt oder bestätigte Abruf vermerkt eine Wartezeit von 15 Minuten. Eine bekannte spätere Frist behält Vorrang. Beim nächsten zulässigen Abruf liest der Worker die Datei unter Sperre erneut. Er ersetzt nur weiterhin beschädigte Werte. Unlesbare Dateien bleiben erhalten. Bei anhaltender Meldung Systemzeit, freien Speicher und Rechte des privaten Verzeichnisses prüfen. Keine Dateien löschen. Die Anzeige allein startet weder Reparatur noch Abruf.

In 0.6.6 zählen aufeinanderfolgende Fehlschläge. Ein Erfolg beendet die Serie. Die Datei `/conf/mullvadrotator/refresh.json` enthält höchstens drei Fehlerzeitpunkte. Aus 0.6.5 übernimmt der Dienst nur die letzten Starts nach dem letzten Erfolg und berücksichtigt einen verwaisten Auftrag einmal. Der erste schreibende Übergang speichert das neue Format. Die Laufzeit eines eingereihten Auftrags richtet sich nach der monotonen Systemuhr. Für den laufenden Abruf gilt zusätzlich eine exklusive Prozesssperre. Uhrkorrekturen und ältere Dateizeitstempel geben einen aktiven Abruf nicht frei. Fehlen nach einem Neustart die flüchtigen Auftragsdaten, behandelt der Scheduler einen noch offenen Abruf als unterbrochen.

Bei **Heute kein weiterer automatischer Katalogabruf** die Fehlerursache und den letzten Erfolg in der Übersicht prüfen. Bei Verbindungsfehlern WAN, Systemzeit, DNS und TLS kontrollieren. Für HTTP 429 die angezeigte Mindestwartezeit beachten. Bei unerwarteten Katalogdaten den letzten geprüften Stand behalten. Danach **Server und Länder → Von Mullvad abrufen** wählen. Eine blockierte Tagesrotation kann eine [Störungsmeldung](Notifications.md) auslösen. Sie belegt keinen Ausfall des bestehenden Tunnels.

Der um 04:00 Uhr vorgesehene Wechsel hat je Profil ein eigenes Tageslimit. Für eine vorübergehend fehlende Route oder einen gescheiterten Verbindungstest vor dem Eingriff gelten dieselben Wartezeiten. Der Dienst speichert den Vorprüfungsversuch auch für den Fall eines Prozessabbruchs. Erst unmittelbar vor dem ersten möglichen Eingriff reserviert er den Tag dauerhaft. Ab dann kann nur derselbe Auftrag nach verifizierter Rücknahme einen weiteren zulässigen Kandidaten versuchen. Bei einem Abbruch entscheidet das Journal über Abschluss oder Rücknahme. Ein bereits bestätigter manueller Wechsel zählt weiter für den Tag. Der letzte Erfolg bleibt unabhängig von Versuch und Reservierung sichtbar.

Bei einem neuen Watchdog-Intervall berechnet der Dienst den nächsten Termin ab dem letzten Watchdog-Zyklus. Von 1 auf 60 Minuten verlängert sich die Frist auf eine Stunde ab diesem Zyklus. Eine manuelle Prüfung verschiebt sie nicht. Ist der neue Termin erreicht oder fehlt ein gültiger Zeitpunkt, kann der nächste reguläre Tick prüfen. Ein pausierter oder deaktivierter Watchdog läuft nicht. Das Speichern löst keinen Wechsel aus. Fehlerserie, Schonfrist, Reparaturlimit und laufende Reparaturwartezeit bleiben bei einer reinen Intervalländerung erhalten.

Der Watchdog ist separat aktivierbar. Standardwerte sind 5 Minuten, 3 aufeinanderfolgende eindeutig negative Zyklen, eine Wiederholung, 120 Sekunden Schonfrist, 15 Minuten Mindestabstand und 3 Reparaturvorgänge pro rollender Stunde. Bei wiederholten erfolglosen Reparaturen verdoppelt sich die Wartezeit bis höchstens 24 Stunden. Ein positiver gesunder Zyklus setzt die Serie zurück. Ein unklarer Zwischenbefund unterbricht die Fehlerfolge. Die nächste Prüfung und die Reparatursperre sind getrennte Zeitpunkte. Ein unveränderter WireGuard-Hash kann den gezielten Configure-Aufruf wirkungslos machen. Ausschlaggebend bleibt der danach erneut gemessene Datenweg.

## Reproduzieren

Im Plugin-Verzeichnis mit Python 3 und installierter IANA-Zeitzonendatenbank ausführen.

```sh
python3 -m unittest discover -s tests -p test_schedule.py -v
python3 -m unittest discover -s tests -p test_probes.py -v
MULLVAD_ONLINE=1 python3 -m unittest discover -s tests -p test_probes_live.py -v
```

Nur der letzte Befehl erzeugt genau eine öffentliche HTTPS-Anfrage aus dem Testsystem. Er verwendet dessen normale HTTPS-Umgebung, ohne einen Tunnel anzunehmen. Er meldet nur Status und Feldverfügbarkeit. Er ist keine Abnahme des produktiven, an eine Tunnelquelle gebundenen Clients.

## English operator summary

On reboot, active, unpaused PQ profiles try to reconnect to the last confirmed relays. OPNsense can load the filter before WireGuard has its addresses. If only the live rules differ, startup recovery can reload the system filter once for a known placeholder with the same approved policy and a working kill switch. The worker checks protection again before reconnecting. A missing approval or an unresolved client failure still blocks the operation. Regular scheduler ticks do not trigger this reload.

After an upgrade, allow the scheduler to verify the active profile before rebooting. It saves a fingerprint of the firewall and routing configuration on the first successful check. If this fingerprint is missing or the configuration has changed, startup recovery skips the filter reload.

Weekday order has no effect on a rotation slot. Reordering the same ISO weekdays preserves a pending rotation, a skipped slot and any retry deadline or stop for that date.

When first adopting an unchanged peer, the Rotator skips elapsed slots for that plan. A late restart of an already active profile can still run today's outstanding rotation. The firewall time zone applies. A watchdog interval change uses the last watchdog cycle as its starting point. With no valid timestamp, or once the new deadline is due, the next eligible tick can check. Paused and disabled profiles remain idle. Repair delays are independent.

Starting with 0.2.0, set `multihop=false` to select a single relay. Choose only the entry for a manual change. Single-hop selection uses the `entry_*` filters, global country exclusions and the outer IP family. The selected relay provides the endpoint address, public key and expected exit hostname. The port is UDP 51820. Internally `(host, host)` denotes one relay. With Multihop enabled, verify the entry address separately from the exit's key, port and hostname. Saved 0.1.0 policies without the flag retain Multihop. The watchdog never changes mode to recover connectivity. Verify each mode in an isolated VM and repeat client failover tests after changing modes.

**Rotate now** and manual server selection perform a normal switch on a working tunnel. When two checks confirm an outage, they can try one replacement under the saved and loaded kill switch. The optional watchdog retries the current connection first unless the target is blocked. In that case it selects an eligible replacement directly and keeps the original ban. Both paths share the repair cooldown and hourly limit. The first possible mutation consumes one repair slot, even after a crash. A replacement within that cycle costs no extra slot. Rejected preflight checks cost none. Scheduled rotation requires a working tunnel. Confirm the new path and exit separately from the profile status.

All active profiles share one catalogue request at the earliest configured time. A scheduled rotation waits for an ongoing refresh. If the refresh fails, a validated cache up to 72 hours old remains usable. Temporary failures before intervention can retry after five and another 15 minutes within the same local date. HTTP 429 can extend the wait, including manual requests. The scheduler records the daily slot before the first possible peer change. Recovery then follows the journal. **Overview** reports the last successful refresh, pending wait and next attempt separately.

In 0.6.6 a successful refresh resets the failure count and immediately rechecks due profiles. A 23:59 rotation still requires time for preflight before local midnight. The next day never replays an expired slot. When automatic attempts stop for the day, check the reported cause, wait for any rate limit and use **Servers and countries → Fetch from Mullvad**. A usable snapshot clears the catalogue warning independently of the tunnel health check.

From 0.6.7 a manual refresh completed just before the scheduled time leaves the daily refresh due. A wait covering another whole local day can cause one alert per affected profile and date. With `catalog_retry_invalid`, status and watchdog checks remain available. The stored retry timestamp must contain at most ten decimal digits and be no more than 365 days ahead. The next tick or manual request records a 15-minute delay, respecting any later known deadline. A subsequent eligible worker rechecks the file under lock before replacing malformed contents. If reading still fails, check system time, available storage and directory permissions. Keep the files in place. Opening the page performs no repair.

From 0.6.8 the wait in seconds starts when the HTTP 429 response arrives. An HTTP date keeps its absolute time. The minimum wait is 60 seconds. A missing, unreadable or out-of-range header (over 365 days) means a 15-minute wait. The latest valid deadline from the response, retry file and refresh record applies even to manual or already queued requests. The automatic schedule may require a later start than `manual_after`. A 429 leaves the age of the validated cache unchanged.

From 0.6.9 an older HTTP date such as `Tue Jul  7 08:00:00 2026` also denotes UTC. Incomplete dates without a known timezone use the 15-minute fallback. If the first ownership check after a 429 fails, the worker checks the lease again at completion. The deadline stays tied to the original response.

On storage failure the deadline may remain in a separate `retry-<job-id>.json` file under `/var/run/mullvadrotator`. It survives loss of the queue job. Only the matching durable lease can adopt it. The next writable reconciliation preserves the longest valid wait and removes the matching temporary record after successful handoff or expiry. Viewing the status leaves files unchanged.

**Storage outage.** New downloads wait when the lease is uncertain or the service cannot save the required refresh record. Restore storage and permissions before reboot if possible and check the displayed lower bound. Rebooting before handoff may lose the temporary receipt. Without a surviving deadline the service cannot reconstruct the response. A leftover running refresh counts as interrupted. Regular retry delays and daily limits apply to automatic attempts. When in doubt, respect the provider’s known deadline before requesting a manual refresh.

If the system log shows `refresh_write_failed`, check free space and write permissions for `/conf/mullvadrotator`. The scheduler respects known deadlines and reconciles the shared record on the next tick. A refresh waits if the service cannot save the job or its required repair delay. Independent watchdogs continue where their own queue and state remain writable. All checks before changing a peer still apply.

If the refresh status reports `corrupt_record`, the scheduler cannot verify the saved state or job data. It defers the refresh and preserves the records for inspection. Check storage and use a consistent backup if needed. Keep job files and deadlines intact.

Use the selected WireGuard source address for local probes. For each direct Internet uplink keep that source untranslated, enforce an unambiguous outbound quick policy through the dedicated WireGuard gateway and place an unconditional outbound quick block for the source immediately below. If the confirmed kill switch plan includes the IPv4 probe, the plugin generates these rules and sets `skip_rules_gw_down` on its own pass only. Verify the loaded rules. The checker requires the policy rule to disappear on gateway failure. An actual kernel route through the selected tunnel can independently prove the selected path to a particular destination. WAN protection is still required. Existing client protections must stay in place separately.

Probe traffic uses the fixed addresses above. DNS for the connection check uses the system resolver. A negative decision requires independent evidence of a working WAN. A quiet peer, an isolated target outage and unavailable exit-check infrastructure cannot by themselves trigger repair. A new peer key requires a fresh handshake, correct loaded endpoint and peer, active responses, growing counters and explicit attribution to the expected exit. A healthy path above the latency target stays in use. The local calendar avoids duplicate fall-back rotations and uses the next valid minute in a spring-forward gap. Run the offline command above for fixture coverage and the opt-in command for an external schema check. Neither command verifies any client's kill switch.

## Quellstand für die Systemaufrufe

Die Formatannahmen wurden im Zweig `opnsense/src stable/26.7` gegen [ifconfig -l -u](https://github.com/opnsense/src/blob/stable/26.7/sbin/ifconfig/ifconfig.c), [route get](https://github.com/opnsense/src/blob/stable/26.7/sbin/route/route.c), [Netlink-Ausgabe von route](https://github.com/opnsense/src/blob/stable/26.7/sbin/route/route_netlink.c), [Ping-Statistik](https://github.com/opnsense/src/blob/stable/26.7/sbin/ping/main.c) sowie die Programme für [IPv4](https://github.com/opnsense/src/blob/stable/26.7/sbin/ping/ping.c) und [IPv6](https://github.com/opnsense/src/blob/stable/26.7/sbin/ping/ping6.c) geprüft. Der [WireGuard-Dienst](https://github.com/opnsense/core/blob/532c909592b6baa3dc690ca6c2f8fcdbdf91862b/src/opnsense/scripts/wireguard/wg-service-control.php) verwendet `/usr/bin/wg`. Die Offline-Tests liefern synthetische Antworten auf dieselben Kommandos. In den Live-Tests mit 0.5.1 und 0.6.0 bestätigten die gebundene HTTPS-Prüfung und die Anfragen des IPv4-Clients denselben erwarteten Ausstieg.

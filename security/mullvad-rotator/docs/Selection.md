# Katalog und Serverauswahl

Die Serverliste umfasst alle WireGuard-Standorte von Mullvad. Ein neues
Profil wählt einen Server für **Single-Hop**. Bei aktiviertem **Multihop**
wählt das Profil zwei verschiedene Relays. Leere Kandidatenlisten führen
in beiden Modi zum Abbruch. Der Modus bleibt unverändert.

## Herkunft und Vertrag

Geprüft wurden [Mullvads Router-Anleitung, Abschnitt Multihop](https://mullvad.net/en/help/running-wireguard-router/#multihop),
die [Serverübersicht](https://mullvad.net/en/servers/), der öffentliche
[JSON-Katalog](https://api.mullvad.net/www/relays/all) und
[wg-tools, Commit c85b7ed35bdb6e0bd38fa24481819088fa6a68c5](https://github.com/mullvad/wg-tools/blob/c85b7ed35bdb6e0bd38fa24481819088fa6a68c5/wg-mullvad.py#L87-L92).
Im [Konfigurationsgenerator](https://github.com/mullvad/wg-tools/blob/c85b7ed35bdb6e0bd38fa24481819088fa6a68c5/wg-mullvad.py#L163-L180)
bezeichnet `remote_server` bei Multihop den Entry, `relay` den Exit. Das Plugin
benötigt ausschließlich den öffentlichen Katalog. Es verwaltet weder das
Konto noch Geräteschlüssel.

| Persistentes Peer-Feld | Single-Hop | Multihop |
| --- | --- | --- |
| `serveraddress` | Eingangsadresse des gewählten Servers | Eingangsadresse des Entry |
| `serverport` | UDP 51820 | `exit.multihop_port` |
| `pubkey` | Öffentlicher Schlüssel desselben Servers | `exit.pubkey` |

Die Eingangsadresse ist `ipv4_addr_in` oder bei explizitem `outer=6` nach
Pfadprüfung `ipv6_addr_in`. Die äußere IP-Familie ist unabhängig von den
Familien im Tunnel. Wer den äußeren Multihop-Verkehr beobachtet, kann aus
dem Port auf den Exit schließen. Die externe Prüfung bestätigt jeweils den
Ausgang. Im Single-Hop ist das der gewählte Server selbst.

Zur Übernahme muss die konfigurierte IP eindeutig zum Eingangsserver und
der öffentliche Schlüssel zum Ausgangsserver passen. Bei zwei Relays muss
der Port der Multihop-Port des Exits sein. Eine Direktverbindung wird nur
bei übereinstimmendem Relay und dem wg-tools-Standardport 51820 erkannt.
Eigene Ports, DNS-Namen und unbekannte Kombinationen erfordern
eine manuelle Prüfung. Für eine neue Auswahl gibt es keinen Ersatzport.

## Aktualisierung und Validierung

`catalog.py` ruft über die normale Firewall-Route genau die feste HTTPS-Adresse
ab. Es prüft Zertifikat und Hostnamen, verweigert Weiterleitungen und akzeptiert
HTTP 200 mit höchstens 4 MiB Transfer und 8 MiB Inhalt. Unterstützt sind
unverpackte Daten und ein einzelner gzip-Datenstrom. Das Socket-Timeout
beträgt zehn Sekunden. Beim Lesen wird nach jedem Block ein Zeitbudget von
20 Sekunden geprüft. HTTP 429 sperrt weitere Versuche gemäß `Retry-After`,
mindestens 60 Sekunden, bei fehlendem Wert 15 Minuten.

Der Adapter übernimmt nur ausgewählte Felder. Er prüft höchstens 2048
WireGuard-Zeilen, Boolesche Werte, Textformate, öffentliche Unicast-Adressen,
Ports und kanonisch Base64-kodierte öffentliche Schlüssel mit 32 Bytes.
Eine Prüfung auf niedrige Punktordnung ergänzt die Längenprüfung. Alle
Vorkommen eines doppelten Hosts, Schlüssels, einer Eingangsadresse oder eines
Multihop-Ports scheiden aus. Auch die vom X25519-Verfahren ignorierte
Bitposition eines Schlüssels wird beim Identitätsvergleich berücksichtigt.
Ein fehlender Multihop-Port verhindert nur die Rolle als Multihop-Exit.
Ein einzelner Server oder ein Entry braucht eine Adresse für den gewählten
Transport. Ein unbekannter Eigentümer erfüllt keine
Eigentumsvorgabe. Inaktive Relays bleiben sichtbar.

Der Cache wird in einer eigenen Datei mit Modus 0600 per atomarem Austausch
gespeichert. Die Katalogversion ist der SHA-256-Wert der normalisierten
Relay-Daten. Ein Rückgang um mehr als 20 Prozent in einer der drei Gruppen
(alle Relays, aktive Relays, aktive Relays mit Multihop-Port) verhindert
das Ersetzen eines brauchbaren Caches. Ein erster Katalog mit gültigen
aktiven Servern ohne Multihop-Port kann für Single-Hop genutzt werden.
Beim Erstabruf können einzelne beanstandete Zeilen mit
Ausschlussgründen angezeigt werden. Bei einem vorhandenen Cache lässt
bereits eine beanstandete Zeile den Abruf scheitern. Ein fehlender Cache,
ein zukünftiger Zeitstempel oder ein Alter über 72 Stunden sperrt die Auswahl.
Der laufende Tunnel kann währenddessen weiter bestehen.

## Optionale Mullvad-Filter und Präferenzen

Alle fünf Einstellungen sind in neuen und übernommenen Profilen standardmäßig
ausgeschaltet oder leer. Sie gelten im Single-Hop für den Server und im
Multihop für beide Rollen. Eine Änderung im Entwurf hat erst nach Vorschau,
Aktivierung und erfolgreicher Verbindungsprüfung Einfluss auf die Automatik.

| Profilfeld | Auswirkung |
| --- | --- |
| `ram_only` | Lässt nur Relays mit dem booleschen Katalogwert `stboot=true` zu. |
| `excluded_providers` | Sperrt die gewählten Betreiber auch bei manueller Auswahl, Reparatur und Wiederherstellung. Ein unbekannter Betreiber ist bei befüllter Liste ebenfalls gesperrt. Der Vergleich ignoriert Großschreibung und äußere Leerzeichen. |
| `prefer_owned` | Bevorzugt Hardware im Eigentum von Mullvad. Unbekanntes Eigentum und gemietete Hardware kosten jeweils sechs Punkte zusätzlich. Für eine verbindliche Einschränkung den bestehenden Eigentumsfilter der Rolle verwenden. |
| `preferred_cities` | Bevorzugt die gewählten Stadtcodes. Vier Punkte zusätzlich pro Server außerhalb der Liste. |
| `preferred_hosts` | Bevorzugt konkrete Hostnamen. Vier Punkte zusätzlich pro Server außerhalb der Liste. |

Mullvad beschreibt [stboot und den Betrieb aus RAM](https://mullvad.net/en/blog/expanding-diskless-infrastructure-to-more-locations-system-transparency-stboot)
und [die abgeschlossene Umstellung](https://mullvad.net/en/blog/we-have-successfully-completed-our-migration-to-ram-only-vpn-infrastructure).
Der Filter stützt sich auf die Anbieterangabe. Er kann die Hardware weder
unabhängig überprüfen noch eine Aussage über Protokollierung treffen. Falls
der bisherige Cache keinen `stboot`-Wert enthält, zuerst den Katalog
aktualisieren. Bei aktivem Filter bleiben unbekannte Werte gesperrt
(`ram_unconfirmed`). Liefert der Katalog ausschließlich `true`, ändern sich
die Trefferzahlen durch diese Option nicht.

Der Katalog veröffentlicht keine eindeutige Rechenzentrumskennung. Wer die
Zuordnung einzelner Server zu einem bevorzugten Rechenzentrum kennt, kann
deren Hostnamen in `preferred_hosts` auswählen. Zwei Server derselben Stadt
beim selben Betreiber können in unterschiedlichen Gebäuden stehen. Neue
Relays erhalten die Host-Präferenz erst mit expliziter Auswahl. Die
Stadt-Präferenz gilt dagegen auch für neue Server mit ausgewähltem Stadtcode.
Temporär fehlende Listeneinträge bleiben gespeichert und erscheinen unter
`orphans`.

Die drei Präferenzen verändern nur die Reihenfolge innerhalb der
zulässigen Historienstufe. Ein Verbot hat immer Vorrang. Bleiben wegen
`excluded_provider`, `provider_unknown` oder `ram_unconfirmed` keine
geeigneten Ziele übrig, unterbleibt der Wechsel. Bei Bedarf die betroffenen
Filter im Entwurf anpassen, speichern und das Ergebnis erneut prüfen.

## Länderregeln und Prioritäten

1. **Rolle**. Bei „Nur ausgewählte“ muss der Ländercode in der Liste stehen.
   Eine leere Liste erlaubt kein Land. Bei „Alle außer“ sperrt die Liste die
   enthaltenen Codes. Eine leere Liste erlaubt alle Länder.
2. **Profil**. Ein profilweiter Ausschluss sperrt beide Rollen. Stadtcode,
   Provider, Eigentum und Hostname grenzen jede Rolle zusätzlich ein.
   Leere Stadt-, Provider- und Hostlisten schränken die Auswahl nicht ein.
   Jede Liste ist eine Oder-Auswahl, verschiedene Felder gelten gemeinsam.
3. **Modus**. Nur aktive, gültige Server kommen infrage. Single-Hop
   berücksichtigt die Entry-Filter und profilweite Ausschlüsse. Gespeicherte
   Exit-Filter, Länder- und Betreibertrennung und das Verbot des Rollentauschs
   haben hier keine Wirkung. Multihop verlangt verschiedene Relays und
   standardmäßig verschiedene Länder. Sind unterschiedliche Anbieter
   vorgeschrieben, müssen beide Namen bekannt sein und sich unterscheiden.
   Seit 0.6.5 gelten für Betreiberfilter, Ausschlüsse, Trennung und Bewertung
   dieselben Vergleichsregeln. Äußere Leerzeichen und Groß-/Kleinschreibung
   entfallen beim Vergleich (`strip().casefold()`). Die Anzeige behält den
   Originalnamen. Reine Leerzeichen ergeben keinen bekannten Betreiber.
   Für DE gelten dieselben Regeln wie für jedes andere Land.
4. **Planmäßiger Wechsel**. Bei Single-Hop wechselt der Server. Bei Multihop
   wechseln beide Hosts. „Rollentausch verhindern“ entfernt dann beide
   bisherigen Hosts aus beiden Rollen. Bei zu kleinem Pool entfällt der
   geplante Lauf. Die befristete Fehlersperre gilt für den einzelnen Server
   bzw. das gerichtete Paar.
5. **Nutzungshistorie**. Nur bestätigte Wechsel zählen. Wurde ein Host
   innerhalb der letzten sieben Tage in einem der Modi oder einer der Rollen
   verwendet, werden zunächst andere Hosts bevorzugt. Gibt es keinen solchen Kandidaten, verkürzt
   sich das Zeitfenster in ganzen Tagen, bis die erste nichtleere Gruppe
   feststeht. Die Spalte „Historie (Tage)“ zeigt das tatsächlich eingehaltene
   Fenster. Harte Filter bleiben bestehen.

**Ländergruppen v1** sind feste, lokale Vorlagen mit ISO-artigen Codes. „EU“
umfasst die 27 Mitgliedstaaten. „Europa“ ergänzt weitere europäische Länder
einschließlich der Schweiz, Norwegens und des Vereinigten Königreichs. Die
folgende explizite Abgrenzung entscheidet auch Grenzfälle wie Zypern (EU),
Russland (Europa), Kosovo (XK) und die Türkei (nur weltweit). Die Gruppen
sind eine Bedienhilfe und keine politische Einordnung.

| Gruppe | Codes |
| --- | --- |
| EU | AT BE BG HR CY CZ DK EE FI FR DE GR HU IE IT LV LT LU MT NL PL PT RO SK SI ES SE |
| Europa | EU plus AD AL BA BY CH GB IS LI MC MD ME MK NO RS RU SM UA VA XK |
| Weltweit | Alle gegenwärtig im Katalog vorhandenen Ländercodes |

Bei einer Positivliste werden die konkret angezeigten Codes gespeichert.
Neue Codes ergänzen die Auswahl nicht automatisch. Bereits erlaubte Codes
bleiben auch ohne aktuellen Server erhalten. Deshalb können die europäischen
Vorgaben Länder ohne aktuellen Standort enthalten. Neue Server eines bereits
ausgewählten Landes können sofort berücksichtigt werden. Der API-Wert
`pairs` je Land zählt im Single-Hop jeden zulässigen Server einmal. Im
Multihop zählt er Kombinationen mit Entry in diesem Land.

## Bewertung und Zufall

Kleinere Werte sind besser. Die Einheit der Wertung ist ein
Millisekunden-Äquivalent. Eine Wertung ist keine gemessene RTT. Beim
expliziten WAN-Test werden ausschließlich mögliche Entries über den
geprüften Uplink angesteuert. Bis zu 24 Adressen, drei ICMP-Proben je
Adresse und maximal vier parallele Prüfungen verteilen sich im Wechsel auf
die Länder. Das Gesamtzeitbudget beträgt 45 Sekunden. Ein unbeantworteter
Ping ergibt eine unbekannte RTT. Die Abwesenheit einer ICMP-Antwort allein
belegt keinen WireGuard-Ausfall.

Ab 0.6.6 bestimmt die Zahl abgeschlossener Messläufe die nächste
Stichprobe. Der Worker ermittelt vor jeder Messung die zulässigen Entries
aus dem aktuellen Katalog, den Filtern und den noch wirksamen Sperren.
Er sortiert Länder und Hosts und füllt vollständige Länderrunden.
Sobald alle Hosts eines Landes berücksichtigt sind, entfallen für dieses
Land die restlichen Runden des Laufs. Übrige Plätze rotieren unter den
noch verfügbaren Ländern. Die Zahl der Besuche je Land bestimmt dessen
nächsten Host. Die Reihenfolge der API-Antwort spielt keine Rolle.

Beispiel mit 28 Ländern und zehn Hosts je Land. Die ersten 24 Länder
erhalten im ersten Lauf je eine Probegruppe. Der zweite Lauf beginnt bei
Land 25 und misst nach Land 28 den nächsten Host von Land 1. In der
Simulation mit einem Lauf pro Woche erreichten 52 Läufe alle 280 Hosts.
Bei 24, 25, 30 und 50 Ländern mit je zehn Hosts erreichten 30 tägliche
Läufe jeweils alle Hosts. Die Zahlen beschreiben die Stichprobe und
treffen keine Aussage zur Antwortquote der Relays.

Der Profil-Lock verhindert gleichzeitige Fortschreibungen. In
`sample_v1` stehen pro Profil bis zu acht Zähler, getrennt nach Bindung,
WAN, Adressfamilien, Prüfzielmenge, Modus und PQ. Der Dienst speichert
keine Zielliste für den nächsten Lauf. Bei höchstens 24 zulässigen Entries
erfasst die Messung alle Ziele ohne Fortschreibung. Statusabruf und
Vorschau verändern die Zähler ebenso wenig. Der Zähler übersteht einen
Neustart. Ein anderer Katalog oder Filter ändert die Menge, auf die der
aktuelle Zähler angewendet wird. Ein neuer oder verdrängter Kontext
beginnt mit dem ersten Lauf.

Seit 0.6.7 zählt eine abgeschlossene Stichprobe genau einmal, sobald für
mindestens ein Ziel der Versand aller drei Pakete belegt ist. Das gilt auch
für drei Pakete ohne Antwort und wenn weitere Ziele wegen einer ungeeigneten
Route oder Zeitüberschreitung ausfallen. Ohne einen solchen Versandnachweis
bleibt der Zähler stehen. Bei einem Abbruch vor dem Speichern kann sich die
Stichprobe wiederholen. Pro Aufruf gibt es höchstens einen dauerhaften
Schreibvorgang für den Zähler. Die Messung eines Entwurfs aktualisiert die
Messwerte und den Fortschritt. Der Dienst wendet eine geänderte Aufbewahrung
erst nach Übernahme der Einstellung auf den aktiven Verlauf an.

Der Worker liest die veröffentlichte Katalogversion unmittelbar vor jeder
Routenabfrage und vor jedem Ping unter einer gemeinsamen Lesesperre.
Sobald der Prozess gestartet ist, gibt der Worker die Sperre frei.
Wechselt der Katalog während der Messung, dürfen bereits gestartete
Befehle enden. Der Worker startet keine weiteren Befehle mit alten Zielen
und verwirft alle neuen Ergebnisse dieses Laufs. Vor dem Speichern prüft
er die Version erneut. Die letzte gültige Stichprobe bleibt erhalten.

Ab 0.6.8 bindet die Oberfläche den [Messauftrag](API.md) an die angezeigte
Katalogversion. Dieser Fingerabdruck umfasst auch die öffentlichen Schlüssel.
Hat sich der Katalog bis zum Start des Workers geändert, entfällt die Messung.
Nach dem Auftrag prüft die Oberfläche Profil, Revision, Katalogversion und
die WAN-Adresse des weiterhin zulässigen Entry. Sie verwirft nicht mehr
passende Tabellenwerte. Der Messspeicher für die Vorschau und die
Nutzungshistorie folgen weiterhin ihren eigenen Regeln.

| Verfügbare Messung | Basiswert B in ms |
| --- | --- |
| Aktuelle vollständige Messung über den Tunnel | Median der gemessenen Antwortzeiten |
| Aktueller Entry und Standortwert | 0,6 × Entry-Median + 0,4 × Standortwert + 10 |
| Nur aktueller Entry | Entry-Median + 10 |
| Nur Standortwert | Standortwert + 20 |
| Keine verwertbare Messung | 120 als reine Bewertungsannahme, Messfelder bleiben leer |

Als aktuell gelten Werte bis sechs Stunden. Der Standortwert ist der Median
der vollständigen Pfadmessungen für dieselbe Kombination aus Ländern und
Stadtcodes der letzten 72 Stunden. Vollständige Pfadmessungen und
Standortwerte bleiben nach Modus getrennt. Der Dienst berücksichtigt
WAN, Transport- und Tunnelfamilien, Prüfzielmenge und PQ-Modus.
Ein SHA-256-Fingerabdruck (`path_id`) bindet die Tunnelmessung an diesen
Kontext, die Reihenfolge der Hops, ihre Hostnamen, Adressen und öffentlichen
Schlüssel sowie den Port. Bei Multihop mit PQ verwendet der Helfer für den
Exit auch bei IPv6-Entry die IPv4-Adresse. Die Messhistorie enthält dafür
keine zusätzlichen Rohschlüssel. Alte Einträge ohne passenden Fingerabdruck
zählen weiterhin zur Nutzungshistorie, liefern aber weder einen aktuellen
Tunnelwert noch einen Standortwert. Reine Änderungen der Anzeigenamen oder
der Sortierung erhalten die Messwerte. Für WAN-Werte müssen Zieladresse,
Schlüssel und Messkontext ebenfalls belegt sein. Ein direkter Ping zum Exit
fließt nicht in die Bewertung des Paares ein.

```text
Wertung = B + 2 × Verlust + 0,5 × Jitter + Betreiberaufschlag
            + Präferenzaufschlag + 0,25 × max(0, B − Zielwert)
```

Der Verlust geht in Prozentpunkten ein, der Jitter als Median der absoluten
Abweichungen vom Median in ms. Beide stammen aus der aktuellen Tunnelmessung
oder, falls diese fehlt, aus der aktuellen Entry-Messung. Fehlende Werte
bleiben in der Anzeige unbekannt und liefern keinen weiteren Aufschlag.
Auch bei unbekannter RTT bleibt ein gemessener Verlust erhalten. Die
Vorschau weist bei WAN und Tunnel Antworten / gesendete Proben sowie
deren jeweiliges Alter aus. Bei der Standortschätzung steht das Alter der
ältesten verwendeten Pfadprobe. Fehlt ein sicherer Weg oder läuft das
Messbudget ab, wurde keine Probe gesendet. Ein lokaler Fehler lässt die
Anzahl gesendeter Proben unbekannt. Beide Fälle liefern keinen Verlustwert.
Antwortet nur TCP, belegt das keine ICMP-RTT. Die Wertung kann die
Entry- oder Standortschätzung nutzen und berücksichtigt den gemessenen
ICMP-Verlust des Tunneltests.

Bei Multihop kostet ein gleicher oder unbekannter Provider fünf Punkte.
Bei Single-Hop beträgt der Betreiberaufschlag null. Ein Zielwert
von 50 ms ist voreingestellt. Ein gesunder langsamer Tunnel bleibt bestehen.

Der Präferenzaufschlag (`preference_penalty` in der Vorschau) ist die Summe
der optionalen Punkte eines Servers. Bei Multihop gilt der Mittelwert der
beiden Summen. Der Aufschlag reicht von null bis 14 und verändert weder
die gemessene RTT noch die Schätzung. Leere Listen und ausgeschaltete
Präferenzen kosten null Punkte.

**Rechenbeispiel mit fiktiven Werten.** Bei 60 ms gemessener Tunnel-RTT,
zwei Prozent Verlust, vier ms Jitter, zwei verschiedenen Providern und
Zielwert 50 ergibt sich ohne Präferenzen 60 + 4 + 2 + 0 + 0 + 2,5 = 68,5.
Mit bevorzugter eigener Hardware und genau einem gemieteten Relay kommen
(0 + 6) / 2 = 3 Punkte hinzu. Die Wertung steigt auf 71,5. Bei 85 ms Entry-RTT
und 40 ms Standortwert lautet die reine Schätzung 67 ms und die Basis
einschließlich Unsicherheit 77 ms.

**Beispiel für ausbleibende Antworten.** Bei Single-Hop ohne Standortwert,
Tunnelmessung oder Präferenzaufschläge und mit Zielwert 50 ms ergeben
0/3 Antworten eine unbekannte RTT und 100 % Verlust. Die Wertung ist
120 + 2 × 100 + 0,25 × 70 = 337,50. Eine Antwort mit 10 ms bei drei
gesendeten Proben ergibt 66,67 % Verlust und eine Wertung von
10 + 10 + 2 × 66,67 = 153,34. Das Ziel mit einer Antwort rangiert höher.

Aus den besten fünf Kandidaten des gewählten Historienfensters wird mit
Gewicht `1 / (1 + (Wertung − beste Wertung) / 10)` gezogen. Gleiche Werte
werden zufällig gereiht. Liegt der beste Kandidat ohne aktuelle vollständige
Messung außerhalb dieser fünf, erhält er eine Erkundungschance von fünf
Prozent. In diesem Fall ersetzt er den fünften Eintrag und wird zuerst
versucht. Bei weniger Kandidaten bleibt die Gruppe entsprechend kleiner.
Der Zufallsgeber ist in Tests ersetzbar.

Nach einer bestätigten Störung am neuen Ziel und einer Rücknahme mit
erneut bestätigtem Exit bewertet der Worker den gesamten zulässigen Pool
neu. Bereits versuchte Paare entfallen. Bei aktiviertem Verbot des
Rollentauschs entfällt auch die umgekehrte Kombination. Ein stummer
Tunnel führt zur Bevorzugung eines anderen Entry, ein falscher Exit zur
Bevorzugung eines anderen Exit. Bei gemischten Fehlern meidet der Worker
zuerst **beide** betroffenen Hops. Ein Exit-Fehler belastet nur den Exit
des betreffenden Versuchs. Bleibt keine vollständig unabhängige Kombination,
hat der zuletzt gestörte Hop Vorrang. Bei nur einem zulässigen Entry ist
ein weiterer Versuch mit demselben Entry und einem anderen zulässigen Exit
möglich. Innerhalb dieser Gruppen gelten die Nutzungshistorie und danach
der Vorrang unversuchter Hosts in bereits betroffenen Rollen. Auch ein
Host außerhalb der ursprünglichen Top fünf kann zum Zug kommen. Alle
harten Filter und das Versuchslimit bleiben bestehen. Eine explizite
Serverwahl wird nie automatisch ersetzt.
Ohne verifizierte Rücknahme, bei Änderung von Konfiguration, Katalog oder
Schutz sowie bei Störung des Exit-Prüfdienstes entfällt der nächste Versuch.

## Measurement and retry rules in 0.6.7

The worker samples up to 24 eligible entries per run with four workers and
a 45-second budget. Larger pools advance by one visit if at least one target
has a complete three-packet transmission report, including zero replies.
Skipped routes, local errors and timeouts alone leave the cursor unchanged.
A draft measurement preserves active history, approvals, bans and repair
budgets. The new retention period applies once accepted.

Before each route lookup, each ping and the final write, the worker verifies
the published catalogue. It releases the publication lock as soon as the
child starts. A changed catalogue cancels pending launches and discards the
batch, including its cursor update. The next run uses the current pool.

Exact tunnel readings and site estimates require matching ordered relay
identities and measurement context. A PQ multihop exit uses IPv4 even with
an IPv6 entry. Legacy results without a matching fingerprint remain in the
usage history. After confirmed rollback, retries rank the entire eligible
pool again, avoiding both failed roles when possible. All attempts share
one daily reservation.

## WAN results in 0.6.8

The GUI supplies the displayed catalogue digest with each
explicit WAN measurement. The worker checks it before probing. The active
table requires the same profile revision and digest, which covers relay keys,
and matches each eligible entry by hostname and WAN address. Discarding a
table row leaves the selection cache, tunnel measurements and history intact.

## Reproduzierbare Prüfung

Im Verzeichnis `security/mullvad-rotator` laufen die Offline-Tests ohne Netz.
Die künstlichen Datensätze in `tests/test_selection.py` folgen der Form des
öffentlichen Mullvad-Feeds. Ihre öffentlichen IP-Literale dienen ausschließlich
der Formatprüfung. Kein Offline-Test verbindet sich mit diesen Adressen.

```sh
python3 -m unittest discover -s tests -p test_selection.py -v
python3 -m unittest discover -s tests -p test_rotation_retry.py -v
python3 -m unittest discover -s tests -p test_probes.py -v
python3 -m unittest discover -s tests -p test_measurement_jobs.py -v
python3 -m unittest discover -s tests -p test_draft.py -v
```

Der getrennte Online-Test sendet genau einen öffentlichen HTTPS-Abruf und
benutzt einen temporären Cache. Er ändert weder Peer noch Produktivcache.

```sh
MULLVAD_ONLINE=1 python3 -m unittest discover -s tests -p test_selection_live.py -v
```

Die aktuellen Offline-Ergebnisse stehen im [Testbericht](Tests.md).
Am 15. Dezember 2026 laut Testsystem wurde der öffentliche Katalog mit
CPython 3.13.5 unter Linux geprüft.
Der Abruf ergab 564 WireGuard-Relays, 512 davon aktiv, in 50 Ländern.
Bei allen 564 Relays war `stboot=true` angegeben.
Keine Zeile wurde beanstandet. Der normalisierte SHA-256-Wert lautete
`2e54b3d28ec1596f36f1c1c2f924c82071bb086e06ccb9a03ecdab19009ec8dd`.
Zahlen und Hash können sich mit dem Katalog ändern. Der Test belegt den
API-Vertrag zum Abrufzeitpunkt. Für die Funktionsprüfung eines konkreten
Tunnels ist ein eigener Labortest erforderlich.

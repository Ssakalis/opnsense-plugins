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
Standortwerte bleiben nach Modus getrennt. Bei unterschiedlichen Prüfzielmengen,
WANs, Transport- oder Tunnel-Familien werden entsprechend gekennzeichnete
Proben verworfen. Ein direkter Ping zum Exit fließt nicht in die Bewertung
des Paares ein.

```text
Wertung = B + 2 × Verlust + 0,5 × Jitter + Betreiberaufschlag
            + 0,25 × max(0, B − Zielwert)
```

Der Verlust geht in Prozentpunkten ein, der Jitter als Median der absoluten
Abweichungen vom Median in ms. Beide stammen aus der aktuellen Tunnelmessung
oder, falls diese fehlt, aus der aktuellen Entry-Messung. Fehlende Werte
bleiben in der Anzeige unbekannt und liefern keinen weiteren Aufschlag.
Bei Multihop kostet ein gleicher oder unbekannter Provider fünf Punkte.
Bei Single-Hop beträgt der Betreiberaufschlag null. Ein Zielwert
von 50 ms ist voreingestellt. Ein gesunder langsamer Tunnel bleibt bestehen.

**Rechenbeispiel mit fiktiven Werten.** Bei 60 ms gemessener Tunnel-RTT,
zwei Prozent Verlust, vier ms Jitter, zwei verschiedenen Providern und
Zielwert 50 ergibt sich 60 + 4 + 2 + 0 + 2,5 = 68,5. Bei 85 ms Entry-RTT
und 40 ms Standortwert lautet die reine Schätzung 67 ms und die Basis
einschließlich Unsicherheit 77 ms.

Aus den besten fünf Kandidaten des gewählten Historienfensters wird mit
Gewicht `1 / (1 + (Wertung − beste Wertung) / 10)` gezogen. Gleiche Werte
werden zufällig gereiht. Liegt der beste Kandidat ohne aktuelle vollständige
Messung außerhalb dieser fünf, erhält er eine Erkundungschance von fünf
Prozent. In diesem Fall ersetzt er den fünften Eintrag und wird zuerst
versucht. Bei weniger Kandidaten bleibt die Gruppe entsprechend kleiner.
Der Zufallsgeber ist in Tests ersetzbar.

## Reproduzierbare Prüfung

Im Verzeichnis `security/mullvad-rotator` laufen die Offline-Tests ohne Netz.
Die künstlichen Datensätze in `tests/test_selection.py` folgen der Form des
öffentlichen Mullvad-Feeds. Ihre öffentlichen IP-Literale dienen ausschließlich
der Formatprüfung. Kein Offline-Test verbindet sich mit diesen Adressen.

```sh
python3 -m unittest discover -s tests -p test_selection.py -v
```

Der getrennte Online-Test sendet genau einen öffentlichen HTTPS-Abruf und
benutzt einen temporären Cache. Er ändert weder Peer noch Produktivcache.

```sh
MULLVAD_ONLINE=1 python3 -m unittest discover -s tests -p test_selection_live.py -v
```

Die aktuellen Offline-Ergebnisse stehen im [Testbericht](Tests.md).
Am 15. Dezember 2026 laut Testsystem wurde der öffentliche Katalog mit
CPython 3.12.14 unter Linux geprüft.
Der Abruf ergab 564 WireGuard-Relays, 512 davon aktiv, in 50 Ländern.
Keine Zeile wurde beanstandet. Der normalisierte SHA-256-Wert lautete
`b7b6a58c6eee082e9c017f14d762a35aaafed61c620f9c02f1769598a594ecc7`.
Zahlen und Hash können sich mit dem Katalog ändern. Der Test belegt den
API-Vertrag zum Abrufzeitpunkt. Für die Funktionsprüfung eines konkreten
Tunnels ist ein eigener Labortest erforderlich.

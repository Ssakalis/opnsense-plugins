# Selektives Routing im Beispielnetz

**Die Profilauswahl routet kein Gerät.** OPNsense verwaltet Aliase, Regeln, NAT, DNS und Gateways. Der Assistent unter **VPN → Mullvad Rotator → Routing und Kill Switch** liest den gespeicherten Entwurf und erzeugt daraus die konkreten Werte. Die folgenden Adressen sind Beispiele. Für Ausfalltests gilt der [Laborplan](Lab.md).

Die Regeln für A, B und C gelten ab Version 0.2.0 gleichermaßen für Single-Hop und Multihop. Beide Betriebsarten verwenden dasselbe zugewiesene WireGuard-Interface. Den WAN-Pfad im Single-Hop-Modus zur Eingangs-IP des einzigen Relays auf UDP 51820 prüfen. Bei Multihop führt der äußere Pfad zur Entry-IP auf dem Multihop-Port des Exits. Nach einem Moduswechsel die Client- und Ausfalltests wiederholen. Die externe Prüfung muss den jeweils erwarteten Exit zeigen.

## Optionale WAN-Sperre für ein einzelnes Gerät

Im gespeicherten Profil unter **Routing und Kill Switch → Kill Switch prüfen** die Vorschau
aufrufen. Voraussetzung sind ein Quell-LAN, ein Host-Alias mit einer festen IPv4-Adresse und
alle direkten Uplinks. Eine feste IPv6-Adresse kann zusätzlich im selben Host-Alias oder
im eigenen IPv6-Quellalias stehen. Statische Adressen und geladene Alias-Tabellen müssen
übereinstimmen. Bei mehreren Geräten, Netzen, dynamischen Quellen oder konkurrierenden
Paketmarkierungen die native Einrichtung unten verwenden.

1. Zuordnung zum Gerät, LAN und alle möglichen Internetwege kontrollieren. Änderungen
   anderer Administratoren vor dem Filter-Neuladen abschließen. Einen unabhängigen
   Administrationszugang und ein aktuelles Konfigurationsbackup bereithalten.
2. **Kill Switch einschalten** nur für den angezeigten Bereich bestätigen. Das Plugin speichert
   die konkreten IP-Adressen und Interfaces im Profil und lädt den Filter neu. Der OPNsense-Hook
   markiert eingehende Pakete dieser Adressen am LAN mit einer `match`-Regel. Auf jedem
   gewählten Uplink verwirft `block out quick` die markierten Pakete auch nach Source NAT.
   Die Markierung hängt von keiner Gateway-Zuordnung ab. Bei **Nur Basisschutz** bleiben
   die LAN-Regeln unverändert. Zeigt die Vorschau auch LAN-Regeln und die Routerprobe,
   gelten zusätzlich die folgenden Änderungen.
3. **Regeln geladen** bestätigt den Eintrag im aktiven Regelsatz. Neue Verbindungen vom
   Client testen. Bestehende States, andere IP-Adressen, nicht aufgeführte Uplinks,
   überschriebene Markierungen und DNS über die Firewall gesondert prüfen. Ohne feste
   IPv6-Adresse gilt die Sperre nur für IPv4. Auch bei eingeschalteter Sperre prüft der
   Rotator vor der Aktivierung die nativen Regeln für alle im Profil gewählten IP-Familien.
4. Bei einem Ladefehler den angezeigten Zustand und die Firewall prüfen. **Regeln erneut laden**
   verwendet denselben gespeicherten Bereich. Die Sperre bleibt bei Pause aktiv und folgt
   späteren Aliasänderungen nicht. Vor Änderungen am Schutzbereich oder Entfernen des Plugins
   das Gerät unabhängig absichern und **Kill Switch ausschalten** ausdrücklich bestätigen.
   Eine Deinstallation entfernt den Regelgenerator. Ein späteres Neuladen erzeugt dann
   keine WAN-Sperre und keine Regeln für die Routerprobe mehr.

### LAN-Regeln und Routerprobe für eine feste IPv4-Adresse

Bei vorhandenem Basisschutz **Vollständigen Schutz prüfen** wählen. Nur wenn Quelladresse,
LAN und Uplinks übereinstimmen, lässt sich der vorgeschlagene Plan mit **Schutz
vervollständigen** bestätigen. Die bestehende Sperre vorher eingeschaltet lassen. Benötigt
werden das Konfigurationsrecht des Rotators, **Firewall: Rules** und **Firewall: NAT: Source NAT**.

- Der Host-Alias muss genau die feste IPv4-Adresse enthalten. Einen zweiten aktiven
  Host- oder Netzwerkalias für lokale Ziele mit mindestens einem IPv4-Eintrag verwenden.
  Keine Default-Route in diese Ausnahmen aufnehmen. Die einzelne IPv4-Tunneladresse
  muss als `/32` eindeutig dem laufenden WG-Interface zugeordnet sein.
- Im aktiven LAN muss genau eine passende IPv4-Freigabe unter **Firewall → Rules** zum gewählten WG-Gateway
  bestehen. Sie muss eingehend mit **Quick** für alle Protokolle gelten. Als Quelle kommen
  die Einzeladresse, ihr `/32` oder der zugehörige Host-Alias infrage. Zulässiges Ziel ist
  `any` oder bereits der invertierte Alias für lokale Ziele. Eine konkurrierende
  Legacy-Regel, fremde Tags oder besondere Regeloptionen verhindern die Übernahme.
- Der Rotator setzt den Host-Alias, nimmt lokale Ziele aus und setzt das Profil-Tag.
  Direkt danach verwendet er eine passende Sperre ohne Gateway oder fügt sie mit der
  Sequenznummer der Freigabe plus eins ein. Bei belegtem Platz oder mehrdeutiger
  Reihenfolge bricht er ab.
  Die Ausnahme für lokale Ziele gewährt selbst keinen Zugriff.
- Solange der Kill Switch aktiv ist, erzeugt der Hook je Uplink eine No-NAT-Ausnahme,
  eine Freigabe über WireGuard und eine anschließende Sperre für die einzelne
  [IPv4-Tunneladresse der Routerprobe](Health.md). Die Regeln betreffen alle Pakete
  mit dieser Quelladresse. Client-NAT auf WireGuard, DNS und globale Optionen bleiben unverändert.

**Beim Ausschalten bleiben beide nativen LAN-Regeln erhalten.** Die generierten WAN-Sperren
und Regeln für die Routerprobe entfallen. Für eine vollständige Rücknahme die LAN-Regeln
mit der Sicherung vergleichen und separat zurücksetzen. Nach jeder Änderung neu prüfen.

### Sonderfall für reine IPv4-Clients

Die folgenden Beispiele gehen von Clients mit IPv4 und IPv6 aus. Für Geräte ohne externen
IPv6-Zugang lässt sich unter **Profile → IPv6-Richtlinie** ausdrücklich **Nur IPv4 · kein
IPv6-Schutz** wählen. Dann entfallen die IPv6-Quellen, IPv6-Regeln und die manuelle
IPv6-Bestätigung im Rotator. Die IPv4-Prüfung und Ausfalltests bleiben erforderlich.
IPv6 kann das VPN umgehen, falls das Gerät später IPv6 erhält.

Eine auf genau eine feste IPv4-Adresse begrenzte Sperre kann beim Wechsel zwischen
**Externes IPv6 sperren** und **Nur IPv4** aktiv bleiben, sofern alle Zuordnungen
unverändert bleiben. Eine neue Regelprüfung ist erforderlich.

## 1. Quellen und Ausnahmen

| Gerät | IPv4 | Kontrollierte IPv6-Adresse im Beispiel | Soll |
| --- | --- | --- | --- |
| A | 192.0.2.10 | 2001:db8:2::10 | Über VPN, externes IPv6 gesperrt |
| B | 192.0.2.11 | 2001:db8:2::11 | Wie A |
| C | 192.0.2.12 | 2001:db8:2::12 | Bisherige Route und DNS |
| Firewall | 192.0.2.1 | 2001:db8:2::1 | Keine neue Default-Route |

1. Über statische DHCP-Zuordnungen und kontrollierte Client-Konfiguration die Identitäten stabil halten. Unter **Firewall → Aliases** zwei Host-Aliase `MULLVAD_CLIENTS` und `CLIENTS6` für A und B anlegen. C, die Firewall und den Administrationsrechner ausnehmen. Unter **Firewall → Diagnostics → Aliases** den tatsächlichen Tabelleninhalt prüfen. Ein Alias mit wechselnden FQDN-Antworten ist kein verlässliches Geräteverzeichnis.
2. Unter **Local destinations / Lokale Zielausnahmen** im Profil `MV_LOCAL` auswählen. Dieser Netzwerkalias umfasst im Beispiel das LAN 192.0.2.0/24, ein geroutetes Dienst-VLAN 198.51.100.0/24, das Verwaltungsnetz 203.0.113.0/28, die zugehörigen lokalen IPv6-Netze einschließlich ULA und globalem Präfix sowie lokal benötigte Link-Local- und Multicast-Bereiche. Bestehende VLAN-Grenzen, restriktive Regeln und Zugangsrechte erhalten. Keine Freigabe sämtlicher privaten Netzbereiche. Die Ausnahme umgeht nur die Internet-Policy. Sie erteilt keine Berechtigung.
3. Der Alias muss sämtliche extern verwendbaren IPv6-Quellen der beiden Geräte erfassen. Bei Privacy-Adressen oder wechselndem Präfix ist ein stabiler Host-Alias oft unmöglich. In diesem Fall gilt der Schutz als unvollständig. Ein eigenes VLAN mit fest überprüfbaren Präfixen vorsehen. Neighbor Discovery, Router Advertisements, DHCPv6 und benötigte lokale Dienste müssen funktionieren. Eine gesperrte IPv4-Quelle deckt IPv6 nicht ab.
4. VLAN-Variante für ausschließlich geschützte Geräte. Beispiel `MV_VLAN30` mit einem Netzwerkalias pro Familie, etwa 10.30.0.0/24 und fd30::/64 plus alle zugeteilten öffentlichen Präfixe. Das VLAN als Quellinterface auswählen und dort dieselbe Reihenfolge einrichten. Prüfen, ob ein Netzalias auch Router oder Management umfasst. Keine anderen LANs hinzufügen. Auf derselben Schicht 2 direkt erreichbare Geräte und fremde Router lassen sich mit Regeln dieser Firewall nicht kontrollieren.

## 2. Bestehenden Tunnel prüfen

Unter **VPN → WireGuard → Instances** muss die dedizierte Instanz genau einen aktiven exklusiven Peer besitzen. Im Beispiel ist `Mullvad Privat` die Instanz 7 mit Gerät `wg7`. Unter **Interfaces → Assignments** ist dieses Gerät dem aktivierten Interface `MV_WG` zugewiesen. Die tatsächliche UUID entscheidet. Im Profil Instanz, Peer, Zuweisung, Quell-LANs, Aliase, gewünschten äußeren WAN-Weg und **alle** möglichen Internet-Uplinks (hier WAN und WAN2) wählen.

`Allowed IPs = 0.0.0.0/0` und optional `::/0` erlauben dem Peer alle inneren Internetziele. **Disable Routes** muss aktiv sein, damit WireGuard daraus keine Systemrouten ableitet. Die äußere IPv4-/IPv6-Transportfamilie ist unabhängig davon. Die Instanz-DNS-Einstellung nicht als Ersatz für Client-DNS befüllen.

Unter **System → Gateways → Configuration** das vorhandene dedizierte IPv4-Gateway `MV_GW4` auf `MV_WG` prüfen. Keine Default- oder Fallback-Gruppe wählen. Far Gateway nur für einen geeigneten IPv4-Next-Hop außerhalb des Subnetzes verwenden. Bei IPv6 benötigt man einen erreichbaren Nachbarn im selben Netz, etwa die andere Adresse eines korrekt geplanten /127. Bestehende Tunneladressen unverändert lassen. Prüfen, ob das Monitorziel zuverlässig auf ICMP über den Tunnel antwortet. Das interne Mullvad-Gateway muss nicht pingbar sein. Eine automatische Monitor-Hostroute kann Anfragen von C, Diensten oder anderen Tunneln umleiten. Ein exklusives Monitorziel verwenden und die Routingtabelle kontrollieren. Ohne funktionierenden Monitor lässt sich die automatische Gateway-down-Folge nicht nachweisen.

## 3. Lokale Dienste und DNS

DNS nur bei den geschützten Geräten per statischem DHCP-Eintrag oder Gerätekonfiguration setzen. Beispiel für einen Resolver ist `10.64.0.1`, **wenn er im eigenen Tunnel als DNS bestätigt wurde**. C und die globalen Einstellungen bleiben unverändert.

| Einrichtung | DNS-Weg für die geschützten Geräte |
| --- | --- |
| Automatischer Einzelclient | Die feste IPv4-Adresse von A verwendet einen per WG erreichbaren Resolver außerhalb von `MV_LOCAL`. Dabei greifen die eine verwaltete LAN-Freigabe, ihre direkt anschließende Sperre und die WAN-Sperren. Kein zusätzlicher DNS-Pass. |
| Basisschutz | Der Hook markiert und sperrt nur für die fest gebundenen Adressen. Die native allgemeine WG-Freigabe samt anschließender Sperre, Client-NAT und Routerprüfpfad selbst einrichten. Auch hier einen per WG erreichbaren Resolver außerhalb der lokalen Ausnahmen verwenden. |
| Native Regeln für A/B oder ein VLAN | Bei einem Resolver innerhalb von `MV_LOCAL` die Zeilen 2 bis 4 der Tabelle unten **vor** lokalen Freigaben einrichten. Der native Weg erfordert eigene Sperren je Uplink und einen abgesicherten Prüfpfad der Firewall. |

Bei der automatischen Einrichtung zeigt eine zusätzliche DNS-Freigabe einen Konflikt mit PF-ID. Die Vorschau darf diese Regel weder ändern noch übernehmen. Muss der Resolver innerhalb der Ausnahmen liegen, zunächst unabhängigen Schutz für die Geräte sicherstellen. Die separate native Variante in einem isolierten Netz erproben. Den laufenden Kill Switch behalten, bis der unabhängige Schutz inklusive Ausfalltest belegt ist. Keine lokalen Netze aus dem Alias entfernen, um die Prüfung zu umgehen.

Beim nativen Weg müssen die TCP- und UDP-Freigaben auf Port 53 zu derselben einzelnen DNS-Adresse über das WG-Gateway mit Tag führen. Direkt danach folgen die beiden Sperren für dasselbe Ziel und dieselbe Quelle ohne Gateway oder Tag-Bedingung. Entfällt die Gateway-Freigabe, verhindern sie die Weiterleitung über spätere lokale Regeln. Für den einfachen PF-Vergleich die gemeinsame TCP/UDP-Freigabe und den TCP/UDP-Block direkt untereinander anlegen. Die Prüfung erwartet die jeweils zwei von PF ausgegebenen Protokollregeln. Andere Ausdrucksformen und die tatsächliche Resolver-Nutzung separat im Labor prüfen.

Weitere direkte DNS-Anfragen und DoT auf 53 und 853 bei Bedarf einschränken. Bei Nutzung des allgemeinen WG-Passes den gewählten Resolver von solchen Sperren ausnehmen. DoH über HTTPS lässt sich so nicht zuverlässig erkennen. Bei einem dedizierten lokalen Resolver dessen eigenen Internetpfad einschließlich DNS-Ausfallsperre separat über WG absichern. Ein gemeinsam genutztes Unbound kann über WAN auflösen, selbst wenn A/B im Tunnel surfen.

Eine enge lokale Ausnahme wäre HTTPS zur Labor-Webseite 198.51.100.5 über die normale lokale Route. Die Regel darf keine bestehende Segmentierung aushebeln. Das Management bleibt im Beispiel unerreichbar. Unerwünschte lokale Zugriffe vor einem bestehenden breiten LAN-Pass mit den bisherigen Sperren abfangen.

## 4. Nativer Regelplan für das LAN

Unter **Firewall → Rules** die effektive Reihenfolge je Richtung und Interface prüfen. Automatische Regeln, Floating-Regeln, Gruppen und frühere Quick-Regeln können lokale Regeln übersteuern. Das konkrete Tag aus dem Assistenten kopieren, etwa `MV_NO_WAN_1C51FC8B0FBA` für die Profil-UUID im Offline-Test. Die Vorlage kürzt es hier als TAG ab. `!` bedeutet **Invert Destination**. Alle Blöcke in der Tabelle sind Quick und haben keine Gateway-Bedingung.

| Reihenfolge | Aktion | Richtung | Interface | Quelle | Ziel | Protokoll | Gateway | Tag | Wirkung |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Bestehende Einschränkungen | IN | LAN | jeweilige | jeweilige | jeweiliges | unverändert | unverändert | Segmentierung |
| 2 | Pass Quick | IN | LAN | MULLVAD_CLIENTS | VPN-DNS | TCP/UDP 53 | MV_GW4 | Set TAG | DNS über VPN |
| 3 | Block Quick | IN | LAN | MULLVAD_CLIENTS | VPN-DNS | TCP/UDP 53 | – | – | DNS-Ausfallsperre |
| 4 | Block Quick | IN | LAN | beide Aliase | any | TCP/UDP 53, 853 | – | – | Andere direkte Resolver unterbinden |
| 5 | Pass Quick | IN | LAN | MULLVAD_CLIENTS | 198.51.100.5 | TCP 443 | – | – | Erlaubter lokaler Dienst |
| 10 | Pass Quick | IN | LAN | MULLVAD_CLIENTS | ! MV_LOCAL | IPv4 any | MV_GW4 | Set TAG | Tunnel |
| 20 | Block Quick | IN | LAN | MULLVAD_CLIENTS | ! MV_LOCAL | IPv4 any | – | – | Ausfall |
| 20 | Block Quick | IN | LAN | CLIENTS6 | ! MV_LOCAL | IPv6 any | – | – | Kein externes IPv6 |
| 30 | Bestehende allgemeine Freigaben | IN | LAN | bisherige | bisherige | bisheriges | bisheriges | – | C bleibt unverändert |
| 1 | Floating Block Quick | OUT | WAN, WAN2 | any | any | IPv4 any | – | Match TAG | Direkten Austritt verhindern |

Bei vollständig getunneltem IPv6 zusätzlich dessen WireGuard-Adresse, Allowed IPs, Gateway, Pass vor dem Block, Tag, Floating-Sperre, NAT und Prüfpfad je Uplink einrichten und testen. Jede Familie benötigt positive und negative Nachweise.

**Firewall → Settings → Advanced → Skip rules.** Bei aktiviertem Skip rules kann die Gateway-Pass-Regel beim Ausfall verschwinden. Ohne benachbarten Block würde die spätere breite Freigabe greifen. Bei ausgeschaltetem Skip rules kann die Pass-Regel ohne Gateway wirksam bleiben und die nächste IN-Regel überspringen. Dann muss die OUT-Regel das gesetzte Tag abfangen. Dort Quelle und Ziel auf any belassen, weil die Quelladresse bereits durch NAT verändert sein kann. Andere Regeln dürfen das Tag nicht überschreiben. Die globale Option unverändert lassen. Das Vorhandensein einer Regel allein beweist weder deren Reihenfolge noch ihre Wirkung auf vorhandene States.

## 5. NAT und Routerproben

Unter **Firewall → NAT → Source NAT (Outbound)** die bestehenden Übersetzungen prüfen. Nur falls erforderlich Hybrid oder Manual mit passender Priorität einrichten. Quelle `MULLVAD_CLIENTS`, Ziel any, Ausgang `MV_WG`, Übersetzung auf die Interfaceadresse. IPv6 analog, wenn die Clientpräfixe nicht durch das VPN geroutet werden. Frühere No-NAT-Regeln oder breitere Treffer können die Regel verdrängen. Keine doppelten Einträge. Fehlendes WAN-NAT ist kein Kill Switch.

Routerproben benötigen zusätzlich eine unabhängige Absicherung. Bei automatischer Einrichtung
die erzeugten Regeln prüfen. Bei manueller Einrichtung die einzelne Tunneladresse vor jeder
passenden WAN-Übersetzung mit No NAT ausnehmen und je Uplink ein Floating Block Quick OUT
dieser Quelle zu any vor breiten Freigaben setzen. Bei bereits aktiviertem Skip rules erlaubt
der Prüfer unmittelbar davor einen Pass Quick OUT derselben Quelle über das gewählte WG-Gateway.
Andernfalls müssen die Kernelrouten zu allen geprüften Zielen tatsächlich über WG gehen.
Keine Routen setzen, die andere Clients umleiten. Details stehen in [Health.md](Health.md).

## 6. Prüfung und Freigabe

In **Routing und Kill Switch → A** die Prüfung starten. Sie liest das native Inventar, Regel- und NAT-Bestände aus MVC und Legacy, Filterstatus, die geladenen PF-Regeln samt Reihenfolge und verfügbaren Paketzählern, Source NAT und die aufgelösten Alias-Tabellen. Angezeigte IDs verwenden die aktive PF-Nummer und, sofern vorhanden, eine UUID oder einen hexadezimalen Regelbezeichner. Die Prüfung erwartet die expliziten Regeln aus der Tabelle. Sie interpretiert keine beliebigen PF-Programme. Beispiele für Grenzen sind verschachtelte Anker, dynamische Tabellen, verschachtelte Gruppen, andere NAT-Ausdrücke, Zustandsverfolgung und externe Router.

- **Fehler** beheben. Eine Bestätigung kann den Fehler nicht überstimmen.
- **Nicht prüfbar** erfordert eigene Prüfung. Alias- und PF-Grenzen, DNS, IPv6-Privacy, Routing und bestehende States manuell prüfen. Bei unklarem Probenpfad bleibt die Automatik gesperrt.
- **Plausibel** bezieht sich ausschließlich auf das jeweilige statische Merkmal.

Ab 0.6.17 prüft der Rotator bei Verweisen auf `acme-client/*` die Filterregeln, Übersetzungen und Unteranker im übergeordneten Anker und unter dem Platzhalter erneut. Nur wenn alle Abfragen einen leeren Bestand bestätigen, gelten diese Verweise als unbedenklich. Während einer ACME-Challenge können aktive Regeln die Prüfung blockieren. In diesem Fall nach der Challenge erneut prüfen. Auch Lesefehler blockieren die Freigabe.

### Einzelbefunde bei Gateway-Ausfall

Ab 0.6.5 zeigt der Assistent die ausgehende WAN-Regel je direktem Uplink und betroffener IP-Familie mit PF-ID. „Geladen“ bezieht sich auf die passende Blockregel. Quelle, Markierung, konkurrierende Tags, NAT und vorherige Freigaben separat anhand der Befunde in A prüfen. Bei **Nur IPv4** ergibt sich daraus keine Aussage für IPv6.

Ab 0.6.7 muss jeder benötigte Uplink einem eindeutigen, vorhandenen Gerät zugeordnet sein. In der aktiven Ausgabe von `pfctl -v -s Interfaces` muss jedes dieser Geräte genau einmal ohne `skip` erscheinen. Für den gespeicherten Kill Switch zählt außerdem der LAN-Eingang. Die temporäre Clientsperre bei einer unterbrochenen Neuzuordnung und die komplette Konfigurationsprüfung beziehen auch das WireGuard-Interface ein. Ein `skip` an einem unbeteiligten Interface wie `lo0` beeinträchtigt den Nachweis nicht.

Bei IPsec-VTIs können beide geprüften CE-Stände in [26.7.11](https://github.com/opnsense/core/blob/92892df20aa292957c5609b75c0d7c2bfd29ada6/src/etc/inc/filter.inc#L373-L379) und [stable/26.7](https://github.com/opnsense/core/blob/532c909592b6baa3dc690ca6c2f8fcdbdf91862b/src/etc/inc/filter.inc#L373-L379) mit `skip_fw` die Filterung auf `ipsec<reqid>` überspringen. Das ist unabhängig von **Skip rules** bei Gateway-Ausfall. Der Rotator lehnt bei einem solchen Uplink bereits eine konfigurierte Ausnahme ab und prüft sowohl `ipsecN` als auch die separate IPsec-Filterebene `enc0`. Auch eine vollständige Anzeige beweist noch keine Paketwirkung. Vor einer Nutzung den konkreten VTI einschließlich Reload und Ausfall mit unabhängiger Sperre und Mitschnitten im [Labor](Lab.md) untersuchen.

Geschützte Aliase dürfen keine eigene Adresse der Firewall enthalten. Die Prüfung umfasst auch virtuelle Adressen, weitere Tunnel und lokale Probeadressen. Bei einer eigenen Adresse `192.0.2.1/24` gehört nur `192.0.2.1` der Firewall. Ein Clientnetz `192.0.2.0/30` enthält diese Adresse und kollidiert. Für die temporäre Sperre sind ausschließlich fest gebundene einzelne Clients zulässig.

Die temporäre Sperre bleibt bei fehlendem Nachweis `unconfirmed`. Der Rotator prüft die Adresszuordnung beim Reload und vor jedem einzelnen Eingriff in die PF-States. Er beendet nur eindeutig dem jeweiligen Client zugeordnete Verbindungen per State-ID und Creator-ID. Unvollständige Antworten oder widersprüchliche Zuordnungen stoppen die Bereinigung. Bei einer Unterbrechung die betroffenen Geräte unabhängig isolieren und die [Wiederherstellung](Operations.md) beachten.

Die WAN-Sperre der Routerprobe und die geladene WG-Routingregel erscheinen separat. Entfernt **Skip rules** bei Gateway-Ausfall die Freigabe am LAN und die Freigabe der Probe, können alle Blöcke weiter geladen sein. Beim verwalteten Schutz bleibt ein Eingriff mit **Prüfpfad fehlt** gesperrt. Gateway und Zuordnung kontrollieren, nach Wiederkehr die Regeln in A neu lesen und **Watchdog → Nur prüfen** ausführen. Die letzte aktive Probe nennt ihren Messzeitpunkt. Ein früherer Erfolg bestätigt keinen später geänderten PF-Stand. Bei nativen statischen Routen kann die Route erst beim aktiven Test belegt werden. Eine fehlende Routing-Freigabe und eine fehlgeschlagene Messung des Clientverkehrs getrennt behandeln.

Unter **Firewall → Diagnostics → States** nach Quelle, Ziel und Port der Laborverbindung suchen. Bei Bedarf ausschließlich betroffene Verbindungen kontrolliert beenden. Kein globaler State-Flush. Für jedes neue Szenario mit frischen Verbindungen prüfen.

Vor Aktivierung die [Laborprüfungen B und C](Lab.md) vornehmen. Im lokalen Protokoll IPv4 und bei IPv6-Sperre oder IPv6-Tunnel auch IPv6 jeweils separat manuell bestätigen. Eine manuelle Bestätigung ist kein bestandener Praxistest. Für den gewählten Entwurf danach Vorschau prüfen und erst bei ausreichendem Nachweis explizit aktivieren. Vor jedem kontrollierten Eingriff werden die Regeln neu gelesen. Bei Änderungen an den für den Schutz relevanten Aliasen, Uplinks, Zuweisungen oder Regeln sind die Nachweise erneut zu erbringen. Das Protokoll enthält höchstens 200 manuelle Befunde innerhalb der Aufbewahrungsfrist.

### Offene Clienttests ab 0.6.6

Ein gemeldetes Leck oder ein fehlgeschlagener Clienttest sperrt Änderungen auf dem betroffenen Pfad. Das gilt weiter nach einem Neustart, bei abgelaufenem Verlauf und nach dem Löschen des Protokolls. **Verlauf löschen** entfernt positive Freigaben, Testprotokoll und Auswahlverlauf. Der Dienst behält offene Sperrgründe getrennt in den privaten Profildaten. Diese Sperre betrifft Eingriffe des Rotators. Ob PF den Clientverkehr tatsächlich blockiert, muss separat geprüft werden.

1. Betroffene Clients unabhängig vom VPN absichern. Fehler unter **Routing und Kill Switch → A** prüfen und beheben. Die Zuordnung von A, B und C zu den Geräten beibehalten.
2. Angezeigtes Szenario mit demselben Gerät und derselben IP-Familie auf dem betroffenen Weg im [isolierten Labor](Lab.md) wiederholen. Nur den wirklichen Befund speichern. **Nicht geprüft** und eine allgemeine Admin-Bestätigung lösen den Befund nicht auf. Bei gleicher Uhrzeit zählt die Erfassungsreihenfolge.
3. Bei erneuter Prüfung auf einem anderen Weg, etwa nach geänderter NAT, bleibt der ursprüngliche Weg gesperrt. Die Rückkehr dorthin erfordert den passenden Test. Für den abweichenden Weg merkt sich der Dienst pro offenem Befund nur die zuletzt geprüfte Alternative. Nach Widerruf müssen die Prüfungen wiederholt werden. Anschließend die erforderliche manuelle Konfigurationsprüfung je Familie vornehmen und die Freigabe in der Übersicht kontrollieren.

Beim Upgrade übernimmt der Dienst vorhandene Befunde vor dem ersten Kürzen des Protokolls. Eine Statusabfrage berechnet die Sperren nur. Der Dienst speichert sie beim nächsten Schreibvorgang unter der Profilsperre oder beim regulären Tick, auch bei pausierten Profilen. Frühere Versionen kennen diesen Schutz nicht. Schon vor dem Update verlorene Befunde lassen sich nicht rekonstruieren. Bei Unsicherheit Profile pausieren, Geräte unabhängig sperren und den vollständigen Client- und Ausfalltest vor Wiederaufnahme wiederholen.

Ab 0.6.7 zählt für einen offenen Befund der wirksame Pfad auch nach einer reinen Änderung der Regelbeschreibung. Die Konfliktprüfung vor einem Schreibzugriff erfasst weiterhin die vollständige Konfiguration. Der Vergleich für den Retest erhält unter anderem Reihenfolge, Regelwirkung, Tags, NAT, Aliasinhalte und Kennzeichnungen eigener Regeln. Nach einem Wechsel der WAN-Lease kann die ursprüngliche Zuordnung älterer Befunde unklar sein. Das gilt insbesondere für bereits verdichtete Sperren aus 0.6.6 ohne Rohdaten. Der angezeigte Retest ist dann für den aktuellen Weg erforderlich. Der alte Befund bleibt für eine mögliche Rückkehr erhalten.

Pro Profil enthält `client_checks` ab 0.6.7 in Version 2 höchstens 128 offene Kombinationen aus Szenario, Gerät, Familie und Pfadbindung. Die Bindung wird intern als Prüfsumme gespeichert. Bei beschädigter Zuordnung oder Überlauf bleibt das Profil gesperrt. Nach einem Schreibfehler den Eintrag als ungesichert behandeln, die Clients isoliert lassen und den Speicher prüfen. Bei beschädigten Daten eine bekannte intakte Sicherung im Labor mit dem aktuellen Stand abgleichen und alle offenen Vorfälle erneut prüfen. Keine Zustandsdateien löschen und kein Downgrade zum Freigeben durchführen.

### Wann die Bestätigung weiter gilt

Ab 0.6.4 kann ein aktives Profil mit geprüftem Kill Switch die Freigabe für die manuelle Rotation, eine bestimmte Serverwahl und den Watchdog weiterverwenden. Vor einer Änderung vergleicht der Dienst den bestätigten Schutz mit der laufenden Firewall. Dazu gehören die geschützten Quellen, LAN, Tunnelzuordnung, Gateways, direkte Uplinks, die Reihenfolge der wirksamen Regeln, die Paketmarkierung, NAT und der abgesicherte Prüfpfad der Firewall. Der gespeicherte Kill Switch muss auf jedem ausgewählten Uplink geladen sein. Die Prüfung gilt für den Basisschutz mit eigenen Routing-Regeln und für den vollständigen Schutz einer festen IPv4-Adresse.

Reine Änderungen an Zählern oder der Beschriftung der geladenen Regeln erfordern bei sonst gleichem Schutz keine neue Freigabe. Auch eine neue DHCP-Adresse am selben Uplink kann die Freigabe erhalten, wenn Konfiguration, Zuordnung und wirksame Regeln unverändert bleiben und die Adresse keinen Konflikt verursacht. Die Meldung **Schutz unverändert** beschreibt die geprüfte Konfiguration. Die tatsächliche Verbindung, der aktuelle Exit und der Ausfalltest vom Client haben eigene Nachweise.

Der Rotator speichert die Freigabe für den geprüften Schutz als separaten Fingerabdruck. Dadurch kann sie auch nach der regulären Bereinigung des Protokolls gültig bleiben. Beim ausdrücklichen Löschen des Verlaufs, der Rückgabe des Profils oder dem Entfernen bzw. Ersetzen des Kill Switch entfällt diese Freigabe. Die erste Aktivierung eines Entwurfs erfordert weiterhin eine manuelle Prüfung.

### Warum eine erneute Prüfung nötig sein kann

Ab 0.6.3 zeigt die Konfigurationsprüfung für jede erforderliche IP-Familie, ob der Nachweis fehlt, gescheitert oder veraltet ist. Der Rotator vergleicht die Zuordnung des Profils, betroffene Interfaces und Adressen, Gateways, Alias-Inhalte, Firewall-Konfiguration sowie die Reihenfolge der relevanten PF- und NAT-Regeln. Eine bloße neue Regelnummer oder eine fremde Interface-Adresse ohne Bezug zu den geschützten Quellen oder Wegen macht nach der Umstellung keinen neuen Befund nötig. Globale Regeln und nicht eindeutig abgrenzbare Einflüsse bleiben Bestandteil der Prüfung. Die laufende Schutzprüfung liest weiterhin den gesamten aktiven Regelsatz.

Beim Update von 0.6.2 oder 0.6.3 gelten exakt übereinstimmende Nachweise weiter. Weicht der frühere Regelstand ab, muss der Rotator die gespeicherte Richtlinie eindeutig zuordnen und den aktuellen Schutz einschließlich Routing und NAT vollständig prüfen können. Fehlen die Vergleichsdaten oder ist der Schutz unklar, die Ursache klären und die betroffene IP-Familie einmal neu prüfen. Die zehn Minuten begrenzen nur das Beobachtungsfenster für die Eingabe.

Ein fehlgeschlagener Test oder ein festgestelltes Leck kann auch nach einem Neuladen der Regeln sperren. Die Ursache beheben, das betroffene Szenario wiederholen und erst dann den tatsächlichen Befund speichern. Keine Bestätigung auf Verdacht eintragen.

Für [Reparatur mit Serverwechsel](GUI.md#ausgefallenen-tunnel-reparieren) muss der gespeicherte Kill Switch tatsächlich geladen sein. Ein administrativ deaktivierter Tunnel oder fehlender Schutz blockiert den Eingriff. Keine Sperre zum Erzwingen einer Reparatur aufheben.

## Geprüfte Primärquellen

- OPNsense [WireGuard selective routing](https://docs.opnsense.org/manual/how-tos/wireguard-selective-routing.html), insbesondere Gateway, lokale Dienste, DNS, IPv6 und Kill Switch.
- OPNsense [Firewall rules](https://docs.opnsense.org/manual/firewall.html), [Gateway Monitoring / Skip rules](https://docs.opnsense.org/manual/firewall_settings.html#skip-rules) und [Source NAT](https://docs.opnsense.org/manual/nat.html).
- Core 26.7 [FilterRule](https://github.com/opnsense/core/blob/532c909592b6baa3dc690ca6c2f8fcdbdf91862b/src/opnsense/mvc/app/library/OPNsense/Firewall/FilterRule.php), [Gateway-Auflösung](https://github.com/opnsense/core/blob/532c909592b6baa3dc690ca6c2f8fcdbdf91862b/src/opnsense/mvc/app/library/OPNsense/Firewall/Plugin.php) und [SNatRule](https://github.com/opnsense/core/blob/532c909592b6baa3dc690ca6c2f8fcdbdf91862b/src/opnsense/mvc/app/library/OPNsense/Firewall/SNatRule.php).
- OPNsense [pfctl-Ausgabe und Parser](https://github.com/opnsense/src/tree/stable/26.7/sbin/pfctl) mit `pfctl.c`, `pfctl_parser.c` und `pf_print_state.c`. Die Tests verwenden synthetisches Material nach diesem Ausgabeformat.

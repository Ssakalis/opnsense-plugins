# VPN → Mullvad Rotator

Für die erste Einrichtung führt der [Schnellstart für ein Gerät](Schnellstart.md) vom Tunnelimport bis zur getesteten Europa-Rotation mit Multihop.

Diese Anleitung verwendet die Feldnamen der Plugin-Oberfläche. Menü und Seite sind unter
`/ui/mullvadrotator/index` erreichbar. Für die Rotation wird eine funktionierende
Mullvad-Konfiguration in einem isolierten Testnetz benötigt. Die Auswahl von Tunnel, Clients
und Uplinks **richtet keine Routen und keine Firewall-Regeln ein**.

## Bedienung am Handy

Bei einem aktiven Profil ohne offenen Entwurf steht **Jetzt rotieren** im Reiter **Rotation** vor dem Zeitplan. Bei **Schutz unverändert** gilt die bisherige Prüfung weiter. Einfach **Jetzt rotieren** wählen und den Hinweis zum IP-Wechsel beachten. Eine Vorschau oder erneute Aktivierung ist dafür nicht erforderlich. Wenn ein Wechsel gesperrt ist, zeigt der Rotator den Grund bei der Schaltfläche.

Auf kleinen Displays stehen die Bezeichnungen in der **Übersicht** und im Formular **Profile** über den Werten. Bei **Für weitere Spalten seitlich scrollen** innerhalb der Tabelle nach links wischen. Mit der Tastatur die Tabelle per Tabulatortaste fokussieren und die Pfeiltasten verwenden. Die Auswahl der Länder bleibt beim Blättern erhalten.

Beispiele mit Testdaten bei 320 Pixeln Breite zeigen die [Übersicht](https://github.com/Ssakalis/opnsense-plugins/blob/main/security/mullvad-rotator/docs/mobile/overview.png), die [Rotation](https://github.com/Ssakalis/opnsense-plugins/blob/main/security/mullvad-rotator/docs/mobile/actions.png) und die [Watchdog-Tabelle](https://github.com/Ssakalis/opnsense-plugins/blob/main/security/mullvad-rotator/docs/mobile/watchdog.png).

## Profil auswählen und sicher wechseln

Ab 0.6.5 bleiben das zuletzt geladene Formular und der dazugehörige Profilname beim Wechsel
zusammen sichtbar. Bis der Rotator Profil, Serverliste und Verlauf für dieselbe Profilrevision
geladen hat, sind die Aktionen gesperrt. Bei einem Ladefehler **Erneut laden** wählen, um
dasselbe Ziel noch einmal abzurufen. **Neu laden** lädt die bisher angezeigte Auswahl.
Ein gelöschtes Profil wird nicht automatisch durch ein anderes ersetzt. Bei ungespeicherten
Eingaben das Verwerfen erst bestätigen, wenn die Änderungen entfallen dürfen.

Ab 0.6.6 gilt eine gemeinsame Rückfrage für **Tunnel anlegen** und Profilentwurf.
Bei **Abbrechen** bleiben Profil und Eingaben im aktuellen Formular erhalten.
Bei bestätigtem Verwerfen schließt der Assistent, verwirft Schlüssel und ignoriert
verspätete Dateiimporte. Das gilt auch bei einem anschließenden Ladefehler.
Erneutes Öffnen beginnt mit leeren Schlüsselfeldern. Vor dem Schließen des
Assistenten die Originaldatei sicher aufbewahren. Sein Inhalt gehört zu keinem Profilentwurf.

Vor einem Wechsel den Profilnamen und die WireGuard-Instanz im Dialog prüfen.
Nach einem Profil- oder Reiterwechsel, einer Änderung des Ziels oder einem erneuten Laden
gilt ein alter Dialog nicht mehr. Bei einer zwischenzeitlich geänderten Revision den neuen
Stand prüfen und die gewünschte Aktion erneut auswählen.

## Vor dem ersten Entwurf

* Unabhängigen Administrationszugang und eine verschlüsselte Sicherung bereithalten.
* Für die Weboberfläche das Recht **Status and diagnostics** vergeben. **Configuration and activation**
  erlaubt Entwürfe, Aktivierung und Verwaltung der Nachweise. **Operate** erlaubt aktive Messungen,
  Katalogabruf, Prüfung und manuellen Wechsel. Ab 0.6.6 berücksichtigt die Anzeige für jede
  Aktion die nativen Rechte und den allgemeinen Schreibschutz. Für Änderungen an Firewall,
  WireGuard, Gateway oder Firmware gelten zusätzlich die jeweiligen nativen Rechte.
  Die Freigabe am aktiven Tunnel wird getrennt von der Entwurfsprüfung berechnet. Ein
  positiver Entwurf gibt keine Änderung am aktiven Tunnel frei. Vor dem Absenden prüft
  die Oberfläche Profil und Freigabe nochmals. Die endgültige Prüfung erfolgt im Auftrag.
* Einen funktionierenden Peer mit IP als Endpoint verwenden. Bei einer Einzelverbindung
  muss der Port 51820 zum verifizierten Relay gehören. Bei Multihop gehört die IP zum Entry,
  der Port und öffentliche Schlüssel zum Exit. Nie einen unbekannten Peer versuchsweise aktivieren.
* In WireGuard **Disable Routes** für die verwaltete Instanz prüfen. Die WG-Schnittstelle
  zuweisen und ein eigenes Gateway pro genutzter Tunnelfamilie vorbereiten. Systemweite Gateways beibehalten.
* Unter **Firewall → Aliases** die tatsächlichen Quellen und lokalen Ziele als getrennte Aliase anlegen.
  Die Zuordnung von IPv6-Adressen separat absichern. Bei dynamischen Privacy-Adressen ein
  dediziertes geschütztes VLAN in Betracht ziehen.

## Schnelleinrichtung

**Neuer Tunnel** – Über HTTPS in der Werkzeugleiste **Tunnel anlegen** wählen.
Eine einfache Mullvad-Konfiguration mit einem Peer auswählen oder die Werte von Hand eintragen.
Der private Schlüssel gehört zum eigenen Gerät. Vom Mullvad-Server wird nur der öffentliche Schlüssel benötigt.
Unterstützt werden ein numerischer IPv4-Endpoint mit Port, eine IPv4-Tunneladresse mit /32
und optional eine IPv6-Adresse mit /128. Für den Peer sind die Standardrouten vorgesehen.
Keine Konfiguration mit zusätzlichem PSK oder eigenen Skripten verwenden.

Das Feld **Keepalive (Sekunden, optional)** übernimmt `PersistentKeepalive` aus der Datei.
Ein Wert von 1 bis 65535 legt das Intervall in Sekunden fest. Leer lassen, um Keepalive zu deaktivieren.

Der Browser leitet den öffentlichen Instanzschlüssel lokal aus dem privaten Schlüssel ab.
Dazu benötigt er HTTPS und Web Crypto mit X25519. Scheitert die Ableitung, bricht der
Assistent vor dem ersten POST ab.

**Deaktiviert anlegen** speichert nach Bestätigung zunächst den Peer und dann die Instanz
mit **Disable Routes** direkt in OPNsense. Dazu ist das native WireGuard-Konfigurationsrecht
erforderlich. Der private Schlüssel geht über HTTPS an die native Instanzverwaltung und steht
danach in der OPNsense-Konfiguration und ihren Sicherungen. Im Rotator-Profil stehen nur die
Zuordnungen. Die neue Instanz und den Peer unter **VPN → WireGuard** prüfen und dort gezielt
aktivieren und anwenden. Das Interface zuweisen, aktivieren und anwenden.
Dann unter **VPN → WireGuard** erneut **Anwenden** anklicken. Im Rotator **Neu laden**
wählen und den erkannten Tunnel übernehmen. Bei fehlendem System-Gateway
unter **Profile** das [IPv4-Gateway anlegen](Gateway.md), unter **System → Gateways**
prüfen und anwenden. Anschließend den Tunnel prüfen.
Nach einem Abbruch zuerst in WireGuard nach den neu angelegten Einträgen sehen. Die beiden
Speichervorgänge sind getrennt. Das Verwerfen eines Entwurfs löscht keine WireGuard-Objekte.

**Älterer Import ohne öffentlichen Instanzschlüssel** – Die Instanz unter **VPN → WireGuard**
bearbeiten. Nur den überprüften öffentlichen Schlüssel zum vorhandenen privaten Schlüssel
der Instanz eintragen. Der öffentliche Schlüssel des Peers gehört zum Mullvad-Server.
Kein neues Schlüsselpaar erzeugen. Speichern und anwenden.

**Bestehender Tunnel** – Wer nur eine lokale Datei mit einem vorhandenen Peer vergleichen
möchte, verwendet den [lokalen Abgleich](Mullvad.md). Dafür genügt eine bereinigte Datei
ohne private Schlüssel.

Bei **Profile → Neues Profil** zuerst den Katalog laden, falls er fehlt.
Mit **Übernehmen** lässt sich ein eindeutig erkannter, freier Mullvad-Tunnel auswählen.
Der Vorschlag übernimmt Modus, Transport, Instanz, Peer, Interface, die aktuellen Länder
und ein eindeutig zugeordnetes IPv4-Gateway in die Eingabefelder. Uplinks und Quellen
selbst auswählen. Der Vorschlag verschwindet nach der ersten manuellen Eingabe.
Den Zeitplan lässt die Oberfläche für neue Profile aus. Vorhandene Zeitpläne bleiben erhalten.

Für einen einzelnen Client einen Host-Alias mit genau seiner festen IPv4-Adresse anlegen.
Nach dem Speichern lässt sich die [WAN-Sperre](Routing.md) separat über **Routing und Kill Switch →
Kill Switch prüfen** vorbereiten. Vor **Kill Switch einschalten** prüfen, ob die Vorschau
nur den Basisschutz oder auch LAN-Regeln und die Routerprobe umfasst. Bei vorhandenem
Basisschutz **Vollständigen Schutz prüfen** wählen und die Änderungen bei passender
Zuordnung mit **Schutz vervollständigen** bestätigen. Das funktioniert auch bei Pause.
Beim Ausschalten bleiben die geänderte LAN-Freigabe und die folgende LAN-Sperre bestehen.

## Clients ohne IPv6

Unter **Profile → IPv6-Richtlinie** die Option **Nur IPv4 · kein IPv6-Schutz** ausdrücklich
wählen, wenn der Client ausschließlich IPv4 nutzt. Zuerst am Gerät prüfen, ob es einen
externen IPv6-Zugang hat. Die Auswahl leert die Felder für IPv6-Quellalias und IPv6-Gateway.
Der Quellalias darf nur IPv4-Adressen enthalten. Der äußere Transport bleibt unabhängig davon.

**IPv6-Verkehr kann das VPN umgehen.** Sobald das Gerät IPv6 nutzen kann, die Voreinstellung
**Externes IPv6 sperren** oder **IPv6 tunneln** wählen und die [nativen Regeln](Routing.md)
einrichten und testen. Jede Änderung der IPv6-Richtlinie erfordert eine neue Prüfung.

## Beispiel für die Eingabefelder

Unter **Profile → Neues Profil** die Einstellungen auswählen. Die Beispielnamen sind frei wählbar.
Die Auswahllisten zeigen aktuelle native Objekte. Mehrere Einträge per Strg bzw. Cmd und Klick,
zusammenhängende Bereiche mit Umschalt auswählen. Die Eingaben bleiben beim Wechsel der Reiter erhalten.

| Feld | Beispiel | Worauf achten |
| --- | --- | --- |
| Profilname | Privat | Lokale Bezeichnung |
| Multihop | aus | Standard für neue Profile. Ausgeschaltet wird ein Server mit UDP 51820 gewählt. Eingeschaltet verwendet das Profil getrennte Entry- und Exit-Server. |
| Quantenresistenz | aus | [Experimenteller Schlüsselaustausch](#quantenresistenz-im-labor) für einen oder beide Server. Erfordert den vollständigen IPv4-Kill Switch für ein Gerät. |
| WireGuard-Instanz | Mullvad Privat · wg7 · Instanz 7 | Die UUID steht unter **Technische Details**. |
| Peer | Mullvad Router | Nur zugeordnete Peers. Beim Instanzwechsel neu wählen. |
| Zugewiesenes Interface | MVWG · opt7 (wg7) | Keine andere WireGuard-Instanz wählen. |
| Äußerer Transport | IPv4 | Unabhängig von der internen IPv6-Richtlinie. |
| Uplink zum Server | WAN | Die Route zum einzelnen Server bzw. Entry muss über diesen Uplink führen. |
| Alle direkten Internet-Uplinks | WAN und WAN2 | Auch mögliche Failover-Wege berücksichtigen. |
| Quell-LANs und VLANs | LAN | Nur dort betretene Client-Netze. |
| Quellalias | MULLVAD_CLIENTS | A und B, ohne Kontrollgerät C und Admin-Gerät. |
| Lokale Zielausnahmen | LOCAL_DEST | Tatsächliche lokale Präfixe beider Familien. Vorhandene Segmentierung erhalten. |
| IPv4-Gateway | MVWG_GW | Direkt am zugewiesenen WG-Interface. |
| IPv6-Richtlinie | Externes IPv6 sperren | Sperre zusätzlich in der nativen Firewall einrichten. |
| IPv6-Quellalias | MULLVAD_CLIENTS6 | Erforderlich, wenn der Quellalias nicht sämtliche IPv6-Adressen abdeckt. |
| IPv6-Gateway | leer bei Sperre | Für Tunneln ein dediziertes WG-Gateway auswählen. |

**Entwurf speichern** sichert alle Reiter gemeinsam. Ein neues Profil bleibt inaktiv.
Bei geänderten Serverfiltern eines aktiven Profils bieten **Server und Länder** und **Rotation** die Aktion **Speichern und prüfen** an.
Für bereits gespeicherte Filter oben **Entwurf prüfen** wählen. Bis zur erfolgreichen Übernahme gelten die bisherigen Filter und der bisherige Modus.
Nach parallelen Änderungen zuerst **Neu laden** und den aktuellen Stand prüfen.
Gespeicherte Profile aus Version 0.1.0 ohne Schalterwert behalten Multihop.

## Zeitplan ohne Serverwechsel ändern

Bei der ersten Übernahme eines unveränderten Peers gilt der nächste zukünftige Termin. Übernimmst du den Tunnel um 20 Uhr mit täglicher Rotation um 04 Uhr, steht unter **Übersicht → Nächste Rotation** der folgende Morgen. Bei einer Umstellung auf 21 Uhr kann die Rotation noch am selben Abend stattfinden, sofern für den Tag noch kein Wechsel gebucht wurde.

**Übersicht → Nächste Prüfung** folgt dem letzten Watchdog-Zyklus. Nach einer Prüfung um 20 Uhr und einer Änderung von 60 auf 1 Minute ist der nächste Termin 20:01 Uhr. Die Uhrzeiten gelten in der Zeitzone der Firewall.

Ab 0.6.2 lässt sich der Zeitplan eines bereits aktivierten Profils direkt ändern.

1. Unter **Rotation** den Haken bei **Rotationen planen** entfernen oder die Wochentage und Uhrzeit anpassen.
2. **Einstellungen speichern** wählen. Die Änderung gilt sofort. Der Rotator lässt die Verbindung und eine bestehende Pause unverändert.
3. Unter **Übersicht → Nächste Rotation** steht bei ausgeschaltetem Zeitplan **Deaktiviert** oder bei pausiertem Profil **Pausiert**. Ist die neu eingestellte Uhrzeit heute schon vorbei, wartet der Rotator bis zum nächsten geplanten Tag.

Auf demselben Weg lassen sich die bevorzugte Latenz, der Katalogabruf oder die Watchdog-Einstellungen ändern. Katalogabruf und Watchdog arbeiten unabhängig vom Rotationsplan. Ein eingeschalteter Watchdog kann bei einem Ausfall weiterhin den Server wechseln.

**Fehlt die Schaltfläche?** Alle Reiter und den gespeicherten Entwurf prüfen. Änderungen an Länderfiltern, Routing, Multihop oder Quantenresistenz erfordern weiterhin eine gesonderte Prüfung und Bestätigung. Solange die aktuelle Verbindung bestehen bleiben soll, **Übernehmen und wechseln** nicht bestätigen.

Bei **Wartet auf Katalog** unter **Übersicht** den letzten erfolgreichen Katalogabruf, den
nächsten Versuch und die letzte erfolgreiche Rotation getrennt prüfen. Ein ausstehender
Abruf sperrt den Tageswechsel, solange kein verwendbarer Katalog vorliegt.
Der Rotator berücksichtigt nur Termine des aktuellen lokalen Tages.

## Von der Serverliste zum ersten Wechsel

1. **Server und Länder → Von Mullvad abrufen** aktualisiert den gemeinsamen Katalog.
   Bei der Ersteinrichtung ohne Katalog erscheint keine fiktive Serverliste.
   Bei Single-Hop die Filter für **Server** wählen. Bei Multihop lassen sich **Europa**, **EU** oder
   **Weltweit** für **Entry und Exit** gemeinsam wählen. Die Bestätigung zeigt Auswahl und Länderanzahl.
   Für getrennte Listen **Länder einzeln auswählen oder ausschließen** aufklappen.
   Bei unterschiedlichen Listen, **Alle außer** oder Ländersperren öffnet sich dieser Bereich automatisch.
   Die gemeinsame Auswahl entfällt dann. **Nur ausgewählte** mit leerer Liste erlaubt kein Land.
   Unter **Erweiterte Serverfilter** lassen sich lange Listen durchsuchen.
   Versteckte Auswahlen bleiben erhalten. **Auswahl leeren** löscht die Auswahl der ganzen Liste.
   **Alle außer** mit leerer Liste sperrt kein Land. Profilweite Ausschlüsse heißen **Profilweit sperren** bzw. **Beide sperren**.
   Eine Vorauswahl ersetzt die Länderliste und behält die Länderregel bei.
2. **Rotation** zeigt die Zeitzone aus OPNsense. Beispielsweise um 03:45 den Katalog aktualisieren
   und um 04:00 die Rotation freigeben. Alle gewünschten Wochentage wählen. Die Latenz ist eine
   Präferenz. Ländertrennung, Betreibertrennung und Rollentausch sind nur bei Multihop relevant.
   Für zwei deutsche Relays die Ländertrennung deaktivieren, falls das gewünscht ist.
   **Watchdog** separat aktivieren und mindestens zwei Prüfziele wählen. Erneut speichern.
3. **Routing und Kill Switch** liefert aus dem gespeicherten Entwurf das Regelwerk mit konkretem
   Tag, Interfaces und Gateways. Erzeugte Regeln prüfen, fehlende Schutzregeln einschließlich
   Routerproben nativ einrichten.
   Unter **A** das Beobachtungsfenster starten, Befunde klären und offene Punkte wirklich prüfen.
   Unter **Lokale manuelle Nachweise** das Szenario **Manuelle Konfigurationsprüfung** für IPv4
   dokumentieren. Bei IPv6-Sperre oder IPv6-Tunnel zusätzlich IPv6 separat prüfen und dokumentieren.
   Pfadnachweise und Ausfalltests bleiben in allen Modi erforderlich. In einem getrennten Labor
   die Schritte **B** und **C** mit frischen Verbindungen prüfen. Dabei kann die WAN-IP sichtbar werden.
4. **Rotation → Vorschau** verändert keinen Peer. Für aktive ICMP-Proben separat
   **Server aktiv über WAN messen** bzw. **Entries aktiv über WAN messen** bestätigen
   und die Vorschau wiederholen.
   Ab 0.6.9 prüft die Oberfläche die Tabelle **Aktive WAN-Messungen** auch dann,
   wenn **Regeln lesen** oder **Paket erneut prüfen** den Profilstand aktualisiert.
   Werte bleiben nur für dieselbe Profilrevision, Katalogversion und IP-Familie
   erhalten. Der Katalog darf höchstens 72 Stunden alt sein. Beim Neuladen müssen
   auch die Eignung des Servers und die Entry-Adresse weiter übereinstimmen.
   Nicht mehr belegbare Werte entfallen. Keine dieser Prüfungen sendet neue Proben
   oder löscht den Verlauf. Für neue Werte die Messung erneut bestätigen.
   Score, Messalter, geschätzte und gemessene Anteile unterscheiden. Die Spalte **Tunnel**
   zeigt Werte aus dem Tunnel. Die Rangfolge kann sich durch neue Proben und Zufall ändern.
   Bedingungen und Gewichtung stehen in [Selection.md](Selection.md).
5. Bei aktivem Profil die Differenzen unter **Entwurf mit aktiven Einstellungen vergleichen** lesen.
   Wenn alle Voraussetzungen erfüllt sind, **Regeln mit sofortigem Wechsel anwenden** ausdrücklich
   bestätigen. Die öffentliche IP kann sich ändern und aktive Verbindungen können abbrechen.
   Den Auftrag anhand von ID und Fortschritt verfolgen. Nach einem Timeout erst Verlauf,
   Laufzeit und Peer prüfen. Den Wechsel nicht blind erneut auslösen.
6. In **Übersicht** Zeitpunkt des Schnappschusses beachten. Konfigurierten Server bzw. Entry und Exit,
   geladenen Endpoint und Zeitpunkt der letzten externen Bestätigung getrennt prüfen.
   Bei Single-Hop soll der Dienst denselben Server bestätigen.
   **Neu laden** aktualisiert den Stand. **Watchdog → Nur prüfen** erzeugt Testverkehr ohne
   Reparatur. Die Client-Prüfungen nach dem ersten Wechsel wiederholen.

## Ausgefallenen Tunnel reparieren

**Profil aktiv** zeigt die Freigabe zur Verwaltung an. Der Tunnel kann trotzdem ausgefallen sein. **Tunnel verbunden** setzt eine aktuelle, passende Prüfung und einen frischen Handshake voraus. Bei **Tunnel nicht bestätigt** unter **Watchdog → Nur prüfen · ohne Reparatur** eine neue Prüfung starten. Die Anzeige benötigt nach spätestens drei Minuten neue Messwerte. Bei funktionierendem Tunnel wechseln die üblichen Schaltflächen den Server regulär. Bei einem Ausfall prüfen sie zusätzlich, ob eine geschützte Reparatur möglich ist.

1. Unabhängigen Verwaltungszugang sicherstellen. Unter **Routing und Kill Switch** die gespeicherte Sperre und die tatsächlich geladenen Regeln für alle direkten Uplinks prüfen. Den Kill Switch eingeschaltet lassen. Bei einer Abweichung zuerst die Ursache klären.
2. Wenn die Oberfläche **Schutz unverändert** meldet, gilt die bisherige Prüfung weiter. In diesem Fall direkt mit Schritt 3 fortfahren. Bei **Wechsel gesperrt** unter **Rotation → Aktive Regeln** den Grund lesen. Bei einem Regelkonflikt **Routing prüfen** wählen. Bei einem kritischen Vorgang zuerst in der **Übersicht** den [Wiederherstellungsstatus](Operations.md#diagnose-und-manuelle-klärung) prüfen. Unter **Routing und Kill Switch → A · Konfiguration prüfen → Regeln lesen und 10-Minuten-Fenster starten** die Meldungen je IP-Familie lesen. Einen fehlenden oder veralteten Nachweis erst nach tatsächlicher Prüfung der offenen Punkte erneuern. Unter **Lokale manuelle Nachweise** das Szenario **Manuelle Konfigurationsprüfung**, die betroffene IP-Familie und den zutreffenden Befund wählen, dann **Befund speichern**. Bei einer IPv6-Sperre ist auch die Sperre selbst zu prüfen. Ein vorhandener Client-Test ersetzt die Konfigurationsprüfung nicht.
3. Ein aktives Profil ohne Pause wählen und den Entwurf mit den aktiven Regeln abgleichen. Unter **Rotation → Aktive Regeln** auf **Jetzt rotieren** klicken. Bei Multihop wechseln dann beide Server. Für ein bestimmtes Ziel bei Single-Hop einen Server auswählen und **Auf diesen Server wechseln** wählen. Bei Multihop Entry und Exit angeben und auf **Auf dieses Paar wechseln** klicken. Bei dieser Auswahl kann einer der beiden Server gleich bleiben.
4. Die Auswahl bestätigen. Die öffentliche IP kann sich ändern. Der Rotator prüft einen Ausfall zweimal. Bei unklarem WAN-Zustand, fehlendem Schutz oder einer laufenden Reparatursperre stoppt er. Pro manueller Reparatur wird nur ein Ersatzziel versucht. Der Auftrag lässt die WAN-Sperren auch während einer Rücknahme bestehen.
5. Unter **Verlauf und Diagnose** den Abschluss prüfen. In der **Übersicht** geladenen Endpoint, frischen Handshake und bestätigten Exit vergleichen. Bei aktiver Quantenresistenz zusätzlich die neue Sitzung unter **Laufzeit und Prüfungen** kontrollieren. Danach neue Verbindungen des geschützten Geräts und des Kontrollgeräts testen.

**Benachrichtigungsentwurf offen?** Bei intaktem Tunnel bleibt **Jetzt rotieren** möglich.
Stellt die Vorprüfung dabei einen Ausfall fest, bleibt die manuelle Reparatur gesperrt.
Zuerst die Änderungen unter **Benachrichtigungen** prüfen und **Benachrichtigungen ohne
Tunnelwechsel übernehmen** bestätigen. Bei zusätzlichen Einstellungsänderungen umfasst
die Bestätigung beide Bereiche. Der Watchdog prüft weiterhin die aktive Konfiguration.

Für automatische Reparaturen **Watchdog → Watchdog unabhängig aktivieren** einschalten und die Einstellungen speichern. Nach bestätigter Störung versucht der Watchdog zuerst, den bisherigen Tunnel wiederherzustellen. Ist das Paar vorübergehend gesperrt oder scheitert der Versuch nachweislich am Ziel, kann er ein anderes zulässiges Ziel wählen. **Nächste Reparatur frühestens** gibt die Wartezeit an. Das [Reparaturlimit](Health.md#manuelle-reparatur-bei-ausfall) gilt auch für manuelle Eingriffe. Allein eine geplante Rotation repariert keinen ausgefallenen Tunnel.

Wenn die Sperre fehlt, die Konfiguration bewusst deaktiviert ist oder der Zustand unklar bleibt, keinen Wechsel erzwingen. Den [Prüfpfad](Health.md) und die [Wiederherstellung](Operations.md) kontrollieren. Für den [Praxistest](Lab.md#reparatur-bei-aktivem-kill-switch) einen isolierten Tunnel verwenden.

## Schutz unbestätigt

1. Die betroffenen Geräte offline lassen. Einen getrennten Verwaltungszugang verwenden.
   Unter **Routing und Kill Switch** gespeicherte Sperre und geladenen Filter getrennt
   prüfen. **A · Konfiguration prüfen** bleibt auch bei gesperrten Änderungen erreichbar.
2. Uplinks und Quellen mit dem vorherigen Plan vergleichen. Vor jedem Neuladen der
   Firewall ausstehende Regeländerungen prüfen. Nur bei eindeutig zugehörigem Ziel
   **Schutz abgleichen** wählen und die genannte Reichweite bestätigen. Das kann die
   Regeln aller Uplinks neu laden. Keine fremden LAN-Regeln korrigieren lassen.
3. Fehlt der Abgleich oder bleibt der Zustand unbestätigt, die [manuelle Klärung](Operations.md)
   nutzen. Keine Zustandsdateien löschen. Bei **Vorheriger Schutz wiederhergestellt** ist
   das Abschalten fehlgeschlagen. Den bestätigten Stand und alle Uplinks erneut prüfen.
   Ein notwendiger manueller Nachweis darf erst nach erneuter Prüfung abgegeben werden.
   Vor Wiederfreigabe den tatsächlichen Clientweg und beide Ausfallszenarien prüfen.

## Bisheriger Server entfallen

Den gemeinsamen Katalog aktualisieren. Bei unklarer Zuordnung zuerst den nativen Peer mit
der zuletzt gesicherten Konfiguration vergleichen. Ein fehlender Besitznachweis, ein
unbekannter Peer oder eine widersprüchliche Laufzeitzuordnung sperrt den Wechsel.
Geschützte Clients offline halten und den Kill Switch beibehalten. Das Löschen des
Profils, des Verlaufs oder der Bindung ist kein Wiederherstellungsverfahren.

Bei gesicherter Zuordnung unter **Rotation** das bisherige Ziel und den Modus prüfen.
Einen zulässigen Ersatzserver bzw. **Entry** und **Exit** auswählen. **Ersatz verbindlich
zuordnen** öffnet die Bestätigung mit Profil, Instanz, altem und neuem Ziel. Die öffentliche
IP kann wechseln. Für ein entfallenes Ziel gibt es keine automatische Rücknahme. Bei
fehlgeschlagener Verifikation bleibt der Eingriff gesperrt und erfordert manuelle Klärung.
Eine vorhandene Pause bleibt bestehen. Vor **Wiederaufnehmen** den neuen Endpoint, den
erwarteten Exit, die Schutzregeln und den Clientweg prüfen.

Ab 0.6.6 kann beim Wechsel von einem nicht mehr zulässigen oder gesperrten Ziel
eine zusätzliche Client-Sperre auch lokale Dienste unterbrechen. Einen unabhängigen
Verwaltungszugang vorhalten. Bei einem offenen Vorgang in der **Übersicht** das
zuletzt bestätigte Ziel und den Sperrstatus prüfen.

* **Client-Sperre geladen** bestätigt den geprüften Regel- und State-Zustand.
  Die Wirkung auf Clientverkehr separat im Labor belegen.
* Bei fehlender oder unbestätigter Sperre die betroffenen Geräte offline halten.
  Regeln und States auf allen direkten Uplinks kontrollieren.
* An der lokalen Konsole zuerst `inspect-journal` verwenden. Nur nach Prüfung und
  expliziter Bestätigung denselben Auftrag mit `resume-journal` fortsetzen oder
  mit `replace-journal` ein zulässiges Ersatzziel wählen. Bei kritischem Status ohne
  Journal vor `review-critical` Ursache, Eigentum und Peer-Zustand prüfen.
  Die genauen Voraussetzungen stehen im [Betriebshandbuch](Operations.md).
  Journal, Sperrmarker und Nachweise aufbewahren.

## Von Europa auf weltweite Server umstellen

1. Im aktiven Multihop-Profil **Server und Länder** öffnen. Bei **Entry und Exit** einmal **Weltweit** wählen und die Auswahl bestätigen.
2. **Speichern und prüfen** wählen. Ist die Auswahl schon gespeichert, oben **Entwurf prüfen** anklicken. Der Rotator wechselt zu **Rotation**, prüft das Routing und erstellt die Vorschau. Der Tunnel bleibt dabei unverändert.
3. Offene Befunde unter **Routing und Kill Switch** klären. Fehlende manuelle Nachweise nach der Prüfung dokumentieren und **Entwurf prüfen** erneut wählen.
4. Die Vorschau ansehen und **Übernehmen und wechseln** bestätigen. Die neue öffentliche IP kann bestehende Verbindungen unterbrechen.

**Nur getrennte Listen sichtbar?** Für beide Rollen **Länderregel → Nur ausgewählte** einstellen und jeweils **Weltweit** wählen. Sperren und erweiterte Filter prüfen. Unter **Beide sperren** würde **Weltweit** den gesamten Katalog ausschließen.

Bis zur erfolgreichen Übernahme laufen geplante Wechsel mit den bisherigen Filtern weiter. **Jetzt rotieren** bleibt währenddessen ausgeblendet. Nach einem Test auf demselben Weg **Europa** wählen und wieder übernehmen.

## Quantenresistenz im Labor

**Standardmäßig aus.** Seit 0.6.0 aktiviert ein Schalter ML-KEM-1024 und HQC-256 gemeinsam. Bei Multihop gilt das für Einstieg und Ausstieg. Bei einem [Update von 0.5.x](Operations.md#quantenresistenz-ab-050) die Sitzung neu aushandeln. Für den ersten Versuch einen separaten Testtunnel mit eigenem Mullvad-Geräteschlüssel verwenden. Bei einem Fehler kann der Internetzugang des Testgeräts gesperrt bleiben. Einen unabhängigen Verwaltungszugang bereithalten.

### Hilfsprogramm installieren

Nur für die experimentelle Quantenresistenz erforderlich. Der Helfer benötigt für den Schlüsselaustausch root-Rechte. [Zugriffe, Netzwerkverbindungen und Quellcode prüfen](Helper.md)

Unter **VPN → Mullvad Rotator → Profile → Quantenresistenz** auf **Hilfsprogramm installieren** klicken und die Paketinstallation bestätigen. Der Rotator prüft anschließend, ob das Hilfsprogramm verfügbar ist. Ungespeicherte Eingaben bleiben erhalten. Die Installation speichert keinen Entwurf und löst keinen Tunnelwechsel aus.

Ab 0.6.5 unterscheidet **Profile** zwischen manueller Laborinstallation, verifiziertem
Paket und fehlendem, inkompatiblem oder noch ungeprüftem Hilfsprogramm. Nach
**Paketprüfung fehlgeschlagen** oder einem abgebrochenen Vorgang Herkunft und Version des
installierten Paketpaars prüfen. **Paket erneut prüfen** führt nach ausdrücklicher
Bestätigung ausschließlich eine lokale Nachprüfung aus. Dafür sind dieselben Rechte wie
für die Installation nötig. Der Helfer bleibt bis zum Erfolg gesperrt. Die Prüfung
aktiviert die Quantenresistenz nicht und ändert kein laufendes Profil.

Ab 0.6.7 lässt sich auch ein bereits verifiziertes Paket erneut prüfen. Nach
Erfolg oder Fehler liest der Rotator den Status des gewählten Profils neu ein.
Ungespeicherte Eingaben, die manuelle Serverwahl und der offene Tunnel-Assistent
bleiben erhalten. Das Dashboard übernimmt die Entscheidung bei seiner nächsten
Aktualisierung. **Paket verifiziert** bestätigt das Paket. Für **Jetzt rotieren**
prüft der Rotator zusätzlich die Rechte, die Client-Befunde, den Katalog und
den Tunnel. Bleibt die Aktion nach einer Zeitüberschreitung oder einem externen
Profilwechsel gesperrt, die Eingaben sichern und **Neu laden** wählen. Vor
einer weiteren Prüfung den aktuellen Paketstatus kontrollieren.

Nach einem Installationsabbruch unterscheidet 0.6.6 zwei Fälle.

* **Installation unterbrochen** ohne Registrierung und ohne verbliebene Dateien erlaubt
  über **Hilfsprogramm installieren** einen ausdrücklich bestätigten neuen Versuch,
  sofern die passende signierte Quelle verfügbar ist. Sonst das passende Paket unter
  **System → Firmware** prüfen.
* **Installation unvollständig** mit Resten erfordert zuerst die manuelle Reparatur
  aus vertrauenswürdiger signierter Quelle. Dateien und Prüfstatus erhalten, danach
  die Oberfläche neu laden und **Paket erneut prüfen** wählen. Version und Commit
  müssen zum Plugin passen. Details im [Helferhandbuch](Helper.md).

**Die Schaltfläche fehlt?** Ist das Hilfsprogramm bereits verfügbar, wird die Installation nicht erneut angeboten. Andernfalls die folgenden Punkte prüfen.

- Für die Installation sind Konfigurationsrechte für den Rotator und das OPNsense-Recht **System: Firmware** erforderlich.
- Ein Administrator muss die signierte Paketquelle [SsakalisPlugins](../README.md#installation-aus-dem-stable-kanal) mit einem unabhängig bestätigten Fingerabdruck eingerichtet haben.
- Im Repository muss `mullvad-rotator-pq` zur **exakten Version und zum Commit** des installierten Plugins bereitstehen. Das prüft der Installationsauftrag. Bei einem Konflikt mit einer vorhandenen Datei zuerst deren Herkunft prüfen.

### Manuelle Installation im Labor

1. Für CE 26.7 auf amd64 das Plugin installieren. Das Hilfsprogramm ist separat erhältlich. Im GitHub-Workflow [FreeBSD quantum transport](https://github.com/Ssakalis/opnsense-plugins/actions/workflows/quantum.yml) einen erfolgreichen Push-Lauf zum **selben geprüften Commit** öffnen. Das Archiv bleibt sieben Tage verfügbar. Das Archiv `mullvad-rotator-pq-freebsd-amd64-<Commit>` herunterladen und entpacken. Alternativ [aus dem Quellcode bauen](Build.md#optional-freebsd-helper).
2. Die Datei `mullvad-rotator-pq` per SCP oder SFTP nach `/root` auf der Test-Firewall kopieren. In der Shell als root die Prüfsumme ermitteln.

```sh
sha256 -q /root/mullvad-rotator-pq
```

3. Den Wert mit `SHA256` aus dem Archiv oder dem Ergebnis des eigenen Builds vergleichen. Nur bei exakter Übereinstimmung und vertrauenswürdiger Herkunft fortfahren. Die Prüfsumme allein bestätigt die Herkunft nicht.

```sh
install -o root -g wheel -m 0755 /root/mullvad-rotator-pq /usr/local/libexec/mullvad-rotator-pq
```

### Profil umstellen

**Die MTU passt der Rotator ab 0.6.1 automatisch an.** Erst beim Übernehmen von Multihop mit Quantenresistenz setzt er die MTU des laufenden Tunnels auf **1280 Byte**. Speichern und Vorschau ändern sie nicht. Unter **VPN → WireGuard** bleibt der gespeicherte Wert sichtbar. Beim Wechsel zu Single-Hop oder beim Ausschalten der Quantenresistenz stellt der Rotator den ursprünglichen Wert wieder her.

Wer die MTU zuvor selbst auf 1280 gesetzt hat, behält diesen Wert nach dem Wechsel. Frühere manuelle Einstellungen kennt der Rotator nicht.

1. Unter **VPN → WireGuard** die Instanz prüfen. Sie braucht genau eine von Mullvad zugeteilte IPv4-Tunneladresse aus `10.0.0.0/8`. Eine zusätzliche IPv6-Adresse ist möglich. Unter **Allowed IPs** nur `0.0.0.0/0` und optional `::/0` zulassen. Einen Peer ohne statischen **Preshared Key** wählen. Native Änderungen anwenden.
2. Den [vollständigen IPv4-Kill Switch](Schnellstart.md#4-routing-und-kill-switch-einrichten) für ein Gerät einrichten. Unter **Routing und Kill Switch** müssen die Regeln geladen sein. Den [Ausfalltest](Lab.md) vor und nach dem Wechsel durchführen.
3. Nach einer manuellen Installation oder Änderungen in WireGuard die Seite neu laden. Im Rotator unter **Profile** die **Quantenresistenz** einschalten. Für zwei Server zusätzlich **Multihop** einschalten. **Entwurf speichern**. Bei einem aktiven Profil oben **Entwurf prüfen** wählen. Bei einem neuen Profil Routing, manuelle Nachweise und Vorschau wie beim [ersten Wechsel](#von-der-serverliste-zum-ersten-wechsel) prüfen.
4. Unter **Rotation** die Übernahme bestätigen. Bestehende Verbindungen können abbrechen. Unter **Übersicht → Laufzeit und Prüfungen** auf **Sitzung zugeordnet · ML-KEM-1024 + HQC-256** achten. Zusätzlich Handshake, Datenverkehr und den extern bestätigten Exit prüfen. Die Anzeige **Quantenresistenz erforderlich** beschreibt nur die gewählte Richtlinie.

**Erste Aktivierung fehlgeschlagen?** Ist der [Platzhalter im nativen Peer](Adapter.md#quantenresistenz) bereits gespeichert, bleibt die Automatik gesperrt. Die Fehler unter **Übersicht** klären, das Profil erneut prüfen und die Übernahme bestätigen. Den Platzhalter nicht von Hand überschreiben.

**Nach einem Neustart oder Neuladen von WireGuard** kann die Verbindung bis zur neuen Aushandlung gesperrt bleiben. Bei laufendem Profil und gültigen Prüfungen versucht der Rotator den Wiederaufbau über seinen Minutentakt. Bei pausiertem Profil unter **Rotation** eine neue **Vorschau** erstellen und **Erneut anwenden und wechseln** bestätigen. Das setzt die Automatik fort.

**Zurück zu normalem WireGuard** geht es unter **Profile**. Quantenresistenz ausschalten, speichern, prüfen und den Wechsel bestätigen. Erst nach erfolgreicher Übernahme und Verbindungskontrolle den Tunnel zurückgeben, den Kill Switch entfernen oder das Plugin deinstallieren. Vor einem Versionswechsel offene Vorgänge und Sperren mit dem passenden Werkzeug klären. Ältere Versionen können neuere Journale und Sperrmarker nicht sicher auswerten.

## Betrieb und Rückgabe

**Profile → Pausieren** stoppt die Automatik. **Wiederaufnehmen** nutzt die aktivierte Version.
Unter **Rotation → Aktive Regeln** nutzt **Jetzt rotieren** die aktive Richtlinie. Die manuelle
Auswahl setzt einen aktiven, laufenden Stand ohne abweichenden Entwurf voraus. Im Single-Hop
einen Server auswählen und **Auf diesen Server wechseln** bestätigen. Im Multihop Entry und
Exit auswählen und **Auf dieses Paar wechseln** bestätigen. Die Filter und Sperren bleiben
verbindlich. **Letzten funktionierenden Server wiederherstellen** bzw.
**Letztes funktionierendes Paar wiederherstellen** erfordert eine weiterhin zulässige
Verbindung im selben Modus mit passender äußerer IP-Familie.

**Verlauf und Diagnose** ist nach dem oben gewählten Profil gefiltert. Der JSON-Download
enthält nur die sichtbaren Verlaufsfelder. **Verlauf löschen** entfernt auch die manuellen
Prüfprotokolle und die Freigabe für unveränderten Schutz. Vor dem nächsten Wechsel die
Konfiguration für jede betroffene Familie erneut prüfen und dokumentieren.
Ab 0.6.6 bleiben offene negative Befunde als separate Sperren erhalten. Im angegebenen
Szenario mit demselben Gerät, derselben IP-Familie und demselben Pfad erneut prüfen.
Bei unvollständigen Nachweisen die betroffenen Geräte offline halten und die letzte
vertrauenswürdige Sicherung isoliert prüfen. Vor dem Update bereits verlorene Befunde
lassen sich daraus nur bei ausreichender Sicherung rekonstruieren. Native
OPNsense-Konfigurationssicherungen bleiben beim Löschen erhalten.

Eine aktive [Quantenresistenz](#quantenresistenz-im-labor) zuerst ausschalten und den Wechsel bestätigen.
Vor dem Entfernen **Aktuelle Verbindung zurückgeben** oder bei ausdrücklich gewünschtem Rückwechsel
**Mit Baseline zurückgeben** wählen. Nur bei erfolgreicher Verifikation **Profil entfernen**.
Bei kritischem Status die native Zuordnung und den Verlauf prüfen, Schutzregeln beibehalten
und keine fremden Peer-Änderungen überschreiben.

## UI tests

Use Node 24 from the plugin directory. The optional DOM test dependency is outside the package.
Only the initial package download needs a registry connection.

```sh
npm install --prefix /tmp/mv-js --ignore-scripts --no-audit --no-fund jsdom@26.1.0
NODE_PATH=/tmp/mv-js/node_modules node --test tests/ui*.test.cjs
for f in src/opnsense/www/js/mullvadrotator/*.js; do node --check "$f"; done
```

The tests load the shipped scripts and the controls declared in the native XML form. Responses
are synthetic. This checks both locales, text escaping, input handling, separate manual evidence,
pagination, confirmation, job deduplication in the GUI and explicit measurement.
The profile tests reorder replies and delay confirmations, reject timeouts, removed profiles
and mixed revisions, and assert the profile UUID, revision and target of each POST.
They also cover interrupted filter changes, blocked package helpers and explicit reassignment
of a retired server while a profile is paused.

Run both UI test files together. They share `tests/ui-fixture.cjs`, which closes
each test's jsdom windows even after an assertion fails. To check a smaller heap,
add `--max-old-space-size=2048` immediately after `node` for this invocation.

Since 0.6.9 the **Active WAN measurements** table also checks results when
**Read rules** or **Recheck package** refreshes the profile status. Results require
the same profile revision, catalogue version and IP family. The catalogue must
be at most 72 hours old. On reload, the server must still be eligible at the same
entry address. Unverified results disappear. No refresh starts a probe.
Use **Actively measure entries over WAN** or **Actively measure servers over WAN**
to request a new batch. The preview and tunnel history remain separate.

Since 0.6.7, **Recheck package** is also available for a verified package with
configuration and firmware permissions. After success or failure the page reads
the current authorization for the selected profile and revision. Unsaved fields,
manual relay selections and the open tunnel wizard stay intact. The widget updates
on its next refresh. **Package verified** alone cannot enable rotation. Check the
client findings, catalogue, tunnel and permissions. If a timeout or external
revision change prevents a complete status update, preserve your edits, choose
**Reload** and check the package status before retrying.

The offline Chromium test in `tests/mobile.cjs` exercises six mobile sizes and a
desktop viewport in both languages and both themes. It checks keyboard focus,
edited fields and exactly one request per confirmation on narrow and wide layouts,
both when verification succeeds and when the next check fails.
It also tests manual and automatic reloads after a measured server disappears.
Each run includes eight rule checks with a changed catalogue and eight package
rechecks with an expired catalogue, all following a single confirmed measurement.
The responses are synthetic. Testing on physical devices remains separate.

For the native markup check, set `OPNSENSE_CORE` to an extracted CE source checkout, as in
[Adapter.md](Adapter.md). Install PHP CLI with Phalcon, SimpleXML and gettext. This loads
the real CE base controller and its form partials, renders the plugin's Volt view with a
local translator stub and temporary cache, and runs the same tests against that markup.

```sh
export OPNSENSE_CORE=/path/to/opnsense-core
php tests/test_ui_native.php --html > /tmp/mv-js/gui.html
MV_PAGE_FIXTURE=/tmp/mv-js/gui.html NODE_PATH=/tmp/mv-js/node_modules node --test tests/ui*.test.cjs
```

The native form rendered on both documented CE source revisions in the Linux test environment
with PHP 8.4.28 and Phalcon 5.24.1.
See [the test report](Tests.md) for the runs on each revision. Native theme interaction, session ACLs and CSRF enforcement
still require the OPNsense VM. Verify all three roles, including denied paths, before deployment.


## Erweiterungen in 0.3.0

- Über **Lobby → Dashboard** das [Widget](Widget.md) hinzufügen. Allein das Öffnen des Widgets startet keine aktive Probe.
- Der Reiter [Benachrichtigungen](Notifications.md) zeigt gewählte Ereignisse, verfügbare und aktive Kanäle, den Zusammenfassungszeitraum und das Ergebnis eines Versandversuchs. Der Test verwendet nur die aktivierten Kanäle.
- Im Reiter **Profile** den [lokalen Abgleich oder die DNS-Hilfe](Mullvad.md) bei Bedarf öffnen. Kein Import überschreibt Schlüssel oder DNS-Einstellungen.
- Unter **Server und Länder → Optionale Filter und Präferenzen** gelten die neuen Listen für sämtliche Rollen. **Nur RAM-Server** und Betreiberausschlüsse können die Auswahl auf null reduzieren. Die [Wertung](Selection.md) berücksichtigt die übrigen Wünsche als weiche Präferenz.

# Betrieb, Datenschutz und Wiederherstellung

## Grenzen des Betriebs

Dieses unabhängige Community-Projekt ist für ein isoliertes Labor bestimmt. Eine funktionierende, autorisierte Mullvad-Verbindung, korrekte Firewall-Regeln und sicherer Konsolenzugang müssen bereits vorhanden sein. Das Plugin registriert kein Gerät und benötigt keine Mullvad-Kontonummer. Eine separat bestätigte [WAN-Sperre](Routing.md) ergänzt die nativen Regeln für ein einzelnes Gerät. Sie bleibt auch bei pausierter Rotation aktiv. Vor Deinstallation oder Downgrade unabhängigen Schutz einrichten, die Quantenresistenz ausschalten und den Wechsel prüfen. Erst dann die Sperre ausdrücklich abschalten.

Keine externen Messungen bei einer sauberen Installation. Der manuelle Katalogabruf, aktive Messungen, „Nur prüfen“ und Wechsel nehmen wie beschrieben Kontakt zu Dritten auf. Ein Profil ohne aktive Version wird vom Scheduler übersprungen. Eine Pause hält den laufenden Peer aufrecht. Ein laufender Auftrag wird durch Schließen des Browsers nicht abgebrochen. Zum Pausieren seine Beendigung abwarten. Die Wiederherstellung eines begonnenen Vorgangs hat Vorrang.

## Ein Server oder Multihop

In neuen Profilen ist **Multihop** ausgeschaltet. Ein einzelner Server liefert die Endpoint-Adresse und den öffentlichen Schlüssel, der Port ist UDP 51820. Bei Multihop liefert der Entry die Adresse, der Exit den Multihop-Port und den öffentlichen Schlüssel. Der Scheduler und der Watchdog bleiben im aktiven Modus. Steht kein zulässiges Ziel bereit, findet kein Wechsel statt.

**Update von 0.1.0** — Vor dem Update alle Profile pausieren, laufende Aufträge abschließen und Journale klären. Der Worker liest gespeicherte Entwürfe und aktive Richtlinien ohne `multihop` weiterhin als Multihop. Nach dem Update den Modus beider Stände, die Zuordnung zum nativen Peer und den geladenen Endpoint prüfen. Für einen bewussten Wechsel den Entwurf ändern, speichern, prüfen und erst nach Vorschau aktivieren. Dann die [Labortests](Lab.md) wiederholen.

## Quantenresistenz ab 0.5.0

**Automatische MTU ab 0.6.1.** Für Multihop mit Quantenresistenz merkt sich der Rotator die ursprüngliche Tunnel-MTU und verwendet 1280 Byte. Bei einem fehlgeschlagenen Wechsel stellt er die MTU vor dem Versuch wieder her, sofern er das sicher tun kann. Die Rücknahme der MTU allein gibt den Verkehr nicht frei. Bei `quantum_mtu` die Automatik pausieren und die [tatsächliche MTU](Lab.md#automatische-mtu-ab-061), die Zuordnung der Instanz und offene Änderungen in WireGuard prüfen.

**Update von 0.5.x auf 0.6.x bei aktiver Quantenresistenz.** Eine laufende Sitzung aus 0.5.x verwendet nur ML-KEM-1024. Für den Wechsel ein Wartungsfenster mit unabhängigem Verwaltungszugang einplanen.

1. Alle Profile pausieren und laufende Aufträge abschließen. Plugin und Helfer aus demselben Release aktualisieren.
2. Das Routing prüfen, unter **Rotation** eine neue **Vorschau** erstellen und **Erneut anwenden und wechseln** bestätigen. Das kann bestehende Verbindungen unterbrechen und setzt die Automatik für dieses Profil fort.
3. Unter **Übersicht → Laufzeit und Prüfungen** auf **Sitzung zugeordnet · ML-KEM-1024 + HQC-256** achten. Handshake, Datenverkehr und Ausstieg sowie den [Kill Switch am Client](Lab.md) prüfen.

Bei [aktiver Quantenresistenz](GUI.md#quantenresistenz-im-labor) hält die native Konfiguration einen [Platzhalter](Adapter.md#quantenresistenz) vor. Eine Neuanwendung der nativen Konfiguration kann deshalb den Verkehr sperren. Der Rotator muss die Sitzung neu aushandeln. Das gilt auch nach einem Neustart. Ein laufendes Profil kann die Verbindung bei gültiger Richtlinie und Routingprüfung über den Minutentakt wiederherstellen. Eine Pause hält die Automatik an. Den Zugriff auf den unabhängigen Verwaltungsweg vor jedem Versuch testen.

Die Einstellung, die laufende Sitzung und die Erreichbarkeit getrennt prüfen. Der Rotator prüft die gespeicherte Verfahrenskennung, öffentliche Kennungen und den Endpoint. Eine nachträgliche manuelle Änderung allein am geheimen Sitzungsschlüssel erkennt diese Prüfung nicht. Danach Handshake, Datenfluss und Exit sowie neue Verbindungen des Testgeräts kontrollieren. Bei fehlender Übereinstimmung das Hilfsprogramm, die native Zuordnung und den vollständigen Kill Switch prüfen. Bei Multihop gehört der lokale UDP-Endpunkt zum Hilfsprogramm. Nach Klärung die Vorschau wiederholen und das Profil erneut anwenden. Dadurch endet eine Pause.

## Zusatzfunktionen ab 0.3.0

Bei älteren Profilen sind die neuen Optionen ausgeschaltet. Die [Statusglocke und externe Meldungen](Notifications.md) führen eigene Zustellinformationen. Die Datei `/conf/mullvadrotator/notifications.json` kann vertrauliche Sendetokens enthalten. Sie gehört ausschließlich root und darf weder in Supportexporte noch in öffentliche Backups gelangen. Bei Außerbetriebnahme die Tokens widerrufen und die Datei gezielt entfernen. Externe Meldungen nutzen den normalen Internetweg der Firewall. Der [lokale Datei-Abgleich](Mullvad.md) verarbeitet die gewählte Datei ausschließlich im Browser. Eine vorab auf den öffentlichen Peer-Abschnitt reduzierte Datei genügt.

## Daten und Berechtigungen

| Speicher | Inhalt und Lebensdauer |
|---|---|
| OPNsense-MVC-Modell `//OPNsense/MullvadRotator` | UUIDs, Name, Pause, Revision, Entwurf und aktive Richtlinie. Die letzten beiden sind jeweils typisierte JSON-Snapshots in Base64-Feldern. Base64 verschlüsselt nichts. Die API validiert die vollständige Feldmenge und Typen, das Modell zusätzlich Identität und Eindeutigkeit. |
| `/conf/mullvadrotator` | Root-Verzeichnis 0700 mit atomaren JSON-Dateien 0600. Öffentlicher Katalog, Abrufkalender, Backoff, pro Profil Vorzustand, erfolgreiche Verbindungen, Sperren, Verlauf, Prüfnachweise, Zeitplan und während eines Eingriffs ein Journal. Die Peer-Werte enthalten ausschließlich Server-IP, Port und öffentlichen Peer-Key. |
| `/var/run/mullvadrotator` | Flüchtige Jobzustände, Sperren, letzte Vorschau, Prüfergebnisse, Zeitstempel und Messwerte. Für den Wiederanlauf dürfen diese Daten fehlen. |
| `/tmp/mvr-*.req` | Kurzlebige 0600-Übergabedatei zwischen MVC und configd. Exklusive Erstellung, Zufallsreferenz, Datei- und Eigentümerprüfung, Löschung im finally-Block. Nach einem harten Abbruch können Reste bis zur Systembereinigung bleiben. |
| Native Konfigurationshistorie | Jede tatsächliche Modelländerung kann ein OPNsense-Backup erzeugen, einschließlich sensitiver WireGuard-Schlüssel und früherer Endpoints. Backups verschlüsseln, Zugriff beschränken, Aufbewahrung und Speicherbedarf prüfen. Die Plugin-Löschfunktion ändert diese Historie nicht. |

Gespeicherte Prüfnachweise sind manuelle Angaben mit Zeitpunkt und Fingerabdruck. Geräte heißen A, B, C oder admin. Keine Freitexte, Kontonummern, Zugangsdaten oder Schlüssel in Namen oder Filterfelder eintragen. Im Verlauf bleiben höchstens 500 Entscheidungen, 200 manuelle Befunde und 200 bestätigte Messpunkte pro Profil, im flüchtigen Prüfverlauf höchstens 288 Zyklen. Standardmäßig gilt eine Grenze von 30 Tagen. Der Tick entfernt abgelaufene Einträge auch bei pausierten Profilen. Der Verlaufsexport enthält nur Datum, Auslöser, Hostnamenpaare, Entscheidung, Rücknahme, Fehler und Messwerte. Bei Single-Hop steht derselbe Server in beiden Positionen. Der Export kann Standorte und Betriebszeiten offenlegen. Für ein aktives Profil mit geprüfter Sperre kann der Dienst die [Freigabe für unveränderten Schutz](Routing.md#wann-die-bestätigung-weiter-gilt) als Fingerabdruck in den lokalen Profildaten behalten, wenn der zugehörige Protokolleintrag regulär abläuft. Die Freigabe verlängert keinen Client-Test. „Verlauf löschen“ entfernt die Freigabe, das sichtbare Prüfprotokoll und die Auswahlhistorie. Offene negative Clientbefunde bleiben erhalten. Betriebsnotwendige Baseline, bestätigte Peer-Werte, Sperren, Zeitplanung, native Backups und kurzlebige Jobresultate bleiben. Das Entfernen des freigegebenen Profils entfernt auch seine lokalen Betriebsdaten.

Keine Telemetrie und keine Aufzeichnung von Nutzerzielen. [Katalog und Wertung](Selection.md), [optionaler Schlüsselaustausch](Adapter.md#quantenresistenz), [Testziele und Proben](Health.md) und [Client-Befehle](Lab.md) listen externe Verbindungen auf. Der HTTPS-Abruf von api.mullvad.net nutzt die bestehende Routerroute. Der Systemresolver kann DNS-Anfragen außerhalb des VPN senden. Provider und Prüfstellen sehen jeweils die Quell-IP. Der UDP-Multihop-Port kann Rückschlüsse auf den Exit zulassen.

## Zustandsmaschine

1. Jobs derselben Profil-UUID und Paketwartung schließen sich aus. Der Zeittakt nutzt pro Profil lokale Wochentage, die Zeitzone des Systems und den zuletzt beanspruchten Tag. Eine erfolgreiche manuelle Rotation verbraucht den Tag ebenfalls. Bei mehreren aktiven Profilen löst die erste fällige Aktualisierung den geteilten Tagesabruf aus. Weitere Profile nutzen diesen Katalog. Manuelle Aktualisierung bleibt möglich. 429 wird auch bei manuellem Abruf respektiert.
2. Vorschau bindet den Entwurf an Profil-, Inventar- und Katalogversion. Sie nutzt vorhandene Messwerte. Ein tatsächlicher Lauf kann durch neue Messungen und gewichteten Zufall ein anderes zulässiges Ziel wählen. Vor einem geplanten Wechsel prüft der Worker den bisherigen Pfad. Bei bestätigtem Ausfall kann der Watchdog eingreifen. Auch **Jetzt rotieren** und die manuelle Serverauswahl unterstützen die [Reparatur mit Serverwechsel](GUI.md#ausgefallenen-tunnel-reparieren). Sie lässt die aktiven Sperren bestehen.
3. Der Worker liest Bindungen und aktiven Schutz neu, prüft die Entry-Route, sichert die Baseline vor der ersten Änderung und schreibt das Journal mit Prüfsumme über temporäre Datei, fsync, rename und Verzeichnis-fsync. Die Prüfsumme erkennt Beschädigung und bietet keinen Schutz gegen einen privilegierten Angreifer. Die Grundphasen heißen prepared, written, applied, verified, rollback und reverted. Ab 0.6.6 kennzeichnet restored eine abgeschlossene Rücknahme, parked einen inerten PQ-Platzhalter unter Clientsperre, resuming den erneuten Sitzungsaufbau und opening die kontrollierte Freigabe nach erfolgreicher Verifikation.
4. Eine kurze gemeinsame Sperre serialisiert Modell- und Templatezugriffe. Der native Adapter prüft Revision und alte Felder unter der OPNsense-Sperre. Er ändert ausschließlich die drei Peerwerte, lässt die Core-Validierung entscheiden und prüft auf ungewollte Nebenänderungen. [Einzelheiten zu global erzeugten Dateien und zur gezielten Laufzeitaktion](Adapter.md). Bei gleicher Konfiguration erfolgt kein Peer-Schreibvorgang. Netzwerktests finden außerhalb der globalen Sperre statt.
5. Die externe Bestätigung muss zum gewählten Server bzw. Exit passen. Fehlt sie, wird der Versuch abgebrochen. Bei Dienststörung werden keine weiteren Kandidaten getestet. Nach einem eindeutig negativen Pfadbefund wird die Kombination standardmäßig 60 Minuten gesperrt. Eine Rücknahme muss den alten Pfad erneut bestätigen. Fehlt allein der externe Dienst, wird der Rücknahmebefund als path_only ausgewiesen.
6. Erst nach erfolgreicher Prüfung aktiviert der Worker den Entwurf und speichert das bestätigte Ziel. Die Wiederherstellung der letzten anderen funktionierenden Verbindung setzt den aktiven Modus, dieselbe äußere IP-Familie und weiterhin zulässige Server voraus. Bei der Ersteinrichtung ohne Quantenresistenz erhält das Profil nach der Rücknahme seinen ursprünglichen Peer zurück. Wenn bei der ersten Umstellung auf Quantenresistenz der Platzhalter bereits gespeichert wurde, hält der Rotator die Automatik an und wartet auf eine erneute ausdrückliche Aktivierung. Für bereits verwaltete Profile muss die Rücknahme den zuvor aktiven Regeln entsprechen. Eine explizite Rückgabe an die Baseline kann deren ursprünglichen Modus wiederherstellen, sofern die dafür geltenden Filter und die äußere IP-Familie passen. Die automatische Auswahl weicht nie auf den anderen Modus aus.
7. Bei der Reparatur kontrolliert der Rotator den gespeicherten Kill Switch, die geladenen Regeln und die unveränderte Zuordnung erneut vor dem Schreiben, beim Anwenden und vor dem Abschluss. Bei einer offenen Rücknahme gelten dieselben Sperren. Lässt sich der Schutz nicht nachweisen, zuerst die Ursache klären und das Journal erhalten. Die Reparatur desselben Paars lässt den Filter unverändert. Bei einem Ersatz ohne zulässige Rücknahme gelten zusätzlich die [vorübergehenden Clientsperren](#clientsperre-bei-ersatz-ohne-rücknahme).
8. Bei Prozessverlust prüft der nächste Tick oder der Start-Hook den persistenten Vorgang. Ein bestätigter Commit wird nach neuer Prüfung anhand der vorgesehenen Revision idempotent abgeschlossen. Andernfalls ist nur die Rücknahme eigener unveränderter Werte zulässig. Solange ein Journal besteht, verweigern normale Jobs Änderungen. Auch Vorschau und „Nur prüfen“ lösen keine Rücknahme aus. Fehlendes Laufzeitgerät, konkurrierende Änderungen, veralteter Katalog, uneindeutiges Journal oder fehlgeschlagene Wiederherstellung können manuelle Klärung erfordern.

## Diagnose und manuelle Klärung

- **Kein Katalog** – Systemzeit, Zertifikatskette, DNS und HTTPS zu api.mullvad.net prüfen. Bei 429 abwarten. Den validierten Cache nicht ersetzen. Nach 72 Stunden sperrt der Worker neue Auswahl. Der laufende Tunnel bleibt bestehen.
- **Keine Kandidaten** – Länder, globale Ausschlüsse, äußere IP-Familie, inaktive Hosts und bisherige Server in der Vorschau vergleichen. Bei Multihop zusätzlich Exit-Filter, Multihop-Port, Ländertrennung und Betreiber prüfen. Keine Sperre wird für einen erzwungenen Wechsel übergangen.
- **Manuelle Prüfung erforderlich** – Unter **Routing und Kill Switch → A** die aktuelle Regelprüfung starten. Die [Hinweise je Familie](Routing.md#warum-eine-erneute-prüfung-nötig-sein-kann) mit dem Protokoll abgleichen. Nur tatsächlich geprüfte Befunde eintragen. Das Löschen des Verlaufs entzieht positive Freigaben.
- **probe_path oder preflight_failed** – [Routerquellen](Health.md) und tatsächlich geladene Regeln je Uplink kontrollieren. DNS-Fehler, nicht beweisbare Pfade und langsame Verbindungen sind allein kein Ausfallnachweis.
- **Störung, Abkühlzeit, manuelle Prüfung** – Status und letzte Zielbefunde abrufen. Statuswechsel erscheinen mit dem Programmbezeichner `mullvadrotator` und der Profil-UUID im Systemlog. Für vorhandene Alarmwege kann der Administrator die lokale Logüberwachung nutzen. Externe Meldungen erfordern ausdrücklich konfigurierte [Benachrichtigungen](Notifications.md).
- **Kritischer Vorgang** – Managementzugang und alle Sperrregeln beibehalten. Automatik des betroffenen Profils bleibt blockiert. Im isolierten Netz zuerst vollständige verschlüsselte Sicherung und Snapshot erstellen. Die UUIDs, drei nativen Peer-Werte, Laufzeitdaten und Zeitpunkte mit der letzten eigenen Änderung abgleichen. Nur auf der geschützten Konsole die zugehörigen lokalen Dateien prüfen. Keine Dateien oder Konfigurationen in Supportanfragen kopieren. Fremde Änderungen mit dem Administrator klären. Niemals IDs, Prüfsummen oder Journal manuell umschreiben. Bei strukturell defektem Zustand den vollständigen konsistenten VM-Snapshot wiederherstellen, einschließlich `/conf/mullvadrotator`. `configctl mullvadrotator recover` prüft alle Profile wie beim Start. Es kann offene Vorgänge und PQ-Neuaushandlungen starten. Als kritisch markierte Vorgänge bleiben zur gezielten Klärung gesperrt. Danach Übersicht, Verlauf und beide Tunnel abgleichen. Ein bloßes OK bestätigt nur die Annahme der Aktion.
- **Deinstallation** – Offene Vorgänge klären. Quantenresistenz ausschalten und den Wechsel bestätigen. Die Verbindung prüfen und die Automatik pausieren. Im Profil „Aktuelle Verbindung zurückgeben“ oder „Mit Baseline zurückgeben“ wählen und Erfolg kontrollieren. Erst dann bei Bedarf Profil entfernen und [Paketablauf](Build.md) befolgen. Ein späterer Restore aus einer nativen XML-Sicherung allein stellt die lokale Baseline und Nachweise nicht her.

## Wiederanlauf ab 0.6.5

Das Update behält das native Modell bei. Profil- und Peer-UUIDs, aktive Richtlinie, Entwurf, Pause, Sperrzeiten, Tagesbuchung, ursprüngliche MTU und bestehende Journale bleiben erhalten. Die Installation löst keinen Wechsel aus. Ein regulärer späterer Tick kann fällige Arbeiten übernehmen. Das Paket installiert den optionalen Helfer nicht. Nach einem Upgrade des Paketpaars kann eine ausdrücklich bestätigte lokale Integritätsprüfung erforderlich sein. Die blockierte PQ-Sitzung wird niemals automatisch auf normales WireGuard umgestellt.

### Schutz unbestätigt

1. Unabhängigen Verwaltungszugang sichern. Bis zur Klärung gefährdete Testgeräte isolieren. Auch bei einer als aktiv gespeicherten Sperre können geladene Regeln fehlen. Den gespeicherten Plan, den laufenden Filter, alle Uplinks und die Quellfamilien unter **Routing und Kill Switch** getrennt prüfen.
2. Ein offener Vorgang in `/conf/mullvadrotator/guard-<UUID>.json` sperrt abhängige Aktionen auch nach dem Verlust von `/var/run`. Er ist unabhängig vom WireGuard-Journal. Nach fehlgeschlagener Abschaltung lädt der Worker den alten Schutz nur bei belegtem eigenem Folgestand wieder. „Vorheriger Schutz wiederhergestellt“ bedeutet, dass die Abschaltung fehlgeschlagen ist. Bereits widerrufene Freigaben bleiben widerrufen.
3. Über **Schutz abgleichen** den angezeigten positiven Plan und die aktuelle Revision prüfen. Vor Bestätigung auch ausstehende native Firewall-Änderungen kontrollieren. Die Aktion kann den gesamten Filter neu laden. Sie konfiguriert keinen zweiten Tunnel und schreibt keine fremden LAN-Regeln. Bei abweichendem Eigentümer, geändertem Regelstand oder ungültigem Journal vor jedem weiteren Eingriff mit der Sicherung vergleichen. Niemals den Status durch Löschen des Journals zurücksetzen.
4. Regeln neu lesen, notwendige Nachweise für die jeweiligen Familien erneuern und den [Client- und Ausfalltest](Lab.md) wiederholen. Nur eine sicher abgelehnte Änderung bei erneut belegter identischer Regelwirkung bewahrt eine vorhandene gültige Freigabe. Ein alter Handshake genügt nicht.

### Entfallenes Ziel

Bei einem bestätigten Wechsel speichert das Plugin lokal die bisherigen Hostnamen und Hashes für Profil, Server, Peer, Instanz, Betriebsart, verwaltete Werte und Relay-Identitäten. Diese Zuordnung übersteht das Löschen der Messhistorie. Bei älteren Installationen müssen zusammenpassende frühere Erfolgs-, Prüf- und Zustandsdaten die Bindung belegen. Ohne Beleg oder bei widersprüchlichem Katalog bleibt der Sonderweg gesperrt. Die bisherigen Werte mit einer konsistenten Sicherung vergleichen. Bei Bedarf ein isoliertes VM-Abbild wiederherstellen und die Zuordnung dort klären.

Unter **Rotation** das bisherige Ziel kontrollieren und den Ersatz ausdrücklich auswählen. Eine Pause bleibt erhalten. Die öffentliche IP kann wechseln, Verbindungen können abbrechen. Die Prüfung verwendet den zulässigen Weg zum neuen Entry. Nur ein geprüfter Datenpfad mit erwartetem Exit und unverändertem Schutz gilt als Erfolg. Bei fehlender Bestätigung bleibt das Journal offen. Der Worker schreibt keinen entfallenen Server zurück.

Nach Behebung der Ursache kann ein Administrator in der isolierten VM den **einen** kritischen Vorgang an der lokalen Root-Konsole fortsetzen. Vorher Revision aus `status/index`, Profil-ID, geladenes Ziel, Sicherung und Zeitfenster prüfen. Ein gesperrtes Paar muss die Sperrzeit abwarten. Bei einer Wiederzuordnung muss der laufende Peer eindeutig feststehen. Ab 0.6.7 kann die Konsole das bereits gespeicherte Ziel unter wirksamer Clientsperre anwenden, wenn noch der belegte Vorgänger läuft. Ein verifiziertes PQ-Journal kann nach Sitzungsverlust die gesicherte Sitzung neu aushandeln. Bei anderen Vorgängen ist auch eine echte gezielte Rücknahme möglich.

```sh
/usr/local/bin/python3 -B /usr/local/opnsense/scripts/MullvadRotator/main.py resume-journal "$PROFILE_UUID" "$PROFILE_REV"
```

Erwartet wird `{"ok": true}`. Danach Befunde, Ausgänge und Kontrolltunnel erneut prüfen. Bei abweichenden nativen Werten, fremder Revision oder weiterhin ungeklärtem Schutz bleibt der Vorgang gesperrt. Dieser Konsolenweg ist keine HTTP-Aktion.

## Clientsperre bei Ersatz ohne Rücknahme

Ab 0.6.6 muss vor dem Wechsel zu einem ungeprüften Ersatz ohne zulässige Rücknahme der betroffene Client isoliert sein. Voraussetzung ist der gespeicherte Kill Switch für ein einzelnes Gerät mit einer festen IPv4-Adresse und je nach Richtlinie zusätzlich einer festen IPv6-Adresse. „Nur IPv4“ erfasst keinen IPv6-Verkehr. Ein mehrdeutiger Quellbereich, eine zusätzliche Privacy-Adresse oder ein zweiter möglicher Zugang des Geräts kann nicht durch diese Regeln geschützt werden. Das Gerät dann unabhängig isolieren. Für die Bedienung einen separaten Administrationsrechner verwenden. Ausstehende native Regeländerungen vor dem Auftrag klären, weil die Aktion den Filter neu lädt.

1. Vor dem Peer-Wechsel speichert der Worker unter `/conf/mullvadrotator/gate-<UUID>.json` eine atomare Sperrmarkierung mit Version, Vorgangskennung, LAN, Gerät, fest gebundenen Adressen, Phase und Prüfsumme. Der Filter-Hook erzeugt bei jedem regulären Filteraufbau einschließlich Boot in der Phase `hold` frühe Block-Quick-IN-Regeln für jede geschützte Familie. Er blockiert Pakete vom Client am zugeordneten LAN und neue eingehende Pakete zum Client. Dadurch können auch keine neuen rückwärts nutzbaren States entstehen. Bei defekter Markierung fordert der Hook die Sperre anhand der separat gespeicherten Clientbindung weiter an.
2. **Während der Sperre sind am betroffenen Gerät auch über die Firewall erreichbare lokale Dienste und DNS unterbrochen.** Verkehr innerhalb desselben Layer-2-Netzes passiert die Firewall gegebenenfalls gar nicht. Der Kontrollclient und die Routerprobe über die gebundene Tunneladresse bleiben unabhängig. Die vorhandenen WAN-Sperren bleiben aktiv. Es gibt keine pauschale Ausnahme.
3. Der Worker prüft PF-Status, Filterreihenfolge, Interfaces, Quelltabellen, WAN-Sperren, NAT und Probeweg erneut. Nur die vollständigen exakt zugeordneten Zusatzregeln sind vom Vergleich mit der vorigen Freigabe ausgenommen. Anschließend prüft er die State-Tabelle einschließlich übersetzter Adressen. Nur eindeutig vom gebundenen Client ausgehende States werden einzeln mit State-ID und Creator-ID beendet. Mehr als 128 Treffer, fremd initiierte Verbindungen zum Client, unvollständige Ausgaben, instabile Zähler oder verbliebene States verhindern den Peer-Wechsel. Keine globale Löschung durchführen.
4. Eine gesperrte Automatik oder ein gespeicherter Kill Switch allein belegen keine wirksame Clientsperre. `gate_status=loaded` erfordert den passenden geladenen Filter und die Prüfung der States. `absent` zeigt keine zusätzliche offene Sperre an. Bei `unconfirmed`, `gate_scope`, `gate_states` oder `gate_unconfirmed` den Client unabhängig isoliert halten. Über die lokale Administration die geladene Reihenfolge, jede Adressfamilie und jeden Uplink prüfen. Unter **Firewall → Diagnose → States** nur die betreffenden Verbindungen untersuchen. Nach Klärung den passenden offenen Vorgang an der Konsole fortsetzen. Der [Praxistest](Lab.md) bleibt erforderlich.
5. Nach dauerhafter Bestätigung des neuen Ziels wechselt die Markierung zu `opening`. Nach erneutem Filteraufbau müssen die Zusatzregeln fehlen und der normale Schutz weiter wirksam sein. Eine vor der ersten Peer-Änderung abgebrochene Vorbereitung kann die Sperre bei belegtem unverändertem Zustand ebenfalls zurücknehmen. Eine ungeklärte Freigabe bleibt als offener Vorgang sichtbar. Keine Markierung von Hand löschen.

Bei einem Update mit passendem Hook bleibt die Markierung außerhalb des Pakets erhalten. Offene Vorgänge vor jeder Wartung klären und den Client bis zum Abschluss unabhängig absichern. Eine ältere Version kennt die Markierung nicht. Bei der Deinstallation meldet der Pakethook eine offene Sperre als Fehler. `pkg` kann Skriptfehler je nach Betriebsart ignorieren. Eine Deinstallation oder Rückstufung bei offenem Vorgang kann deshalb den Schutz beim nächsten Filterladen entfernen.

## Upgrade und offene Vorgänge in 0.6.6

Vor dem Upgrade Konfiguration und das vollständige private Verzeichnis unter `/conf/mullvadrotator` verschlüsselt sichern. Einen unabhängigen Verwaltungszugang testen. Laufende Aufträge fertigstellen, unklare Zustände isolieren und nach Möglichkeit vorher klären. Keine Rückstufung mit offenen Nachweisen, Clientsperren oder Journalen. Ältere Worker verstehen neue Phasen und Sicherheitsinformationen nicht. Für eine Rückkehr eine zusammengehörige VM-Sicherung von System, Konfiguration und privaten Zuständen offline wiederherstellen und den Schutz erneut nachweisen.

**Übernahme.** Das native Profilmodell, die Relay-Modi und das PQ-Protokoll bleiben bestehen. Die Installation selbst rotiert nicht und beschafft keinen Helfer. Bei Verwendung eines paketverwalteten PQ-Helfers beide Pakete aus derselben verifizierten Ausgabe installieren. Vor Wiederaufnahme unter **VPN → Mullvad Rotator → Profile → Quantenresistenz → Paket erneut prüfen** die Paketbindung bestätigen. Bei fehlender oder fehlerhafter Installation den [Reparaturweg](Helper.md) nutzen. Eine bestehende kryptografische Sitzung genügt als Paketnachweis nicht.

| Speicherbereich | Verhalten |
|---|---|
| Dauerhafter Profilzustand | `client_checks` Version 1 übernimmt noch vorhandene negative Clientbefunde vor der ersten Kürzung. GET berechnet nur die Anzeige. Der nächste geeignete gesperrte Schreibvorgang sichert die Übernahme auch für pausierte Profile. Es gelten höchstens 128 offene Kontextbindungen. Beschädigung oder Überlauf sperren die Freigabe. |
| Dauerhafter Profilzustand | `sample_v1` merkt den Messfortschritt je Kontext. Das Löschen der Anzeige bewahrt den Betriebszustand. Die Tagesbuchung und die Reparaturzähler gelten auch bei abgebrochenem Wechsel weiter. |
| Dauerhafter Abschluss | `critical_tx` ordnet den Fehler dem Vorgang zu. `closed` bindet das letzte abgeschlossene Journal an Peer, Revision und Budget. Erst nachdem dieser Abschluss gespeichert ist, darf das Journal verschwinden. |
| Getrennte Dateien unter `/conf/mullvadrotator` | `guard-<UUID>.json` beschreibt einen Filtervorgang. `journal-<UUID>.json` bindet die Peer-Änderung. `gate-<UUID>.json` fordert die besondere Clientsperre beim Filteraufbau an. Bei zwei offenen Journalen kann nur eine nachweislich abgeschlossene identische Schutzbestätigung vor dem Peer-Vorgang bereinigt werden. Einen echten Widerspruch anhand einer intakten Sicherung klären. |
| Flüchtige Daten | Zeitmessung und Besitz des Workers, Vorschau, Zähler und Sitzungszuordnung können nach Neustart fehlen. Eine lokale Warnung wird aus einem noch offenen Vorfall wiederhergestellt. Ein erneuter Seitenaufruf löst keine Reparatur aus. |

Bereits vor dem Upgrade verdrängte oder gelöschte Befunde sind nicht rekonstruierbar. Bei unklarer Historie die geschützten Geräte unabhängig isolieren, die Regeln nachlesen und den [geführten Client- und Ausfalltest](Lab.md) je Gerät, Szenario und Familie wiederholen. Einen offenen Fehler nur mit dem passenden aussagekräftigen Retest auf dem betroffenen Pfad klären. Danach die erforderliche manuelle Konfigurationsprüfung wiederholen. Bei beschädigter Nachweisdatei eine intakte Sicherung verwenden. Keine Freigabe durch Dateilöschung erzeugen.

### Entscheidungsgrundlagen für die Wiederaufnahme ab 0.6.7

Vor jeder Aktion prüft der Worker erneut, ob Journal, Profilrevision, Instanz, gebundener Peer und gespeicherter Schutz zusammenpassen. Sobald das Journal die native Revision enthält, gilt sie auch für normale Wechsel ohne zusätzliche Clientsperre. Bei verlorener Schreibantwort rekonstruiert der Adapter die vorige Revision auf einer privaten XML-Kopie. Dabei ersetzt er nur die drei geänderten Peer-Felder. Jede weitere relevante Abweichung stoppt den Vorgang. Eine positive Statusanzeige erteilt keine Berechtigung.

| Phase und gespeicherter Peer | Nachgewiesene Laufzeit | Sperre, Budget und nächster Schritt |
|---|---|---|
| `prepared`, Vorgänger unverändert | Vorgänger | Ohne Peer-Änderung abschließen. Bereits gebuchte Versuche bleiben verbraucht. Bei abgebrochenem Ersatz bleibt der frühere Vorgang unter seiner Sperre offen. |
| `prepared` nach verlorener Antwort oder `written`, Ziel gespeichert | Vorgänger oder Ziel | Native Revision prüfen. Nur der bestätigte Vorgänger oder das eigene Ziel erlauben die Fortsetzung. Ein gespeichertes Ziel gilt erst nach Anwendung und erfolgreicher Prüfung als aktiv. |
| `applied` oder vor dem Zurückschreiben in `rollback`, Ziel gespeichert | Eigener Peer | Zulässigkeit des Vorgängers im aktuellen Katalog und Paarsperren prüfen. Ist die Rücknahme unzulässig, Clientsperre anfordern und in PF prüfen. Erst danach dasselbe Ziel erneut prüfen oder einen anderen Ersatz ausdrücklich bestätigen. |
| `rollback` nach verlorener Antwort oder `reverted`, Vorgänger gespeichert | Ziel oder Vorgänger | Den weiterhin zulässigen Vorgänger nur bei Bedarf anwenden. Vor Abschluss den Rückweg prüfen. |
| `parked` oder `resuming` | Belegter inaktiver PQ-Platzhalter oder gebundene Sitzung | Clientsperre halten. Für eine neue Sitzung den Helfer prüfen. Für ein anderes zulässiges Ziel einen neuen Versuch bestätigen. |
| `verified` oder `opening`, Ziel gespeichert | Gebundenes Ziel | Unklare Öffnung zunächst wieder absichern. Erst nach aktueller Prüfung von Peer, Tunnel, vorgeschriebenem Prüfweg, Exit und Filter freigeben. |
| `restored` oder passende dauerhafte Abschlussquittung | Zugeordneter Endzustand | Zuordnung und Budget erneut abgleichen. Nur den ausstehenden Abschluss nachholen. |

Fehlt der Nachweis für die Laufzeit, eine bereits gespeicherte Revision, das Reparaturbudget oder den zuständigen Vorgang, bleibt das Journal erhalten. Eine angeforderte Sperre und eine vorhandene Markierung sind jeweils **kein Nachweis für die Filterwirkung**. Bei fehlendem Nachweis den Testclient unabhängig isolieren. Während einer unterbrochenen Öffnung kann das Gerät bereits Verkehr senden. Erst die erneute Prüfung im Labor erlaubt das Aufheben der unabhängigen Isolation.

Ein offener Wiederzuordnungsversuch aus 0.6.5 kann noch ohne temporäre Clientsperre vorliegen. Bei einer teilweisen Übernahme durch 0.6.6 kann die Sperre bereits angelegt sein, während die Zuordnung zum kritischen Vorgang fehlt. Die Konsole ordnet ausschließlich einen eindeutig belegten fehlgeschlagenen Versuch dem zugehörigen Journal zu. Dafür müssen unter anderem der letzte bestätigte Peer, die Fehlerhistorie, die ursprüngliche Buchung, die aktive Konfiguration und das laufende Ziel übereinstimmen. Die frühere native Revision lässt sich bei diesen Altdaten nicht nachträglich beweisen. Bei der Übernahme bindet der Worker den aktuellen Stand. Eine erfolglose erste Exit-Prüfung lässt Sperre und Zuordnung für die nächste Prüfung bestehen. Fehlen die historischen Belege oder widersprechen sie sich, die unabhängige Isolation beibehalten und den letzten vollständigen, konsistenten VM-Stand untersuchen.

### Wenn Clientbefund und Peer-Journal gleichzeitig offen sind

Ein erforderlicher Retest für den aktuellen Pfad sperrt auch die Wiederaufnahme. Während ein Peer-Journal offen ist, lehnt der Worker neue Regelprüfungen und Clientprotokolle mit `recovery_required` ab. Das verhindert nachträgliche Freigaben mitten im Vorgang. Es gibt dann keinen direkten Retest in der Oberfläche. Betroffene Clients unabhängig isoliert lassen und eine nachweislich intakte, zusammengehörige Sicherung vor dem Vorgang offline wiederherstellen. Fehlt diese, den Vorfall mit der zuständigen Administration klären und gesperrt bleiben. Erst nach Klärung und ohne offenes Journal die Clienttests und das Review wiederholen. Einen unabhängigen Altbefund auf einem anderen Pfad bewahrt auch ein zulässiger Wiederanlauf.

### Bedienung der lokalen Wiederherstellung

Ausschließlich als Administrator über eine unabhängige lokale Konsole vorgehen. Die Shell-Variablen für Profil-ID und aktuelle Revision aus der eigenen gesicherten Statusansicht übernehmen. Geladenen Peer, aktive Instanz, ursprünglichen Schutz und betroffene Clients abgleichen. Der Katalog muss frisch sein. Bei unbestätigter Sperre die Clients zuerst physisch oder über die isolierte Laborumgebung trennen. Keine fremden PF-States, Konfigurationen oder Schlüssel in Diagnoseausgaben kopieren.

1. Bei einem vorübergehenden Problem zuerst die Ursache beheben, etwa die Verfügbarkeit des Exit-Prüfdiensts oder die Paketprüfung. Für dasselbe Ziel den oben beschriebenen Befehl `resume-journal` verwenden. Die reine Nachprüfung bucht keinen neuen Versuch. Nachgewiesene Paarsperren abwarten. Bei einem veralteten 0.6.5-Journal ohne Clientsperre den betroffenen Client bis zum Abschluss unabhängig isoliert halten.
2. Ist der bereits angewandte Ersatz unbrauchbar, kann die lokale Konsole bei belegter Zwischenkonfiguration eine neue, einmalige Auswahl anfordern. Bei einem anderen offenen Vorgang ist dieser Weg gesperrt. `inspect-journal` zeigt den gebundenen Stand und die gescheiterten Hostnamen. Die lokale Bestätigung gilt nur für dieses Profil, diese Revision, dieses Journal und diesen Katalog. Einen zulässigen Host je aktiver Rolle aus der Serverliste wählen. Ein neuer Versuch kann die öffentliche IP ändern, beendet gegebenenfalls laufende Verbindungen und zählt zum Reparaturlimit. Bei unerwarteten Werten abbrechen.

```sh
tool=/usr/local/opnsense/scripts/MullvadRotator/main.py
/usr/local/bin/python3 -B "$tool" inspect-journal "$PROFILE_UUID" "$PROFILE_REV"
# CHALLENGE und CATALOG lokal aus genau dieser Antwort übernehmen.
# ENTRY und bei Multihop EXIT auf die gewählten Katalog-Hostnamen setzen.
set -- "$ENTRY"
if [ -n "${EXIT:-}" ]; then set -- "$@" "$EXIT"; fi
/usr/local/bin/python3 -B "$tool" replace-journal "$PROFILE_UUID" "$PROFILE_REV" "$CHALLENGE" "$CATALOG" "$@" --confirm
```

3. Nur beim Altfehler `wg_device_missing` ohne Journal und wieder verfügbarer ursprünglicher Instanz ist diese gezielte Neubewertung vorgesehen. Die Freigabe setzt passende eigene, letzte bestätigte Werte, wirksamen Schutz und eine nachweisbare Zuordnung voraus. Bei einem noch gültigen Relay muss auch der aktive Pfad überzeugen. Bei einem nachweislich entfallenen Ziel folgt anschließend die separate Wiederzuordnung in der GUI. Andere Fehler und ungeklärtes Eigentum bleiben gesperrt.

```sh
/usr/local/bin/python3 -B /usr/local/opnsense/scripts/MullvadRotator/main.py review-critical "$PROFILE_UUID" "$PROFILE_REV" wg_device_missing --confirm
```

Nach jedem Schritt das JSON-Ergebnis lesen, Übersicht neu laden und Kontrolltunnel, effektive MTU, PQ-Zuordnung, neuen Ausgang, normale WAN-Sperren und Testgerät getrennt prüfen. Erst nach dokumentierter Prüfung die unabhängige Isolation beenden. Bei `journal_changed`, `revision_conflict` oder `external_change` die Unterbrechung anhand der Sicherung untersuchen. Niemals eine alte Bestätigung wiederverwenden.

## Paketwartung ab 0.6.7

Die Vorab-Hooks sperren neue Aufträge und warten auf laufende Worker. Bei offener Clientsperre warnt der Ausbau. Der Paketmanager kann trotz dieser Warnung fortfahren. Solange der Ausgang unklar ist, bleiben Tick, Startwiederherstellung und Schreibvorgänge blockiert. Die Wartungsmarke überdauert den Verlust flüchtiger Daten. Sie hat keine Zeitfreigabe und beweist keine Paketfilterwirkung. Ein erfolgreicher Ersatz schließt seine eigene Wartung ab. Ein fehlgeschlagener Nachlauf muss zuerst geklärt werden.

1. Unabhängige Konsole verwenden und betroffene Clients außerhalb der Firewall isolieren. Die Anzeige des Paketmanagers, Protokoll und laufende Prozesse prüfen. Bei laufendem, teilweise abgeschlossenem oder unbekanntem Ausbau gesperrt bleiben. Bei fehlenden Dateien zum vollständigen gesicherten VM-Stand zurückkehren. Bei entferntem Plugin fehlt dessen Schutz beim nächsten Filteraufbau.
2. Nur wenn der Ausbau nachweislich abgebrochen wurde und das bisherige Paket vollständig installiert blieb, als root die ursprüngliche Version, Herkunft und Integrität prüfen. Das Beispiel gilt exakt für 0.6.7. Bei anderer Version deren Verfahren verwenden.

```sh
pkg info os-mullvad-rotator
pkg check -s os-mullvad-rotator
```

3. Bei passendem Ergebnis und administrativ bestätigtem Abbruch den folgenden Befehl einzeln ausführen. Er verlangt exklusiven Zugang, eine eigene Ausbaumarke, einen ruhenden Paketmanager und ein unverändertes geprüftes Paket. Er protokolliert die Bestätigung lokal. Beim Fehlschlag gesperrt bleiben. Weder fremde Marken noch Journale bearbeiten.

```sh
/usr/local/bin/python3 -B /usr/local/opnsense/scripts/MullvadRotator/main.py resume-package 0.6.7 --confirm-aborted
```

   Gab es schon vor dem Ausbau eine Wartungsmarke, bleibt auch nach Verlust des Laufzeitverzeichnisses eine eigene Sperre bestehen. Der obige Befehl reicht dafür nicht. Den ursprünglichen Besitzer und den Abschluss seines Vorgangs unabhängig nachweisen. Nur wenn auch dessen Marke nicht mehr vorhanden ist, bei belegtem Abbruch und intaktem Paket zusätzlich `--confirm-prior-ended` an den Befehl anhängen. Ohne diesen Nachweis zum zusammengehörigen Snapshot zurückkehren.

4. Nur bei `ok=true` ist die Paketwartung beendet. Schon der nächste Cron-Tick kann fällige Aufträge starten. Deshalb vorher externe Isolation sicherstellen und die Profile möglichst bereits vor dem Paketvorgang pausieren. Die Paketbestätigung schließt kein Peer-Journal und bestätigt kein PQ-Paket. Offene Vorgänge wie oben unter unabhängiger Kontrolle klären. Nach zwei Starts die geladenen Sperren und [alle Clientpfade](Lab.md) prüfen.

Bei der Migration übernimmt `client_checks` Version 2 noch vorhandene Fehler vor dem ersten Kürzen. Alte zusammengefasste Nachweise können den ursprünglichen Pfad nicht immer eindeutig belegen. Den angezeigten Retest je Gerät, Szenario und Familie ausführen. Bei beschädigter Historie bleibt die Freigabe gesperrt. Eine intakte Sicherung verwenden. Keine fehlenden Belege konstruieren.

### Package maintenance

Isolate clients separately and use an independent console. A failed pre-removal hook may be ignored. Never infer filtering from a paused worker or remove a maintenance marker. Keep clients offline during removal, replacement, reboot or an uncertain transaction. If files are missing, recover the complete snapshot with its matching configuration and private state. Removal can disable client protection at the next filter reload.

Only after independent evidence of an aborted removal with the original package intact, check the package history, running processes, origin, version and checksums as root. The `pkg info`, `pkg check` and explicit `resume-package` commands above apply to 0.6.7. Read each result before continuing. If another owner had already started maintenance, confirm the prior operation ended independently. Only after its marker has gone and the aborted package change is verified, append `--confirm-prior-ended`. Otherwise keep clients isolated and restore the complete snapshot. A successful confirmation is logged and allows future scheduled work. It leaves peer journals and client protection unchanged. Check every uplink, both IP families and the actual running peer. Resolve pending recovery with the current profile revision from the local console. Recheck the authorized PQ package separately. Repeat each requested client test on the affected path before enabling automation. Restore a consistent backup for corrupt evidence.

If an outstanding client test blocks a pending peer journal, the worker also refuses new audit and record actions. Keep clients independently isolated. Recover a verified full snapshot from before the operation or escalate to the responsible administrator. Never forge a retest or delete the journal. Repeat client checks after the journal is resolved.

For acceptance follow the [isolated lab procedure](Lab.md). Verify both boots, control traffic and independent management before ending isolation.

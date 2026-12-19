# Benachrichtigungen

[English quick start](#english-quick-start) · [Watchdog](Health.md) · [API](API.md)

## Im Profil einschalten

1. Unter **VPN → Mullvad Rotator → Benachrichtigungen** das Profil und die gewünschten Kanäle auswählen. Neue und aktualisierte Profile ohne Einstellungen haben keine aktiven Kanäle. Das lokale Systemprotokoll bleibt für betriebliche Fehler und Zustandswechsel aktiv.
2. **Störung**, **Erholung** und bei Bedarf **Bestätigte Rotation** auswählen. Die optionale Zusammenfassung arbeitet unabhängig von diesen drei Ereignissen. Die Statusglocke von OPNsense benötigt keine externe Verbindung.
3. Den Entwurf speichern. Bei einem bereits aktivierten Profil **Benachrichtigungen ohne Tunnelwechsel übernehmen** bestätigen. Wurde zum Beispiel auch der [Zeitplan](GUI.md#zeitplan-ohne-serverwechsel-ändern) geändert, bietet der Rotator ab Version 0.6.2 **Einstellungen und Benachrichtigungen ohne Tunnelwechsel übernehmen** an. Eine Pause bleibt in beiden Fällen bestehen. Für die Ersteinrichtung oder Änderungen an Filtern, Routing oder Tunnelmodus zuerst Routing und Vorschau prüfen. Ein bestätigter Serverwechsel kann bestehende Verbindungen unterbrechen.
4. Über **Testbenachrichtigung senden** die angezeigten aktiven Kanäle bestätigen. Die Schaltfläche verwendet immer die aktiven Einstellungen. Ein manueller Test ist auch während einer Pause mit Konfigurationsrecht möglich. Er löst keinen Tunnelwechsel aus. Zwischen zwei Tests liegen mindestens 60 Sekunden.
5. Die Zeile mit Zeitpunkt, Ereignis, zugestellten und fehlgeschlagenen Kanälen prüfen. Ein HTTPS-Erfolg belegt die Annahme durch den Dienst. Die Anzeige auf einem Endgerät ist separat zu kontrollieren.

| Anlass | Auslöser |
| --- | --- |
| Störung | Abschließender negativer, eingeschränkter oder unklarer Watchdog-Befund oder ein fehlgeschlagener Wechsel. Der Grund kennzeichnet auch fehlende Nachweise und abgelehnte Vorgänge. Ein Hinweis beweist keinen Tunnelausfall. |
| Erholung | Gesunder Watchdog-Befund oder bestätigter Wechsel nach einer offenen Störung. Auch eine erfolgreiche Reparatur innerhalb eines Zyklus wird gemeldet. Die gegebenenfalls angezeigte Zeit läuft ab der ersten Meldung. Die tatsächliche Ausfalldauer kann abweichen. |
| Bestätigte Rotation | Erfolgreich geprüfter Serverwechsel. Eine gleichzeitige Erholung hat Vorrang. |
| Zusammenfassung | Täglich oder montags ab 08:00 Uhr lokaler Firewallzeit. Ausgewertet wird das letzte abgeschlossene Intervall seit 08:00 Uhr des Vortags oder des vorherigen Montags. Die Zahlen enthalten bestätigte Wechsel, bestätigte Reparaturen und Fehlereinträge im verfügbaren, begrenzten Verlauf. Mehrere Einträge können auf denselben Vorfall zurückgehen. |

Vorschau, Messung, manuelle Routingprüfung und **Nur prüfen** versenden keine Nachrichten. Pausierte Profile erzeugen keine automatischen Benachrichtigungen. Wiederholte identische Probleme werden bis zum Zustandswechsel unterdrückt. Eine andere Ursache kann erneut gemeldet werden. Zeitumstellung, Neustart und eine zurückgesetzte Uhr erzeugen keine Serie nachgeholter Zusammenfassungen. Ein vorrangiger Rotationsauftrag kann die Zusammenfassung verschieben.

Ab 0.6.6 kann eine fällige, wegen eines unbrauchbaren Katalogs ausgefallene Tagesrotation eine eigene **Störung** melden. Voraussetzung sind eingeschaltete Problembenachrichtigungen und kein weiterer automatischer Abruf an diesem Tag. Der Dienst meldet dies einmal je Profil und betroffenem Kalendertag. Die Katalogwarnung bleibt von Watchdog und Tunnelschutz getrennt. Sobald wieder ein gültiger Katalog vorliegt, löscht der Dienst diese lokale Warnung. Ein erfolgreicher Abruf löst keine externe Meldung über einen bestätigten Tunnel aus.

## OPNsense-Statusglocke

Ab 0.6.16 gilt die Zuordnung auch beim Übernehmen eines Entwurfs. Meldet die Prüfung einen fehlenden oder geänderten aktiven Peer, kann eine bestätigte Neuzuweisung den Vorfall beim nächsten Abgleich schließen. Eine Fehlermeldung allein zum gewählten Ziel reicht nicht aus. Während einer Pause löst die Bereinigung keine weitere Zustellung aus.

Ab 0.6.15 kann auch eine manuelle oder geplante Aktion einen Fehler des aktiven Servers feststellen. Beim bestätigten Ersatz prüft der Dienst den alten und neuen Peer. Ein Fehler allein am gewählten Ziel reicht dafür nicht aus.

Vor dem atomaren Austausch der Glocke ordnet der Dienst die vorbereitete Datei der Filteränderung zu. Das gilt auch beim Wiederaufbau. So kann er nach einem Prozessabbruch erkennen, ob noch die frühere Warnung oder schon die neue sichtbar ist. Eine fehlende Zustellbestätigung bleibt unbekannt. Die Bereinigung sendet keine zweite Meldung. Bei einem unter 0.6.13 direkt fortgesetzten Vorgang kann die zugehörige alte Warnung auch nach einem weiteren Wechsel verschwinden.

Ab 0.6.14 bindet der Watchdog bereits die erste Relay-Warnung an das Profil und den bestätigten Peer. Beim Abgleich müssen der alte und der neue Peer zum bestätigten Wechsel passen. Bei einer Pause oder einer nachgeholten Bereinigung erfolgt kein zusätzlicher externer Versand. Ein neuer Vorfall erhält seine eigene Zuordnung.

Fehlt beim Filterabschluss die Dateiversion, zählt der Nachweis vom Schreiben oder Wiederaufbau der Glocke. Gleicher Meldungstext und gleiche Uhrzeit reichen dafür nicht. Ohne eindeutige Zuordnung kann die Warnung sichtbar bleiben. Eine übernommene Journalwarnung bleibt auch nach einer weiteren Rotation dem ursprünglichen Vorgang zugeordnet, bis die lokale Bereinigung gelingt.

Ab 0.6.13 ordnet der Dienst die zwischen zwei Wechselversuchen gemeldete Relay-Störung dem bisherigen Peer zu. Erst wenn Profil, Vorgang, bisheriger Peer und bestätigter Ersatz zusammenpassen, kann er die lokale Warnung auch bei Pause entfernen. Der Abschlussbeleg behält die Zuordnung, wenn ältere Verlaufseinträge ablaufen. Ein unabhängiger Timeout bleibt sichtbar. Ein lokaler Abgleich löst keine weitere externe Entwarnung aus.

Stellt sich die Uhr während einer Filteränderung zurück, kann die Bereinigung bis zur ursprünglichen Ereigniszeit warten. Der Dienst verarbeitet ältere Belege mit umgekehrter Zeitfolge nur bei passender Prüfsumme, Profilkennung, Transaktion, Ereigniszeit und separat vermerkter Dateiversion. Ohne eindeutige Zuordnung bleibt die Warnung bestehen. Ein zuvor offener Timeout behält seinen ursprünglichen Zeitpunkt.

Bei einem bestätigten Konsolenersatz vor dem ersten Tick merkt sich der Dienst die ursprüngliche Journalkennung auch über mehrere Versuche hinweg. Damit kann er eine [erhaltene Glocke aus 0.6.11](Build.md#reproduce-the-retained-0611-bell) zuordnen. Scheitert der Ersatz, bleibt die Warnung aktiv. Die Übernahme ändert den ersten Zustellbefund nicht.

Beim Wiederaufbau einer offenen Filterwarnung erhält die Glocke eine neue Dateiversion. Ab 0.6.12 speichert der Dienst dazu unter `/var/run/mullvadrotator/rebuilt-guard-<Profil-UUID>.json` eine flüchtige Prüfsumme über Profil, Filtervorgang, Zeitpunkt und Dateiversion. Sie ermöglicht die spätere Zuordnung bei einem vorübergehend unlesbaren Abschlussbeleg. Der ursprüngliche Zustellvermerk und der Meldungstext bleiben unverändert. Der Dienst entfernt die Prüfsumme beim Abschluss der Bereinigung oder beim Leeren des Verlaufs.

Ab 0.6.12 behält ein ausführbarer, fälliger Zeitwechsel Vorrang. Sonst erhält der fällige Watchdog vor Kataloghinweisen und Zusammenfassungen den ersten freien Profiltakt. Bei minütlicher Ausführung von Cron sind das höchstens 60 Sekunden ab Fälligkeit oder Freigabe. Die Grenze gilt für das Einreihen bei gültiger Profilrevision und freien Sperren. Laufende Aufträge, offene Schutzvorgänge und die Dauer der Prüfung kommen gegebenenfalls hinzu. Nach der Prüfung kann der Dienst eine noch fällige Meldung separat einreihen. So erhalten auch Profile mit einminütigem Prüfintervall ihre Zusammenfassungen.

Ist ein Zustellvermerk unlesbar oder lässt er sich nicht speichern, unterbleibt der externe Aufruf. Der nächste Abgleich berücksichtigt nur noch gültige, bisher unbehandelte Meldungen. Bei wiederholten Fehlern Speicherplatz, Zugriffsrechte und Systemprotokoll prüfen. Ein erneuter Versuch, den Verlauf zu leeren, ist erst sinnvoll, wenn alle betroffenen Dateien identifizierbar sind. Bleibt die Identität nach einer Wiederholung unter der Profilsperre unklar, bricht der Dienst vor dem Speichern der Verlaufsänderung ab.

Nach einem fehlgeschlagenen Serverwechsel prüft der Dienst, ob der betreffende Versuch vor dem Schreiben des Peers nachweislich beendet und die temporäre Clientsperre aufgehoben wurde. Erst ein späterer bestätigter Erfolg kann die zugehörige Störungsmeldung ablösen. Ein offener Schutzvorgang bleibt vorrangig. Bei aufeinanderfolgenden Filteränderungen merkt sich der Dienst die noch sichtbare frühere Warnung. Vor dem Wiederaufbau einer übernommenen Journalwarnung aus 0.6.10 sichert er die Kennung des geprüften ursprünglichen Vorgangs. Weder der Wiederaufbau noch die spätere Bereinigung verschickt eine weitere Nachricht.

Ab 0.6.11 prüft der Dienst unter der Profilsperre auch dann auf ausstehende Bereinigungen, wenn das Profil pausiert, freigegeben oder die lokale Anzeige abgewählt ist. Er behandelt die Profilglocke und die Katalogglocke getrennt. Wer nur den lokalen Kanal abschaltet, behält die laufenden Vorfälle für die anderen Kanäle. Das Abschalten beweist keine Erholung. Eine während der Abwahl erfolgte externe Entwarnung wird beim Wiedereinschalten nicht nachträglich als lokaler Hinweis zugestellt.

Beim Leeren des Verlaufs speichert der Dienst mit der Änderung, welche Dateien zu diesem Zeitpunkt vorhanden waren. Neu geschriebene Dateien bleiben erhalten. Nach dem Entfernen eines Profils prüft der Dienst einen ausstehenden Löschauftrag erneut gegen das aktuelle Modell. Ein gescheiterter Modellabruf belegt keine Entfernung.

Eine laufende Störung behält ihre lokale Kennung auch bei vielen Ursachenwechseln und verlorenen Schreibbestätigungen. Beginnt vor der Bereinigung ein weiterer Vorfall, erhält er eine eigene Nummer und eine eigene Startzeit. Die Zuordnung wird nur lokal gespeichert. Während eines offenen Schutz- oder Wiederherstellungsvorgangs hat dessen Warnung Vorrang. Nach dem Abschluss kann die weiterhin offene Watchdog-Warnung mit ihrer ursprünglichen Zeit zurückkehren. Die lokale Bereinigung löst weder einen erneuten Versand noch eine Änderung am Tunnel oder an den Filterregeln aus.

Bei vollständigem Speicherverlust können die Zuordnung und das Ergebnis eines bereits begonnenen Versands fehlen. Ohne nachvollziehbaren Abschluss bleibt eine verwaiste Warnung unter Umständen sichtbar. Dann den Profilzustand und die Speichermedien prüfen. Die [Abnahmeschritte](Lab.md#abnahme-0611) unterscheiden Modelltests und reale Upgrades.

Ab 0.6.10 speichert der Dienst beim bestätigten Ende einer Störung die noch ausstehende Änderung der lokalen Glocke mit dem Abschluss in `notified-<Profil-UUID>.json`. Scheitert das Schreiben oder Löschen, gleicht der Dienst die Warnung beim nächsten Zeittakt erneut mit dem abgeschlossenen Vorfall ab. Bei aktivierter Entwarnung erscheint der ursprüngliche Erholungszeitpunkt. Bei abgewählter Entwarnung verschwindet die betroffene Warnung. Eine neuere Störung hat Vorrang.

Der Abgleich versendet nichts extern und erhält das Ergebnis des ersten Zustellversuchs. Ist die flüchtige Glocke nach einem Neustart bereits verschwunden, entfällt die ausstehende Bereinigung. Meldungen über offene Probleme verfallen weiterhin nicht nach 24 Stunden. Für eine bereits vor dem Update verwaiste Warnung fehlt unter Umständen der Abschlussbeleg. In diesem Fall den tatsächlichen Profilzustand prüfen.

Ab 0.6.9 trennt der Dienst den bestätigten Filterabschluss von der lokalen Bereinigung. Bei einem Fehler hält `/conf/mullvadrotator/closed-guard-<Profil-UUID>.json` Profil, Wiederherstellungskennung und Zeitpunkte mit Prüfsumme fest. Beim nächsten Abgleich oder Start prüft der Dienst diesen Beleg unter der Profilsperre. Er lässt einen offenen Filtervorgang und andere Transaktionen unangetastet. Eine noch offene Watchdog-Störung erscheint wieder zur ursprünglichen Zeit, wenn lokale Störungsmeldungen weiter aktiv sind und das Profil läuft. Der Abgleich ändert keine Filter und versendet keine Nachrichten. Scheitern Bereinigung und Belegspeicherung zugleich, kann ein falscher Hinweis verbleiben. Ohne Zuordnung lässt sich der Abschluss nachträglich nicht sicher ableiten. Speicher und tatsächlichen Schutz prüfen.

Nach gespeicherter Versuchsmarkierung kann ein Fehler an der Glocke die gewählten externen Kanäle im selben Aufruf nicht mehr verhindern. Die Anzeige nennt nur die Ergebnisse angeforderter Kanäle. Scheitert die Markierung, unterbleibt der externe Aufruf. Scheitert die abschließende Speicherung, bleibt die Zustellung ungewiss. Ein unabhängiger neuer Vorfall erhält einen eigenen Versuch.

Ab 0.6.8 gleicht der Dienst die Katalogwarnung und den offenen Filter- oder Peer-Vorgang nach einem Neustart getrennt ab. Ist der Katalog unlesbar, veraltet oder beschädigt, bleibt die Warnung offen. Nur ein geprüfter, nutzbarer Katalog beendet diesen Vorfall. Ein Fehler beim Lesen, Schreiben oder Entfernen einer Glocke hindert den Dienst nicht daran, die andere zu prüfen. Beim nächsten erfolgreichen Abgleich erscheinen offene lokale Warnungen mit ihrem ursprünglichen Zeitpunkt. Dabei erfolgt kein erneuter externer Versand. Bei fehlender Warnung den Schutz direkt prüfen.

Ab 0.6.7 schließt der Dienst einen offenen Schutzvorfall zusammen mit dem zugehörigen bestätigten Filtervorgang ab. Nach einem Abbruch vor dem Abschluss prüft er beim Wiederanlauf erneut Zuordnung und geladene Regeln. Der nächste eigenständige Vorfall bekommt einen neuen Zeitpunkt und einen eigenen Zustellversuch. Eine gleichzeitig offene Watchdog- oder Katalogwarnung bleibt erhalten.

Vor dem externen Versand speichert der Dienst den Versuch. Nach einem Abbruch zwischen diesem Eintrag und der Antwort kann eine Meldung fehlen oder schon beim Empfänger sein. Der Dienst wiederholt einen so erfassten Versuch nicht automatisch. Die wiederhergestellte lokale Warnung ist keine Empfangsbestätigung.

Bei verlorenem Laufzeitspeicher rekonstruiert der Dienst eine noch offene Warnung zum Kill Switch oder zur gesperrten Wiederherstellung aus dem gespeicherten Befund. Er prüft dies bereits vor den normalen Profilaufgaben und behält Zeitpunkt und Ursache bei. Sind native Störungsmeldungen deaktiviert oder ist das Profil pausiert, erfolgt keine erneute Anzeige nach Neustart. Die Rekonstruktion verschickt keine externen Meldungen, ändert keine Regeln und bestätigt keinen Prüfpfad. Unter **VPN → Mullvad Rotator** den genauen Zustand des Profils prüfen. Ein abgeschlossener Schutzabgleich beziehungsweise ein erfolgreich abgeschlossener Konsolenvorgang räumt nur die zugehörige Warnung auf.

Die Klasse `OPNsense\System\Status\MullvadRotatorStatus` verwendet die native [Statussammlung](https://github.com/opnsense/core/blob/532c909592b6baa3dc690ca6c2f8fcdbdf91862b/src/opnsense/mvc/app/library/OPNsense/System/SystemStatus.php). Die [Core-API](https://github.com/opnsense/core/blob/532c909592b6baa3dc690ca6c2f8fcdbdf91862b/src/opnsense/mvc/app/controllers/OPNsense/Core/Api/SystemController.php) prüft den Zugriff auf `/ui/mullvadrotator/index`. Der Hinweis führt zur Plugin-Seite. Die Glocke fasst mehrere Profile zu einem Hinweis zusammen. Offene Probleme haben Vorrang. Sonstige Hinweise verfallen nach 24 Stunden. Die Anzeige enthält keine frei konfigurierbaren Namen oder Inhalte externer Antworten. Die Details pro Profil stehen in der Plugin-Ansicht.

## Externe Kanäle bereitstellen

**Optional.** Für rein lokale Benachrichtigungen diesen Abschnitt überspringen. Externe Kanäle senden HTTPS-Anfragen von der Firewall über deren bestehende Route, auch bei einer VPN-Störung. Der Betreiber des Zielsystems kann die WAN-IP, den Zeitpunkt, ein achtstelliges Profilkürzel und den Betriebszustand sehen. Nur vertrauenswürdige, zugangsgeschützte Dienste und bei ntfy ein vor fremden Lesern geschütztes Thema verwenden.

Die Ziele sind administrativ vorgegeben. Die Weboberfläche bietet ausschließlich Kanalnamen an. Alle aktivierten Profile verwenden je Kanal dieselbe lokale Zieleinstellung. Am unabhängigen Managementzugang als root zunächst prüfen, ob `/conf/mullvadrotator` bereits das vom Plugin angelegte Verzeichnis mit Modus 0700 und Eigentümer root ist. Für eine neue Datei die folgenden Schritte verwenden. Eine bestehende Datei direkt mit einem geeigneten lokalen Editor bearbeiten und ihre Rechte erneut prüfen.

```sh
umask 077
cd /conf/mullvadrotator || exit 1
ls -ld .
test ! -e notifications.json && install -o root -g wheel -m 0600 /dev/null notifications.json
vi notifications.json
stat -f '%Su %Lp %N' notifications.json
```

Der Sollwert ist `root 600 notifications.json`. Keine Links, keine Zugriffsrechte für andere Konten. Maximal 8192 Byte UTF-8. Nicht benötigte Kanäle aus dem JSON-Objekt entfernen. Die folgenden Platzhalter sind absichtlich ungültig. Hostname, öffentliche IP-Adresse, Pfad und ein eigenes Sendetoken vollständig ersetzen. Token nie als Kommandozeilenargument oder in einem Ticket ablegen.

```json
{
  "ntfy": {
    "host": "notify.example.org",
    "address": "PUBLIC_IP",
    "path": "/private-topic",
    "token": "REPLACE_WITH_PUBLISH_TOKEN"
  },
  "gotify": {
    "host": "push.example.org",
    "address": "PUBLIC_IP",
    "path": "/message",
    "token": "REPLACE_WITH_APP_TOKEN"
  },
  "webhook": {
    "host": "hooks.example.org",
    "address": "PUBLIC_IP",
    "path": "/hooks/vpn",
    "token": "REPLACE_WITH_BEARER_TOKEN"
  }
}
```

- `host` ist der kleingeschriebene DNS-Name ohne Schema und Port. Er dient der TLS-Zertifikatsprüfung, SNI und dem HTTP-Host-Header. Der Client verwendet den Systemvertrauensspeicher.
- `address` ist die vom Administrator geprüfte öffentliche IPv4- oder IPv6-Adresse dieses Dienstes. Der Client wählt direkt diese Adresse auf TCP 443 an. Es gibt keine DNS-Auflösung, Weiterleitung, Proxyübernahme, Verbindung zu privaten Adressen oder Rückstufung auf HTTP. Bei einem IP-Wechsel des Anbieters die Adresse erneut prüfen und lokal aktualisieren.
- `path` besteht aus bis zu acht Segmenten von je 1 bis 128 ASCII-Buchstaben, Ziffern oder den Zeichen `_`, `~` und `-`. Für Gotify muss der Pfad auf `/message` enden. Abfrageparameter und eingebettete Zugangsdaten sind unzulässig.
- `token` enthält 1 bis 512 ASCII-Buchstaben, Ziffern oder die Zeichen `_ . ~ + / = -` ohne Leerzeichen. Berechtigung auf das Senden begrenzen und Tokens bei Verlust widerrufen.
- [ntfy](https://docs.ntfy.sh/publish/) erhält einen Text-POST mit Bearer-Token, Titel und Priorität. [Gotify](https://gotify.net/docs/pushmsg) erhält JSON mit `title`, `priority` und `message`. Das App-Token steht im Header `X-Gotify-Key`. Ein generischer Webhook erhält einen JSON-POST mit Bearer-Token.

Beispiel für einen Webhook mit synthetischen Daten.

```json
{
  "profile": "12ab34cd",
  "time": 1800000000,
  "event": "problem",
  "reason": "tunnel_unresponsive",
  "message": "Attention required (tunnel_unresponsive)"
}
```

Die Ereignisse heißen `problem`, `recovery`, `rotation`, `summary` und `test`. Bei Erholung kann `incident_seconds` hinzukommen. Zusammenfassungen enthalten `start`, `end`, `changes`, `repairs` und `errors`. Zeitstempel sind Unix-Sekunden. Es werden keine Profilnamen, Relay-Adressen, Firewall-Zugangsdaten, Nutzerziele, Schlüssel oder VPN-Konfigurationen übermittelt.

## Betrieb und Fehlerbehebung

- **Auf dieser Firewall nicht eingerichtet** erscheint, wenn das Ziel fehlt, die Datei unlesbar ist oder die Prüfung der Werte fehlschlägt. Nach der Korrektur die Seite neu laden. Die Anzeige bestätigt nur die lokale Konfiguration.
- Das Senden erfolgt nach dem Auftrag in einem separaten Prozess mit höchstens drei parallelen Verbindungen und vier Sekunden Gesamtbudget. Bei Ausfall des Dienstes, falschem Zertifikat, Redirect, HTTP-Fehler oder Zeitüberschreitung bleiben die Peer-Einstellungen unverändert. Eine automatische Wiederholung ist nicht vorgesehen. Bei einem Prozessabbruch oder Timeout kann die Zustellung unklar sein.
- Das Systemprotokoll meldet fehlerhafte Kanäle ohne Antworttext, Adresse oder Token. Bei Bedarf nach der Korrektur manuell testen. Die lokale Datei `/conf/mullvadrotator/notifications.json` enthält Geheimnisse im Klartext und bleibt bei Paketentfernung erhalten. Sicherungen schützen und die Datei bei endgültiger Stilllegung der externen Anbindung gesondert entfernen.
- `/conf/mullvadrotator/notified-<Profil-UUID>.json` enthält nur Zustandsmarker, Zeitgrenzen und den letzten Zustellbefund. Die Glocke nutzt `/var/run/mullvadrotator/bell-<Profil-UUID>.json` und für Katalogstörungen separat `bell-catalog-<Profil-UUID>.json`. Löschen des Verlaufs, Rückgabe und Entfernen des Profils löschen dessen Meldedaten. Beim Abschalten aller Kanäle werden diese ebenfalls nach Aktivierung entfernt. Die getrennten offenen Client-Befunde und Sicherheitsjournale bleiben davon unabhängig.

## English quick start

A rebuilt filter warning has a new file identity. A temporary checksum binds the rebuilt file to the original profile, transaction and time without changing the saved delivery result or the public message.

From 0.6.16 an attempt to apply a draft can identify a missing or changed active peer. After a verified reassignment the next reconciliation can clear the matching warning, even while paused. A failure confined to the proposed target cannot authorize cleanup.

From 0.6.15 a manual or scheduled operation can identify a missing or changed active relay. A failed target selection alone cannot authorize cleanup. Before atomically publishing or rebuilding a filter warning, the service binds the prepared file to the filter change. This lets it identify the visible warning after a crash. An unknown delivery result stays unknown. A direct resume on 0.6.13 can still be matched after another rotation without sending again.

From 0.6.14 the first relay diagnosis records the confirmed peer. Cleanup checks both peers and the completed replacement. Deferred cleanup does not send an extra recovery. If file metadata is unavailable at filter confirmation, cleanup requires evidence of the original publication or rebuild. An identical new file is protected. An inherited journal warning keeps its transaction identity across later rotations.

From 0.6.13 the service matches an intervening relay alert to the old peer and the verified replacement before clearing it locally. A retained 0.6.11 journal alert can also be matched before the first tick. After a clock correction, deferred filter cleanup can wait for the original event time. An inverted older receipt requires independent evidence of the matching file version. Ambiguous warnings stay visible. Local cleanup preserves the original delivery result.

From 0.6.12 a due watchdog gets the first available profile slot ahead of optional notices unless a scheduled rotation is ready to run. With a one-minute cron interval, allow up to 60 seconds for queueing once eligible and unlocked. A worker can offer a pending summary afterwards. An unreadable delivery record blocks the send. A persistent failure to identify an alert file stops a history reset before the change is saved.

The service distinguishes a verified cancellation before a peer change from an open client block. It retains the identity of a previous filter warning and binds a rebuilt 0.6.10 alert to its validated journal before display. Local retries do not repeat external delivery or filter changes.

From 0.6.11 the service retries local cleanup after an opt-out, history reset or profile removal. It checks the current model before completing a removal. Profile and catalogue alerts are independent. If external channels stay enabled, their open incidents and delivery results remain intact. Re-enabling the bell does not replay a recovery sent while the bell was disabled.

The local incident identifier survives changes of cause and interrupted writes. A later incident has its own generation and start time. A protection or recovery warning takes priority until its transaction closes. An open watchdog warning can then return with its original timestamp. Local retries do not repeat tunnel or filter operations. Total storage loss may leave a warning without proof of closure or a delivery without a known result. Check the actual profile and storage in that case.

From 0.6.10 a confirmed recovery records any pending local bell update with the incident closure. The next reconciliation retries a failed update or removal for that incident. It preserves newer warnings and the original delivery result without contacting external channels. If enabled, the recovery notice uses the original recovery time. If the volatile bell disappeared on reboot, only the pending cleanup record needs clearing. Open problems do not expire after 24 hours. An older stale warning may lack a matching closure record. Check the actual profile state in that case.

From 0.6.9 a failed local cleanup can leave a small checksummed receipt with the profile, transaction and timestamps. On reconciliation the service checks for a newer incident before restoring a still-open local alert at its original time. A new filter operation takes precedence. If cleanup and receipt storage both fail, the service may lack the evidence to clear a stale warning. Check the actual protection and repair storage. The cleanup neither changes filter rules nor resends notifications.

The initial attempt must be recorded before contacting selected external channels. A failed bell update then counts as a local failure and the external attempt can still proceed. A missing final result means delivery is unknown. A distinct incident can start a new attempt.

From 0.6.8 the service restores catalogue and protection or peer alerts independently. An unreadable, stale or corrupt catalogue leaves its incident open. Only a verified usable catalogue closes it. A failed local update can be retried on the next tick without external redelivery or a change to the original timestamp. Check client protection directly even if no warning appears.

From 0.6.7 the confirmed filter transaction closes its own incident before retiring its journal. Interrupted completion requires another ownership and loaded-rule check. A new incident can trigger a new attempt. The service records an external attempt before sending. A crash can leave receipt unknown even if the request never left the firewall. The service does not retry such attempts automatically. A restored local bell cannot confirm external delivery.

Version 0.6.6 restores unresolved local protection and journal warnings after reboot without sending another external notification. With problem alerts enabled, a scheduled rotation blocked by an unusable catalogue with no more automatic attempts today can generate one alert per profile and date. A usable catalogue clears only that warning. A confirmed filter recovery likewise does not prove a healthy connection.

Notifications are opt-in per profile. Select **VPN → Mullvad Rotator → Notifications**, choose **OPNsense status bell** for local alerts, then select events and an optional daily or Monday digest from 08:00 firewall time. Save the draft. For an existing profile with only notification changes, use **Apply notifications without changing the tunnel**. If you also edited the schedule, version 0.6.2 and later offer **Apply settings and notifications without changing the tunnel**. Both preserve the pause state. For initial setup or changes to filters, routing or tunnel mode, review routing, preview and verify activation. Activation may change the public IP. **Send test notification** requires configuration rights, uses the active channels and permits one test every 60 seconds, even while paused. Check the per-channel result. Automatic alerts stop while paused.

To add ntfy, Gotify or a JSON webhook, use the example above. Only root can provision the shared destination file `/conf/mullvadrotator/notifications.json` with mode 0600. Replace the deliberately invalid address with a verified public IP of the specified TLS hostname. Keep send-only tokens private. The sender connects directly on HTTPS port 443, checks the certificate and never follows redirects. Update the pinned IP manually if the service changes. External requests follow the firewall's existing route and can reveal the WAN address, profile ID prefix, time and operational status. Rotate keys and remove the secret file separately when decommissioning.

Offline tests use temporary directories, native status classes when available, fake HTTP responses and an isolated job worker. Run `python3 -B tests/test_notifications.py -v` in the plugin directory. Use [the test environment](Tests.md) to include the Core status check. Delivery to real services and status rendering in an installed appliance require separate verification.

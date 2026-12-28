# Testbericht für Mullvad Rotator

## 0.6.18 · Letzter Tunnel nach dem Neustart

Sieben neue Fälle in `test_protected_operations.py` prüfen den Wiederaufbau mit demselben Serverpaar, die Schutzprüfung nach dem Neuladen und den Abbruch bei geänderter Konfiguration oder widerrufener Freigabe. Zwei Fälle prüfen, wann der Minutendienst nach einem Update den geprüften Stand speichern darf. Ein weiterer Fall schließt den automatischen Filterreload beim regulären Schlüsselwechsel aus.

Bei einem Neustart mit dem korrigierten Quellcode auf OPNsense CE 26.7 stellte der Startdienst die PQ-Sitzung mit demselben Multihop-Paar wieder her. Alle sechs Proben gelangen. Ein zweiter WireGuard-Tunnel übertrug weiterhin Daten. Die [Abnahme der Pakete im Labor](Lab.md#abnahme-0618) umfasst zusätzlich die Neuinstallation und unabhängige Clienttests.

**English.** Seven regression tests cover recovery and its safeguards. With the source fix installed, a reboot restored the same PQ relay pair. All six probes passed and a separate WireGuard tunnel carried traffic. Fresh package installation and independent client checks remain separate lab tasks.

## 0.6.17 · Reihenfolge der ISO-Wochentage

Auf CE 26.7.11 und stable/26.7 bestanden je Core die 53 bisherigen externen Fälle. Auf dem Ausgangsstand `7e6bb5d` schlugen vier der 20 Zusatzfälle fehl.

| Zusatzgruppe je Core | Ausgangsstand | 0.6.17 |
| --- | ---: | ---: |
| Erstübernahme, Nachholen und erster Wiederholungsversuch | 6/8 | 8/8 |
| Vollständiger Entwurf, zweite Wartefrist und Stopp | 2/4 | 4/4 |
| Relay-Diagnose und bestätigte Neuzuweisung | 4/4 | 4/4 |
| Watchdog-Intervalle und wartende Aufträge | 4/4 | 4/4 |

`test_activation_schedule.py` prüft offene und übersprungene Termine, Zeitumstellungen und echte Planänderungen. `test_schedule.py` verfolgt fehlgeschlagene Vorprüfungen bis zum erfolgreichen Wechsel oder bis zum Stopp. `test_probes.py` prüft die gespeicherten Wochentage und die Bindung an Uhrzeit und Datum. Der [Laborplan für 0.6.17](Lab.md#abnahme-0617) beschreibt die Prüfung einer Neuinstallation.

**English.** Each core passed all 53 existing cases. The additional suite went from 16/20 to 20/20. Reordering ISO weekdays preserves the open rotation and both retry deadlines.

## 0.6.16 · Neuinstallation und laufender Betrieb

Die Ausgangsprüfung auf `9a4f579` mit frisch eingerichteten Profilen ergab auf CE 26.7.11 und stable/26.7 je 48 von 53 externen Fällen. Die fünf Fehlschläge betreffen drei Ursachen.

| Gruppe je Core | Ausgangsstand | 0.6.16 | Dauerhafte Gegenprobe |
| --- | ---: | ---: | --- |
| Worker, aktive Server, Profilentfernung und Filtermeldungen | 32/32 | 32/32 | Bestehende Tests |
| Nachtbetrieb, Profillebenszyklus und Speicherung | 10/10 | 10/10 | Mehrtägiger Betrieb und bestehende Tests |
| A · Erste Übernahme und Termin | 3/5 | 5/5 | `test_activation_schedule.py` |
| B · Entwurf und aktive Relay-Warnung | 2/4 | 4/4 | `test_notice_draft_relay.py` |
| C · Intervall und Ausführung | 1/2 | 2/2 | `test_watchdog_interval.py` |

Die Tests vergleichen die tatsächliche Ausführung mit der Status-API und prüfen den PHP-Statusanbieter. Die Anzeigeprüfungen verwenden deutsche und englische Zeitangaben in der Zeitzone der Firewall. Der [Laborplan für 0.6.16](Lab.md#abnahme-0616) beginnt mit einer Neuinstallation. Ältere Testberichte und bereits vorhandene synthetische Vergleiche dokumentieren frühere Stände.

**English.** Each core passed 48 of 53 offline cases before the fixes and all 53 after them. Real appliance testing starts with a fresh installation.

## 0.6.15 · Auftragsübernahme und lokale Meldungen

Der Ausgangslauf auf 0.6.14 (`062a4ae`) ergab auf CE 26.7.11 und stable/26.7 je 242 von 260 externen Fällen. Die Namen und Ergebnisse aller 260 Fälle stimmten mit den Referenztabellen überein.

| Gruppe je Core | 0.6.14 | 0.6.15 | Automatisierte Gegenprobe |
| --- | ---: | ---: | --- |
| Bisherige Tests | 221/221 | 221/221 | Bestehende Suite |
| R1 · Übernahme und Katalogslot | 5/10 | 10/10 | `test_worker_claim.py` |
| R2 · Bedienaktion vor Watchdog | 4/8 | 8/8 | `test_notice_active_relay.py` |
| R2 · Geplante Rotation vor Watchdog | 2/4 | 4/4 | `test_notice_active_relay.py` |
| R3 · Profilentfernung nach Verlaufslöschung | 2/4 | 4/4 | `test_notice_remove_reply.py` |
| R4 · Zweite Filterwarnung | 4/6 | 6/6 | `test_notice_guard_publication.py` |
| R5 · Direkte Fortsetzung auf 0.6.13 | 4/7 | 7/7 | `test_notice_resume_upgrade.py` |

Im Modell lief der Folgeauftrag für Watchdog, geplante Rotation und Wiederherstellung nach 60 statt 660 Sekunden. Der erste Katalogabruf erfolgte nach 300 statt 960 Sekunden. Der abgebrochene Auftrag meldete `worker_start_failed` bei 0 %. Der Folgeauftrag erreichte 100 %. Der Test prüft die tatsächliche Ausführung und die Anzahl der Aktionen.

Die sechs Filterfälle bestanden auf 0.6.13. Die beiden Fehler auf 0.6.14 betrafen die Kombination einer aufgeschobenen Bereinigung mit einer verlorenen Zustellbestätigung. Zur Gegenprobe dienen der PHP-Statusanbieter und die Dateiversion. Die [direkte Fortsetzung aus 0.6.13](Build.md#reproduce-the-direct-resume-from-0613) wird mit dem damaligen Schreiber nachgestellt.

Die 24 simulierten Upgradepläne und die zwei zusätzlichen Herkunftskontrollen sind von der [offenen Abnahme auf 24 OPNsense-Kopien](Lab.md#abnahme-0615) getrennt.

**English.** Each core passed 242 of 260 external tests on 0.6.14 and all 260 on 0.6.15. The 24 appliance upgrades remain open.

## 0.6.14 · Prozessstart und lokale Bereinigung

Für den Vorherlauf auf 0.6.13 (`cee5ba8`) wurden die 221 Fälle je Core einzeln mit den Referenztabellen verglichen. Die 181 bisherigen Fälle bestanden auf CE 26.7.11 und stable/26.7. Von 40 weiteren Fällen bestanden jeweils 18. Die dauerhaften Tests prüfen die Abläufe mit dem Worker, temporären Dateien, dem PHP-Statusanbieter und simulierten Empfängern.

| Gruppe je Core | 0.6.13 | 0.6.14 | Dauerhafte Gegenprobe |
| --- | ---: | ---: | --- |
| Bisherige Tests | 181/181 | 181/181 | Bestehende Suite |
| R1 · Lokaler Start | 5/10 | 10/10 | `test_worker_launch.py` |
| R2 · Erste Neuzuweisung | 2/8 | 8/8 | `test_notice_first_relay.py` |
| R3 · Entfernte Profile | 2/6 | 6/6 | `test_notice_removed_data.py` |
| R4 · Ersetzte Statusdatei | 4/6 | 6/6 | `test_notice_guard_version.py` |
| R5 · Weitere Rotation | 5/10 | 10/10 | `test_notice_retained_rotation.py` |

Im Modell endet ein abgewiesener Start mit `error` und `worker_start_failed`. Bei Minutenintervall lief der nächste Worker für Watchdog, fällige Prüfung nach einer Zusammenfassung, Rotation und Wiederherstellung nach 60 statt 660 Sekunden. Die Katalogaktualisierung wartete im Testfall 300 statt 960 Sekunden. Die Tests messen keine Ausfallzeit einer realen Verbindung.

Der Nachtest bestand auf jedem Core mit 221 von 221 Fällen. Die fünf neuen internen Module prüfen zusätzlich aufeinanderfolgende Vorgänge bei gestörtem Speicher. Dazu gehören die erste Watchdog-Diagnose nach einem manuellen Fehler, eine weitere Rotation vor dem Abgleich und zwei Filterbestätigungen mit einer noch ausstehenden Bereinigung. Bei einer wiederverwendeten Profilkennung bleiben die Daten erhalten. Eine neue Statusdatei mit identischem Inhalt und Zeitstempel bleibt unverändert.

Die 22 Solver-Pläne und zwei zusätzlichen Herkunftskontrollen arbeiten mit synthetischen Daten. Die [22 Upgrades im isolierten Labor](Lab.md#abnahme-0614) mit Hooks, je zwei Starts, unabhängiger Verkehrsmessung und echter PQ-Wiederherstellung stehen aus.

**English.** Each core passed 199 of 221 external tests on 0.6.13 and all 221 on 0.6.14. The 22 appliance upgrades remain open.

## 0.6.13 · Auftragsstatus und lokale Warnungen

Auf CE 26.7.11 und stable/26.7 ergab der unveränderte Vergleich mit 0.6.12 (`96b1078`) je Core 151 bestandene bisherige und 16 bestandene zusätzliche Fälle. Die 14 Fehler betreffen fünf Abläufe. Der Nachtest auf 0.6.13 verwendet dieselben 181 Fälle. Der PHP-Statusanbieter liest lokale Testdaten. Die Empfänger sind simuliert.

| Gruppe je Core | 0.6.12 | 0.6.13 | Dauerhafte Gegenprobe |
| --- | ---: | ---: | --- |
| Bisherige Tests | 151/151 | 151/151 | Bestehende Suite |
| R1 · Ergebnis und Warteschlange | 4/10 | 10/10 | `test_worker_alert.py` |
| R2 · Serverwechsel nach Zwischenprüfung | 3/6 | 6/6 | `test_notice_relay.py` |
| R3 · Löschen und Wiederaktivieren | 2/4 | 4/4 | `test_notice_reenable.py` |
| R4 · Uhrkorrektur beim Filterabschluss | 4/6 | 6/6 | `test_notice_clock.py` |
| R5 · Erhaltene Warnung aus 0.6.11 | 3/4 | 4/4 | `test_notice_retained.py` |
| Gesamt | 167/181 | 181/181 | |

Bei einem Minutenintervall stand die nächste Watchdog-Prüfung in drei Fehlerfällen erst nach 660 Sekunden in der Warteschlange. Nach der Korrektur waren es 60 Sekunden. Die internen Tests führen auch den Folgeauftrag aus. Beim bestätigten Filterabschluss mit offenem Timeout zeigte PHP wieder den ursprünglichen Störungszeitpunkt. Für die [erhaltene Journalwarnung](Build.md#reproduce-the-retained-0611-bell) genügte der erste Versand.

Die [Abnahme auf OPNsense](Lab.md#abnahme-0613) mit echten Hooks, je zwei Starts, unabhängiger PF-Verkehrsprüfung und PQ-Wiederherstellung bleibt offen. Der native Solver prüft 20 synthetische Upgradepläne und zwei getrennte Herkunftskontrollen. Die isolierte Paketinstallation unter FreeBSD ohne Hooks hat einen eigenen Prüfablauf.

**English.** Each core passed 167 of 181 external checks on 0.6.12 and all 181 on 0.6.13. The next watchdog job was queued after 60 seconds in all six watchdog cases. Offline checks and package selection leave appliance acceptance open.

## 0.6.12 · Watchdog und Statusglocke

Auf dem unveränderten Stand 0.6.11 (`795da9e`) bestanden auf CE 26.7.11 und stable/26.7 jeweils alle 125 bisherigen und 12 der 26 zusätzlichen externen Fälle. Der Vorherlauf zeigt 14 Fehlschläge in fünf Gruppen. Bei den Watchdog-Fällen fehlte der Auftrag in der Warteschlange. Der Test misst keinen Tunnelausfall. Im Nachherlauf bestanden auf beiden Cores alle 151 Fälle mit unveränderter Testauswahl.

| Gruppe je Core | 0.6.11 gemessen | 0.6.12 gemessen |
| --- | ---: | ---: |
| Bisherige Tests | 125/125 | 125/125 |
| R1 · Fälliger Watchdog | 2/6 | 6/6 |
| R2 · Zweiter Serverwechsel | 2/6 | 6/6 |
| R3 · Verlauf leeren | 3/6 | 6/6 |
| R4 · Zwei bestätigte Filteränderungen | 2/4 | 4/4 |
| R5 · Journal aus 0.6.10 | 3/4 | 4/4 |
| Gesamt | 137/151 | 151/151 |

Die regulären Gegenproben unter `tests/` zählen separat. `test_notice_scheduler.py` prüft neben der Warteschlange auch die Ausführung des Watchdogs. `test_notice_cleanup.py` behandelt das Leeren des Verlaufs und aufeinanderfolgende Filteränderungen. `test_notice_legacy.py` prüft den zweiten Serverwechsel und die Zuordnung zum [historischen Peer-Journal](Build.md#reproduce-the-0610-notification-fixture). Für die Offline-Prüfungen dienen temporäre Daten, simulierte Empfänger und der PHP-Statusanbieter des Plugins.

Auf macOS bestätigte `pkg` mit synthetischen Paketdaten alle 18 Upgradepläne und die beiden zusätzlichen Herkunftskontrollen für 0.6.12. Der Solver änderte die registrierten Pakete nicht. Die [Abnahme auf OPNsense](Lab.md#abnahme-0612) mit Hooks, je zwei Starts, unabhängiger PF-Verkehrsprüfung und PQ-Wiederherstellung steht aus. Die Probeinstallation unter FreeBSD ohne Hooks braucht einen eigenen Nachweis.

**English.** The 0.6.11 baseline passed 137 of 151 external checks on each core. Version 0.6.12 passed all 151 on both cores. All 18 synthetic upgrade plans and both same-version provenance checks passed. Appliance acceptance remains open.

## 0.6.11 · Statusglocke nach Speicherfehlern

Auf dem unveränderten Stand 0.6.10 (`d1f4a55`) bestanden auf CE 26.7.11 und stable/26.7 jeweils 114 von 125 externen Fällen. Die elf neuen Fehler traten nur in den Läufen mit simulierten Speicherfehlern auf. Die Tests verwenden temporäre Daten, simulierte Empfänger und den PHP-Statusanbieter des Plugins.

| Gruppe je Core | 0.6.10 gemessen | 0.6.11 gemessen |
| --- | ---: | ---: |
| Bisherige Tests einschließlich N1–N6 | 99/99 | 99/99 |
| Entwarnung nach Timeout | 4/4 | 4/4 |
| Abwahl lokaler Meldungen | 4/8 | 8/8 |
| Profilaktionen | 3/6 | 6/6 |
| Wechsel zum Wiederherstellungsjournal | 2/4 | 4/4 |
| Wiederholter Ursachenwechsel | 2/4 | 4/4 |
| Gesamt | 114/125 | 125/125 |

Mit 0.6.11 bestanden alle elf zuvor fehlgeschlagenen Fälle sowie alle elf zugehörigen Kontrollen auf beiden Cores. Im isolierten Solver bestätigte `pkg` alle 16 Upgradepläne und die zwei zusätzlichen Fälle mit gleicher Versionsnummer.

Die [Abnahme für 0.6.11](Lab.md#abnahme-0611) umfasst 16 Upgradepfade von 0.6.3 bis 0.6.10. Die zwei Herkunftskontrollen bei gleicher Version zählen separat. Der Solver prüft synthetische Paketdaten. Die isolierte Installation auf FreeBSD ohne Hooks und die Aufrüstung einer OPNsense-Appliance mit Hooks und je zwei Starts benötigen eigene Nachweise. Die [Migration der Meldungen](Build.md#reproduce-the-0610-notification-fixture) lässt sich unabhängig davon mit Daten aus 0.6.10 prüfen.

**English.** The 0.6.10 baseline passed 114 of 125 checks on each core. The 0.6.11 tests passed all 125 cases on each core. The 16 synthetic upgrade plans and two same-version provenance checks cover package selection. Appliance acceptance with real hooks and two boots per path remains open.

## 0.6.10 · Historischer Nachtrag

Nach bestätigter Erholung des Tunnels bestand 0.6.10 alle vier ursprünglichen Watchdog-Fälle, jeweils mit und ohne Entwarnung sowie mit und ohne einmaligen Schreibfehler. Für diesen Stand sah die [Paketprüfung](Lab.md#abnahme-0610) sieben Vorgänger von 0.6.3 bis 0.6.9 mit je zwei Paketvarianten vor. Das ergibt 14 Upgradepläne und zusätzlich zwei Herkunftskontrollen bei Versionsgleichheit. Die zwölf Pläne im folgenden Abschnitt gehören zu 0.6.9.

## 0.6.9 · Wiederanlauf und Teilaktualisierungen

Die unabhängige Prüfung auf CE 26.7.11 und stable/26.7 ergab je Core 85/99 auf `2233710` und 99/99 auf dem Teststand. Die 75 älteren Regressionen bestanden in beiden Läufen. Alle neuen Fälle haben dauerhafte Gegenproben in der regulären Suite. Für die normale Testauswahl sind weder die externe Vergleichssuite noch historische Git-Objekte erforderlich.

| Pfad | 0.6.8 | 0.6.9 | Automatisierte Gegenproben unter `tests/` |
| --- | ---: | ---: | --- |
| Clientsperre bei vorbereitetem Ersatz | 2/4 | 4/4 | `test_prepared_gate.py` prüft Filterverlust, Verbindungen, beide Buchungsstände und erneuten Abbruch. |
| Empfangene Wartefrist | 1/3 | 3/3 | `test_schedule.py` prüft E/A-Fehler, konkurrierende Aufträge und die Grenze vor, bei und nach Ablauf. |
| HTTP-Datum | 1/2 | 2/2 | `test_schedule.py` prüft historische Formate, UTC und Berlin, Zeitumstellung, Latenz und ungültige Werte. |
| Bestätigter Filterabschluss | 2/5 | 5/5 | `test_guard_transaction.py` prüft getrennte lokale Fehler, aktuelle Zuordnung und Neustart. |
| Erstversand | 2/4 | 4/4 | `test_notifications.py` prüft Kanalwahl, Fehlschläge und ungewissen Abschluss ohne erneuten Versand. |
| Aktive WAN-Werte | 2/6 | 6/6 | `ui.test.cjs` und `mobile.cjs` prüfen Audit und PQ-Paketprüfung mit synthetischen Antworten. |

Mit PHP 8.4 und lokalem pkg bestanden je Core 1.041 reguläre Tests. Die beiden optionalen Live-API-Tests blieben abgeschaltet. Die Python-Fokusgruppe mit `test_prepared_gate` bestand dreimal mit je 266 Tests. Die [reproduzierbaren Daten](Build.md) aus 0.6.8 enthalten beide Buchungsstände eines unterbrochenen Ersatzes für Plugin und Paketpaar.

Die DOM-Tests `ui*.test.cjs` laufen mit gemeinsamen Fixtures in zwei Prozessen. Die bisherigen 134 Namen bleiben je einmal erhalten. 19 weitere Fälle prüfen Teilaktualisierungen und Fokus. Mit Node 24.24.0 und jsdom 26.1.0 bestand der Vorgänger bei Standardgrenze auf beiden Cores, brach jedoch mit 2.048 MiB Old Space nach 132 Fällen ab. Nach Aufteilung und zentraler Fensterbereinigung bestanden je Core alle 153 Fälle mit beiden Grenzen. Das ist eine Messung des Testprozesses. Eine Aussage über den Speicherverbrauch des laufenden Plugins erfordert separate Messungen.

Die zwölf Solver-Pläne verwenden synthetische Pakete. Die zwei zusätzlichen Vergleiche bei gleicher Version prüfen die Herkunft separat. Die [reale Abnahme](Lab.md#abnahme-069) einschließlich echter Hooks, Paketfilter, Kontrollverbindungen und PQ-Sitzung bleibt offen.

## 0.6.8 · Teststand für die isolierte Abnahme

Auf dem unveränderten Testbranch 0.6.7 (`a73e879`) bestanden sowohl mit CE 26.7.11 als auch mit stable/26.7 jeweils 67 der 75 externen Fälle. Auf dem lokalen 0.6.8-Teststand bestanden auf beiden Core-Ständen jeweils 75. Die 59 bisherigen Fälle blieben grün. Die acht zuvor fehlgeschlagenen Testnamen verteilen sich auf fünf Ursachen.

| Bereich | Vorher je Core | Nachher je Core | Dauerhafte Gegenprobe |
| --- | ---: | ---: | --- |
| Rücknahme bei abweichendem laufendem Peer | 3/5 | 5/5 | Zulässiger Vorgänger, fremde Laufzeit, bereits laufender Vorgänger und Abbruch der bestätigten Ersatztransaktion |
| Katalogstatus und Watchdog | 1/2 | 2/2 | Längere Frist, erschöpfter Speicher, konkurrierende und pausierte Profile |
| HTTP 429 | 1/3 | 3/3 | Antwortstatus und Ausnahme, relative Sekunden und GMT-Datum, Tagesgrenze, konkurrierende Frist |
| Lokale Warnungen | 1/2 | 2/2 | Verwendbarer Katalog, fehlerhafte Glocke, ungeklärtes Peer-Journal und beschädigter Filternachweis |
| WAN-Messungen | 2/4 | 4/4 | Gleicher Stand, andere Revision, manuelles und automatisches Neuladen, verspätete Antwort |

Die reguläre Suite benötigt weder das externe Paket noch Git-Historie. Die [synthetischen Zustände](Build.md) aus 0.6.7 trennen Modell und Laufzeit nach verlorener Schreibantwort und nach dauerhaftem `reverted`. Die bisherigen drei Dateien und die neue vierte ließen sich jeweils zweimal bytegleich erzeugen. Die zehn [Solver-Pläne](../../../distribution/README.md) verwenden getrennte temporäre Datenbanken. Chromium prüfte je Kombination der beiden Core-Stände mit PHP 8.4 und 8.5 insgesamt 56 Ansichten, 16 PQ-Tastaturabläufe und 16 WAN-Abläufe auf Deutsch und Englisch.

Die zwei optionalen öffentlichen API-Tests blieben abgeschaltet. Die [zehn Installationen mit Neustarts und unabhängigen Verkehrsmessungen](Lab.md#abnahme-068) sind offen. Aus dem Zustandsmodell folgt kein Nachweis eines Paketabflusses und keine Bestätigung der Filterwirkung im Betrieb. Keine Stable-Empfehlung.

## 0.6.7 · Lokale Prüfung und offene Abnahme

Basis ist der Teststand `8afa169`. Die 59 externen Fälle umfassten 24 bisherige Regressionen, 27 Nachtests und acht Grenzfälle. Auf 0.6.6 bestanden 34 je Core, auf dem neuen lokalen Stand 59. Die Auswertung der beiden mehrzeiligen Python-Erfolgsmeldungen wurde separat geprüft. Die reguläre Suite enthält die Szenarien einschließlich der bisherigen positiven Gegenproben. Sie benötigt weder das externe Archiv noch einen alten Checkout. Zur Reproduktion siehe [Build](Build.md) und die [Paketprüfungen](../../../distribution/README.md).

Die acht lokalen Upgrade-Pläne und synthetischen Zustandsübernahmen belegen weder eine native Installation noch die Filterwirkung im Betrieb. Für diese Version ist die [Laborabnahme](Lab.md) offen. Der nachstehende Bericht und frühere Live-Messungen gelten jeweils für die dort genannte Version.

## 0.6.6 · Vorher-Nachher-Bericht

**Empfehlung für OPNsense CE 26.7 amd64** — Diesen Quellstand für die isolierte Laborabnahme verwenden. Die Freigabe für Stable und Produktivbetrieb bleibt offen. Der wichtigste fehlende Nachweis ist die Wirkung der zeitweisen Clientsperre im FreeBSD-Kernel bei bestehenden Verbindungen, Filterwechsel und Neustart.

Ausgangspunkt war der saubere Branch `main` mit **0.6.5** auf `0cf0accd75e1bd01a84e1afba276750c680036f9`. Ziel ist **os-mullvad-rotator 0.6.6** im lokalen Arbeitsbaum. Keine Veröffentlichung, keine Änderung an Pages, Paketkanälen, Produktivschlüsseln oder realen Geräten. Alle nachstehenden Ergebnisse betreffen lokale Prüfungen. Die historischen Berichte weiter unten gelten jeweils nur für ihre eigene Version.

### Ausgangslauf und Übernahme

Vor der ersten Änderung lief das entpackte Arbeitspaket unverändert über `bash "$paket/run_examples.sh" "$PWD"` mit Python 3.12.14, Node 24.22.3 und dem synthetischen Testformular. Der Rückgabewert war 1. Alle Fehler waren die erwarteten fachlichen Assertions.

| Vorlage | Fälle | Bestanden auf 0.6.5 | Fehlgeschlagen auf 0.6.5 | Abdeckung auf 0.6.6 |
|---|---:|---:|---:|---|
| Plugin | 17 | 4 | 13 | Alle 17 Szenarien in den regulären Modul- und Transaktionstests bestanden |
| Pages | 3 | 2 | 1 | Drei Szenarien einschließlich des verzögerten Pages-Stands bestanden |
| Browser | 4 | 1 | 3 | Alle vier Fälle mit nativer Volt-Ausgabe bestanden |
| Gesamt | 24 | 7 | 17 | 24 inhaltliche Entsprechungen bestanden |

Die neue Suite läuft unabhängig vom ZIP. Das Journal wird in einem parametrisierten Test mit und ohne PQ geprüft. Für die Stichprobe laufen die Messungen über den echten Aufrufer mit simulierten Systemkommandos. Die bisherige Tageszahl ist durch einen Zähler abgeschlossener Messläufe ersetzt. Die Pages-Fixture liefert die neu geforderte unabhängige Referenz und bildet den ausgelieferten Verzeichnisbaum nach. Die Browser-Fixtures unterscheiden die Rechte einzelner Aktionen. Für das erschöpfte Tagesbudget erwartet der Test jetzt einen konkreten Endzustand. Die 24 Vorlagen sind in den Zahlen der Matrix enthalten und wurden dort nicht nochmals als separater Testlauf addiert.

### Prüfergebnisse nach Arbeitspaket

Die Dateinamen beziehen sich auf das Plugin unter `security/mullvad-rotator/`, seine Skripte in `src/opnsense/scripts/MullvadRotator/`, die MVC-Controller, die JavaScript-Dateien und `tests/`. Die Pfade für Veröffentlichung und Distribution beginnen an der Repository-Wurzel. Die Spalte „Nachher“ beschreibt jeweils die beobachtete Modell-, Parser- oder UI-Wirkung. „Vorsorge“ bezeichnet einen gezielt geprüften Sonderfall ohne Behauptung eines realen Vorfalls.

| Fall | Vorher und Ursache | Relevante Dateien | Auswahl konkreter bestandener Regressionen | Nachher | Grenze oder Restrisiko |
|---|---|---|---|---|---|
| R01 | Ablauf, Verdrängung aus 200 Einträgen, Löschen oder Rücknahme des Guards konnten offene Clientfehler verschwinden lassen. Eine Adminprüfung genügte anschließend für einen Wechsel. | `clientchecks.py`, `engine.py`, `routing.py`, `routing.js` | `test_leak_retention_and_boot`, `test_leak_history_cap`, `test_restored_guard_does_not_clear_aged_leak`, `test_correct_retest_allows_rotation`, `test_open_fault_survives_nat_return_after_clear_and_dhcp_change` | Negative Befunde überleben unabhängig vom Verlauf. Nur der passende Retest klärt den jeweiligen Pfad. Ohne Klärung keine Peer-Änderung, PQ-Aushandlung oder Buchung. Positiver Gegenfall wechselt. | Bereits verlorene Altdaten bleiben verloren. Beschädigung oder Überschreitung der 128 offenen Kontextbindungen sperrt. |
| R02 | Ein verfehlter Exit hinterließ ein angewandtes Ziel. Gestoppte Automatik und WAN-Sperre belegten keine Sperre über dieses Ziel. Ein echter Leak war nicht nachgewiesen. | `clientgate.py`, `engine.py`, `routing.py`, `mullvadrotator.inc`, `native.php`, `guards.php`, `model.php`, `+PRE_DEINSTALL` | `test_persistent_hold_before_exact_state_removal_and_verified_release`, `test_complete_dual_source_guard_and_each_wan`, `test_runtime_lost_after_exit_response_keeps_gate_closed` | Ohne zulässige Rücknahme muss vor dem ersten Peer-Schreiben die zusätzliche, dauerhaft markierte Sperre geladen sein. Nur eindeutig zugeordnete PF-States werden gezielt beendet. Freigabe erst nach dauerhafter Verifikation und erneuter Laufzeitprüfung. | Nur eindeutig gebundener Einzelclient mit gespeichertem Schutz. Auch geroutete lokale Dienste für diesen Client können vorübergehend ausfallen. Tatsächlicher Datenverkehr offen. |
| R03 | Beim inaktiven Vorgänger scheiterte die Rücknahme. Eigene Zwischenwerte erschienen als Fremdänderung. Bei dauerhaft defektem Ersatz fehlte die Alternative. | `engine.py`, `main.py`, `index.js`, `Operations.md` | `test_inactive_without_ban_does_not_restore_forbidden_target`, `test_own_journal_is_not_external_change`, `test_confirm_new_target_once_and_stale_challenge`, `test_marker_parking_crash_preserves_bound_choice` | Nachprüfung desselben Ziels ohne neue Buchung. Anderer zulässiger Ersatz nur mit aktueller, gebundener Konsolenbestätigung und genau einer neuen Buchung. Pause, Banns, Baseline, PQ und letzter Erfolg bleiben erhalten. | Bei fremder Änderung, unklarem Eigentum, fehlender Sperre oder nicht belegbarer Laufzeit bleibt der Eingriff gesperrt. |
| R04 | Früher Abschluss konnte das Journal löschen und `wg_device_missing` stehen lassen. Vorsorge gegen Abbruch zwischen Speichern und Löschen. | `engine.py`, `main.py`, `test_holding.py` | `test_prepared_reassignment_transient_device_loss`, `test_completion_receipt_covers_unlink_and_io_faults`, `test_confirmed_runtime_after_lost_write_reply_and_failed_gate_release`, `test_orphan_needs_exact_verified_owner` | Dauerhafter Abschluss bindet Vorgang, Peer, Revision und Budget. Wiederanlauf beendet nur noch ausstehende Schritte. Beide frühen Rückgaben, verwaiste Sperre und Folgeauftrag geprüft. | Gezielte Altfehlerprüfung nur für die nachweislich eigene Instanz mit diesem Gerätefehler. Keine allgemeine Entsperrung. |
| R05 | Vier erfolgreiche Abrufe um 23:59, null Wechsel. Erst der nächste Tick bewertete die Fälligkeit. | `main.py`, `engine.py`, `test_schedule.py` | `test_daily_last_minute`, `test_daily_separate_slots`, `test_last_second_and_first_second_after_refresh`, `test_timezone_changed_during_measurement_prevents_write` | Vier Abrufe, vier korrekte Tagesläufe ohne zweiten Tick in der Minute. Reguläre 03:45/04:00 unverändert. Kein Nachholen abgelaufener Tage. | Der erste wirksame Eingriff muss noch im gültigen Zeitfenster beginnen. |
| R06 | Null, ein oder zwei manuelle Erfolge vor dem Fehler ergaben 300 s, 900 s oder keinen neuen Versuch. Zeitkorrekturen konnten tote Aufträge erhalten. | `main.py`, `catalog.py`, `notifications.py`, `dashboard.py` | `test_one_success_before_failure`, `test_two_successes_before_failure`, `test_released_fetch_cannot_publish_cache_backoff_budget_or_schedule`, `test_terminal_catalog_problem_once_per_profile_then_manual_recovery` | In allen Varianten zunächst 300 s, dann 900 s, danach Ende der Fehlerfolge für den Tag. Monotone Zeit und Besitzprüfung verhindern verspätete Veröffentlichung. 429 und nutzbarer Restcache geprüft. | Reale Netz- und Dienststörungen simuliert. Ein längeres Retry-After gilt weiterhin. |
| R07 | Nach Verlust flüchtiger Daten fehlte die native Warnung trotz dauerhaft offenem Vorfall. | `notifications.py`, `main.py`, `MullvadRotatorStatus.php` | `test_unconfirmed_guard_restores_native_warning`, `test_native_guard_replay_uses_the_matching_timestamp_and_policy`, `test_journal_alert_survives_restart_until_verified_console_recovery` | Lokale Glocke mit ursprünglicher Ereigniszeit wiederhergestellt. Keine erneute externe Zustellung durch Ticks oder Neustart. Entwarnung getrennt geprüft. | Native Anzeige mit Core-Fixture. Kein realer Nachrichtenversand. |
| R08 | Die Hauptseite konnte trotz reinem Lesezugriff, veraltetem Katalog oder fehlender Prüfung einen Wechsel anbieten. Eine erfolgreiche Umgehung der Serverrechte wurde nicht beobachtet. | `engine.py`, `main.py`, `dashboard.py`, `StatusController.php`, `BridgeController.php`, `SettingsController.php`, `index.js`, `MullvadRotator.js` | `test_native_clear_blocks_index_widget_and_worker_without_a_cached_audit`, `test_read_only_permissions_distinguish_watchdog_and_manual_rescue`, `066 action gate read_only`, `066 action gate catalog_stale`, `066 action gate healthy` | Aktive Prüfung und Aktionsrechte getrennt vom Entwurf. Keine unerlaubten POSTs per Maus oder Tastatur, ein Auftrag bei erlaubter Rotation. Lesende Zugriffe ohne Migration. Service-Index bis ins DOM geprüft. | Das Widget bleibt bei Entwurf restriktiver. Eine gesunde Rotation mit reinem Benachrichtigungsentwurf bleibt auf der Hauptseite möglich. Manuelle Rettung erfordert zuerst die Übernahme. |
| R09 | Der Profilwechsel berücksichtigte Änderungen im lokalen Tunnel-Assistenten unvollständig. | `index.js`, `setup.js`, `mullvad.js`, `ui.test.cjs`, `setup.test.cjs` | `066 wizard keeps local input when the profile switch is cancelled`, `066 delayed import cannot revive discarded wizard fields after reopen` | Gemeinsame Rückfrage für Profil und Assistent. Abbruch erhält Eingabe und Fokus. Verwerfen löscht lokale Eingaben und entwertet ausstehende Importe. | Chromium und jsdom mit simuliertem Dateilesen. Physisches Telefon und Safari offen. |
| R10 | Nach Exit- und Entry-Fehler wurde der gerade gestörte Entry erneut gewählt. Versuchte Paare und Fehlerursachen waren vermischt. | `selection.py`, `engine.py`, `test_rotation_retry.py` | `test_mixed_exit_and_entry_faults`, `test_mixed_entry_and_exit_faults`, `test_failed_entry_or_exit_reranks_all_18_pairs` | Nach zwei belegten Rücknahmen meidet Versuch drei beide nachgewiesenen Fehlerrollen, sofern zulässig. Eine Tagesbuchung, vollständige Neubewertung, keine stillen Alternativen zur manuellen Wahl. | Harte Filter oder unbestätigte Rücknahme können einen weiteren Versuch verhindern. |
| R11 | Der UTC-Tag als Messindex erreichte wöchentlich nur 24/28 Länder und 120/280 Hosts. | `probes.py`, `engine.py`, `test_probes.py`, `Selection.md` | `test_weekly_measurements`, `test_daily_country_visits_cover_every_host_in_30_days`, `test_no_progress_from_preview_interruption_or_second_worker` | 28/28 Länder und 280/280 Hosts in 52 Wochenläufen. In 30 Tagesläufen jeweils alle 240, 250, 300 und 500 Hosts. Maximal 24 Entries, je drei Proben, vier parallel und 45 s. | Abdeckungszahlen gelten bei stabilem Pool. Messantworten simuliert. Ein ICMP-Ausfall allein löst keinen Wechsel aus. |
| R12 | Der Umweg 1.2.10 → off → 1.2.3 konnte die Versionsprüfung verlieren. Vorsorge für einen künftigen Wechsel des Build-Frameworks. | `ci/github_feed.py`, `ci/verify_feed.py`, `distribution/release.py`, `.github/workflows/pages.yml`, `site/build.py` | `test_off_twice_preserves_floor_for_both_channels_across_deployments`, `test_signed_pages_history_after_disable_reauthenticates_whole_previous_release`, `test_historical_framework_rebuild_allowed_only_for_identical_approved_content` | Rückschritt auch nach wiederholtem off abgelehnt. Identischer authentischer Stand und höherer gültiger Stand akzeptiert. Pages kann hinter GitHub bleiben. Erste Aktivierung erfordert konkrete Referenz. | Administrator muss den letzten erfolgreichen Stand unabhängig dokumentieren. Beide Kanäle lokal mit temporären Testschlüsseln und simuliertem HTTPS geprüft. Keine echte Auslieferung. |
| R13 | Nach fehlgeschlagenem Hinzufügen ohne Registrierung konnte eine erneute Prüfung nichts reparieren. Vorsorge gegen Paketwechsel während der Prüfung. Die bisherige Integritätssperre funktionierte bereits. | `companion.py`, `main.py`, `index.js`, `ci/companion-freebsd.py`, `Helper.md` | `test_failed_add_without_registration_requires_a_separate_confirmed_retry`, `test_helper_registration_is_rechecked_before_executing_protocol`, `test_bad_checksum_survives_restart_before_even_version_can_run` | Gesonderte erneute Installation nur bei nachweislich fehlender Registrierung und fehlenden Dateien nach abgebrochenem Hinzufügen. Bei Teilinstallation kein Programmstart und kein Überschreiben. Autorisierte Nachprüfung des vollständigen Paars. | Beschädigte Installation vor der Nachprüfung aus vertrauenswürdiger Quelle reparieren. Native Installation offen. |
| R14 | Versionsstand 0.6.5, keine Übernahmeprüfung dieser Ausgabe. Vorsorge für ältere offene Journale und Paketpaare. | `Makefile`, `pkg-descr`, `CHANGELOG.md`, `ci/build-manual.sh`, `capture_upgrade_065.py`, `upgrade-065.json`, `test_upgrade.py`, `distribution/tests/test_distribution.py` | `test_package_identity_matches_install_instructions`, `test_expired_leak_before_first_trim_paused_with_draft`, `test_recover_original_unmodified_journal_once_after_volatile_state_loss`, `test_real_pkg_catalogue_key_and_client` | Metadaten und aktuelle Paketbeispiele 0.6.6. Synthetischer Zustand aus unverändertem 0.6.5-Code bytegleich reproduziert. Sechs Paketpläne und getrennte Zustandsmigration erfolgreich. | Keine Installation von 0.6.6 auf einer echten Firewall. Altsysteme verstehen neue Sperren und Phasen nicht. |

### Wechselwirkungen und Rückwärtskompatibilität

- **R01, R07, R08** — Bei unaufgelöstem Clientbefund verweigern Index, Widget und Worker den Wechsel auch nach Boot oder gelöschtem Verlauf. Getrennte Tests prüfen die Wiederherstellung lokaler Meldungen, Widerruf, gleichzeitige Einträge, NAT-Wechsel und zwei Profile.
- **R02, R03, R04, R13** — Zwischenzustände, gebuchte und ungebuchte Abbrüche, unveränderte Budgetbelege, verlorene Schreibantwort, gesperrter Helfer, Ersatzbestätigung, Freigabefehler und Rückkehr eines Gerätes sind getrennt nachgestellt. Bei verlorener Laufzeitbindung unmittelbar nach der Exit-Antwort bleibt die Sperre im Modell geladen. Auch nach unterbrochener Freigabe und späterem Ausfall des Ziels ist eine Alternative nur bei weiter belegter Sperre zulässig. Nach bestätigter Rücknahme bleiben Revision und Laufzeit bis zum gespeicherten Abschluss gebunden. Bei ungeklärtem Altfehler lässt sich die Revision durch Speichern nicht mehr wechseln.
- **R05, R06, R10, R11** — Tagesreservierung vor der ersten Änderung, erneute Prüfung nach Messung, Wechsel der Zeitzone, Katalogwechsel und mehrfacher Kandidatenversuch bleiben unabhängig vom Messfortschritt. Ein abgelaufener Worker verliert das Recht, einen neuen Cache zu ersetzen.
- **R12, R14** — Der Quellstand ist vom tatsächlich angebotenen Paketstand getrennt. Das lokale Dokumentationsziel verspricht keine verfügbare Stable-Version. Ein authentisches historisches Framework ist nur für zugelassene Historie und identischen Wiederaufbau verwendbar. Neue Kandidaten benötigen weiterhin den aktuellen Pin.
- **Regressionsschutz 0.6.5** — Weiterhin bestanden die Tests für den zweiten Filterreload nach verlorener Bestätigung, den gesperrten PQ-Vorgänger mit genau einer Ersatzbuchung, WAN-Sperre bei fehlendem Probeweg, unsichere DNS-Regeln, Profilwechsel mit verspäteten Antworten, normalisierte Betreibernamen und Helfersperre nach fehlerhafter Paketprüfung.

### Lokale Testmatrix

| Core und vor jedem Lauf geprüfte Git-SHA | PHP CLI | Phalcon | Bestanden | Fehler | Ausgelassen | Chromium zusätzlich |
|---|---|---|---:|---:|---:|---:|
| 26.7.11 `92892df20aa292957c5609b75c0d7c2bfd29ada6` | 8.4.28 | 5.24.1 | 767 | 0 | 2 | 48/48 |
| stable/26.7 `532c909592b6baa3dc690ca6c2f8fcdbdf91862b` | 8.4.28 | 5.24.1 | 767 | 0 | 2 | 48/48 |
| 26.7.11 `92892df20aa292957c5609b75c0d7c2bfd29ada6` | 8.5.14 | 5.24.1 | 767 | 0 | 2 | 48/48 |
| stable/26.7 `532c909592b6baa3dc690ca6c2f8fcdbdf91862b` | 8.5.14 | 5.24.1 | 767 | 0 | 2 | 48/48 |

Je Zelle bestanden 536 von 538 Python-Tests des Plugins, 146 JavaScript-Tests des Plugins, 62 CI-Tests, 16 Distributionstests, fünf Website-Tests und zwei JavaScript-Suchtests. Einzig `test_public_exit_check_schema` und `test_public_relay_contract` blieben absichtlich offline. Gegenüber dem Review mit 623 bestandenen und drei ausgelassenen Prüfungen sind es 143 zusätzliche Tests sowie der hier ausgeführte optionale Pakettest. Die vier Kombinationen prüfen denselben Testbestand. Es lief kein externer GitHub-Actions-Job.

Unter Linux x86_64 wurden Python 3.13.5, Node 24.22.3, PowerShell, getrennte PHP-Umgebungen mit phalcon, dom, simplexml, gettext, ctype, posix und pdo sowie ein lokales `PKG_TEST_BINARY` verwendet. Nach der ersten Ablehnung des geänderten Dashboard-Aufrufs wurde der explizite Aufruf des Statuscontrollers korrigiert. Die unveränderte Kompatibilitätsprüfung und ihr Negativfall `test_unknown_hash_missing_or_symlink_never_updates_contract` bestanden. Für die Wiederholung im Repository nach [Build.md](Build.md) und [CI-Anleitung](../../../ci/README.md) die beiden Core-Pfade, den geprüften pkg-Pfad, PHP-Zweig, PATH und die passende PHP-Erweiterungskonfiguration setzen. Je PHP-Umgebung ausführen.

```bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
unset MULLVAD_ONLINE
npm ci --prefix ci --ignore-scripts --no-audit --no-fund
export NODE_PATH="$PWD/ci/node_modules${NODE_PATH:+:$NODE_PATH}"
export PKG_TEST_BINARY="${PKG_TEST_BINARY:?Pfad zum geprüften pkg}"
for variant in release stable; do
    if [ "$variant" = release ]; then
        core="${CORE_26711:?}"
        expected=92892df20aa292957c5609b75c0d7c2bfd29ada6
    else
        core="${CORE_STABLE_267:?}"
        expected=532c909592b6baa3dc690ca6c2f8fcdbdf91862b
    fi
    test "$(git -C "$core" rev-parse HEAD)" = "$expected"
    php ci/php_runtime.php "$PHP_BRANCH" 5.24.1
    OPNSENSE_CORE="$core" bash ci/check.sh
    OPNSENSE_CORE="$core" CHROMIUM=/usr/bin/chromium node security/mullvad-rotator/tests/mobile.cjs
done
git diff --check
git diff --cached --check
docs_tmp="$(mktemp -d)"
python3 -B site/build.py "$docs_tmp/site"
git status --short
```

Der enthaltene Plugin-Check lief außerdem einzeln mit `sh security/mullvad-rotator/tools/check.sh` auf 26.7.11 mit PHP 8.4.28. Python, XML, PHP, JavaScript und Shell-Syntax, native Modelle, ACLs und Volt-Ausgabe wurden geprüft. Die Workflow-Prüfung mit `actionlint` war erfolgreich.

| Getrennter Prüfschritt | Beobachtung |
|---|---|
| Mobile Darstellung | Playwright 1.62.1 und Chromium 156.0.8078.79. Je 48 Kombinationen aus DE/EN, hell/dunkel, gesperrt/bestätigt und 320×568, 375×667, 390×844, 430×932, 667×375, 812×375. Acht Reiter, elf Tabellen, lange Texte und Tastaturbedienung. 192/192 bestanden. Kein physisches iOS- oder Android-Gerät. |
| PQ unter Linux | Go 1.27.5 amd64. In `security/mullvad-rotator/pq/` bestanden `go mod verify`, `go vet -mod=readonly ./...` und `go test -mod=readonly -race -count=3 ./...` für beide Pakete. Keine Änderung der Moduldateien. |
| Signaturen und Website | Temporäre Testschlüssel, simulierte GitHub- und HTTPS-Antworten, zwei unabhängig gepinnte Kanäle. Auslieferungswechsel in temporären Verzeichnissen und separater Offline-Aufbau. Keine externen Uploads oder echten Nachrichten. |
| Versionsvergleich | Linux-Build von pkg 2.9.99.3. `pkg version -t` bestätigt 0.6.5 < 0.6.6.a1780000000 < 0.6.6 und 0.6.9 < 0.6.10. Gleiche Version mit abweichendem signiertem Inhalt wird beim Kanalvergleich abgelehnt. |
| Solver | Sechs erfolgreiche Pläne mit isolierter Datenbank und `pkg upgrade -n -U`. Jeweils 0.6.3, 0.6.4 und 0.6.5 allein sowie mit Helfer auf 0.6.6. Die reguläre Suite baut lokale Testpakete. Ein zusätzlicher Vergleich nutzte vorhandene alte Pluginarchive und alte Helfer bzw. daraus erzeugte Testpakete. Ziel für diesen Vergleich war ein temporäres Archiv des Quellbaums ohne Installationsskripte mit einem inerten PQ-Testpaket. Keine echte Paketinstallation. |
| Zustandsmigration | Frühe Fixtures 0.6.3 und 0.6.4 blieben erhalten. `python3 -IB security/mullvad-rotator/tests/capture_upgrade_065.py` reproduzierte `tests/upgrade-065.json` bytegleich aus dem lokalen 0.6.5-Commit. Aktiv, pausiert, Entwurf, Widerruf, offener Befund vor Kürzung, Filter- und Peer-Journal, verwaister Fehler, Budget, Banns, Termin, ursprüngliche MTU und PQ-Wiederanlauf geprüft. |
| Native FreeBSD- und CE-Abnahme | Offen. Linux ohne /dev/kvm, ohne qemu-system-x86_64 und ohne freigegebene FreeBSD-VM oder isolierte OPNsense-Testinstallation. Der MTU-Test meldet `Requires a root shell in a disposable FreeBSD VNET jail`. Der Helfertest stoppt mit `Requires a disposable FreeBSD CI guest without OPNsense`. Kein Befund zu echter Filterwirkung, Kerneleinsatz, Installation oder Leak-Freiheit. |

### Sicherer nächster Schritt

1. **Native Pakete in der Wegwerf-VM prüfen.** Die Vorbereitungs- und Testschritte aus `.github/workflows/manual-package.yml` und `.github/workflows/quantum.yml` für FreeBSD 15.1 amd64 mit den dort gepinnten Quellen verwenden. Nach Vorbereitung der Archive das Plugin mit `/bin/sh ci/build-manual.sh` und den Helfer mit `/bin/sh ci/build-pq-freebsd.sh` bauen. Den dortigen `TestFreeBSDKernelHandoff` und `ci/mtu-freebsd.py --disposable-guest` ausschließlich in einer eigenen VNET-Jail ausführen. Für den temporär signierten Helfertest im Wegwerfgast `/usr/local/bin/python3.13 -I -B ci/companion-freebsd.py --disposable-guest` verwenden. Keine Veröffentlichungsstufe starten.
2. **Upgrade im CE-Labor vorbereiten.** Unabhängigen Verwaltungszugang, VM-Snapshot, verschlüsselte Sicherung von Konfiguration und `/conf/mullvadrotator` vorsehen. Aufträge abschließen, Profile für Wartung pausieren und alte Fehler klären. Der Paketwechsel bleibt passiv. MVC-Modellversion, Manifestformat und PQ-Protokoll bleiben unverändert. Bei paketverwaltetem PQ beide Pakete derselben Ausgabe verwenden und bei ausstehendem Nachweis vor Wiederaufnahme unter **VPN → Mullvad Rotator → Profile → Quantenresistenz → Paket erneut prüfen** bestätigen. Ohne PQ besteht diese Abhängigkeit nicht.
3. **Sperren unterscheiden.** „Automatik angehalten“ belegt nur den Betriebszustand. `gate_status=loaded` erfordert die passenden geladenen PF-Regeln und die State-Prüfung. `absent` zeigt keine zusätzliche offene Sperre. Bei `unconfirmed`, unklarer Zuordnung oder ungeklärtem Altbefund das Gerät unabhängig isolieren. „Nur IPv4“ bietet keinen Nachweis für IPv6. Alte Clientbefunde im passenden Kontext nachtesten und den Konfigurationsnachweis erneuern.
4. **Offene Vorgänge gezielt klären.** Nach [Operations.md](Operations.md) am lokalen Administratorzugang zunächst Ursache beheben und mit `resume-journal` dasselbe Ziel prüfen. Einen anderen Ersatz nur über `inspect-journal` und `replace-journal` mit frischer Bestätigung auswählen. `review-critical` ist für den eng begrenzten Gerätealtfehler vorgesehen. Keine Journaldateien löschen, keine pauschale State-Löschung und keine Rückstufung mit offenen Nachweisen. Für eine Rückkehr eine zusammengehörige vollständige Sicherung isoliert wiederherstellen.
5. **Verkehr messen.** Die sieben Laborfälle und sechs Paketkombinationen in [Lab.md](Lab.md) abarbeiten. Bestehende und neue TCP-, UDP- und DNS-Verbindungen, jede geschützte Familie, beide WANs, Kontrollclient, zweiter Tunnel und Managementpfad beobachten. Bei unerwartetem Verkehr oder unvollständigem Nachweis die Abnahme abbrechen. Erst nach dokumentierter erfolgreicher Wiederaufnahme und anschließender Nachtrotation erneut über Stable entscheiden.

## 0.6.5 · lokale Freigabeprüfung

Ausgangspunkt war `main` mit `e60c11530a743b4a1873f14e178ed426a2258d36` (0.6.4). Die zusätzlich geprüften Altzustände stammen aus `e6f7135bbf35fd0e6f7fe5d5b0ae099288d4191f` (0.6.3). Die Haken bezeichnen lokal ausführbare Regressionen. Die [Betriebsabnahme](Lab.md) bleibt gesondert offen.

- [x] **01** `test_guard_transaction.py` und `test_engine.py` trennen gespeicherten Plan und geladenen Filter. Verlorene Antwort, fünf offene Phasen, bestätigte Entfernung, zwei Uplinks, Teilfehler und Speicherfehler geprüft.
- [x] **A** `test_refused_save_preserves_exact_current_proof_only` und `test_leak_and_explicit_revocation_survive_restart` unterscheiden Ablehnung, Widerruf und ungeklärte Zwischenzustände.
- [x] **09** `ui.test.cjs` prüft HTTP 503 und Timeout für alle drei Teilantworten, vertauschte Reihenfolgen, Dialoge, Tastatur, gelöschte Profile sowie die tatsächliche Zahl und Zuordnung der POSTs.
- [x] **B** `test_draft.py` prüft gesunde Rotation, gesperrte manuelle Rettung und Watchdog beim Benachrichtigungsentwurf.
- [x] **02** `test_recovery_binding.py` und `test_rescue.py` prüfen inaktive PQ-Platzhalter, gesperrte Paare, begrenzte Ersatzwahl, Wiederanlauf und die dauerhafte Buchung vor der ersten Änderung.
- [x] **03** `test_reassign.py`, `test_protected_operations.py` und `test_acl.php` prüfen Single-Hop, Multihop, PQ, alte Eigentumsnachweise, Pause, Zielverlust, fremde Änderung, Abbruch, Exit-Fehler und native Rechte.
- [x] **04** `test_schedule.py` prüft beide Reihenfolgen nach vier Ausfalltagen, 429, Zeitumstellung, konkurrierende Arbeiter, mehrere Profile, Tageswechsel und Abbruch vor oder nach der Buchung.
- [x] **05** `test_dashboard.py`, `test_protected_operations.py` und `widget.test.cjs` vergleichen Freigabe, aktive Regeln und Worker mit geänderten PF-Labels, fehlender Sperre und Widerruf.
- [x] **06** `test_lan.php`, `test_managed.py`, `test_killswitch_hook.py` und `test_routing.py` trennen die native DNS-Variante, WAN-Sperren und fehlende WG-Policy beim Gateway-Ausfall.
- [x] **07** `test_failed_entry_or_exit_reranks_all_18_pairs` und `test_provider_identity_shared_by_preview_manual_restore_and_penalty` prüfen Ersatz außerhalb der ersten fünf und konsistente Betreiberidentität.
- [x] **08** `test_daily_country_visits_cover_every_host_in_30_days` erreicht alle 240, 250, 300 und 500 Hosts. `test_full_loss_keeps_count_and_does_not_win_over_partial_reply` prüft 0/3 und 1/3.
- [x] **C** `ci/test_github_feed.py`, `ci/test_verify_feed.py`, `distribution/tests/test_distribution.py` und `site/test_build.py` prüfen getrennte Kanäle, Rückschritte, Fehler, gleichzeitig geänderte Stände und dokumentierte Verfügbarkeit.
- [x] **D** `test_bad_checksum_survives_restart_before_even_version_can_run`, `test_pending_marker_precedes_pkg_and_survives_aborted_install` und Nachprüfungstests sperren den Helfer vor Ausführung.
- [x] **E** `ci/test_php_runtime.py`, `test_package.py`, `test_upgrade.py` und der native Paketvergleich prüfen Versionen, Paketpläne und erhaltene Altzustände.

### Ausgeführte Matrix auf Linux

| Geprüfter Core-Commit | PHP | Phalcon | Bestanden | Fehler | Offline ausgelassen |
|---|---|---|---:|---:|---:|
| 26.7.11 `92892df20aa292957c5609b75c0d7c2bfd29ada6` | 8.4.28 | 5.24.1 | 624 | 0 | 2 |
| 26.7.11 `92892df20aa292957c5609b75c0d7c2bfd29ada6` | 8.5.14 | 5.24.1 | 624 | 0 | 2 |
| stable/26.7 `532c909592b6baa3dc690ca6c2f8fcdbdf91862b` | 8.4.28 | 5.24.1 | 624 | 0 | 2 |
| stable/26.7 `532c909592b6baa3dc690ca6c2f8fcdbdf91862b` | 8.5.14 | 5.24.1 | 624 | 0 | 2 |

Vor jedem Lauf Core-SHA per `git -C "$OPNSENSE_CORE" rev-parse HEAD` verglichen. PHP mit `php ci/php_runtime.php "$PHP_BRANCH" 5.24.1` einschließlich phalcon, dom, simplexml, gettext, ctype, posix und pdo geprüft. Beide PHP-Laufzeiten nutzten getrennte Erweiterungsverzeichnisse. Anschließend `OPNSENSE_CORE="$core" bash ci/check.sh` gemäß [Build](Build.md) mit Python 3.13.5, Node 24.22.3, PowerShell und JS-Abhängigkeiten aus `npm ci --prefix ci --ignore-scripts --no-audit --no-fund`. Das enthaltene `sh security/mullvad-rotator/tools/check.sh` prüft Syntax und verwendet die native Volt-Ausgabe.

Je Kombination bestanden 423 Plugin-Tests unter Python, 129 JavaScript-Tests, 51 CI-, 15 Distributions-, vier Website- und zwei Suchtests. Gegenüber dem Vergleichswert 452 sind 171 Tests hinzugekommen. Zusätzlich wurde der optionale Pakettest mit `PKG_TEST_BINARY` ausgeführt. Die zwei öffentlichen Leseprüfungen liefen einmal separat mit `MULLVAD_ONLINE=1 python3 -B -m unittest discover -s tests -p '*_live.py' -v` im Plugin-Verzeichnis. Beide bestanden mit temporärem Cache. Der Katalog enthielt zum Prüfzeitpunkt 563 WireGuard-Relays, 522 aktiv, in 50 Ländern. Der Exit-Dienst lieferte HTTP 200 und das erwartete boolesche Feld ohne Hostnamen. Kein Tunnel wurde dazu verwendet oder bewertet.

- Die mobile Prüfung `tests/mobile.cjs` mit Playwright 1.62.1 und Chromium 156.0.8078.79 bestand 24 Szenarien je Kombination (DE/EN, hell/dunkel, 320 bis 812 Pixel Breite, beide Schutzstände, acht Reiter und elf Tabellen). Die API-Antworten waren synthetisch. Kein physisches Telefon wurde geprüft.
- Go 1.27.5 unter Linux amd64 bestand `go mod verify`, `go vet -mod=readonly ./...` und `go test -mod=readonly -race -count=3 ./...` in `pq/`. Die Moduldateien blieben unverändert.
- Der Linux-Build von `pkg` 2.9.99.3 bestätigte Versionsreihenfolge und alle vier Upgrade-Pläne über `pkg upgrade -n -U`. Lokale Archive ohne Installationsskripte, temporäre Datenbanken, nur temporäre Signaturschlüssel. Kein produktiver Feed. Die 16 Zustandskombinationen aus `tests/upgrade.json` basieren auf dem alten Testmodell beider Git-Stände, unter anderem mit offenem Journal und ursprünglicher MTU 1396.
- Die Prüfung des realen FreeBSD-Paketbaus, der Paketinstallation auf CE 26.7 amd64 und des Verkehrs im [isolierten Labor](Lab.md) ist von dieser Linux-Matrix getrennt. Es liegt kein Nachweis zur Leak-Freiheit eines Installationsnetzes vor.

## Rotation, Watchdog und mobile Bedienung mit 0.6.4

Am 17. Dezember 2026 bestanden unter Linux beide Läufe von `bash ci/check.sh` mit CE 26.7.11 (`92892df20aa2`) und stable/26.7 (`532c909592b6`). Pro Lauf bestanden 306 Python-Tests des Plugins, 94 JavaScript-Tests und 53 Prüfungen für CI, Paketverteilung und Dokumentation. Verwendet wurden PHP 8.4.28, Phalcon 5.24.1, Python 3.13.5 und Node 24.22.3.

Mit einem simulierten Multihop-Profil mit Quantenresistenz und einer geänderten PF-Regelkennung blockierte 0.6.3 die normale Rotation, die direkte Paarwahl und die Watchdog-Reparatur mit `manual_review_required`. Im selben Aufbau funktionierten alle drei Wege mit 0.6.4. Die Tests verwenden den echten Auftragsdienst und PF-Parser, ein simuliertes WireGuard-Modell, künstliche PF-Ausgaben und kontrollierte Antworten der Proben.

| Szenario | Nachweis in `tests/` |
|---|---|
| Aktiver Tunnel, bestätigter Ausfall, gezieltes Paar und Reparatur desselben Paars | `test_protected_operations.py` mit `test_rotate_now_after_cosmetic_reload`, `test_existing_063_review_allows_rotate_now_with_stalled_tunnel`, `test_explicit_pair_after_confirmed_outage` und `test_watchdog_recovers_prior_062_review_without_restamping_client_records` |
| Erste Prüfung fehlt, Widerruf, Neustart, Ablauf und bewusstes Löschen | `test_previous_activation_without_review_is_insufficient`, `test_withdrawal_survives_return_to_original_labels`, `test_first_upgrade_tick_preserves_approval_before_history_expires`, `test_cleared_evidence_does_not_leave_reusable_approval` |
| WAN-Block fällt aus, Prüfpfad ändert sich oder ein Leak blieb ungeklärt | `test_rotate_rechecks_live_guard_after_confirming_outage`, `test_watchdog_rechecks_live_guard_after_confirming_outage`, `test_passing_retest_on_changed_nat_does_not_clear_original_leak` |
| Beide IP-Familien und zwei Uplinks | `test_protection_scope.py` prüft IPv6-Sperre und Tunnel, alle sechs Markierungen und Sperren, Adresskonflikte, Aliasänderungen, NAT und die Freigabe je Familie. |
| Dynamische UPnP-Regeln | `test_upnp_child_must_be_readable_and_empty_in_both_rulesets` verlangt lesbare und leere Unterregeln für Filter und NAT. |

Der zusätzliche [Mobiltest](Build.md#check-small-displays) lief pro Core mit Chromium 156 und Playwright 1.62.1. Die native Volt-Vorlage, Styles und Skripte wurden mit simulierten API-Antworten geladen. Deutsch im hellen und Englisch im dunklen Design, jeweils mit freigegebener und gesperrter Rotation, wurden bei 320 × 568, 375 × 667, 390 × 844, 430 × 932, 667 × 375 und 812 × 375 Pixeln geprüft. Je Core bestanden 192 Reiteransichten, 264 Tabellenprüfungen und vier Aufrufe der Tunneleinrichtung. Geprüft wurden unter anderem Wortumbrüche, die letzte Zeile und Spalte, der Scrollhinweis, die sieben Wochentage und verdeckte Bedienelemente am unteren Rand. [Ansichten mit Testdaten](GUI.md#bedienung-am-handy)

Die beiden im Offline-Lauf übersprungenen HTTPS-Tests liefen separat mit `MULLVAD_ONLINE=1`. Beide bestanden. Der Katalog enthielt 563 WireGuard-Relays, davon 522 aktiv, in 50 Ländern. Der Exit-Dienst lieferte HTTP 200 und das erwartete boolesche Feld. Eine Prüfung auf einem iPhone mit Safari, ein produktiver Tunnelwechsel und ein praktischer Leak-Test stehen für diese Version aus. Den getrennten [Laborplan](Lab.md#konfigurationsprüfung-bei-unverändertem-schutz-ab-064) vor dem Einsatz abarbeiten.

## Tunnelreparatur mit 0.6.3

Am 17. Dezember 2026 lief `bash ci/check.sh` unter Linux mit den unten aufgeführten Core-Quellständen 26.7.11 und stable/26.7. Beide Durchläufe bestanden mit PHP 8.4.28, Phalcon 5.24.1, Python 3.13.5 und Node 24.22.3. Pro Durchlauf bestanden 258 Offline-Tests des Plugins in Python, 90 Oberflächentests und 53 Tests für CI, Paketverteilung und Dokumentation. Hinzu kamen die Syntax- und Kompatibilitätsprüfungen.

| Geprüfter Fall | Reproduzierbarer Nachweis |
|---|---|
| „Jetzt rotieren“ und explizite Serverwahl mit Single-Hop, Multihop und optionalem Schlüsselaustausch | [test_rescue.py](https://github.com/Ssakalis/opnsense-plugins/blob/e6f7135bbf35fd0e6f7fe5d5b0ae099288d4191f/security/mullvad-rotator/tests/test_rescue.py) prüft beide Wege einschließlich des doppelten Klicks, der neuen Sitzung und der Exit-Bestätigung. |
| Kill Switch fällt zwischen zwei Arbeitsschritten aus | `test_guard_loss_during_switch_blocks_commit_and_rollback_until_reloaded` unterbricht mehrere Phasen. Der Auftrag bleibt bis zur Klärung im Journal. |
| Platzhalter nach einem Neustart, fremder Peer und konkurrierender Watchdog | [test_recovery_binding.py](https://github.com/Ssakalis/opnsense-plugins/blob/e6f7135bbf35fd0e6f7fe5d5b0ae099288d4191f/security/mullvad-rotator/tests/test_recovery_binding.py) prüft WAN-Nachweis, genaue Zuordnung und gemeinsamen Reparaturzähler. |
| Übernahme alter Prüfungen und Gründe für eine erneute Prüfung | `test_boot_migrates_exact_records_once_and_keeps_component_digests_private` und [test_routing.py](https://github.com/Ssakalis/opnsense-plugins/blob/e6f7135bbf35fd0e6f7fe5d5b0ae099288d4191f/security/mullvad-rotator/tests/test_routing.py) prüfen die Zuordnung je IP-Familie und Änderungen an Regeln, Aliasen und Interfaces. |

Die zwei im Offline-Lauf ausgesparten öffentlichen Vertragsprüfungen liefen separat mit `MULLVAD_ONLINE=1`. Beide bestanden. Der Katalog enthielt 563 WireGuard-Relays, davon 522 aktiv, in 50 Ländern. Der Exit-Dienst lieferte HTTP 200 und das erwartete boolesche Feld. Damit wurde kein Mullvad-Tunnel bestätigt.

Im [FreeBSD-Test](https://github.com/Ssakalis/opnsense-plugins/actions/runs/50157766945) schaltete der Test die lokale WireGuard-Schnittstelle `wg7` im isolierten VNET ab. Der Auftrag „Jetzt rotieren“ erkannte den Ausfall zweimal und brachte die Schnittstelle mit dem gezielten Start des Testadapters wieder hoch. Die MTU blieb bei 1280 Byte. Der [Testaufbau](https://github.com/Ssakalis/opnsense-plugins/blob/e6f7135bbf35fd0e6f7fe5d5b0ae099288d4191f/ci/mtu-freebsd.py) simuliert das OPNsense-Modell, die PF-Regeln und die Gegenstelle.

Der [signierte Build](https://github.com/Ssakalis/opnsense-plugins/actions/runs/50158908273) veröffentlichte [Stable 0.6.3](https://github.com/Ssakalis/opnsense-plugins/releases/tag/opnsense-stable-e6f7135bbf35fd0e6f7fe5d5b0ae099288d4191f). Der bisherige öffentliche Schlüssel bestätigte die Signatur. Wir haben die Prüfsummen im Manifest, beide Pakete, den Paketkatalog und die 45 ausgelieferten Quelldateien gegen den freigegebenen Stand geprüft. [Prüfsummen des optionalen Helfers](Helper.md)

In einer temporären Paketdatenbank unter Linux mit Ziel-ABI FreeBSD 15 amd64 registrierten wir mit `pkg register -t -M` die kompakten Manifeste von 0.6.2. Der Probelauf mit `pkg upgrade -n` gegen den signierten Katalog von 0.6.3 plante das Update des Plugins. Bei bereits registriertem Helfer plante er auch dessen Update. Wir haben keine Paketskripte ausgeführt. Für 0.6.3 stehen das Upgrade auf einer OPNsense-Firewall und der [praktische Client-Ausfalltest](Lab.md) aus. Ältere Live-Ergebnisse gelten jeweils nur für die angegebene Version.

## Einstellungen speichern mit 0.6.2

Im [Oberflächentest](https://github.com/Ssakalis/opnsense-plugins/blob/44618d9303c7ccd4299f8889994a441730779e30/security/mullvad-rotator/tests/ui.test.cjs) haben wir bei einem simulierten Multihop-Profil mit Quantenresistenz die geplante Rotation ausgeschaltet. **Einstellungen speichern** schickte genau einen Schreibauftrag. Es gab keine Vorschau, Aktivierung oder Rotation.

Im [Test des Dienstes](https://github.com/Ssakalis/opnsense-plugins/blob/44618d9303c7ccd4299f8889994a441730779e30/security/mullvad-rotator/tests/test_quantum.py) blieben das Serverpaar, die Schlüssel und die MTU unverändert. Ein weiterer Test prüfte, dass ein bereits eingereihter Rotationsauftrag nach dem Abschalten nicht mehr ausgeführt wird. Bei einem neuen Zeitplan werden bereits verstrichene Termine übersprungen.

Der [FreeBSD-Build](https://github.com/Ssakalis/opnsense-plugins/actions/runs/50058367801) prüfte beide Pakete, die Installation aus einer signierten Testquelle und die MTU an einer isolierten WireGuard-Schnittstelle. Die Server waren simuliert.

## Live-Test mit 0.6.1

**Der Rotator passte die MTU bei jedem Wechsel automatisch an.** Am 16. Dezember 2026 haben wir Plugin und Hilfsprogramm über die signierte Paketquelle von 0.6.0 auf 0.6.1 aktualisiert. Der Test lief auf OPNsense CE 26.7.11p1 mit einem IPv4-Client. Das MTU-Feld in WireGuard war leer. Die laufende Schnittstelle hatte vor dem Test eine MTU von 1420 Byte.

| Schritt | Gemessene MTU |
|---|---:|
| Entwurf speichern und Vorschau öffnen | 1420 Byte |
| Multihop mit Quantenresistenz übernehmen | 1280 Byte |
| Mit Quantenresistenz zu Single-Hop wechseln | 1420 Byte |
| Erneut Multihop mit Quantenresistenz übernehmen | 1280 Byte |
| Quantenresistenz ausschalten und ursprüngliches Profil wiederherstellen | 1420 Byte |

Die MTU änderte sich jeweils erst beim Übernehmen. Der Rotator bestätigte die Ausstiege und ordnete den geschützten Sitzungen ML-KEM-1024 und HQC-256 zu. Der Client bestätigte die erwarteten Ausstiege für beide geschützten Betriebsarten und das ursprüngliche Serverpaar. Die WireGuard-Instanzen, die MTU des Kontrolltunnels und die geladenen Filter- und NAT-Regeln blieben unverändert.

Im [FreeBSD-Test](https://github.com/Ssakalis/opnsense-plugins/actions/runs/49813082268) prüften wir an einer isolierten WireGuard-Schnittstelle zusätzlich die Rotation, eine simulierte Neuverbindung und die Rücknahme der MTU nach einem erzwungenen Fehler. Modell und Gegenstellen waren dort simuliert. Auf der Firewall blieb der IPv4-Kill-Switch geladen. Den Ausfalltest aus 0.6.0 haben wir bei diesem Update nicht wiederholt.

[Signierter Build](https://github.com/Ssakalis/opnsense-plugins/actions/runs/49813084804) · [Prüfung der öffentlichen Paketquelle](https://github.com/Ssakalis/opnsense-plugins/actions/runs/49816370907) · [Quellcode und Prüfsummen](Helper.md)

## Live-Test mit 0.6.0

**Der hybride Schlüsselaustausch funktionierte mit einem und mit zwei echten Mullvad-Servern.** Am 16. Dezember 2026 haben wir den Rotator und das optionale Hilfsprogramm über die signierte Paketquelle von 0.5.1 auf 0.6.0 aktualisiert. Die Testumgebung lief mit OPNsense CE 26.7.11p1 und FreeBSD 15.1 amd64. Für den Test nutzten wir IPv4 und MTU 1280.

| Prüfung | Beobachtung |
|---|---|
| Paket und Herkunft | Drei getrennte FreeBSD-Builds lieferten dieselbe ausführbare Datei. Die installierte Datei entsprach dem signierten Paket. [Quellstand und Prüfsummen](Helper.md) |
| Multihop | Der zweite Austausch lief durch den geschützten Einstieg. Der temporäre Zusatzschlüssel für den Ausstieg war geladen, die Weiterleitung aktiv. Die Oberfläche zeigte „Sitzung zugeordnet · ML-KEM-1024 + HQC-256“. Die Rotator-Probe ergab rund 16 ms. |
| Kill-Switch bei Multihop | Vor und nach dem Ausfall erreichte der IPv4-Client dasselbe Prüfziel auf TCP-Port 80 und 443. Bei ausgeschalteter WireGuard-Schnittstelle liefen beide neuen Verbindungen in einen Timeout. Auch HTTPS mit vorgegebener Zieladresse scheiterte. Die Sperrregel blieb geladen. |
| Wiederverbindung | Nach dem Einschalten bestätigten Rotator und Client erneut denselben erwarteten Ausstieg. Die Zähler für gesendete und empfangene Daten stiegen. |
| Single-Hop | Der Wechsel auf einen einzelnen Server gelang mit beiden Verfahren. Die Rotator-Probe ergab rund 11 ms. Für beide Betriebsarten bestätigten Client-Anfragen mit und ohne DNS-Auflösung und die HTTPS-Probe des Rotators den gewählten Ausstieg. |
| Rückkehr | Ursprüngliches Profil, Serverpaar, Zeitplan und MTU 1420 wurden wiederhergestellt. Es blieb kein temporärer Zusatzschlüssel oder Weiterleitungsprozess aktiv. Die Anzeige für die hybride Sitzung verschwand. |

### Was der Nachweis abdeckt

Der [Helfer](https://github.com/Ssakalis/opnsense-plugins/blob/c92eb359cdeb3d1001972b1021ecf8cd2dd90e31/security/mullvad-rotator/pq/exchange.go#L110-L163) verlangt pro Server beide Antworten und kombiniert die beiden Ergebnisse nach dem [Mullvad-Protokoll](https://github.com/mullvad/mullvadvpn-app/blob/main/talpid-tunnel-config-client/proto/ephemeralpeer.proto). Er vergleicht den gesetzten Zusatzschlüssel des Ausstiegs [direkt im WireGuard-Kernel](https://github.com/Ssakalis/opnsense-plugins/blob/c92eb359cdeb3d1001972b1021ecf8cd2dd90e31/security/mullvad-rotator/pq/main.go#L202-L215). Zusammen mit dem Datenverkehr und dem bestätigten Ausstieg ergibt das einen Funktionsnachweis für diese Sitzungen. Die Anzeige ist keine unabhängige Bestätigung durch Mullvad. Die Quantenresistenz bleibt experimentell.

Im [FreeBSD-Labor](https://github.com/Ssakalis/opnsense-plugins/actions/runs/49800534382) prüften wir zusätzlich fehlerhafte und unvollständige Antworten sowie die Übergabe an WireGuard in einem isolierten VNET-Jail. Der Live-Ausfalltest umfasste einen IPv4-Client und ein Prüfziel bei Multihop. IPv6, DNS-Leaks, ein stiller Ausfall bei aktiver Schnittstelle und Langzeitbetrieb wurden nicht getestet. Die Latenzen sind Momentaufnahmen.

[Signierter Build](https://github.com/Ssakalis/opnsense-plugins/actions/runs/49801686710) · [Prüfung der öffentlichen Paketquelle](https://github.com/Ssakalis/opnsense-plugins/actions/runs/49804008883) · [Eigener Testablauf](Lab.md)

## Live-Test mit 0.5.1

**Multihop mit Quantenresistenz hat im Test funktioniert.** Auf OPNsense CE 26.7.11p1 mit FreeBSD 15.1 amd64 haben wir am 16. Dezember 2026 das Plugin und das optionale Hilfsprogramm über die signierte Paketquelle von 0.5.0 auf 0.5.1 aktualisiert. Die Funktion bleibt experimentell. Neue Profile starten mit ausgeschalteter Quantenresistenz.

| Prüfung | Beobachtung |
|---|---|
| Paket und Herkunft | Beide installierten Pakete bestanden die Integritätsprüfung. Ein lokaler Build mit Go 1.27.5 ergab dieselbe ausführbare Datei wie das [veröffentlichte Hilfsprogramm](Helper.md). |
| Sitzung mit zwei Mullvad-Servern | Mit äußerem IPv4 und MTU 1280 gelangen beide Schlüsselaustausche. Die lokale Weiterleitung lief, der temporäre Schlüssel war geladen und die Empfangs- und Sendezähler stiegen. |
| Ausstieg | Die HTTPS-Prüfung des Rotators und zwei neue Anfragen des Clients mit und ohne Namensauflösung bestätigten denselben erwarteten Ausstieg. Im Test lag die gemessene Latenz bei rund 16 ms. |
| Kontrollierter Ausfall | Bei deaktivierter WireGuard-Schnittstelle liefen neue TCP-Verbindungen eines IPv4-Clients zum Prüfziel auf Port 80 und 443 in einen Timeout. Auch HTTPS mit vorgegebener Zieladresse scheiterte. Die Sperrregel blieb geladen. |
| Wiederverbindung | Nach dem Einschalten bestätigten der Rotator und der Client wieder den erwarteten Ausstieg. Anschließend wurden der ursprüngliche Serverpfad, das Profil und die MTU wiederhergestellt. Es blieb kein temporärer Schlüssel oder Weiterleitungsprozess aktiv. |

Der Versuch prüfte einen IPv4-Client und ein externes Ziel bei abgeschalteter Schnittstelle. Er deckt keine IPv6-Verbindungen, keinen gesonderten DNS-Leak-Test, keinen stillen Ausfall bei aktiver Schnittstelle und keinen Langzeitbetrieb ab. Ein Live-Test der Quantenresistenz mit nur einem Server steht aus.

[Signierter Build](https://github.com/Ssakalis/opnsense-plugins/actions/runs/49794436219) · [Abruf aus dem öffentlichen Paketkanal](https://github.com/Ssakalis/opnsense-plugins/actions/runs/49796178158) · [Testablauf für das eigene Labor](Lab.md)

## Live-Test mit 0.5.0

Am 16. Dezember 2026 auf OPNsense CE 26.7.11p1, FreeBSD 15.1 amd64 mit einem IPv4-Client und verwaltetem Kill Switch geprüft. Installation und Update aus der signierten Quelle sowie die Nachinstallation des Hilfsprogramms über den Rotator gelangen. Bei abgeschaltetem Tunnel scheiterten neue Verbindungen des Clients zu einem externen Ziel auf TCP 80 und 443. Nach dem Wiederverbinden bestätigte Mullvad den ursprünglichen Ausstieg.

Bei zwei echten Multihop-Verbindungen mit Quantenresistenz gelangen Schlüsselaustausch, WireGuard-Handshake und Ping. Die HTTPS-Prüfung des Ausstiegs scheiterte mit MTU 1280. Der Rotator sperrte die Verbindung. Das Problem ließ sich auch ohne Quantenresistenz reproduzieren. FreeBSD meldete beim TLS-Verbindungsaufbau eine zu große Nachricht. Mit kleineren TCP-Segmenten am verbundenen Prüfsocket antwortete derselbe Dienst erfolgreich. Diese Tests decken weder IPv6 noch alle Ausfallszenarien ab.

## Frühere Offline- und API-Tests mit 0.3.0

Stand laut Testumgebung am 15. Dezember 2026. **Kein Produktivnachweis.** Getestet wurden Quellcode, temporäre Modelle, der gerenderte Inhalt der Seite, Skripte und öffentliche API-Verträge. Es gab keinen Zugriff auf eine produktive Firewall, keinen echten WireGuard-Wechsel und keinen praktischen Leak-Test.

## Kompatibilitätsmatrix

| Umfeld | Kombination | Nachweis |
|---|---|---|
| Ziel CE 26.7.11 | FreeBSD 15.1, PHP 8.5, Python 3.13 laut Buildvorgaben | Installation auf OPNsense, Laufzeit und Netzwerk offen |
| GitHub Actions | FreeBSD 15.1-RELEASE amd64, pkg 2.7.5, Plugins-Framework `79dbe8caaa0445850861a360923566638a10ec7f` | [Paketbau und Prüfung](https://github.com/Ssakalis/opnsense-plugins/actions/runs/49479786172) erfolgreich. Kein Start der OPNsense-Dienste. |
| Linux x86-64, Debian 13 | Core 26.7.11, Commit `92892df20aa292957c5609b75c0d7c2bfd29ada6`, PHP 8.4.28 CLI, Phalcon 5.24.1, Python 3.13.5, Node 24.22.3, jsdom 26.1.0 | 161 Plugin-Offline-Tests und 29 DOM-Tests bestanden |
| Gleiches Linux-Testsystem | Core stable/26.7, Commit `532c909592b6baa3dc690ca6c2f8fcdbdf91862b`, gleiche Werkzeuge | 161 Plugin-Offline-Tests und 29 DOM-Tests bestanden |
| Plugins stable/26.7 | `79dbe8caaa0445850861a360923566638a10ec7f`, bmake unter Linux, GNU find mit BSD-Optionsanpassung, Zielwerte 26.7/85/313/amd64, Platzhalter für die Build-Revision | install und metadata in temporärem Staging. 41 Dateien einschließlich Versionsdatei. plist stimmt exakt überein. Paket-Hooks erzeugt und mit sh geprüft. Zusätzlicher Paketversuch mit Linux-ABI in temporärem Verzeichnis. Keine Installation auf dem Host. |
| Öffentliche APIs unter Linux | Python 3.13.5, TLS mit Zertifikatsprüfung | 2 getrennte Online-Tests bestanden |
| Alle weiteren CE-Stände, Business Edition, CARP und HA | Kein Laufzeittest | Keine Freigabe. Unbekannte Service-Signaturen sperren das Schreiben. |

Die wiederholte Ausführung derselben Tests gegen zwei Stände zählt in der folgenden Tabelle nur einmal. Das Testprogramm entdeckt 163 Python-Testfälle im Plugin. Davon sind die beiden externen Tests im Offline-Lauf absichtlich ausgenommen. Einzelne Tests starten PHP, PowerShell oder lokale HTTPS-Gegenstellen.

| Bereich | Anzahl bestanden | Geprüfte Grenzen |
|---|---:|---|
| test_selection | 44 | Feed-Schema, ungültige Zeilen, TLS, 429, Größen, Cache, dynamische Länder und Hosts, alle DE-Kombinationen, Europa/EU, Single-Hop ohne Multihop-Port, getrennte Modi bei Wiederherstellung und Auswahl, Rollen, Scoring, Messalter, Geschichte und gewichtete Auswahl |
| test_adapter | 8 | Beide Originalmodelle. Temporäre XML, native Validierung, Speichern und erneutes Einlesen, nur drei Feldänderungen. Andere Instanz unverändert. Gezielte configd-Argumente mit abgefangenem Transport. Keine laufenden Tunnel. |
| test_model | 1 | Migration und Wiederholung, Speichern, Änderung, Revisionskonflikt und Entfernen im nativen Modell |
| test_engine | 39 | Benachrichtigungen ohne Tunnelwechsel, opt-in nach Upgrade, lokaler Konfigurationsabgleich, geplanter Bericht, Versandfehler, Wechsel zwischen Single-Hop und Multihop, Kompatibilität mit alten Profilen, manuelle Wahl, Messauftrag, Transportfamilie, Reparatur im aktiven Modus. Passiver Start, Entwurf, Vorschau, Aktivierung, falscher Exit, externer Dienst offline, Wiederherstellung, Parallelität und begrenzte Versuche. Simulierte Prozessabbrüche an den sechs Journalphasen sowie beim Schreiben, Anwenden, Prüfen und Commit. Flüchtiger Speicher wird beim Wiederanlauf verworfen. |
| test_probes | 24 | Eingespeiste FreeBSD-Ausgaben, keine Übertragung ohne Nachweis, Zählerdifferenzen, Handshake, IPv6, Einzelausfälle, Watchdog, Grenzwerte, Uhrkorrektur, DST und Neustart |
| test_routing | 12 | Synthetische PF-Ausgaben, MVC/Legacy, A/B/C-Adressumfang, NAT, Multi-WAN, beide Skip-rules-Verhalten, DNS-Kommandos, manuelle Nachweise. curl mit geprüften lokalen TLS-Gegenstellen, PowerShell Core 7.6.9 unter Linux mit Testbefehlen. Keine echte Windows-Netzstrecke. |
| test_acl | 5 | Native Router, Session, Security, ACL und Dispatcher mit Testidentitäten und Backend-Doppel. Alle 23 Endpunkte einschließlich verbotener Rollen, HTTP-Methoden, CSRF, readonly und Eingabegrenzen |
| ui.test.cjs | 15 | Benachrichtigungsoptionen, Profillinks, Testversand, Übernahme ohne Serverwechsel. Moduswahl, aktive und entworfene Einstellungen, manuelle Single-Hop-Jobs. Native PHP-Formulare und Volt mit lokaler Übersetzungshilfe gerendert, JS über jsdom und synthetische Antworten geprüft. DE/EN, Bedienung, Filter/Pagination, Text-Escaping, Fehler, manuelle Nachweise, Doppelklick |
| test_dashboard | 7 | Minimierte Ausgabe, unveränderte Konfiguration, Ausfall- und Prüfstand, Widerspruch beim Exit, Alter und Umfang der Stichproben |
| test_notifications | 14 | Native SystemStatus-Erfassung, lokale Testmeldungen, Versandgrenzen, Deduplizierung, Zusammenfassungen, TLS- und Zielprüfungen mit Testdoppel |
| widget.test.cjs | 6 | Native BaseWidget-Klasse und jQuery, fehlende Berechtigungen, Zeitüberschreitung, verzögerte Antworten, Profilwahl und Bestätigung |
| mullvad.test.cjs | 8 | Alle 63 VPN-internen DNS-Filterkombinationen, lokale Zuordnung, IPv6-Formate, Abbruch, keine Dateiübertragung |
| test_package | 7 | Abgleich der Paketversion und Anleitungen. Temporäre Paket-Hooks, Shell-Syntax, zentrale Sperre, Upgrade/Entfernung, Wartungsmodus, Cron und Boot-Hook |

[Einzelne Testnamen und Ergebnisse](Test-results.txt) sind den Testläufen entnommen. Offline wird keine Mullvad-Verbindung benötigt. Die verwendeten Relay-Daten und Instanzen sind synthetisch. Keine fiktiven Werte werden in den Produktivcode geladen.

## Sammlung und Paketverteilung

Pro Core-Stand wurden zusätzlich 31 Tests ausgeführt. 16 prüfen Versionssuche, Quellkontrakte, SSH-Rollentrennung und begrenzte Dateiübertragung. 10 prüfen die Paketquelle einschließlich eines echten lokalen pkg-Katalogs. 3 Python- und 2 JavaScript-Tests prüfen die Dokumentationsseite. Insgesamt sind es je Stand 221 bestandene Offline-Tests. Die beiden separaten HTTPS-Tests wurden einmal durchgeführt.

- `actionlint` 1.7.12 akzeptierte alle vier Workflows. Die Versionssuche ergab 26.7.11. Je neun WireGuard- und Dashboard/API-Signaturen stimmten auf beiden Referenzständen. Es gab keine produktiven SSH-Verbindungen.
- [Lauf 49479786172](https://github.com/Ssakalis/opnsense-plugins/actions/runs/49479786172) baute aus Commit `7bba9c4fd9ea65553d488dfb38f0278a4e547988` das unsignierte Paket `os-mullvad-rotator-0.3.0.pkg` für `FreeBSD:15:amd64` und OPNsense 26.7. Geprüft wurden Metadaten, Dateiliste, Eigentümer, Schreibrechte und die Syntax aller vier Installations- und Deinstallationsskripte. Die 40 Quelldateien waren nach dem Entpacken bytegleich. Die Versionsdatei ist der 41. Eintrag. Gast, Runner und GitHub meldeten dieselbe SHA-256-Prüfsumme `c7b269f1032e4515a7b4c1b5f9eab9213b7e189b06d282bb36dd0936e6949184`. Sie gilt ausschließlich für diesen Lauf. Die Aufbewahrungszeit des Downloads beträgt sieben Tage. Paketquellen und Website blieben inaktiv.
- Der lokale Versuch mit bmake und einer unter Linux gebauten Version von FreeBSD pkg nutzte einen temporären Git-Stand, eine angepasste find-Aufrufsyntax und ein temporäres RSA-Testschlüsselpaar. Der Harness ersetzte die Plattform- und ABI-Prüfung nur im Laborprozess. Der ausgelieferte Code verlangt FreeBSD für den Paketbetrieb. Erzeugung, Signierung, Prüfung und Umschaltung eines lokalen Katalogs sowie `pkg update` mit isolierter Datenbank wurden für beide Kanäle erprobt. Linux-Artefakte eignen sich nicht für OPNsense und liegen keinem Download bei.
- Keine Meldungen an echte Empfänger. Für ntfy, Gotify und Webhook wurden Transport und Antworten kontrolliert nachgestellt. Die native Glocke wurde in der Core-Statussammlung mit lokalen Testdateien geprüft. Tatsächlicher Empfang, Dashboard und Versand in der installierten Weboberfläche bleiben Teil der VM-Abnahme.
- Das Widget wurde in Chromium mit den hellen und dunklen CE-Stilen bei 450 und 320 Pixel Fensterbreite geprüft. Die Abbildungen zeigen Labordaten. Die Dokumentationsseite wurde lokal erstellt. Links, Suche und Mobilansicht wurden überprüft. Es wurde kein Webserver veröffentlicht.

Für den vollständigen Durchlauf siehe [CI](../../../ci/README.md), [Quellkontrakte](../../../ci/Compatibility.md) und [signierte Paketquellen](../../../distribution/README.md). Der optionale Test mit echtem pkg benötigt `PKG_TEST_BINARY`. Das Protokoll enthält nur Testergebnisse, keine Schlüssel.

## Wiederholen

Im Plugin-Verzeichnis auf einem isolierten Entwicklungssystem ausführen. Für die Vollprüfung sind PHP CLI mit Phalcon, DOM, SimpleXML, gettext, ctype und posix, curl, OpenSSL, PowerShell Core, Node und jsdom erforderlich. Das Hauptskript meldet übersprungene optionale Prüfungen. Es installiert nichts. `OPNSENSE_CORE` muss auf ein vertrauenswürdiges ausgechecktes Core-Verzeichnis mit `src/` zeigen. Die Tests laden daraus ausführbaren PHP-Code. Keine echten Konfigurationsdateien verwenden.

```sh
sh tools/check.sh
git clone https://github.com/opnsense/core.git /tmp/mv-core
npm install --prefix /tmp/mv-js --ignore-scripts --no-audit --no-fund jsdom@26.1.0
export NODE_PATH=/tmp/mv-js/node_modules
export OPNSENSE_CORE=/tmp/mv-core
for commit in 532c909592b6baa3dc690ca6c2f8fcdbdf91862b 92892df20aa292957c5609b75c0d7c2bfd29ada6
do
    git -C /tmp/mv-core checkout --detach "$commit"
    PYTHON=python3.13 sh tools/check.sh
done
```

Der folgende Lauf ruft nur die beiden öffentlichen HTTPS-Endpunkte ab. Er sendet keine Konto- oder Konfigurationsdaten. Beim Test lieferte der Katalog 564 WireGuard-Relays aus 50 Ländern, davon 512 aktiv und 564 mit stboot-Angabe true. Der Connection Check lieferte HTTP 200 und ein boolesches Feld, ohne Exit-Hostname. Dies belegt weder einen VPN-Pfad noch die Attribution eines bestimmten Exit.

```sh
MULLVAD_ONLINE=1 python3 -B -m unittest discover -s tests -p '*_live.py' -v
```

## Offene Prüfungen zum damaligen Stand von 0.3.0

Für 0.3.0 liefen die lokalen Tests in einem Linux-Container, der Paketbau in einer separaten FreeBSD-VM auf GitHub. Eine OPNsense-VM mit Testabonnement stand nicht zur Verfügung. Die [Installationskommandos und Soll-Ergebnisse](Build.md) und der [Laborplan mit Clientbefehlen](Lab.md) sind vor einem Einsatz separat auszuführen. Offen bleiben insbesondere installierter Webserver mit Theme und echter Anmeldung, configd und Cron samt Upgrade/Reboot, aktive PF-Regeln beider Verwaltungswege, gebundene Routerproben, tatsächliche Exit-Attribution, stummer Tunnel, Gateway-down und Rückkehr. Bei laufendem Kontrollverkehr A/B, C, DNS, IPv6, beide WANs, bestehende States, Default-Routen und den zweiten WG-Tunnel pro Szenario messen. Bis dahin lautet der praktische Schutzstatus **nicht geprüft**.

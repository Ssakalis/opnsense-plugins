# Testbericht für Mullvad Rotator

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

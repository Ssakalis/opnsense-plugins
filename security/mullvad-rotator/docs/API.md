# HTTP API 0.6.17

Alle Pfade beginnen mit `/api/mullvadrotator/`. Der native OPNsense-Controller authentifiziert die Websitzung. POST erfordert im Browser das gültige Sitzungstoken im Header `X-CSRFToken`. Die native Oberfläche setzt es über den OPNsense-AJAX-Hook. Ein bereits eingerichteter externer OPNsense-API-Client kann die native Authentifizierung nutzen. Das Plugin benötigt keinen eigenen API-Schlüssel. Kein Schlüssel gehört in Anfragekörper, Browsercode, Screenshots oder URLs. TLS-Zertifikate prüfen.

## Rechte und Verben

Die optionale Tunnelanlage nutzt unmittelbar die nativen HTTPS-Endpunkte
`/api/wireguard/client/add_client/` und `/api/wireguard/server/add_server/` mit
`page-wireguard-config`. Sie ruft keine globale Rekonfiguration auf. Keine Schlüssel
an die nachfolgenden Rotator-Endpunkte übergeben.

Die [Gateway-Einrichtung](Gateway.md) liest die native Gateway-Liste und verwendet
`/api/routing/settings/add_gateway/` mit den nativen Routing-Rechten.
Das Inventar enthält dafür `servers[].gateway`, `clients[].default4`,
`gateway_groups` und `gateway_switching`. Der Rotator wendet keine Systemrouten an.

Rechte sind additiv. **R** steht für `page-mullvadrotator-read`, **K** für `page-mullvadrotator-config`, **B** für `page-mullvadrotator-operate`. Die native Berechtigung `user-config-readonly` unterbindet K- und B-Aktionen zusätzlich. R umfasst Oberfläche, sämtliche Profile, Jobausgaben, Testbefunde und Exporte. Es gibt keine Benutzertrennung innerhalb eines Profils. Betrieb und Konfiguration benötigen zusätzlich R für die Bedienung und Abfrage des Resultats. Bei K auch die Fähigkeit zur Übernahme eines Entwurfs mit realem Peer-Wechsel beachten.

POST nutzt `Content-Type: application/json` und echte JSON-Zahlen und boolesche Werte. Die interne Anfrage einschließlich Aktion ist auf 65.536 Bytes begrenzt. **P** bezeichnet einen Körper mit den zwei Eigenschaften `id` (Profil-UUID) und `rev` (aktuelle 32-stellige Hex-Revision des gespeicherten Profils). Alle UUIDs sind kanonische UUIDv4 in Kleinbuchstaben. Job-Aktionen liefern unmittelbar einen Auftrag. Für Einzelheiten ist dessen Ergebnis maßgeblich.

| Verb und Pfad | Recht | Eingabe | Ausgabe bzw. Job |
|---|---|---|---|
| GET status/index | R | – | now, inventory, defaults, catalog, quantum_available, quantum_installable, profiles mit id, rev, draft, active, paused, state. Ab 0.6.2 zusätzlich settings_fields. |
| GET status/dashboard | R | – | now, catalog_ok, can_operate, profiles mit aktivem Modus, Standort, Messreihe und Prüfstand |
| GET status/catalog | R | – | Katalog und Ländergruppen nach Vorgaben |
| GET status/catalog/{id} | R | Profil-UUID | relays, summary (countries, pairs, reason, eu, europe, orphans), Rollenfehler im jeweiligen Relay nach Entwurf |
| GET status/history/{id} | R | Profil-UUID | history, checks, records chronologisch. Die UI exportiert nur die Spalten der Historie lokal als JSON. |
| GET status/job/{job} | R | Job-UUID | status, progress, ggf. result oder error |
| POST status/audit | R | P | Job mit PF-Befunden zum Entwurf, fingerprint, counters, sources, probe_safe, verified, review und ggf. guard_plan |
| POST settings/guard | K, Firewall Rules und Source NAT | P, enabled, plan | Job für WAN-Sperre, ggf. LAN-Regeln und Routerprobe mit Neuladen des Filters. |
| POST status/preview | R | P | Job mit ranked, issues, reason, current_allowed, time, rev, version. Kein Peer-Wechsel und keine aktiven Messungen. |
| POST settings/save | K | profile, optional apply_settings | Synchron. Standardmäßig nur Entwurf, Antwort mit id oder feldbezogenen Fehlern. [Einstellungen direkt übernehmen](#einstellungen-ohne-serverwechsel-übernehmen) |
| POST settings/installhelper | K und System: Firmware | `{"confirm":true}` | Job für die Installation von `mullvad-rotator-pq`. Unabhängig vom Profil. |
| POST settings/installhelper | K und System: Firmware | `{"confirm":true,"verify_only":true}` | Bereits installiertes Paket lokal nachprüfen. Kein Download. |
| POST settings/notifytest | K | P | Job für einen expliziten Test an die aktiven Kanäle, auch bei Pause. Pro Profil höchstens einmal pro Minute. |
| POST settings/record | K | P und record | Job mit neu geprüftem Audit einschließlich manueller Verifikation |
| POST settings/activate | K | P | Job zur Übernahme mit Auswahl und Pfadprüfung. Ausnahmen für Benachrichtigungen und einfache Einstellungen siehe unten. |
| POST settings/pause | K | P | Job pausiert die Automatik. Die vorhandene Verbindung bleibt erhalten. |
| POST settings/resume | K | P | Job prüft Schutz, Bindung und bestehende aktive Regeln vor Freigabe |
| POST settings/release | K | P | Job prüft die aktuelle Verbindung und gibt sie an die native Verwaltung zurück |
| POST settings/baseline | K | P | Job zur expliziten geprüften Rückgabe der zulässigen ursprünglichen Werte |
| POST settings/remove | K | P | Job löscht einen unverwalteten Entwurf und seine lokalen Daten |
| POST settings/clear | K | P | Job löscht Verlauf, Proben und manuelle Belege. Neue Verifikation erforderlich. |
| POST service/refresh | B | `{}` | Job für gemeinsamen öffentlichen Katalog. Ergebnis fetched, version und rejected |
| POST service/measure | B | P, ab 0.6.8 optional `catalog` | Job mit WAN-Entry-Proben nach Entwurf, Ergebnis nach Host gruppiert |
| POST service/check | B | P | Job prüft die Verbindung einschließlich Ausgangsserver. Keine Reparatur. |
| POST service/rotate | B | P | Job wechselt nach aktiven Regeln einen Server oder beide Hops, bei bestätigtem Ausfall mit [Reparatur](#reparatur-mit-serverwechsel) |
| POST service/manual | B | P und `entry`, bei Multihop zusätzlich `exit` (Katalog-Hostnamen) | Job prüft die aktive Richtlinie und übernimmt auch bei [Reparatur](#reparatur-mit-serverwechsel) ausschließlich das angeforderte Ziel |
| POST service/reassign | B | P, `entry`, bei Multihop `exit`, `catalog` und `confirm=true` | Ausschließlich das angegebene zulässige Ersatzziel übernehmen, eine Pause bleibt bestehen. |
| POST service/restore | B | P | Job für die letzte andere bestätigte, weiterhin zulässige Kombination |

Die Oberfläche sendet bei `service/measure` zusätzlich die `version` aus
`GET status/catalog/{id}` als `catalog` (64 Hex-Zeichen aus `0–9` und `a–f`,
identisch mit `catalog.version` aus `GET status/index`). Weicht die Version zu
Messbeginn ab, meldet der Worker `catalog_changed` und sendet keine Proben.
Ohne dieses Feld gilt
wie bisher der beim Worker-Start geladene Katalog. Das Ergebnisformat bleibt
gleich. Vor der Anzeige Profil-ID, Revision und Katalogversion erneut prüfen.

## Aktive Freigabe und Diagnose ab 0.6.6

`GET status/index` liefert unter `permissions` boolesche Rechte je Operation. Die Namen entsprechen den Aktionen, etwa `rotate`, `check`, `manual`, `installhelper`, `guard`, `save` und `activate`. `tunnel` und `gateway` betreffen die nativen Assistenten. Das Widget erhält `rotate` und `check`. `user-config-readonly` sperrt schreibende Aktionen. Die Endpunkte prüfen unabhängig von diesen Hinweisen erneut Methode, CSRF und Rechte.

- `profiles[].state.actions` enthält je aktiver Aktion einen Sperrgrund oder die leere Zeichenfolge für eine mögliche Vorprüfung. Fehlende Informationen ergeben keine Erlaubnis. Beispiel für einen gesunden aktiven Tunnel mit reinem Benachrichtigungsentwurf ist `{"rotate":"","repair":"draft_pending"}` als Auszug. Die gesunde Rotation übernimmt den Entwurf nicht. Bei einer Störung die Meldungseinstellungen vorher getrennt bestätigen.
- `state.active_review` bewertet die aktive Richtlinie. `state.audit` bewertet den Entwurf. `retests` nennt noch erforderliche manuelle Wiederholungen mit `scenario`, `device` und `family`. `evidence_invalid=true` bedeutet, dass Prüfbelege beschädigt oder unvollständig sind. Ein allgemeines Review genügt dann nicht. `clear` entfernt positive Freigaben, der offene negative Befund bleibt bestehen. Die API enthält weder die internen Prüfsummen dieser Sperre noch die Abschlussbelege.
- Ab 0.6.7 weist das optionale `evidence_uncertain=true` auf einen offenen Altbefund ohne eindeutige Pfadzuordnung hin. Die in `retests` genannten Prüfungen auf dem aktuellen Weg wiederholen. Eine bloße Änderung der Regelbeschreibung löst offene Clientbefunde nicht auf.
- Für `gate_status=loaded` müssen auch der LAN-Eingang, die benötigten Uplinks und das Tunnelgerät eindeutig zugeordnet und durch PF gefiltert sein. Bei `gate_scope` die [Interface-Zuordnungen und Adresskonflikte](Routing.md#einzelbefunde-bei-gateway-ausfall) einschließlich VIPs prüfen.
- Bei einer Unterbrechung trennen `critical`, `journal_own`, `last_confirmed` und `gate_status` die Mutationssperre, belegten eigenen Zwischenstand, letzte bestätigte Hostnamen und zusätzliche Clientsperre. `loaded` erfordert passende geladene Regeln und geprüfte PF-States. `unconfirmed` und `absent` belegen keine Clientsperre. Bei `gate_states`, `gate_scope`, `gate_unconfirmed` oder `orphan_critical` die [lokale Wiederherstellung](Operations.md) beachten. Nur der lokale Administrator kann das Journal gezielt fortsetzen. Es gibt keinen HTTP-Endpunkt zur Freigabe.
- `quantum_helper` kennzeichnet außerdem eine unterbrochene Installation ohne Paketspuren (`interrupted`) oder eine unvollständige Installation (`incomplete`). Nur bei `quantum_installable=true` und ausdrücklicher Bestätigung einen Installationsjob senden. `verify_only=true` prüft ausschließlich vorhandene Pakete. Bei unklarer Zuordnung die [Paketreparatur](Helper.md) befolgen.

## Zuordnung und Anzeigen ab 0.6.5

`status/catalog/{id}` und `status/history/{id}` geben `id` und `rev` zurück. Beide müssen zum Profil aus `status/index` passen. Auch `version` der Serverliste muss mit `catalog.version` übereinstimmen. Bei 503, Timeout, fehlendem Profil oder geänderter Revision die Ansicht vollständig neu laden. Beim Anlegen keine fremde ID oder Revision übermitteln.

`state.audit.wan_guards[]` zeigt `family`, `uplink`, `loaded` und die Regelkennung `id`. `probe_paths[]` trennt pro Familie `protected` (WAN-Sperre der Routerquelle) und `routed` (vorhandene WG-Policy). Die aktive Messung steht in `last_check`. `guard_rule_conflict` und `dns_native_required` erfordern eine Regelprüfung. Der Dashboard-Wert `rotate_block` bezeichnet eine konkrete Sperre des aktiven Profils. Ein Benachrichtigungsentwurf kann bei gesundem Tunnel offenbleiben. Die Reparatur über „Jetzt rotieren“ verlangt vorher die explizite Übernahme des Entwurfs.

`state.reassignment` liefert bei einem Zuordnungsproblem `reason`, `allowed`, die bisherige Hostnamenliste `previous` oder null und die Katalogversion `catalog`. Bei `relay_removed` oder `relay_identity_changed` nur nach Vergleich von Profil, Instanz und bisherigem Ziel mit dem gewünschten Ersatz bestätigen. Beispiel mit synthetischen Werten für Multihop, im Single-Hop `exit` weglassen.

```json
{"id":"10000000-0000-4000-8000-000000000004","rev":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","entry":"ch-lab-wg-001","exit":"de-lab-wg-002","catalog":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","confirm":true}
```

`POST service/reassign` liefert wie `service/manual` eine Job-ID. Die Aktion verbraucht ab dem ersten möglichen Eingriff das gemeinsame Reparaturbudget. Sie benötigt denselben aktiven und gespeicherten Stand, überprüften Kill Switch, belegte bisherige Zuordnung sowie einen aktuellen Katalog. `ownership_unknown`, `external_change`, `runtime_peer` und `catalog_ambiguous` verlangen eine Klärung. Ein anderer Host unter demselben Namen darf nicht als Ersatz gewählt werden. `reassign_failed` sperrt die Automatik. Die [Diagnose an der Konsole](Operations.md) lässt die Sperren bestehen. Ein gelistetes inaktives Relay begründet keine Sonderfreigabe.

## Profil

Die Zusatzfelder sind optional. Die API erhält beim Bearbeiten fehlende Zusatzfelder des gespeicherten Entwurfs. Ohne Konfiguration sind alle neuen Optionen aus.

| Feld im Profil | Typ und Wirkung |
| --- | --- |
| `quantum` | Boolean ab 0.5.0. Ohne Angabe in älteren Profilen `false`. Seit 0.6.0 aktiviert `true` ML-KEM-1024 und HQC-256 gemeinsam für jeden beteiligten Server. |
| `prefer_owned`, `ram_only` | Boolean für weiche Eigentumspräferenz bzw. zwingend bestätigtes `stboot` |
| `excluded_providers`, `preferred_cities`, `preferred_hosts` | Listen aus Betreibernamen, Stadtcodes bzw. Hostnamen für beide Rollen |
| `notify_channels` | Teilmenge aus `native`, `ntfy`, `gotify`, `webhook`. Standard ist die leere Liste. |
| `notify_events` | Teilmenge aus `problem`, `recovery`, `rotation`. Voreingestellt sind Störung und Erholung. |
| `notify_summary` | `off`, `daily` oder `weekly`. Erfordert ausgewählte Kanäle für den Versand. |

`status/index.notify_available` nennt die lokal konfigurierten Kanäle. `profiles[].state.notifications` und der Testjob liefern bei erfolgtem Versandversuch `time`, `event`, `delivered` und `failed`. Ab 0.6.9 stehen in `delivered` und `failed` ausschließlich gewählte Kanäle mit ihrem jeweiligen Ergebnis. Bei einem Schreibfehler der Glocke kann `native` in `failed` und ein externer Kanal gleichzeitig in `delivered` stehen. Ein fehlender Abschlussbefund lässt die Zustellung offen. Der manuelle Test meldet in diesem Fall `notify_failed` und behält die Testsperrzeit bei. Auch bei beendetem Job die fehlgeschlagenen Kanäle prüfen. `notify_disabled` bezeichnet fehlende aktive Kanäle, `notify_cooldown` die Testsperrzeit, `notify_failed` einen technischen Fehler. Es gibt keinen API-Endpunkt zum Auslesen von Tokens oder Setzen von Versandzielen. [Versand und Datenumfang](Notifications.md).

Das [Widget](Widget.md) liest `status/dashboard` per GET. Beispiel bei leerem Bestand

```json
{"ok":true,"now":1782648000,"catalog_ok":false,"can_operate":false,"profiles":[]}
```

`settings/guard` erfordert **Firewall: Rules** und **Firewall: NAT: Source NAT**. Der Controller
prüft unter `/api/firewall/` die Rechte für `filter/add_rule/`, `filter/set_rule/`,
`filter/apply` und `source_nat/add_rule/`. Zum Einschalten oder Erweitern nach `status/audit`
die vorgeschlagenen Änderungen bestätigen und `enabled=true` mit dem unveränderten
`guard_plan` als `plan` senden. Der Server prüft Quelle, LAN, Uplinks, Revision und Regelsatz erneut.

Der Basisplan enthält `sources`, `lan` und `uplinks`. Das optionale Objekt
`guard_plan.managed` enthält `alias`, `local`, `probe`, `gateway`, `device` und `next_hop`.
Bei genau einer IPv4-Quelle kann die Aktion damit die passende LAN-Freigabe anpassen,
die folgende LAN-Sperre ergänzen und Regeln für die Tunneladresse der Routerprobe erzeugen.
Eine vorhandene WAN-Sperre lässt sich nur bei identischem Schutzbereich erweitern.

Bei `guard_restored` oder `guard_unconfirmed` den Stand über `status/index` neu lesen. `profiles[].guard` enthält den
gespeicherten Bereich oder null. `state.guard_loaded` meldet, ob die erwarteten Regeln geladen sind.
Bei `state.guard_status=unconfirmed` bleibt jede abhängige Änderung gesperrt. Ausschließlich
`state.guard_target` unverändert als `plan` mit `enabled=true` und der frisch gelesenen Revision
bestätigen. Der Abgleich kann den positiven Plan neu laden. Er wiederholt keine LAN-Änderung.
Bei `guard_restored` ist das Abschalten fehlgeschlagen und der ursprüngliche Schutz wieder belegt.
`state.guard_status=restored` bezeichnet dieses Ergebnis. Die aktuelle PF-Prüfung bleibt maßgeblich. Ausschalten erfordert
`enabled=false` mit `plan=null`. Die nativen LAN-Regeln bleiben dabei erhalten.
Nach einer Änderung die neue Profilrevision abrufen.
Die [Grenzen der Sperre](Routing.md) vor dem Einsatz prüfen.

Die Profile enthalten `id`, `rev`, `status`, `watchdog`, `samples` sowie bei verfügbarem Befund `evidence`. Jede Probe liefert `time`, `ms`, `loss`, `jitter` und `passed` (1, 0 oder null). Bedienelemente werten `can_operate`, `can_rotate` und `can_check` aus. Die Rechte der normalen POST-Endpunkte gelten unabhängig davon. Der [lokale Import](Mullvad.md) benötigt keinen Upload. Bei eindeutig zuordenbaren Clients gibt `status/index` in `inventory.clients[].mullvad` Entry, Exit, die Transportfamilie `outer` (4 oder 6) und den SHA-256-Abgleichswert der öffentlichen Relay-Daten aus.

Beim Anlegen `status/index.defaults` kopieren. Bei einer Bearbeitung das **vollständige** Objekt `draft` zurücksenden und `id` sowie `rev` im Objekt `profile` setzen. Fehlende Felder werden durch Vorgaben ersetzt. Fehlt bei der Bearbeitung nur der Modus, bleibt der Wert aus dem gespeicherten Entwurf erhalten. Ein Minimalbeispiel mit fiktiven Referenzen für ein neues Profil folgt.

```json
{"profile":{
  "name":"Testnetz", "server":"10000000-0000-4000-8000-000000000001",
  "peer":"10000000-0000-4000-8000-000000000002",
  "gateway4":"10000000-0000-4000-8000-000000000003",
  "instance":7,"interface":"opt7","source_interfaces":["lan"],
  "source_alias":"MULLVAD_CLIENTS","alias6":"CLIENTS6","local_alias":"MV_LOCAL",
  "wan":"wan","uplinks":["wan","opt2"],"ipv6":"block","outer":4,"multihop":false,
  "entry_mode":"include","entry_countries":["DE","CH"],
  "excluded_countries":[],"schedule":false,"watchdog":false
}}
```

- Nur `inventory.servers[].uuid`, dessen `peers` und die passenden `gateways[].uuid` verwenden. Interface-Werte sind Zuweisungsschlüssel. Aliaswerte sind Namen. Der äußere IPv6-Transport erfordert `outer=6` und ist unabhängig von der IPv6-Richtlinie der Clients.
- `ipv6` ist standardmäßig `block`. Bei `tunnel` zusätzlich `gateway6` angeben. Beide Richtlinien erfordern eine Prüfung für IPv4 und IPv6. Nur für reine IPv4-Clients `ipv6=ipv4_only` explizit setzen. `alias6` und `gateway6` müssen dann leer sein. Enthält die geladene Quelltabelle IPv6-Adressen, meldet die Prüfung einen Fehler. IPv6-Verkehr kann in diesem Modus das VPN umgehen.
- `multihop` ist ein JSON-Boolean. Neue Profile verwenden `false`. Beim Lesen von Entwürfen und aktiven Richtlinien aus 0.1.0 ohne dieses Feld gilt `true`. Das Einlesen allein ändert den gespeicherten Stand nicht. Beim Speichern den gewünschten Wert explizit mitsenden. Eine Modusänderung erfordert eine neue Vorschau und Aktivierung.
- Die Filter `entry_` bzw. `exit_` umfassen `mode` (include/exclude), `countries` (ISO groß), `cities` (Stadtcodes klein), `hosts`, `providers` (je Listen) und `owned` (any/owned/rented). Im Single-Hop gelten nur `entry_*`, `excluded_countries` und `outer` für die Serverauswahl. Der Server liefert Adresse und Schlüssel, der Port ist UDP 51820. Bei Multihop kommen die Exit-Filter und die Schalter `different_countries`, `different_providers`, `no_swap` hinzu. Siehe [Auswahl](Selection.md).
- `schedule`, `days` (ISO 1–7), `at` und `refresh_at` (HH:MM lokal), `attempts` (1–3), `ban_minutes` (5–1440 Minuten), `target_ms` (1–5000), `retention` (1–90 Tage). `watchdog`, `interval` (1–60 min), `threshold` (1–10), `grace` (30–3600 s), `retries` (0–2), `cooldown` (1–120 min), `limit` (1–6 pro Stunde), `targets` (mindestens zwei verschiedene aus cloudflare, quad9, google).
- `record` enthält `fingerprint` aus dem Audit, `scenario` (normal/silent/down/restored/review), `family` (4/6), `device` (A/B/C oder bei review admin), `result` (untested/passed/failed/leak), `local` und `dns` (bool), `counters` (Zählerstand vor dem Test). Ausschließlich tatsächliche eigene Befunde protokollieren. Die GUI hält ein zehnminütiges Beobachtungsfenster. Der Server prüft den aktuellen Fingerabdruck erneut.
- `verified` beim Audit bezeichnet die **manuelle Konfigurationsprüfung**. Bei `ipv4_only=true` akzeptiert das Audit nur Nachweise mit `family=4`. Dann genügt für die manuelle Prüfung ein bestandener IPv4-Nachweis mit `scenario=review` und `device=admin`. Praktische Nachweise stehen einzeln in `records`. `verified` beim Tunnelcheck bezeichnet den geprüften Routerpfad.

### Nächste Termine

Für `days` sind ein bis sieben ganze Zahlen von 1 (Montag) bis 7 (Sonntag) zulässig. Die Reihenfolge der ISO-Wochentage ist frei. Bei gleicher lokaler Uhrzeit und unverändert aktivierter Rotation bezeichnen `[6, 7]` und `[7, 6]` denselben Wochenplan. Die API behält die übermittelte Reihenfolge im Profil.

Ab 0.6.17 bleibt bei einer reinen Umordnung ein offener Termin nachholbar und ein übersprungener Termin übersprungen. Das gilt beim direkten Speichern und bei der Übernahme eines Entwurfs mit unverändertem Peer. Für denselben Kalendertag bleiben auch `retry_at`, der Fehlergrund, die Anzahl der Versuche und ein bereits erreichter Stopp erhalten.

Bei `status/index` gibt `profiles[].state.next_run` die nächste Rotation als Unix-Zeit an. Bei der erstmaligen Übernahme ohne Serverwechsel zählt der nächste zukünftige Termin. `state.watchdog.checked_at` bezeichnet den letzten Watchdog-Zyklus. Bei einer reinen Intervalländerung ist `next_check` dieser Zeitpunkt plus das neue Intervall in Sekunden. Ein erreichter Termin wird beim nächsten zulässigen Tick verarbeitet. Ohne gültigen Prüfzeitpunkt kann `next_check` fehlen. Bei Pause oder deaktiviertem Watchdog liefert `state.watchdog` den Status `paused` ohne Termin. `retry_after` gilt separat für den nächsten Reparaturversuch.

### Prüfnachweise je IP-Familie

Ab 0.6.4 kann der Bericht von `POST status/audit` bei einem aktiven Profil die bestehende Konfigurationsprüfung für [unveränderten Schutz](Routing.md#wann-die-bestätigung-weiter-gilt) anerkennen. Dann enthält `review_basis` den Wert `protection` und `review` für die betroffene IP-Familie den Eintrag `protected`. Bei gespeichertem Kill Switch gibt `guard_loaded` den aktuellen Ladezustand an. Ein Sperrgrund kann in `guard_error` stehen. Diese Felder beschreiben das Ergebnis des Dienstes. Der Client kann sie nicht als Freigabe übermitteln. Die Prüfung erzeugt keinen neuen manuellen Befund und bestätigt keinen praktischen Ausfalltest.

Beispielauszug für ein Profil mit reinem IPv4-Schutz

```json
{"verified":true,"guard_loaded":true,"probe_safe":true,"review_basis":"protection","review":{"4":["protected"]}}
```

Ab 0.6.3 enthält der Bericht von `POST status/audit` im Objekt `review` für jede erforderliche Familie eine Liste. Bei `ipv4_only` gibt es nur den Schlüssel `"4"`. Bei `block` und `tunnel` kommt `"6"` hinzu. Im folgenden Beispiel haben sich Regeln und Übersetzung geändert. Für IPv6 fehlt eine manuelle Prüfung.

```json
{"verified":false,"review":{"4":["review_rules","review_nat"],"6":["missing"]}}
```

- `passed`, `failed`, `leak` oder `untested` beschreiben den letzten passenden manuellen Befund. `missing` heißt, dass kein Nachweis vorliegt. `changed` kennzeichnet einen veralteten Stand ohne genauere Zuordnung, etwa nach einem Update.
- `review_profile`, `review_interfaces`, `review_gateways` und `review_aliases` betreffen die Zuordnung im Profil, Interfaces und Adressen, Gateways oder Alias-Inhalte. `review_config` betrifft die native Firewall- oder Routingkonfiguration. `review_rules` und `review_nat` betreffen die geladenen PF- bzw. NAT-Regeln.
- Auch bei `passed` oder `protected` die Felder `errors`, `probe_safe` und `verified` sowie die geladenen Sperren prüfen. Ein früherer Client-Befund über ein Leck kann weiterhin blockieren. Nach jeder Korrektur neu prüfen und tatsächliche Beobachtungen getrennt dokumentieren.

## Einstellungen ohne Serverwechsel übernehmen

Ab 0.6.2 liefert `GET status/index` die Liste `settings_fields`. Sie enthält unter anderem Zeitplan, Watchdog und bevorzugte Latenz. Fehlt die Liste, unterstützt diese Version die direkte Übernahme nicht.

1. Bei einem bereits aktivierten Profil den vollständigen Entwurf mit `active` vergleichen. Zum Abschalten der geplanten Rotation nur `schedule` auf `false` setzen.
2. An `POST settings/save` das vollständige `profile` einschließlich `id` und `rev` senden. Auf derselben Ebene wie `profile` zusätzlich `"apply_settings":true` setzen.
3. Die Antwort muss `ok=true` und `settings_applied=true` enthalten. Die Änderung gilt sofort für Entwurf und aktive Einstellungen. Peer und Pausenstatus bleiben erhalten. Die neue Revision mit `GET status/index` abrufen. Keinen weiteren Aktivierungsauftrag senden.

Der Server prüft Revision, Vollständigkeit und Unterschiede erneut. Bei einem neuen Profil, fehlenden Einstellungen, fehlender Änderung oder Abweichungen außerhalb von `settings_fields` lehnt er die direkte Übernahme mit `settings_changed` ab. Bei `state.quantum_pending=true` meldet er `quantum_required`. Den aktuellen Stand prüfen, bevor eine andere Aktion ausgelöst wird.

Ohne `apply_settings` ändert `settings/save` nur den Entwurf. Bei `state.settings_only`, `state.notifications_only` oder `state.settings_with_notifications` übernimmt `settings/activate` die gespeicherten Änderungen ohne Serverwechsel. Meldungseinstellungen erfordern immer diese ausdrückliche Bestätigung. Neue Profile und Änderungen an Länderfiltern, Routing oder Tunnelmodus erfordern die vollständige Aktivierung mit Vorschau.

## Quantenresistenz

Bei `quantum=true` und `multihop=true` setzt der Rotator ab 0.6.1 die MTU des laufenden Tunnels beim Anwenden auf 1280 Byte. Beim Verlassen dieser Kombination stellt er die ursprüngliche MTU wieder her. Dafür gibt es kein zusätzliches Profilfeld. Speichern und Vorschau ändern die MTU nicht.

`GET status/index` meldet mit `quantum_available` die lokale Verfügbarkeit des Hilfsprogramms. Nur wenn das Programm fehlt und `quantum_installable=true` ist, bietet die Oberfläche die [Installation](GUI.md#hilfsprogramm-installieren) an. Sie erfordert zusätzlich zu K das Recht `page-system-firmware-manualupdate`.

`quantum_helper` unterscheidet `missing`, `manual`, `checking`, `verified`, `unverified`, `incompatible` und `failed`. `quantum_verifiable` zeigt die erforderlichen Rechte für die Nachprüfung. Bei `quantum_verify` oder unterbrochener Prüfung zunächst Paketpaar und Integrität prüfen und die lokale Nachprüfung ausdrücklich bestätigen. Ein GET erzeugt keine Paketfreigabe.

Zur Installation nach ausdrücklicher Bestätigung ausschließlich `{"confirm":true}` an `POST settings/installhelper` senden. Der Auftrag prüft das Paket im signierten Repository `SsakalisPlugins` auf Übereinstimmung mit Version und Commit des installierten Plugins. Paketname, URL, Profil und weitere Felder sind keine zulässigen Eingaben. Den Auftrag mit `GET status/job/{job}` verfolgen und bei `done` die Verfügbarkeit mit `GET status/index` prüfen. Die Installation ändert keine Profile.

`draft.quantum` beschreibt den Wunsch im Entwurf, `active.quantum` die aktive Vorgabe. Zur aktuell zugeordneten hybriden Sitzung gehören `state.runtime.quantum=true` und `state.runtime.quantum_suite="ML-KEM-1024 + HQC-256"`. Das Widget erhält die Kennung bei passender Sitzung in `profiles[].quantum_suite` über `GET status/dashboard`. Eine alte Sitzung aus 0.5.x oder ein früherer Prüfwert in `last_check` genügt dafür nicht. Zusätzlich Handshake, Datenfluss und erwarteten Exit prüfen. Keine privaten Schlüssel, PSKs oder Hilfsprogramm-Pfade an die API senden.

Nach [Einrichtung](GUI.md#quantenresistenz-im-labor) die Änderung mit `settings/save`, Routingprüfung, `status/preview` und `settings/activate` übernehmen. Bei `state.quantum_pending=true` die Ursache des fehlgeschlagenen Wechsels prüfen und das Profil ausdrücklich erneut aktivieren. Die Automatik bleibt bis dahin gesperrt. Vor `settings/release`, `settings/baseline` oder dem Abschalten des Kill Switch die Vorgabe ausdrücklich auf `false` setzen und übernehmen.

| Fehler | Prüfung |
| --- | --- |
| `quantum_unavailable` | Installation und Rechte des Hilfsprogramms |
| `quantum_repo` | Signierte Paketquelle, unterstützte Plattform, passende Version und Commit |
| `quantum_install` | Installation des Pakets fehlgeschlagen. Paketstatus prüfen. |
| `quantum_guard` | Vollständiger verwalteter IPv4-Kill Switch und geladene Regeln |
| `quantum_conflict` | Bei der Installation vorhandene Datei prüfen. Beim Tunnel Zuordnung, Allowed IPs und fremden PSK prüfen. |
| `quantum_mtu` | Sichere Anpassung der Tunnel-MTU nicht möglich. Aktuellen Wert und offene Änderungen in WireGuard prüfen. |
| `quantum_failed`, `quantum_runtime` | Schlüsselaustausch oder Sitzungszuordnung unbestätigt. Tunnel und Verlauf prüfen. |
| `quantum_required` | Bei `state.quantum_pending` den fehlgeschlagenen Wechsel klären und erneut aktivieren. Vor Rückgabe des Tunnels oder Abschalten des Kill Switch die Quantenresistenz ausschalten und den Entwurf übernehmen. |

## Manuelle Wahl und Ergebnisformat

Für `POST service/manual` zählt der aktive Modus. Bei abweichendem Entwurf wird die manuelle Wahl mit `draft_pending` gesperrt. Im Single-Hop den Schlüssel `exit` weglassen.
Die folgenden Bezeichner sind fiktiv.

```json
{"id":"10000000-0000-4000-8000-000000000004","rev":"11111111111111111111111111111111","entry":"de-test-wg-001"}
```

Bei Multihop zwei unterschiedliche Hostnamen aus dem aktuellen Katalog übergeben.

```json
{"id":"10000000-0000-4000-8000-000000000004","rev":"11111111111111111111111111111111","entry":"de-test-wg-001","exit":"se-test-wg-002"}
```

Vorschau, aktueller Pfad und Verlauf behalten das Format für zwei Rollen.
Bei Single-Hop enthalten `entry` und `exit` denselben Hostnamen. In Listen
steht dieser Name an beiden Positionen. `summary.pairs` zählt dann einzelne Server.

## Reparatur mit Serverwechsel

Ab 0.6.3 führen `POST service/rotate` und `POST service/manual` bei intaktem Tunnel den regulären Wechsel durch. Bei einem bestätigten Ausfall führen dieselben Aufträge die Reparatur aus. Das Profil muss aktiv sein und darf nicht pausieren. Die Aktion erfordert zwei eindeutige Ausfallbefunde, den gespeicherten und geladenen Kill Switch, einen abgesicherten Prüfpfad und gültige manuelle Nachweise. Sie belässt die Schutzregeln während des gesamten Vorgangs. Weder administrative Abschaltung noch Sperrfristen lassen sich damit übergehen.

An `POST service/rotate` nur Profil und Revision senden. Bei Multihop wechseln dann beide Server nach den Regeln der geplanten Rotation.

```json
{"id":"10000000-0000-4000-8000-000000000004","rev":"11111111111111111111111111111111"}
```

Für ein festes Ziel `POST service/manual` wie bei [manueller Wahl](#manuelle-wahl-und-ergebnisformat) verwenden. Ausschließlich Katalog-Hostnamen angeben. Bei Multihop beide Felder übermitteln. Ein Hop darf gleich bleiben. Das unveränderte Paar ist als Ziel ausgeschlossen.

Manuelle Reparatur und Watchdog teilen sich die Abkühlzeit und das Stundenlimit. Pro manuellem Reparaturauftrag wird nur ein Ersatzziel versucht. Bei aktivierter Quantenresistenz handelt der Helfer die neue Sitzung automatisch aus. Mit `GET status/job/{job}` den Abschluss abwarten. Bei erfolgreicher Reparatur liefert der Job `result.decision="rescued"`. Anschließend aktuellen Tunnel, Exit und Clientzugriff prüfen.

Der aktivierte Watchdog prüft die Störung unabhängig vom Rotationsplan. Er versucht zuerst die bestehende Verbindung wiederherzustellen und kann danach zu einer zulässigen Alternative wechseln. Die planmäßige Rotation setzt weiterhin einen funktionierenden bisherigen Tunnel voraus.

## Tagesrotation und gemeinsamer Katalog ab 0.6.5

`GET status/index` meldet unter `catalog` den letzten gültigen Abrufzeitpunkt `last_success`, den Zustand `refresh_status` (`idle`, `queued`, `running`, `success`, `failed`), gegebenenfalls `refresh_error` und `retry_at`. Ab 0.6.6 bedeutet `exhausted=true`, dass heute kein weiterer automatischer Abruf ansteht. Ein gesetztes `manual_after` ist die früheste manuelle Abrufzeit nach HTTP 429. Ab 0.6.9 kann diese Frist bei Schreibfehlern bereits aus einem zum Auftrag passenden flüchtigen Beleg stammen. Der Lesezugriff speichert sie nicht und bestätigt keine dauerhafte Übernahme. Dieselben Felder stehen direkt in `GET status/catalog` und `GET status/catalog/{id}`. Ein fehlgeschlagener Abruf kann einen weiter verwendbaren Cache hinterlassen. Die Frischegrenze bezieht sich auf `fetched`. `catalog_stale` sperrt die Auswahl bei mehr als 72 Stunden Alter oder einem Zeitpunkt in der Zukunft.

Bei fälligem Termin kann `profiles[].state.schedule_status` in `GET status/index` die Werte `waiting_catalog`, `catalog_exhausted`, `ready`, `running`, `retry` oder `stopped` annehmen. `schedule_error` beschreibt die gescheiterte Vorprüfung oder den endgültigen Abruffehler. `catalog_exhausted` bedeutet, dass ohne neuen Katalog heute kein planmäßiger Wechsel mehr möglich ist. Im Dashboard stehen `schedule_status`, `schedule_error` und `catalog_success` direkt im jeweiligen Profil. Ein bekanntes `retry_at` bezeichnet den frühesten erneuten Versuch. Zeiten sind Unix-Sekunden. Ein unbekannter Termin ist `null`. Der Dienst prüft nach abgeschlossenem Katalogabruf sofort, welche Tagesrotationen noch fällig sind. `catalog_waiting` und `slot_expired` beenden veraltete Aufträge vor einem Eingriff. Es gibt keinen öffentlichen Aufruf zum Reservieren eines Tages.

## Antworten, Wartezeiten und Fehler

Beispielantworten mit synthetischen Bezeichnern für Speichern, Auftragsannahme, Zwischenstand und einen fehlgeschlagenen Wechsel.

```json
{"ok":true,"id":"10000000-0000-4000-8000-000000000004"}
```
```json
{"ok":true,"job":"10000000-0000-4000-8000-000000000005"}
```
```json
{"ok":true,"status":"running","progress":20}
```
```json
{"ok":true,"status":"error","progress":50,"error":"external_change"}
```

`ok` beschreibt die Anfrage. Beim Polling zusätzlich `status` prüfen. Zustände sind queued, running, done und error. Bei done auch das fachliche `result` lesen, etwa `status=unverifiable` bei einer abgeschlossenen Messung. Nach Änderungen den aktuellen Stand erneut über index laden. Die GUI fragt alle 1,25 Sekunden bis zu 600 Sekunden ab. Der Worker hat 540 Sekunden Zeitbudget. Geordnete Rücknahme kann darüber hinauslaufen. Abgelaufene Aufträge und Jobs nach Neustart anhand von Historie und Journalstatus klären. Keine blinden Wiederholungen. Jobdateien werden regulär nach einer Stunde entfernt. Ein identischer Auftrag im selben Slot wird während der Ausführung und mindestens vier Sekunden ab Annahme zusammengeführt. Andere Aufträge desselben Profils erhalten busy.

Die native Authentifizierung kann HTTP 401 oder 403 zurückgeben. Fachliche Ablehnungen stehen im JSON, etwa `{"ok":false,"error":"validation","fields":{"server":"invalid_uuid"}}`. Interne Ausnahmen liefern keine Konfigurationsauszüge.

| Fehlercode | Abhilfe |
|---|---|
| invalid_request, invalid_id, post_required, get_required, validation | Typen, vollständige Daten, UUID und Verb korrigieren |
| revision_changed, revision_conflict, catalog_changed, preview_required | Neu laden, Änderungen anderer prüfen und Vorschau wiederholen |
| audit_required, manual_review_required, routing_conflict, source_conflict, probe_path | [Regeln](Routing.md), erforderliche IP-Familien und [Routerpfad](Health.md) prüfen |
| worker_start_failed | Lokaler Start oder Übernahme des Auftrags nachweislich fehlgeschlagen. Eine gespeicherte Auftrags-ID bleibt abfragbar. Bei `status=error` und `progress=0` wurde die angeforderte Aktion nicht ausgeführt. Vor einem erneuten manuellen Versuch die Ursache prüfen. |
| busy, maintenance, job_missing, timeout | Jobstatus, Update und Verlauf prüfen |
| activation_required, paused, release_first | Entwurf kontrolliert aktivieren, wiederaufnehmen oder zuerst zurückgeben |
| catalog_missing, catalog_stale, catalog_rate_limit, catalog_network | Katalog abrufen oder Backoff abwarten |
| unknown_peer, unsupported_core, peer_detached, admin_disabled | [Native Bindung](Adapter.md) klären |
| blocked, no_entry, no_exit, restore_forbidden | Historie, Sperrzeit, Filter und Kandidaten prüfen |
| server_must_change, single_server_required, distinct_relays | Im Single-Hop einen anderen zulässigen Server wählen. Bei Multihop müssen Entry und Exit verschieden sein. |
| guard_required, guard_scope | Gespeicherten Kill Switch und tatsächlich geladene Regeln für die ausgewählten Quellen und alle Uplinks abgleichen |
| outage_unconfirmed | Kein zweifach bestätigter Ausfall. Mit `service/check` WAN, Tunnel und Prüfpfad untersuchen |
| recovery_target, draft_pending | Ein anderes zulässiges Ziel wählen und den Entwurf mit der aktiven Richtlinie abgleichen |
| rescue_cooldown, rescue_limit | Abkühlzeit oder stündliches Reparaturlimit abwarten. Keine wiederholten Aufträge starten |
| preflight_failed, runtime_peer, exit_mismatch, exit_unavailable | Handshake, Datenpfad und unabhängige Exit-Prüfung prüfen |
| recovery_required, external_change, rollback_unverified, invalid_journal | [Manuelle Klärung](Operations.md) vor jedem weiteren Eingriff |

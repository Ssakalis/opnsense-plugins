# Ein Gerät über Mullvad verbinden

Nur **Gerät A** mit fester IPv4-Adresse nutzt Mullvad. Zwei europäische Server wechseln täglich. **Gerät C** dient als Kontrolle und behält seinen bisherigen Internetweg.

Nach der [Installation](../README.md#installation-aus-dem-stable-kanal) **VPN → Mullvad Rotator** über HTTPS öffnen. Im isolierten Testnetz mit [passenden Rechten](GUI.md), verschlüsseltem Backup und unabhängigem Verwaltungszugang arbeiten. A bis zur Prüfung der Regeln vom Netz trennen.

## 1. Tunnel wählen oder importieren

**Tunnel schon vorhanden?** Läuft die Instanz mit **Disable Routes**, einem eigenen aktiven Peer und zugewiesenem Interface, direkt zu Schritt 2 springen.

1. Oben **Tunnel anlegen** wählen. Einen freien Namen wie `Mullvad_1` eingeben und die Mullvad-Datei `.conf` auswählen. Die Datei enthält den privaten Schlüssel des Geräts. Niemals weitergeben.
2. Tunneladresse, Endpoint und gegebenenfalls Keepalive prüfen. Das vorgeschlagene **WireGuard-IPv4-Gateway** muss frei sein. **Deaktiviert anlegen** bestätigen. Der Browser leitet den öffentlichen Instanzschlüssel lokal ab. Ohne HTTPS und Web Crypto mit X25519 bricht der Import vor dem ersten Speichern ab. Bei einem Fehler vor dem nächsten Versuch prüfen, ob der Peer schon existiert.
3. Unter **VPN → WireGuard** Peer und Instanz aktivieren. **Disable Routes** prüfen, WireGuard einschalten und Änderungen anwenden.
4. Unter **Interfaces → Zuweisungen** das neue WireGuard-Gerät zuweisen. Das Interface aktivieren, beide IP-Konfigurationstypen auf **Keine** lassen und die Änderungen anwenden. [OPNsense-Anleitung zur Zuweisung](https://docs.opnsense.org/manual/how-tos/wireguard-selective-routing.html)
5. Zurück unter **VPN → WireGuard** nochmals **Anwenden** anklicken. Erst danach kann der Rotator den zugewiesenen Tunnel beim Neuladen erkennen und die Gateway-Anlage anbieten.

**Älterer Import ohne öffentlichen Instanzschlüssel?** Den [passenden Schlüssel nachtragen](GUI.md). Kein neues Schlüsselpaar erzeugen.

## 2. Gerät und Gateway zuordnen

1. Unter **Firewall → Aliase** zwei Aliase anlegen und anwenden. Der Host-Alias `VPN_CLIENT` enthält **nur die reservierte IPv4-Adresse von A**. Der Netzwerkalias `LOKAL` enthält die eigenen LAN- und Standortnetze.
2. Im Rotator **Neu laden → Neues Profil** wählen. Falls nötig **Katalog laden und Tunnel erkennen** anklicken. Mit **Übernehmen** den erkannten Tunnel auswählen oder Instanz, Peer und Interface von Hand zuordnen.
3. Das vorhandene **IPv4-Gateway** wählen oder **IPv4-Gateway anlegen** anklicken. Den neuen Eintrag unter **System → Gateways → Konfiguration** prüfen und anwenden. Das Standard-Gateway muss erhalten bleiben. [Hilfe zur Gateway-Anlage](Gateway.md)
4. Unter **Profile** den Profilnamen und diese Felder prüfen.

| Feld | Auswahl für dieses Beispiel |
|---|---|
| Quell-LANs und VLANs | Nur das LAN von A |
| Quellalias | `VPN_CLIENT` |
| Lokale Zielausnahmen | `LOKAL` |
| Uplink zum Server | WAN zum Mullvad-Einstieg |
| Alle direkten Internet-Uplinks | WAN und alle möglichen Ersatzwege |
| IPv6-Richtlinie | **Nur IPv4 · kein IPv6-Schutz** ausschließlich ohne externen IPv6-Zugang |

**IPv6 kann das VPN in diesem Modus umgehen.** Bei nutzbarem IPv6 **Externes IPv6 sperren** oder **IPv6 tunneln** wählen und die [Regeln für beide IP-Familien](Routing.md) einrichten und testen.

## 3. Europa und Multihop einstellen

1. Unter **Profile** den Schalter **Multihop** einschalten. In **Server und Länder** bei **Entry und Exit** einmal **Europa** wählen und die Auswahl bestätigen. Bei getrennten Listen für beide Rollen **Länderregel → Nur ausgewählte** und jeweils **Europa** wählen. **Alle außer** würde Europa ausschließen.
2. Unter **Länder einzeln auswählen oder ausschließen** die Liste **Beide sperren** prüfen. Auch **Erweiterte Serverfilter** auf ungewollte Einschränkungen prüfen. Unter **Rotation** zum Beispiel **50 ms** als bevorzugte Latenz eintragen.
3. **Rotationen planen** und **Watchdog unabhängig aktivieren** ausgeschaltet lassen. **Entwurf speichern** sichert alle Reiter. Der Entwurf bleibt inaktiv.

## 4. Routing und Kill Switch einrichten

1. Unter **Firewall → NAT → Source NAT** die ausgehende Übersetzung von `VPN_CLIENT` auf die WireGuard-Interfaceadresse prüfen und bei Bedarf [einrichten](Routing.md). Den DNS-Weg von A separat prüfen. Ein gemeinsamer lokaler Resolver kann Anfragen über WAN senden.
2. Unter **Firewall → Regeln** genau eine passende LAN-Freigabe vorbereiten. **Pass**, eingehend, **Quick**, IPv4, alle Protokolle, Quelle `VPN_CLIENT`, Ziel `LOKAL` mit **Ziel invertieren** und das WireGuard-Gateway wählen. Die Regel nach bestehenden Einschränkungen und vor allgemeinen Freigaben platzieren. Die nächste Sequenznummer für die Sperre freihalten. Änderungen anwenden.
3. Im Rotator **Routing und Kill Switch → Kill Switch prüfen** wählen. Die Vorschau muss die einzelne Client-IP, LAN, alle Uplinks, LAN-Sperre und Routerprobe zeigen. **Kill Switch einschalten** lädt den Filter neu und kann dabei weitere offene Änderungen übernehmen.
4. Bei **Nur Basisschutz** zuerst **Vollständigen Schutz prüfen**, dann nach Kontrolle **Schutz vervollständigen** wählen. **Regeln geladen** prüfen. Hinter der LAN-Freigabe muss die Sperre mit derselben Quelle und demselben Ziel ohne Gateway stehen.

## 5. Vor dem ersten Wechsel testen

Das neu angelegte Gateway hat zunächst kein Monitoring. Für den Test „Gateway ausgefallen“ vorab ein [Monitorziel im Labor](Lab.md#aufbau-und-voraussetzungen) einrichten. Ohne nachgewiesenen Gateway-Ausfall bleibt dieser Test offen.

Unter **Routing und Kill Switch → A** auf **Regeln lesen und 10-Minuten-Fenster starten** klicken. **Aufgelöste Quellen** darf nur die IP von A mit `/32` zeigen. Bestehende Verbindungen prüfen, offene Befunde klären und **Watchdog → Nur prüfen · ohne Reparatur** ausführen.

A wieder anschließen. Unter **B** die Testbefehle für A und C kopieren und auf beiden Geräten ausführen. Für jede Zeile neue Verbindungen öffnen. Beide Störungen nur im [isolierten Ausfalltest unter C](Lab.md) nachstellen.

| Test | Gerät A | Gerät C |
|---|---|---|
| Normalbetrieb | Erwarteter Mullvad-Ausgang | Bisheriger Internetweg |
| Tunnel stumm, Gateway noch aktiv | Keine direkte Internetverbindung | Bisheriger Internetweg |
| Gateway ausgefallen, Filter neu geladen | Keine direkte Internetverbindung | Bisheriger Internetweg |
| Tunnel wiederhergestellt | Wieder über Mullvad | Bisheriger Internetweg |

DNS, erlaubte lokale Dienste und Paketwege auf LAN, WireGuard und allen Uplinks prüfen. Ein Timeout allein belegt keine Sperre.

Unter **Lokale manuelle Nachweise** die Ergebnisse einzeln mit **Befund speichern** festhalten. Die **Manuelle Konfigurationsprüfung** separat dokumentieren. Nach Regeländerungen die Prüfung neu starten. Bei unklaren Ergebnissen bleibt die Rotation aus.

## 6. Wechsel bestätigen und planen

1. **Rotation → Entries aktiv über WAN messen → Vorschau** wählen. Die Messung erfasst den Weg zum Einstieg. Nur die Spalte **Tunnel** zeigt Werte für den ganzen Weg.
2. Serverpaar prüfen und **Regeln mit sofortigem Wechsel anwenden** bestätigen. Offene Verbindungen können abbrechen. Unter **Übersicht** den bestätigten Exit kontrollieren. Die Tests mit beiden Geräten wiederholen.
3. **Rotationen planen** einschalten. Alle Wochentage wählen, etwa 03:45 Uhr für den Katalog und 04:00 Uhr für die Rotation in der angezeigten Zeitzone. Ab 0.6.2 **Einstellungen speichern** wählen. Zum [Abschalten der Rotation](GUI.md#zeitplan-ohne-serverwechsel-ändern) den Haken wieder entfernen und genauso speichern. Beides lässt die aktuelle Verbindung bestehen. Unter **Übersicht** die **Nächste Rotation** prüfen.

In 0.6.1 erfordert die Übernahme des Zeitplans noch **Speichern und prüfen**, die Kontrolle von Routing und Vorschau und einen bestätigten Serverwechsel.

## Wenn der Tunnel ausfällt

Bei nachweislich unverändertem Schutz und geladenem Kill Switch musst du die [Konfigurationsprüfung](Routing.md#6-prüfung-und-freigabe) ab 0.6.4 für eine Reparatur nicht erneut speichern. Ist **Jetzt rotieren** gesperrt, lies zuerst den Hinweis am Schalter und behebe die genannte Ursache.

Unter **Watchdog → Nur prüfen · ohne Reparatur** das aktuelle Ergebnis lesen. Unter **Routing und Kill Switch → A** die geladenen Sperren und die Nachweise prüfen. Den Kill Switch eingeschaltet lassen. Bei aktivem Profil unter **Rotation → Aktive Regeln** auf [Jetzt rotieren](GUI.md#ausgefallenen-tunnel-reparieren) klicken und den Wechsel bestätigen. Der Rotator prüft den Ausfall zweimal und wählt ein zulässiges Ziel. Die manuelle Serverwahl nutzt dieselben Sicherheitsprüfungen. Für automatische Reparaturen den Watchdog separat aktivieren. Danach den bestätigten Exit und neue Verbindungen von A und C prüfen.

## Optionaler Test der Quantenresistenz

Für den ersten Durchlauf **Quantenresistenz** ausgeschaltet lassen. Mit einem separaten Testtunnel anschließend das [FreeBSD-Hilfsprogramm installieren und das Profil umstellen](GUI.md#quantenresistenz-im-labor). Vor der Rückgabe an WireGuard die Option wieder ausschalten und den Wechsel bestätigen.

## Einrichtung wiederholen

Für andere Länder oder Zeiten genügt eine Profiländerung. Beim vollständigen Neuaufbau zuerst die Konfiguration sichern und A unabhängig gegen WAN-Zugriff absichern. Bei aktivem Profil **Pausieren** und **Aktuelle Verbindung zurückgeben** wählen. Danach **Kill Switch ausschalten** und **Profil entfernen**. LAN-Regeln, NAT, Gateways und WireGuard-Einträge bleiben in OPNsense. Vor dem Löschen deren Abhängigkeiten prüfen und gemeinsam genutzte Einträge erhalten. Bei Schritt 1 beginnen und alle Wege neu testen.

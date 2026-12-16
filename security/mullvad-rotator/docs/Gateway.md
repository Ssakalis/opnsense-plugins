# IPv4-Gateway für einen WireGuard-Tunnel

## Bedienung

1. In **Profile** die WireGuard-Instanz, den Peer und das zugewiesene Interface wählen.
   Ein vorhandenes IPv4-Gateway auf diesem Interface bleibt auswählbar. Auch ein
   deaktivierter Eintrag verhindert eine zweite Anlage.
2. Fehlt das System-Gateway, zeigt der Rotator neben **IPv4-Gateway** den geplanten
   Namen, das Interface, das WireGuard-Gerät und die Adresse an. **IPv4-Gateway anlegen**
   prüft die aktuelle Konfiguration. Die Bestätigung zeigt zusätzlich das
   beizubehaltende Standard-Gateway. Abbrechen speichert nichts.
3. Nach dem Speichern prüft der Rotator den Eintrag und die Gateway-Auswahl von
   OPNsense erneut. Bei Erfolg wählt er das Gateway im offenen Profilentwurf aus.
   Andere Eingaben bleiben erhalten. Den Entwurf separat speichern.
4. Unter **System → Gateways → Konfiguration** den neuen Eintrag, Standard-Gateway
   und ausstehende Änderungen prüfen und bewusst anwenden. Vor einer Rotation
   Routing und Kill Switch erneut prüfen. Der Assistent lädt keine Dienste neu.

### Neue Tunnel

Eine WireGuard-Instanz und ein System-Gateway sind zwei verschiedene Einträge.
Der Tunnelassistent schlägt für die **deaktivierte** neue Instanz die IPv4-Adresse
direkt vor der Tunneladresse als virtuellen nächsten Hop vor, z. B. `10.24.24.9`
für `10.24.24.10/32`. Der Vorschlag folgt der
[OPNsense-Anleitung für selektives WireGuard-Routing, Schritte 2 und 6](https://docs.opnsense.org/manual/how-tos/wireguard-selective-routing.html).
Die Adresse muss frei sein. Sie ist weder die eigene Tunneladresse noch der
öffentliche Peer-Endpoint. Lokale Netze, statische Routen und entfernte Standorte
auf Überschneidungen prüfen. Den Vorschlag bei Bedarf ändern oder das Feld leeren,
um diesen Schritt zu überspringen.

Instanz und Peer in WireGuard prüfen, aktivieren und anwenden. Das Interface
zuweisen, aktivieren und anwenden. Danach unter **VPN → WireGuard** nochmals
**Anwenden** anklicken. Im Rotator **Neu laden → Neues Profil** wählen und den
erkannten Tunnel übernehmen. Fehlt das System-Gateway und sind die Voraussetzungen
erfüllt, erscheint **IPv4-Gateway anlegen**.

Bei bestehenden Instanzen verwendet der Assistent ausschließlich
deren gespeichertes Gateway. Fehlt es, in den erweiterten Einstellungen der
WireGuard-Instanz konfigurieren. Der Rotator überschreibt keine bestehende Instanz.

## Wann die Anlage angeboten wird

- HTTPS, unterstützte Einzel-Firewall, WireGuard aktiviert, keine HA-Konfiguration
  und keine automatische Umschaltung des Standard-Gateways.
- Eindeutig zugewiesenes, aktives WireGuard-Interface mit einer aktuellen
  Instanz, **Disable Routes**, ohne CARP-Abhängigkeit, genau einer IPv4-Adresse
  mit `/32` und einem exklusiven aktiven Peer mit `0.0.0.0/0` in Allowed IPs.
- Freier nächster Hop im privaten IPv4-Bereich oder in `100.64.0.0/10`.
  Der Assistent prüft bekannte Interface- und Tunnelnetze, weitere WireGuard-Gateways,
  konfigurierte Gateways, Monitoradressen und Namenskonflikte mit Gateway-Gruppen.
- Die OPNsense-Auswahl muss ein anderes, eindeutig vorrangiges IPv4-Standard-Gateway
  ergeben. Das neue Gateway erhält Priorität 255, **Far Gateway** und keinen
  Upstream-Haken. Monitoring und die Monitor-Hostroute bleiben aus.

Bei unklarem Speicherausgang zuerst die native Gateway-Liste prüfen und den
Rotator neu laden. Die beteiligten APIs bieten keine gemeinsame Transaktion.
Während der Einrichtung parallele Änderungen vermeiden. Ein bereits gespeicherter
Eintrag wird bei einem Prüfungsfehler weder gelöscht noch erneut angelegt.

## Native API in OPNsense CE 26.7

Für den Gateway-Schritt benötigt die Sitzung das Recht **System → Gateways**
(`page-system-gateways`). Der Browser nutzt die native CSRF-Absicherung und
akzeptiert keine HTTP-Weiterleitungen.

| Aufruf | Zweck |
|---|---|
| `GET /api/mullvadrotator/status/index` | Bindung und aktuelle Konfiguration einschließlich der WireGuard-Gateway-Adresse prüfen |
| `POST /api/routing/settings/search_gateway/` | Konfigurierte und dynamische Gateways, Prioritäten und von OPNsense gewähltes Standard-Gateway prüfen |
| `POST /api/routing/settings/add_gateway/` | Nach einer Bestätigung genau ein `gateway_item` mit Namen `MVR_WG<n>` speichern |

Der Assistent ruft weder `set_gateway` noch `reconfigure` auf. Die native Auswahl
in `OPNsense/Routing/Gateways.php` (`getDefaultGW`) kann auch ein Gateway ohne
Upstream-Haken berücksichtigen. Daher prüft der Assistent die Rangfolge.
`OPNsense/Routing/Api/SettingsController.php` unterscheidet den konfigurierten
Wert `upstream` vom ermittelten `defaultgw`. Die WireGuard-Adresse selbst bindet
`opnsense/scripts/Wireguard/wg-service-control.php` bei deaktivierten automatischen
Routen an das WireGuard-Gerät.

# Mullvad Rotator im OPNsense-Dashboard

Das native Widget ist optional. Bei der Installation bleiben Dashboard-Layout, Watchdog und Zeitplan unverändert.

## Einrichtung

1. Für den Benutzer den Zugriff auf das Dashboard und **VPN → Mullvad Rotator → Status and diagnostics** erlauben. Das Leserecht genügt für alle Anzeigen.
2. Unter **Lobby → Dashboard** auf das Stiftsymbol **Dashboard bearbeiten** klicken. Über **+** das Widget **Mullvad Rotator** hinzufügen. Das Widget horizontal auf die gewünschte Breite ziehen und das Layout speichern. Die Höhe passt sich automatisch dem Inhalt an.
3. Das Profil in der Auswahlliste anhand von Profilname und WireGuard-Gerät wählen. Die Zuordnung läuft über die Profil-UUID. Beim Entfernen des ausgewählten Profils muss ein anderes Profil ausdrücklich gewählt werden. Nach einem vollständigen Seitenaufruf beginnt die Anzeige beim ersten Profil.
4. Über **Details** die Übersicht oder über **Rotation** die gleichnamige Seite für genau dieses Profil öffnen. Bei einem ausstehenden Entwurf zeigt das Widget den aktiven Stand und meldet den offenen Entwurf.

Das Widget liest den lokalen Zustand beim Öffnen und danach alle 60 Sekunden. Es nutzt das OPNsense-Modell, den vorhandenen Katalog, die Laufzeitdaten des Peers, lokale PF-Regeln und die bereits gespeicherten Beobachtungen. Die Aktualisierung ruft keine Serverliste ab, löst keine Tunnelproben aus und schreibt keine Konfiguration. Das Widget lädt alle Skripte und Grafiken lokal.

## Anzeigen richtig einordnen

| Anzeige | Bedeutung |
| --- | --- |
| Status | Die letzte Tunnelprüfung gilt für zehn Minuten oder zwei Watchdog-Intervalle, je nachdem, was länger ist. Nach Ablauf dieser Zeit oder einem Endpoint-Wechsel ist das Ergebnis veraltet. Mit **Nur prüfen** eine aktuelle Prüfung starten. Bindungsfehler und unvollständige Transaktionen haben Vorrang. |
| Server, Entry und Exit | Der konfigurierte Peer wird über Adresse, Port und öffentlichen Schlüssel dem lokalen Katalog zugeordnet. Single-Hop zeigt einen Server. Der geladene Endpoint ist separat sichtbar. |
| Sitzung zugeordnet | **ML-KEM-1024 + HQC-256** erscheint nur bei aktueller Zuordnung der hybriden Sitzung. Handshake, Datenverkehr und bestätigten Exit getrennt prüfen. |
| Exit bestätigt | Zeit der letzten externen Bestätigung dieses Exit-Hostnamens. Der Exit-Dienst sieht nur den Ausgang. Bei einer Störung bleibt die alte Bestätigungszeit erkennbar. |
| Handshake und Prüfalter | Zeit seit dem Handshake bzw. der letzten lokalen Prüfung, bezogen auf die Firewall-Uhr. Der Handshake allein genügt für keine Gesundmeldung. |
| Latenz, Verlust, Schwankung | Median der ICMP-Laufzeiten in Millisekunden, Anteil fehlender Antworten in Prozent und Median der absoluten Abweichungen vom Median in Millisekunden. Das Widget zeigt die Werte gerundet an. ICMP-Filter können das Ergebnis beeinflussen. |
| Prüferfolg | Anteil bestätigter positiver Tunnelprüfungen an allen eindeutig positiven und negativen Beobachtungen. Eine Prüfung mit erhöhten Laufzeiten kann erfolgreich sein. Unklare Proben bleiben aus dem Nenner. Der Wert beschreibt Stichproben und erlaubt keine Aussage zur lückenlosen zeitlichen Verfügbarkeit. |
| Alias | Anzahl verschiedener aufgelöster IPv4-Adressen bei einem Host-Alias mit Einzeladressen. Geräte können mehrere Adressen haben. Bei Netzbereichen oder dynamischen Aliasen bleibt die Anzahl unbekannt. Die Zählung belegt keinen Schutz. |
| Kill Switch | **Nur prüfen** testet den Tunnel. **Letzter manueller Test** zeigt einen ausdrücklich protokollierten Ausfalltest (**Tunnel stumm** oder **Gateway ausgefallen**) mit Testgerät, IP-Familie und Zeitpunkt. Bei geändertem Fingerabdruck verfallen alte positive Befunde. Konflikte und gemeldete Fehler haben Vorrang. Alle Belege unter **Routing und Kill Switch** prüfen. |
| Watchdog und Wechsel | Letzter Watchdog-Zustand, letzter bestätigter Wechsel und nächste planmäßige Ausführung in der lokalen Zeitzone der Firewall. Bei Pause, inaktivem Profil oder deaktiviertem Zeitplan entfällt der nächste Termin. |

Die vier Diagramme zeigen rechts den jüngsten Wert. Jedes Diagramm enthält bis zu 48 Prüfungen des Profils aus den letzten 24 Stunden, auch über Serverwechsel hinweg. Die horizontale Achse zeigt die Reihenfolge der Prüfungen. Die Balkenhöhe ist relativ zum größten vorhandenen Messwert, bei Verlust relativ zu 100 %. Beim Prüferfolg bedeutet ein hoher Balken positiv, ein kurzer Balken negativ. Unbekannte Werte bleiben als Lücken sichtbar. Nach einem Neustart kann der flüchtige Messverlauf leer sein.

## Aktionen und Grenzen

Nur Benutzer mit Lese- und Betriebsrecht ohne globalen Schreibschutz sehen die Bedienelemente für aktive Aufträge. **Nur prüfen** startet eine gebundene Tunnelprüfung einschließlich externer Exit-Abfrage ohne Reparatur. **Jetzt wechseln** erfordert zusätzlich ein aktives, laufendes Profil, aktuelle Katalogdaten, eine zulässige Kombination, einen passenden Laufzeit-Endpoint und bestätigte Routingprüfungen. Vor einem Wechsel warnt die Bestätigung vor Verbindungsabbrüchen durch die neue öffentliche IP. Die serverseitige Prüfung erfolgt bei jeder Aktion erneut.

Seit 0.6.5 wertet das Dashboard die Freigabe des aktiven Profils mit derselben schreibfreien Prüfung aus wie die Hauptseite. Bei unveränderter Regelwirkung bleiben Bestätigungen auch nach einer kosmetischen Änderung oder der regulären Verlaufsbereinigung gültig. Ein Widerruf, ein offener Leak-Befund, andere Schutzregeln oder eine unbestätigte Filteränderung sperren den Wechsel. Der angezeigte Grund führt zur nächsten Prüfung. Ab 0.6.6 berechnet der Rotator diese Freigabe auch bei rein nativen Regeln und nach dem Löschen des Verlaufs neu. Nach einer Löschung die manuelle Konfigurationsprüfung wiederholen. Offene negative Befunde erfordern außerdem den passenden Wiederholungstest. Jeder offene Entwurf sperrt den Wechsel im Widget. Auf der Hauptseite kann ein gesunder Tunnel bei einem reinen Benachrichtigungsentwurf mit den aktiven Regeln rotieren. Die geführte Reparatur eines ausgefallenen Tunnels ist auf der Hauptseite verfügbar, sofern deren eigene Vorprüfung erfolgreich ist.

Vor dem Absenden fordert das Widget den aktuellen Stand erneut an. Es prüft Berechtigung, Profil, Revision und die jeweilige Aktionsfreigabe. Bei veraltetem Katalog zuerst die Serverliste auf der Hauptseite aktualisieren. Bei offenem Vorgang zunächst die **Übersicht** und den Status der Client-Sperre prüfen.

Das Widget übergibt die Profil-UUID und die Revision als POST mit nativem CSRF-Schutz. Es zeigt Auftrags-ID, Fortschritt und Ergebnis. Ein abgebrochener oder zeitlich überschrittener POST wird nicht automatisch wiederholt. Bei unklarem Ausgang zuerst **Verlauf und Diagnose** prüfen. Das Entfernen des Widgets beendet die Abfrage laufender Aufträge im Browser. Der Worker beendet den Auftrag unabhängig davon.

Der Lesezugriff erfolgt über `GET /api/mullvadrotator/status/dashboard`. Die Antwort enthält begrenzte Anzeigedaten mit Messreihen und Freigabehinweisen. Private oder öffentliche Schlüssel, Quelladressen der Clients, Kontodaten und unverarbeitete Regeln werden nicht ausgegeben. Servernamen, geladene Endpoint-IP, Profilnamen und Zeitangaben können sensible Betriebsdaten sein. Die [API](API.md), [Prüfziele](Health.md) und der [Laborplan](Lab.md) beschreiben die weitere Abnahme.

## English quick start

In **Lobby → Dashboard**, select **Edit Dashboard → Add Widget → Mullvad Rotator**, drag horizontally to adjust the width and save the layout. The height adjusts automatically to the content. Choose a profile by name and WireGuard device. The dashboard reads local data once a minute. It shows the configured server or entry and exit, loaded endpoint, last external confirmation, handshake age, sample history, watchdog, and rotation times.

Active jobs require the corresponding operating permission and a fresh eligibility check. An open draft blocks switching from the widget. Clearing history revokes approval. Repeat the configuration review and any pending negative tests on the same client path. For interrupted changes consult the profile overview and verify the client block before recovery.

For quantum resistance, **Session matched** identifies ML-KEM-1024 + HQC-256 only for a matching session. Verify the handshake, traffic and expected exit separately.

The four graphs summarize up to 48 checks over the last 24 hours. The widget displays rounded values for latency and jitter (milliseconds) and loss (percentage of missing ICMP replies). The pass rate counts conclusive samples only, with gaps for unknown results. This is a sample ratio and cannot establish continuous uptime. Host counts refer to IPv4 addresses in static aliases.

A previous result no longer confirms tunnel health if the endpoint changes or the check is older than both ten minutes and two watchdog intervals. **Check only** runs a fresh tunnel check. **Last manual test** shows one recorded kill switch test (**Tunnel silent** or **Gateway down**) for a specific client and IP family. Review all remaining cases in the routing assistant.

The widget checks the active profile’s routing approval without writing or renewing it. A cosmetic label change does not invalidate an otherwise unchanged approval. A revoked review, an unresolved leak or unconfirmed filtering blocks rotation. The widget shows the reason, including a pending draft or an unverified runtime session. Use the main page for protected recovery.

Users with the operating privilege can explicitly run **Check only** or confirm **Rotate now** when eligible. Changing the public IP can interrupt connections. Never repeat an ambiguous submission until you have checked job history. Removing the widget leaves running jobs and native policies in place.

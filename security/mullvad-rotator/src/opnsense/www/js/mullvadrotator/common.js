/* Localized, text-only rendering. Use the GUI locale chosen by the logged-in user. */
window.mvUI = (() => {
    'use strict';
    const de = /^de(?:$|[-_])/i.test(document.documentElement.lang);
    const t = (en, german) => de ? german : en;
    const unknown = t('Unknown', 'Unbekannt');
    const codes = {
        preflight_failed: ['Could not verify the current tunnel path before the change. Check the probe path and WireGuard.', 'Aktueller Tunnelpfad vor dem Wechsel nicht verifizierbar. Prüfpfad und WireGuard prüfen.'],
        recovery_required: ['Recovery required. Check the native peer and the last interrupted operation.', 'Wiederherstellung erforderlich. Nativen Peer und letzten abgebrochenen Vorgang prüfen.'],
        gate_unconfirmed: ['Client block unconfirmed. Keep affected clients offline and verify rules and states on all uplinks.',
            'Client-Sperre unbestätigt. Betroffene Clients offline lassen und Regeln und States auf allen Uplinks prüfen.'],
        gate_scope: ['Change blocked. Client isolation unconfirmed. Keep clients offline. Check for local or virtual addresses and PF skip on the LAN, tunnel and every uplink.',
            'Änderung gesperrt. Client-Isolation unbestätigt. Clients offline lassen. Lokale und virtuelle Adressen sowie PF-Skip auf LAN, Tunnel und allen Uplinks prüfen.'],
        gate_states: ['Client connections may still be open. Check the affected PF states.',
            'Clientverbindungen können noch offen sein. Betroffene PF-States prüfen.'],
        journal_changed: ['The journal changed. Inspect it again before confirming.', 'Vorgang geändert. Vor Bestätigung erneut prüfen.'],
        orphan_critical: ['Open error without journal. Verify ownership locally.',
            'Offener Fehler ohne Journal. Besitz lokal prüfen.'],
        unfinished_transaction: ['Interrupted change awaiting recovery', 'Abgebrochene Änderung wartet auf Wiederherstellung'],
        unsupported_core: ['Unrecognized WireGuard service. Diagnostics only.', 'Unbekannter WireGuard-Dienst. Nur Diagnose.'],
        ha_unsupported: ['HA detected. Automatic changes blocked.', 'HA erkannt. Automatische Änderungen gesperrt.'],
        wireguard_disabled: ['WireGuard disabled', 'WireGuard deaktiviert'],
        admin_disabled: ['Administratively disabled', 'Administrativ deaktiviert'],
        carp_unsupported: ['CARP role unsupported', 'CARP-Rolle nicht unterstützt'],
        disable_routes_required: ['Enable Disable Routes on this instance.', 'Disable Routes in dieser Instanz einschalten.'],
        instance_changed: ['Instance identity changed', 'Instanzidentität geändert'],
        interface_assignment: ['Check assigned WG interface', 'WG-Zuweisung prüfen'],
        interface_roles: ['Separate LAN, WAN and WG interfaces', 'LAN, WAN und WG-Interfaces trennen'],
        wg_device_missing: ['WG device unavailable', 'WG-Gerät fehlt'],
        wg_pending_reload: ['Pending WireGuard interface changes', 'Ausstehende WG-Interfaceänderungen'],
        peer_detached: ['Peer no longer assigned', 'Peer nicht mehr zugeordnet'],
        peer_shared: ['Peer shared between instances', 'Peer wird von mehreren Instanzen genutzt'],
        dedicated_peer_required: ['Exactly one active peer required', 'Genau ein aktiver Peer erforderlich'],
        object_missing: ['Check missing server or peer', 'Fehlende Instanz oder fehlenden Peer prüfen'],
        relay_removed: ['Managed relay removed. Choose an authorized replacement under Rotation.',
            'Verwalteter Server entfallen. Unter Rotation einen zulässigen Ersatz auswählen.'],
        reassign_failed: ['Replacement unverified. Keep protection enabled and check the loaded peer and exit before resuming the journal from the console.',
            'Ersatz nicht bestätigt. Schutz beibehalten, geladenen Peer und Exit prüfen und erst dann den Vorgang an der Konsole fortsetzen.'],
        relay_identity_changed: ['Relay identity changed. Verify the catalogue and native peer before replacement.',
            'Serveridentität geändert. Vor der Ersatzauswahl Katalog und nativen Peer prüfen.'],
        ownership_unknown: ['Ownership unproven. Compare the saved binding with WireGuard and configuration backups. Keep the kill switch enabled.',
            'Besitz nicht belegt. Gespeicherte Zuordnung mit WireGuard und Konfigurationssicherungen vergleichen. Kill Switch eingeschaltet lassen.'],
        catalog_ambiguous: ['Ambiguous relay identity. Refresh the catalogue and check WireGuard.',
            'Serveridentität mehrdeutig. Katalog aktualisieren und WireGuard prüfen.'],
        quantum_verify: ['Package verification failed. Check the matching package pair and recheck the helper.',
            'Paketprüfung fehlgeschlagen. Passendes Paketpaar kontrollieren und Hilfsprogramm erneut prüfen.'],
        unknown_peer: ['Cannot verify Mullvad IP, port and key', 'Mullvad-IP, Port und Schlüssel nicht zuordenbar'],
        already_managed: ['Already managed by another profile', 'Bereits von anderem Profil verwaltet'],
        external_change: ['Peer changed externally. Compare native peer and baseline manually.', 'Peer extern geändert. Nativen Peer manuell mit Baseline abgleichen.'],
        release_first: ['Release management before editing the binding', 'Vor Änderung der Zuordnung Verwaltung abgeben'],
        gateway_binding_4: ['Check IPv4 gateway on WG', 'IPv4-Gateway auf WG prüfen'],
        gateway_binding_6: ['Check IPv6 gateway on WG', 'IPv6-Gateway auf WG prüfen'],
        allowed_ips_4: ['Missing Allowed IP 0.0.0.0/0', 'Allowed IP 0.0.0.0/0 fehlt'],
        allowed_ips_6: ['Missing Allowed IP ::/0', 'Allowed IP ::/0 fehlt'],
        tunnel_source_4: ['Missing IPv4 tunnel address', 'IPv4-Tunneladresse fehlt'],
        tunnel_source_6: ['Missing IPv6 tunnel address', 'IPv6-Tunneladresse fehlt'],
        invalid_name: ['Missing or invalid name', 'Fehlender oder ungültiger Name'],
        invalid_uuid: ['Select an existing object', 'Vorhandenes Objekt wählen'],
        invalid_targets: ['Select at least two distinct targets', 'Mindestens zwei verschiedene Ziele wählen'],
        invalid_days: ['Choose at least one weekday', 'Mindestens einen Wochentag wählen'],
        invalid_time: ['Enter local time as HH:MM', 'Ortszeit als HH:MM eingeben'],
        invalid_interface: ['Choose at least one valid interface', 'Mindestens ein gültiges Interface wählen'],
        range: ['Outside the allowed range', 'Außerhalb des zulässigen Bereichs'],
        uplink_required: ['Include the entry uplink', 'Entry-Uplink aufnehmen'],
        source_conflict: ['Overlapping protected sources', 'Überlappende geschützte Quellen'],
        revision_changed: ['Profile changed. Reload first.', 'Profil geändert. Zuerst neu laden.'],
        settings_changed: ['Could not confirm the settings update. Reload and check the profile.',
            'Übernahme der Einstellungen nicht bestätigt. Profil neu laden und prüfen.'],
        revision_conflict: ['Configuration changed. Reload first.', 'Konfiguration geändert. Zuerst neu laden.'],
        routing_conflict: ['Rule conflict or failed client test. See Routing.', 'Regelkonflikt oder Client-Test fehlgeschlagen. Routing prüfen.'],
        routing_changed: ['Routing changed. Check rules again.', 'Routing geändert. Regeln erneut prüfen.'],
        guard_restored: ['Disabling failed. Previous protection restored. Check the rules before resuming.',
            'Ausschalten fehlgeschlagen. Vorheriger Schutz wiederhergestellt. Regeln vor der Fortsetzung prüfen.'],
        guard_unconfirmed: ['Protection unconfirmed. Keep clients offline. Check firewall changes under Routing and kill switch and reconcile.',
            'Schutz unbestätigt. Clients offline halten. Unter Routing und Kill Switch Firewall-Änderungen prüfen und Schutz abgleichen.'],
        guard_enabled: ['Disable the kill switch before changing the tunnel, sources or uplinks, or deleting this profile.',
            'Kill Switch vor Änderungen an Tunnel, Quellen oder Uplinks und vor dem Löschen des Profils ausschalten.'],
        guard_rule_conflict: ['Check conflicting rules or tags under Routing → A. Keep the existing blocks.',
            'Konkurrierende Regeln oder Tags unter Routing → A prüfen. Bestehende Sperren beibehalten.'],
        dns_native_required: ['Additional DNS pass. Use a resolver outside local exceptions or configure DNS with native rules. See Routing → 3.',
            'Zusätzlicher DNS-Pass. Resolver außerhalb lokaler Ausnahmen nutzen oder DNS nativ einrichten. Siehe Routing → 3.'],
        guard_scope: ['Check the fixed host addresses, LAN and direct uplinks. Repeat the kill switch preview.',
            'Feste Geräteadressen, LAN und direkte Uplinks prüfen. Kill Switch erneut prüfen.'],
        guard_lan: ['Cannot update the LAN rule. Check that exactly one dedicated IPv4 pass rule routes this client through the WireGuard gateway.',
            'LAN-Regel nicht aktualisierbar. Prüfen, ob genau eine eigene IPv4-Pass-Regel diesen Client über das WireGuard-Gateway leitet.'],
        guard_reload: ['Could not confirm the firewall reload. Check the saved status and retry if needed. Old rules may still be active after an attempt to disable the kill switch.',
            'Neuladen der Firewall nicht bestätigt. Gespeicherten Status prüfen und bei Bedarf erneut versuchen. Nach dem Ausschaltversuch können alte Regeln noch aktiv sein.'],
        guard_conflict: ['A kill switch in another profile already uses one of these source IPs.',
            'Der Kill Switch eines anderen Profils verwendet bereits eine dieser Quell-IPs.'],
        stale_audit: ['Evidence expired. Repeat step A.', 'Nachweis veraltet. Schritt A wiederholen.'],
        audit_required: ['Complete the rule audit first', 'Zuerst Regelprüfung abschließen'],
        manual_required: ['Stopped. Review native peer and recovery status manually.', 'Gestoppt. Nativen Peer und Wiederherstellung manuell prüfen.'],
        manual_review_required: ['Check Routing and kill switch → A, then save the manual review under Local manual evidence.',
            'Unter Routing und Kill Switch → A die Regeln prüfen. Unter Lokale manuelle Nachweise die manuelle Konfigurationsprüfung speichern.'],
        review_profile: ['Profile binding or sources changed', 'Profilzuordnung oder Quellen geändert'],
        review_interfaces: ['Interfaces or addresses changed', 'Interfaces oder Adressen geändert'],
        review_gateways: ['Gateways changed', 'Gateways geändert'],
        review_aliases: ['Alias membership changed', 'Alias-Inhalt geändert'],
        review_config: ['Firewall or routing configuration changed', 'Firewall- oder Routingkonfiguration geändert'],
        review_rules: ['Loaded PF rules changed', 'Geladene PF-Regeln geändert'],
        review_nat: ['Loaded NAT rules changed', 'Geladene NAT-Regeln geändert'],
        review_missing: ['Manual review missing', 'Manuelle Prüfung fehlt'],
        review_changed: ['Earlier review no longer matches', 'Frühere Prüfung ist veraltet'],
        review_protected: ['Protection unchanged', 'Schutz unverändert'],
        review_passed: ['Manual review recorded', 'Manuelle Prüfung dokumentiert'],
        review_failed: ['Review failed', 'Prüfung fehlgeschlagen'],
        review_untested: ['Not reviewed', 'Nicht geprüft'],
        review_leak: ['Leak reported', 'Leak gemeldet'],
        rescue: ['Repair and switch', 'Reparatur und Serverwechsel'],
        rescued: ['Tunnel verified after server change', 'Tunnel nach Serverwechsel geprüft'],
        outage_unconfirmed: ['Outage not confirmed. Use Check only under Watchdog to inspect the path.',
            'Ausfall nicht bestätigt. Unter Watchdog mit „Nur prüfen“ den Pfad prüfen.'],
        guard_unloaded: ['The saved kill switch rules could not be confirmed. Check the rules on all uplinks.',
            'Regeln für den gespeicherten Kill Switch nicht bestätigt. Regeln auf allen Uplinks prüfen.'],
        guard_required: ['Check the saved kill switch and loaded rules under Routing and kill switch.',
            'Unter Routing und Kill Switch die gespeicherte Sperre und die geladenen Regeln prüfen.'],
        recovery_target: ['Choose another eligible destination or use “Rotate now” for automatic selection.',
            'Anderes zulässiges Ziel wählen oder „Jetzt rotieren“ für die automatische Auswahl nutzen.'],
        rescue_cooldown: ['Repair cooldown active. Wait before retrying.', 'Abkühlzeit nach Reparatur läuft. Vor erneutem Versuch warten.'],
        rescue_limit: ['Hourly repair limit reached. Check the tunnel and wait.', 'Stündliches Reparaturlimit erreicht. Tunnel prüfen und warten.'],
        ipv4_only: ['Use only for IPv4-only clients. IPv6 is neither filtered nor checked here and may bypass the VPN.',
            'Nur für reine IPv4-Geräte. IPv6 wird hier weder gefiltert noch geprüft und kann das VPN umgehen.'],
        preview_required: ['Run preview again', 'Vorschau erneut ausführen'],
        activation_required: ['Activate the profile first', 'Profil zuerst aktivieren'],
        catalog_missing: ['No catalogue. Fetch the server list.', 'Kein Katalog. Serverliste abrufen.'],
        catalog_stale: ['Catalogue over 72 hours old or dated in the future. Selection blocked.',
            'Katalog über 72 Stunden alt oder aus der Zukunft. Auswahl gesperrt.'],
        catalog_waiting: ['Waiting for catalogue', 'Wartet auf Katalog'],
        catalog_http: ['Mullvad API request failed', 'Abruf bei der Mullvad-API fehlgeschlagen'],
        slot_expired: ['Rotation date or time zone changed', 'Rotationstag oder Zeitzone geändert'],
        schedule_waiting_catalog: ['Waiting for catalogue', 'Wartet auf Katalog'],
        schedule_catalog_exhausted: ['No further automatic catalogue update today. Check the cause. Refresh manually under Servers and countries.',
            'Heute kein weiterer automatischer Katalogabruf. Ursache prüfen. Manuell aktualisieren unter Server und Länder.'],
        catalog_corrupt: ['Invalid catalogue cache', 'Katalogspeicher beschädigt'],
        catalog_empty: ['Empty catalogue', 'Leerer Katalog'],
        catalog_encoding: ['Invalid response encoding', 'Ungültige Kodierung der Antwort'],
        catalog_invalid_rows: ['Invalid relay data', 'Ungültige Serverdaten'],
        catalog_schema: ['Unexpected catalogue format', 'Unerwartetes Katalogformat'],
        catalog_size: ['Invalid catalogue size', 'Ungültige Kataloggröße'],
        schedule_running: ['Preflight in progress', 'Vorprüfung läuft'],
        schedule_retry: ['Preflight failed. Retry scheduled.', 'Vorprüfung fehlgeschlagen. Neuer Versuch geplant.'],
        schedule_stopped: ['No more attempts today', 'Heute keine weiteren Versuche'],
        refresh_idle: ['Waiting for first request', 'Wartet auf ersten Abruf'],
        refresh_queued: ['Queued', 'Eingereiht'],
        refresh_running: ['Running', 'Läuft'],
        refresh_failed: ['Update failed', 'Abruf fehlgeschlagen'],
        refresh_success: ['Updated', 'Aktualisiert'],
        catalog_retry_invalid: ['Catalogue delay unreadable. Refresh deferred. Check storage and permissions if this persists.',
            'Katalogfrist nicht lesbar. Abruf zurückgestellt. Bei anhaltendem Fehler Speicher und Rechte prüfen.'],
        catalog_rate_limit: ['Rate limited. Wait before refreshing.', 'Abruf begrenzt. Vor Aktualisierung warten.'],
        catalog_network: ['Mullvad API connection failed', 'Mullvad-API nicht erreichbar'],
        catalog_unusable: ['No usable catalogue data', 'Keine nutzbaren Katalogdaten'],
        catalog_shrunk: ['Unusually small catalogue rejected', 'Ungewöhnlich kleiner Katalog abgelehnt'],
        catalog_changed: ['Catalogue changed. Repeat preview.', 'Katalog geändert. Vorschau wiederholen.'],
        both_hops_must_change: ['Too few relays to replace both hops', 'Zu wenige Relays für den Wechsel beider Hops'],
        both_hops_must_change_no_swap: ['Cannot replace both hops without swapping roles', 'Beide Hops ohne Rollentausch nicht wechselbar'],
        single_server_required: ['Select one server for single-hop', 'Für Single-Hop einen Server wählen'],
        draft_pending: ['Apply or revert the draft before selecting a server', 'Vor der Serverwahl den Entwurf anwenden oder zurücknehmen'],
        server_must_change: ['No other eligible server for rotation', 'Kein anderer zulässiger Server für Rotation'],
        blocked: ['No available connection outside temporary blocks', 'Keine verfügbare Verbindung außerhalb temporärer Sperren'],
        excluded_current: ['Active rules exclude current connection', 'Aktive Regeln schließen aktuelle Verbindung aus'],
        rollback_forbidden: ['Previous connection is no longer allowed. Check manually.', 'Vorherige Verbindung nicht mehr zulässig. Manuell prüfen.'],
        rollback_unverified: ['Could not verify rollback. Review WireGuard.', 'Rücknahme nicht bestätigt. WireGuard prüfen.'],
        restore_forbidden: ['No allowed saved combination', 'Keine zulässige gespeicherte Kombination'],
        unchanged: ['Unchanged', 'Unverändert'],
        entry_route: ['Check route to entry over the chosen uplink', 'Route zum Entry über gewählten Uplink prüfen'],
        wan_unknown: ['WAN availability unclear', 'WAN-Verfügbarkeit unklar'],
        inert_peer: ['Inactive placeholder loaded. A new secure session is needed.',
            'Inaktiver Platzhalter geladen. Eine neue geschützte Sitzung ist erforderlich.'],
        runtime_peer: ['Loaded peer differs. Check WireGuard status.', 'Geladener Peer weicht ab. WireGuard-Status prüfen.'],
        quantum_unavailable: ['Install or update the FreeBSD helper for quantum resistance.',
            'Für Quantenresistenz das FreeBSD-Hilfsprogramm installieren oder aktualisieren.'],
        quantum_repo: ['The signed SsakalisPlugins repository or matching package is unavailable. Check the repository and installed release.',
            'Das signierte SsakalisPlugins-Repository oder das passende Paket ist nicht verfügbar. Paketquelle und installierte Version prüfen.'],
        quantum_install: ['Helper installation failed. Check the installed packages.',
            'Installation des Hilfsprogramms fehlgeschlagen. Installierte Pakete prüfen.'],
        quantum_install_conflict: ['An existing file blocks installation. Check the helper path.',
            'Eine vorhandene Datei blockiert die Installation. Pfad zum Hilfsprogramm prüfen.'],
        quantum_failed: ['Key exchange failed. The tunnel may remain blocked. Check the helper and reapply the profile.',
            'Schlüsselaustausch fehlgeschlagen. Der Tunnel kann gesperrt bleiben. Hilfsprogramm prüfen und Profil erneut anwenden.'],
        quantum_guard: ['Enable and load the full IPv4 kill switch under Routing before applying quantum resistance.',
            'Vor der Übernahme unter Routing den vollständigen IPv4-Kill Switch einschalten und die Regeln laden.'],
        quantum_conflict: ['Check the peer assignment and any existing shared key in WireGuard.',
            'Peer-Zuordnung und vorhandenen gemeinsamen Schlüssel in WireGuard prüfen.'],
        quantum_required: ['To release this tunnel or remove the kill switch, first turn off quantum resistance and apply the draft.',
            'Vor der Tunnelrückgabe oder dem Abschalten des Kill Switch zuerst Quantenresistenz ausschalten und den Entwurf übernehmen.'],
        quantum_pending: ['Automation stopped during quantum setup. Check the error and reapply the draft. To return to standard WireGuard, switch off quantum resistance and apply.',
            'Automatik während der Umstellung gestoppt. Fehler prüfen und Entwurf erneut übernehmen. Für normales WireGuard die Quantenresistenz ausschalten und den Wechsel bestätigen.'],
        quantum_mtu: ['Cannot safely adjust the tunnel MTU. Check the current MTU and pending changes in WireGuard.',
            'Die Tunnel-MTU lässt sich nicht sicher anpassen. Aktuelle MTU und offene Änderungen in WireGuard prüfen.'],
        quantum_runtime: ['Quantum-resistant session unconfirmed. Check the tunnel and see Rotation.',
            'Quantenresistente Sitzung unbestätigt. Tunnel prüfen und Hinweise unter Rotation beachten.'],
        counter_deltas: ['RX or TX did not increase', 'RX oder TX nicht angestiegen'],
        handshake_stale: ['Handshake too old', 'Handshake zu alt'],
        partial_loss: ['Partial packet loss', 'Teilweiser Paketverlust'],
        icmp_filtered: ['ICMP filtered, TCP reachable', 'ICMP gefiltert, TCP erreichbar'],
        tunnel_unresponsive: ['No tunnel response', 'Tunnel antwortet nicht'],
        interface_down: ['Interface down', 'Interface ausgefallen'],
        slow: ['Above latency target', 'Über Latenzziel'],
        exit_dns: ['DNS lookup for exit check failed', 'DNS für Exit-Prüfung fehlgeschlagen'],
        exit_unavailable: ['Exit check unavailable', 'Exit-Prüfung nicht verfügbar'],
        exit_mismatch: ['Wrong exit reported', 'Falscher Exit gemeldet'],
        exit_confirmed: ['Exit confirmed', 'Exit bestätigt'],
        path_only: ['Path only', 'Nur Datenpfad'],
        repair_limit: ['Repair limit reached', 'Reparaturlimit erreicht'],
        repair_cooldown: ['Waiting after repair', 'Wartezeit nach Reparatur'],
        grace: ['Grace period', 'Schonfrist'],
        disabled: ['Disabled', 'Deaktiviert'],
        rotate: ['Immediate rotation', 'Sofortige Rotation'],
        repair: ['Repair', 'Reparatur'],
        scheduled: ['Scheduled', 'Planmäßig'],
        stopped: ['Stopped', 'Gestoppt'],
        rejected: ['Rejected', 'Verworfen'],
        activate: ['Activation', 'Aktivierung'],
        baseline: ['Baseline', 'Baseline'],
        release: ['Release', 'Rückgabe'],
        restore: ['Restore', 'Wiederherstellung'],
        backend_unavailable: ['Check configd and plugin installation', 'configd und Plugin-Installation prüfen'],
        healthy: ['Healthy', 'Gesund'],
        degraded: ['Degraded', 'Eingeschränkt'],
        unverifiable: ['Cannot verify', 'Nicht prüfbar'],
        failed: ['Fault', 'Gestört'],
        cooldown: ['Cooling down', 'Abkühlzeit'],
        repairing: ['Repair in progress', 'Reparatur läuft'],
        paused: ['Paused', 'Pausiert'],
        manual: ['Manual review required', 'Manuelle Prüfung nötig'],
        confirmed: ['Confirmed', 'Bestätigt'],
        mismatch: ['Contradiction', 'Widersprüchlich'],
        unavailable: ['Unavailable', 'Nicht verfügbar'],
        unchecked: ['Unchecked', 'Nicht geprüft'],
        inactive: ['Inactive', 'Inaktiv'],
        no_multihop_port: ['Missing multihop port', 'Multihop-Port fehlt'],
        no_transport_ip: ['No transport address', 'Keine Transportadresse'],
        excluded_country: ['Profile exclusion', 'Profilweiter Ausschluss'],
        country_filter: ['Country filter', 'Länderfilter'],
        city_filter: ['City filter', 'Stadtfilter'],
        host_filter: ['Host filter', 'Hostfilter'],
        provider_filter: ['Provider filter', 'Betreiberfilter'],
        excluded_provider: ['Excluded provider','Ausgeschlossener Betreiber'],
        provider_unknown: ['Unknown provider with exclusions','Unbekannter Betreiber bei aktiven Ausschlüssen'],
        ram_unconfirmed: ['RAM-only unconfirmed','RAM-Betrieb unbestätigt'],
        invalid_stboot: ['Invalid stboot metadata','Ungültige stboot-Angabe'],
        test: ['Test notification','Testbenachrichtigung'],
        notify_failed: ['Could not send test notification','Testbenachrichtigung fehlgeschlagen'],
        notifications_applied: ['Notifications updated without changing the tunnel','Benachrichtigungen ohne Tunnelwechsel übernommen'],
        settings_applied: ['Settings saved without switching servers.','Einstellungen ohne Serverwechsel gespeichert.'],
        notify_cooldown: ['Wait one minute before testing again','Vor dem nächsten Test eine Minute warten'],
        notify_disabled: ['No active notification channel','Kein aktiver Benachrichtigungskanal'],
        summary: ['Summary','Zusammenfassung'],
        ownership_filter: ['Ownership filter', 'Eigentumsfilter'],
        no_entry: ['No eligible entry', 'Kein zulässiger Entry'],
        no_exit: ['No eligible exit', 'Kein zulässiger Exit'],
        distinct_relays: ['Two different relays required', 'Zwei verschiedene Relays nötig'],
        different_countries: ['Distinct countries required', 'Unterschiedliche Länder nötig'],
        different_providers: ['Distinct providers required', 'Unterschiedliche Betreiber nötig'],
        busy: ['Job already running', 'Auftrag läuft bereits'],
        conflict: ['Concurrent change. Reload first.', 'Gleichzeitige Änderung. Zuerst neu laden.'],
        forbidden: ['Permission denied', 'Zugriff verweigert'],
        stale: ['Out of date. Refresh first.', 'Veraltet. Zuerst aktualisieren.'],
        timeout: ['Time limit reached', 'Zeitlimit erreicht'],
        worker_start_failed: ['Could not start the job. Try again later.',
                              'Auftrag konnte nicht gestartet werden. Später erneut versuchen.'],
        queued: ['Queued', 'Eingereiht'],
        running: ['Running', 'Läuft'],
        done: ['Finished', 'Abgeschlossen'],
        probe_path: ['Missing probe path', 'Prüfpfad fehlt'],
        wan_down: ['Uplink unavailable', 'Uplink ausgefallen'],
        invalid: ['Invalid value', 'Ungültiger Wert'],
        required: ['Required', 'Erforderlich']
    };
    function explain(value) {
        if (value == null || value === '' || value === 'unknown') return unknown;
        if (typeof value === 'boolean') return value ? t('Yes', 'Ja') : t('No', 'Nein');
        if (Array.isArray(value)) return value.map(explain).join(', ');
        if (Object.hasOwn(codes, value)) return t(...codes[value]);
        if (typeof value === 'object') return explain(value.reason || value.error || value.status);
        return ('' + value).replace(/^invalid_/, t('Invalid ', 'Ungültig · '))
            .replace(/^duplicate_/, t('Duplicate ', 'Doppelt · ')).replaceAll('_', ' ');
    }
    function retainedReview(audit) {
        // Only the server can decide whether earlier evidence still applies.
        if (audit?.verified !== true || audit.review_basis !== 'protection' || audit.guard_error ||
            audit.errors || audit.probe_safe === false || audit.guard_loaded === false) return '';
        return t('Protection unchanged. Your previous review is still valid.',
            'Schutz unverändert. Die bisherige Prüfung gilt weiter.');
    }
    function reviewDetail(audit) {
        const details = ['4','6'].flatMap(family => {
            const reasons = audit?.review?.[family];
            if (!Array.isArray(reasons) || !reasons.length) return [];
            return ['IPv' + family + ' · ' + reasons.map(reason =>
                explain(reason.startsWith('review_') ? reason : 'review_' + reason)).join(', ')];
        });
        if (audit?.evidence_invalid) details.push(t(
            'Incomplete evidence. Keep affected clients offline and check the last trusted backup in isolation.',
            'Nachweise unvollständig. Betroffene Clients offline lassen und letzte vertrauenswürdige Sicherung isoliert prüfen.'));
        if (audit?.evidence_uncertain) details.push(t(
            'Previous client path unclear. Rotation blocked. Isolate affected clients and repeat each listed test on the current path.',
            'Früherer Clientpfad unklar. Rotation gesperrt. Betroffene Clients isolieren und die angezeigten Tests auf dem aktuellen Pfad wiederholen.'));
        const scenarios = {normal:t('Normal','Normalbetrieb'),silent:t('Silent tunnel, gateway up','Stummer Tunnel, Gateway up'),
            down:t('Gateway down','Gateway ausgefallen'),restored:t('Restored','Wiederhergestellt'),
            review:t('Manual configuration review','Manuelle Konfigurationsprüfung')};
        for (const row of audit?.retests || []) {
            details.push([t('Retest on the same path','Erneut prüfen auf demselben Pfad'),
                'IPv' + row.family,row.device,scenarios[row.scenario]].join(' · '));
        }
        return details.join(' / ');
    }
    const get = id => document.getElementById('mv_' + id);
    function el(tag, text, css) {
        const node = document.createElement(tag);
        if (text != null) node.textContent = text;
        if (css) node.className = css;
        return node;
    }
    const tools = (...children) => {
        const div = el('div', null, 'mv-tools');
        div.append(...children);
        return div;
    };
    const note = (text, kind = 'info') => el('div', text, 'alert alert-' + kind);
    function notify(message, error = false) {
        const msg = get('msg');
        msg.className = 'mv-message' + (message ? ' alert alert-' + (error ? 'danger' : 'info') : '');
        msg.textContent = message;
        if (message) msg.scrollIntoView({block: 'nearest'});
    }
    function button(label, fn, css = 'default') {
        const b = el('button', label, 'btn btn-' + css);
        b.type = 'button';
        // Bootstrap's nowrap would push long translated actions off a phone screen.
        b.style.whiteSpace = 'normal';
        b.style.maxWidth = '100%';
        b.addEventListener('click', async () => {
            if (b.disabled || !b.isConnected) return;
            const focused = document.activeElement === b;
            b.disabled = true;
            try {
                await fn();
            } catch (e) {
                notify(e.message || explain(e.error), true);
            } finally {
                b.disabled = false;
                // Disabling a keyboard-activated button moves focus to the body in Chromium.
                if (focused && b.isConnected && document.activeElement === document.body) {
                    b.focus({preventScroll:true});
                }
            }
        });
        return b;
    }
    function options(select, choices, current = '', multi = false) {
        select.multiple = multi;
        const values = multi ? (current || []).map(String) : [String(current ?? '')];
        const list = choices.map(item => Array.isArray(item) ? item : [item, item]);
        const known = new Set(list.map(item => String(item[0])));
        for (const v of values) {
            if (v && !known.has(v)) list.push([v, v + t(' · missing', ' · fehlt')]);
        }
        if (!multi && !known.has('')) list.unshift(['', '—']);
        select.replaceChildren(...list.map(([v, label]) => {
            const opt = el('option', label);
            opt.value = v;
            opt.selected = values.includes(String(v));
            return opt;
        }));
    }
    // A native select without an implicit empty option, e.g. for view filters.
    function selector(label, choices, value, onChange) {
        const s = el('select', null, 'form-control');
        s.setAttribute('aria-label', label);
        for (const [v, text] of choices) {
            const opt = el('option', text);
            opt.value = v;
            opt.selected = String(v) === String(value);
            s.append(opt);
        }
        s.onchange = () => onChange(s.value);
        return s;
    }
    const selected = select => Array.from(select.selectedOptions, opt => opt.value);
    function table(headers, rows, scroll = false) {
        const group = el('div', null, 'mv-data');
        const hint = el('small', t('↔ Scroll sideways for more columns', '↔ Für weitere Spalten seitlich scrollen'), 'mv-scroll-hint');
        const wrapper = el('div', null, 'table-responsive' + (scroll ? ' mv-grid' : ''));
        wrapper.setAttribute('role','region');
        wrapper.setAttribute('aria-label', t('Table', 'Tabelle') + ' · ' + headers.slice(0,3).join(' · '));
        wrapper.tabIndex = 0;
        const tbl = el('table', null, 'table table-condensed table-striped');
        const row = tbl.createTHead().insertRow();
        for (const name of headers) {
            const th = el('th', name);
            th.scope = 'col';
            row.append(th);
        }
        const body = tbl.createTBody();
        for (const values of rows) {
            const row = body.insertRow();
            for (const value of values) row.insertCell().append(value ?? unknown);
        }
        wrapper.append(tbl);
        group.append(hint, wrapper);
        // The table may be built while its tab or disclosure is still closed.
        if (window.ResizeObserver) {
            const resize = new ResizeObserver(() => {
                hint.hidden = wrapper.scrollWidth <= wrapper.clientWidth;
                wrapper.tabIndex = hint.hidden && wrapper.scrollHeight <= wrapper.clientHeight ? -1 : 0;
            });
            resize.observe(wrapper);
            resize.observe(tbl);
        }
        return group;
    }
    return {get, t, de, unknown, explain, reviewDetail, retainedReview, el, tools, note, notify, button, options, selector, selected, table};
})();

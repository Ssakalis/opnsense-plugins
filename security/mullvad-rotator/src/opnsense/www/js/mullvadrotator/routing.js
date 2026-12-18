'use strict';
/* Explicit kill switch controls and a separate read-only PF inspection. */
window.mvClientCommands = (windows, ipv4Only = false) => {
    const c = (windows ? 'curl.exe' : 'curl') + " -q --noproxy '*' -fsS --connect-timeout 4 --max-time 8";
    return [
        c + ' -4 https://am.i.mullvad.net/json',
        !ipv4Only && c + ' -6 https://am.i.mullvad.net/json',
        c + " -4 --resolve 'one.one.one.one:443:1.1.1.1' https://one.one.one.one/cdn-cgi/trace",
        !ipv4Only && c + " -6 --resolve 'one.one.one.one:443:[2606:4700:4700::1111]' https://one.one.one.one/cdn-cgi/trace",
        windows ? "Resolve-DnsName -Name ('mv-' + [guid]::NewGuid().ToString('N') + '.example.org.') -Type A -DnsOnly -QuickTimeout" :
            'dig +time=3 +tries=1 "mv-$(date +%s)-$$.example.org." A'
    ].filter(Boolean).join('\n');
};
window.mvRouting = function (element, {actionButton, profile:p, inventory:inv, status, t, api, job, notify, setGuard, confirm, viewCurrent}) {
    const {el, table, selector, note, tools, button, reviewDetail, retainedReview} = window.mvUI;
    const tag = 'MV_NO_WAN_' + p.id.replaceAll('-', '').slice(0, 12).toUpperCase();
    const gateway = f => inv.gateways.find(g => g.uuid === p['gateway' + f]);
    const server = inv.servers.find(s => s.uuid === p.server);
    const ipv4Only = p.ipv6 === 'ipv4_only';
    const families = ipv4Only ? [4] : [4, 6];
    const addresses = (server?.tunneladdress || []).filter(address => !ipv4Only || !address.includes(':'));
    const nic = id => {
        const i = inv.interfaces.find(i => i.id === id);
        return i ? i.name + ' (' + i.device + ')' : '⚠ ' + (id || '—');
    };
    const texts = {
        models: t('Enabled native filter and NAT rules. Compare both editors with the effective PF order.', 'Aktive native Filter- und NAT-Regeln. Beide Verwaltungswege mit der PF-Reihenfolge abgleichen.'),
        pf: t('PF protection unconfirmed. Check PF status, interface mappings and skip on every required path.',
            'PF-Schutz unbestätigt. PF-Status, Zuweisungen und Skip auf jedem erforderlichen Pfad prüfen.'),
        binding: t('Check WG assignment, Disable Routes, source interfaces and WAN.', 'WG-Zuweisung, Disable Routes, Quellinterfaces und WAN prüfen.'),
        alias: t('Create or enable this alias.', 'Diesen Alias anlegen oder aktivieren.'),
        dynamic: t('Dynamic or unresolved scope. Verify membership on every prefix change.', 'Dynamischer oder unklarer Bereich. Mitglieder bei jedem Präfixwechsel prüfen.'),
        empty: t('Empty or unreadable table. Resolve hosts and apply the alias.', 'Tabelle leer oder nicht lesbar. Hosts auflösen, Alias anwenden.'),
        default: t('Default network covers all hosts. Narrow the alias.', 'Default-Netz erfasst alle Geräte. Alias eingrenzen.'),
        scope: t('Check resolved client scope in this family. Include every protected address.', 'Aufgelöste Clientadressen dieser Familie prüfen und alle geschützten Geräte aufnehmen.'),
        local: t('Local prefix missing. Include real local destinations in this family.', 'Lokales Präfix fehlt. Tatsächlich lokale Ziele dieser Familie ergänzen.'),
        firewall: t('Cannot exclude a firewall address. Check host and network aliases, VIPs and management access.',
            'Firewall-Adresse nicht ausgeschlossen. Host- und Netzaliase, VIPs und Verwaltungszugang prüfen.'),
        wide: t('Wide network. Restrict to intended clients or dedicated VLAN.', 'Breites Netz. Auf Zielgeräte oder eigenes VLAN begrenzen.'),
        overlap: t('Overlapping networks. Consolidate the alias.', 'Überlappende Netze. Alias bereinigen.'),
        anchor: t('Inspect nested PF anchors and order manually.', 'Verschachtelte PF-Anker und Reihenfolge manuell prüfen.'),
        groups: t('Check interface groups and other devices for earlier matches.', 'Interface-Gruppen und weitere Geräte auf frühere Treffer prüfen.'),
        skip: t('Gateway pass can remain without a gateway. Check outbound tag guards.', 'Pass kann ohne Gateway bleiben. Ausgehende Tag-Sperren prüfen.'),
        privacy: t('Verify temporary IPv6 addresses. Use a dedicated segment if membership changes.', 'Temporäre IPv6-Adressen prüfen. Bei wechselnder Zugehörigkeit eigenes Segment verwenden.'),
        gateway: t('Use an enabled, dedicated WG gateway of this family. Keep the system default.', 'Aktives eigenes WG-Gateway dieser Familie nutzen. Systemstandard beibehalten.'),
        monitor: t('Check monitor host routes against control clients.', 'Monitor-Hostrouten auf Konflikte mit Kontrollgeräten prüfen.'),
        pass: t('Compare Pass Quick IN, gateway and Set local tag. Check gateway status if absent.', 'Pass Quick IN, Gateway und Set local tag vergleichen. Bei Fehlen Gateway-Status prüfen.'),
        block: t('Require Block Quick IN without gateway or tag directly after Pass.', 'Block Quick IN ohne Gateway oder Tag direkt nach Pass vorsehen.'),
        order: t('Block precedes the intended pass. Recheck order.', 'Sperre steht vor dem vorgesehenen Pass. Reihenfolge prüfen.'),
        v6pass: t('IPv6 pass precedes the required block. Correct coverage.', 'IPv6-Pass vor vorgesehener Sperre. Reichweite korrigieren.'),
        shadow: t('Earlier pass may bypass protection. Narrow it or move it after protection.', 'Früherer Pass könnte Schutz umgehen. Eingrenzen oder hinter Schutzregeln stellen.'),
        retag: t('Earlier rule writes a different tag. Exclude protected traffic.', 'Frühere Regel schreibt anderes Tag. Geschützten Verkehr ausschließen.'),
        uplink: t('Include every internet uplink. Verify assignment.', 'Alle Internet-Uplinks aufnehmen. Zuweisung prüfen.'),
        wan: t('Compare Block Quick OUT any to any and Match local tag here.', 'Hier Block Quick OUT any nach any mit Match local tag prüfen.'),
        nat: t('Verify effective first matching source NAT to the WG interface address.', 'Ersten wirksamen Source-NAT-Treffer zur WG-Interfaceadresse prüfen.'),
        nat_order: t('Earlier NAT may match. Inspect source and exceptions.', 'Früheres NAT könnte passen. Quelle und Ausnahmen prüfen.'),
        guard_rule_conflict: window.mvUI.explain('guard_rule_conflict'),
        dns_native_required: window.mvUI.explain('dns_native_required'),
        dns_block: t('Check the resolver IP, TCP/UDP 53, WG gateway and tag. Put the matching fallback block directly below.',
            'Resolver-IP, TCP/UDP 53, WG-Gateway und Tag prüfen. Passende Ausfallsperre direkt darunter setzen.'),
        probe: t('Router probe WAN guard. Verify unmodified source, rule priority and WG route.', 'WAN-Sperre der Routerprobe. Unveränderte Quelle, Priorität und WG-Pfad prüfen.'),
        manual: t('Review effective routes, local segmentation, DNS, existing states and all uplinks for each configured IP family.', 'Je konfigurierter IP-Familie wirksame Routen, lokale Segmentierung, DNS, States und alle Uplinks manuell prüfen.')
    };
    function link(title, href) {
        const a = el('a', title);
        a.href = href;
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        return a;
    }
    function step(title, ...nodes) {
        const d = el('details');
        d.append(el('summary', title), ...nodes);
        element.append(d);
        return d;
    }
    function copy(text) {
        const pre = el('pre', text);
        pre.tabIndex = 0;
        return tools(pre, button(t('Copy', 'Kopieren'), async () => {
            if (navigator.clipboard) await navigator.clipboard.writeText(text);
            else {
                const r = document.createRange();
                r.selectNodeContents(pre);
                window.getSelection().removeAllRanges();
                window.getSelection().addRange(r);
                notify(t('Selected. Press Ctrl+C.', 'Markiert. Strg+C drücken.'));
            }
        }));
    }
    function field(name, control) {
        const label = el('label', name);
        label.append(control);
        return label;
    }
    function check(name) {
        const box = el('input');
        box.type = 'checkbox';
        const label = el('label');
        label.append(box, ' ' + name);
        return {box, label};
    }
    const para = text => el('p', text);
    const guard = el('div');
    guard.id = 'mv_guard';
    guard.setAttribute('aria-live', 'polite');
    const preview = button(t('Preview kill switch', 'Kill Switch prüfen'), inspect);
    const checkFull = button(t('Check full protection', 'Vollständigen Schutz prüfen'), inspect);
    function managedDetails(plan) {
        const m = plan.managed;
        if (!m) return [];
        return [
            t('Only this client’s existing IPv4 LAN pass is restricted to ', 'Nur die bestehende IPv4-Pass-Regel dieses Clients im LAN wird begrenzt auf ') +
                m.alias + t(' for destinations outside ', ' für Ziele außerhalb von ') + m.local +
                ' · Gateway ' + m.gateway + ' · Tag ' + tag + '.',
            t('A matching LAN block follows immediately. Both LAN changes remain after disabling the kill switch.',
                'Eine passende LAN-Sperre folgt direkt darunter. Beide LAN-Änderungen bleiben nach dem Ausschalten des Kill Switch bestehen.'),
            t('While active, route the router probe from ', 'Während der Schutz aktiv ist, läuft die Routerprobe von ') +
                m.probe + ' via ' + m.device + ' · ' + m.gateway + ' (' + m.next_hop + '). ' +
                t('WAN No NAT and block only for this probe address on each listed uplink. No global setting changes.',
                    'WAN No NAT und Sperre nur für diese Probeadresse auf jedem aufgeführten Uplink. Globale Einstellungen bleiben unverändert.')
        ];
    }
    const dnsMode = el('div');
    function dnsAdvice(scope) {
        const mode = scope?.managed ? t('Automatic single client', 'Automatischer Einzelclient') :
            scope ? t('Basic protection with native routing', 'Basisschutz mit nativem Routing') :
            t('Native rules for one or more clients', 'Native Regeln für ein oder mehrere Geräte');
        dnsMode.replaceChildren(el('strong', mode),
            para(t('Set DNS only on the protected devices. Use a confirmed WG resolver outside ',
                'DNS nur auf den geschützten Geräten setzen. Einen geprüften WG-Resolver außerhalb von ') +
                p.local_alias + t(' (e.g. 10.64.0.1 if available). Check the normal WG pass, fallback block, NAT and WAN guards.',
                    ' verwenden (z. B. 10.64.0.1 falls verfügbar). Regulären WG-Pass, Ausfallsperre, NAT und WAN-Sperren prüfen.')));
        if (scope) {
            dnsMode.append(para(t('Do not add another DNS pass to this plan. A resolver inside local exceptions requires separate native protection. Keep all existing blocks until independently protected.',
                'Keinen weiteren DNS-Pass zu diesem Plan hinzufügen. Ein Resolver innerhalb lokaler Ausnahmen erfordert eigenständigen nativen Schutz. Alle Sperren bis zur unabhängigen Absicherung beibehalten.')));
        } else {
            dnsMode.append(para(t('Native configuration only. For a resolver inside local exceptions, before local passes add Pass Quick IN TCP/UDP 53 from ',
                'Nur für native Einrichtung. Bei einem Resolver innerhalb lokaler Ausnahmen vor lokalen Freigaben Pass Quick IN TCP/UDP 53 von ') +
                p.source_alias + t(' to this one DNS address via ', ' zu genau dieser DNS-Adresse über ') +
                (gateway(4)?.name || 'WG') + ' · Set ' + tag + '. ' +
                t('Immediately follow with Block Quick IN for the same traffic without gateway or tag condition. Test both protocols on gateway failure.',
                    'Direkt darunter Block Quick IN für denselben Verkehr ohne Gateway oder Tag-Bedingung. Beide Protokolle bei Gateway-Ausfall testen.')));
        }
    }
    function diagnostics(current) {
        if (!current) return;
        for (const row of current.wan_guards || []) {
            guard.append(para(['WAN', 'IPv' + row.family, row.uplink,
                row.loaded ? t('loaded', 'geladen') : t('unconfirmed', 'unbestätigt'), row.id].filter(Boolean).join(' · ')));
        }
        for (const path of current.probe_paths || []) {
            guard.append(para(['IPv' + path.family, t('Probe WAN block', 'WAN-Sperre der Probe'),
                path.protected ? t('confirmed', 'bestätigt') : t('unconfirmed', 'unbestätigt'),
                path.routed ? t('WG policy loaded', 'WG-Regel geladen') : t('WG policy unconfirmed', 'WG-Regel unbestätigt')
            ].join(' · ')));
        }
        const check = status.state.last_check;
        if (check?.time) {
            guard.append(para(t('Last active check', 'Letzte aktive Prüfung') + ' · ' +
                new Date(check.time * 1000).toLocaleString()));
            for (const family of [4, 6]) {
                const outcome = check.families?.[family];
                if (!outcome) continue;
                const verified = check.verified === true && ['ok','partial_loss','icmp_filtered'].includes(outcome);
                guard.append(para(['IPv' + family, 'WG', verified ? t('verified at that time', 'damals bestätigt') :
                    t('unconfirmed', 'unbestätigt')].join(' · ')));
            }
        }
        if (current.wan_guards || current.probe_paths) {
            guard.append(para(t('Loaded rules alone do not prove a working path. Use Check only and test on the client.',
                'Geladene Regeln allein belegen keinen funktionierenden Datenweg. „Nur prüfen“ nutzen und am Gerät testen.')));
            const reason = current.guard_error || (status.guard && current.guard_loaded === false && 'guard_unloaded') ||
                (current.errors && 'routing_conflict') ||
                (current.probe_safe === false && 'probe_path') || (!current.verified && 'manual_review_required');
            guard.append(para(t('Routing approval', 'Routing-Freigabe') + ' · ' +
                (reason ? t('Changes blocked', 'Eingriffe gesperrt') + ' · ' + window.mvUI.explain(reason) :
                    t('verified', 'bestätigt'))));
        }
    }
    function renderGuard(report) {
        dnsAdvice(status.guard || report?.guard_plan);
        if (status.state.guard_status === 'unconfirmed') {
            const intended = status.state.guard_target;
            guard.replaceChildren(note(window.mvUI.explain('guard_unconfirmed'), 'danger'),
                para(status.guard ? t('Saved guard enabled', 'Gespeicherte Sperre aktiv') :
                    t('No guard currently saved', 'Derzeit keine Sperre gespeichert')),
                para(t('Running filter unconfirmed. Verify every uplink from a separate management device.',
                    'Geladene Regeln unbestätigt. Jeden Uplink über einen getrennten Verwaltungszugang prüfen.')));
            if (intended) {
                const scope = [intended.lan, ...intended.sources, ...intended.uplinks].join(' · ');
                guard.append(para(scope), actionButton('guard',t('Reconcile protection', 'Schutz abgleichen'), async () => {
                    if (await confirm([scope, t('Restore only this protection and reload the firewall? Check pending changes first.',
                        'Nur diesen Schutz wiederherstellen und die Firewall neu laden? Ausstehende Änderungen vorher prüfen.')].join('\n'))) {
                        return setGuard(true, intended);
                    }
                }, 'primary'));
            }
            return;
        }
        const saved = status.guard;
        const plan = report?.guard_plan;
        const scope = saved || plan;
        const current = report || status.state.audit;
        const loaded = (current?.guard_loaded ?? status.state.guard_loaded) === true;
        const list = values => Array.isArray(values) && values.length && values.every(v => typeof v === 'string' && v.trim());
        const full = plan?.sources?.length === 1 && list(plan.sources) && !plan.sources[0].includes(':') &&
            list(['alias','local','probe','gateway','device','next_hop'].map(key => plan.managed?.[key]));
        const valid = typeof scope?.lan === 'string' && scope.lan.trim() && list(scope.sources) && list(scope.uplinks)
            && (!!saved || !plan.managed || full);
        let state = t('Not configured', 'Nicht eingerichtet');
        if (saved) state = loaded ? t('Rules loaded', 'Regeln geladen') :
            current?.guard_error ? t('Saved, check scope and rules', 'Gespeichert, Umfang und Regeln prüfen') :
            t('Saved, rules not loaded', 'Gespeichert, Regeln nicht geladen');
        else if (report) state = valid ? t('Preview', 'Vorschau') : t('No compatible scope', 'Kein passender Bereich');
        guard.replaceChildren(el('h4', 'Kill Switch · ' + state),
            para(t('When enabled, the kill switch blocks new direct connections over the listed uplinks. Test from the client.',
                'Der eingeschaltete Kill Switch sperrt neue direkte Verbindungen über die aufgeführten Uplinks. Vom Gerät aus testen.')));
        if (status.state.guard_status === 'restored') {
            guard.append(note(window.mvUI.explain('guard_restored'), 'warning'));
        }
        diagnostics(current);
        if (!valid) {
            guard.append(para(t('Use a host alias for one device with fixed addresses, one LAN and all direct uplinks.',
                'Host-Alias für ein Gerät mit festen Adressen, ein LAN und alle direkten Uplinks wählen.')), tools(preview));
            return;
        }
        const target = t('Source IPs', 'Quell-IPs') + ' · ' + scope.sources.join(', ') +
            ' · LAN ' + scope.lan + ' · Uplinks ' + scope.uplinks.join(', ');
        const ipv4 = scope.sources.some(ip => ip.includes(':')) ? '' :
            t('IPv4 only. IPv6 connections are outside this block.', 'Nur IPv4. Diese Sperre erfasst keine IPv6-Verbindungen.');
        guard.append(para(target));
        if (ipv4) guard.append(note(ipv4, 'warning'));
        if (scope.managed) guard.append(...managedDetails(scope).map(para));
        else guard.append(para(t('Basic protection only. VPN routing requires separate configuration.',
            'Nur Basisschutz. VPN-Routing separat einrichten.')));
        const action = (label, enabled, selected = scope) => {
            const control = actionButton('guard',label, async () => {
                const impact = enabled ? t('Block direct connections. Internet access may stop without working VPN routing.',
                    'Direkte Verbindungen sperren. Ohne funktionierendes VPN-Routing kann der Internetzugang ausfallen.') :
                    selected.managed ? t('Remove the uplink protection and router probe rules. Direct internet access may be possible again.',
                        'Uplink-Schutz und Regeln für die Routerprobe entfernen. Direkter Internetzugang kann wieder möglich sein.') :
                        t('Remove this block. Direct internet access may be possible again.',
                            'Diese Sperre entfernen. Direkter Internetzugang kann wieder möglich sein.');
                const caution = t(
                    'Reloading the firewall may apply other pending firewall changes. Existing connections may continue. Rotation and watchdog settings stay unchanged.',
                    'Beim Neuladen können weitere ausstehende Firewall-Änderungen wirksam werden. Bestehende Verbindungen können offen bleiben. Rotation und Watchdog bleiben unverändert.');
                const prompt = [label + '?', target, ipv4, ...managedDetails(selected), impact, caution].filter(Boolean).join('\n\n');
                if (control.isConnected && await confirm(prompt) && control.isConnected) return setGuard(enabled, enabled ? selected : null);
            }, enabled ? 'primary' : 'danger');
            return control;
        };
        const actions = tools();
        if (!saved) actions.append(action(t('Enable kill switch', 'Kill Switch einschalten'), true), preview);
        else {
            if (!saved.managed) {
                actions.append(checkFull);
                const matches = key => list(plan[key]) && plan[key].length === saved[key].length &&
                    saved[key].every(value => plan[key].includes(value));
                if (full && plan.lan === saved.lan && matches('sources') && matches('uplinks')) {
                    guard.append(el('h5', t('Proposed changes', 'Vorgeschlagene Änderungen')), ...managedDetails(plan).map(para));
                    actions.append(action(t('Complete protection', 'Schutz vervollständigen'), true, plan));
                } else if (report) {
                    guard.append(note(t('No matching upgrade for the saved addresses, LAN and uplinks. Existing rules unchanged.',
                        'Keine passende Erweiterung für die gespeicherten Adressen, LAN und Uplinks. Bestehende Regeln unverändert.'), 'warning'));
                }
            }
            if (!loaded) actions.append(action(t('Retry loading rules', 'Regeln erneut laden'), true));
            if (status.active?.quantum || status.state.quantum_pending) actions.append(para(window.mvUI.explain('quantum_required')));
            else actions.append(action(t('Disable kill switch', 'Kill Switch ausschalten'), false));
        }
        guard.append(actions);
    }
    renderGuard(status.guard ? null : status.state.audit);
    element.replaceChildren(el('h3', p.name + ' · ' + nic(p.interface)), guard,
        el('h4', t('Routing and checks', 'Routing und Prüfungen')),
        para(t('The steps below only inspect the firewall. Configure and verify native routing rules before activation.',
            'Die folgenden Schritte prüfen die Firewall nur lesend. Native Routing-Regeln vor der Aktivierung einrichten und prüfen.')));
    if (ipv4Only) element.append(note(window.mvUI.explain('ipv4_only'), 'warning'));
    step(t('1 · Protected clients and local destinations', '1 · Geschützte Geräte und lokale Ziele'),
        tools(link('Aliases', '/ui/firewall/alias'), link('DHCP', '/ui/dnsmasq/settings'), link('Kea', '/ui/kea/dhcp/v4')),
        copy('IPv4  ' + p.source_alias + (ipv4Only ? '' : '\nIPv6  ' + (p.alias6 || p.source_alias)) + '\n' +
            p.source_interfaces.map(nic).join(', ') + '\n' + t('Local', 'Lokal') + '  ' + p.local_alias),
        para(t('Reserve addresses via DHCP. Use host aliases for A/B, exclude C and admin devices. Use a network alias only for a dedicated VLAN.',
            'DHCP-Adressen reservieren. Hosts A/B in Alias aufnehmen, C und Admin-Geräte ausschließen. Netzwerkalias nur für ein eigenes VLAN.') +
            (ipv4Only ? '' : t(' Check changing prefixes and temporary IPv6 addresses. An IPv4 list cannot block IPv6. Keep IPv6 discovery and local services.',
                ' Wechselnde Präfixe und temporäre IPv6-Adressen beachten. IPv4-Liste sperrt kein IPv6. IPv6-Nachbarschaft und lokale Dienste erhalten.'))),
        para(ipv4Only ? t('Include only actual local IPv4 networks. Permit specific local services only.',
            'Nur echte lokale IPv4-Netze aufnehmen. Nur einzelne benötigte Dienste erlauben.') :
            t('Include only actual local VLAN, management, ULA and global IPv6 prefixes. Keep restrictions in place. Permit specific local services only. Never broadly allow private networks.',
            'Nur echte lokale VLAN-, Management-, ULA- und globale IPv6-Präfixe aufnehmen. Segmentierung erhalten. Nur einzelne benötigte Dienste erlauben, keine pauschalen privaten Netze.'))).open = true;
    step(t('2 · Tunnel and gateway', '2 · Tunnel und Gateway'),
        tools(link('WireGuard', '/ui/wireguard/general#instances'), link('Interfaces', '/ui/interfaces/assignment'), link('Gateways', '/ui/routing/configuration')),
        copy([server?.name, nic(p.interface), ...addresses, ...families.map(f => gateway(f)?.name)].filter(Boolean).join('\n')),
        para(ipv4Only ? t('Enable Disable Routes. Use Allowed IPs 0.0.0.0/0 and a dedicated IPv4 gateway. Keep system routes unchanged. Check monitor host routes.',
            'Disable Routes einschalten. Allowed IPs 0.0.0.0/0 und ein eigenes IPv4-Gateway nutzen. Systemrouten unverändert lassen. Monitor-Hostrouten prüfen.') :
            t('Enable Disable Routes. Allowed IPs 0.0.0.0/0 and optionally ::/0 permit peer traffic while system defaults stay unchanged. Choose a dedicated gateway per family. Use Far Gateway only off subnet. Inspect monitor host routes and do not assume the provider gateway replies.',
            'Disable Routes einschalten. Allowed IPs 0.0.0.0/0 und optional ::/0 erlauben Peer-Verkehr bei unveränderten Systemrouten. Eigenes Gateway je Familie, Far Gateway nur außerhalb des Subnetzes. Monitor-Hostrouten prüfen. Ein Provider-Gateway muss nicht antworten.')));
    step(t('3 · DNS and local exceptions', '3 · DNS und lokale Ausnahmen'),
        link('Unbound', '/ui/unbound/general'),
        dnsMode,
        para(t('Block unwanted DNS and DoT (853) as needed. DoH can look like HTTPS. Shared Unbound may resolve over WAN. Leave global DNS and the control device unchanged.',
            'Unerwünschtes DNS und DoT (853) bei Bedarf sperren. DoH kann wie HTTPS aussehen. Gemeinsames Unbound kann über WAN auflösen. Globales DNS und Kontrollgerät unverändert lassen.')));
    const rows = [];
    for (const f of families) {
        const vpn = f === 4 || p.ipv6 === 'tunnel';
        const src = f === 6 ? (p.alias6 || p.source_alias) : p.source_alias;
        const dest = '! ' + p.local_alias;
        for (const id of p.source_interfaces) {
            if (vpn) rows.push([10, 'Pass', 'Quick IN', nic(id), src, dest, 'IPv' + f + ' any', gateway(f)?.name || '⚠', 'Set ' + tag, 'WG']);
            rows.push([20, 'Block', 'Quick IN', nic(id), src, dest, 'IPv' + f + ' any', '—', '—', vpn ? 'Fallback' : 'IPv6']);
        }
        if (vpn) for (const id of p.uplinks) {
            rows.push([1, 'Block', 'Quick OUT', nic(id), 'any', 'any', 'IPv' + f + ' any', '—', 'Match ' + tag, 'Floating']);
        }
    }
    step(t('4 · Rule order on each interface', '4 · Regelreihenfolge je Interface'),
        tools(link(t('Rules', 'Regeln'), '/ui/firewall/filter'), link(t('Groups', 'Gruppen'), '/ui/firewall/group'), link('Skip rules', '/system_advanced_firewall.php')),
        copy(tag),
        para(t('Preserve restrictive rules first. After narrow local exceptions and before broad allows use these rules in order per direction. No WAN fallback group. Check earlier floating rules, groups and tag overwrites.',
            'Bestehende Sperren zuerst erhalten. Nach engen lokalen Ausnahmen und vor breiten Freigaben diese Reihenfolge je Richtung nutzen. Keine WAN-Fallback-Gruppe. Frühere Floating-Regeln, Gruppen und Tag-Überschreibungen prüfen.')),
        table(['#', t('Action', 'Aktion'), t('Direction', 'Richtung'), 'Interface', t('Source', 'Quelle'), t('Target', 'Ziel'), t('Protocol', 'Protokoll'), 'Gateway', 'Local tag', t('Purpose', 'Zweck')], rows),
        para('Skip rules = ' + (inv.skip_rules ? 'ON' : 'OFF') + ' · ' +
            t('If enabled, a failed gateway can remove Pass, so the adjacent IN block is essential. Otherwise Pass may lose the gateway. The OUT guard on every uplink then blocks the tag even after source NAT. Leave the global setting unchanged.',
                'Bei Aktivierung kann Pass bei Gateway-Ausfall entfallen, daher die direkte IN-Sperre. Sonst kann Pass sein Gateway verlieren. Die OUT-Sperre je Uplink blockiert dann das Tag auch nach Source NAT. Globale Option unverändert lassen.')));
    step(t('5 · Source NAT and router probes', '5 · Source NAT und Routerproben'),
        link('Source NAT', '/ui/firewall/source_nat'),
        para(t('Check existing rules first. In hybrid/manual mode translate protected sources going out on WG to its interface address for each tunneled family. Check first match. Missing WAN NAT is no kill switch.',
            'Bestehende Regeln zuerst prüfen. In Hybrid/Manual geschützte Quellen je getunnelter IP-Familie ausgehend auf WG zur Interfaceadresse übersetzen. Ersten Treffer prüfen. Fehlendes WAN-NAT ist kein Kill Switch.')),
        copy(addresses.join('\n') + '\n' + p.uplinks.map(nic).join(', ')),
        para(t('The full IPv4 kill switch adds WAN No NAT, a route via the WireGuard gateway and an outbound block for the router probe. Its route uses Skip rules only for this rule. Leave the global setting unchanged. Read the rules again to verify the path.',
            'Der vollständige IPv4-Kill-Switch richtet WAN No NAT, die Route über das WireGuard-Gateway und eine ausgehende Sperre für die Routerprobe ein. Skip rules gilt eigens für diese Prüfregel. Die globale Einstellung unverändert lassen. Anschließend die Regeln erneut lesen.')),
        !status.guard?.managed || p.ipv6 === 'tunnel' ? para(t(
            'For manually protected addresses, prevent WAN translation and add a Floating Block Quick OUT before broad passes on each uplink. A manual Pass Quick OUT via the WG gateway immediately before the block requires Skip rules. Otherwise verify actual WG routes that cannot divert other clients.',
            'Bei manuell geschützten Adressen die WAN-Übersetzung verhindern und je Uplink vor breiten Freigaben ein Floating Block Quick OUT einrichten. Ein manuelles Pass Quick OUT über das WG-Gateway direkt davor benötigt Skip rules. Andernfalls echte WG-Routen prüfen, die keine anderen Clients umleiten.')) : '');
    const output = el('div'), history = el('div'), clock = el('p');
    output.setAttribute('aria-live', 'polite');
    let audit = null;
    let start = 0;
    const scenarioNames = [
        ['normal', t('Normal', 'Normalbetrieb')], ['silent', t('Silent tunnel, gateway up', 'Stummer Tunnel, Gateway up')],
        ['down', t('Gateway down, rules reloaded', 'Gateway down, Regeln neu geladen')],
        ['restored', t('Restored', 'Wiederhergestellt')], ['review', t('Manual configuration review', 'Manuelle Konfigurationsprüfung')]
    ];
    const results = [
        ['untested', t('Not practically tested', 'Nicht praktisch geprüft')], ['passed', t('As expected', 'Wie erwartet')],
        ['failed', t('Fault', 'Fehler')], ['leak', t('Leak confirmed', 'Leak nachgewiesen')]
    ];
    const nameOf = (arr, value) => arr.find(row => row[0] === value)?.[1] || value;
    const reviewStatus = report => t('Manual configuration review · ', 'Manuelle Konfigurationsprüfung · ') +
        (report.guard_error ? window.mvUI.explain(report.guard_error) :
            !report.verified ? t('Pending or blocked', 'Ausstehend oder gesperrt') :
            retainedReview(report) ? t('Previous review still valid', 'Bisherige Prüfung gilt weiter') :
            ipv4Only ? t('Recorded for IPv4', 'Für IPv4 dokumentiert') : t('Recorded for both families', 'Für beide Familien dokumentiert')) +
        (reviewDetail(report) ? ' · ' + reviewDetail(report) : '');
    const reviewLine = para(status.state?.audit ? reviewStatus(status.state.audit) : '');
    reviewLine.setAttribute('aria-live', 'polite');
    const formatDelta = delta => Object.entries(delta || {}).map(([id, n]) => id + ' +' + n).join(', ') || '—';
    async function readLog() {
        if (!viewCurrent()) return;
        const data = await api('status/history/' + p.id).catch(error => {
            if (viewCurrent()) throw error;
        });
        if (!viewCurrent()) return;
        if (data.id !== p.id || data.rev !== p.rev) throw new Error(window.mvUI.explain('revision_changed'));
        history.replaceChildren(table([t('Manual · browser time', 'Manuell · Browserzeit'), t('Scenario', 'Szenario'), 'IP',
            t('Device', 'Gerät'), t('Result', 'Befund'), t('Local / DNS', 'Lokal / DNS'), 'Δ PF', t('Rule snapshot', 'Regelstand')],
            (data.records || []).slice().reverse().map(r => [new Date(1000 * r.time).toLocaleString(), nameOf(scenarioNames, r.scenario),
                r.family, r.device, nameOf(results, r.result), [r.local, r.dns].map(window.mvUI.explain).join(' / '),
                formatDelta(r.delta), !audit ? '—' : audit.fingerprint === r.fingerprint ? t('Matches', 'Identisch') : t('Different', 'Abweichend')]), true));
    }
    async function inspect() {
        renderGuard();
        const result = await job('audit');
        if (!result || !result.findings) return;
        renderGuard(result);
        audit = result;
        start = Date.now();
        reviewLine.textContent = reviewStatus(audit);
        const states = {error: t('Error', 'Fehler'), unknown: t('Cannot verify', 'Nicht prüfbar'), plausible: t('Plausible', 'Plausibel')};
        output.replaceChildren(note(t('Resolved sources · ', 'Aufgelöste Quellen · ') + (audit.sources.join(', ') || '—')),
            table([t('Status', 'Status'), 'PF ID', t('Scope', 'Bereich'), t('What to check', 'Was prüfen'), t('Packets', 'Pakete')],
                audit.findings.map(r => [states[r.status], r.id || '—', r.detail || '—', texts[r.code] || r.code, audit.counters[r.id] ?? '—'])));
        clock.textContent = t('Observe until ', 'Beobachten bis ') + new Date(start + 600000).toLocaleTimeString();
        await readLog();
    }
    const readRules = button(t('Read rules and start 10-minute window', 'Regeln lesen und 10-Minuten-Fenster starten'), inspect, 'primary');
    readRules.id = 'mv_read_rules';
    step(t('A · Inspect configuration', 'A · Konfiguration prüfen'),
        link('States', '/ui/diagnostics/firewall/states'),
        para(t('Inspect existing states by source and destination. If necessary end only affected flows. A static result never proves protection during an outage.',
            'Bestehende States nach Quelle und Ziel prüfen. Bei Bedarf ausschließlich betroffene Verbindungen beenden. Eine statische Prüfung belegt nie den Schutz beim Ausfall.')),
        reviewLine, readRules, output).open = true;
    step(t('B · Fresh connections on A, B and C', 'B · Neue Verbindungen auf A, B und C'),
        note(t('Test targets see the outgoing IP. A broken policy may expose your WAN IP. Use harmless lab data only. Do not send access credentials.',
            'Testziele sehen die Ausgangs-IP. Ein Fehler kann die WAN-IP offenlegen. Nur harmlose Labordaten verwenden. Keine Zugangsdaten senden.'), 'warning'),
        para(t('Run separately on clients for each configured IP family. A/B must follow the profile and show the expected Mullvad exit for tunneled traffic, C its original path. Check allowed local services. Cloudflare verifies TLS without DNS. Check the unique DNS lookup on the intended resolver, NXDOMAIN is expected.',
            'Je konfigurierter IP-Familie einzeln auf Clients starten. A/B müssen dem Profil folgen und für getunnelten Verkehr den erwarteten Mullvad-Exit zeigen, C seinen bisherigen Weg. Erlaubte lokale Dienste testen. Cloudflare testet TLS ohne DNS. Einmalige DNS-Anfrage am gewünschten Resolver prüfen, NXDOMAIN ist zu erwarten.')),
        el('h4', 'Windows PowerShell'), copy(window.mvClientCommands(true, ipv4Only)), el('h4', 'Linux / macOS'), copy(window.mvClientCommands(false, ipv4Only)));
    const scenario = selector(t('Scenario', 'Szenario'), scenarioNames, 'normal', () => {
        device.disabled = scenario.value === 'review';
        result.value = 'untested';
    });
    const family = selector('IP', families.map(f => [f, 'IPv' + f]), 4, () => {});
    const device = selector(t('Device', 'Gerät'), ['A','B','C'].map(v => [v,v]), 'A', () => {});
    const result = selector(t('Result', 'Befund'), results, 'untested', () => {});
    const local = check(t('Local service checked', 'Lokalen Dienst geprüft'));
    const dns = check(t('DNS path checked', 'DNS-Pfad geprüft'));
    async function save() {
        if (!audit || Date.now() > start + 600000) return notify(t('Start a new window in A.', 'Neues Fenster in A starten.'), true);
        const manual = scenario.value === 'review';
        if (manual && result.value === 'passed' && !await confirm(t('Manually verified all unresolved configuration findings for this family? This is not a client test.',
            'Alle offenen Konfigurationsbefunde dieser Familie manuell verifiziert? Dies ist kein Client-Test.'))) return;
        const report = await job('record', {record: {fingerprint:audit.fingerprint, counters:audit.counters, scenario:scenario.value,
            family:Number(family.value), device:manual ? 'admin' : device.value, result:result.value, dns:dns.box.checked, local:local.box.checked}});
        if (typeof report?.verified === 'boolean') {
            renderGuard(report);
            reviewLine.textContent = reviewStatus(report);
        }
        result.value = 'untested';
        local.box.checked = dns.box.checked = false;
        await readLog();
    }
    step(t('C · Observe a lab outage', 'C · Laborausfall beobachten'),
        tools(link('Live View', '/ui/diagnostics/firewall/log'), link('Packet Capture', '/ui/diagnostics/packet_capture')),
        note(t('Observation only. Never stop a shared tunnel. Use an isolated test tunnel, independent management, paused watchdog and rotation. First test normal traffic, then suppress only outer WG replies with the gateway still up. Next wait for gateway down and rule reload. Restore and repeat B after every transition.',
            'Nur Beobachtung. Nie einen gemeinsam genutzten Tunnel abschalten. Separaten Testtunnel, unabhängigen Admin-Zugang und pausierten Watchdog und Zeitplan nutzen. Erst Normalbetrieb, dann nur äußere WG-Antworten bei Gateway up unterdrücken. Anschließend Gateway down und Regelneuberechnung abwarten. Wiederherstellen und B nach jedem Schritt wiederholen.'), 'warning'),
        para(t('During both faults A/B must fail external connections for each configured IP family, C and allowed local services must keep working. Inspect counters and logs. Capture only the test destination on LAN, WG and every uplink. Account for NAT, encrypted WG and resolver traffic. DNS errors, timeouts, an artificial client block or router ping are inconclusive.',
            'Bei beiden Störungen müssen neue externe Verbindungen von A/B je konfigurierter IP-Familie scheitern, C und lokale Dienste weiter funktionieren. Zähler und Logs prüfen. Nur Testziel auf LAN, WG und allen Uplinks mitschneiden. NAT, verschlüsseltes WG und Resolver-Verkehr beachten. DNS-Fehler, Timeout, künstliche Clientsperre oder Router-Ping genügen nicht.')));
    element.append(el('h4', t('Local manual evidence', 'Lokale manuelle Nachweise')),
        para((ipv4Only ? t('Record the IPv4 configuration review before activation.', 'Vor Aktivierung die IPv4-Konfigurationsprüfung dokumentieren.') :
            t('Record configuration review separately for both families before activation.', 'Vor Aktivierung Konfigurationsprüfung für beide Familien getrennt bestätigen.')) +
            t(' Record each client and scenario separately. Counter differences since A may include other traffic. Compare rule snapshots below. Step A shows whether the manual review still applies.',
                ' Geräte und Szenarien einzeln protokollieren. Zählerdifferenzen seit A können Fremdverkehr enthalten. Die Tabelle vergleicht Regelstände. Ob die manuelle Prüfung weiter gilt, steht in A.')),
        clock, tools(field(t('Scenario', 'Szenario'), scenario), field('IP', family), field(t('Device', 'Gerät'), device), field(t('Result', 'Befund'), result)),
        tools(local.label, dns.label, actionButton('record',t('Record observation', 'Befund speichern'), save), button(t('Load log', 'Protokoll laden'), readLog)), history);
};

'use strict';
/* Guided, read-only PF inspection. Observations never change a WireGuard tunnel. */
window.mvClientCommands = (windows) => {
    const c = (windows ? 'curl.exe' : 'curl') + " -q --noproxy '*' -fsS --connect-timeout 4 --max-time 8";
    return [
        c + ' -4 https://am.i.mullvad.net/json',
        c + ' -6 https://am.i.mullvad.net/json',
        c + " -4 --resolve 'one.one.one.one:443:1.1.1.1' https://one.one.one.one/cdn-cgi/trace",
        c + " -6 --resolve 'one.one.one.one:443:[2606:4700:4700::1111]' https://one.one.one.one/cdn-cgi/trace",
        windows ? "Resolve-DnsName -Name ('mv-' + [guid]::NewGuid().ToString('N') + '.example.org.') -Type A -DnsOnly -QuickTimeout" :
            'dig +time=3 +tries=1 "mv-$(date +%s)-$$.example.org." A'
    ].join('\n');
};
window.mvRouting = function (element, {profile:p, inventory:inv, t, api, job, notify}) {
    const {el, table, selector, note, tools, button} = window.mvUI;
    const tag = 'MV_NO_WAN_' + p.id.replaceAll('-', '').slice(0, 12).toUpperCase();
    const gateway = f => inv.gateways.find(g => g.uuid === p['gateway' + f]);
    const server = inv.servers.find(s => s.uuid === p.server);
    const nic = id => {
        const i = inv.interfaces.find(i => i.id === id);
        return i ? i.name + ' (' + i.device + ')' : '⚠ ' + (id || '—');
    };
    const texts = {
        models: t('Enabled native filter and NAT rules. Compare both editors with the effective PF order.', 'Aktive native Filter- und NAT-Regeln. Beide Verwaltungswege mit der PF-Reihenfolge abgleichen.'),
        pf: t('PF disabled or inaccessible. Check filter status and pfctl.', 'PF inaktiv oder nicht lesbar. Filterstatus und pfctl prüfen.'),
        binding: t('Check WG assignment, Disable Routes, source interfaces and WAN.', 'WG-Zuweisung, Disable Routes, Quellinterfaces und WAN prüfen.'),
        alias: t('Create or enable this alias.', 'Diesen Alias anlegen oder aktivieren.'),
        dynamic: t('Dynamic or unresolved scope. Verify membership on every prefix change.', 'Dynamischer oder unklarer Bereich. Mitglieder bei jedem Präfixwechsel prüfen.'),
        empty: t('Empty or unreadable table. Resolve hosts and apply the alias.', 'Tabelle leer oder nicht lesbar. Hosts auflösen, Alias anwenden.'),
        default: t('Default network covers all hosts. Narrow the alias.', 'Default-Netz erfasst alle Geräte. Alias eingrenzen.'),
        scope: t('Check resolved client scope in this family. Include every protected address.', 'Aufgelöste Clientadressen dieser Familie prüfen und alle geschützten Geräte aufnehmen.'),
        local: t('Local prefix missing. Include real local destinations in this family.', 'Lokales Präfix fehlt. Tatsächlich lokale Ziele dieser Familie ergänzen.'),
        firewall: t('Includes a firewall address. Check admin access and VLAN boundaries.', 'Enthält Firewall-Adresse. Admin-Zugang und VLAN-Grenzen prüfen.'),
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
        probe: t('Router probe WAN guard. Verify unmodified source, rule priority and WG route.', 'WAN-Sperre der Routerprobe. Unveränderte Quelle, Priorität und WG-Pfad prüfen.'),
        manual: t('Review effective routes, local segmentation, DNS, IPv6, existing states and all uplinks manually.', 'Wirksame Routen, lokale Segmentierung, DNS, IPv6, States und alle Uplinks manuell prüfen.')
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
    element.replaceChildren(el('h3', p.name + ' · ' + nic(p.interface)),
        note(t('The saved draft does not route any clients. Configure and verify native rules before activation. These steps never change them.',
            'Der gespeicherte Entwurf routet keine Clients. Native Regeln vor Aktivierung einrichten und prüfen. Dieser Assistent ändert sie nie.')));
    step(t('1 · Protected clients and local destinations', '1 · Geschützte Geräte und lokale Ziele'),
        tools(link('Aliases', '/ui/firewall/alias'), link('DHCP', '/ui/dnsmasq/settings'), link('Kea', '/ui/kea/dhcp/v4')),
        copy('IPv4  ' + p.source_alias + '\nIPv6  ' + (p.alias6 || p.source_alias) + '\n' +
            p.source_interfaces.map(nic).join(', ') + '\n' + t('Local', 'Lokal') + '  ' + p.local_alias),
        para(t('Reserve addresses via DHCP. Use host aliases for A/B, exclude C and admin devices. Use a network alias only for a dedicated VLAN. Check changing prefixes and temporary IPv6 addresses. An IPv4 list cannot block IPv6. Keep IPv6 discovery and local services.',
            'DHCP-Adressen reservieren. Hosts A/B in Alias aufnehmen, C und Admin-Geräte ausschließen. Netzwerkalias nur für ein eigenes VLAN. Wechselnde Präfixe und temporäre IPv6-Adressen beachten. IPv4-Liste sperrt kein IPv6. IPv6-Nachbarschaft und lokale Dienste erhalten.')),
        para(t('Include only actual local VLAN, management, ULA and global IPv6 prefixes. Keep restrictions in place. Permit specific local services only. Never broadly allow private networks.',
            'Nur echte lokale VLAN-, Management-, ULA- und globale IPv6-Präfixe aufnehmen. Segmentierung erhalten. Nur einzelne benötigte Dienste erlauben, keine pauschalen privaten Netze.'))).open = true;
    step(t('2 · Tunnel and gateway', '2 · Tunnel und Gateway'),
        tools(link('WireGuard', '/ui/wireguard/general#instances'), link('Interfaces', '/ui/interfaces/assignment'), link('Gateways', '/ui/routing/configuration')),
        copy([server?.name, nic(p.interface), ...(server?.tunneladdress || []), gateway(4)?.name, gateway(6)?.name].filter(Boolean).join('\n')),
        para(t('Enable Disable Routes. Allowed IPs 0.0.0.0/0 and optionally ::/0 permit peer traffic while system defaults stay unchanged. Choose a dedicated gateway per family. Use Far Gateway only off subnet. Inspect monitor host routes and do not assume the provider gateway replies.',
            'Disable Routes einschalten. Allowed IPs 0.0.0.0/0 und optional ::/0 erlauben Peer-Verkehr bei unveränderten Systemrouten. Eigenes Gateway je Familie, Far Gateway nur außerhalb des Subnetzes. Monitor-Hostrouten prüfen. Ein Provider-Gateway muss nicht antworten.')));
    step(t('3 · DNS and local exceptions', '3 · DNS und lokale Ausnahmen'),
        link('Unbound', '/ui/unbound/general'),
        para(t('For A/B only, use a VPN resolver reachable over WG. For a private resolver, e.g. 10.64.0.1 if available, put TCP/UDP 53 Pass via WG with the tag and its own fallback Block before local exceptions. Block other direct DNS and DoT (853) as needed. DoH can look like HTTPS. Shared Unbound may resolve over WAN.',
            'Nur für A/B einen per WG erreichbaren VPN-Resolver nutzen. Bei privater Adresse, z. B. 10.64.0.1 falls verfügbar, TCP/UDP 53 Pass via WG mit Tag und eigener Ausfallsperre vor lokale Ausnahmen setzen. Sonstiges direktes DNS und DoT (853) bei Bedarf sperren. DoH kann wie HTTPS aussehen. Gemeinsames Unbound kann über WAN auflösen.')));
    const rows = [];
    for (const f of [4, 6]) {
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
        para(t('Check existing rules first. In hybrid/manual mode translate protected sources going out on WG to its interface address, including IPv6 where required. Check first match. Missing WAN NAT is no kill switch.',
            'Bestehende Regeln zuerst prüfen. In Hybrid/Manual geschützte Quellen ausgehend auf WG zur Interfaceadresse übersetzen, bei Bedarf auch IPv6. Ersten Treffer prüfen. Fehlendes WAN-NAT ist kein Kill Switch.')),
        copy((server?.tunneladdress || []).join('\n') + '\n' + p.uplinks.map(nic).join(', ')),
        para(t('Router probes use the tunnel IP itself. Ensure no source NAT on WAN for it (explicit no-NAT before other matches if needed). Require Floating Block Quick OUT from that IP to any on each uplink before broad passes. Only if Skip rules is already on, a preceding Pass Quick OUT from that IP to any via its WG gateway can prove the route. Otherwise require actual WG routes that cannot divert C. No proven path means no probes.',
            'Routerproben nutzen die Tunnel-IP selbst. Kein Source NAT dafür auf WAN (ggf. explizites No-NAT vor anderen Treffern). Auf jedem Uplink Floating Block Quick OUT von dieser IP nach any vor breiten Freigaben. Nur bei bereits aktivem Skip rules kann ein unmittelbar vorheriges Pass Quick OUT von dieser IP nach any via WG-Gateway den Pfad belegen. Andernfalls sind echte WG-Routen ohne Umleitung von C nötig. Ohne Pfadnachweis keine Probe.')));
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
    const formatDelta = delta => Object.entries(delta || {}).map(([id, n]) => id + ' +' + n).join(', ') || '—';
    async function readLog() {
        const data = await api('status/history/' + p.id);
        history.replaceChildren(table([t('Manual · browser time', 'Manuell · Browserzeit'), t('Scenario', 'Szenario'), 'IP',
            t('Device', 'Gerät'), t('Result', 'Befund'), t('Local / DNS', 'Lokal / DNS'), 'Δ PF', t('Check', 'Prüfung')],
            (data.records || []).slice().reverse().map(r => [new Date(1000 * r.time).toLocaleString(), nameOf(scenarioNames, r.scenario),
                r.family, r.device, nameOf(results, r.result), [r.local, r.dns].map(window.mvUI.explain).join(' / '),
                formatDelta(r.delta), !audit ? '—' : audit.fingerprint === r.fingerprint ? t('Current', 'Aktuell') : t('Expired', 'Veraltet')]), true));
    }
    async function inspect() {
        const result = await job('audit');
        if (!result || !result.findings) return;
        audit = result;
        start = Date.now();
        const states = {error: t('Error', 'Fehler'), unknown: t('Cannot verify', 'Nicht prüfbar'), plausible: t('Plausible', 'Plausibel')};
        output.replaceChildren(note(t('Resolved sources · ', 'Aufgelöste Quellen · ') + (audit.sources.join(', ') || '—')),
            para(t('Manual configuration review · ', 'Manuelle Konfigurationsprüfung · ') +
                (audit.verified ? t('Recorded for both families', 'Für beide Familien dokumentiert') :
                    t('Pending or blocked', 'Ausstehend oder gesperrt'))),
            table([t('Status', 'Status'), 'PF ID', t('Scope', 'Bereich'), t('What to check', 'Was prüfen'), t('Packets', 'Pakete')],
                audit.findings.map(r => [states[r.status], r.id || '—', r.detail || '—', texts[r.code] || r.code, audit.counters[r.id] ?? '—'])));
        clock.textContent = t('Observe until ', 'Beobachten bis ') + new Date(start + 600000).toLocaleTimeString();
        await readLog();
    }
    step(t('A · Inspect configuration', 'A · Konfiguration prüfen'),
        link('States', '/ui/diagnostics/firewall/states'),
        para(t('Inspect existing states by source and destination. If necessary end only affected flows. A static result never proves protection during an outage.',
            'Bestehende States nach Quelle und Ziel prüfen. Bei Bedarf ausschließlich betroffene Verbindungen beenden. Eine statische Prüfung belegt nie den Schutz beim Ausfall.')),
        button(t('Read rules and start 10-minute window', 'Regeln lesen und 10-Minuten-Fenster starten'), inspect, 'primary'), output).open = true;
    step(t('B · Fresh connections on A, B and C', 'B · Neue Verbindungen auf A, B und C'),
        note(t('Test targets see the outgoing IP. A broken policy may expose your WAN IP. Use harmless lab data only. Do not send access credentials.',
            'Testziele sehen die Ausgangs-IP. Ein Fehler kann die WAN-IP offenlegen. Nur harmlose Labordaten verwenden. Keine Zugangsdaten senden.'), 'warning'),
        para(t('Run separately on clients. A/B must show the expected Mullvad exit, C its original path. Check allowed local services. IPv6 must follow the profile. Cloudflare verifies TLS without DNS. Check the unique DNS lookup on the intended resolver, NXDOMAIN is expected.',
            'Einzeln auf Clients starten. A/B müssen den erwarteten Mullvad-Exit zeigen, C seinen bisherigen Weg. Erlaubte lokale Dienste testen. IPv6 entsprechend Profil prüfen. Cloudflare testet TLS ohne DNS. Einmalige DNS-Anfrage am gewünschten Resolver prüfen, NXDOMAIN ist zu erwarten.')),
        el('h4', 'Windows PowerShell'), copy(window.mvClientCommands(true)), el('h4', 'Linux / macOS'), copy(window.mvClientCommands(false)));
    const scenario = selector(t('Scenario', 'Szenario'), scenarioNames, 'normal', () => {
        device.disabled = scenario.value === 'review';
        result.value = 'untested';
    });
    const family = selector('IP', [[4, 'IPv4'], [6, 'IPv6']], 4, () => {});
    const device = selector(t('Device', 'Gerät'), ['A','B','C'].map(v => [v,v]), 'A', () => {});
    const result = selector(t('Result', 'Befund'), results, 'untested', () => {});
    const local = check(t('Local service checked', 'Lokalen Dienst geprüft'));
    const dns = check(t('DNS path checked', 'DNS-Pfad geprüft'));
    async function save() {
        if (!audit || Date.now() > start + 600000) return notify(t('Start a new window in A.', 'Neues Fenster in A starten.'), true);
        const manual = scenario.value === 'review';
        if (manual && result.value === 'passed' && !window.confirm(t('Manually verified all unresolved configuration findings for this family? This is not a client test.',
            'Alle offenen Konfigurationsbefunde dieser Familie manuell verifiziert? Dies ist kein Client-Test.'))) return;
        const report = await job('record', {record: {fingerprint:audit.fingerprint, counters:audit.counters, scenario:scenario.value,
            family:Number(family.value), device:manual ? 'admin' : device.value, result:result.value, dns:dns.box.checked, local:local.box.checked}});
        if (typeof report?.verified === 'boolean') {
            output.querySelector('p').textContent = t('Manual configuration review · ', 'Manuelle Konfigurationsprüfung · ') +
                (report.verified ? t('Recorded for both families', 'Für beide Familien dokumentiert') :
                    t('Pending or blocked', 'Ausstehend oder gesperrt'));
        }
        result.value = 'untested';
        local.box.checked = dns.box.checked = false;
        await readLog();
    }
    step(t('C · Observe a lab outage', 'C · Laborausfall beobachten'),
        tools(link('Live View', '/ui/diagnostics/firewall/log'), link('Packet Capture', '/ui/diagnostics/packet_capture')),
        note(t('Observation only. Never stop a shared tunnel. Use an isolated test tunnel, independent management, paused watchdog and rotation. First test normal traffic, then suppress only outer WG replies with the gateway still up. Next wait for gateway down and rule reload. Restore and repeat B after every transition.',
            'Nur Beobachtung. Nie einen gemeinsam genutzten Tunnel abschalten. Separaten Testtunnel, unabhängigen Admin-Zugang und pausierten Watchdog und Zeitplan nutzen. Erst Normalbetrieb, dann nur äußere WG-Antworten bei Gateway up unterdrücken. Anschließend Gateway down und Regelneuberechnung abwarten. Wiederherstellen und B nach jedem Schritt wiederholen.'), 'warning'),
        para(t('During both faults A/B must fail external IPv4 and IPv6, C and allowed local services must keep working. Inspect counters and logs. Capture only the test destination on LAN, WG and every uplink. Account for NAT, encrypted WG and resolver traffic. DNS errors, timeouts, an artificial client block or router ping are inconclusive.',
            'Bei beiden Störungen müssen neue externe IPv4- und IPv6-Verbindungen von A/B scheitern, C und lokale Dienste weiter funktionieren. Zähler und Logs prüfen. Nur Testziel auf LAN, WG und allen Uplinks mitschneiden. NAT, verschlüsseltes WG und Resolver-Verkehr beachten. DNS-Fehler, Timeout, künstliche Clientsperre oder Router-Ping genügen nicht.')));
    element.append(el('h4', t('Local manual evidence', 'Lokale manuelle Nachweise')),
        para(t('Record configuration review separately for both families before activation. Record each client and scenario separately. Counter differences are cumulative since A and may include other traffic. Changing rules, aliases or paths invalidates the observation.',
            'Vor Aktivierung Konfigurationsprüfung für beide Familien getrennt bestätigen. Geräte und Szenarien einzeln protokollieren. Zählerdifferenzen seit A sind kumulativ und können Fremdverkehr enthalten. Geänderte Regeln, Aliase oder Wege entwerten den Nachweis.')),
        clock, tools(field(t('Scenario', 'Szenario'), scenario), field('IP', family), field(t('Device', 'Gerät'), device), field(t('Result', 'Befund'), result)),
        tools(local.label, dns.label, button(t('Record observation', 'Befund speichern'), save), button(t('Load log', 'Protokoll laden'), readLog)), history);
};

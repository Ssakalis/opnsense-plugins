/* SPDX-License-Identifier: BSD-2-Clause
 * Local aids only. Neither file contents nor any derived key material enter a profile.
 */
window.mvMullvad = function (context) {
    'use strict';
    const {inventory, catalog, status, draft, now, change, redraw} = context;
    const {t, el, note, tools, button, table, notify} = window.mvUI;
    const panel = el('div', null, 'mv-columns');
    const opened = context.opened ?? performance.now();
    const stale = t('Fetch a current server catalogue first.', 'Zuerst einen aktuellen Serverkatalog abrufen.');
    const only = rows => rows.length === 1 ? rows[0] : null;

    function section(title) {
        const details = el('details');
        details.append(el('summary', title, 'h4'));
        panel.append(details);
        return details;
    }

    function choice(title) {
        const label = el('label');
        const control = el('input');
        control.type = 'checkbox';
        label.append(control, ' ', title);
        return {control, label};
    }

    function dnsAdvisor() {
        const dns = section(t('Optional · Mullvad DNS filters', 'Optional · Mullvad-DNS-Filter'));
        dns.append(el('p', t('Local calculator for VPN clients. Nothing is saved or configured.',
            'Lokaler Rechner für VPN-Clients. Keine Speicherung oder Änderung von DNS-Einstellungen.')));
        // Address masks follow Mullvad dns-blocklists/COMBINATIONS.md. See docs/Mullvad.md.
        const filters = [
            [1, t('Ads', 'Werbung')], [2, t('Trackers', 'Tracker')], [4, 'Malware'],
            [8, t('Adult content', 'Erwachseneninhalte')], [16, t('Gambling', 'Glücksspiel')],
            [32, t('Social media', 'Soziale Medien')]
        ];
        const choices = tools();
        const result = el('div');
        result.setAttribute('role', 'status');
        const inputs = filters.map(([bit, title]) => {
            const {control, label} = choice(title);
            choices.append(label);
            control.onchange = show;
            return {bit, control};
        });
        function show() {
            const mask = inputs.reduce((value, {bit, control}) => control.checked ? value | bit : value, 0);
            if (!mask) {
                result.replaceChildren(el('p', t('No filter selected. Keep the existing DNS settings.',
                    'Kein Filter gewählt. Bestehende DNS-Einstellungen beibehalten.')));
                return;
            }
            const ip = '100.64.0.' + mask;
            const target = el('input', null, 'form-control');
            target.type = 'text';
            target.readOnly = true;
            target.value = ip;
            target.setAttribute('aria-label', t('VPN DNS address', 'VPN-DNS-Adresse'));
            const copy = button(t('Copy address', 'Adresse kopieren'), async () => {
                target.select();
                try {
                    await navigator.clipboard.writeText(ip);
                    notify(t('DNS address copied.', 'DNS-Adresse kopiert.'));
                } catch {
                    notify(t('Copy the selected address with Ctrl+C or ⌘C.', 'Markierte Adresse mit Strg+C oder ⌘C kopieren.'));
                }
            });
            result.replaceChildren(tools(target, copy), note(t(
                'Verify this address inside your VPN first. Check for overlap with local or carrier networks (100.64.0.0/10). Only set it for protected clients. Put tagged TCP/UDP 53 via the WG gateway and a matching fallback block before local exceptions. Block tagged traffic on every WAN. Test IPv6, other DNS servers and encrypted DNS separately.',
                'Diese Adresse zuerst im VPN prüfen. Überschneidungen mit lokalen Netzen oder Providern (100.64.0.0/10) ausschließen. Nur für geschützte Geräte einrichten. Vor lokalen Ausnahmen TCP/UDP 53 mit Tag über das WG-Gateway zulassen und direkt darunter eine passende Ausfallsperre setzen. Tag an jedem WAN sperren. IPv6, andere DNS-Server und verschlüsseltes DNS separat testen.'
            ), 'warning'));
            const saved = status?.draft;
            const gateway = saved && inventory.gateways.find(g => g.uuid === saved.gateway4 &&
                g.enabled && g.interface === saved.interface && g.family === 4);
            if (!gateway) return;
            const tag = 'MV_NO_WAN_' + status.id.replaceAll('-', '').slice(0, 12).toUpperCase();
            result.append(el('strong', t('Saved draft · rules before local exceptions',
                'Gespeicherter Entwurf · Regeln vor lokalen Ausnahmen')), table(
                [t('Interface','Interface'), t('Rule','Regel'),t('Source','Quelle'),t('Target','Ziel'),'Gateway','Tag'],
                saved.source_interfaces.flatMap(source => [
                    [source, 'Pass Quick IN', saved.source_alias, ip + ' · TCP/UDP 53', gateway.name, 'Set ' + tag],
                    [source, 'Block Quick IN', saved.source_alias, ip + ' · TCP/UDP 53', '—', '—']
                ])));
        }
        show();
        dns.append(choices, result);
    }

    // Only decode public Peer values. PrivateKey, PresharedKey, interface addresses,
    // comments and arbitrary command text are never turned into field values.
    function publicFields(bytes) {
        const decoder = new TextDecoder('utf-8', {fatal:true});
        const space = ch => ch === 32 || ch === 9 || ch === 13;
        const fields = new Map();
        let group = '';
        for (let start = 0; start < bytes.length;) {
            const newline = bytes.indexOf(10, start);
            const end = newline < 0 ? bytes.length : newline;
            let line = bytes.subarray(start, end);
            start = end + 1;
            const comment = line.indexOf(35);
            if (comment >= 0) line = line.subarray(0, comment);
            while (line.length && space(line[0])) line = line.subarray(1);
            while (line.length && space(line[line.length - 1])) line = line.subarray(0, -1);
            if (!line.length) continue;
            if (line[0] === 91) {
                const section = decoder.decode(line).toLowerCase();
                if (section === '[interface]' && !group) group = 'interface';
                else if (section === '[peer]' && group !== 'peer') group = 'peer';
                else return null;
                continue;
            }
            const separator = line.indexOf(61);
            if (!group || separator < 1 || separator > 64) return null;
            if (group !== 'peer') continue;
            const key = decoder.decode(line.subarray(0, separator)).trim().toLowerCase();
            if (key !== 'publickey' && key !== 'endpoint') continue;
            if (fields.has(key) || line.length > 256) return null;
            fields.set(key, decoder.decode(line.subarray(separator + 1)).trim());
        }
        const key = fields.get('publickey');
        if (!/^[A-Za-z0-9+/]{43}=$/.test(key) || btoa(atob(key)) !== key) return null;
        const endpoint = fields.get('endpoint') || '';
        // Accept bracketed literals and the unbracketed IPv6 format of wg-tools.
        const split = endpoint.lastIndexOf(':');
        const port = endpoint.slice(split + 1);
        let ip = endpoint.slice(0, split);
        if (split < 1 || !/^[1-9][0-9]{0,4}$/.test(port) || Number(port) > 65535) return null;
        const outer = ip.includes(':') ? 6 : 4;
        if (outer === 6) {
            if (ip.startsWith('[') && ip.endsWith(']')) ip = ip.slice(1, -1);
            if (!/^[a-f0-9:]{2,39}$/i.test(ip)) return null;
            // URL parsing normalizes a numeric literal without performing a lookup.
            ip = new URL('https://[' + ip + ']/').hostname.slice(1, -1);
        } else if (!/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(ip) ||
                   ip.split('.').some(v => Number(v) > 255 || String(Number(v)) !== v)) return null;
        return {outer, value: new TextEncoder().encode([ip,port,key].join('|'))};
    }

    async function identity(file) {
        if (!file.size || file.size > 65536) return null;
        let bytes, fields;
        try {
            bytes = new Uint8Array(await file.arrayBuffer());
            if (bytes.length !== file.size || bytes.includes(0)) return null;
            fields = publicFields(bytes);
            if (!fields) return null;
            const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', fields.value));
            return {outer: fields.outer, digest: Array.from(hash, b => b.toString(16).padStart(2, '0')).join('')};
        } finally {
            bytes?.fill(0);
            fields?.value.fill(0);
        }
    }

    function match({digest, outer}) {
        const peer = only(inventory.clients.filter(c => c.mullvad?.digest === digest));
        if (!peer?.enabled) return null;
        const server = only(inventory.servers.filter(s => s.peers.includes(peer.uuid)));
        if (!server?.enabled || server.carp || !server.disableroutes || !server.current || !server.present ||
            server.interface !== 'wg' + server.instance ||
            !only(inventory.servers.filter(s => s.instance === server.instance))) return null;
        for (const id of server.peers) {
            const member = only(inventory.clients.filter(c => c.uuid === id));
            if (!member || (member.enabled && id !== peer.uuid)) return null;
        }
        const device = only(inventory.interfaces.filter(i => i.device === server.interface));
        if (!device?.enabled) return null;
        const live = name => only(catalog.relays.filter(r => r.hostname === name && r.active && !r.errors?.length));
        const entry = live(peer.mullvad.entry);
        const exit = live(peer.mullvad.exit);
        if (!entry || !exit) return null;
        return {server, peer, device, entry, exit, outer, multihop: entry.hostname !== exit.hostname};
    }

    function fresh() {
        const age = now + (performance.now() - opened) / 1000 - catalog.fetched;
        return catalog.relays?.length && age >= 0 && age <= 72 * 3600;
    }

    function suggestTunnels(box) {
        if (!box || !inventory.supported || !inventory.enabled || inventory.ha) return;
        if (!fresh()) {
            if (!context.refresh) return;
            box.append(tools(button(t('Fetch catalogue and detect tunnels', 'Katalog laden und Tunnel erkennen'),
                context.refresh), el('span', t('Downloads the public server list from Mullvad.',
                'Lädt die öffentliche Serverliste von Mullvad.'))));
            return;
        }
        const bindings = context.profiles.flatMap(p => [p.draft, p.active]).filter(Boolean);
        for (const {mullvad} of inventory.clients) {
            if (!mullvad?.digest || ![4,6].includes(mullvad.outer)) continue;
            const proposal = match(mullvad);
            if (!proposal) continue;
            const {server, peer, device, outer, multihop, entry, exit} = proposal;
            if (bindings.some(p => p.server === server.uuid || p.peer === peer.uuid)) continue;
            const gateway = only(inventory.gateways.filter(g =>
                g.interface === device.id && g.family === 4 && g.enabled && g.default === false));
            const path = multihop ? entry.hostname + ' → ' + exit.hostname : entry.hostname;
            const use = button(t('Use ', 'Übernehmen · ') + server.name + ' · ' + server.interface, () => {
                if (!box.isConnected) return;
                if (!fresh()) throw new Error(stale);
                const values = {
                    name:server.name.replace(/_/g,' ').trim().slice(0,64) || 'Mullvad ' + server.interface,
                    server:server.uuid, peer:peer.uuid, instance:server.instance, interface:device.id,
                    gateway4:gateway?.uuid || '', outer, multihop, entry_mode:'include', entry_countries:[entry.country_code]
                };
                if (multihop) Object.assign(values, {exit_mode:'include', exit_countries:[exit.country_code],
                    different_countries:entry.country_code !== exit.country_code});
                for (const [key,value] of Object.entries(values)) change(key, value);
                redraw();
                notify(t('Tunnel and countries filled in locally. Check the gateway, uplinks and client aliases before saving.',
                    'Tunnel und Länder sind vorausgefüllt. Vor dem Speichern Gateway, Uplinks und Client-Aliase prüfen.'));
            }, 'primary');
            box.append(tools(use, el('span', [path,'IPv' + outer, gateway?.name ||
                t('Select IPv4 gateway', 'IPv4-Gateway wählen')].join(' · '))));
        }
        if (box.childElementCount) box.prepend(el('p',t('Use a detected tunnel and limit the draft to its current countries.',
            'Erkannten Tunnel übernehmen und den Entwurf auf seine aktuellen Länder begrenzen.')));
    }

    function importAssistant() {
        const parent = section(t('Optional · Import WireGuard settings', 'Optional · WireGuard-Einstellungen importieren'));
        parent.append(el('p', t(
            'Match a local .conf file to an existing native Mullvad peer. Prefer a redacted file containing only [Peer], PublicKey and Endpoint. The file stays in this browser. No keys, DNS, addresses or routes are imported.',
            'Lokale .conf-Datei mit einem bestehenden nativen Mullvad-Peer abgleichen. Am besten eine bereinigte Datei mit [Peer], PublicKey und Endpoint verwenden. Die Datei bleibt im Browser. Schlüssel, DNS, Adressen und Routen werden nicht übernommen.'
        )));
        let disabled = '';
        if (status?.active) disabled = t('Start a new profile or release the active binding first.',
            'Ein neues Profil anlegen oder die aktive Zuordnung zuerst freigeben.');
        else if (!inventory.supported || !inventory.enabled || inventory.ha) disabled = t(
            'Requires a supported standalone firewall with WireGuard enabled.',
            'Erfordert eine unterstützte Einzel-Firewall mit aktivem WireGuard.');
        else if (!fresh()) disabled = stale;
        else if (!window.crypto?.subtle) disabled = t('Open the GUI over HTTPS to import settings.',
            'Zum Import die Oberfläche über HTTPS öffnen.');
        if (disabled) {
            parent.append(note(disabled));
            return;
        }
        const picker = el('input');
        picker.type = 'file';
        picker.accept = '.conf';
        picker.setAttribute('aria-label', t('Local WireGuard configuration', 'Lokale WireGuard-Konfiguration'));
        const result = el('div');
        result.setAttribute('role', 'status');
        parent.append(tools(picker), result);
        let selection = 0;
        picker.onchange = async () => {
            const serial = ++selection;
            const file = picker.files[0];
            picker.value = '';
            result.replaceChildren();
            if (!file) return;
            let parsed;
            try {
                parsed = await identity(file);
            } catch {
                // Parsing and platform errors may contain file data. Do not display or log them.
                parsed = null;
            }
            if (serial !== selection || !parent.isConnected) return;
            if (!parsed) {
                result.append(note(t('Use one peer with one public key, a numeric endpoint and a port. Maximum 64 KiB.',
                    'Genau einen Peer mit einem öffentlichen Schlüssel, numerischer Adresse und Port verwenden. Höchstens 64 KiB.'), 'warning'));
                return;
            }
            const proposal = match(parsed);
            if (!proposal || !fresh()) {
                result.append(note(t(
                    'No unique active match. Check the catalogue, endpoint, port, public key, exclusive peer, Disable Routes and interface assignment. Reload the page after native changes.',
                    'Kein eindeutiger aktiver Treffer. Katalog, Endpoint, Port, öffentlichen Schlüssel, exklusiven Peer, Disable Routes und Interface-Zuweisung prüfen. Nach nativen Änderungen neu laden.'
                ), 'warning'));
                return;
            }
            const {server, peer, device, outer, multihop, entry, exit} = proposal;
            const mode = multihop ? 'Multihop' : 'Single-Hop';
            const path = multihop ? entry.hostname + ' → ' + exit.hostname : entry.hostname;
            const restrict = choice(t('Replace country allowlists with these countries only',
                'Länderlisten durch Positivlisten nur dieser Länder ersetzen') +
                ' · ' + (multihop ? entry.country_code + ' → ' + exit.country_code : entry.country_code));
            const permitted = (role, relay) => !draft.excluded_countries.includes(relay.country_code) &&
                draft[role + '_countries'].includes(relay.country_code) === (draft[role + '_mode'] === 'include');
            const allowed = () => permitted('entry', entry) && (!multihop || (permitted('exit', exit) &&
                (!draft.different_countries || entry.country_code !== exit.country_code)));
            const ruleConflict = t('Review the country rules under Servers and countries first.',
                'Zuerst die Länderregeln unter Server und Länder prüfen.');
            restrict.control.disabled = !allowed();
            result.append(table([t('Draft field','Entwurfsfeld'),t('Suggested value','Vorschlag')], [
                [t('Instance','Instanz'),server.name + ' · ' + server.interface + ' · ' + server.uuid],
                ['Peer',peer.name + ' · ' + peer.uuid], ['Interface', device.name + ' · ' + device.id],
                [t('Transport','Transport'), mode + ' · IPv' + outer], ['Server', path]
            ]), tools(restrict.label), el('p',t(
                'Existing exclusions and other filters remain in force. A narrow selection can prevent rotation. Review gateway assignments and preview after saving.',
                'Vorhandene Ausschlüsse und weitere Filter bleiben wirksam. Enge Auswahlen können Wechsel verhindern. Gateway-Zuordnung prüfen und nach dem Speichern die Vorschau aufrufen.'
            )));
            if (restrict.control.disabled) result.append(note(ruleConflict, 'warning'));
            const use = button(t('Use in draft', 'In Entwurf übernehmen'), async () => {
                if (serial !== selection || !parent.isConnected) return;
                if (!fresh()) throw new Error(stale);
                const values = {server:server.uuid, peer:peer.uuid, instance:server.instance,
                    interface:device.id, outer, multihop};
                const different = draft.server !== server.uuid || draft.interface !== device.id;
                if (different) Object.assign(values, {gateway4:'', gateway6:''});
                if (restrict.control.checked) {
                    if (!allowed()) throw new Error(ruleConflict);
                    Object.assign(values, {entry_mode:'include', entry_countries:[entry.country_code]});
                    if (multihop) Object.assign(values, {exit_mode:'include', exit_countries:[exit.country_code]});
                }
                const message = [t('Replace the binding and mode in this draft?', 'Zuordnung und Modus im Entwurf ersetzen?'),
                    server.name + ' · ' + server.interface + ' · ' + path + ' · IPv' + outer];
                if (different) message.push(t('Select gateways again.', 'Gateways erneut auswählen.'));
                if (restrict.control.checked) message.push(restrict.label.textContent);
                if (!await context.confirm(message.join('\n'))) return;
                if (serial !== selection || !use.isConnected || !fresh()) return;
                for (const [key, value] of Object.entries(values)) change(key, value);
                redraw();
                notify(t('Draft updated locally. Check all fields before saving.',
                    'Entwurf lokal angepasst. Vor dem Speichern alle Felder prüfen.'));
            }, 'primary');
            result.append(tools(use, button(t('Discard match','Treffer verwerfen'), () => result.replaceChildren())));
        };
    }

    suggestTunnels(context.suggestions);
    importAssistant();
    dnsAdvisor();
    return panel;
};

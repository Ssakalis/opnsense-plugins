// SPDX-License-Identifier: BSD-2-Clause
// Only the native WireGuard endpoints receive keys. Native saves never apply services.
const mvNative = (() => {
    'use strict';
    const literal = value => /^(?:\d{1,3}\.){3}\d{1,3}$/.test(value) &&
        value.split('.').every(s => Number(s) <= 255 && String(Number(s)) === s);
    const ipv4 = value => literal(value) && !/^(?:0|127)\./.test(value) && parseInt(value,10) < 224;
    const asNumber = ip => ip.split('.').reduce((n, octet) => n * 256 + Number(octet), 0);
    function freeHop(inv, hop, server) {
        if (!ipv4(hop)) return false;
        const [a,b] = hop.split('.').map(Number);
        if (!(a===10 || a===172 && b>=16 && b<=31 || a===192 && b===168 || a===100 && b>=64 && b<=127)) return false;
        const networks = [...inv.servers.flatMap(s=>s.tunneladdress), ...(inv.interfaces || []).flatMap(i=>i.addresses || [])];
        return !networks.some(cidr => {
            const [ip,bits] = cidr.split('/');
            if (ip.includes(':')) return false;
            const size = 2 ** (32 - Number(bits));
            return !literal(ip) || !(size >= 1 && size <= 2 ** 32) ||
                Math.floor(asNumber(ip) / size) === Math.floor(asNumber(hop) / size);
        }) && !inv.servers.some(s=>s !== server && s.gateway === hop) &&
            !(inv.gateways || []).some(g=>g.gateway === hop || g.monitor === hop);
    }

    // CE installs the CSRF header in jQuery's beforeSend. Reject redirects before forwarding data.
    async function post(path, body) {
        if (location.protocol !== 'https:') return null;
        const headers = {'Content-Type':'application/json; charset=utf-8'};
        $.ajaxSettings.beforeSend({setRequestHeader:(key,value) => {headers[key] = value;}});
        if (!headers['X-CSRFToken']) return null;
        const response = await fetch(location.origin + '/api/' + path, {
            method:'POST', headers, mode:'same-origin', redirect:'error', credentials:'same-origin',
            cache:'no-store', signal:AbortSignal.timeout(45000), body:JSON.stringify(body)
        });
        return response.ok ? response.json() : null;
    }
    async function add(type, data) {
        const paths = {client:'wireguard/client/add_client/',server:'wireguard/server/add_server/',
            gateway_item:'routing/settings/add_gateway/'};
        const result = await post(paths[type],{[type]:data});
        if (result?.result !== 'saved' || typeof result.uuid !== 'string' ||
            !/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(result.uuid)) return null;
        return result.uuid;
    }
    return {ipv4,freeHop,add,gateways:()=>post('routing/settings/search_gateway/',{current:1,rowCount:-1})};
})();

window.mvTunnelSetup = function (context) {
    'use strict';
    const {inventory, exclusive, reload, select} = context;
    const {el,t,note,tools,button,notify} = window.mvUI;
    const panel = el('details');
    panel.id = 'mv_tunnel_setup';
    panel.append(el('summary',t('Create a new WireGuard tunnel','Neuen WireGuard-Tunnel anlegen'),'h4'));
    if (location.protocol !== 'https:' || !inventory.supported || inventory.ha) {
        panel.append(note(t('Use HTTPS on a supported standalone firewall.',
            'HTTPS auf einer unterstützten Einzel-Firewall verwenden.')));
        return panel;
    }

    const fields = el('div',null,'mv-columns');
    function input(title, type = 'text', placeholder = '') {
        const label = el('label',title,'mv-control');
        const field = el('input',null,'form-control');
        field.type = type;
        field.placeholder = placeholder;
        field.autocomplete = type === 'password' ? 'new-password' : 'off';
        field.spellcheck = false;
        label.append(field);
        fields.append(label);
        return field;
    }
    const name = input(t('Instance name','Instanzname'),'text','Mullvad_1');
    const file = input(t('Mullvad file (.conf, optional)','Mullvad-Datei (.conf, optional)'),'file');
    file.accept = '.conf';
    const addresses = input(t('Tunnel addresses','Tunneladressen'),'text','10.1.2.3/32, fc00::1/128');
    const hop = input(t('WireGuard IPv4 gateway','WireGuard-IPv4-Gateway'));
    const endpoint = input(t('Endpoint (IPv4:port)','Endpoint (IPv4:Port)'),'text','198.51.100.1:51820');
    const keepalive = input(t('Keepalive (seconds, optional)','Keepalive (Sekunden, optional)'),'text','1–65535');
    keepalive.inputMode = 'numeric';
    const privateKey = input(t('Private key','Privater Schlüssel'),'password');
    const publicKey = input(t('Peer public key','Öffentlicher Schlüssel des Peers'),'password');
    let selection = 0, loading = false;
    // Keep input values, especially keys, confined to this particular panel.
    // The parent only needs to know whether discarding would lose edits.
    panel.unsaved = () => loading || [...fields.querySelectorAll('input')].some(input => input.value !== '');
    function clear() {
        selection++;
        loading = false;
        privateKey.value = publicKey.value = file.value = '';
    }
    panel.discard = () => {
        clear();
        for (const input of fields.querySelectorAll('input')) input.value = '';
        panel.open = false;
    };
    fields.addEventListener('input', () => context.changed?.());
    panel.ontoggle = () => {
        if (!panel.open) {
            clear();
            if (panel.isConnected) context.changed?.();
        }
    };
    for (const field of [hop,endpoint,keepalive,privateKey,publicKey]) {
        field.oninput = () => {selection++; loading = false;};
    }
    const validInterval = value => !value || (/^[1-9]\d{0,4}$/.test(value) && Number(value) <= 65535);
    const validKey = key => /^[A-Za-z0-9+/]{43}=$/.test(key) && btoa(atob(key)) === key && !/^A{43}=$/.test(key);
    // CE's peer generator and diagnostics use server.pubkey. Apply never fills it.
    async function instancePublicKey(secret) {
        // RFC 8410: PKCS#8 wrapper for a raw 32-byte X25519 private key.
        const encoded = new Uint8Array(48);
        encoded.set([0x30,0x2e,0x02,0x01,0,0x30,0x05,0x06,0x03,0x2b,0x65,0x6e,0x04,0x22,0x04,0x20]);
        const raw = atob(secret);
        for (let i=0; i<32; i++) encoded[i+16] = raw.charCodeAt(i);
        let key;
        try {
            key = await crypto.subtle.importKey('pkcs8',encoded,'X25519',false,['deriveBits']);
        } finally {
            encoded.fill(0);
        }
        // RFC 7748 §6.1: X25519 with base point 9 yields the public key.
        const base = new Uint8Array(32);
        base[0] = 9;
        const point = await crypto.subtle.importKey('raw',base,'X25519',false,[]);
        const bytes = await crypto.subtle.deriveBits({name:'X25519',public:point},key,256);
        return btoa(String.fromCharCode(...new Uint8Array(bytes)));
    }
    const {ipv4,freeHop,add} = mvNative;
    const address = cidr => {
        const ip = cidr.split('/')[0];
        if (!ip.includes(':')) return ip;
        try {
            return new URL('https://[' + ip + ']/').hostname.slice(1,-1);
        } catch {return '';}
    };
    const split = value => value.split(',').map(s => s.trim());
    addresses.oninput = () => {
        selection++;
        loading = false;
        const ip = address(split(addresses.value)[0]);
        const parts = ip.split('.').map(Number);
        for (let i=3; i>=0 && --parts[i]<0; i--) parts[i]=255;
        const previous = parts.join('.');
        hop.value = ipv4(ip) && freeHop(inventory,previous) ? previous : '';
    };
    function parse(tunnel, target, priv, pub) {
        const [ip,port,...extra] = target.split(':');
        if (!ipv4(ip) || !/^[1-9]\d{0,4}$/.test(port) || Number(port)>65535 || extra.length ||
            !validKey(priv) || !validKey(pub) || priv === pub) return null;
        const hosts = split(tunnel);
        if (!hosts[0].endsWith('/32') || !ipv4(hosts[0].slice(0,-3)) || hosts.length>2) return null;
        if (hosts.length === 2) {
            if (!/^[\da-f:]{2,39}\/128$/i.test(hosts[1])) return null;
            const v6 = address(hosts[1]);
            if (!v6 || /^ff|^::(?:1)?$/.test(v6)) return null;
            hosts[1] = v6 + '/128';
        }
        return {ip,port,hosts,allowed:hosts.length === 2 ? '0.0.0.0/0,::/0' : '0.0.0.0/0'};
    }

    // Accept only one simple Mullvad configuration. Never broaden a file's AllowedIPs.
    function decode(text) {
        const values = new Map();
        let group = '';
        for (const raw of text.split('\n')) {
            const line = raw.split('#',1)[0].trim();
            if (!line) continue;
            if (!group && line === '[Interface]') group = 'interface';
            else if (group === 'interface' && line === '[Peer]') group = 'peer';
            else {
                const match = /^([a-z]+)\s*=\s*(.+)$/i.exec(line);
                if (!match || !group) return null;
                const key = match[1].toLowerCase();
                const allowed = group === 'interface' ? ['privatekey','address','dns'] :
                    ['publickey','endpoint','allowedips','persistentkeepalive'];
                if (!allowed.includes(key) || values.has(key)) return null;
                values.set(key,match[2]);
            }
        }
        const args = ['address','endpoint','privatekey','publickey'].map(k => values.get(k) || '');
        const parsed = parse(...args);
        const interval = values.get('persistentkeepalive') || '';
        return parsed && validInterval(interval) && parsed.allowed === split(values.get('allowedips') || '').join(',') ?
            [...args,interval] : null;
    }
    file.onchange = async () => {
        const local = file.files[0];
        clear();
        endpoint.value = addresses.value = hop.value = keepalive.value = '';
        const serial = selection;
        loading = true;
        context.changed?.();
        let values;
        try {
            if (local?.size && local.size <= 65536) values = decode(await local.text());
        } catch { /* Do not forward file or parsing errors. */ }
        if (serial !== selection || !panel.isConnected || !panel.open) return;
        loading = false;
        context.changed?.();
        if (!values) {
            notify(t('Use a simple Mullvad .conf with one peer and default AllowedIPs, or enter the fields manually.',
                'Einfache Mullvad-.conf mit einem Peer und Standardrouten verwenden oder Felder von Hand ausfüllen.'),true);
            return;
        }
        [addresses.value,endpoint.value,privateKey.value,publicKey.value,keepalive.value] = values;
        addresses.oninput();
        context.changed?.();
        notify('');
    };

    const create = button(t('Create disabled','Deaktiviert anlegen'), async () => {
        if (loading || !panel.open || !panel.isConnected) return;
        const label = name.value.trim();
        const peerName = label + '_peer';
        const data = parse(addresses.value, endpoint.value, privateKey.value, publicKey.value);
        if (!/^[A-Za-z0-9._-]{1,59}$/.test(label) ||
            [...inventory.servers,...inventory.clients].some(s => [label,peerName].some(v=>s.name.toLowerCase()===v.toLowerCase()))) {
            notify(t('Choose an unused name (1–59 letters, digits, dot, dash or underscore).',
                'Freien Namen wählen (1–59 Buchstaben, Ziffern, Punkt, Bindestrich oder Unterstrich).'), true);
            return;
        }
        const used = new Set(inventory.servers.flatMap(s=>s.tunneladdress).map(address));
        if (!data || data.hosts.some(a=>used.has(address(a)))) {
            notify(t('Check both keys, the IPv4 endpoint and unused tunnel addresses (/32 and optional /128).',
                'Beide Schlüssel, IPv4-Endpoint und freie Tunneladressen prüfen (/32 und optional /128).'), true);
            return;
        }
        const interval = keepalive.value.trim();
        if (!validInterval(interval)) {
            notify(t('Enter a keepalive interval of 1–65535 seconds or leave it blank.',
                'Für Keepalive 1–65535 Sekunden eingeben oder das Feld leer lassen.'),true);
            return;
        }
        const gateway = hop.value.trim();
        if (gateway && (!freeHop(inventory,gateway) || gateway === address(data.hosts[0]) || gateway === data.ip)) {
            notify(t('Choose a free private or CGNAT IPv4 address distinct from the tunnel and public endpoint.',
                'Freie private oder CGNAT-IPv4-Adresse wählen, die sich von Tunnel und öffentlichem Endpoint unterscheidet.'),true);
            return;
        }
        const question = [context.hasDraft?.() && t('Creating the new tunnel discards the edited profile draft.',
            'Beim Anlegen des Tunnels wird der bearbeitete Profilentwurf verworfen.'),
            t('Save a disabled instance and peer in WireGuard?', 'Deaktivierte Instanz und Peer in WireGuard speichern?'),
            label + ' · ' + peerName + ' · ' + endpoint.value, data.hosts.join(', ') + ' · AllowedIPs ' + data.allowed,
            'WireGuard · Gateway ' + (gateway || '—') + ' · Keepalive ' + (interval ? interval + ' s' : t('off','aus')),
            t('The private key goes to the native WireGuard API on this firewall and will be included in configuration backups. No service changes.',
                'Der private Schlüssel geht an die native WireGuard-API dieser Firewall und ist in Konfigurationssicherungen enthalten. Keine Dienständerung.')].filter(Boolean).join('\n');
        const secret = privateKey.value, pub = publicKey.value;
        const serial = selection;
        if (!await context.confirm(question)) {
            if (serial === selection) clear();
            return;
        }
        if (serial !== selection) return;
        if (!panel.isConnected || !panel.open || secret !== privateKey.value || pub !== publicKey.value) return;
        return exclusive(async valid => {
            clear();
            let local;
            try {
                local = await instancePublicKey(secret);
            } catch { /* Never display key material or WebCrypto errors. */ }
            if (!validKey(local)) {
                notify(t('Cannot derive the instance public key. Use a browser with X25519 support over HTTPS. Nothing saved.',
                    'Instanzschlüssel konnte nicht berechnet werden. Browser mit X25519-Unterstützung über HTTPS verwenden. Nichts gespeichert.'),true);
                return;
            }
            if (local === pub) {
                notify(t('The peer public key matches this instance. Enter the Mullvad relay public key.',
                    'Der Peer-Schlüssel gehört zu dieser Instanz. Öffentlichen Schlüssel des Mullvad-Servers eingeben.'),true);
                return;
            }
            let peer, server, updated;
            try {
                if (!valid() || !panel.isConnected) return;
                peer = await add('client',{enabled:'0',name:peerName,pubkey:pub,tunneladdress:data.allowed,
                    serveraddress:data.ip,serverport:data.port,...(interval ? {keepalive:interval} : {})});
                if (peer && valid() && panel.isConnected && !inventory.clients.some(c => c.uuid === peer)) {
                    server = await add('server',{enabled:'0',name:label,privkey:secret,pubkey:local,disableroutes:'1',
                        tunneladdress:data.hosts.join(','),peers:peer,...(gateway ? {gateway} : {})});
                }
            } catch { /* A timeout can follow a successful write. Never retry or delete automatically. */ }
            if (!panel.isConnected) return;
            try {
                if (valid()) updated = await reload();
            } catch { /* Treat a failed read-back as unverified. */ }
            const instance = updated?.servers.find(s=>s.uuid===server);
            const client = updated?.clients.find(c=>c.uuid===peer);
            if (server && !inventory.servers.some(s=>s.uuid===server) && instance?.enabled === false &&
                instance.name === label && instance.disableroutes && instance.gateway === gateway &&
                instance.tunneladdress.join(',') === data.hosts.join(',') &&
                instance.peers.length===1 && instance.peers[0]===peer &&
                client?.enabled === false && client.name === peerName && client.default4 && client.keepalive === interval) {
                select(instance,client);
                notify(t('Disabled tunnel created. Review, enable and apply both WireGuard entries. Assign and enable the interface. Under VPN → WireGuard click Apply again, then reload the Rotator to create the gateway.',
                    'Tunnel deaktiviert angelegt. Beide WireGuard-Einträge prüfen, aktivieren und anwenden. Interface zuweisen und aktivieren. Unter VPN → WireGuard erneut „Anwenden“ wählen, dann den Rotator neu laden und das Gateway anlegen.'));
            } else {
                notify((peer ? t('Peer saved. ', 'Peer gespeichert. ') : '') +
                    t('Creation not confirmed. Check WireGuard entries and permissions before retrying.',
                        'Anlage nicht bestätigt. Vor erneutem Versuch Einträge und Rechte in WireGuard prüfen.'),true);
            }
        });
    },'primary');
    panel.append(el('p',t('Load a Mullvad .conf or enter the details below. Use your device’s private key and the Mullvad server’s public key.',
        'Mullvad-Datei (.conf) laden oder die Daten unten eingeben. Verwende den privaten Schlüssel deines Geräts und den öffentlichen Schlüssel des Mullvad-Servers.')),
        el('p',t('The tunnel and peer start disabled. Addresses set the default AllowedIPs. DNS stays unchanged. Disable Routes is on.',
            'Tunnel und Peer starten deaktiviert. Die Adressen bestimmen die Standardrouten in AllowedIPs. DNS bleibt unverändert. „Disable Routes“ ist aktiv.')),
        el('p',t('Check the proposed gateway (tunnel IP minus one). Clear it to skip. Create the system gateway here after enabling and assigning the interface.',
            'Gateway-Vorschlag prüfen (Tunnel-IP minus eins). Zum Überspringen leeren. Nach Aktivierung und Interface-Zuweisung hier das System-Gateway anlegen.')),
        el('p',t('Closing this form or cancelling creation clears both keys.',
            'Beim Schließen des Formulars oder Abbrechen der Anlage werden beide Schlüsselfelder geleert.')),
        fields, tools(create));
    return panel;
};

// Use the address WireGuard already binds to this device. Never patch an existing instance.
window.mvGatewaySetup = function (panel,context) {
    'use strict';
    const {inventory,draft,exclusive,read,select} = context;
    const {el,t,note,tools,button,notify} = window.mvUI;
    const {ipv4,freeHop,add,gateways} = mvNative;
    const only = rows => rows.length === 1 ? rows[0] : null;
    const onInterface = g => g.interface === draft.interface && g.family === 4;
    panel.replaceChildren();
    if (!draft.server || !draft.interface || draft.gateway4 || inventory.gateways.some(onInterface)) return;
    const server = inventory.servers.find(s=>s.uuid===draft.server);
    if (!server?.gateway) {
        panel.append(el('span',t('Set the IPv4 gateway on the WireGuard instance first, then apply and reload.',
            'Zuerst das IPv4-Gateway der WireGuard-Instanz eintragen, anwenden und neu laden.')));
        return;
    }
    if (server.enabled && server.current === false) {
        panel.append(note(t('After assigning the interface, go to VPN → WireGuard and click Apply again. Then reload the Rotator.',
            'Nach der Interface-Zuweisung unter VPN → WireGuard erneut „Anwenden“ wählen. Danach den Rotator neu laden.'),'warning'));
        return;
    }
    const name = 'MVR_' + server.interface.toUpperCase();
    const gateway = server.gateway;
    const collides = g => g.name.toUpperCase() === name || g.gateway === gateway || g.monitor === gateway;
    const conflict = t('Check the assigned WireGuard interface, peer, IPv4 gateway, address conflicts and gateway switching.',
        'Zugewiesenes WireGuard-Interface, Peer, IPv4-Gateway, Adresskonflikte und Gateway-Umschaltung prüfen.');
    function eligible(inv) {
        const s = only(inv.servers.filter(row=>row.uuid===draft.server));
        if (location.protocol !== 'https:' || !inv.supported || !inv.enabled || inv.ha !== false || inv.gateway_switching !== false ||
            !s?.enabled || s.carp || !s.disableroutes || !s.current || !s.present ||
            s.instance !== draft.instance || s.interface !== 'wg' + s.instance || s.interface !== server.interface ||
            s.gateway !== gateway || !freeHop(inv,gateway,s) || !only(inv.servers.filter(row=>row.interface===s.interface))) return false;
        const device = only(inv.interfaces.filter(i=>i.device===s.interface));
        const tunnel = only(s.tunneladdress.filter(cidr=>!cidr.includes(':')));
        if (!device?.enabled || !device.up || device.id !== draft.interface || !tunnel?.endsWith('/32') ||
            !ipv4(tunnel.slice(0,-3)) || !device.addresses.includes(tunnel) ||
            inv.servers.some(other=>other!==s && other.tunneladdress.includes(tunnel))) return false;
        const peer = only(inv.clients.filter(c=>c.enabled && s.peers.includes(c.uuid)));
        return peer?.default4 === true && peer.uuid === draft.peer &&
            only(inv.servers.filter(row=>row.peers.includes(peer.uuid))) === s &&
            !inv.gateways.some(g=>onInterface(g) || collides(g)) &&
            Array.isArray(inv.gateway_groups) && !inv.gateway_groups.some(group=>group.toUpperCase()===name);
    }
    if (!eligible(inventory)) {
        panel.append(note(conflict,'warning'));
        return;
    }
    const item = {name,interface:draft.interface,ipprotocol:'inet',gateway,disabled:'0',defaultgw:'0',fargw:'1',
        monitor_disable:'1',monitor_noroute:'1',priority:'255'};
    const summary = name + ' · ' + draft.interface + ' (' + server.interface + ') · ' + gateway +
        t(' · Far Gateway · monitoring off · priority 255 · not upstream',
            ' · Far Gateway · Monitoring aus · Priorität 255 · kein Upstream');
    const unverified = t('Save not confirmed. Check System → Gateways and reload before any retry.',
        'Speicherung nicht bestätigt. Vor erneutem Versuch System → Gateways prüfen und neu laden.');
    // CE may select a non-upstream as default. Require a strictly higher-ranked existing gateway.
    async function defaultGateway(added) {
        const result = await gateways();
        const rows = result?.rows;
        if (!Array.isArray(rows) || rows.length !== result.total) return null;
        const current = only(rows.filter(g=>g.ipprotocol==='inet' && g.defaultgw===true));
        if (!current || current.disabled !== false || !ipv4(current.gateway) || current.interface === draft.interface ||
            !(current.upstream === true || (Number(current.priority)>0 && Number(current.priority)<255))) return null;
        const matches = rows.filter(g=>collides(g) || (g.interface===draft.interface && g.ipprotocol==='inet'));
        if (added) {
            const g = only(matches);
            if (g?.uuid !== added || g.defaultgw !== false || g.upstream !== false || Number(g.priority)!==255) return null;
        } else if (matches.length) return null;
        return current;
    }
    let submitted = false;
    const create = button(t('Create IPv4 gateway','IPv4-Gateway anlegen'), () => exclusive(async valid => {
        if (submitted || !valid() || !create.isConnected) return;
        try {
            const current = await defaultGateway();
            if (!current || !eligible(await read())) return notify(conflict,true);
            if (!valid() || !create.isConnected || !await context.confirm([
                t('Save a new IPv4 gateway in OPNsense?', 'Neues IPv4-Gateway in OPNsense speichern?'),summary,
                t('Keep default gateway ', 'Standard-Gateway beibehalten · ') + current.name + ' (' + current.gateway + ').',
                t('Only save. Review and apply under System → Gateways. The profile remains unsaved.',
                    'Nur speichern. Unter System → Gateways prüfen und anwenden. Das Profil bleibt ungespeichert.')
            ].join('\n'))) return;
            const sameDefault = g => g?.name===current.name && g.gateway===current.gateway && g.interface===current.interface;
            if (!valid() || !eligible(await read()) || !valid() || !sameDefault(await defaultGateway()) || !valid() ||
                !create.isConnected) return notify(conflict,true);
            submitted = true;
            const id = await add('gateway_item',item);
            const fresh = await read();
            const saved = only(fresh.gateways.filter(onInterface));
            if (!id || saved?.uuid !== id || saved.name !== name || saved.gateway !== gateway || !saved.enabled ||
                saved.default !== false || !saved.far || !saved.monitor_disabled || !saved.monitor_noroute ||
                !eligible({...fresh,gateways:fresh.gateways.filter(g=>g!==saved)}) ||
                !valid() || !sameDefault(await defaultGateway(id)) || !valid() || !create.isConnected) {
                return notify(unverified,true);
            }
            select(saved);
            notify(t('Gateway saved and selected. Review and apply under System → Gateways before use.',
                'Gateway gespeichert und ausgewählt. Vor Verwendung unter System → Gateways prüfen und anwenden.'));
        } catch {
            notify(submitted ? unverified : t('Check routing permissions and reload the page.',
                'Rechte für Gateways prüfen und die Seite neu laden.'),true);
        } finally {
            if (submitted) create.remove();
        }
    }));
    panel.append(el('p',summary),tools(create));
};

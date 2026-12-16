// SPDX-License-Identifier: BSD-2-Clause
// Only the two native create endpoints receive WireGuard settings. No plugin storage or service apply.
window.mvTunnelSetup = function (context) {
    'use strict';
    const {inventory, exclusive, reload} = context;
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
    const endpoint = input(t('Endpoint (IPv4:port)','Endpoint (IPv4:Port)'),'text','198.51.100.1:51820');
    const privateKey = input(t('Private key','Privater Schlüssel'),'password');
    const publicKey = input(t('Peer public key','Öffentlicher Schlüssel des Peers'),'password');
    let selection = 0;
    function clear() {
        selection++;
        privateKey.value = publicKey.value = file.value = '';
    }
    panel.ontoggle = () => {if (!panel.open) clear();};
    for (const field of [addresses,endpoint,privateKey,publicKey]) field.oninput = () => {selection++;};
    const validKey = key => /^[A-Za-z0-9+/]{43}=$/.test(key) && btoa(atob(key)) === key && !/^A{43}=$/.test(key);
    const ipv4 = value => /^(?:\d{1,3}\.){3}\d{1,3}$/.test(value) &&
        value.split('.').every(s => Number(s) <= 255 && String(Number(s)) === s) &&
        !/^(?:0|127)\./.test(value) && parseInt(value,10) < 224;
    const address = cidr => {
        const ip = cidr.split('/')[0];
        if (!ip.includes(':')) return ip;
        try {
            return new URL('https://[' + ip + ']/').hostname.slice(1,-1);
        } catch {return '';}
    };
    const split = value => value.split(',').map(s => s.trim());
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
                const allowed = group === 'interface' ? ['privatekey','address','dns'] : ['publickey','endpoint','allowedips'];
                if (!allowed.includes(key) || values.has(key)) return null;
                values.set(key,match[2]);
            }
        }
        const args = ['address','endpoint','privatekey','publickey'].map(k => values.get(k) || '');
        const parsed = parse(...args);
        return parsed && parsed.allowed === split(values.get('allowedips') || '').join(',') ? args : null;
    }
    file.onchange = async () => {
        const local = file.files[0];
        clear();
        endpoint.value = addresses.value = '';
        const serial = selection;
        let values;
        try {
            if (local?.size && local.size <= 65536) values = decode(await local.text());
        } catch { /* Do not forward file or parsing errors. */ }
        if (serial !== selection || !panel.isConnected || !panel.open) return;
        if (!values) {
            notify(t('Use a simple Mullvad .conf with one peer and default AllowedIPs, or enter the fields manually.',
                'Einfache Mullvad-.conf mit einem Peer und Standardrouten verwenden oder Felder von Hand ausfüllen.'),true);
            return;
        }
        [addresses.value,endpoint.value,privateKey.value,publicKey.value] = values;
        notify('');
    };

    // CE 26.7 layouts/default.volt installs the CSRF header in jQuery's beforeSend hook.
    // A same-origin fetch also rejects redirects before they can forward credentials.
    async function add(type, data) {
        const headers = {'Content-Type':'application/json; charset=utf-8'};
        $.ajaxSettings.beforeSend({setRequestHeader:(key,value) => {headers[key] = value;}});
        if (!headers['X-CSRFToken']) return null;
        const response = await fetch(location.origin + '/api/wireguard/' + type + '/add_' + type + '/', {
            method:'POST', headers, mode:'same-origin', redirect:'error', credentials:'same-origin',
            cache:'no-store', signal:AbortSignal.timeout(45000), body:JSON.stringify({[type]:data})
        });
        const result = response.ok && await response.json();
        if (result.result !== 'saved' || typeof result.uuid !== 'string' ||
            !/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(result.uuid)) return null;
        return result.uuid;
    }
    const create = button(t('Create disabled','Deaktiviert anlegen'), () => {
        if (!panel.open || !panel.isConnected) return;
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
        if (!window.confirm([t('Save a disabled instance and peer in WireGuard?', 'Deaktivierte Instanz und Peer in WireGuard speichern?'),
            label + ' · ' + peerName + ' · ' + endpoint.value, data.hosts.join(', ') + ' · AllowedIPs ' + data.allowed,
            t('The private key goes to the native WireGuard API on this firewall and will be included in configuration backups. No service changes.',
                'Der private Schlüssel geht an die native WireGuard-API dieser Firewall und ist in Konfigurationssicherungen enthalten. Keine Dienständerung.')].join('\n'))) return;
        return exclusive(async () => {
            const secret = privateKey.value, pub = publicKey.value;
            clear();
            let peer, server, updated;
            try {
                peer = await add('client',{enabled:'0',name:peerName,pubkey:pub,tunneladdress:data.allowed,
                    serveraddress:data.ip,serverport:data.port});
                if (peer && !inventory.clients.some(c => c.uuid === peer)) {
                    server = await add('server',{enabled:'0',name:label,privkey:secret,disableroutes:'1',
                        tunneladdress:data.hosts.join(','),peers:peer});
                }
            } catch { /* A timeout can follow a successful write. Never retry or delete automatically. */ }
            try {
                updated = await reload(server ? {server,peer} : undefined);
            } catch { /* Treat a failed read-back as unverified. */ }
            if (server && updated?.servers.some(s=>s.uuid===server && s.enabled===false && s.peers.length===1 && s.peers[0]===peer)
                    && updated.clients.some(c=>c.uuid===peer && c.enabled===false)) {
                notify(t('Disabled tunnel created. Review and enable both entries in WireGuard, then assign the interface and gateway.',
                    'Tunnel deaktiviert angelegt. Beide Einträge in WireGuard prüfen und aktivieren, dann Interface und Gateway zuweisen.'));
            } else {
                notify((peer ? t('Peer saved. ', 'Peer gespeichert. ') : '') +
                    t('Creation not confirmed. Check WireGuard entries and permissions before retrying.',
                        'Anlage nicht bestätigt. Vor erneutem Versuch Einträge und Rechte in WireGuard prüfen.'),true);
            }
        });
    },'primary');
    panel.append(el('p',t('Enter your Mullvad settings or load a simple .conf. Addresses set the default AllowedIPs. DNS stays unchanged. Disable Routes is on.',
        'Mullvad-Daten eingeben oder eine einfache .conf laden. Die Adressen bestimmen die Standardrouten in AllowedIPs. DNS bleibt unverändert. „Disable Routes“ ist aktiv.')),
        fields, tools(create));
    return panel;
};

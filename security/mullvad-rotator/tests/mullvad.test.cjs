// SPDX-License-Identifier: BSD-2-Clause
// Browser-only assistance. No real credentials, firewall, uploads or DNS traffic.
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {webcrypto, createHash} = require('node:crypto');
const {JSDOM} = require('jsdom');
const key = Buffer.alloc(32, 1).toString('base64');
const secret = 'TEST-PRIVATE-VALUE';
const uuid = n => '00000000-0000-4000-8000-00000000000' + n;
const conf = (endpoint = '8.8.8.1:51820') => [
    '[Interface]', '# Device = ignored', 'PrivateKey = ' + secret, 'Address = 10.1.1.1/32',
    'DNS = 10.64.0.1', 'PostUp = DO_NOT_RUN', '[Peer]', 'PresharedKey = ' + secret,
    'publickey = ' + key, 'endpoint = ' + endpoint + ' # ignored', 'AllowedIPs = 0.0.0.0/0, ::/0'
].join('\r\n');

function lab({multi = false, de = false, secure = true, mutate = () => {}} = {}) {
    const {window:w} = new JSDOM('<html lang="' + (de ? 'de' : 'en') + '"><body><div id="mv_msg"></div></body></html>',
        {runScripts:'outside-only', url:'https://example.invalid/'});
    const d = w.document;
    if (secure) Object.defineProperty(w, 'crypto', {value:webcrypto});
    Object.assign(w, {TextDecoder, TextEncoder});
    w.HTMLElement.prototype.scrollIntoView = () => {};
    const events = [], sent = [], changed = {};
    for (const method of ['log', 'error', 'warn']) w.console[method] = (...args) => sent.push(args);
    w.fetch = w.XMLHttpRequest = w.$ = w.open = (...args) => sent.push(args);
    w.confirm = prompt => {
        events.push(prompt);
        return true;
    };
    for (const script of ['common','mullvad']) {
        w.eval(fs.readFileSync(path.join(__dirname, '../src/opnsense/www/js/mullvadrotator/', script + '.js'), 'utf8'));
    }
    const server = {uuid:uuid(1), peers:[uuid(2)], name:'<img src=x>', enabled:true, disableroutes:true,
        instance:7, interface:'wg7', present:true, current:true};
    const relay = (hostname, country_code) => ({hostname,country_code,errors:[],active:true});
    const a = relay('de-xxx-wg-001','DE');
    const b = relay('ch-xxx-wg-002','CH');
    const digest = createHash('sha256').update((multi ? '2001:4860::1|3201|' : '8.8.8.1|51820|') + key).digest('hex');
    const peer = {uuid:uuid(2), name:'Mullvad', enabled:true,
        mullvad:{entry:a.hostname, exit:multi ? b.hostname : a.hostname, digest}};
    const args = {confirm:prompt=>w.confirm(prompt),inventory:{supported:true, enabled:true, servers:[server], clients:[peer],
        interfaces:[{device:'wg7',id:'opt7', name:'VPN',enabled:true}]},
        catalog:{fetched:1499999, relays:[a,b]}, now:1500000, draft:{
            entry_mode:'include', entry_countries:['DE','FR'], exit_mode:'exclude', exit_countries:[],
            excluded_countries:[], different_countries:true
        }, change:(name,value) => {changed[name] = value;}, redraw:() => events.push('redraw')};
    mutate(args);
    d.body.append(w.mvMullvad(args));
    const find = sel => d.querySelector(sel);
    const details = [...d.querySelectorAll('details')];
    const apply = () => details[0].querySelector('button.btn-primary');
    const upload = async value => {
        const input = find('input[type=file]');
        const bytes = typeof value === 'string' ? new TextEncoder().encode(value) : null;
        const file = bytes ? {size:bytes.length, arrayBuffer:async () => bytes.buffer} : value;
        Object.defineProperty(input, 'files', {value:[file], configurable:true});
        await input.onchange();
        if (bytes && bytes.length <= 65536) assert.ok(bytes.every(b => b === 0));
        assert.doesNotMatch(d.body.innerHTML + JSON.stringify({events,changed}), /TEST-PRIVATE-VALUE|10\.1\.1\.1|DO_NOT_RUN/);
        assert.ok(!d.body.innerHTML.includes(key));
        assert.equal(input.value,'');
        assert.equal(find('img'),null);
        assert.equal(w.localStorage.length + w.sessionStorage.length,0);
        assert.deepEqual(sent,[]);
    };
    return {w,d,details,find,events,sent,changed,upload,apply,args};
}

test('Both assistants opt in locally. All 63 VPN filter combinations and reset', () => {
    const l = lab();
    assert.equal(l.details.length,2);
    for (const details of l.details) assert.equal(details.open,false);
    const dns = l.details[1];
    const checks = [...dns.querySelectorAll('input[type=checkbox]')];
    assert.deepEqual(checks.map(i => i.parentNode.textContent.trim()),
        ['Ads','Trackers','Malware','Adult content','Gambling','Social media']);
    const addr = () => dns.querySelector('input[type=text]');
    assert.equal(addr(),null);
    for (let mask = 1; mask <= 63; mask++) {
        checks.forEach((c,i) => {c.checked = !!(mask & (1 << i));});
        checks[0].onchange();
        assert.equal(addr().value,'100.64.0.' + mask);
        assert.equal(addr().readOnly,true);
    }
    checks.forEach(c => c.click());
    assert.equal(addr(),null);
    assert.deepEqual(l.sent,[]);
    assert.deepEqual(l.changed,{});
    assert.equal(l.d.querySelector('form'),null);
});

test('DNS assistance uses saved alias and gateway and an independent fallback block', () => {
    const l = lab({mutate:a => {
        a.inventory.gateways = [{uuid:uuid(4), enabled:true, interface:'opt7', family:4, name:'VPN_GW'}];
        a.status = {id:uuid(5), draft:{source_alias:'PROTECTED', source_interfaces:['lan','vlan2'],
            gateway4:uuid(4),interface:'opt7'}};
    }});
    const dns = l.details[1];
    for (const c of [...dns.querySelectorAll('input[type=checkbox]')].slice(0,3)) c.click();
    assert.equal(dns.querySelector('input[type=text]').value,'100.64.0.7');
    const rows = [...dns.querySelectorAll('tbody tr')].map(row => [...row.cells].map(cell => cell.textContent));
    assert.deepEqual(rows[0],['lan','Pass Quick IN','PROTECTED','100.64.0.7 · TCP/UDP 53','VPN_GW','Set MV_NO_WAN_000000000000']);
    assert.deepEqual(rows[3],['vlan2','Block Quick IN','PROTECTED','100.64.0.7 · TCP/UDP 53','—','—']);
    assert.deepEqual(l.sent,[]);
    assert.deepEqual(l.changed,{});
});

test('Single-hop file matches only an existing peer. Confirmation fills an unsaved draft', async () => {
    const l = lab();
    await l.upload(conf());
    assert.match(l.details[0].textContent,/de-xxx-wg-001/);
    assert.deepEqual(l.changed,{});
    l.apply().click();
    await Promise.resolve();
    assert.deepEqual(l.changed, {server:uuid(1), peer:uuid(2), instance:7, interface:'opt7',
        outer:4, multihop:false, gateway4:'', gateway6:''});
    assert.equal(l.events[1],'redraw');
    assert.ok(!JSON.stringify(l.events).includes(key));
    assert.deepEqual(l.sent,[]);
});

test('DE multihop import, expanded bracketed IPv6 and unbracketed wg-tools IPv6, optional country limits', async () => {
    for (const endpoint of ['[2001:4860:0:0:0:0:0:1]:3201','2001:4860::1:3201']) {
        const l = lab({de:true,multi:true});
        await l.upload(conf(endpoint));
        assert.match(l.details[0].textContent,/de-xxx-wg-001 → ch-xxx-wg-002/);
        assert.match(l.details[0].textContent,/In Entwurf übernehmen/);
        const limit = l.details[0].querySelector('input[type=checkbox]');
        assert.equal(limit.checked,false);
        limit.click();
        l.apply().click();
        await Promise.resolve();
        assert.equal(l.changed.multihop,true);
        assert.equal(l.changed.outer,6);
        assert.deepEqual([...l.changed.entry_countries],['DE']);
        assert.deepEqual([...l.changed.exit_countries],['CH']);
        assert.equal(l.changed.exit_mode,'include');
    }
});

test('Country restrictions cannot widen a draft exclusion. Cancelling leaves all fields intact', async () => {
    const l = lab({mutate:a => a.draft.excluded_countries.push('DE')});
    l.w.confirm = () => false;
    await l.upload('[Peer]\nPublicKey=' + key + '\nEndpoint=8.8.8.1:51820');
    assert.equal(l.details[0].querySelector('input[type=checkbox]').disabled,true);
    l.apply().click();
    await Promise.resolve();
    assert.deepEqual(l.changed,{});
    l.details[0].querySelector('button.btn-default').click();
    assert.equal(l.apply(),null);
});

test('Reject malformed or ambiguous files, wrong key, port, endpoint, unsafe names and platform errors', async () => {
    const l = lab();
    for (const bad of [conf() + '\n[Peer]',conf() + '\nPublicKey = ' + key,conf() + '\nEndpoint = 8.8.8.1:51820',
        conf().replace(key,'x'), conf().replace(key,Buffer.alloc(32,2).toString('base64')),
        conf('8.8.8.1:65536'),conf('8.8.8.1:443'),conf('8.8.8.2:51820'),conf('example.invalid:51820'),
        conf('192.168.1.1:51820'),conf('[fe80::2%em0]:51820'),conf('8.8.8.1:51820\0'),conf('1:1:0:0:x:51820'),
        conf() + '#'.repeat(65537), {size:12, arrayBuffer:async () => {throw Error(secret);}}]) {
        await l.upload(bad);
        assert.equal(l.apply(),null);
    }
    assert.deepEqual(l.changed,{});
});

test('Import needs a secure browser, current catalogue, inactive profile and exclusive enabled native binding', async () => {
    assert.equal(lab({secure:false}).find('input[type=file]'),null);
    for (const mutate of [a => {a.status = {active:{}};}, a => {a.inventory.ha=true;},
        a => {a.catalog.fetched=1;}, a => {a.inventory.enabled=false;}]) {
        assert.equal(lab({mutate}).find('input[type=file]'),null);
    }
    for (const mutate of [a => a.inventory.clients.push({...a.inventory.clients[0],uuid:uuid(4)}),
        a => a.inventory.servers.push({...a.inventory.servers[0],uuid:uuid(4)}),
        a => {a.inventory.interfaces[0].enabled=false;}, a => {a.catalog.relays[0].active=false;},
        a => {a.inventory.servers[0].current=false;}, a => {a.inventory.servers[0].disableroutes=false;}]) {
        const l = lab({mutate});
        await l.upload(conf());
        assert.equal(l.apply(),null);
    }
});

test('A late match from a different file cannot replace the last result or bind a profile', async () => {
    const l = lab();
    const bytes = new TextEncoder().encode(conf());
    let release;
    const slow = l.upload({size:bytes.length, arrayBuffer:() => new Promise(resolve => { release = resolve; })});
    await l.upload('invalid');
    release(bytes.buffer);
    await slow;
    assert.equal(l.apply(),null);
    assert.deepEqual(l.changed,{});
});

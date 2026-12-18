// SPDX-License-Identifier: BSD-2-Clause
// Synthetic keys and loopback-free browser mocks. No firewall or external requests.
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {JSDOM} = require('jsdom');
const {createPrivateKey,createPublicKey,webcrypto} = require('node:crypto');
const key = Buffer.alloc(32, 1).toString('base64');
const pub = Buffer.alloc(32, 2).toString('base64');
const instancePublic = createPublicKey(createPrivateKey({
    key:Buffer.concat([Buffer.from('302e020100300506032b656e04220420','hex'),Buffer.from(key,'base64')]),
    format:'der',type:'pkcs8'
})).export({format:'der',type:'spki'}).subarray(-32).toString('base64');
const peer = '10000000-0000-4000-8000-000000000001', server = '20000000-0000-4000-8000-000000000002';
const config = ['[Interface]', 'PrivateKey = ' + key, 'Address = 10.1.2.3/32, fc00::1/128', 'DNS = 10.64.0.1',
    '[Peer]','PublicKey = ' + pub,'AllowedIPs = 0.0.0.0/0, ::/0','Endpoint = 198.51.100.1:51820'].join('\n');
const tick = () => new Promise(resolve => setImmediate(resolve));

function lab({url = 'https://test.invalid/', fail = '', confirm = true} = {}) {
    const {window:w} = new JSDOM('<html lang="en"><base href="https://elsewhere.invalid/"><body><div id="mv_msg"></div></body></html>',
        {runScripts:'outside-only', url});
    const d = w.document;
    if (fail !== 'crypto') Object.defineProperty(w,'crypto',{value:webcrypto});
    const posts = [], messages = [], reloads = [], selections = [];
    w.HTMLElement.prototype.scrollIntoView = () => {};
    for (const script of ['common','setup']) {
        w.eval(fs.readFileSync(path.join(__dirname, '../src/opnsense/www/js/mullvadrotator/', script + '.js'), 'utf8'));
    }
    w.$ = {ajaxSettings:{beforeSend:xhr => xhr.setRequestHeader('X-CSRFToken','fixture')}};
    w.confirm = prompt => {messages.push(prompt); return confirm;};
    w.fetch = async (target, request) => {
        posts.push({target, request, body:JSON.parse(request.body)});
        if (fail === 'server' && posts.length === 2) throw new Error(key);
        const uuid = posts.length === 1 ? peer : server;
        return {ok:true,json:async () => ({result:'saved',uuid:fail === 'id' ? key : uuid})};
    };
    const inventory = {supported:true,enabled:true,servers:[{name:'Existing',uuid:'old',tunneladdress:['10.0.0.1/24']}], clients:[]};
    let running;
    const valid = () => fail !== 'stale-before-peer' && !(fail === 'stale-after-peer' && posts.length);
    const panel = w.mvTunnelSetup({inventory,confirm:prompt=>w.confirm(prompt),
        exclusive:work => (running=work(valid)), select:(s,c)=>selections.push([s.uuid,c.uuid]), reload:async () => {
        reloads.push(true);
        const s = posts[1]?.body.server, c = posts[0].body.client;
        return {servers:[{uuid:server,enabled:fail === 'verify',peers:[peer],gateway:s?.gateway || '',name:s?.name,
            disableroutes:fail !== 'routes',tunneladdress:fail === 'address' ? ['10.0.0.8/32'] : s?.tunneladdress.split(',')}],
            clients:[{uuid:peer,name:c.name,enabled:false,default4:fail !== 'allowed',
                keepalive:fail === 'interval' ? '33' : c.keepalive || ''}]};
    }});
    d.body.append(panel);
    panel.open = true;
    const field = label => [...panel.querySelectorAll('input')].find(input=>input.labels[0]?.textContent===label);
    async function upload(text) {
        const file = panel.querySelector('input[type=file]');
        Object.defineProperty(file,'files',{value:[{size:text.length,text:async()=>text}], configurable:true});
        await file.onchange();
    }
    async function submit() {
        panel.querySelector('button').click();
        panel.querySelector('button')?.click();
        await Promise.resolve();
        await running;
        await tick();
        assert.ok(!JSON.stringify({messages,reloads,html:d.body.innerHTML}).includes(key));
        assert.equal(w.localStorage.length + w.sessionStorage.length,0);
    }
    return {w,d,field,panel,submit,upload,posts,messages,reloads,selections};
}

test('067 an import finishing during the PQ busy state stays local until explicitly discarded',async t=>{
    const l=lab();
    t.after(()=>l.w.close());
    const file=l.panel.querySelector('input[type=file]'), pending=Promise.withResolvers();
    Object.defineProperty(file,'files',{value:[{size:config.length,text:()=>pending.promise}]});
    const reading=file.onchange();
    assert.ok(l.panel.unsaved());
    l.panel.parentNode.inert=true;
    pending.resolve(config);
    await reading;
    l.panel.parentNode.inert=false;
    assert.ok(l.panel.open && l.panel.unsaved());
    assert.equal(l.field('Private key').value,key);
    assert.ok(!l.d.body.innerHTML.includes(key));
    assert.equal(l.w.localStorage.length+l.w.sessionStorage.length,0);
    l.panel.discard();
    assert.equal(l.field('Private key').value,'');
    assert.equal(l.panel.unsaved(),false);
    assert.deepEqual(l.posts,[]);
    assert.deepEqual(l.reloads,[]);
});

test('Native wizard creates one disabled peer and bound instance, never applies or posts to Rotator', async () => {
    const l = lab();
    await l.upload(config);
    l.field('Instance name').value = 'New';
    assert.equal(l.posts.length, 0);
    await l.submit();
    assert.deepEqual(l.posts.map(p=>p.target), ['https://test.invalid/api/wireguard/client/add_client/',
        'https://test.invalid/api/wireguard/server/add_server/']);
    for (const {request} of l.posts) {
        assert.equal(request.mode,'same-origin');
        assert.equal(request.redirect,'error');
        assert.equal(request.headers['X-CSRFToken'],'fixture');
        assert.equal(request.method,'POST');
    }
    assert.deepEqual(l.posts[0].body,{client:{enabled:'0',name:'New_peer',pubkey:pub,tunneladdress:'0.0.0.0/0,::/0',
        serveraddress:'198.51.100.1', serverport:'51820'}});
    assert.deepEqual(l.posts[1].body,{server:{enabled:'0',name:'New',privkey:key,pubkey:instancePublic,tunneladdress:'10.1.2.3/32,fc00::1/128',
        disableroutes:'1',peers:peer,gateway:'10.1.2.2'}});
    assert.equal(l.messages.length,1);
    assert.match(l.messages[0],/10\.1\.2\.2/);
    assert.deepEqual(l.selections,[[server,peer]]);
    assert.equal(l.field('Private key').value,'');
    assert.match(l.d.getElementById('mv_msg').textContent,/created.*interface.*WireGuard.*Apply again.*reload the Rotator/);
    l.w.close();
});

test('Stop before creating a peer when X25519 is unavailable or the peer is the local instance', async () => {
    for (const fail of ['crypto','self']) {
        const l = lab({fail});
        l.field('Instance name').value = 'New';
        await l.upload(fail === 'self' ? config.replace(pub,instancePublic) : config);
        await l.submit();
        assert.equal(l.posts.length,0);
        assert.equal(l.reloads.length,0);
        assert.equal(l.field('Private key').value,'');
        assert.match(l.d.getElementById('mv_msg').textContent,fail === 'crypto' ? /X25519/ : /peer public key/i);
        l.w.close();
    }
});

const interval = 'Keepalive (seconds, optional)';

test('PersistentKeepalive is optional, confirmed and sent only to the native peer', async () => {
    for (const value of ['1','21','65535']) {
        const l = lab();
        l.field('Instance name').value = 'New';
        await l.upload(config.replace(':51820',':3022') + '\nPersistentKeepalive = ' + value);
        assert.equal(l.field(interval).value,value);
        await l.submit();
        assert.ok(l.messages[0].includes('Keepalive ' + value + ' s'));
        assert.equal(l.posts[0].body.client.keepalive,value);
        assert.equal(l.posts[0].body.client.serverport,'3022');
        assert.ok(!Object.hasOwn(l.posts[1].body.server,'keepalive'));
        assert.deepEqual(l.selections,[[server,peer]]);
        l.w.close();
    }
});

test('Keepalive values cannot leak between imports. Validate before either native write', async () => {
    const l = lab();
    l.field('Instance name').value = 'New';
    await l.upload(config + '\nPersistentKeepalive = 21');
    await l.upload(config);
    assert.equal(l.field(interval).value,'');
    for (const invalid of ['0','65536','-5','1.5','2e1','3600s']) {
        await l.upload(config + '\nPersistentKeepalive = ' + invalid);
        assert.equal(l.field('Private key').value,'');
        await l.upload(config);
        l.field(interval).value = invalid;
        await l.submit();
        assert.equal(l.posts.length,0);
    }
    await l.upload(config + '\nPersistentKeepalive = 1\npersistentkeepalive=10');
    assert.equal(l.field('Private key').value,'');
    await l.upload(config);
    l.field(interval).value = '15';
    await l.submit();
    assert.equal(l.posts[0].body.client.keepalive,'15');
    l.w.close();
});

test('Instance gateway accepts a free override but rejects a conflict before either native write', async () => {
    const l = lab();
    l.field('Instance name').value = 'New';
    await l.upload(config);
    const hop = l.field('WireGuard IPv4 gateway');
    assert.equal(hop.value,'10.1.2.2');
    for (const invalid of ['10.0.0.9','10.1.2.3','198.51.100.1','127.0.0.1','10.0.1.1/32']) {
        hop.value = invalid;
        await l.submit();
        assert.equal(l.posts.length,0);
    }
    hop.value = '10.1.2.8';
    await l.submit();
    assert.equal(l.posts[1].body.server.gateway,hop.value);
    assert.ok(l.messages[0].includes(hop.value));
    l.w.close();
});

test('Manual input can be cancelled and closing clears keys. Plain HTTP does not offer a key field', async () => {
    const l = lab({confirm:false});
    for (const [label,value] of [['Instance name','New'], ['Private key',key], ['Peer public key',pub],
        ['Tunnel addresses','10.1.2.3/32'], ['Endpoint (IPv4:port)','198.51.100.1:51820']]) l.field(label).value = value;
    await l.submit();
    assert.ok(l.messages.length);
    assert.equal(l.posts.length,0);
    l.panel.open = false;
    l.panel.dispatchEvent(new l.w.Event('toggle'));
    assert.equal(l.field('Private key').value,'');
    assert.equal(l.field('Peer public key').value,'');
    l.w.close();
    const insecure = lab({url:'http://test.invalid/'});
    assert.equal(insecure.panel.querySelector('input'),null);
    insecure.w.close();
});

test('Malformed or unsuitable input cannot reuse a previous secret or affect existing objects', async () => {
    const l = lab();
    l.field('Instance name').value = 'New';
    for (const bad of [config+'\n[Peer]',config+'\nPresharedKey='+key,config+'\nendpoint=198.51.100.2:53',
        config.replace('0.0.0.0/0','10.0.0.0/8'),config.replace('DNS','PostUp'),config.replace(pub,key),
        config.replace('10.1.2.3','10.0.0.1'),config.replace('198.51.100.1','host.invalid'),
        config.replace('198.51.100.1','127.0.0.1'),config.replace('fc00::1','::1')]) {
        await l.upload(config);
        await l.upload(bad);
        await l.submit();
    }
    await l.upload(config);
    l.field('Instance name').value = 'existing';
    await l.submit();
    delete l.w.$.ajaxSettings.beforeSend;
    l.field('Instance name').value = 'New';
    await l.submit();
    assert.equal(l.posts.length,0);
    l.w.close();
});

test('A pending file read cannot replace a manual input or refill a closed panel', async () => {
    const l = lab();
    const manual = l.field('Tunnel addresses');
    let pending = l.upload(config);
    manual.value = '10.1.2.15/32';
    manual.dispatchEvent(new l.w.Event('input'));
    await pending;
    assert.equal(manual.value,'10.1.2.15/32');
    pending = l.upload(config);
    l.panel.open = false;
    await pending;
    assert.equal(l.field('Private key').value,'');
    assert.equal(l.field('Peer public key').value,'');
    l.w.close();
});

test('Ambiguous responses and partial creation stop without leaking keys or deleting any object', async () => {
    for (const fail of ['id','server','verify','interval','routes','address','allowed']) {
        const l = lab({fail});
        l.field('Instance name').value = 'New';
        await l.upload(config);
        await l.submit();
        assert.equal(l.posts.length,fail === 'id' ? 1 : 2);
        assert.match(l.d.getElementById('mv_msg').textContent,/Check WireGuard/);
        assert.equal(l.field('Private key').value,'');
        assert.equal(l.reloads.length,1);
        assert.deepEqual(l.selections,[]);
        l.w.close();
    }
});

test('Native creation checks the same view before either POST and cannot reload it after invalidation',async t=>{
    for (const fail of ['stale-before-peer','stale-after-peer']) {
        const l=lab({fail});
        t.after(()=>l.w.close());
        l.field('Instance name').value='New';
        await l.upload(config);
        await l.submit();
        assert.equal(l.posts.length,fail==='stale-before-peer'?0:1);
        assert.equal(l.field('Private key').value,'');
        assert.equal(l.reloads.length,0);
        assert.deepEqual(l.selections,[]);
        if (l.posts.length) assert.match(l.d.getElementById('mv_msg').textContent,/Check WireGuard/);
    }
});

test('066 delayed import cannot revive discarded wizard fields after reopen', async t=>{
    const f=lab();
    t.after(()=>f.w.close());
    const file=f.panel.querySelector('input[type=file]');
    const pending=Promise.withResolvers();
    Object.defineProperty(file,'files',{value:[{size:config.length,text:()=>pending.promise}]});
    assert.equal(f.panel.unsaved(),false);
    const loading=file.onchange();
    assert.equal(f.panel.unsaved(),true);
    f.panel.discard();
    f.panel.open=true;
    pending.resolve(config);
    await loading;
    assert.equal(f.panel.unsaved(),false);
    assert.ok([...f.panel.querySelectorAll('input')].every(e=>e.value===''));
    assert.equal(f.posts.length,0);
    assert.equal(f.w.localStorage.length + f.w.sessionStorage.length,0);
});

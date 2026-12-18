// Run with the unmodified OPNsense dashboard BaseWidget and jQuery under jsdom.
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {JSDOM} = require('jsdom');
const core = process.env.OPNSENSE_CORE;
const widgetTest = core ? test : test.skip;
const src = fs.readFileSync(path.join(__dirname, '../src/opnsense/www/js/widgets/MullvadRotator.js'), 'utf8');
const uuid = n => '00000000-0000-4000-8000-' + String(n).padStart(12, '0');
const relay = (country_code,city_name,hostname) => ({country_code,city_name,hostname});
const base = {
    id:uuid(1),rev:'a'.repeat(32),name:'Home',instance:7,multihop:true,active:true,paused:false,
    timezone:'Europe/Berlin',status:'healthy',check_time:990,watchdog:'degraded',
    loaded:'8.8.8.1:3015',confirmed:950,handshake:960,can_rotate:true,can_check:true,
    entry:relay('CH','Zürich','ch-zrh-wg-001'),exit:relay('DE','Berlin','de-ber-wg-001'),
    evidence:{result:'untested',hosts4:2},next_run:3600,samples:[
        {time:950, passed:null,ms:null,jitter:null,loss:null},
        {time:975, passed:0,ms:20,jitter:1,loss:50},
        {time:990, passed:1,ms:18,jitter:2,loss:0}
    ]
};

async function page(t, lang='de-DE', operate=false, profiles=[base]) {
    const read = name => fs.readFileSync(path.join(core,'src/opnsense/www/js',name),'utf8');
    const dom = new JSDOM('<html lang="' + lang + '"><body></body></html>',{
        runScripts:'outside-only', url:'https://firewall.invalid/ui/core/dashboard'
    });
    t.after(() => dom.window.close());
    const w = dom.window;
    const doc = w.document;
    w.eval(read('jquery-3.5.1.min.js'));
    w.eval(read('widgets/BaseWidget.js') + '\n' +
        src.replace('export default class MullvadRotator','class MullvadRotator') +
        '\nwindow.widget = new MullvadRotator({});');
    const widget = w.widget;
    widget.setId('mullvadrotator-i1');
    // Dashboard serializes this HTML before mounting. Only live nodes can own handlers.
    doc.body.innerHTML = widget.getMarkup().prop('outerHTML');
    const state = {profiles,ok:true,now:1000,permissions:{rotate:operate,check:operate},can_operate:operate,catalog_ok:true};
    const requests = [];
    w.$.ajax = req => {
        requests.push(req);
        if (req.url.endsWith('/status/dashboard')) req.success(state);
        else if (req.url.endsWith('/status/job/' + uuid(51))) req.success({ok:true,status:'done',result:{status:'healthy'}});
        else if (req.type === 'POST') req.success({ok:true,job:uuid(51)});
        else throw Error('unexpected network request');
    };
    await widget.onWidgetTick();
    return {widget, state, w, doc, requests, read};
}

widgetTest('Hybrid session row disappears immediately when the current binding is lost', async t => {
    const quantum_suite = 'ML-KEM-1024 + HQC-256';
    for (const [lang, label] of [['de','Sitzung zugeordnet'],['en','Session matched']]) {
        const {doc,state,widget,requests} = await page(t,lang,false,[{...base,quantum_suite}]);
        assert.ok(doc.body.textContent.includes(label));
        assert.ok(doc.body.textContent.includes(quantum_suite));
        for (const row of [base, {...base,quantum_suite:'ML-KEM-1024'}, {...base,active:false,quantum_suite}]) {
            state.profiles = [row];
            await widget.onWidgetTick();
            assert.ok(!doc.body.textContent.includes(label));
            assert.ok(!doc.body.textContent.includes(quantum_suite));
        }
        assert.ok(!requests.some(r=>r.type==='POST'));
    }
});

widgetTest('067 the widget follows each new PQ rotation decision while the session stays matched',async t=>{
    for (const [lang,blocked] of [['de',/FreeBSD-Hilfsprogramm/],['en',/FreeBSD helper/]]) {
        const row={...base,quantum_suite:'ML-KEM-1024 + HQC-256'};
        const {doc,state,widget,requests}=await page(t,lang,true,[row]);
        const rotate=()=>doc.querySelector('button[data-key="rotate"]');
        for (const reason of ['quantum_unavailable','','quantum_unavailable','runtime_peer','']) {
            state.profiles=[{...row,can_rotate:!reason,rotate_block:reason}];
            await widget.onWidgetTick();
            assert.equal(!!rotate(),!reason);
            assert.equal(blocked.test(doc.body.textContent),reason==='quantum_unavailable');
            assert.ok(doc.body.textContent.includes(row.quantum_suite));
        }
        state.permissions.rotate=false;
        await widget.onWidgetTick();
        assert.equal(rotate(),null);
        assert.ok(!requests.some(r=>r.type==='POST'));
    }
});

widgetTest('Saved grid height never caps the widget after loading a dashboard', async t => {
    const {widget,w,doc,read} = await page(t);
    w.eval(read('opnsense_widgets.js'));
    const manager = new w.Widgets.WidgetManager(new w.Widgets.BaseRepository(), {sizeToContent:true});
    manager.types.set('mullvadrotator', {WidgetClass:widget.constructor});
    let observed, notify;
    w.ResizeObserver = class {
        constructor(callback) { notify = callback; }
        observe(node) { observed = node; }
        disconnect() { observed = null; }
    };
    for (const saved of [{}, {h:110}, {h:110,sizeToContent:760}, {h:110,sizeToContent:110}]) {
        const instance = manager._createInstance('mullvadrotator', {id:'saved',...saved});
        const item = instance.createGridItem({w:2});
        const cell = doc.createElement('div');
        cell.className = 'grid-stack-item';
        cell.innerHTML = item.content;
        doc.body.replaceChildren(cell);
        cell.gridstackNode = {...item, grid:{update(el, changes) {
            assert.equal(el,cell);
            Object.assign(el.gridstackNode, changes);
        }}};
        let resized = 0;
        instance.widget.config.callbacks.updateGrid = () => resized++;
        await instance.widget.onMarkupRendered();
        assert.equal(cell.gridstackNode.sizeToContent ?? manager.gridOptions.sizeToContent,true);
        assert.equal(cell.gridstackNode.w,2);
        assert.equal(instance.getResizeHandles(),'e, w');
        assert.equal(observed, doc.getElementById('mvr-widget-saved'));
        notify();
        assert.equal(resized,1);
        instance.widget.onWidgetClose();
        assert.equal(observed,null);
        manager.instances.clear();
    }
});

widgetTest('Metrics and chart descriptions localize fractions without changing the samples', async t => {
    const sample = {time:990,passed:1,ms:30.532,jitter:1.440500000000002,loss:0};
    for (const [lang,ms,jitter] of [['de','30,53','1,44'], ['en','30.53','1.44']]) {
        const {doc} = await page(t,lang,false,[{...base,samples:[Object.freeze(sample)]}]);
        const values = [...doc.querySelectorAll('strong')].map(el => el.textContent);
        assert.deepEqual(values,[ms + ' ms','0 %',jitter + ' ms','100% (1/1)']);
        const chart = doc.querySelectorAll('svg')[2];
        assert.ok(chart.getAttribute('aria-label').includes(jitter + ' ms'));
        assert.ok(chart.querySelector('title').textContent.endsWith(jitter + ' ms'));
    }
});

widgetTest('Native widget reads on mount, shows gaps and verified check ratio, no read-only actions', async t => {
    const {widget,doc,requests} = await page(t);
    assert.deepEqual(requests.map(r => [r.type, r.url]), [['GET','/api/mullvadrotator/status/dashboard']]);
    assert.match(doc.body.textContent,/Zürich/);
    assert.match(doc.body.textContent,/50% \(1\/2\)/);
    assert.match(doc.body.textContent,/Nicht praktisch geprüft/);
    assert.equal(doc.querySelectorAll('svg[role=img]').length,4);
    assert.equal(doc.querySelectorAll('svg rect').length,8);
    assert.equal(doc.querySelectorAll('button').length,0);
    assert.match(doc.querySelector('a').href, /index\?profile=0000.*1&section=overview$/);
    await widget.run('rotate',base);
    assert.equal(requests.length,1);
});

widgetTest('Profile selector preserves UUID, escapes labels and requires a new selection after removal', async t => {
    const dangerous = '<img src=x onerror=alert(1)>';
    const other = {...base,id:uuid(2),instance:88,multihop:false,name:dangerous,entry:base.exit,
        can_rotate:false,evidence:{result:'outdated'},samples:[]};
    const {widget,doc,state,w} = await page(t,'en-GB',true,[base,other]);
    const selector = doc.querySelector('select');
    selector.value = uuid(2);
    selector.dispatchEvent(new w.Event('change'));
    assert.equal(doc.querySelectorAll('img').length,0);
    assert.match(doc.body.textContent,/Single-Hop/);
    assert.match(doc.body.textContent,/Evidence expired/);
    assert.doesNotMatch(doc.body.textContent,/Rotate now/);
    assert.equal(doc.querySelector('a').search.includes(uuid(2)),true);
    state.profiles = [base];
    await widget.onWidgetTick();
    assert.match(doc.body.textContent,/Select a profile/);
    assert.equal(doc.querySelectorAll('button').length,0);
});

widgetTest('Rotation confirmation, bounded jobs, UUID and revision, double click sends one POST', async t => {
    const {widget,w,doc,requests} = await page(t,'en',true);
    let message = '';
    w.confirm = text => { message = text; return false; };
    doc.querySelector('[data-key=rotate]').click();
    assert.match(message,/public IP/);
    assert.equal(requests.length,1);
    w.confirm = () => true;
    const run = widget.run('rotate',base);
    await widget.run('rotate',base);
    await run;
    const post = requests.filter(r => r.type === 'POST');
    assert.equal(post.length,1);
    assert.equal(post[0].url,'/api/mullvadrotator/service/rotate');
    assert.equal(post[0].retryLimit,0);
    assert.deepEqual(JSON.parse(post[0].data),{id:base.id,rev:base.rev});
    assert.match(doc.body.textContent,/Job complete/);
    assert.ok(doc.body.textContent.includes(uuid(51)));
});

widgetTest('A timed-out check is never repeated, closing the widget stops polling', async t => {
    const {widget,w,doc} = await page(t,'en',true);
    const transport = w.$.ajax;
    let attempts = 0;
    w.$.ajax = req => {
        if (req.type === 'POST') {
            assert.equal(req.url,'/api/mullvadrotator/service/check');
            attempts++;
            req.error({},'timeout');
        } else transport(req);
    };
    await widget.run('check',base);
    assert.equal(attempts,1);
    assert.match(doc.body.textContent,/Check history/);
    widget.onWidgetClose();
    await widget.run('check',base);
    assert.equal(attempts,1);
});

widgetTest('No profiles and failed refresh cannot retain a stale healthy screen', async t => {
    const {widget,w,doc,state} = await page(t,'en',true,[]);
    assert.match(doc.body.textContent,/No profiles yet/);
    state.profiles = [base];
    await widget.onWidgetTick();
    assert.match(doc.body.textContent,/Healthy/);
    w.$.ajax = req => req.error({},'forbidden');
    await widget.onWidgetTick();
    assert.match(doc.body.textContent,/Status unavailable/);
    assert.doesNotMatch(doc.body.textContent,/Healthy/);
    assert.equal(doc.querySelectorAll('button').length,0);
});

widgetTest('Delayed GET from before a job cannot overwrite newer data or revive a rotate button', async t => {
    const {widget,w,doc} = await page(t,'en',true);
    let deliverOld;
    const transport = w.$.ajax;
    w.$.ajax = req => {
        if (req.url.endsWith('/status/dashboard')) {
            if (!deliverOld) deliverOld = () => req.success({ok:true,profiles:[base],can_operate:true,permissions:{rotate:true,check:true},catalog_ok:true,now:1000});
            else req.success({ok:true,profiles:[{...base,can_rotate:false,status:'manual'}],can_operate:true,permissions:{rotate:true,check:true},catalog_ok:true,now:1002});
        } else transport(req);
    };
    const previous = widget.onWidgetTick();
    await widget.run('check',base);
    deliverOld();
    await previous;
    assert.match(doc.body.textContent,/Review required/);
    assert.doesNotMatch(doc.body.textContent,/Rotate now/);
});

widgetTest('Disabled rotation explains the backend decision without posting, DE/EN', async t => {
    for (const [lang, text] of [['de', 'Prüfpfad fehlt'], ['en', 'Missing probe path']]) {
        const {doc, requests} = await page(t, lang, true, [{...base, can_rotate:false,rotate_block:'probe_path'}]);
        assert.match(doc.body.textContent, new RegExp(text));
        assert.equal(doc.querySelector('[data-key="rotate"]'), null);
        assert.equal(requests.filter(r=>r.type==='POST').length, 0);
    }
});

widgetTest('Confirmation is bound to the displayed profile, instance and revision', async t => {
    const row = {...base};
    const {widget,w,requests}=await page(t,'en',true,[row]);
    let question;
    w.confirm = text => {question = text; row.rev = 'b'.repeat(32); return true;};
    await widget.run('rotate',row);
    assert.match(question, /Home · wg7/);
    assert.ok(!requests.some(r=>r.type==='POST'));
});

widgetTest('Exhausted catalogue attempts provide a next step and retain the actual last success', async t => {
    for (const [lang,stopped,error,success] of [
        ['en','No more automatic attempts today','Catalogue connection failed','Last catalogue update'],
        ['de','Heute kein weiterer automatischer Versuch','Katalog nicht erreichbar','Letzter Katalogabruf']
    ]) {
        const row = {...base,schedule_status:'catalog_exhausted',schedule_error:'catalog_network',
            catalog_success:900,next_run:null,can_rotate:false,rotate_block:'catalog_stale'};
        const {doc,requests} = await page(t,lang,false,[row]);
        const text = doc.body.textContent;
        for (const label of [stopped,error,success]) assert.ok(text.includes(label), label);
        assert.doesNotMatch(text,/Waiting for catalog|Wartet auf Katalog/);
        assert.ok(!requests.some(r=>r.type==='POST'));
    }
});

widgetTest('066 widget rejects unknown rights and rechecks the exact permission and active state before POST',async t=>{
    for (const reason of ['missing','readonly','stale','revision','target','journal']) {
        const {doc,w,widget,requests,state}=await page(t,'en',true);
        const row={...base};
        state.permissions = reason==='missing' ? {} : {check:true,rotate:true};
        state.profiles=[row];
        await widget.onWidgetTick();
        if (reason==='missing') {
            assert.equal(doc.querySelectorAll('button').length,0);
        } else {
            w.confirm=()=>{
                const transport=w.$.ajax;
                const current=structuredClone(state);
                w.$.ajax=req=>req.url.endsWith('/status/dashboard') ? req.success(current) : transport(req);
                current.profiles=[{...row}];
                if (reason==='revision') current.profiles[0].rev='b'.repeat(32);
                if (reason==='target') current.profiles[0].instance=9;
                if (reason==='readonly') current.permissions={check:true,rotate:false};
                if (reason==='stale') current.catalog_ok=false;
                if (reason==='journal') current.profiles[0].can_rotate=false;
                return true;
            };
            await widget.run('rotate',row);
        }
        assert.equal(requests.filter(r=>r.type==='POST').length,0,reason);
    }
});

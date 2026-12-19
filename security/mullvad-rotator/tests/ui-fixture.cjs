const {afterEach} = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const {JSDOM} = require('jsdom');
const read = file => fs.readFileSync(path.join(__dirname, '../src/opnsense', file), 'utf8');
const {allRights,activeActions,uuid,profile,relay,server,inv,guardPlan,fullPlan} = require('./browser-fixture.cjs');

function fallbackForm() {
    // When the native fixture isn't supplied, render only the form's control contract.
    const xml = read('mvc/app/controllers/OPNsense/MullvadRotator/forms/profile.xml');
    const {window} = new JSDOM(xml,{contentType:'text/xml'});
    try {
        const rows = [...window.document.querySelectorAll('field')].map(f => {
            const val = k => f.querySelector(k).textContent;
            const id = val('id');
            const input = val('type') === 'checkbox' ? '<input type="checkbox" id="' + id + '">' :
                val('type') === 'text' ? '<input id="' + id + '">' :
                '<select id="' + id + '"' + (val('type') === 'select_multiple' ? ' multiple' : '') + '></select>';
            return '<tr><td id="control_label_' + id + '"><b>' + val('label') + '</b></td><td>' + input + '</td><td></td></tr>';
        }).join('');
        const form = '<form id="mv_profile_form"><table>' + rows + '</table></form>';
        return read('mvc/app/views/OPNsense/MullvadRotator/index.volt').replace(/\{\{ partial\(.*\}\}/, form);
    } finally {
        window.close();
    }
}

const rendered = process.env.MV_PAGE_FIXTURE ? fs.readFileSync(process.env.MV_PAGE_FIXTURE,'utf8') : fallbackForm();
// Tests run sequentially in each suite. Register windows before evaluating any UI code.
const windows = new Set();
afterEach(() => {
    for (const w of windows) w.close();
    windows.clear();
});

async function page(lang = 'en-US', fresh = false, draft = false, variant = 'multi', fixture = {}) {
    const theme = '<style>select[multiple] { overflow-y: hidden } summary { display: block }</style>';
    const html = '<html lang="' + lang + '"><head>' + theme + '</head><body>' + rendered + '</body></html>';
    const url = variant === 'notification' ? 'https://test.invalid/ui/mullvadrotator/index?profile=' +
        profile.id + '&section=notifications' : 'https://test.invalid/';
    const {window:w} = new JSDOM(html,{runScripts:'outside-only',url});
    windows.add(w);
    w.structuredClone = structuredClone;
    w.HTMLElement.prototype.scrollIntoView = () => {};
    w.confirm = () => true;
    const status = {id:profile.id,rev:'v1',draft:profile,active:profile,paused:false,
        state:{current:['test-wg-000','test-wg-001'],runtime:{loaded_endpoint:'8.8.8.8:51820'},managed:true}};
    if (variant === 'single' || variant === 'transition') {
        status.draft = {...profile, multihop:false};
        status.state.preview = {ranked:[{entry:'test-wg-002',exit:'test-wg-002'}]};
        status.state.pending = variant === 'transition';
        if (variant === 'single') {
            status.active = status.draft;
            status.state.current = ['test-wg-000','test-wg-000'];
        }
    }
    if (variant === 'legacy') {
        status.draft = {...profile};
        delete status.draft.multihop;
        status.active = status.draft;
    }
    if (variant === 'notification') {
        status.active = {...profile,notify_channels:['native']};
        status.state.notifications_only = status.state.pending = true;
        status.state.notifications = {time:1800,event:'test',delivered:['native'],failed:[]};
    }
    if (draft) {
        status.active = null;
        status.paused = true;
        status.state = {pending:true, preview:{ranked:[{entry:'test-wg-000',exit:'test-wg-001'}]}};
    }
    const requests = [];
    let saveError = null, result = {};
    w.$ = {ajax:async request => {
        const endpoint = request.url.slice('/api/mullvadrotator/'.length);
        requests.push({endpoint,method:request.method || 'GET',body:request.data && JSON.parse(request.data)});
        if (endpoint === 'status/index') {
            const response = {ok:true,permissions:{...allRights},inventory:inv,notify_available:['native'],profiles:fresh ? [] : [status],
            settings_fields:['schedule','watchdog','target_ms','retention','preferred_hosts'],
            defaults:{...profile,multihop:false},catalog:{fetched:fresh ? 0 : 1000}, now:2000,...structuredClone(fixture)};
            for (const row of response.profiles) row.state.actions ??= {...activeActions};
            return response;
        }
        const bound = (fixture.profiles || [status]).find(p=>p.id===endpoint.split('/')[2]);
        const scope = bound ? {id:bound.id,rev:bound.rev} : {};
        if (endpoint.startsWith('status/catalog')) return {ok:true,...scope,version:fixture.catalog?.version,fetched:fresh ? 0 : 1000,relays:fresh ? [] :
            Array.from({length:53},(_,n)=>relay(n,n%2?'FR':'DE')),summary:{
                countries:{DE:{total:27,entry:27,exit:0,pairs:702},FR:{total:26,entry:0,exit:26,pairs:0}},
                eu:['DE','FR'],europe:['DE','FR','CH'],pairs:status.draft.multihop === false ? 27 : 702
            }};
        if (endpoint.startsWith('status/history')) return {ok:true,...scope,history:[],records:[],checks:[]};
        if (endpoint === 'settings/installhelper') return {ok:true,job:uuid(26)};
        if (endpoint === 'settings/save') return saveError || {ok:true,id:profile.id};
        if (endpoint === 'status/job/' + uuid(17) && saveError) return {ok:true,status:'error',result:saveError};
        if (endpoint.startsWith('status/job/')) return {ok:true,status:'done',progress:100,result};
        if (endpoint === 'service/measure') {
            result = {'test-wg-002':{ms:30,loss:12,jitter:0.0009999999999994458,time:2000}};
            return {ok:true,job:uuid(20)};
        }
        if (endpoint === 'status/audit' || endpoint === 'settings/record') {
            result = {verified:endpoint === 'settings/record', fingerprint:'test',sources:['192.0.2.10'],findings:[],counters:{7:1}};
            if (variant === 'guard') result.guard_plan = guardPlan;
            if (variant === 'fullGuard') result.guard_plan = fullPlan;
            return {ok:true,job:uuid(14)};
        }
        if (endpoint === 'settings/guard') {
            result = {};
            return {ok:true,job:uuid(17)};
        }
        if (endpoint === 'settings/notifytest') {
            result = {delivered:[], failed:['native']};
            return {ok:true,job:uuid(16)};
        }
        if (endpoint === 'service/rotate') {
            result = {decision:'rescued'};
            return {ok:true,job:uuid(17)};
        }
        if (['service/manual','service/reassign','settings/activate','service/refresh'].includes(endpoint)) return {ok:true,job:uuid(15)};
        if (endpoint === 'status/preview') return {ok:true,job:uuid(12)};
        throw new Error('Unexpected request');
    }};
    for (const script of ['common','mullvad','setup','catalog','routing','index']) w.eval(read('www/js/mullvadrotator/' + script + '.js'));
    await w.mvStart();
    const d = w.document;
    const get = id => d.getElementById('mv_' + id);
    const button = text => [...d.querySelectorAll('button')].find(e => e.textContent === text);
    const submit = (id, value) => {
        const input = get(id);
        input.value = value;
        input.dispatchEvent(new w.Event('change',{bubbles:true}));
    };
    assert.equal(get('msg').textContent,'');
    return {get,d,button,requests,submit,w, error:e => {saveError=e;}};
}
const tick = () => new Promise(resolve => setImmediate(resolve));

function profileSet() {
    return ['Haus','Büro','Studio'].map((name,n) => {
        const p = {...profile,id:uuid(41+n),name,instance:[7,12,16][n],server:uuid([2,8,18][n]),
            peer:uuid([3,9,19][n]),interface:'opt'+[7,12,16][n]};
        return {id:p.id,rev:'revision-'+n,draft:p,active:p,guard:fullPlan,
            state:{managed:true,guard_loaded:true,audit:{verified:true,probe_safe:true}}};
    });
}

async function switchPage(t, lang='en', profiles=profileSet()) {
    const inventory = {...inv,servers:[...inv.servers,server(16,18,19)]};
    const catalog = {fetched:1000,version:'a'.repeat(64)};
    const ui = await page(lang,false,false,'multi',{profiles,inventory,catalog});
    const picker = () => ui.get('toolbar').querySelector('select');
    const select = id => {
        const box = picker();
        box.value = id;
        box.dispatchEvent(new ui.w.Event('change',{bubbles:true}));
    };
    const posts = () => ui.requests.filter(req=>req.method==='POST');
    const rotate = () => ui.button(lang==='de'?'Jetzt rotieren':'Rotate now');
    const mock = ui.w.$.ajax;
    const intercept = handler => {ui.w.$.ajax = async req => handler(req.url.split('/mullvadrotator/')[1],await mock(req));};
    return {...ui,profiles,catalog,picker,select,posts,rotate,intercept};
}

const hybrid = {quantum:true,quantum_suite:'ML-KEM-1024 + HQC-256',matches:true,loaded_endpoint:'8.8.8.1:51820'};

function quantumRow(enabled, requested) {
    return {id:profile.id,rev:'v1',draft:{...profile,quantum:requested},active:{...profile,quantum:enabled},guard:fullPlan,
        state:{managed:true,guard_loaded:true,pending:enabled !== requested,audit:{verified:true,probe_safe:true},
            preview:{rev:'v1',ranked:[{entry:'a',exit:'b'}]}}};
}

module.exports = {page,tick,profileSet,switchPage,hybrid,quantumRow};

// Run using Node's built-in test runner and jsdom. No live firewall, network or browser session.
const {test} = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const {JSDOM} = require('jsdom');
const read = file => fs.readFileSync(path.join(__dirname, '../src/opnsense', file), 'utf8');
const {allRights,activeActions,uuid,profile,badName,relay,server,inv,guardPlan,fullPlan} = require('./browser-fixture.cjs');
const formXML = read('mvc/app/controllers/OPNsense/MullvadRotator/forms/profile.xml');
const volt = read('mvc/app/views/OPNsense/MullvadRotator/index.volt');

async function page(lang = 'en-US', fresh = false, draft = false, variant = 'multi', fixture = {}) {
    // Render only the native profile form's control contract (no fake backend in package).
    const xml = new JSDOM(formXML,{contentType:'text/xml'}).window.document;
    const rows = [...xml.querySelectorAll('field')].map(f => {
        const val = k => f.querySelector(k).textContent;
        const id = val('id');
        const input = val('type') === 'checkbox' ? '<input type="checkbox" id="' + id + '">' :
            val('type') === 'text' ? '<input id="' + id + '">' :
            '<select id="' + id + '"' + (val('type') === 'select_multiple' ? ' multiple' : '') + '></select>';
        return '<tr><td id="control_label_' + id + '"><b>' + val('label') + '</b></td><td>' + input + '</td><td></td></tr>';
    }).join('');
    const form = '<form id="mv_profile_form"><table>' + rows + '</table></form>';
    const rendered = process.env.MV_PAGE_FIXTURE ? fs.readFileSync(process.env.MV_PAGE_FIXTURE, 'utf8') :
        volt.replace(/\{\{ partial\(.*\}\}/, form);
    const theme = '<style>select[multiple] { overflow-y: hidden } summary { display: block }</style>';
    const html = '<html lang="' + lang + '"><head>' + theme + '</head><body>' + rendered + '</body></html>';
    const url = variant === 'notification' ? 'https://test.invalid/ui/mullvadrotator/index?profile=' +
        profile.id + '&section=notifications' : 'https://test.invalid/';
    const {window:w} = new JSDOM(html,{runScripts:'outside-only',url});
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
    t.after(() => ui.w.close());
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

for (const source of ['index','catalog','history']) {
    for (const failed of ['503','timeout']) {
        test('Profile switch fails closed on '+source+' '+failed,async t => {
            const {profiles:[a,b],w,picker,select,posts,rotate,intercept,get,button} = await switchPage(t);
            const pending = Promise.withResolvers();
            const failure = 'status/'+source+(source==='index'?'':'/'+b.id);
            let block = true;
            intercept((path,reply)=>block && path===failure ? pending.promise : reply);
            const previous = rotate();
            select(b.id);
            await tick();
            previous.click();
            get('read_rules').dispatchEvent(new w.MouseEvent('click',{bubbles:true}));
            button('Save draft').dispatchEvent(new w.MouseEvent('click',{bubbles:true}));
            await tick();
            assert.deepEqual(posts(),[]);
            pending.reject(failed==='503'?{status:503}:{status:0,statusText:'timeout'});
            await tick();
            assert.equal(picker().value,a.id);
            assert.equal(get('name').value,a.draft.name);
            assert.ok(button('Retry loading'));
            previous.click();
            get('review').click();
            await tick();
            assert.deepEqual(posts(),[]);
            block=false;
            button('Retry loading').click();
            await tick();
            assert.equal(picker().value,b.id);
            assert.equal(get('name').value,b.draft.name);
            const confirmations = [];
            w.confirm = prompt=>{confirmations.push(prompt);return true;};
            previous.click();
            rotate().click();
            rotate().click();
            await tick();
            assert.equal(confirmations.length,1);
            assert.match(confirmations[0],/Büro.*wg12/);
            assert.deepEqual(posts(),[{endpoint:'service/rotate',method:'POST',body:{id:b.id,rev:b.rev}}]);
        });
    }
}

test('A to B to C ignores older history success and late errors',async t=>{
    for (const fail of [true,false]) {
        const {profiles:[,b,c],picker,select,posts,rotate,intercept,get} = await switchPage(t,'de');
        const pending = Promise.withResolvers();
        let reply;
        intercept((path,data)=>{
            if (path !== 'status/history/'+b.id) return data;
            reply = data;
            return pending.promise;
        });
        select(b.id);
        await tick();
        assert.ok(reply);
        select(c.id);
        await tick();
        assert.equal(get('name').value,c.draft.name);
        if (fail) pending.reject({status:503});
        else pending.resolve(reply);
        await tick();
        assert.equal(get('msg').textContent,'');
        assert.equal(picker().value,c.id);
        assert.equal(get('name').value,c.draft.name);
        rotate().click();
        await tick();
        assert.deepEqual(posts().map(r=>r.body),[{id:c.id,rev:c.rev}]);
    }
});

test('Removed profiles and mixed read revisions cannot bind another tunnel',async t=>{
    for (const cause of ['removed','history','catalog']) {
        const {profiles,picker,select,posts,rotate,intercept,get,button} = await switchPage(t,'de');
        const [a,b] = profiles;
        if (cause === 'removed') profiles.splice(1,1);
        else intercept((path,reply)=>path===('status/'+cause+'/'+b.id)?{...reply,rev:'changed'}:reply);
        select(b.id);
        await tick();
        assert.equal(picker().value,a.id);
        assert.equal(get('name').value,a.draft.name);
        assert.ok(button('Erneut laden'));
        assert.match(get('msg').textContent,cause==='removed'?/existiert nicht/:/geändert/i);
        rotate().click();
        await tick();
        assert.deepEqual(posts(),[]);
    }
});

test('Old confirmations cannot target another profile, revision or view',async t=>{
    for (const scenario of ['profile','reload','section','external']) {
        const {profiles:[a,b],w,get,posts,rotate,select,button} = await switchPage(t,'de');
        const answer = Promise.withResolvers();
        let prompt;
        w.confirm = value=>{prompt=value;return answer.promise;};
        rotate().click();
        assert.match(prompt,/Haus.*wg7/);
        if (scenario==='profile') select(b.id);
        if (scenario==='reload') button('Neu laden').click();
        if (scenario==='section') get('link_profiles').click();
        if (scenario==='external') a.rev = 'new-revision';
        await tick();
        answer.resolve(true);
        await tick();
        assert.deepEqual(posts(),[],scenario);
    }
});

test('Switch cancellation keeps unsaved changes and successful switch needs explicit discard',async t=>{
    const {w,get,select,picker,profiles:[a,b],posts} = await switchPage(t);
    get('name').value = 'edited';
    get('name').dispatchEvent(new w.Event('input'));
    w.confirm=()=>false;
    select(b.id);
    await tick();
    assert.equal(picker().value,a.id);
    assert.equal(get('name').value,'edited');
    w.confirm=()=>true;
    select(b.id);
    await tick();
    assert.equal(picker().value,b.id);
    assert.equal(get('name').value,'Büro');
    assert.deepEqual(posts(),[]);
});

test('Pending notifications allow healthy rotation but explain the repair block and safe apply',async t=>{
    for (const lang of ['de','en']) {
        const rows=profileSet();
        const a=rows[0];
        a.draft={...a.active,notify_channels:['native']};
        Object.assign(a.state,{notifications_only:true,pending:true});
        const {w,get,rotate,posts}=await switchPage(t,lang,rows);
        const reason=lang==='de'?/Reparatur.*Entwurf/i:/repair.*draft/i;
        assert.match(get('switch_status').textContent,reason);
        assert.doesNotMatch(get('switch_status').textContent,/also repairs|wird der Tunnel/);
        assert.match(get('rotation').textContent,lang==='de'?/Benachrichtigungen ohne Tunnelwechsel übernehmen/:/Apply notifications without changing the tunnel/);
        let prompt;
        w.confirm = value=>{prompt=value;return true;};
        rotate().click();
        await tick();
        assert.match(prompt,reason);
        assert.deepEqual(posts().map(r=>r.endpoint),['service/rotate']);
    }
});

test('History 503 never leaves B selected with A controls and a writable Rotate button', async t=>{
    const {w,get,profiles:[a,b],select,picker,posts,rotate,intercept}=await switchPage(t,'de');
    intercept((path,reply)=>path==='status/history/'+b.id ? Promise.reject({status:503}) : reply);
    select(b.id);
    await tick();
    const selected = picker().value;
    rotate().click();
    await tick();
    assert.deepEqual({selected,name:get('name').value,writes:posts()},
        {selected:a.id,name:a.active.name,writes:[]});
    assert.match(get('msg').textContent,/Anfrage fehlgeschlagen/);
});

test('Pending guard recovery permits an audit but no rotation or profile writes', async t=>{
    const rows = profileSet();
    rows[0].state.guard_status = 'unconfirmed';
    const {get,button,rotate,posts}=await switchPage(t,'en',rows);
    rotate()?.click();
    await tick();
    button('Pause').click();
    await tick();
    get('read_rules').click();
    await tick();
    get('schedule').click();
    button('Save draft')?.click();
    await tick();
    assert.deepEqual(posts().map(r=>r.endpoint),['status/audit']);
});

test('Explicit reassignment shows all consequences and posts a single confirmed catalog-bound target',async t=>{
    for (const [lang,multihop] of [['de',true],['en',false]]) {
        const rows=profileSet(), row=rows[0];
        row.active.multihop=multihop;
        row.state.issues=['relay_removed'];
        row.state.reassignment={allowed:true,reason:'relay_removed',catalog:'a'.repeat(64),previous:['old-entry','old-exit']};
        const {w,get,posts,button}=await switchPage(t,lang,rows);
        const confirm=button(lang==='de'?'Ersatz verbindlich zuordnen':'Confirm replacement');
        assert.ok(confirm);
        const [entry,exit]=get('rotation').querySelectorAll('select[aria-label]');
        entry.value='test-wg-002';
        if (multihop) exit.value='test-wg-003';
        let message;
        w.confirm=prompt=>{message=prompt;return false;};
        confirm.click();
        await tick();
        assert.match(message,/Haus.*wg7/);
        assert.match(message,/old-entry/);
        assert.match(message,/test-wg-002/);
        assert.match(message,lang==='de'?/keine automatische Rücknahme/i:/no automatic rollback/i);
        assert.deepEqual(posts(),[]);
        w.confirm=()=>true;
        confirm.click();
        confirm.click();
        await tick();
        assert.deepEqual(posts(),[{method:'POST',endpoint:'service/reassign',body:{
            id:row.id,rev:row.rev,entry:'test-wg-002',...(multihop?{exit:'test-wg-003'}:{}),
            catalog:'a'.repeat(64),confirm:true}}]);
    }
});

test('Unproven ownership or changed catalog blocks reassignment without regular rotation fallback',async t=>{
    for (const cause of ['ownership_unknown','guard','changed']) {
        const rows=profileSet(), row=rows[0];
        row.state.reassignment={allowed:cause!=='ownership_unknown',
            reason:cause==='ownership_unknown'?cause:'relay_identity_changed',catalog:'a'.repeat(64),previous:['old-entry','old-exit']};
        if (cause==='guard') row.state.guard_loaded=false;
        const {w,get,posts,button,rotate}=await switchPage(t,'en',rows);
        const ctl=button('Confirm replacement');
        if (cause==='changed') {
            assert.ok(ctl);
            const [entry,exit]=get('rotation').querySelectorAll('select[aria-label]');
            entry.value='test-wg-002';
            exit.value='test-wg-003';
            w.confirm=()=>{row.state.reassignment.catalog='b'.repeat(64);return true;};
            ctl.click();
            await tick();
        } else {
            assert.ok(!ctl || ctl.disabled);
            assert.match(get('rotation').textContent,cause==='guard'?/kill switch/i:/ownership/i);
        }
        rotate()?.click();
        await tick();
        assert.deepEqual(posts(),[]);
    }
});

test('English UI, initial passive page, no refresh or job on load',async () => {
    const {get,requests,d,w} = await page('en-US',true);
    assert.match(get('overview').textContent,/Choose or create a tunnel/);
    assert.match(get('catalog').textContent,/No validated catalogue/);
    assert.ok(requests.every(r=>r.method === 'GET'));
    assert.equal(d.querySelectorAll('#mv_nav li').length,8);
    w.close();
});

test('Profile and catalogue multi-selects allow vertical scrolling',async () => {
    const {get,w} = await page();
    for (const id of ['source_interfaces','entry_cities','entry_hosts']) {
        assert.equal(w.getComputedStyle(get(id)).overflowY,'auto',id);
    }
    w.close();
});

test('Overview facts pair labels with values and data tables stay locally keyboard scrollable',async t => {
    for (const de of [true,false]) {
        const row = quantumRow(true,true);
        row.state.last_check = {exit_status:'unknown'};
        const {w,get,d} = await page(de?'de':'en',false,false,'multi',{profiles:[row],quantum_available:true});
        t.after(() => w.close());
        const labels = [...get('overview').querySelectorAll('dl dt')];
        const value = label => labels.find(dt=>dt.textContent===label).nextElementSibling;
        assert.equal(value(de?'Quantenresistenz':'Quantum resistance').tagName,'DD');
        assert.equal(value(de?'Handshake-Alter':'Handshake age').textContent,de?'Unbekannt':'Unknown');
        assert.equal(value(de?'Letzte Exit-Prüfung':'Most recent exit check').textContent,de?'Unbekannt':'Unknown');
        for (const panel of ['rotation','catalog','routing','watchdog','history']) {
            const wrapper = get(panel).querySelector('.mv-data .table-responsive');
            assert.equal(wrapper.getAttribute('role'),'region');
            assert.match(wrapper.getAttribute('aria-label'),de?/^Tabelle · /:/^Table · /);
            assert.match(wrapper.previousElementSibling.textContent,de?/seitlich scrollen/:/Scroll sideways/);
            assert.equal(wrapper.tabIndex,0);
            assert.ok(wrapper.querySelector('thead th[scope="col"]'));
        }
        assert.ok(!d.querySelector('#mv .mv-data .mv-data'));
    }
});

test('Optional channels and Mullvad preferences start disabled and save only to the draft',async () => {
    const {get,w,submit,button,requests} = await page();
    for (const name of ['prefer_owned','ram_only','notify_channels_native']) assert.equal(get(name).checked,false);
    assert.equal(get('notify_channels_webhook').disabled,true);
    assert.equal(get('notify_summary').value,'off');
    get('prefer_owned').click();
    get('ram_only').click();
    submit('preferred_hosts','test-wg-005');
    submit('excluded_providers',badName);
    get('notify_channels_native').click();
    submit('notify_summary','daily');
    get('notify_events_rotation').click();
    assert.equal(requests.filter(r => r.method === 'POST').length,0);
    button('Save draft').click();
    await tick();
    const posts = requests.filter(r => r.method === 'POST');
    assert.deepEqual(posts.map(r => r.endpoint),['settings/save']);
    const p = posts[0].body.profile;
    assert.equal(p.prefer_owned && p.ram_only,true);
    assert.deepEqual(p.preferred_hosts,['test-wg-005']);
    assert.deepEqual(p.excluded_providers,[badName]);
    assert.deepEqual(p.notify_channels,['native']);
    assert.deepEqual(p.notify_events,['problem','recovery','rotation']);
    assert.equal(p.notify_summary,'daily');
    w.close();
});

test('Dashboard link selects the specified profile tab and test notices require consent',async () => {
    const {get,w,button,requests} = await page('de-DE',false,false,'notification');
    assert.equal(get('notifications').hidden,false);
    assert.match(get('notifications').textContent,/OPNsense-Statusglocke/);
    w.confirm = () => false;
    button('Testbenachrichtigung senden').click();
    await tick();
    assert.equal(requests.filter(r => r.method === 'POST').length,0);
    w.confirm = () => true;
    button('Testbenachrichtigung senden').click();
    await tick();
    const posts = requests.filter(r => r.method === 'POST');
    assert.deepEqual(posts.map(r => r.endpoint),['settings/notifytest']);
    assert.deepEqual(posts[0].body,{id:profile.id,rev:'v1'});
    assert.match(get('msg').textContent,/Testbenachrichtigung fehlgeschlagen/);
    w.close();
});

test('A pending notification change can be applied without offering a tunnel switch',async () => {
    const {get,button,requests,w} = await page('en-US',false,false,'notification');
    assert.equal(button('Apply rules and switch now'),undefined);
    const apply = [...get('notifications').querySelectorAll('button')].find(
        b => b.textContent === 'Apply notifications without changing the tunnel');
    apply.click();
    await tick();
    assert.deepEqual(requests.filter(r => r.method === 'POST').map(r => r.endpoint),['settings/activate']);
    w.close();
});

test('Disabling scheduled rotation on protected multihop saves once without a review or switch',async t => {
    const row = quantumRow(true,true);
    row.state.runtime = hybrid;
    const {w,get,requests} = await page('de',false,false,'multi',{profiles:[row],quantum_available:true});
    t.after(() => w.close());
    const ajax = w.$.ajax;
    w.$.ajax = async req => {
        const reply = await ajax(req);
        if (req.url.endsWith('/settings/save')) {
            const {rev,...saved} = JSON.parse(req.data).profile;
            Object.assign(row,{rev:'v2',active:saved,draft:saved});
            reply.settings_applied = true;
        }
        return reply;
    };
    const prompts = [];
    w.confirm = prompt => {prompts.push(prompt);return false;};
    get('link_rotation').click();
    const save = get('rotation').querySelector('.mv-save');
    assert.ok(save.disabled);
    get('schedule').click();
    assert.equal(save.textContent,'Einstellungen speichern');
    assert.match(save.parentElement.textContent,/Tunnel bleibt unverändert/);
    get('schedule').click();
    assert.ok(save.disabled);
    get('schedule').click();
    save.click();
    save.click();
    await tick();
    assert.deepEqual(prompts,[]);
    assert.deepEqual(requests.filter(r=>r.method==='POST'),[{endpoint:'settings/save',method:'POST',
        body:{profile:{...profile,quantum:true,schedule:false,rev:'v1'},apply_settings:true}}]);
    assert.match(get('msg').textContent,/ohne Serverwechsel gespeichert/);
    assert.ok(!get('schedule').checked && get('review').hidden && !get('apply'));
    assert.ok(get('rotation').querySelector('.mv-save').disabled);
    assert.match(get('overview').textContent,/Sitzung zugeordnet/);
    assert.match(get('overview').textContent,/Nächste RotationDeaktiviert/);
});

test('A saved schedule draft can be applied directly. Missing confirmation never falls back to activation',async t => {
    const row = {id:profile.id,rev:'v1',draft:{...profile,schedule:false},active:profile,paused:true,
        state:{pending:true,settings_only:true}};
    const {w,get,button,requests} = await page('en',false,false,'multi',{profiles:[row]});
    t.after(() => w.close());
    assert.ok(get('review').hidden && !get('apply'));
    assert.match(get('overview').textContent,/Next rotationPaused/);
    const save = get('overview').querySelector('.mv-save');
    assert.equal(save.textContent,'Save settings');
    assert.ok(!save.disabled && !button('Apply and switch now'));
    save.click();
    await tick();
    assert.deepEqual(requests.filter(r=>r.method==='POST').map(r=>r.endpoint),['settings/save']);
    assert.equal(requests.find(r=>r.method==='POST').body.apply_settings,true);
    assert.ok(get('msg').classList.contains('alert-danger'));
    assert.doesNotMatch(get('msg').textContent,/saved without/i);
});

test('Existing filters, mixed edits and unfinished quantum activation stay on the draft path',async t => {
    for (const reason of ['prior filter','new filter','recovery']) {
        const row = {id:profile.id,rev:'v1',draft:{...profile},active:profile,
            state:{pending:reason !== 'new filter',quantum_pending:reason === 'recovery'}};
        if (reason === 'prior filter') row.draft.entry_countries = ['FR'];
        const {w,get,button,requests} = await page('en',false,false,'multi',{profiles:[row]});
        t.after(() => w.close());
        get('watchdog').querySelector('label').click();
        assert.ok(get('watchdog_field').checked);
        if (reason === 'new filter') {
            assert.ok(button('Save settings'));
            get('different_countries').click();
        }
        assert.ok(!button('Save settings'),reason);
        button('Save draft').click();
        await tick();
        const posts = requests.filter(r=>r.method==='POST');
        assert.deepEqual(posts.map(r=>r.endpoint),['settings/save']);
        assert.ok(!('apply_settings' in posts[0].body));
    }
});

test('Settings mixed with notification changes still require explicit confirmation without a switch',async t => {
    const row = {id:profile.id,rev:'v1',draft:{...profile,schedule:false,notify_channels:['native']},active:profile,
        state:{pending:true,settings_with_notifications:true}};
    const {w,get,button,requests} = await page('en',false,false,'multi',{profiles:[row]});
    t.after(() => w.close());
    assert.ok(get('review').hidden && !get('apply') && !button('Save settings'));
    const apply = button('Apply settings and notifications without changing the tunnel');
    w.confirm = () => false;
    apply.click();
    await tick();
    assert.ok(requests.every(r=>r.method==='GET'));
    w.confirm = () => true;
    apply.click();
    await tick();
    assert.deepEqual(requests.filter(r=>r.method==='POST').map(r=>r.endpoint),['settings/activate']);
});

test('German UI, escaping, scoped peers, no substitution on instance switch',async () => {
    const {get,submit,d,w} = await page('de-DE');
    assert.match(get('link_overview').textContent,/Übersicht/);
    assert.match(get('profiles').textContent,/allein routet keine Clients/);
    assert.match(get('catalog').textContent,/<img/);
    assert.equal(d.querySelectorAll('img').length,0);
    assert.equal(get('server').value,uuid(2));
    assert.deepEqual([...get('peer').options].map(o=>o.value),['',uuid(3)]);
    submit('server',uuid(8));
    assert.equal(get('peer').value,'');
    assert.deepEqual([...get('peer').options].map(o=>o.value),['',uuid(9)]);
    assert.equal(get('interface').value,'');
    assert.equal(get('gateway4').value,'');
    w.close();
});

test('Country selections persist across search and pages, typed JSON, no activation',async () => {
    const {get,button,requests,d,w} = await page();
    get('link_catalog').click();
    d.querySelector('[aria-label="Entry · FR · France"]').click();
    button('Next').click();
    assert.match(get('catalog').querySelector('.table-responsive:last-child:not(.mv-grid)').textContent,/test-wg-025/);
    const search = d.querySelector('input[aria-label="Search relays"]');
    search.value = 'wg-052';
    search.dispatchEvent(new w.Event('input'));
    assert.equal(get('catalog').querySelector('.table-responsive:last-child:not(.mv-grid) tbody').rows.length,1);
    get('different_countries').click();
    button('Save draft').click();
    await tick();
    const post = requests.filter(r => r.method === 'POST');
    assert.equal(post.length,1);
    assert.equal(post[0].endpoint,'settings/save');
    assert.deepEqual(post[0].body.profile.entry_countries,['DE','FR']);
    assert.equal(post[0].body.profile.different_countries,false);
    assert.equal(post[0].body.profile.rev,'v1');
    assert.equal(post[0].body.profile.instance,7);
    w.close();
});

test('Worldwide saves both roles, checks the saved revision and waits for explicit activation',async t => {
    const european = {...profile,entry_countries:['DE','FR','CH'],exit_countries:['DE','FR','CH']};
    const row = {id:profile.id,rev:'v1',draft:european,active:european,state:{pending:false}};
    const {get,button,w,requests} = await page('de',false,false,'multi',{profiles:[row]});
    t.after(() => w.close());
    const ajax = w.$.ajax;
    w.$.ajax = async req => {
        const reply = await ajax(req);
        if (req.url.endsWith('/settings/save')) {
            const {rev,...saved} = JSON.parse(req.data).profile;
            assert.equal(rev,'v1');
            Object.assign(row,{rev:'v2',draft:saved,state:{pending:true}});
        }
        if (req.url.endsWith('/status/audit')) row.state.audit = {verified:true,errors:false,probe_safe:true};
        if (req.url.endsWith('/status/preview')) row.state.preview = {rev:row.rev,ranked:[{entry:'a',exit:'b'}]};
        return reply;
    };
    const posts = () => requests.filter(r=>r.method === 'POST');
    get('link_catalog').click();
    assert.ok(!button('Weltweit').closest('[hidden],details'));
    w.confirm = () => false;
    button('Weltweit').click();
    await tick();
    assert.equal(get('dirty').textContent,'');
    w.confirm = () => true;
    button('Weltweit').click();
    await tick();
    assert.equal(button('Speichern und prüfen').disabled,false);
    const save = button('Speichern und prüfen');
    save.click();
    save.click();
    await tick();
    assert.deepEqual(posts().map(r=>r.endpoint),['settings/save','status/audit','status/preview']);
    assert.deepEqual(posts().slice(1).map(r=>r.body.rev),['v2','v2']);
    assert.deepEqual(row.draft.entry_countries,['DE','FR']);
    assert.deepEqual(row.draft.exit_countries,['DE','FR']);
    assert.equal(get('rotation').hidden,false);
    assert.match(get('dirty').textContent,/gespeichert/);
    assert.ok(get('review').hidden);
    assert.ok(!button('Jetzt rotieren'));
    assert.ok(button('Entwurf speichern').disabled);
    button('Entwurf speichern').click();
    assert.equal(posts().length,3);
    const apply = button('Übernehmen und wechseln');
    assert.equal(apply.disabled,false);
    w.confirm = () => false;
    apply.click();
    await tick();
    assert.equal(posts().length,3);
    w.confirm = () => true;
    apply.click();
    await tick();
    assert.equal(posts().length,4);
    assert.equal(posts().at(-1).endpoint,'settings/activate');
    assert.equal(posts().at(-1).body.rev,'v2');
});

test('Reopened pending filters offer review and explain missing routing evidence',async t => {
    const row = {id:profile.id,rev:'v1',draft:profile,active:{...profile,entry_countries:['FR']},
        state:{pending:true,preview:{ranked:[{entry:'a',exit:'b'}]}}};
    const {get,button,w,requests} = await page('en',false,false,'multi',{profiles:[row]});
    t.after(() => w.close());
    assert.equal(button('Save draft').disabled,true);
    assert.ok(!button('Rotate now'));
    row.state.audit = {verified:false,errors:false,probe_safe:true};
    button('Review draft').click();
    await tick();
    assert.equal(get('rotation').hidden,false);
    assert.match(get('rotation').textContent,/manual review/i);
    assert.ok(button('Apply and switch now').disabled);
    assert.ok(!get('review').hidden);
    assert.deepEqual(requests.filter(r=>r.method==='POST').map(r=>r.endpoint),['status/audit','status/preview']);
});

test('Review cannot bypass an unsafe probe, stale preview or concurrent change',async t => {
    for (const reason of ['probe','stale','concurrent']) {
        const row = {id:profile.id,rev:'v1',draft:profile,active:{...profile,entry_countries:['FR']},
            state:{pending:true,audit:{verified:true,probe_safe:reason !== 'probe'},
                preview:{rev:reason === 'stale' ? 'v0' : 'v1',ranked:[{entry:'a',exit:'b'}]}}};
        const {get,button,w,requests} = await page('en',false,false,'multi',{profiles:[row]});
        t.after(() => w.close());
        if (reason === 'concurrent') row.rev = 'v2';
        button('Review draft').click();
        await tick();
        assert.ok(button('Apply and switch now').disabled,reason);
        assert.ok(!requests.some(r=>r.endpoint === 'settings/activate'));
        if (reason === 'probe') assert.match(get('rotation').textContent,/Missing probe path/);
        if (reason === 'concurrent') assert.match(get('msg').textContent,/changed/i);
    }
});

for (const failure of ['audit','preview']) {
    test('Failed ' + failure + ' cannot offer a switch based on an earlier review',async t => {
        const row = {id:profile.id,rev:'v1',draft:profile,active:{...profile,entry_countries:['FR']},
            state:{pending:true,audit:{verified:true,probe_safe:true},preview:{rev:'v1',ranked:[{entry:'a',exit:'b'}]}}};
        const {get,button,w,requests} = await page('en',false,false,'multi',{profiles:[row]});
        t.after(() => w.close());
        const ajax = w.$.ajax;
        w.$.ajax = async req => {
            const response = await ajax(req);
            return req.url.endsWith('/status/' + failure) ? {ok:false,error:'busy'} : response;
        };
        assert.equal(get('apply').disabled,false);
        button('Review draft').click();
        await tick();
        assert.match(get('msg').textContent,/Job already running/);
        assert.equal(get('review').hidden,false);
        assert.equal(get('apply').disabled,true);
        assert.doesNotMatch(get('rotation').textContent,/Checks passed/);
        assert.deepEqual(requests.filter(r=>r.method==='POST').map(r=>r.endpoint),
            failure === 'audit' ? ['status/audit'] : ['status/audit','status/preview']);
    });
}

test('Country exceptions keep individual controls visible and unchanged filters keep the review', async t => {
    const saved = {...profile,entry_countries:['DE','FR'],exit_countries:['DE','FR']};
    const row = {id:profile.id,rev:'v1',draft:saved,active:profile,state:{pending:true}};
    const {get,button,submit,w,requests} = await page('en',false,false,'multi',{profiles:[row]});
    t.after(() => w.close());
    get('link_catalog').click();
    const shared = button('Worldwide').parentElement;
    const individual = get('catalog').querySelector('.mv-grid').closest('details');
    assert.ok(!shared.hidden && !individual.open);
    assert.equal(w.getComputedStyle(individual.querySelector('summary')).display,'list-item');
    button('Worldwide').click();
    await tick();
    assert.ok(button('Save and review').disabled);
    assert.ok(!get('review').hidden);
    submit('exit_mode','exclude');
    assert.ok(shared.hidden && individual.open);
    assert.ok(get('review').hidden);
    submit('exit_mode','include');
    assert.ok(!shared.hidden);
    const block = individual.querySelector('[aria-label="Exclude both · DE · Germany"]');
    block.click();
    assert.ok(shared.hidden && individual.open);
    block.click();
    assert.ok(button('Save and review').disabled && !get('review').hidden);
    assert.ok(requests.every(r=>r.method === 'GET'));
});

test('Preview double-click produces only one read-only job',async () => {
    const {get,button,requests,w} = await page();
    get('link_rotation').click();
    const preview = button('Preview');
    preview.click();
    preview.click();
    await tick();
    assert.deepEqual(requests.filter(r=>r.method === 'POST').map(r=>r.endpoint),['status/preview']);
    assert.ok(requests.some(r=>r.endpoint === 'status/job/' + uuid(12)));
    assert.ok(!button('Apply rules and switch now'));
    w.close();
});

test('Validation errors shown at field. No POST on cancelled rotation.',async () => {
    const {get,button,error,requests,w} = await page();
    w.confirm = () => false;
    button('Rotate now').click();
    await tick();
    assert.ok(!requests.some(r=>r.method === 'POST'));
    error({ok:false,error:'invalid',fields:{gateway4:'required'}});
    get('schedule').click();
    button('Save settings').click();
    await tick();
    assert.equal(get('gateway4').getAttribute('aria-invalid'),'true');
    assert.equal(get('profiles').hidden,false);
    assert.match(get('msg').textContent,/Required/);
    w.close();
});

test('Read-only audit does not activate. Manual evidence sent only via the record endpoint.',async () => {
    const {get,button,w,d,requests} = await page('en-US',false,true);
    assert.equal(get('ipv6').value,'block');
    assert.equal(get('routing').querySelector('[aria-label="IP"]').options.length,2);
    assert.match(get('routing').textContent,/IPv6 any/);
    assert.match(get('routing').textContent,/ -6 /);
    const activate = () => button('Apply rules and switch now');
    assert.ok(activate().disabled);
    get('link_routing').click();
    button('Read rules and start 10-minute window').click();
    await tick();
    assert.ok(activate().disabled);
    assert.match(get('routing').textContent,/192.0.2.10/);
    const scenario = d.querySelector('#mv_routing [aria-label="Scenario"]');
    scenario.value = 'review';
    scenario.dispatchEvent(new w.Event('change'));
    d.querySelector('#mv_routing [aria-label="Result"]').value = 'passed';
    button('Record observation').click();
    await tick();
    const writes = requests.filter(r=>r.method === 'POST');
    assert.deepEqual(writes.map(r=>r.endpoint),['status/audit','settings/record']);
    assert.equal(writes[1].body.record.fingerprint,'test');
    assert.equal(writes[1].body.record.device,'admin');
    assert.equal(writes[1].body.record.family,4);
    assert.equal(activate().disabled,false);
    w.close();
});

test('IPv4 only requires explicit selection and clears obsolete IPv6 bindings in the draft',async () => {
    const tunnel = {...profile,ipv6:'tunnel',alias6:'CLIENTS6',gateway6:uuid(6)};
    const row = {id:profile.id,rev:'v1',draft:tunnel,active:tunnel,state:{}};
    const {get,submit,button,requests,w} = await page('de-DE',false,false,'multi',{profiles:[row]});
    assert.equal(get('alias6').value,'CLIENTS6');
    assert.equal(get('gateway6').value,uuid(6));
    submit('ipv6','ipv4_only');
    assert.match(get('profiles').textContent,/IPv6.*weder gefiltert noch geprüft.*VPN umgehen/);
    assert.doesNotMatch(get('watchdog').textContent,/IPv6|2606:4700/);
    for (const id of ['alias6','gateway6']) {
        assert.equal(get(id).value,'');
        assert.ok(get(id).disabled && get(id).closest('tr').hidden);
    }
    submit('ipv6','block');
    assert.match(get('watchdog').textContent,/IPv6/);
    assert.ok(!get('alias6').disabled && !get('alias6').closest('tr').hidden);
    assert.equal(get('gateway6').value,'');
    assert.doesNotMatch(get('profiles').textContent,/VPN umgehen/);
    submit('ipv6','ipv4_only');
    button('Entwurf speichern').click();
    await tick();
    const posts = requests.filter(r=>r.method === 'POST');
    assert.deepEqual(posts.map(r=>r.endpoint),['settings/save']);
    assert.deepEqual(posts[0].body.profile,{...tunnel,rev:'v1',ipv6:'ipv4_only',alias6:'',gateway6:''});
    assert.equal(get('gateway6').disabled,false);
    w.close();
});

test('IPv4-only review excludes IPv6 rules and probes, retains the guard and requires explicit evidence',async () => {
    const row = {id:profile.id,rev:'v1',draft:{...profile,ipv6:'ipv4_only'},paused:true,guard:guardPlan,
        state:{guard_loaded:true,preview:{ranked:[{entry:'test-wg-000',exit:'test-wg-001'}]}}};
    const {get,w,button,requests} = await page('en-US',false,true,'multi',{profiles:[row]});
    for (const id of ['profiles','overview','routing']) {
        assert.match(get(id).textContent,/IPv6.*neither filtered nor checked.*bypass the VPN/);
        assert.doesNotMatch(get(id).textContent,/both families/);
    }
    assert.ok(get('gateway6').disabled && get('alias6').disabled);
    assert.match(get('guard').textContent,/Rules loaded.*192\.0\.2\.10/);
    const panel = get('routing');
    assert.match(panel.textContent,/IPv4 any/);
    assert.match(panel.textContent,/ -4 /);
    assert.doesNotMatch(panel.textContent,/IPv6 any|IPv6  CLIENTS| -6 /);
    const field = name => panel.querySelector('[aria-label="' + name + '"]');
    assert.deepEqual([...field('IP').options].map(o=>o.value),['4']);
    button('Read rules and start 10-minute window').click();
    await tick();
    assert.ok(button('Apply rules and switch now').disabled);
    field('Scenario').value = 'review';
    field('Scenario').dispatchEvent(new w.Event('change'));
    field('Result').value = 'passed';
    w.confirm = () => false;
    button('Record observation').click();
    await tick();
    const posts = () => requests.filter(r=>r.method === 'POST');
    assert.deepEqual(posts().map(r=>r.endpoint),['status/audit']);
    w.confirm = () => true;
    button('Record observation').click();
    await tick();
    assert.deepEqual(posts().map(r=>r.endpoint),['status/audit','settings/record']);
    assert.equal(posts()[1].body.record.family,4);
    assert.match(panel.textContent,/Recorded for IPv4/);
    let prompt;
    w.confirm = text => {prompt = text; return false;};
    button('Apply rules and switch now').click();
    await tick();
    assert.match(prompt,/IPv6.*bypass the VPN/);
    assert.equal(posts().length,2);
    w.close();
});

test('Preset requires confirmation and copy preserves the chosen countries',async () => {
    const {get,requests,button,w} = await page();
    get('link_catalog').click();
    assert.ok(button('Europe').closest('[hidden]'));
    const entryEurope = [...get('catalog').querySelectorAll('details[open] button')].find(b => b.textContent === 'Europe');
    let preview;
    w.confirm = note => {preview=note;return false;};
    entryEurope.click();
    await tick();
    assert.match(preview,/CH · Switzerland/);
    assert.equal(get('dirty').textContent,'');
    w.confirm = () => true;
    entryEurope.click();
    await tick();
    button('Copy entry selection').click();
    await tick();
    button('Save draft').click();
    await tick();
    const {profile} = requests.find(r=>r.endpoint==='settings/save').body;
    assert.deepEqual(profile.entry_countries,['CH','DE','FR']);
    assert.deepEqual(profile.exit_countries,profile.entry_countries);
    w.close();
});

test('Active WAN entry probe results are labelled separately from previews',async () => {
    const row = {id:profile.id,rev:'v1',draft:profile,state:{preview:{ranked:[
        {entry:'test-wg-000',exit:'test-wg-001',jitter:0.0009999999999994458,entry_ms:12.3456789}
    ]}}};
    const catalog = {fetched:1000,version:'a'.repeat(64)};
    const {get,button,requests,w} = await page('en-US',false,false,'multi',{profiles:[row],catalog});
    get('link_rotation').click();
    assert.match(get('rotation').textContent,/12\.346 ms.*0\.001 ms/);
    button('Actively measure entries over WAN').click();
    await tick();
    assert.match(get('rotation').textContent,/Active WAN measurements/);
    assert.match(get('rotation').textContent,/test-wg-002.*30 ms.*0\.001 ms/);
    assert.doesNotMatch(get('rotation').textContent,/0\.000999/);
    assert.deepEqual(requests.filter(r=>r.method === 'POST').map(r=>r.endpoint),['service/measure']);
    w.close();
});

async function wanView(t,lang='en') {
    const ui = await switchPage(t,lang);
    ui.get('link_rotation').click();
    const measure = () => ui.button(lang==='de'?'Entries aktiv über WAN messen':'Actively measure entries over WAN');
    const reload = () => ui.button(lang==='de'?'Neu laden':'Reload');
    const rows = () => [...ui.get('rotation').querySelectorAll('tbody tr')]
        .filter(row => row.cells[0]?.textContent === 'test-wg-002')
        .map(row => row.cells[2]?.textContent);
    const catalogs = () => ui.requests.filter(req=>req.endpoint.startsWith('status/catalog/')).length;
    async function perform(button) {
        const reads = catalogs(), posts = ui.posts().length;
        const measuring = button === measure();
        button.click();
        await tick();
        assert.ok(!ui.get('msg').classList.contains('alert-danger'),ui.get('msg').textContent);
        assert.equal(catalogs(),reads+1);
        assert.deepEqual(ui.posts().slice(posts).map(p=>p.endpoint),measuring?['service/measure']:[]);
    }
    return {...ui,measure,reload,rows,perform};
}

for (const timing of ['manual','automatic']) {
    test('WAN table drops a removed entry on '+timing+' reload',async t=>{
        const ui = await wanView(t,timing==='manual'?'de':'en');
        let removed = false;
        ui.intercept((path,reply)=>{
            if (timing==='automatic' && path.startsWith('status/job/')) {
                assert.equal(reply.result['test-wg-002'].ms,30);
                ui.catalog.version = 'b'.repeat(64);
            }
            if (path.startsWith('status/catalog/') && reply.version==='b'.repeat(64)) {
                const count = reply.relays.length;
                reply.relays = reply.relays.filter(r=>r.hostname!=='test-wg-002');
                removed = count===reply.relays.length+1;
            }
            return reply;
        });
        await ui.perform(ui.measure());
        if (timing==='manual') {
            assert.deepEqual(ui.rows(),['30 ms']);
            ui.catalog.version = 'b'.repeat(64);
            await ui.perform(ui.reload());
        }
        assert.ok(removed);
        assert.deepEqual(ui.rows(),[]);
        assert.equal(ui.posts().length,1);
    });
}

test('WAN rows survive a consistent reload, but never a profile or revision change',async t=>{
    const ui = await wanView(t);
    const [a,b] = ui.profiles;
    await ui.perform(ui.measure());
    await ui.perform(ui.reload());
    assert.deepEqual(ui.rows(),['30 ms']);
    a.rev = 'different';
    await ui.perform(ui.reload());
    assert.deepEqual(ui.rows(),[]);
    await ui.perform(ui.measure());
    assert.deepEqual(ui.rows(),['30 ms']);
    b.rev = a.rev;
    for (const profile of [b,a]) {
        ui.select(profile.id);
        await tick();
        assert.equal(ui.picker().value,profile.id);
        assert.deepEqual(ui.rows(),[]);
    }
    assert.equal(ui.posts().length,2);
});

for (const cause of ['version','missing version','address','inactive','excluded','empty']) {
    test('WAN row requires the original eligible relay and catalogue on reload · '+cause,async t=>{
        const ui = await wanView(t);
        await ui.perform(ui.measure());
        assert.deepEqual(ui.rows(),['30 ms']);
        // A key change alters the digest even though the public response omits keys.
        if (cause==='version') ui.catalog.version = 'b'.repeat(64);
        if (cause==='missing version') delete ui.catalog.version;
        ui.intercept((path,reply)=>{
            if (path.startsWith('status/catalog/')) {
                const row = reply.relays.find(r=>r.hostname==='test-wg-002');
                if (cause==='address') row.ipv4_addr_in = '192.0.2.201';
                if (cause==='inactive') row.active = false;
                if (cause==='excluded') row.entry_reasons = ['country_filter'];
                if (cause==='empty') reply.relays = [];
            }
            return reply;
        });
        await ui.perform(ui.reload());
        assert.deepEqual(ui.rows(),[]);
        if (cause==='missing version') assert.equal(ui.measure().disabled,true);
    });
}

test('WAN request binds the saved revision and catalogue and avoids a stale preflight',async t=>{
    const ui = await wanView(t);
    const {id,rev} = ui.profiles[0];
    await ui.perform(ui.measure());
    assert.deepEqual(ui.posts()[0].body,{id,rev,catalog:ui.catalog.version});
    ui.catalog.version = 'b'.repeat(64);
    ui.measure().click();
    await tick();
    assert.equal(ui.posts().length,1);
    assert.deepEqual(ui.rows(),[]);
    assert.ok(ui.get('msg').classList.contains('alert-danger'));
});

test('WAN result cannot survive a failed reload and reappear on retry',async t=>{
    for (const cause of ['mixed','abort','visible']) {
        const ui = await wanView(t);
        if (cause==='visible') {
            await ui.perform(ui.measure());
            assert.deepEqual(ui.rows(),['30 ms']);
        }
        let fail = true;
        ui.intercept((path,reply)=>{
            if (fail && path.startsWith('status/catalog/')) {
                if (cause!=='mixed') throw {status:0,statusText:'abort'};
                reply.version = 'b'.repeat(64);
            }
            return reply;
        });
        (cause==='visible'?ui.reload():ui.measure()).click();
        await tick();
        assert.deepEqual(ui.rows(),[]);
        assert.ok(ui.get('msg').classList.contains('alert-danger'));
        fail = false;
        await ui.perform(ui.button('Retry loading'));
        assert.deepEqual(ui.rows(),[]);
        assert.equal(ui.posts().length,1);
    }
});

test('Aborted WAN polling and superseded auto-reload cannot populate a later view',async t=>{
    const ui = await wanView(t,'de');
    const delayed = Promise.withResolvers();
    let runs = 0, pending;
    ui.intercept((path,reply)=>{
        if (path.startsWith('status/job/')) {
            runs++;
            if (runs===1) throw {status:0,statusText:'abort'};
            reply.result['test-wg-002'].ms = 10*runs;
        }
        if (runs===2 && !pending && path.startsWith('status/history/')) {
            pending = reply;
            return delayed.promise;
        }
        return reply;
    });
    ui.measure().click();
    await tick();
    assert.deepEqual(ui.rows(),[]);
    assert.ok(ui.get('msg').classList.contains('alert-danger'));
    ui.measure().click();
    await tick();
    assert.ok(pending);
    await ui.perform(ui.reload());
    assert.deepEqual(ui.rows(),[]);
    await ui.perform(ui.measure());
    delayed.resolve(pending);
    await tick();
    assert.deepEqual(ui.rows(),['30 ms']);
    assert.deepEqual(ui.posts().map(p=>p.endpoint),Array(3).fill('service/measure'));
});

test('New profiles default to one relay on UDP 51820, legacy profiles keep multihop',async () => {
    const {get,w} = await page('de-DE',true);
    assert.equal(get('schedule').checked,false);
    assert.equal(get('multihop').checked,false);
    assert.match(get('profiles').textContent,/Single-Hop · UDP 51820/);
    assert.equal(get('different_countries'),null);
    get('multihop').click();
    assert.equal(get('different_countries').checked,true);
    w.close();
    const legacy = await page('en-US',false,false,'legacy');
    assert.equal(legacy.get('schedule').checked,true);
    assert.equal(legacy.get('multihop').checked,true);
    assert.ok(legacy.get('exit_mode'));
    legacy.w.close();
});

const hybrid = {quantum:true,quantum_suite:'ML-KEM-1024 + HQC-256',matches:true,loaded_endpoint:'8.8.8.1:51820'};

test('Quantum resistance is optional, requires the helper and edits only the draft for either mode',async t => {
    const fresh = await page('de',true);
    t.after(() => fresh.w.close());
    assert.equal(fresh.get('quantum').checked,false);
    assert.ok(fresh.get('quantum').disabled);
    assert.match(fresh.get('profiles').textContent,/Quantenresistenz.*FreeBSD/);
    assert.ok(fresh.get('quantum_hint').textContent.includes(hybrid.quantum_suite));
    for (const variant of ['single','multi']) {
        const {get,w,button,requests} = await page('en',false,false,variant,{quantum_available:true});
        t.after(() => w.close());
        const checkbox = get('quantum');
        assert.ok(!checkbox.disabled && !checkbox.checked);
        checkbox.click();
        assert.match(get('overview').textContent,/Draft mode.*Quantum resistance required/);
        assert.ok(get('quantum_hint').textContent.includes(hybrid.quantum_suite));
        assert.equal(get('quantum_hint').textContent.includes('1280 bytes'),variant === 'multi');
        assert.ok(!get('overview').textContent.includes(hybrid.quantum_suite));
        assert.match(get('catalog').textContent,/Save to compute eligibility/);
        assert.match(get('profiles').textContent,/experimental/i);
        assert.ok(!requests.some(r=>r.method === 'POST'));
        button('Save draft').click();
        await tick();
        const posts = requests.filter(r=>r.method === 'POST');
        assert.deepEqual(posts.map(r=>r.endpoint),['settings/save']);
        assert.equal(posts[0].body.profile.quantum,true);
        assert.equal(posts[0].body.profile.multihop,variant === 'multi');
        assert.ok(!('mtu' in posts[0].body.profile));
    }
});

function quantumRow(enabled, requested) {
    return {id:profile.id,rev:'v1',draft:{...profile,quantum:requested},active:{...profile,quantum:enabled},guard:fullPlan,
        state:{managed:true,guard_loaded:true,pending:enabled !== requested,audit:{verified:true,probe_safe:true},
            preview:{rev:'v1',ranked:[{entry:'a',exit:'b'}]}}};
}

test('Quantum overview distinguishes a current hybrid session from a draft, history and legacy sessions',async t => {
    for (const [lang, label] of [['de','Sitzung zugeordnet'],['en','Session matched']]) {
        for (const runtime of [hybrid, undefined, {quantum:true}, {...hybrid,quantum:false},
            {...hybrid,quantum_suite:'ML-KEM-1024'}, {...hybrid,matches:false}]) {
            const row = quantumRow(true,true);
            row.state.runtime = runtime;
            row.state.last_check = {verified:true, runtime:hybrid};
            const {w,get} = await page(lang,false,false,'multi',{profiles:[row],quantum_available:true});
            t.after(() => w.close());
            const text = get('overview').textContent;
            assert.equal(text.includes(label),runtime === hybrid);
            assert.equal(text.includes(hybrid.quantum_suite),runtime === hybrid);
            if (!runtime) assert.ok(!text.includes(hybrid.loaded_endpoint));
        }
    }
});

test('Install helper requires permission, signed feed and a missing helper',async t => {
    for (const fixture of [{},{quantum_installable:false},{quantum_installable:'true'},
        {quantum_installable:true,quantum_available:true}]) {
        const {get,w,button,requests} = await page('en',true,false,'single',fixture);
        t.after(() => w.close());
        assert.ok(!button('Install helper'));
        if (!fixture.quantum_available) {
            assert.match(get('quantum_hint').textContent,/signed SsakalisPlugins/);
            assert.match(get('quantum_hint').textContent,/manually/);
        }
        assert.ok(requests.every(r=>r.method==='GET'));
    }
});

test('Install helper confirms a fixed request, preserves unsaved fields and never enables the option',async t => {
    for (const fresh of [false,true]) {
        const fixture = {quantum_available:false,quantum_installable:true};
        const {get,w,button,requests} = await page('de',fresh,false,'multi',fixture);
        t.after(() => w.close());
        const posts = () => requests.filter(r=>r.method==='POST');
        const old = button('Hilfsprogramm installieren');
        assert.ok(old && get('quantum').disabled);
        get('multihop').click();
        old.click();
        await tick();
        assert.equal(posts().length,0);
        get('name').value = 'Test 3';
        get('name').dispatchEvent(new w.Event('input'));
        const install = button('Hilfsprogramm installieren');
        let prompt;
        w.confirm = text => {prompt=text;return false;};
        install.click();
        await tick();
        assert.match(prompt,/mullvad-rotator-pq/);
        assert.match(prompt,/SsakalisPlugins/);
        assert.equal(posts().length,0);
        const ajax = w.$.ajax;
        w.$.ajax = async req => {
            if (req.url.endsWith('/status/job/' + uuid(26))) fixture.quantum_available = true;
            return ajax(req);
        };
        w.confirm = () => true;
        install.click();
        install.click();
        await tick();
        assert.deepEqual(posts(),[{endpoint:'settings/installhelper',method:'POST',body:{confirm:true}}]);
        assert.equal(requests.at(-1).endpoint,'status/index');
        assert.ok(!button('Hilfsprogramm installieren'));
        assert.ok(!get('quantum').disabled && !get('quantum').checked);
        assert.equal(get('name').value,'Test 3');
        assert.equal(get('multihop').checked,fresh);
        assert.match(get('dirty').textContent,/Ungespeicherte/);
        assert.match(get('msg').textContent,/installiert/);
    }
});

test('Install helper reports job failures and verifies availability before declaring success',async t => {
    for (const [failure,expected] of [['quantum_repo',/SsakalisPlugins/],['quantum_conflict',/existing file/],
        ['quantum_install',/installation failed/i],['forbidden',/Permission denied/],[null,/could not confirm/i]]) {
        const {get,w,button,requests} = await page('en',true,false,'single',{quantum_available:false,quantum_installable:true});
        t.after(() => w.close());
        const ajax = w.$.ajax;
        w.$.ajax = async req => {
            const result = await ajax(req);
            if (failure === 'forbidden' && req.url.endsWith('/settings/installhelper')) return {ok:false,error:failure};
            if (failure && req.url.endsWith('/status/job/' + uuid(26))) return {ok:true,status:'error',error:failure};
            return result;
        };
        button('Install helper').click();
        await tick();
        assert.match(get('msg').textContent,expected);
        assert.ok(get('quantum').disabled && !get('quantum').checked);
        assert.deepEqual(requests.filter(r=>r.method==='POST').map(r=>r.endpoint),['settings/installhelper']);
    }
});

test('Quantum activation checks prerequisites and confirms the consequences before switching',async t => {
    for (const failure of ['helper','basic','unloaded',null]) {
        const row = quantumRow(false,true);
        if (failure === 'basic') row.guard = guardPlan;
        if (failure === 'unloaded') row.state.guard_loaded = false;
        const {get,w,requests} = await page('de',false,false,'multi',{profiles:[row],quantum_available:failure !== 'helper'});
        t.after(() => w.close());
        let prompt;
        w.confirm = text => {prompt=text;return false;};
        assert.equal(get('apply').disabled,!!failure);
        get('apply').click();
        if (failure) {
            assert.equal(prompt,undefined);
            assert.match(get('decision').textContent,failure === 'helper' ? /FreeBSD/ : /Kill Switch/);
        } else {
            assert.match(prompt,/Multihop.*Quantenresistenz/);
            assert.match(prompt,/gesperrt/);
            assert.match(prompt,/MTU.*1280 Byte/);
        }
        assert.ok(!requests.some(r=>r.method === 'POST'));
    }
});

test('Missing helper preserves requested protection and still allows an explicit downgrade',async t => {
    const row = quantumRow(true,true);
    row.state.last_check = {runtime:{quantum:true}};
    const {get,w,button,requests} = await page('en',false,false,'multi',{profiles:[row]});
    t.after(() => w.close());
    assert.ok(get('quantum').checked && !get('quantum').disabled);
    assert.match(get('overview').textContent,/FreeBSD/);
    assert.doesNotMatch(get('overview').textContent,/Session matched/);
    assert.ok(!button('Disable kill switch') && !button('Release current connection') && !button('Release with baseline'));
    get('quantum').click();
    assert.ok(get('quantum').disabled && !get('quantum').checked);
    button('Save draft').click();
    await tick();
    assert.equal(requests.find(r=>r.endpoint==='settings/save').body.profile.quantum,false);
    const off = quantumRow(true,false);
    off.state.runtime = hybrid;
    const ui = await page('en',false,false,'multi',{profiles:[off]});
    t.after(() => ui.w.close());
    assert.match(ui.get('overview').textContent,/Session matched/);
    let prompt;
    ui.w.confirm = text => {prompt=text;return false;};
    ui.get('apply').click();
    assert.match(prompt,/Disable quantum resistance/);
    assert.match(prompt,/original tunnel MTU/);
    assert.ok(!ui.requests.some(r=>r.method==='POST'));
});

test('Leaving protected multihop explains MTU restoration without changing the tunnel',async t => {
    const row = quantumRow(true,true);
    row.state.pending = true;
    row.draft.multihop = false;
    const {w,get,requests} = await page('de',false,false,'multi',{profiles:[row],quantum_available:true});
    t.after(() => w.close());
    let prompt;
    w.confirm = text => {prompt=text;return false;};
    get('apply').click();
    assert.match(prompt,/ursprüngliche Tunnel-MTU/);
    assert.doesNotMatch(prompt,/1280/);
    get('multihop').click();
    assert.match(get('quantum_hint').textContent,/MTU.*1280 Byte/);
    get('quantum').click();
    assert.match(get('quantum_hint').textContent,/ursprüngliche Tunnel-MTU/);
    assert.ok(!requests.some(r=>r.method==='POST'));
});

test('Reapply a paused quantum profile only with a fresh preview and explicit resume',async t => {
    const row = quantumRow(true,true);
    row.paused = true;
    row.state.runtime = {quantum:false};
    for (const fresh of [false,true]) {
        row.state.preview.rev = fresh ? row.rev : 'v0';
        const {get,w,requests} = await page('de',false,false,'multi',{profiles:[row],quantum_available:true});
        t.after(() => w.close());
        assert.match(get('overview').textContent,/Sitzung unbestätigt/);
        assert.equal(get('apply').disabled,!fresh);
        let prompt;
        w.confirm = text => {prompt=text;return false;};
        get('apply').click();
        if (fresh) assert.match(prompt,/Profil wird fortgesetzt/);
        else assert.equal(prompt,undefined);
        assert.ok(!requests.some(r=>r.method==='POST'));
    }
});

test('Profile activation is separate from fresh, matching tunnel evidence',async t => {
    const row = quantumRow(true,true);
    const runtime = {...hybrid,interface_up:true,handshake:1950,rx:440,tx:320,matches:true};
    const check = {status:'healthy',verified:true,runtime,time:1980};
    row.state.runtime = runtime;
    row.state.last_check = check;
    const {w,get,button} = await page('de',false,false,'multi',{profiles:[row],quantum_available:true});
    t.after(() => w.close());
    assert.match(get('toolbar').textContent,/Profil aktiv/);
    assert.equal(get('tunnel_state').textContent,'Tunnel verbunden');
    for (const mismatch of [{time:1500},{time:2001},{verified:false},{exit_status:'mismatch'},
        {runtime:{...runtime,loaded_endpoint:'8.8.8.8:51820'}},{runtime:{...runtime,rx:500}},
        {runtime:{...runtime,quantum_suite:'other'}}]) {
        row.state.last_check = {...check,...mismatch};
        button('Neu laden').click();
        await tick();
        assert.equal(get('tunnel_state').textContent,'Tunnel nicht bestätigt',JSON.stringify(mismatch));
    }
    row.state.runtime = {...runtime,handshake:1000};
    row.state.last_check = {time:1980,status:'failed',verified:false,reason:'tunnel_unresponsive',runtime:row.state.runtime};
    button('Neu laden').click();
    await tick();
    assert.equal(get('tunnel_state').textContent,'Tunnel ausgefallen');
    assert.match(get('toolbar').textContent,/Profil aktiv/);
    row.state.runtime = {...runtime,rx:600};
    button('Neu laden').click();
    await tick();
    assert.equal(get('tunnel_state').textContent,'Tunnel nicht bestätigt');
});

test('Manual review errors name missing families, refresh on evidence and do not imply a failed session',async t => {
    const row = quantumRow(true,true);
    row.state.runtime = hybrid;
    const {w,get,button,error,requests} = await page('de',false,false,'multi',{profiles:[row],quantum_available:true});
    t.after(() => w.close());
    row.state.error = 'manual_review_required';
    row.state.audit = {verified:false,probe_safe:true,review:{4:['review_rules','review_aliases'],6:['missing']}};
    error({error:'manual_review_required'});
    button('Jetzt rotieren').click();
    await tick();
    for (const section of ['msg','rotation','overview','routing']) {
        assert.match(get(section).textContent,/IPv4 · Geladene PF-Regeln geändert, Alias-Inhalt geändert/);
        assert.match(get(section).textContent,/IPv6 · Manuelle Prüfung fehlt/);
    }
    assert.ok(button('Jetzt rotieren').disabled);
    assert.ok(button('Auf dieses Paar wechseln').disabled);
    assert.equal(get('apply'),null);
    button('Routing prüfen').click();
    assert.ok(!get('routing').hidden);
    button('Neu laden').click();
    await tick();
    assert.equal(get('msg').textContent,'');
    const ajax = w.$.ajax;
    w.$.ajax = async req => {
        const reply = await ajax(req);
        if (reply.result?.fingerprint) reply.result.review = reply.result.verified ?
            {4:['passed'],6:['passed']} : row.state.audit.review;
        return reply;
    };
    button('Regeln lesen und 10-Minuten-Fenster starten').click();
    await tick();
    get('routing').querySelector('[aria-label="Szenario"]').value = 'review';
    get('routing').querySelector('[aria-label="Befund"]').value = 'passed';
    button('Befund speichern').click();
    await tick();
    assert.ok(!button('Jetzt rotieren').disabled);
    for (const section of ['msg','rotation','overview','routing']) {
        assert.doesNotMatch(get(section).textContent,/Alias-Inhalt geändert|Manuelle Prüfung fehlt/);
    }
    assert.match(get('routing').textContent,/IPv6 · Manuelle Prüfung dokumentiert/);
    assert.deepEqual(requests.filter(r=>r.method==='POST').map(r=>r.endpoint),
        ['service/rotate','status/audit','settings/record']);
});

test('Rotate now explains integrated recovery, requires confirmation and ignores a double click',async t => {
    const row = quantumRow(true,true);
    row.state.runtime = hybrid;
    delete row.state.audit;
    const {w,get,button,requests} = await page('de',false,false,'multi',{profiles:[row],quantum_available:true});
    t.after(() => w.close());
    const prompts = [];
    w.confirm = prompt => {prompts.push(prompt);return prompts.length > 1;};
    assert.equal(get('rescue'),null);
    assert.match(get('rotation').textContent,/gespeicherten und geladenen Kill Switch/);
    assert.match(get('watchdog').textContent,/bestätigten Ausfall/);
    button('Jetzt rotieren').click();
    await tick();
    assert.ok(!requests.some(r=>r.method==='POST'));
    assert.match(prompts[0],/zwei Prüfungen.*Ausfall.*Kill Switch.*\nDie neue öffentliche IP/);
    button('Jetzt rotieren').click();
    button('Jetzt rotieren').click();
    await tick();
    assert.deepEqual(requests.filter(r=>r.method==='POST'),[
        {endpoint:'service/rotate',method:'POST',body:{id:row.id,rev:row.rev}}]);
    assert.match(get('msg').textContent,/Tunnel nach Serverwechsel geprüft/);
});

test('Manual switch explains protected recovery, rejects partial pairs and keeps the selected target',async t => {
    for (const multihop of [true,false]) {
        const row = quantumRow(false,false);
        row.active.multihop = row.draft.multihop = multihop;
        const {w,get,requests,button} = await page('en',false,false,'multi',{profiles:[row]});
        t.after(() => w.close());
        const change = button(multihop ? 'Switch to this pair' : 'Switch to this server');
        const [entry,exit] = [...get('rotation').querySelectorAll('select[aria-label]')];
        entry.value = 'test-wg-002';
        const selected = {entry:entry.value};
        if (multihop) {
            change.click();
            await tick();
            assert.match(get('msg').textContent,/Select both/);
            assert.ok(!requests.some(r=>r.method==='POST'));
            exit.value = selected.exit = 'test-wg-003';
        }
        let prompt;
        w.confirm = text => {prompt=text;return true;};
        change.click();
        await tick();
        assert.match(prompt,multihop ? /test-wg-002 → test-wg-003/ : /test-wg-002 · UDP 51820/);
        assert.match(prompt,/two checks confirm an outage.*saved and loaded kill switch/);
        assert.deepEqual(requests.filter(r=>r.method==='POST'),[
            {method:'POST',endpoint:'service/manual',body:{id:row.id,rev:row.rev,...selected}}]);
    }
});

test('Ordinary rotation respects paused profiles, pending drafts and known audit restrictions',async t => {
    for (const patch of [{paused:true},{active:null},{state:{pending:true}},
        {state:{critical:'recovery_required'}},{state:{audit:{probe_safe:false,verified:true}}}]) {
        const row = quantumRow(false,false);
        Object.assign(row,patch,{state:{...row.state,...patch.state}});
        const {w,button,requests} = await page('en',false,false,'multi',{profiles:[row]});
        t.after(() => w.close());
        const rotate = button('Rotate now');
        assert.ok(!rotate || rotate.disabled);
        rotate?.click();
        await tick();
        assert.ok(!requests.some(r=>r.method==='POST'));
    }
});

test('A healthy profile without a saved guard keeps normal rotation and explains outage restrictions',async t => {
    const row = quantumRow(false,false);
    row.guard = null;
    delete row.state.guard_loaded;
    const {w,button,get,requests} = await page('en',false,false,'multi',{profiles:[row]});
    t.after(() => w.close());
    let prompt;
    w.confirm = value => {prompt=value;return true;};
    assert.match(get('rotation').textContent,/A healthy tunnel can switch normally/);
    assert.ok(!button('Rotate now').disabled);
    assert.ok(!button('Switch to this pair').disabled);
    button('Rotate now').click();
    await tick();
    assert.match(prompt,/outage requires a saved and loaded kill switch/);
    assert.deepEqual(requests.filter(r=>r.method==='POST').map(r=>r.endpoint),['service/rotate']);
});

test('Unchanged protection permits a switch with a failed session and no repeat review in DE and EN',async t => {
    for (const de of [true,false]) {
        const row = quantumRow(true,true);
        row.active.ipv6 = row.draft.ipv6 = 'ipv4_only';
        row.state.error = 'manual_review_required';
        row.state.watchdog = {status:'manual',reason:'manual_review_required'};
        row.state.last_check = {verified:false,status:'failed'};
        row.state.audit = {verified:true,review_basis:'protection',probe_safe:true,guard_loaded:true,review:{4:['protected']}};
        const {w,button,get,requests} = await page(de?'de':'en',false,false,'multi',{profiles:[row],quantum_available:true});
        t.after(() => w.close());
        const retained = de ? /Schutz unverändert.*bisherige Prüfung gilt weiter/ : /Protection unchanged.*previous review is still valid/;
        for (const id of ['switch_status','watchdog']) assert.match(get(id).textContent,retained);
        assert.doesNotMatch(get('watchdog').textContent,/save the manual review|Konfigurationsprüfung speichern/);
        for (const id of ['routing','overview']) {
            assert.match(get(id).textContent,de?/IPv4 · Schutz unverändert/:/IPv4 · Protection unchanged/);
            assert.doesNotMatch(get(id).textContent,/IPv6 · (Schutz unverändert|Protection unchanged)/);
        }
        const rotate = button(de?'Jetzt rotieren':'Rotate now');
        assert.equal(rotate.disabled,false);
        const selection = button(de?'Auf dieses Paar wechseln':'Switch to this pair');
        const restore = button(de?'Letztes funktionierendes Paar wiederherstellen':'Restore last working pair');
        assert.ok(rotate.classList.contains('btn-primary'));
        assert.ok(!get('apply').classList.contains('btn-primary'));
        for (const control of [rotate,restore,selection]) {
            assert.equal(control.disabled,false);
            assert.ok(get('switch_status').compareDocumentPosition(control) & w.Node.DOCUMENT_POSITION_FOLLOWING);
            for (const after of [get('apply'),get('schedule')]) {
                assert.ok(control.compareDocumentPosition(after) & w.Node.DOCUMENT_POSITION_FOLLOWING);
            }
        }
        const prompts = [];
        w.confirm = prompt => {prompts.push(prompt);return true;};
        rotate.click();
        await tick();
        assert.equal(prompts.length,1);
        assert.match(prompts[0],de?/öffentliche IP/:/public IP/);
        assert.deepEqual(requests.filter(r=>r.method==='POST').map(r=>r.endpoint),['service/rotate']);
    }
});

test('Active actions share one nearby accessible reason when a known blocker overrides the review',async t => {
    for (const [changes,reason,next] of [
        [{guard_loaded:false},/saved kill switch rules/,'Check routing'],
        [{audit:{guard_loaded:false}},/saved kill switch rules/,'Check routing'],
        [{audit:{guard_error:'guard_scope'}},/Check the fixed host addresses/,'Check routing'],
        [{audit:{guard_error:'routing_conflict'}},/Rule conflict/,'Check routing'],
        [{audit:{errors:true}},/Rule conflict/,'Check routing'],
        [{audit:{probe_safe:false}},/Missing probe path/,'Check routing'],
        [{audit:{verified:false,review:{4:['review_aliases']}}},/IPv4 · Alias membership changed/,'Check routing'],
        [{critical:'unfinished_transaction'},/Interrupted change/,'Overview']
    ]) {
        const row = quantumRow(true,true);
        row.state = {...row.state,...changes,audit:{...row.state.audit,review_basis:'protection',...changes.audit}};
        const {w,get,button,requests} = await page('en',false,false,'multi',{profiles:[row],quantum_available:true});
        t.after(() => w.close());
        const message = get('switch_status');
        assert.equal(message.getAttribute('role'),'status');
        assert.match(message.textContent,reason);
        assert.equal(message.nextElementSibling.textContent,next);
        assert.equal(message.parentElement.nextElementSibling.firstElementChild,button('Rotate now'));
        assert.doesNotMatch(get('rotation').textContent,/two checks confirm an outage|previous review is still valid/);
        for (const title of ['Rotate now','Restore last working pair','Switch to this pair']) {
            const action = button(title);
            assert.equal(action.disabled,true);
            assert.equal(action.getAttribute('aria-describedby'),message.id);
            action.click();
        }
        await tick();
        assert.ok(!requests.some(r=>r.method==='POST'));
    }
});

test('Read-only audit replaces stale shield status and approval without recording an observation',async t => {
    const row = quantumRow(true,true);
    row.state.guard_loaded = false;
    row.state.audit = {verified:false,guard_error:'guard_scope',guard_loaded:false};
    const {w,get,button,requests} = await page('de',false,false,'multi',{profiles:[row],quantum_available:true});
    t.after(() => w.close());
    assert.match(get('switch_status').textContent,/Wechsel gesperrt/);
    assert.equal(button('Jetzt rotieren').disabled,true);
    const audit = button('Regeln lesen und 10-Minuten-Fenster starten');
    audit.closest('details').open = false;
    button('Routing prüfen').click();
    assert.equal(get('routing').hidden,false);
    assert.ok(audit.closest('details').open);
    assert.equal(w.document.activeElement,audit);
    const ajax = w.$.ajax;
    let loaded = true;
    w.$.ajax = async req => {
        const reply = await ajax(req);
        if (reply.result?.fingerprint) Object.assign(reply.result,{
            guard_loaded:loaded,verified:loaded,guard_error:loaded?null:'guard_scope',probe_safe:true,
            review_basis:loaded?'protection':null,review:{4:[loaded?'protected':'changed']}
        });
        return reply;
    };
    audit.click();
    await tick();
    assert.match(get('guard').textContent,/Regeln geladen/);
    assert.match(get('routing').textContent,/Bisherige Prüfung gilt weiter/);
    assert.equal(button('Jetzt rotieren').disabled,false);
    loaded = false;
    audit.click();
    await tick();
    assert.match(get('guard').textContent,/Umfang und Regeln prüfen/);
    assert.match(get('switch_status').textContent,/Feste Geräteadressen/);
    assert.equal(button('Jetzt rotieren').disabled,true);
    assert.doesNotMatch(get('rotation').textContent,/Schutz unverändert/);
    assert.deepEqual(requests.filter(r=>r.method==='POST').map(r=>r.endpoint),['status/audit','status/audit']);
});

test('Quantum recovery can reapply a matched session after a failed check or operation',async t => {
    for (const failure of [{last_check:{verified:false}},{error:'quantum_failed'},{}]) {
        const row = quantumRow(true,true);
        Object.assign(row.state,{runtime:hybrid},failure);
        const {button,w} = await page('en',false,false,'multi',{profiles:[row],quantum_available:true});
        t.after(() => w.close());
        assert.equal(!!button('Reapply and switch now'),!!Object.keys(failure).length);
    }
});

test('Quantum setup interrupted after writing the placeholder always requires explicit recovery',async t => {
    for (const active of [null,profile]) {
        for (const retry of [false,true]) {
            const row = quantumRow(false,retry);
            row.active = active;
            row.paused = !active;
            Object.assign(row.state,{quantum_pending:true,pending:true});
            const {get,w,button,requests} = await page('en',false,false,'multi',{profiles:[row],quantum_available:retry});
            t.after(() => w.close());
            assert.match(get('overview').textContent,/Automation stopped/);
            for (const action of ['Release current connection','Disable kill switch','Resume','Remove profile',
                'Clear history','Restore last working pair','Rotate now']) assert.ok(!button(action),action);
            let prompt;
            w.confirm = text => {prompt=text;return false;};
            get('apply').click();
            await tick();
            assert.match(prompt,retry ? /Quantum resistance required/ : /Disable quantum resistance/);
            assert.ok(!requests.some(r=>r.method === 'POST'));
            w.confirm = () => true;
            get('apply').click();
            await tick();
            assert.deepEqual(requests.filter(r=>r.method==='POST').map(r=>r.endpoint),['settings/activate']);
        }
    }
    const row = quantumRow(false,true);
    Object.assign(row.state,{quantum_pending:true,guard_loaded:false});
    const {w,get,button,requests} = await page('en',false,false,'multi',{profiles:[row],quantum_available:true});
    t.after(() => w.close());
    assert.ok(get('apply').disabled);
    button('Retry loading rules').click();
    await tick();
    assert.deepEqual(requests.find(r=>r.endpoint==='settings/guard').body.plan,fullPlan);
});

test('Single-hop catalogue, selection, preview and manual job use one relay',async () => {
    const {get,button,w,requests} = await page('en-US',false,false,'single');
    assert.equal(get('multihop').checked,false);
    assert.match(get('catalog').textContent,/Eligible servers in saved draft · 27/);
    assert.doesNotMatch(get('catalog').textContent,/Exit|Copy entry selection|Eligible pairs/);
    assert.ok(get('entry_mode'));
    assert.equal(get('exit_mode'),null);
    assert.equal(get('no_swap'),null);
    assert.equal(get('different_providers'),null);
    assert.match(get('overview').textContent,/Configured server/);
    assert.doesNotMatch(get('overview').textContent,/Configured exit/);
    assert.equal(get('rotation').querySelectorAll('select[aria-label="Exit"]').length,0);
    const preview = get('rotation').querySelector('table');
    assert.equal(preview.textContent.split('test-wg-002').length,2);
    assert.doesNotMatch(preview.textContent,/Exit|Provider penalty/);
    get('rotation').querySelector('select[aria-label="Server"]').value = 'test-wg-002';
    button('Switch to this server').click();
    await tick();
    const post = requests.find(r=>r.method === 'POST');
    assert.equal(post.endpoint,'service/manual');
    assert.deepEqual(post.body,{id:profile.id,rev:'v1',entry:'test-wg-002'});
    w.close();
});

test('Changing the mode is a draft edit and preserves inactive exit choices',async () => {
    const {get,button,w,requests} = await page();
    get('multihop').click();
    assert.match(get('profiles').textContent,/Active rules · Multihop/);
    assert.match(get('overview').textContent,/Draft modeSingle-Hop · UDP 51820/);
    assert.match(get('catalog').textContent,/Save to compute eligibility/);
    assert.equal(get('exit_mode'),null);
    assert.ok(!button('Switch to this server'));
    assert.ok(!requests.some(r=>r.method === 'POST'));
    button('Save draft').click();
    await tick();
    const post = requests.find(r=>r.method === 'POST');
    assert.equal(post.endpoint,'settings/save');
    assert.equal(post.body.profile.multihop,false);
    assert.deepEqual(post.body.profile.exit_countries,['FR']);
    w.close();
});

test('Saved single-hop draft and active multihop settings are distinct',async () => {
    const {get,button,w} = await page('de-DE',false,false,'transition');
    assert.match(get('rotation').textContent,/Aktive Regeln · Multihop/);
    assert.match(get('rotation').textContent,/Gespeicherter Entwurf · Single-Hop/);
    assert.ok(!button('Auf diesen Server wechseln'));
    assert.ok(!button('Auf dieses Paar wechseln'));
    assert.match(get('overview').textContent,/Konfigurierter Exit/);
    w.close();
});

test('Advanced filters start collapsed and reopen for the role with saved choices',async () => {
    const {get,submit,w} = await page('de-DE');
    const panel = role => get(role + '_hosts').closest('details');
    assert.equal(panel('entry').open,false);
    assert.equal(panel('exit').open,false);
    assert.equal(get('entry_mode').closest('details'),null);
    assert.equal(get('catalog').querySelector('.mv-grid').closest('details').open,true);
    panel('exit').open = true;
    submit('exit_hosts','test-wg-005');
    get('multihop').click();
    get('multihop').click();
    assert.equal(panel('entry').open,false);
    assert.equal(panel('exit').open,true);
    assert.equal(get('exit_hosts').value,'test-wg-005');
    w.close();
});

test('Filtering long lists preserves hidden selections and clear affects only that list',async () => {
    const {get,submit,button,requests,w} = await page();
    const hosts = get('entry_hosts');
    hosts.closest('details').open = true;
    const search = hosts.closest('.mv-control').querySelector('input[type="search"]');
    const filter = value => {
        search.value = value;
        search.dispatchEvent(new w.Event('input'));
    };
    filter('WG-005');
    assert.deepEqual([...hosts.options].filter(o=>!o.hidden).map(o=>o.value),['test-wg-005']);
    assert.equal(get('dirty').textContent,'');
    submit('entry_hosts','test-wg-005');
    filter('052');
    submit('entry_hosts','test-wg-052');
    filter('');
    assert.deepEqual([...hosts.selectedOptions].map(o=>o.value),['test-wg-005','test-wg-052']);
    const preferred = get('preferred_hosts');
    preferred.closest('details').open = true;
    submit('preferred_hosts','test-wg-001');
    const box = preferred.closest('.mv-control');
    const other = box.querySelector('input[type="search"]');
    other.value = '052';
    other.dispatchEvent(new w.Event('input'));
    box.querySelector('button').click();
    assert.equal(preferred.selectedOptions.length,0);
    assert.equal(other.value,'');
    button('Save draft').click();
    await tick();
    const saved = requests.find(r=>r.endpoint==='settings/save').body.profile;
    assert.deepEqual(saved.entry_hosts,['test-wg-005','test-wg-052']);
    assert.deepEqual(saved.preferred_hosts,[]);
    w.close();
});

function detectedTunnel() {
    const inventory = structuredClone(inv);
    Object.assign(inventory.servers[0],{present:true,current:true});
    inventory.clients[0].mullvad = {entry:'test-wg-000',exit:'test-wg-002',digest:'a'.repeat(64),outer:4};
    inventory.interfaces.find(i=>i.id==='opt7').enabled = true;
    Object.assign(inventory.gateways[0],{enabled:true,default:false});
    const defaults = {...profile,name:'',server:'',peer:'',instance:0,interface:'',gateway4:'',
        source_alias:'',local_alias:'',source_interfaces:[],uplinks:[],wan:'',multihop:false,
        outer:6,entry_mode:'exclude',exit_mode:'exclude',entry_countries:['DE','FR'],exit_countries:['DE','FR']};
    delete defaults.id;
    return {inventory,defaults,profiles:[]};
}

test('Create tunnel opens an empty native form and respects unsaved profile changes',async t => {
    const {get,button,requests,w} = await page('de',false,false,'multi',{defaults:detectedTunnel().defaults});
    t.after(() => w.close());
    get('schedule').click();
    w.confirm = () => false;
    button('Tunnel anlegen').click();
    await tick();
    assert.equal(get('tunnel_setup'),null);
    assert.equal(get('schedule').checked,false);
    w.confirm = () => true;
    button('Tunnel anlegen').click();
    await tick();
    const setup = get('tunnel_setup');
    assert.ok(setup.open && !get('profiles').hidden);
    assert.equal(setup.querySelectorAll('input[type=password]').length,2);
    assert.ok([...setup.querySelectorAll('input[type=password]')].every(e=>e.value === ''));
    assert.equal(setup.querySelector('input[type=file]').accept,'.conf');
    assert.equal(get('server').value,'');
    assert.ok(requests.every(r=>r.method === 'GET'));
});

test('Native creation selects the disabled pair locally without touching an existing tunnel',async t => {
    const fixture = detectedTunnel();
    const {get,requests,w,button} = await page('en-US',false,false,'multi',fixture);
    t.after(() => w.close());
    Object.defineProperty(w,'crypto',{value:require('node:crypto').webcrypto});
    const inventory = fixture.inventory, existing = structuredClone(inventory.servers[0]);
    button('Create tunnel').click();
    const panel = get('tunnel_setup');
    assert.ok(panel.open);
    const fill = (name,value) => {
        [...panel.querySelectorAll('input')].find(input=>input.labels[0].textContent===name).value = value;
    };
    fill('Instance name','New');
    fill('Private key',Buffer.alloc(32, 1).toString('base64'));
    fill('Peer public key',Buffer.alloc(32, 2).toString('base64'));
    fill('Tunnel addresses','10.2.3.4/32');
    fill('Endpoint (IPv4:port)','198.51.100.10:51820');
    fill('Keepalive (seconds, optional)','25');
    w.$.ajaxSettings = {beforeSend:xhr=>xhr.setRequestHeader('X-CSRFToken','fixture')};
    w.fetch = async (url,req) => {
        const peer = url.endsWith('/client/add_client/');
        const {server:instance,client} = JSON.parse(req.body);
        if (peer) inventory.clients.push({uuid:uuid(20),name:'New_peer',enabled:false,default4:true,keepalive:client.keepalive});
        else inventory.servers.push({...server(14,21,20),enabled:false,name:'New',gateway:instance.gateway || '',
            tunneladdress:instance.tunneladdress.split(',')});
        return {ok:true,json:async()=>({result:'saved',uuid:uuid(peer ? 20 : 21)})};
    };
    const create = panel.querySelector('button');
    await new Promise(resolve => {
        const observer = new w.MutationObserver(() => {
            if (!create.disabled) { observer.disconnect(); resolve(); }
        });
        observer.observe(create,{attributes:true,attributeFilter:['disabled']});
        create.click();
    });
    assert.equal(get('server').value,uuid(21),get('msg').textContent);
    assert.equal(get('peer').value,uuid(20));
    assert.equal(get('name').value,'New');
    assert.equal(get('schedule').checked,false);
    assert.equal(get('source_alias').value,'');
    assert.equal(get('tunnel_setup'),null);
    assert.deepEqual(inventory.servers[0],existing);
    assert.ok(requests.every(r=>r.method === 'GET'));
});

function needsGateway() {
    const fixture = detectedTunnel(), inv = fixture.inventory;
    inv.ha = inv.gateway_switching = false;
    inv.gateway_groups = [];
    inv.gateways = [];
    inv.servers[1].tunneladdress = ['10.0.0.20/32'];
    Object.assign(inv.servers[0],{gateway:'10.0.0.2',carp:false});
    inv.clients[0].default4 = true;
    Object.assign(inv.interfaces.find(i=>i.id==='opt7'),{up:true,addresses:['10.0.0.1/32']});
    Object.assign(fixture.defaults,{server:uuid(2),instance:7,peer:uuid(3),interface:'opt7',name:'Unsaved'});
    return fixture;
}

function nativeGateways(w, fixture, overrides = {}) {
    const writes = [];
    const upstream = {name:'WAN',interface:'wan',ipprotocol:'inet',gateway:'192.0.2.1',priority:'255',
        defaultgw:true,upstream:true,disabled:false,...overrides};
    w.$.ajaxSettings = {beforeSend:xhr=>xhr.setRequestHeader('X-CSRFToken','fixture')};
    w.fetch = async (url,request) => {
        if (url === 'https://test.invalid/api/routing/settings/search_gateway/') {
            const rows = [upstream,...fixture.inventory.gateways.map(g=>({...g,ipprotocol:'inet',
                priority:'255',defaultgw:false,upstream:false}))];
            return {ok:true,json:async()=>({rows,total:rows.length})};
        }
        writes.push({url,request,body:JSON.parse(request.body)});
        const gw = writes.at(-1).body.gateway_item;
        fixture.inventory.gateways.push({uuid:uuid(31),interface:gw.interface,gateway:gw.gateway,name:gw.name,
            family:4,enabled:true,default:false,far:true,monitor_disabled:true,monitor_noroute:true});
        return {ok:true,json:async()=>({result:'saved',uuid:uuid(31)})};
    };
    return writes;
}

test('Assigned WG gateway requires confirmation, verified native creation and preserves unsaved fields', async t => {
    const fixture = needsGateway();
    const {w,get,button,requests} = await page('en-US',false,false,'multi',fixture);
    t.after(()=>w.close());
    const writes = nativeGateways(w,fixture);
    assert.match(get('gateway4').closest('tr').textContent,/10\.0\.0\.2/);
    get('name').value = 'Keep draft';
    get('name').dispatchEvent(new w.Event('input'));
    let prompt;
    w.confirm = text => {prompt=text;return false;};
    const action = button('Create IPv4 gateway');
    action.click();
    await tick();
    for (const text of ['10.0.0.2','opt7','wg7','Far Gateway','WAN']) assert.ok(prompt.includes(text),text);
    assert.equal(writes.length,0);
    w.confirm = () => true;
    action.click();
    action.click();
    await tick();
    assert.equal(writes.length,1,get('msg').textContent);
    const {url,request,body} = writes[0];
    assert.equal(url,'https://test.invalid/api/routing/settings/add_gateway/');
    assert.equal(request.headers['X-CSRFToken'],'fixture');
    assert.equal(request.mode,'same-origin');
    assert.equal(request.redirect,'error');
    assert.deepEqual(body,{gateway_item:{name:'MVR_WG7',interface:'opt7',ipprotocol:'inet',gateway:'10.0.0.2',
        disabled:'0',defaultgw:'0',fargw:'1',monitor_disable:'1',monitor_noroute:'1',priority:'255'}});
    assert.equal(get('gateway4').value,uuid(31),get('msg').textContent);
    assert.equal(get('name').value,'Keep draft');
    assert.ok(!button('Create IPv4 gateway'));
    assert.ok(requests.every(r=>r.method==='GET'));
});

test('A pending WireGuard apply after interface assignment explains how to unlock the gateway', async t => {
    for (const [locale,action,hint] of [
        ['de-DE','IPv4-Gateway anlegen',/VPN → WireGuard.*erneut „Anwenden“.*Rotator neu laden/],
        ['en-US','Create IPv4 gateway',/VPN → WireGuard.*Apply again.*reload the Rotator/]
    ]) {
        const fixture = needsGateway();
        fixture.inventory.servers[0].current = false;
        const {w,get,button,requests} = await page(locale,false,false,'multi',fixture);
        t.after(()=>w.close());
        assert.match(get('gateway4').closest('tr').textContent,hint);
        assert.ok(!button(action));
        assert.ok(requests.every(r=>r.method==='GET'));
    }
});

test('Gateway creation refuses unsafe, conflicting and stale inventory or an ambiguous system default', async t => {
    for (const change of [i=>i.ha=true,i=>i.gateway_switching=true,i=>i.servers[0].gateway='',
        i=>i.servers[0].gateway='10.0.0.1',i=>i.servers[0].gateway='198.51.100.1',i=>i.servers[0].current=false,
        i=>i.clients[0].default4=false,i=>i.servers[1].gateway='10.0.0.2',
        i=>i.gateway_groups.push('MVR_WG7'),i=>i.interfaces[0].addresses=['10.0.0.10/24'],
        i=>i.gateways.push({name:'Other',interface:'opt7',family:4,disabled:true})]) {
        const fixture = needsGateway();
        change(fixture.inventory);
        const {w,button} = await page('en-US',false,false,'multi',fixture);
        t.after(()=>w.close());
        assert.ok(!button('Create IPv4 gateway'),String(change));
    }
    for (const stale of [false,true]) {
        const fixture = needsGateway();
        const {w,button} = await page('en-US',false,false,'multi',fixture);
        t.after(()=>w.close());
        const writes = nativeGateways(w,fixture,{upstream:stale});
        if (stale) fixture.inventory.servers[0].gateway = '10.0.0.3';
        button('Create IPv4 gateway').click();
        await tick();
        assert.equal(writes.length,0);
    }
});

test('Uncertain native save does not select or repeat a gateway when the default changes',async t => {
    const fixture = needsGateway();
    const {w,button,get} = await page('en-US',false,false,'multi',fixture);
    t.after(()=>w.close());
    const writes = nativeGateways(w,fixture);
    const native = w.fetch;
    w.fetch = async (...args) => {
        const response = await native(...args);
        if (writes.length && args[0].endsWith('search_gateway/')) {
            const data = await response.json();
            data.rows[0].defaultgw = false;
            data.rows[1].defaultgw = true;
        }
        return response;
    };
    button('Create IPv4 gateway').click();
    await tick();
    assert.equal(writes.length,1);
    assert.equal(get('gateway4').value,'');
    assert.ok(!button('Create IPv4 gateway'));
    assert.match(get('msg').textContent,/Save not confirmed/);
});

test('A detected tunnel fills only the matching binding and countries before saving',async () => {
    const fixture = detectedTunnel();
    const {get,button,requests,w} = await page('en-US',false,false,'multi',fixture);
    get('link_profiles').click();
    const use = button('Use Alpha · wg7');
    assert.ok(get('profile_intro').contains(use));
    use.click();
    assert.equal(get('name').value,'Alpha');
    assert.equal(get('gateway4').value,uuid(4));
    assert.equal(get('multihop').checked,true);
    assert.ok(requests.every(r=>r.method==='GET'));
    button('Save draft').click();
    await tick();
    const posts = requests.filter(r=>r.method==='POST');
    assert.deepEqual(posts.map(r=>r.endpoint),['settings/save']);
    const saved = posts[0].body.profile;
    assert.deepEqual(saved,{...fixture.defaults,name:'Alpha',server:uuid(2),peer:uuid(3),
        instance:7,interface:'opt7',gateway4:uuid(4),multihop:true,outer:4,
        entry_mode:'include',exit_mode:'include',entry_countries:['DE'],exit_countries:['DE'],
        different_countries:false,schedule:false});
    w.close();
});

test('Ambiguous gateways need a manual choice and editing hides the suggestion',async () => {
    const fixture = detectedTunnel();
    const gateways = fixture.inventory.gateways;
    gateways.push({...gateways[0],uuid:uuid(5),name:'Other'});
    const {get,button,w} = await page('en-US',false,false,'multi',fixture);
    button('Use Alpha · wg7').click();
    assert.equal(get('gateway4').value,'');
    button('New profile').click();
    await tick();
    assert.ok(button('Use Alpha · wg7'));
    get('name').value = 'Manual';
    get('name').dispatchEvent(new w.Event('input'));
    assert.ok(!button('Use Alpha · wg7') || button('Use Alpha · wg7').closest('[hidden]'));
    w.close();
});

test('A stale catalogue, disabled tunnel or peer bound in a draft or active policy prevents suggestions',async () => {
    for (const reason of ['stale','disabled','draft','active']) {
        const fixture = detectedTunnel();
        if (reason === 'stale') fixture.now = 1000 + 73 * 3600;
        else if (reason === 'disabled') fixture.inventory.servers[0].enabled = false;
        else fixture.profiles.push({id:profile.id,rev:'v1',paused:true,state:{},
            draft:{...profile,server:uuid(8),peer:reason === 'draft' ? uuid(3) : uuid(9)},
            active:reason === 'active' ? {...profile,server:uuid(8)} : null});
        const {button,w} = await page('en-US',false,false,'multi',fixture);
        button('New profile').click();
        await tick();
        assert.ok(!button('Use Alpha · wg7'),reason);
        w.close();
    }
});

test('Validation reveals collapsed advanced filters and focuses the invalid list',async () => {
    const {get,button,error,d,w} = await page();
    const hosts = get('entry_hosts');
    assert.equal(hosts.closest('details').open,false);
    error({ok:false,error:'invalid',fields:{entry_hosts:'required'}});
    get('schedule').click();
    button('Save settings').click();
    await tick();
    assert.equal(get('catalog').hidden,false);
    assert.equal(hosts.closest('details').open,true);
    assert.equal(d.activeElement.id,hosts.id);
    w.close();
});

test('Kill switch preview reads rules and enabling requires confirmation of the exact scope',async () => {
    const {get,button,w,requests} = await page('en-US',false,true,'guard');
    get('link_routing').click();
    assert.ok(!button('Enable kill switch'));
    button('Preview kill switch').click();
    await tick();
    assert.match(get('guard').textContent,/192\.0\.2\.10.*lan.*wan, wan2/);
    assert.match(get('guard').textContent,/IPv4 only/);
    let prompt;
    w.confirm = text => {prompt = text; return false;};
    button('Enable kill switch').click();
    await tick();
    assert.match(prompt,/192\.0\.2\.10.*lan.*wan, wan2/);
    for (const warning of ['IPv4 only','pending firewall changes','Existing connections','watchdog'])
        assert.ok(prompt.includes(warning),warning);
    const posts = () => requests.filter(r=>r.method === 'POST');
    assert.deepEqual(posts().map(r=>r.endpoint),['status/audit']);
    w.confirm = () => true;
    button('Enable kill switch').click();
    await tick();
    assert.deepEqual(posts().map(r=>r.endpoint),['status/audit','settings/guard']);
    assert.deepEqual(posts()[1].body,{id:profile.id,rev:'v1',enabled:true,plan:guardPlan});
    assert.equal(requests.filter(r=>r.endpoint === 'status/index').length,3);
    w.close();
});

test('A later audit without a validated plan removes the cached kill switch preview',async () => {
    const row = {id:profile.id,rev:'v1',draft:profile,state:{audit:{guard_plan:guardPlan}}};
    const {get,button,requests,w} = await page('en-US',false,true,'multi',{profiles:[row]});
    assert.ok(button('Enable kill switch'));
    button('Read rules and start 10-minute window').click();
    await tick();
    assert.ok(!button('Enable kill switch'));
    assert.match(get('guard').textContent,/No compatible scope/);
    assert.deepEqual(requests.filter(r=>r.method==='POST').map(r=>r.endpoint),['status/audit']);
    w.close();
});

test('Managed firewall changes are previewed and explicitly confirmed for new and existing guards',async () => {
    for (const existing of [false,true]) {
        const row = {id:profile.id,rev:'v1',draft:profile,guard:existing ? guardPlan : null,
            state:{guard_loaded:existing,audit:existing ? {guard_plan:fullPlan} : null}};
        const {get,button,w,requests} = await page('en-US',false,true,'fullGuard',{profiles:[row]});
        const label = existing ? 'Complete protection' : 'Enable kill switch';
        assert.ok(!button(label));
        button(existing ? 'Check full protection' : 'Preview kill switch').click();
        await tick();
        const stale = button(label);
        assert.ok(stale);
        let prompt;
        w.confirm = text => {prompt = text; return false;};
        stale.click();
        await tick();
        for (const text of [get('guard').textContent,prompt]) {
            for (const value of [...Object.values(fullPlan.managed),'192.0.2.10','wan, wan2','No NAT','MV_NO_WAN_','LAN','remain']) {
                assert.ok(text.includes(value),value);
            }
        }
        const posts = () => requests.filter(r=>r.method === 'POST');
        assert.deepEqual(posts().map(r=>r.endpoint),['status/audit']);
        w.confirm = () => true;
        button(label).click();
        await tick();
        assert.deepEqual(posts().map(r=>r.endpoint),['status/audit','settings/guard']);
        assert.deepEqual(posts()[1].body,{id:profile.id,rev:'v1',enabled:true,plan:fullPlan});
        w.close();
    }
});

test('Saved guards retain their own scope and cannot be expanded to different clients, LAN or uplinks',async () => {
    for (const changes of [{sources:['192.0.2.99']},{lan:'lan2'},{uplinks:['wan']}]) {
        const guard = {...guardPlan,...changes};
        const row = {id:profile.id,rev:'v1',draft:profile,guard,state:{guard_loaded:false}};
        const {button,w,requests} = await page('de-DE',false,true,'fullGuard',{profiles:[row]});
        button('Vollständigen Schutz prüfen').click();
        await tick();
        assert.ok(!button('Schutz vervollständigen'));
        assert.ok(button('Kill Switch ausschalten'));
        button('Regeln erneut laden').click();
        await tick();
        assert.deepEqual(requests.find(r=>r.endpoint==='settings/guard').body.plan,guard);
        w.close();
    }
});

test('Disabling a managed kill switch discloses persistent LAN changes and submits no replacement plan',async () => {
    const row = {id:profile.id,rev:'v1',draft:profile,guard:fullPlan,state:{guard_loaded:true}};
    const {get,button,w,requests} = await page('de-DE',false,true,'fullGuard',{profiles:[row]});
    assert.ok(!button('Vollständigen Schutz prüfen'));
    assert.match(w.document.body.textContent,/Skip rules gilt eigens für diese Prüfregel/);
    assert.doesNotMatch(w.document.body.textContent,/Nur bei bereits aktivem Skip rules/);
    let prompt;
    w.confirm = text => {prompt = text; return true;};
    button('Kill Switch ausschalten').click();
    await tick();
    for (const text of [get('guard').textContent,prompt]) {
        for (const value of [...Object.values(fullPlan.managed),'LAN','bleiben','No NAT']) assert.ok(text.includes(value),value);
    }
    assert.deepEqual(requests.find(r=>r.endpoint==='settings/guard').body,{id:profile.id,rev:'v1',enabled:false,plan:null});
    w.close();
});

test('Saved kill switch shows its own scope and loaded state. Retry and disable require consent',async () => {
    const guard = {...guardPlan,sources:['192.0.2.11','2001:db8::11']};
    for (const loaded of [false,true]) {
        const row = {id:profile.id,rev:'v1',draft:profile,guard,state:{guard_loaded:loaded,audit:{guard_plan:guardPlan}}};
        const {get,button,w,requests} = await page('de-DE',false,true,'multi',{profiles:[row]});
        const panel = get('guard').textContent;
        assert.match(panel,loaded ? /Regeln geladen/ : /Regeln nicht geladen/);
        assert.match(panel,/192\.0\.2\.11, 2001:db8::11/);
        assert.doesNotMatch(panel,/192\.0\.2\.10|Nur IPv4/);
        assert.ok(button('Kill Switch ausschalten'));
        assert.equal(!!button('Regeln erneut laden'),!loaded);
        const action = button(loaded ? 'Kill Switch ausschalten' : 'Regeln erneut laden');
        let prompt;
        w.confirm = text => {prompt = text; return false;};
        action.click();
        await tick();
        assert.match(prompt,/192\.0\.2\.11, 2001:db8::11/);
        assert.ok(requests.every(r=>r.method==='GET'));
        w.confirm = () => true;
        action.click();
        await tick();
        const posts = requests.filter(r=>r.method==='POST');
        assert.deepEqual(posts.map(r=>r.endpoint),['settings/guard']);
        assert.deepEqual(posts[0].body,{id:profile.id,rev:'v1',enabled:!loaded,plan:loaded ? null : guard});
        w.close();
    }
});

test('A failed kill switch removal warns that the previous firewall rules may remain active',async () => {
    const row = {id:profile.id,rev:'v1',draft:profile,guard:guardPlan,state:{guard_loaded:true}};
    const {get,button,w,error} = await page('en-US',false,true,'multi',{profiles:[row]});
    error({error:'guard_reload'});
    button('Disable kill switch').click();
    await tick();
    assert.match(get('msg').textContent,/Old rules may still be active/);
    assert.match(get('guard').textContent,/Rules loaded/);
    w.close();
});

test('Managed DNS and missing WG probe path do not claim missing WAN protection, DE/EN',async () => {
    for (const [lang, via, path, dns] of [
        ['en-US','WAN · IPv4 · wan2 · loaded','Missing probe path','Automatic single client'],
        ['de-DE','WAN · IPv4 · wan2 · geladen','Prüfpfad fehlt','Automatischer Einzelclient']
    ]) {
        const audit = {verified:false,probe_safe:true,guard_loaded:false,guard_error:'probe_path',
            wan_guards:[{family:4,uplink:'wan2',loaded:true,id:'@12'}],
            probe_paths:[{family:4,protected:true,routed:false}]};
        const row = {id:profile.id,rev:'v1',draft:profile,active:profile,guard:fullPlan,
            state:{managed:true,guard_loaded:false,audit,last_check:{
                verified:true,time:1234,families:{'4':'ok'}
            }}};
        const {get,w,requests}=await page(lang,false,true,'fullGuard',{profiles:[row]});
        assert.ok(get('guard').textContent.includes(via));
        assert.ok(get('overview').textContent.includes(w.mvUI.explain('probe_path')));
        assert.ok(get('guard').textContent.includes(path));
        assert.match(get('guard').textContent,/@12/);
        assert.match(get('guard').textContent,/IPv4 · WG · (verified at that time|damals bestätigt)/);
        assert.ok(w.document.body.textContent.includes(dns));
        assert.doesNotMatch(w.document.body.textContent,/For a private resolver|Bei privater Adresse/);
        assert.ok(!requests.some(r=>r.method==='POST'));
        w.close();
    }
});

test('Known package errors offer only a confirmed helper recheck, preserving unsaved edits', async t=>{
    for (const [lang,code] of [['de','checking'],['de','failed'],['en','unverified'],['en','incompatible']]) {
        const fixture = {quantum_helper:code,quantum_available:false,quantum_installable:true,quantum_verifiable:true};
        const {button,get,requests,w} = await page(lang,false,false,'multi',fixture);
        t.after(()=>w.close());
        const recheck=button(lang==='de'?'Paket erneut prüfen':'Recheck package');
        assert.ok(recheck);
        assert.equal(button(lang==='de'?'Hilfsprogramm installieren':'Install helper'),undefined);
        assert.equal(get('quantum').disabled,true);
        const posts=()=>requests.filter(r=>r.method==='POST');
        get('name').value='Keep edit';
        get('name').dispatchEvent(new w.Event('input'));
        w.confirm=()=>false;
        recheck.click();
        await tick();
        assert.deepEqual(posts(),[]);
        w.confirm=()=>{
            Object.assign(fixture,{quantum_available:true,quantum_helper:'verified'});
            return true;
        };
        recheck.click();
        recheck.click();
        await tick();
        assert.deepEqual(posts(),[{endpoint:'settings/installhelper',method:'POST',body:{confirm:true,verify_only:true}}]);
        assert.equal(get('name').value,'Keep edit');
        assert.equal(get('quantum').disabled,false);
        assert.equal(get('quantum').checked,false);
        assert.match(get('quantum_hint').textContent,lang==='de'?/Paket verifiziert/:/Package verified/);
    }
});

test('The profile explicitly distinguishes a manual PQ installation and a verified package', async t=>{
    for (const helper of ['manual','verified']) {
        const {get,requests,w}=await page('en',false,false,'multi',{quantum_available:true,quantum_helper:helper});
        t.after(()=>w.close());
        assert.match(get('quantum_hint').textContent,helper==='manual'?/Manual installation/:/Package verified/);
        assert.equal(get('quantum').disabled,false);
        assert.equal(get('quantum').checked,false);
        assert.deepEqual(requests.filter(r=>r.method==='POST'),[]);
    }
});

test('Calendar shows catalogue wait, next attempt and last successful refresh in English and German', async t => {
    for (const [lang,waiting,next,success] of [
        ['en','Waiting for catalogue','Next attempt','Last successful catalogue update'],
        ['de','Wartet auf Katalog','Nächster Versuch','Letzte erfolgreiche Katalogaktualisierung']
    ]) {
        const [row] = profileSet();
        Object.assign(row.state,{schedule_status:'waiting_catalog',retry_at:2200,next_run:2200});
        const catalog = {fetched:1000,refresh_status:'failed',last_success:1000,retry_at:2200};
        const {get,w,requests} = await page(lang,false,false,'multi',{profiles:[row],catalog});
        t.after(() => w.close());
        const panel = get('overview');
        assert.ok(panel.textContent.includes(waiting), lang);
        const value = label => [...panel.querySelectorAll('dt')].find(el => el.textContent===label).nextElementSibling.textContent;
        assert.match(value(next),/1970/);
        assert.match(value(success),/1970/);
        assert.notEqual(value(next),value(success));
        assert.equal([...panel.querySelectorAll('dd')].filter(el=>el.textContent===value(next)).length,1);
        assert.deepEqual(requests.filter(r=>r.method==='POST'),[]);
    }
});

test('A delayed native tunnel confirmation cannot post from a detached new profile',async t=>{
    const fixture=detectedTunnel();
    const rows=profileSet();
    fixture.profiles=rows;
    const {w,get,button,requests}=await page('en',false,false,'multi',fixture);
    t.after(()=>w.close());
    Object.defineProperty(w,'crypto',{value:require('node:crypto').webcrypto});
    button('Create tunnel').click();
    await tick();
    const panel=get('tunnel_setup');
    const fill=(name,value)=>{[...panel.querySelectorAll('input')].find(input=>input.labels[0].textContent===name).value=value;};
    fill('Instance name','New');
    fill('Private key',Buffer.alloc(32, 1).toString('base64'));
    fill('Peer public key',Buffer.alloc(32, 2).toString('base64'));
    fill('Tunnel addresses','10.2.3.4/32');
    fill('Endpoint (IPv4:port)','198.51.100.10:51820');
    let writes=0, question;
    w.$.ajaxSettings={beforeSend:xhr=>xhr.setRequestHeader('X-CSRFToken','fixture')};
    w.fetch=async()=>{writes++;throw new Error('unexpected write');};
    const answer=Promise.withResolvers();
    w.confirm=value=>{question=value;return answer.promise;};
    panel.querySelector('button').click();
    assert.match(question,/New_peer/);
    const picker=get('toolbar').querySelector('select');
    picker.value=rows[1].id;
    picker.dispatchEvent(new w.Event('change',{bubbles:true}));
    await tick();
    answer.resolve(true);
    await tick();
    assert.equal(get('name').value,rows[1].active.name);
    assert.equal(writes,0);
    assert.deepEqual(requests.filter(r=>r.method==='POST'),[]);
});

test('Switch while an edited draft is loading blocks keyboard save and keeps edits on error',async t=>{
    const {w,get,button,select,profiles:[,b],posts,intercept}=await switchPage(t);
    get('name').value='Keep draft';
    get('name').dispatchEvent(new w.Event('input'));
    const delayed=Promise.withResolvers();
    intercept((path,reply)=>path==='status/history/'+b.id?delayed.promise:reply);
    select(b.id);
    await tick();
    const save=button('Save draft');
    save.dispatchEvent(new w.KeyboardEvent('keydown',{key:'Enter',bubbles:true}));
    save.click();
    await tick();
    delayed.reject({status:503});
    await tick();
    get('profile_form').dispatchEvent(new w.Event('submit',{bubbles:true,cancelable:true}));
    save.click();
    await tick();
    assert.deepEqual(posts(),[]);
    assert.equal(get('name').value,'Keep draft');
    assert.match(get('dirty').textContent,/Unsaved/);
});

test('WAN replies, tunnel replies, ages and retry deadline are labelled in both languages', async () => {
    for (const de of [true,false]) {
        const row = {id:profile.id,rev:'v1',draft:profile,active:profile,state:{
            watchdog:{status:'manual',reason:'blocked',next_check:2060,retry_after:2300},
            preview:{ranked:[
                {entry:'test-wg-000',exit:'test-wg-001',entry_ms:null,entry_time:1970,entry_sent:3,
                    entry_received:0,time:1940,sent:6,received:5,source:'tunnel',e2e_ms:24},
                {entry:'test-wg-001',exit:'test-wg-002',entry_status:'error',entry_time:1980},
                {entry:'test-wg-002',exit:'test-wg-003',entry_status:'skipped',entry_time:1990}
            ]}
        }};
        const {get,w} = await page(de?'de':'en',false,false,'multi',{profiles:[row]});
        assert.match(get('overview').textContent,de ? /Nächste Reparatur frühestens/ : /Next repair attempt at earliest/);
        get('link_rotation').click();
        const text = get('rotation').textContent;
        assert.match(text,/0\/3.*30 s/);
        assert.match(text,/24 ms.*5\/6.*1 min/);
        assert.match(text,de ? /Lokaler Messfehler/ : /Local measurement error/);
        assert.match(text,de ? /Keine Probe gesendet/ : /No probe sent/);
        w.close();
    }
});

test('Delayed catalogue and kill switch confirmations cannot leak into a later profile view',async t=>{
    for (const kind of ['countries','guard']) {
        const {w,get,profiles:[,b],select,posts,button}=await switchPage(t);
        const answer=Promise.withResolvers();
        let prompt;
        w.confirm=value=>{prompt=value;return answer.promise;};
        if (kind==='guard') button('Disable kill switch').click();
        else button('Worldwide').click();
        assert.match(prompt,/Haus.*wg7/);
        select(b.id);
        await tick();
        answer.resolve(true);
        await tick();
        assert.equal(get('name').value,b.active.name);
        assert.equal(get('dirty').textContent,'');
        assert.deepEqual(posts(),[]);
    }
});

test('Failed installation switches to verification only and keeps the unsaved draft',async t=>{
    const fixture={quantum_installable:true,quantum_verifiable:true,quantum_available:false,quantum_helper:'missing'};
    const {w,get,requests,button}=await page('en',false,false,'multi',fixture);
    t.after(()=>w.close());
    const ajax=w.$.ajax;
    w.$.ajax=async req=>{
        const reply=await ajax(req);
        if (!req.url.endsWith('/status/job/'+uuid(26))) return reply;
        fixture.quantum_helper='failed';
        return {ok:true,status:'error',error:'quantum_verify'};
    };
    get('name').value='Keep draft';
    get('name').dispatchEvent(new w.Event('input'));
    button('Install helper').click();
    await tick();
    assert.equal(get('name').value,'Keep draft');
    assert.match(get('msg').textContent,/verification failed/);
    assert.ok(button('Recheck package'));
    assert.equal(button('Install helper'),undefined);
    assert.equal(get('quantum').disabled,true);
    assert.equal(requests.filter(r=>r.method==='POST').length,1);
});

test('A status-only user cannot start package verification',async t=>{
    const fixture={quantum_verifiable:false,quantum_installable:false,quantum_available:false,quantum_helper:'failed'};
    const {w,get,requests,button}=await page('en',false,false,'multi',fixture);
    t.after(()=>w.close());
    assert.match(get('quantum_hint').textContent,/verification failed/);
    assert.equal(button('Recheck package'),undefined);
    assert.equal(button('Install helper'),undefined);
    assert.deepEqual(requests.filter(r=>r.method==='POST'),[]);
});

test('Unconfirmed guard reconciles only the saved recovery target after an interrupted enable or disable',async t=>{
    for (const [lang,saved,plan] of [['de',true,fullPlan],['en',false,guardPlan]]) {
        const rows=profileSet(), row=rows[0];
        row.guard=saved?plan:null;
        Object.assign(row.state,{guard_status:'unconfirmed',guard_loaded:false,critical:'guard_unconfirmed',guard_target:plan});
        const {w,get,posts,button}=await switchPage(t,lang,rows);
        const guard=get('guard').textContent;
        assert.match(guard,saved?/Gespeicherte Sperre aktiv/:/No guard currently saved/);
        assert.match(guard,saved?/Geladene Regeln unbestätigt/:/Running filter unconfirmed/);
        assert.doesNotMatch(get('overview').textContent,/Rules loaded|Regeln geladen/);
        assert.equal(button(saved?'Kill Switch ausschalten':'Disable kill switch'),undefined);
        const reconcile=button(saved?'Schutz abgleichen':'Reconcile protection');
        let question;
        w.confirm=prompt=>{question=prompt;return false;};
        reconcile.click();
        await tick();
        assert.match(question,/Haus.*wg7/);
        assert.match(question,/192\.0\.2\.10.*wan2/);
        assert.deepEqual(posts(),[]);
        w.confirm=()=>true;
        reconcile.click();
        reconcile.click();
        await tick();
        assert.deepEqual(posts(),[{method:'POST',endpoint:'settings/guard',body:{
            id:row.id,rev:row.rev,enabled:true,plan}}]);
    }
});

test('A changed, cleared or corrupt recovery target cannot reuse an old confirmation',async t=>{
    for (const cause of ['changed','cleared','corrupt']) {
        const rows=profileSet(), row=rows[0];
        Object.assign(row.state,{guard_status:'unconfirmed',guard_loaded:false,critical:'guard_unconfirmed'});
        if (cause!=='corrupt') row.state.guard_target=fullPlan;
        const {w,posts,button}=await switchPage(t,'en',rows);
        const reconcile=button('Reconcile protection');
        if (cause==='corrupt') assert.equal(reconcile,undefined);
        else {
            w.confirm=()=>{
                if (cause==='changed') row.state.guard_target={...fullPlan,uplinks:['wan']};
                else {
                    row.state.guard_status='restored';
                    delete row.state.guard_target;
                }
                return true;
            };
            reconcile.click();
            await tick();
        }
        assert.deepEqual(posts(),[],cause);
    }
});

test('Basic protection and native multi-device DNS use different instructions',async () => {
    for (const guard of [guardPlan,null]) {
        const row = {id:profile.id,rev:'v1',draft:profile,guard,state:{guard_loaded:!!guard}};
        const {w}=await page('en-US',false,true,'multi',{profiles:[row]});
        const text = w.document.body.textContent;
        if (guard) {
            assert.match(text,/Basic protection with native routing/);
            assert.doesNotMatch(text,/Pass Quick IN TCP\/UDP 53/);
        } else {
            assert.match(text,/Native rules for one or more clients/);
            assert.match(text,/Pass Quick IN TCP\/UDP 53.*Block Quick IN/);
        }
        w.close();
    }
});

test('A replacement target changed while the confirmation is open is not submitted',async t=>{
    const rows=profileSet(), row=rows[0];
    row.state.reassignment={allowed:true,reason:'relay_removed',catalog:'a'.repeat(64),previous:['old-entry','old-exit']};
    const {w,get,posts,button}=await switchPage(t,'en',rows);
    const [entry,exit]=get('rotation').querySelectorAll('select[aria-label]');
    entry.value='test-wg-002';
    exit.value='test-wg-003';
    const answer=Promise.withResolvers();
    w.confirm=()=>answer.promise;
    button('Confirm replacement').click();
    entry.value='test-wg-004';
    entry.dispatchEvent(new w.Event('change',{bubbles:true}));
    answer.resolve(true);
    await tick();
    assert.deepEqual(posts(),[]);
});

test('New profile saves and global refreshes send no identity from a previous profile',async t=>{
    const {w,get,button,posts}=await switchPage(t);
    button('Fetch from Mullvad').click();
    await tick();
    button('New profile').click();
    await tick();
    get('name').value='New';
    get('name').dispatchEvent(new w.Event('input'));
    button('Save draft').click();
    await tick();
    assert.deepEqual(posts().map(r=>r.endpoint),['service/refresh','settings/save']);
    assert.deepEqual(posts()[0].body,{});
    const saved=posts()[1].body.profile;
    assert.equal(saved.name,'New');
    assert.equal('id' in saved || 'rev' in saved,false);
});

test('A paused retired profile permits only a named replacement and keeps automation paused', async t=>{
    for (const lang of ['en','de']) {
        const rows=profileSet(), row=rows[0];
        row.paused=true;
        row.state.reassignment={allowed:true,reason:'relay_removed',catalog:'a'.repeat(64),previous:['retired','old-exit']};
        assert.equal(row.state.current,undefined);
        const {w,get,posts,button,rotate}=await switchPage(t,lang,rows);
        const hint=lang==='de'?/bleibt pausiert/:/remains paused/;
        assert.match(get('rotation').textContent,hint);
        const replacement=button(lang==='de'?'Ersatz verbindlich zuordnen':'Confirm replacement');
        assert.equal(replacement.disabled,false);
        assert.equal(rotate(),undefined);
        assert.equal(button(lang==='de'?'Letztes funktionierendes Paar wiederherstellen':'Restore last working pair'),undefined);
        assert.equal(button(lang==='de'?'Auf dieses Paar wechseln':'Switch to this pair'),undefined);
        const [entry,exit]=get('rotation').querySelectorAll('select[aria-label]');
        entry.value='test-wg-002';
        exit.value='test-wg-003';
        let message;
        w.confirm=prompt=>{message=prompt;return true;};
        replacement.click();
        await tick();
        assert.match(message,hint);
        assert.deepEqual(posts().map(r=>r.endpoint),['service/reassign']);
        assert.equal('resume' in posts()[0].body,false);
        assert.match(get('toolbar').textContent,lang==='de'?/Profil pausiert/:/Profile paused/);
    }
});

test('A mixed form UUID, catalogue version or incomplete history never becomes writable',async t=>{
    for (const mismatch of ['draft','active','duplicate','version','records']) {
        const {profiles:[a,b],select,picker,get,posts,rotate,intercept,button}=await switchPage(t);
        intercept((path,reply)=>{
            if (path==='status/index') {
                const row=reply.profiles.find(p=>p.id===b.id);
                if (['active','draft'].includes(mismatch)) row[mismatch]={...row[mismatch],id:a.id};
                if (mismatch==='duplicate') reply.profiles.push(row);
            }
            if (mismatch==='version' && path==='status/catalog/'+b.id) reply.version='c'.repeat(64);
            if (mismatch==='records' && path==='status/history/'+b.id) delete reply.records;
            return reply;
        });
        select(b.id);
        await tick();
        assert.equal(picker().value,a.id,mismatch);
        assert.equal(get('name').value,a.active.name);
        assert.ok(button('Retry loading'));
        rotate().click();
        await tick();
        assert.deepEqual(posts(),[]);
    }
});

test('066 wizard keeps local input when the profile switch is cancelled', async t => {
    const {w,get,button,select,picker,profiles:[,b],posts} = await switchPage(t);
    button('Create tunnel').click();
    await tick();
    const input = () => [...get('tunnel_setup').querySelectorAll('input')]
        .find(e => e.labels[0]?.textContent === 'Instance name');
    input().value = 'Synthetic';
    input().dispatchEvent(new w.Event('input',{bubbles:true}));
    const original = picker().value;
    let asks = 0;
    w.confirm = () => { asks++; return false; };
    select(b.id);
    await tick();
    assert.equal(asks, 1);
    assert.equal(picker().value, original);
    assert.ok(get('tunnel_setup')?.open);
    assert.equal(input().value, 'Synthetic');
    assert.deepEqual(posts(), []);
    w.confirm = () => { asks++; return true; };
    select(b.id);
    await tick();
    assert.equal(asks, 2);
    assert.equal(picker().value, b.id);
    assert.equal(get('name').value, b.draft.name);
    assert.deepEqual(posts(), []);
});

for (const mode of ['catalog_stale','read_only','healthy']) {
    test('066 action gate '+mode, async t => {
        const profiles = profileSet();
        const catalog = {version:'a'.repeat(64), fetched:1000};
        if (mode === 'catalog_stale') catalog.error = 'catalog_stale';
        const ui = await page('en',false,false,'multi',{
            profiles, inventory:{...inv,servers:[...inv.servers,server(16,18,19)]},
            catalog, can_operate:mode !== 'read_only'
        });
        t.after(() => ui.w.close());
        const rotate = ui.button('Rotate now');
        ui.w.confirm = () => true;
        const enabled = !!rotate && !rotate.disabled && !rotate.hidden;
        rotate?.click();
        await tick();
        const sent = ui.requests.filter(req=>req.method === 'POST').map(req=>req.endpoint);
        assert.deepEqual([enabled,sent], mode === 'healthy' ? [true,['service/rotate']] : [false,[]]);
    });
}

test('066 rights and fresh profile gates cover all POST controls, including keyboard events', async t=>{
    for (const lang of ['en','de']) {
        const denied = Object.fromEntries(Object.keys(allRights).map(k=>[k,false]));
        const ui = await page(lang,false,false,'multi',{permissions:denied,profiles:profileSet(),
            quantum_verifiable:true,quantum_helper:'unverified',quantum_installable:true});
        t.after(()=>ui.w.close());
        for (const title of lang==='de' ? ['Jetzt rotieren','Pausieren','Verlauf löschen','Befund speichern',
            'Auf dieses Paar wechseln','Nur prüfen · ohne Reparatur','Paket erneut prüfen','Von Mullvad abrufen','Tunnel anlegen'] :
            ['Rotate now','Pause','Clear history','Record observation','Switch to this pair','Check only · no repair',
            'Recheck package','Fetch from Mullvad','Create tunnel']) {
            const b = ui.button(title);
            assert.ok(!b || b.disabled || b.hidden,title);
            b?.dispatchEvent(new ui.w.MouseEvent('click',{bubbles:true}));
        }
        ui.get('name').value='should not write';
        ui.get('name').dispatchEvent(new ui.w.Event('input'));
        for (const b of ui.d.querySelectorAll('button.mv-save')) {
            assert.ok(b.disabled);
            b.dispatchEvent(new ui.w.KeyboardEvent('keydown',{key:'Enter'}));
            b.click();
        }
        await tick();
        assert.equal(ui.requests.filter(r=>r.method==='POST').length,0);
    }
    for (const update of ['permissions','actions','catalog']) {
        const {rotate,intercept,posts}=await switchPage(t);
        intercept((path,index)=>{
            if (path==='status/index') {
                if (update==='permissions') index.permissions.rotate=false;
                if (update==='actions') index.profiles[0].state.actions.rotate='manual_review_required';
                if (update==='catalog') index.catalog.error='catalog_stale';
            }
            return index;
        });
        rotate().click();
        await tick();
        assert.deepEqual(posts(),[]);
        assert.ok(rotate().disabled);
    }
});

test('066 missing action or capability fails closed',async t=>{
    for (const fixture of [{permissions:{}},{profiles:profileSet().map(row=>({...row,state:{...row.state,actions:{}}}))}]) {
        const ui=await page('en',false,false,'multi',fixture);
        t.after(()=>ui.w.close());
        const rotate=ui.button('Rotate now');
        assert.ok(rotate.disabled);
        rotate.click();
        await tick();
        assert.equal(ui.requests.filter(r=>r.method==='POST').length,0);
    }
});

test('066 PQ interrupted install can retry only with permission and exact signed package, traces require manual repair',async t=>{
    for (const lang of ['de','en']) {
        const de=lang==='de';
        for (const helper of ['incomplete','interrupted']) for (const allowed of [false,true]) {
            const fixture={quantum_helper:helper,quantum_installable:allowed,quantum_verifiable:true};
            const {w,get,button,requests}=await page(lang,true,false,'single',fixture);
            t.after(()=>w.close());
            assert.equal(button(de?'Paket erneut prüfen':'Recheck package'),undefined);
            const install=button(de?'Hilfsprogramm installieren':'Install helper');
            assert.equal(!!install,helper==='interrupted' && allowed);
            assert.match(get('quantum_hint').textContent,de?/unvollständig|unterbrochen/:/incomplete|interrupted/i);
            assert.ok(requests.every(r=>r.method==='GET'));
            if (install) {
                w.confirm=()=>false;
                install.click();
                await tick();
                assert.ok(requests.every(r=>r.method==='GET'));
                w.confirm=()=>true;
                install.click();
                await tick();
                assert.deepEqual(requests.filter(r=>r.method==='POST'),[
                    {endpoint:'settings/installhelper',method:'POST',body:{confirm:true}}]);
            }
        }
    }
});

test('066 client retest and journal gates are distinct from stopped automation, DE/EN',async t=>{
    for (const lang of ['de','en']) for (const gate of ['absent','loaded','unconfirmed']) {
        const profiles=profileSet(), state=profiles[0].state;
        const de=lang==='de';
        Object.assign(state,{gate_status:gate,journal_own:true,critical:'reassign_failed',last_confirmed:['a','b']});
        state.audit.retests=[{scenario:'silent',family:4,device:'B'}];
        state.audit.verified=false;
        const ui=await switchPage(t,lang,profiles);
        const summary=ui.get('overview').textContent;
        assert.match(summary,/a → b/);
        assert.match(summary,gate==='loaded' ? (de?/Client-Sperre geladen/:/Client block loaded/) :
            (de?/offline lassen/:/keep.*offline/i));
        assert.match(ui.get('routing').textContent,de?/Erneut prüfen.*IPv4.*B.*Stummer Tunnel/:/Retest.*IPv4.*B.*Silent tunnel/);
        assert.ok(ui.rotate().disabled);
        assert.deepEqual(ui.posts(),[]);
    }
});

test('066 clear warns about retained unresolved client findings in both languages', async t=>{
    for (const lang of ['en','de']) {
        const ui=await switchPage(t,lang);
        let prompt;
        ui.w.confirm=q=>{prompt=q;return false;};
        ui.button(lang==='de'?'Verlauf löschen':'Clear history').click();
        await tick();
        assert.match(prompt,lang==='de'?/Offene Client-Befunde bleiben/:/Unresolved client findings remain/);
        assert.deepEqual(ui.posts(),[]);
    }
});

test('Exhausted catalogue attempts show the cause and action without an indefinite wait', async t => {
    for (const [lang,stopped,action,reason,limit] of [
        ['en','No further automatic catalogue update today','Refresh manually','Rate limited','Manual refresh possible from'],
        ['de','Heute kein weiterer automatischer Katalogabruf','Manuell aktualisieren','Abruf begrenzt','Manueller Abruf möglich ab']
    ]) {
        const [row] = profileSet();
        Object.assign(row.state,{schedule_status:'catalog_exhausted',schedule_error:'catalog_rate_limit',next_run:null});
        const catalog = {error:'catalog_stale',exhausted:true,refresh_error:'catalog_rate_limit',manual_after:2200,
            fetched:1000,refresh_status:'failed',last_success:1000,retry_at:null};
        const {get,w,requests} = await page(lang,false,false,'multi',{profiles:[row],catalog});
        t.after(() => w.close());
        const panel = get('overview').textContent;
        for (const label of [stopped,action,reason,limit]) assert.ok(panel.includes(label), label);
        assert.doesNotMatch(panel,/Waiting for catalogue|Wartet auf Katalog|Next attempt|Nächster Versuch/);
        assert.deepEqual(requests.filter(r=>r.method==='POST'),[]);
    }
});

test('066 live Service.index fixture binds active rules independently of a notification draft and blocked native profile',async t=>{
    const {execFileSync}=require('node:child_process');
    const payload=execFileSync(process.env.PYTHON || 'python3',['-B','-c',`
import json
from unittest.mock import patch
from test_protected_operations import ProtectedOperations
from test_dashboard import DashboardTests
with_native = DashboardTests()
with_native.setUp()
protected = ProtectedOperations()
protected.setUp()
try:
    row = with_native.service.row(with_native.key)
    with_native.service.engine(row).run('clear', {'rev':row['rev']})
    protected.legacy('0.6.3')
    protected.relabel()
    profile = protected.lab.rows[protected.key]
    protected.packet_filter.inv['servers'][0].update(peers=[profile['active']['peer']], name='Fixture')
    profile['draft'] = dict(profile['active'], notify_channels=['native'])
    runtime = dict(matches=True, quantum=True, quantum_suite='ML-KEM-1024 + HQC-256',
                   loaded_endpoint='8.8.8.1:3015')
    with patch.object(protected.lab,'snapshot',return_value=runtime):
        print(json.dumps([with_native.service.index(),protected.service.index()]))
finally:
    with_native.doCleanups()
    protected.doCleanups()
`],{cwd:__dirname,encoding:'utf8'});
    for (const [pos,index] of JSON.parse(payload).entries()) {
        const [row]=index.profiles,allowed=pos===1;
        assert.equal(row.state.actions.rotate,allowed ? '' : 'manual_review_required');
        if (allowed) assert.equal(row.state.active_review.review_basis,'protection');
        for (const lang of ['en','de']) {
            const ui=await page(lang,false,false,'multi',index);
            t.after(()=>ui.w.close());
            const rotate=ui.button(lang==='de'?'Jetzt rotieren':'Rotate now');
            assert.equal(rotate.disabled,!allowed);
            rotate.click();
            await tick();
            assert.deepEqual(ui.requests.filter(r=>r.method==='POST'),allowed ? [
                {endpoint:'service/rotate',method:'POST',body:{id:row.id,rev:row.rev}}] : []);
        }
    }
});

test('066 wizard and profile edits share a single discard decision and retain focus after cancellation',async t=>{
    for (const lang of ['en','de']) {
        const {w,d,button,get,profiles:[,b,c],select,picker,posts}=await switchPage(t,lang);
        button(lang==='de'?'Tunnel anlegen':'Create tunnel').click();
        await tick();
        const panel=get('tunnel_setup'), secret=panel.querySelector('[type=password]');
        const edited=panel.querySelector('input');
        for (const field of [edited,get('name'),secret]) {
            field.value='fixture';
            field.dispatchEvent(new w.Event('input',{bubbles:true}));
        }
        edited.focus();
        const decision=Promise.withResolvers();
        let questions=0;
        w.confirm=()=>{questions++;return decision.promise;};
        select(b.id);
        select(c.id);
        decision.resolve(false);
        await tick();
        assert.equal(questions,1);
        assert.equal(picker().value,'');
        assert.equal(d.activeElement,edited);
        assert.equal(get('name').value,'fixture');
        assert.equal(secret.value,'fixture');
        assert.ok(panel.open);
        w.confirm=()=>{questions++;return true;};
        select(b.id);
        await tick();
        assert.equal(questions,2);
        assert.equal(secret.value,'');
        assert.equal(picker().value,b.id);
        assert.ok(!panel.isConnected);
        panel.querySelector('button').click();
        await tick();
        assert.deepEqual(posts(),[]);
    }
});

test('066 discarded wizard keys and late import do not survive an unsuccessful switch or attach to another profile',async t=>{
    for (const [i,failure] of ['index','catalog','history','deleted'].entries()) for (const code of [503,0]) {
        const lang=(i+code)%2 ? 'de':'en';
        const {w,button,get,profiles:[,b,c],select,picker,intercept,posts}=await switchPage(t,lang);
        button(lang==='de'?'Tunnel anlegen':'Create tunnel').click();
        await tick();
        const panel=get('tunnel_setup');
        const pending=Promise.withResolvers();
        const file=panel.querySelector('[type=file]');
        Object.defineProperty(file,'files',{value:[{size:512,text:()=>pending.promise}]});
        const reading=file.onchange();
        const secret=panel.querySelector('[type=password]');
        secret.value='fixture';
        let questions=0;
        w.confirm=()=>{questions++;return true;};
        const endpoint='status/'+failure+(failure==='index'?'':'/'+b.id);
        let first=true;
        intercept((path,index)=>{
            if (first && path===endpoint) {
                first=false;
                throw {status:code,statusText:code?'unavailable':'timeout'};
            }
            if (failure==='deleted' && path==='status/index') index.profiles=index.profiles.filter(r=>r.id!==b.id);
            return index;
        });
        select(b.id);
        await tick();
        assert.equal(questions,1);
        assert.equal(picker().value,'');
        assert.equal(secret.value,'');
        assert.ok(get('retry'));
        select(c.id);
        await tick();
        pending.resolve('[Interface]\nPrivateKey='+Buffer.alloc(32,1).toString('base64')+
            '\nAddress=10.1.2.3/32\n[Peer]\nPublicKey='+Buffer.alloc(32,2).toString('base64')+
            '\nEndpoint=198.51.100.10:51820\nAllowedIPs=0.0.0.0/0');
        await reading;
        assert.equal(questions,1);
        assert.equal(picker().value,c.id);
        assert.equal(secret.value,'');
        assert.ok(!panel.isConnected);
        assert.deepEqual(posts(),[]);
    }
});

test('066 untouched wizard causes no prompt and closing clears imported secrets before a new context',async t=>{
    for (const imported of [false,true]) {
        const {w,button,get,profiles:[,b],select,picker,posts}=await switchPage(t);
        button('Create tunnel').click();
        await tick();
        const panel=get('tunnel_setup');
        let questions=0;
        w.confirm=()=>{questions++;return true;};
        if (imported) {
            const file=panel.querySelector('[type=file]');
            const config='[Interface]\nPrivateKey='+Buffer.alloc(32,1).toString('base64')+
                '\nAddress=10.1.2.3/32\n[Peer]\nPublicKey='+Buffer.alloc(32,2).toString('base64')+
                '\nEndpoint=198.51.100.10:51820\nAllowedIPs=0.0.0.0/0';
            Object.defineProperty(file,'files',{value:[{size:config.length,text:async()=>config}]});
            await file.onchange();
            assert.ok(panel.querySelector('[type=password]').value);
            panel.open=false;
            panel.dispatchEvent(new w.Event('toggle'));
            panel.open=true;
            assert.equal(panel.querySelector('[type=password]').value,'');
        }
        select(b.id);
        await tick();
        assert.equal(questions,Number(imported));
        assert.equal(picker().value,b.id);
        assert.deepEqual(posts(),[]);
    }
});

// Use two real Service.index responses from the synthetic backend.
test('067 successful PQ recheck updates the active rotation decision',async t=>{
    const {execFileSync}=require('node:child_process');
    const payload=execFileSync(process.env.PYTHON || 'python3',['-B','-c',`
import json
from unittest.mock import patch
from test_protected_operations import ProtectedOperations
t=ProtectedOperations()
t.setUp()
try:
    row=t.lab.rows[t.key]
    t.packet_filter.inv['servers'][0].update(peers=[row['active']['peer']],name='Fixture')
    runtime=dict(matches=True, quantum=True, quantum_suite='ML-KEM-1024 + HQC-256',
                 loaded_endpoint='8.8.8.1:3015')
    states=[]
    with patch.object(t.lab,'snapshot',return_value=runtime):
        for state in ['unverified','verified']:
            t.helper.return_value=state
            states.append(dict(t.service.index(), quantum_verifiable=True))
    print(json.dumps(states))
finally:
    t.doCleanups()
`],{cwd:__dirname,encoding:'utf8'});
    const [before,after] = JSON.parse(payload);
    assert.ok(before.profiles[0].state.actions.rotate);
    assert.equal(after.profiles[0].state.actions.rotate,'');
    const ui=await page('de',false,false,'multi',before);
    t.after(()=>ui.w.close());
    assert.equal(ui.button('Jetzt rotieren').disabled,true);
    const recheck=ui.button('Paket erneut prüfen');
    assert.ok(recheck);
    ui.w.confirm=()=>{Object.assign(before,structuredClone(after));return true;};
    recheck.click();
    await tick();
    await tick();
    assert.match(ui.get('quantum_hint').textContent,/Paket verifiziert/);
    const fresh=await page('de',false,false,'multi',after);
    t.after(()=>fresh.w.close());
    assert.equal(fresh.button('Jetzt rotieren').disabled,false);
    assert.deepEqual(ui.requests.filter(r=>r.method==='POST').map(r=>r.endpoint),['settings/installhelper']);
    assert.equal(ui.button('Jetzt rotieren').disabled,false,ui.get('switch_status')?.textContent);
});

function pqIndex(helper='unverified') {
    const row=profileSet()[0];
    const verified=helper==='verified';
    row.active.quantum=true;
    row.state.actions={...activeActions,rotate:verified ? '' : 'quantum_unavailable'};
    return {profiles:[row],catalog:{fetched:1000,version:'a'.repeat(64)},permissions:{...allRights},
        can_operate:true,quantum_available:verified,quantum_helper:helper,quantum_verifiable:true};
}

async function pqPage(t,index) {
    const ui=await page('en',false,false,'multi',index);
    t.after(()=>ui.w.close());
    return {...ui,recheck:()=>ui.button('Recheck package'),rotate:()=>ui.button('Rotate now'),
        posts:()=>ui.requests.filter(r=>r.method==='POST')};
}

test('067 PQ recheck keeps native fields and manual targets with one POST',async t=>{
    const index=pqIndex();
    const {w,d,get,submit,posts,recheck,rotate}=await pqPage(t,index);
    assert.ok(rotate().disabled);
    submit('manual_entry','test-wg-002');
    submit('manual_exit','test-wg-003');
    for (const [field,value] of [[get('name'),'Unsaved'],[get('interval'),'08'],[get('target_ms'),'0042']]) {
        field.value=value;
        field.dispatchEvent(new w.Event('input',{bubbles:true}));
    }
    const job=Promise.withResolvers(), ajax=w.$.ajax;
    w.$.ajax=async req=>{
        const reply=await ajax(req);
        if (req.url.includes('/status/job/')) await job.promise;
        return reply;
    };
    recheck().focus();
    recheck().click();
    await tick();
    assert.ok(recheck().disabled && get('nav').inert && rotate().disabled);
    recheck().click();
    Object.assign(index,pqIndex('verified'));
    job.resolve();
    await tick();
    assert.ok(!rotate().disabled);
    assert.equal(d.activeElement,recheck());
    assert.equal(get('manual_entry').value,'test-wg-002');
    assert.equal(get('manual_exit').value,'test-wg-003');
    assert.equal(get('name').value,'Unsaved');
    assert.equal(get('target_ms').value,'0042');
    assert.equal(get('interval').value,'08');
    assert.match(get('dirty').textContent,/Unsaved/);
    assert.deepEqual(posts(),[{endpoint:'settings/installhelper',method:'POST',body:{confirm:true,verify_only:true}}]);
});

test('067 PQ recheck preserves the open wizard on a new profile and never posts its inputs',async t=>{
    const index=pqIndex();
    const {w,button,get,posts,recheck}=await pqPage(t,index);
    button('Create tunnel').click();
    await tick();
    const panel=get('tunnel_setup'), secret=panel.querySelector('[type=password]');
    secret.value='synthetic-only';
    secret.dispatchEvent(new w.Event('input',{bubbles:true}));
    Object.assign(index,pqIndex('verified'));
    recheck().click();
    await tick();
    assert.match(get('quantum_hint').textContent,/Package verified/);
    assert.ok(panel.open && panel.isConnected && panel.unsaved());
    assert.equal(secret.value,'synthetic-only');
    assert.match(get('dirty').textContent,/Unsaved/);
    assert.deepEqual(posts(),[{endpoint:'settings/installhelper',method:'POST',body:{confirm:true,verify_only:true}}]);
});

test('067 a failed or timed out recheck revokes a previously verified package and refreshes the reason',async t=>{
    for (const [helper,error,text] of [['failed','quantum_verify',/Package verification failed/],
        ['checking','timeout',/Time limit reached/]]) {
        const index=pqIndex('verified');
        const {w,get,posts,recheck,rotate}=await pqPage(t,index);
        assert.ok(!rotate().disabled);
        const ajax=w.$.ajax;
        w.$.ajax=async req=>{
            const reply=await ajax(req);
            if (req.url.includes('/status/job/')) {
                Object.assign(index,pqIndex(helper));
                return {ok:true,status:'error',error};
            }
            return reply;
        };
        recheck().click();
        await tick();
        const fresh=await pqPage(t,index);
        assert.ok(rotate().disabled && fresh.rotate().disabled);
        for (const id of ['switch_status','quantum_hint']) assert.equal(get(id).textContent,fresh.get(id).textContent);
        assert.match(get('msg').textContent,text);
        assert.deepEqual(posts().map(p=>p.endpoint),['settings/installhelper']);
        assert.ok(!recheck().disabled);
    }
});

test('067 package status never overrides rights, client findings, an open journal, expiry or tunnel state',async t=>{
    for (const reason of ['readonly','can_operate','manual_review_required','manual_required','catalog_stale',
        'external_change','runtime_peer']) {
        const index=pqIndex();
        const ui=await pqPage(t,index);
        const after=pqIndex('verified'), state=after.profiles[0].state;
        if (reason==='readonly') after.permissions={};
        else if (reason==='can_operate') after.can_operate=false;
        else if (reason==='catalog_stale') after.catalog.error=reason;
        else if (reason==='manual_required') state.critical=reason;
        else state.actions.rotate=reason;
        Object.assign(index,after);
        ui.recheck().click();
        await tick();
        const fresh=await pqPage(t,index);
        assert.ok(ui.rotate().disabled && fresh.rotate().disabled,reason);
        assert.equal(ui.get('switch_status').textContent,fresh.get('switch_status').textContent,reason);
        assert.match(ui.get('quantum_hint').textContent,/Package verified/);
        if (reason==='readonly') {
            assert.equal(ui.recheck(),undefined);
            assert.match(ui.get('toolbar').textContent,/Read-only access/);
            for (const name of ['Create tunnel','Pause','Check only · no repair']) {
                assert.equal(ui.button(name).disabled,true,name);
            }
        }
        assert.deepEqual(ui.posts().map(p=>p.endpoint),['settings/installhelper']);
    }
});

test('067 rechecking a package also refreshes resume for a paused profile',async t=>{
    const index=pqIndex(), row=index.profiles[0];
    row.paused=true;
    row.state.actions.resume='quantum_unavailable';
    const ui=await pqPage(t,index);
    assert.ok(ui.button('Resume').disabled);
    Object.assign(index,{quantum_available:true,quantum_helper:'verified'});
    row.state.actions.resume='';
    row.state.actions.rotate='inactive';
    ui.recheck().click();
    await tick();
    assert.equal(ui.button('Resume').disabled,false);
    assert.equal(ui.rotate(),undefined);
    assert.deepEqual(ui.posts().map(p=>p.endpoint),['settings/installhelper']);
});

test('067 stale or partial helper status cannot reuse previous authorization',async t=>{
    for (const issue of ['revision','binding','profile','catalog','actions','rights','helper','timeout']) {
        const ui=await pqPage(t,pqIndex('verified'));
        const ajax=ui.w.$.ajax;
        ui.w.$.ajax=async req=>{
            const reply=await ajax(req);
            if (req.url.endsWith('/status/index')) {
                const row=reply.profiles[0];
                if (issue==='revision') row.rev='different';
                if (issue==='binding') row.active.peer=uuid(99);
                if (issue==='profile') reply.profiles=[];
                if (issue==='catalog') reply.catalog.version='b'.repeat(64);
                if (issue==='actions') delete row.state.actions;
                if (issue==='rights') delete reply.permissions;
                if (issue==='helper') delete reply.quantum_helper;
                if (issue==='timeout') throw {status:504};
            }
            return reply;
        };
        ui.recheck().click();
        await tick();
        assert.ok(ui.rotate().disabled,issue);
        assert.doesNotMatch(ui.get('quantum_hint').textContent,/Package verified/);
        assert.ok(ui.get('msg').classList.contains('alert-danger'));
        assert.deepEqual(ui.posts().map(p=>p.endpoint),['settings/installhelper']);
    }
});

test('067 a delayed helper confirmation expires on profile change even after a newer recheck',async t=>{
    const index=pqIndex(), second=profileSet()[1];
    index.profiles.push(second);
    const ui=await pqPage(t,index);
    const old=Promise.withResolvers();
    ui.w.confirm=()=>old.promise;
    ui.recheck().click();
    const picker=ui.get('toolbar').querySelector('select');
    picker.value=second.id;
    picker.dispatchEvent(new ui.w.Event('change'));
    await tick();
    ui.w.confirm=()=>true;
    index.quantum_available=true;
    index.quantum_helper='verified';
    ui.recheck().click();
    await tick();
    old.resolve(true);
    await tick();
    assert.equal(ui.get('name').value,second.active.name);
    assert.match(ui.get('quantum_hint').textContent,/Package verified/);
    assert.deepEqual(ui.posts().map(p=>p.endpoint),['settings/installhelper']);
});

// Run using Node's built-in test runner and jsdom. No live firewall, network or browser session.
const {test} = require('node:test');
const assert = require('node:assert/strict');
const {page,tick,profileSet,switchPage,hybrid,quantumRow} = require('./ui-fixture.cjs');
const {allRights,activeActions,uuid,profile,badName,relay,server,inv,guardPlan,fullPlan} = require('./browser-fixture.cjs');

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
});

test('Profile and catalogue multi-selects allow vertical scrolling',async () => {
    const {get,w} = await page();
    for (const id of ['source_interfaces','entry_cities','entry_hosts']) {
        assert.equal(w.getComputedStyle(get(id)).overflowY,'auto',id);
    }
});

test('Overview facts pair labels with values and data tables stay locally keyboard scrollable',async t => {
    for (const de of [true,false]) {
        const row = quantumRow(true,true);
        row.state.last_check = {exit_status:'unknown'};
        const {w,get,d} = await page(de?'de':'en',false,false,'multi',{profiles:[row],quantum_available:true});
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
});

test('A pending notification change can be applied without offering a tunnel switch',async () => {
    const {get,button,requests,w} = await page('en-US',false,false,'notification');
    assert.equal(button('Apply rules and switch now'),undefined);
    const apply = [...get('notifications').querySelectorAll('button')].find(
        b => b.textContent === 'Apply notifications without changing the tunnel');
    apply.click();
    await tick();
    assert.deepEqual(requests.filter(r => r.method === 'POST').map(r => r.endpoint),['settings/activate']);
});

test('Disabling scheduled rotation on protected multihop saves once without a review or switch',async t => {
    const row = quantumRow(true,true);
    row.state.runtime = hybrid;
    const {w,get,requests} = await page('de',false,false,'multi',{profiles:[row],quantum_available:true});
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
});

test('Worldwide saves both roles, checks the saved revision and waits for explicit activation',async t => {
    const european = {...profile,entry_countries:['DE','FR','CH'],exit_countries:['DE','FR','CH']};
    const row = {id:profile.id,rev:'v1',draft:european,active:european,state:{pending:false}};
    const {get,button,w,requests} = await page('de',false,false,'multi',{profiles:[row]});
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
    const legacy = await page('en-US',false,false,'legacy');
    assert.equal(legacy.get('schedule').checked,true);
    assert.equal(legacy.get('multihop').checked,true);
    assert.ok(legacy.get('exit_mode'));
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
    assert.equal(ui.button('Jetzt rotieren').disabled,true);
    const recheck=ui.button('Paket erneut prüfen');
    assert.ok(recheck);
    ui.w.confirm=()=>{Object.assign(before,structuredClone(after));return true;};
    recheck.click();
    await tick();
    await tick();
    assert.match(ui.get('quantum_hint').textContent,/Paket verifiziert/);
    const fresh=await page('de',false,false,'multi',after);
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

async function pqPage(t,index,lang='en') {
    const ui=await page(lang,false,false,'multi',index);
    return {...ui,recheck:()=>ui.button(lang==='de'?'Paket erneut prüfen':'Recheck package'),
        rotate:()=>ui.button(lang==='de'?'Jetzt rotieren':'Rotate now'),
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

async function measuredPage(t,lang='en') {
    const index = pqIndex('verified');
    index.profiles[0].state.active_review = {verified:true, probe_safe:true};
    const ui = await pqPage(t,index,lang);
    const {w,get,button,posts,recheck} = ui;
    const measure = () => button(lang==='de' ? 'Entries aktiv über WAN messen' : 'Actively measure entries over WAN');
    const samples = () => [...get('rotation').querySelectorAll('tbody tr')]
        .filter(row => row.cells[0]?.textContent==='test-wg-002')
        .map(row => row.cells[2].textContent);
    function expectSamples(ms) {
        assert.deepEqual(samples(), ms ? [ms+' ms'] : []);
        assert.equal(!!get('entry_samples'), !!ms);
        if (!ms) assert.doesNotMatch(get('rotation').textContent,/Active WAN measurements|Aktive WAN-Messungen|30 ms/);
    }
    get('link_rotation').click();
    measure().click();
    await tick();
    expectSamples(30);
    assert.deepEqual(posts().map(p=>p.endpoint),['service/measure']);
    const ajax = w.$.ajax, indexes = [];
    w.$.ajax = async req => {
        const response = await ajax(req);
        if (req.url.endsWith('status/index')) indexes.push(response);
        return response;
    };
    async function partial(flow) {
        const count = indexes.length;
        get(flow==='audit'?'link_routing':'link_profiles').click();
        const control = flow==='audit' ? get('read_rules') : recheck();
        control.focus();
        control.click();
        await tick();
        assert.equal(indexes.length,count+1);
        assert.deepEqual(indexes.at(-1).catalog,index.catalog);
        assert.equal(ui.d.activeElement, flow==='audit' ? get('read_rules') : recheck() || get('quantum'));
        get('link_rotation').click();
    }
    return {...ui,index,expectSamples,partial,measure};
}

for (const flow of ['audit','recheck']) {
    for (const change of ['unchanged','changed','expired','missing digest','72 hours','one second over']) {
        test('WAN partial refresh · '+flow+' · '+change,async t=>{
            const lang = ['expired','72 hours','missing digest'].includes(change) ? 'de' : 'en';
            const {get,index,posts,submit,partial,expectSamples,requests}=await measuredPage(t,lang);
            const reads = () => requests.filter(p=>p.endpoint.startsWith('status/catalog')).length;
            const before = reads();
            submit('manual_entry','test-wg-004');
            submit('manual_exit','test-wg-003');
            const fields = [get('target_ms'),get('interval')];
            fields.forEach(input=>{input.value='0042';});
            if (change==='changed') index.catalog.version = 'b'.repeat(64);
            if (change==='missing digest') delete index.catalog.version;
            if (change==='expired') index.catalog.error = 'catalog_stale';
            if (['expired','72 hours','one second over'].includes(change))
                index.now = index.catalog.fetched + 72*3600 + (change==='72 hours'?0:1);
            await partial(flow);
            expectSamples(['unchanged','72 hours'].includes(change) ? 30 : null);
            assert.equal(reads(),before);
            assert.deepEqual(posts().map(p=>p.endpoint),['service/measure',
                flow==='audit'?'status/audit':'settings/installhelper']);
            assert.equal(get('manual_entry').value,'test-wg-004');
            assert.equal(get('manual_exit').value,'test-wg-003');
            for (const input of fields) {
                assert.ok(input.isConnected);
                assert.equal(input.value,'0042');
            }
            if (flow==='recheck' && ['changed','missing digest'].includes(change))
                assert.ok(get('msg').classList.contains('alert-danger'));
        });
    }
}

test('WAN timeout still checks the follow-up index and keeps the original error',async t=>{
    const {w,index,partial,expectSamples,get,posts}=await measuredPage(t);
    const ajax=w.$.ajax;
    w.$.ajax=async req=>{
        const reply=await ajax(req);
        if (req.url.includes('status/job/')) {
            index.catalog.version='b'.repeat(64);
            return {ok:true,status:'error',error:'timeout'};
        }
        return reply;
    };
    await partial('recheck');
    expectSamples(null);
    assert.match(get('msg').textContent,/Time limit reached/);
    assert.deepEqual(posts().map(p=>p.endpoint),['service/measure','settings/installhelper']);
});

test('WAN returning to an earlier catalogue cannot revive results before a fresh measurement',async t=>{
    const {w,index,partial,expectSamples,measure,posts}=await measuredPage(t);
    for (const letter of ['b','a']) {
        index.catalog.version=letter.repeat(64);
        await partial('audit');
        expectSamples(null);
    }
    const ajax=w.$.ajax;
    w.$.ajax=async req=>{
        const reply=await ajax(req);
        if (req.url.includes('status/job/')) reply.result['test-wg-002'].ms=41;
        return reply;
    };
    measure().click();
    await tick();
    expectSamples(41);
    assert.deepEqual(posts().map(p=>p.endpoint),['service/measure','status/audit','status/audit','service/measure']);
});

test('WAN incomplete or conflicting partial profile binding discards the active section',async t=>{
    for (const issue of ['missing','revision','family','time','fetched','stale flag']) {
        const {index,partial,expectSamples,posts}=await measuredPage(t);
        if (issue==='missing') index.profiles=[];
        if (issue==='revision') index.profiles[0].rev='new';
        if (issue==='family') index.profiles[0].draft.outer=6;
        if (issue==='time') index.now=null;
        if (issue==='fetched') delete index.catalog.fetched;
        if (issue==='stale flag') index.catalog.error='catalog_stale';
        await partial('recheck');
        expectSamples(null);
        assert.deepEqual(posts().map(p=>p.endpoint),['service/measure','settings/installhelper']);
    }
});

test('WAN discards results on preflight even if saving the edited draft fails',async t=>{
    const {w,index,get,button,posts,error,expectSamples}=await measuredPage(t);
    const name=get('name');
    name.value='Edited draft';
    name.dispatchEvent(new w.Event('input',{bubbles:true}));
    index.catalog.version='b'.repeat(64);
    error({ok:false,error:'invalid_profile',fields:{name:'invalid_name'}});
    button('Save draft').click();
    await tick();
    expectSamples(null);
    assert.ok(name.isConnected);
    assert.equal(name.value,'Edited draft');
    assert.deepEqual(posts().map(p=>p.endpoint),['service/measure','settings/save']);
});

test('WAN late index of a superseded profile cannot erase measurements of the new one',async t=>{
    const ui=await wanView(t);
    const [,b,c]=ui.profiles;
    await ui.perform(ui.measure());
    const pending=Promise.withResolvers();
    let delayed;
    ui.intercept((path,response)=>{
        if (!delayed && path==='status/index') {
            delayed=response;
            delayed.catalog.version='b'.repeat(64);
            return pending.promise;
        }
        if (path.startsWith('status/job/')) response.result['test-wg-002'].ms=42;
        return response;
    });
    ui.select(b.id);
    await tick();
    assert.ok(delayed);
    ui.select(c.id);
    await tick();
    assert.equal(ui.picker().value,c.id);
    assert.deepEqual(ui.rows(),[]);
    await ui.perform(ui.measure());
    pending.resolve(delayed);
    await tick();
    assert.deepEqual(ui.rows(),['42 ms']);
    assert.deepEqual(ui.posts().map(p=>p.body.id),[ui.profiles[0].id,c.id]);
});

for (const flow of ['audit','recheck']) {
    test('WAN partial refresh · '+flow+' · preserves evidence and a deliberate focus change',async t=>{
        const {w,d,get,index,posts,recheck,expectSamples}=await measuredPage(t);
        const result=get('routing').querySelector('option[value="untested"]').parentElement;
        result.value='passed';
        get(flow==='audit'?'link_routing':'link_profiles').click();
        const control=flow==='audit'?get('read_rules'):recheck();
        const pending=Promise.withResolvers(), ajax=w.$.ajax;
        w.$.ajax=async req=>{
            if (req.url.endsWith('/status/index')) await pending.promise;
            return ajax(req);
        };
        index.catalog.error='catalog_stale';
        control.focus();
        control.click();
        await tick();
        assert.ok(control.disabled && get('nav').inert);
        const other=d.body.appendChild(d.createElement('button'));
        other.focus();
        pending.resolve();
        await tick();
        assert.equal(d.activeElement,other);
        assert.equal(result.value,'passed');
        assert.ok(result.isConnected);
        expectSamples(null);
        assert.deepEqual(posts().map(p=>p.endpoint),['service/measure',
            flow==='audit'?'status/audit':'settings/installhelper']);
    });
}

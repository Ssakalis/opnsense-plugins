// Optional offline layout check. Install Playwright separately and run with the same
// OPNSENSE_CORE and PHP as tools/check.sh. CHROMIUM may point to a local executable.
// All responses are synthetic. No network request reaches a real server.
'use strict';
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const path = require('node:path');
const {chromium} = require('playwright');
const {allRights,activeActions,uuid, profile, relay, inv, fullPlan} = require('./browser-fixture.cjs');

const plugin = path.join(__dirname, '../src/opnsense/www/js/mullvadrotator');
const core = path.join(process.env.OPNSENSE_CORE, 'src/opnsense/www');
const partial = execFileSync(process.env.PHP || 'php', [path.join(__dirname, 'test_ui_native.php'), '--html']);

// Match the content width and sticky footer of the CE layout. Use the actual theme,
// typefaces, Volt form and plugin scripts, including their document-ready handler.
function documentHtml(lang, theme) {
    const scripts = ['common','mullvad','setup','catalog','routing','index'];
    return `<!doctype html><html lang="${lang}"><head><meta charset="utf-8">
      <meta name="viewport" content="width=device-width, initial-scale=1, minimum-scale=1">
      <link rel="stylesheet" href="/ui/themes/${theme}/build/css/main.css">
      <script src="/ui/js/jquery-3.5.1.min.js"></script>
      <script src="/ui/js/bootstrap.min.js"></script>
      <script src="/ui/js/bootstrap-select.min.js"></script>
      ${scripts.map(name => '<script src="/plugin/' + name + '.js"></script>').join('')}
      </head><body><main class="page-content col-sm-9 col-sm-push-3 col-lg-10 col-lg-push-2"><div class="row">
      <section class="page-content-main"><div class="container-fluid"><div class="row">
      <section class="col-xs-12">${partial}</section></div></div></section>
      <footer class="page-foot"><div class="container-fluid">OPNsense</div></footer>
      </div></main></body></html>`;
}

function responses(verified) {
    const active = {...profile, quantum:true, watchdog:true, interval:1, ipv6:'ipv4_only', notify_channels:['native'],
        days:[1,2,3,4,5,6,7], name:'Mullvad Europa · Multihop'};
    const time = Date.parse('2026-06-27T18:00:00Z') / 1000, version = 'a'.repeat(64);
    const relays = Array.from({length:53}, (_,n) => ({...relay(n, n%2 ? 'FR' : 'DE'),
        provider:'Example Networks', city_name:n%2 ? 'Paris' : 'Frankfurt am Main'}));
    const current = [relays[0].hostname,relays[1].hostname];
    const audit = {verified, guard_loaded:true, probe_safe:true, fingerprint:'scope', sources:fullPlan.sources,
        review:{4:[verified ? 'protected' : 'review_rules']}, review_basis:verified ? 'protection' : undefined,
        findings:[{status:'plausible',id:'17',detail:'WAN2 · IPv4',code:'wan'}], counters:{17:43}};
    const check = {time, status:'failed', reason:'tunnel_unresponsive', exit_status:'unknown'};
    const state = {actions:activeActions,managed:true, guard_loaded:true, current, audit, last_check:check,
        next_run:time+8*3600,watchdog:{status:'failed',failures:3,next_check:time+60},
        notifications:{time,event:'problem',delivered:['native'],failed:[]},
        preview:{time, rev:'v1', version, ranked:[{entry:relays[2].hostname,exit:relays[3].hostname,score:23.8,
            estimate_ms:21,entry_ms:19.2,history_days:7,time}]}};
    const row = {id:active.id,rev:'v1',draft:active,active,guard:fullPlan,state};
    return {
        index:{permissions:allRights,inventory:inv,profiles:[row],defaults:profile,catalog:{fetched:time,version},now:time+5,
            quantum_available:true,notify_available:['native']},
        catalog:{id:row.id,rev:row.rev,fetched:time,version,relays,summary:{countries:{DE:{total:27,entry:27,exit:0,pairs:702},
            FR:{total:26,entry:0,exit:26,pairs:0}},eu:['DE','FR'],europe:['DE','FR','CH'],pairs:702}},
        history:{id:row.id,rev:row.rev,history:[{time,trigger:'manual',old:current,new:current,decision:'rollback',error:'probe_path'}],
            checks:Array.from({length:20},(_,i) => ({...check,time:time-(19-i)*300})),
            records:[{time,family:4,device:'A',scenario:'down',result:'passed',delta:{17:5}}]},
        audit:{job:uuid(20)},job:{status:'done',progress:100,result:audit}
    };
}

async function inspectLayout(width) {
    // Let the browser and the table ResizeObservers settle after changing tab or size.
    await document.fonts.ready;
    await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    const errors = [];
    const visible = sel => [...document.querySelectorAll('#mv ' + sel)].filter(e => e.checkVisibility());
    if (innerWidth > width+1 || document.documentElement.scrollWidth > width+1) errors.push('page overflow ' + document.documentElement.scrollWidth);
    for (const e of visible(':is(button, input, select, summary, #mv_nav a)')) {
        if (e.closest('.mv-data')) continue; // Table scrollers are checked separately.
        const {left,right} = e.getBoundingClientRect();
        if (left < -1 || right > innerWidth+1) errors.push('control off screen: ' + (e.id || e.textContent.trim()));
        if (e.matches('button,#mv_nav a') && (e.scrollWidth > e.clientWidth+1 || e.scrollHeight > e.clientHeight+1))
            errors.push('clipped: ' + e.textContent.trim());
    }
    for (const label of visible(':is(dt, dd, #mv_profile_form b, #mv_nav a, th, td, label)')) {
        const range = document.createRange();
        for (const text of label.childNodes) {
            if (text.nodeType !== Node.TEXT_NODE) continue;
            for (const match of text.data.matchAll(/[\p{L}]{5,}/gu)) {
                range.setStart(text,match.index);
                range.setEnd(text,match.index + match[0].length);
                if (range.getClientRects().length > 1) errors.push('split word: ' + match[0]);
            }
        }
    }
    const tables = visible('table');
    for (const table of tables) {
        const wrap = table.closest('.table-responsive');
        if (!wrap) continue;
        const title = table.rows[0].innerText.slice(0,30);
        const box = wrap.getBoundingClientRect();
        if (wrap.scrollHeight > wrap.clientHeight + 1) {
            wrap.scrollTop = wrap.scrollHeight;
            if (wrap.tabIndex < 0 || !['auto','scroll'].includes(getComputedStyle(wrap).overflowY)
                || table.getBoundingClientRect().bottom > box.bottom+1) errors.push('last row hidden: ' + title);
            wrap.scrollTop = 0;
        }
        if (wrap.scrollWidth <= wrap.clientWidth + 1) continue;
        if (wrap.tabIndex < 0 || !wrap.parentElement.querySelector('.mv-scroll-hint')?.getClientRects().length)
            errors.push('inaccessible scroll: ' + title);
        if (box.left < -1 || box.right > innerWidth + 1 || !['auto','scroll'].includes(getComputedStyle(wrap).overflowX))
            errors.push('unreachable table: ' + title);
        wrap.scrollLeft = wrap.scrollWidth;
        if (table.getBoundingClientRect().right > box.right+1) errors.push('last column hidden: ' + title);
        wrap.scrollLeft = 0;
    }
    // At the bottom of the document no action should be under the fixed footer.
    scrollTo({top:document.documentElement.scrollHeight,behavior:'instant'});
    const bottom = document.querySelector('.page-foot').getBoundingClientRect().top;
    for (const e of visible(':is(button, input, select, .table-responsive)')) {
        if (!e.closest('table') && e.getBoundingClientRect().bottom > bottom+1)
            errors.push('under footer: ' + (e.id || e.outerHTML.slice(0,80)));
    }
    scrollTo({top:0,behavior:'instant'});
    return {errors:[...new Set(errors)],tables:tables.length};
}

async function run(browser, lang, theme, verified, desktop) {
    const sizes = desktop ? [[1440,900]] : [[320,568],[375,667],[390,844],[430,932],[667,375],[812,375]];
    const [width,height] = sizes[0];
    const page = await browser.newPage({isMobile:!desktop,hasTouch:!desktop,viewport:{width,height}});
    const press = locator => desktop ? locator.click({timeout:2000}) : locator.tap({timeout:2000});
    const issues = [], api = responses(verified), posts = [];
    const rotate = page.getByRole('button',{name:lang === 'de' ? 'Jetzt rotieren' : 'Rotate now',exact:true});
    const state = api.index.profiles[0].state;
    const original = api.catalog;
    function removeEntry() {
        const version = 'b'.repeat(64);
        api.index.catalog.version = version;
        api.catalog = {...original,version,relays:original.relays.filter(r=>r.hostname!=='test-wg-002')};
    }
    let changeOnCompletion = false, partial = false;
    page.on('pageerror', e => issues.push(e.message));
    await page.route('**/*', route => {
        const url = new URL(route.request().url()), p = url.pathname;
        if (url.origin !== 'https://test.invalid') return route.abort();
        if (p === '/') return route.fulfill({contentType:'text/html',body:documentHtml(lang,theme)});
        if (p.startsWith('/plugin/')) return route.fulfill({path:path.join(plugin,path.basename(p))});
        if (p.startsWith('/ui/')) return route.fulfill({path:path.join(core,p.slice(4))});
        if (route.request().method() === 'POST') posts.push({path:p,body:route.request().postDataJSON()});
        if (p === '/api/mullvadrotator/service/measure')
            return route.fulfill({json:{ok:true,job:uuid(21)}});
        if (p === '/api/mullvadrotator/status/job/'+uuid(21)) {
            if (changeOnCompletion) removeEntry();
            return route.fulfill({json:{ok:true,status:'done',progress:100,
                result:{'test-wg-002':{ms:30,sent:3,received:3,time:api.index.now}}}});
        }
        if (p === '/api/mullvadrotator/settings/installhelper') {
            if (partial) return route.fulfill({json:{ok:true,job:uuid(26)}});
            const failed = api.index.quantum_available;
            api.index.quantum_available = !failed;
            api.index.quantum_helper = failed ? 'failed' : 'verified';
            state.actions = failed ? {...activeActions,rotate:'quantum_unavailable'} : activeActions;
            if (failed) api.job = {status:'error',error:'quantum_verify'};
            return route.fulfill({json:{ok:true,job:uuid(failed ? 27 : 26)}});
        }
        const key = p.split('/')[4];
        if (p.startsWith('/api/mullvadrotator/status/') && Object.hasOwn(api,key))
            return route.fulfill({json:{ok:true,...api[key]}});
        issues.push('unexpected request: ' + p);
        return route.abort();
    });
    try {
        await page.goto('https://test.invalid/');
        await page.locator('#mv_link_history').waitFor({timeout:4000});
        assert(await page.evaluate(() => typeof $.fn.selectpicker === 'function'));
        const tabs = await page.locator('#mv_nav a').evaluateAll(nodes => nodes.map(n => n.id.slice(8)));
        assert.equal(tabs.length,8);
        for (const [width,height] of sizes) {
            await page.setViewportSize({width,height});
            let tables = 0;
            for (const tab of tabs) {
                await press(page.locator('#mv_link_' + tab));
                assert(await page.locator('#mv_'+tab).isVisible(),tab);
                if (tab === 'overview') {
                    for (const [label,clock] of [[lang === 'de' ? 'Nächste Rotation' : 'Next rotation','04:00:00'],
                                                 [lang === 'de' ? 'Nächste Prüfung' : 'Next check','20:01:00']]) {
                        const value = page.locator('#mv_overview dt').filter({hasText:label}).locator('+ dd');
                        assert(await value.isVisible());
                        assert((await value.textContent()).includes(clock),label);
                    }
                }
                if (tab === 'rotation') {
                    const days = page.locator('#mv_days');
                    assert(await days.isVisible());
                    assert.equal(await days.evaluate(e => e.selectedOptions.length),7);
                    assert.equal(await rotate.isEnabled(),verified);
                }
                if (tab === 'routing' && (width === 320 || desktop)) {
                    await press(page.locator('#mv_read_rules'));
                    await page.locator('#mv_routing').getByText('WAN2 · IPv4',{exact:true}).waitFor({timeout:3000});
                }
                await page.locator('#mv_'+tab+' details').evaluateAll(nodes => nodes.forEach(n => n.open = true));
                const result = await page.evaluate(inspectLayout,width);
                issues.push(...result.errors.map(e => width+' '+tab+' '+e));
                tables += result.tables;
            }
            assert(tables >= 11,'Missing rendered tables');
            console.log(lang,theme,verified ? 'verified' : 'blocked',width,height,tabs.length,'tabs',tables,'tables');
        }
        await page.setViewportSize({width,height});
        await press(page.locator('#mv_link_rotation'));
        const sample = page.locator('#mv_rotation tbody tr').filter({hasText:'test-wg-002'}).filter({hasText:'30 ms'});
        const reload = page.getByRole('button',{name:lang === 'de' ? 'Neu laden' : 'Reload',exact:true});
        const start = posts.length;
        const measure = async () => {
            page.once('dialog',dialog => dialog.accept());
            await press(page.getByRole('button',{name:lang === 'de' ? 'Entries aktiv über WAN messen' :
                'Actively measure entries over WAN',exact:true}));
        };
        await measure();
        await sample.waitFor({timeout:4000});
        issues.push(...(await page.evaluate(inspectLayout,width)).errors.map(e => width+' WAN '+e));
        const first = await sample.elementHandle();
        await press(reload);
        await page.waitForFunction(row=>!row.isConnected,first,{timeout:4000});
        assert(await sample.isVisible());
        assert(await page.locator('#mv_rotation').getByText(/19[.,]2 ms/).isVisible());
        if (verified) {
            changeOnCompletion = true;
            await measure();
        } else {
            removeEntry();
            await press(reload);
        }
        await sample.waitFor({state:'detached',timeout:4000});
        const post = {path:'/api/mullvadrotator/service/measure',body:{id:profile.id,rev:'v1',catalog:original.version}};
        assert.deepEqual(posts.slice(start),verified ? [post,post] : [post]);
        assert(!await page.locator('#mv_msg.alert-danger').count());
        console.log(lang,theme,verified ? 'automatic' : 'manual',width,height,'WAN reload');
        await press(page.getByRole('button',{name:lang === 'de' ? 'Tunnel anlegen' : 'Create tunnel',exact:true}));
        await page.locator('#mv_tunnel_setup[open] input').first().waitFor({timeout:3000});
        await page.locator('#mv_profiles details').evaluateAll(nodes => nodes.forEach(n => n.open = true));
        issues.push(...(await page.evaluate(inspectLayout,width)).errors.map(e => width+' setup '+e));

        // Start a separate keyboard-only flow. The audit POST above is unrelated.
        posts.length = 0;
        api.catalog = original;
        api.index.catalog.version = original.version;
        Object.assign(api.index,{quantum_available:false,quantum_helper:'unverified',quantum_verifiable:true});
        state.actions = {...activeActions,rotate:'quantum_unavailable'};
        await page.reload();
        await page.locator('#mv_link_rotation').press('Enter');
        assert(await rotate.isDisabled());
        await page.locator('#mv_link_profiles').press('Enter');
        const check = page.getByRole('button',{name:lang === 'de' ? 'Paket erneut prüfen' : 'Recheck package'});
        const name = page.locator('#mv_name');
        await name.fill('Keep draft');
        issues.push(...(await page.evaluate(inspectLayout,width)).errors.map(e => width+' before PQ '+e));
        page.once('dialog',dialog => dialog.accept());
        await check.press('Enter');
        await page.getByText(lang === 'de' ? 'Paket verifiziert' : 'Package verified',{exact:true})
            .first().waitFor({timeout:4000});
        assert(await check.evaluate(e => e === document.activeElement),'Recheck keyboard focus lost');
        assert.equal(await name.inputValue(),'Keep draft');
        issues.push(...(await page.evaluate(inspectLayout,width)).errors.map(e => width+' after PQ '+e));
        await page.locator('#mv_link_rotation').press('Enter');
        assert.equal(await rotate.isEnabled(),verified);
        const request = {path:'/api/mullvadrotator/settings/installhelper',body:{confirm:true,verify_only:true}};
        assert.deepEqual(posts,[request]);
        await page.locator('#mv_link_profiles').press('Enter');
        page.once('dialog',dialog => dialog.accept());
        await check.press('Space');
        await page.locator('#mv_msg.alert-danger').waitFor({timeout:4000});
        assert(await check.evaluate(e => e === document.activeElement),'Failed recheck keyboard focus lost');
        assert.equal(await name.inputValue(),'Keep draft');
        issues.push(...(await page.evaluate(inspectLayout,width)).errors.map(e => width+' failed PQ '+e));
        await page.locator('#mv_link_rotation').press('Enter');
        assert(await rotate.isDisabled());
        issues.push(...(await page.evaluate(inspectLayout,width)).errors.map(e => width+' blocked rotation '+e));
        assert.deepEqual(posts,[request,request]);
        console.log(lang,theme,verified ? 'verified' : 'blocked',width,height,'PQ keyboard');

        // A partial index refresh must clear only the active WAN results.
        posts.length = 0;
        partial = true;
        changeOnCompletion = false;
        Object.assign(api,responses(true));
        Object.assign(api.index,{quantum_helper:'verified',quantum_verifiable:true});
        api.index.profiles[0].state.active_review = api.index.profiles[0].state.audit;
        await page.reload();
        await page.locator('#mv_link_rotation').press('Enter');
        await measure();
        await sample.waitFor({timeout:4000});
        const entry = page.locator('#mv_manual_entry');
        await entry.selectOption('test-wg-004');
        const action = verified ? check : page.locator('#mv_read_rules');
        if (verified) {
            await page.locator('#mv_link_profiles').press('Enter');
            await name.fill('Still editing');
            api.index.now = api.index.catalog.fetched + 72*3600 + 1;
            page.once('dialog',dialog => dialog.accept());
        } else {
            await page.locator('#mv_link_routing').press('Enter');
            api.index.catalog.version = 'b'.repeat(64);
        }
        const response = page.waitForResponse(r=>r.url().endsWith('status/index'),{timeout:4000});
        await action.press('Enter');
        const fresh = await (await response).json();
        assert.deepEqual(fresh.catalog,api.index.catalog);
        assert.equal(fresh.now,api.index.now);
        await sample.waitFor({state:'detached',timeout:4000});
        if (!verified) await page.waitForFunction(()=>!document.getElementById('mv_read_rules').disabled,null,{timeout:4000});
        assert(await action.evaluate(e=>document.activeElement===e),'Partial refresh lost keyboard focus');
        if (verified) assert.equal(await name.inputValue(),'Still editing');
        await page.locator('#mv_link_rotation').press('Enter');
        assert.equal(await entry.inputValue(),'test-wg-004');
        assert.equal(await page.locator('#mv_entry_samples').count(),0);
        assert(await page.locator('#mv_rotation').getByText(/19[.,]2 ms/).isVisible());
        assert.deepEqual(posts,[post,verified ? request : {path:'/api/mullvadrotator/status/audit',
            body:{id:profile.id,rev:'v1'}}]);
        console.log(lang,theme,verified ? 'recheck' : 'audit',width,height,'WAN partial');
    } finally {
        await page.close();
    }
    return issues;
}

(async () => {
    const browser = await chromium.launch({executablePath:process.env.CHROMIUM});
    try {
        const issues = [];
        for (const [lang,theme] of [['de','opnsense'],['de','opnsense-dark'],
                                    ['en','opnsense'],['en','opnsense-dark']]) {
            for (const verified of [false,true]) {
                for (const desktop of [false,true]) {
                    const results = await run(browser,lang,theme,verified,desktop);
                    issues.push(...results.map(err => lang + ' ' + err));
                }
            }
        }
        assert.deepEqual([...new Set(issues)],[]);
    } finally {
        await browser.close();
    }
})();

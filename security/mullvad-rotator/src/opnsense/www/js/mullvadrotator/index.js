window.mvStart = async function () {
    'use strict';
    const {get, t, de, unknown, explain, reviewDetail, retainedReview, el, tools, note, notify, button, options, selector, selected, table} = window.mvUI;
    const sections = {
        overview: t('Overview', 'Übersicht'),
        profiles: t('Profiles', 'Profile'),
        catalog: t('Servers and countries', 'Server und Länder'),
        rotation: 'Rotation',
        watchdog: 'Watchdog',
        notifications: t('Notifications','Benachrichtigungen'),
        routing: t('Routing and kill switch', 'Routing und Kill Switch'),
        history: t('History and diagnostics', 'Verlauf und Diagnose')
    };
    let data, inventory, catalog, status, draft, history, zone, entrySamples, opened;
    let current = 'overview', dirty = false, busy = false, ready = false, generation = 0, view = 0;
    const localDate = epoch => epoch ? new Date(epoch * 1000).toLocaleString(de ? 'de-DE' : 'en-GB',
        {timeZone: zone, dateStyle:'medium',timeStyle:'medium'}) : unknown;
    const age = epoch => {
        if (!epoch || epoch > data.now) return unknown;
        const seconds = Math.floor(data.now - epoch);
        return seconds < 60 ? seconds + ' s' : seconds < 3600 ? Math.floor(seconds/60) + ' min' :
            Math.floor(seconds/3600) + ' h ' + Math.floor(seconds % 3600 / 60) + ' min';
    };
    const number = (value, units = ' ms') => Number.isFinite(value) ? Number(value.toFixed(3)) + units : unknown;
    const state = () => status?.state || {};
    const profile = () => status && {...status.draft, id:status.id, rev:status.rev};
    const active = () => status?.active || draft;
    const multi = p => p.multihop !== false;
    const sameMode = (a,b) => multi(a) === multi(b) && !!a.quantum === !!b.quantum;
    const quantumLabel = t('Quantum resistance','Quantenresistenz');
    const quantumSuite = 'ML-KEM-1024 + HQC-256';
    const quantumHintText = t('Experimental','Experimentell') + ' · ' + quantumSuite + '. ';
    // Historical checks can describe a different session on the same endpoint.
    const quantumSession = s => s.managed && !s.critical && !s.quantum_pending && !s.released &&
        !s.issues?.includes('external_change') && s.runtime?.quantum === true &&
        s.runtime.matches === true && s.runtime.loaded_endpoint && s.runtime.quantum_suite === quantumSuite;
    let expiry, helperRequest = 0;
    function tunnelState() {
        clearTimeout(expiry);
        const label = el('span');
        label.id = 'mv_tunnel_state';
        if (!status?.active) return label;
        const expire = () => {label.textContent = t('Tunnel unverified','Tunnel nicht bestätigt');};
        expire();
        const s = state(), check = s.last_check, live = s.runtime, before = check?.runtime;
        const now = data.now + (performance.now() - opened) / 1000;
        if (!s.managed || s.critical || s.quantum_pending || s.released || s.issues?.some(code => code !== 'routing_changed') ||
            !live || !before || !Number.isFinite(check.time) || check.time > data.now || now - check.time >= 180) return label;
        const matched = live.interface_up && before.interface_up && live.matches && before.matches && live.loaded_endpoint &&
            [live.rx, live.tx, live.handshake, before.rx, before.tx, before.handshake].every(Number.isFinite) &&
            live.loaded_endpoint === before.loaded_endpoint && live.quantum_suite === before.quantum_suite &&
            (!status.active.quantum || quantumSession(s));
        let until = check.time + 180;
        if (matched && check.verified && ['healthy','degraded'].includes(check.status) &&
            check.exit_status !== 'mismatch' && live.handshake > 0 && live.handshake >= before.handshake &&
            live.handshake <= data.now && now - live.handshake < 180 && live.rx >= before.rx && live.tx >= before.tx) {
            label.textContent = t('Tunnel connected','Tunnel verbunden') +
                (check.status === 'degraded' ? ' · ' + explain('degraded') : '');
            until = Math.min(until, live.handshake + 180);
        } else if (check.status === 'failed' && (
            (check.reason === 'interface_down' && live.interface_up === false && before.interface_up === false) ||
            (check.reason === 'tunnel_unresponsive' && matched && live.rx === before.rx && live.handshake === before.handshake))) {
            label.textContent = t('Tunnel down','Tunnel ausgefallen');
        } else return label;
        // A tab may stay open long after a check. Expire the label without network traffic.
        expiry = setTimeout(expire, (until - now) * 1000);
        return label;
    }
    const mode = p => (multi(p) ? 'Multihop' : 'Single-Hop · UDP 51820') +
        (p.quantum ? t(' · Quantum resistance required',' · Quantenresistenz erforderlich') : '');
    const quantumProtected = () => status?.active?.quantum || state().quantum_pending;
    const helperReady = () => data.quantum_available === true &&
        (data.quantum_helper === undefined || ['verified','manual'].includes(data.quantum_helper));
    const quantumIssue = p => p?.quantum && !helperReady() ? 'quantum_unavailable' :
        (p?.quantum || quantumProtected()) && (!status?.guard?.managed || state().guard_loaded !== true) &&
            (state().audit?.guard_error || 'quantum_guard');
    const quantumWarning = quantumHintText + t('No automatic fallback. If key exchange fails, the tunnel may remain blocked.',
        'Kein automatischer Rückfall. Scheitert der Schlüsselaustausch, kann der Tunnel gesperrt bleiben.');
    const mtuHint = p => p.quantum && multi(p) ?
        t('Required on both hops. Applying sets the tunnel MTU to 1280 bytes.',
            'Für beide Hops erforderlich. Beim Übernehmen setzt der Rotator die Tunnel-MTU auf 1280 Byte.') :
        status?.active?.quantum && multi(status.active) &&
            t('Applying restores the original tunnel MTU.', 'Beim Übernehmen stellt der Rotator die ursprüngliche Tunnel-MTU wieder her.');
    const relay = t('Server','Server');
    const describe = pair => Array.isArray(pair) ? (pair[0] === pair[1] ? pair[0] : pair.join(' → ')) : '—';
    const warnIP = t('Changing the public IP may interrupt connections. Continue?',
        'Die neue öffentliche IP kann Verbindungen unterbrechen. Fortfahren?');
    const disruption = t('A temporary client block may interrupt even local services. Use independent management access.',
        'Eine vorübergehende Client-Sperre kann auch lokale Dienste unterbrechen. Unabhängigen Verwaltungszugang verwenden.');
    const transferWarning = () => (state().current_allowed === false || state().blocked?.[state().current?.join('|')]) && disruption;
    // Keep the last complete view intact until all three reads agree. A modal may
    // outlive its original tab, profile, revision or even a reload of the same row.
    const identity = row => JSON.stringify([row?.id,row?.rev,row?.paused,row?.guard,
        row?.state?.guard_status === 'unconfirmed' ? row.state.guard_target || true : null,
        ...[row?.active,row?.draft].map(p => p && [p.name,p.instance,p.server,p.peer])]);
    const binding = () => ({generation,view,id:status?.id || '',rev:status?.rev || '',identity:identity(status)});
    const matches = token => ready && token.generation === generation && token.view === view &&
        token.identity === identity(status) && get('toolbar').querySelector('select')?.value === token.id;
    function controls() {
        get('toolbar').inert = busy;
        get('nav').inert = get('overview').parentNode.inert = busy || !ready;
        if (get('review')) get('review').disabled = busy || !ready || unconfirmed();
        get('work').textContent = busy ? t('Please wait…', 'Bitte warten…') : '';
    }
    const wizardDirty = () => get('tunnel_setup')?.unsaved?.() === true;
    const discardWizard = () => get('tunnel_setup')?.discard?.();
    const discardQuestion = t('Discard unsaved edits, including any tunnel inputs?',
        'Ungespeicherte Eingaben einschließlich Tunnel-Assistent verwerfen?');
    const activeReview = () => state().active_review || (!state().pending ? state().audit : undefined);
    // Empty reason from the backend means this action may start preflight.
    // Unknown permissions and missing or stale decisions never enable a write.
    const activeActions = new Set(['rotate','manual','check','restore','release','baseline','resume']);
    const needsCatalog = new Set(['rotate','manual','restore','reassign','measure','release','baseline','resume']);
    const stale = index => index.catalog?.error === 'catalog_stale' || !Number.isFinite(index.now) ||
        !Number.isFinite(index.catalog?.fetched) || !(index.catalog.fetched > 0) ||
        !(index.now >= index.catalog.fetched && index.now - index.catalog.fetched <= 72*3600);
    function block(action, index = data, row = status) {
        const s = row?.state;
        if (!['audit','preview'].includes(action) && index.permissions?.[action] !== true) return 'forbidden';
        if (index.can_operate === false && !settings.has(action) && !['save','gateway','tunnel','audit','preview'].includes(action)) {
            return 'forbidden';
        }
        if (['refresh','installhelper'].includes(action)) return '';
        if (s?.critical && !(['guard','audit'].includes(action) && s.guard_status === 'unconfirmed')) return s.critical;
        if (needsCatalog.has(action) && stale(index)) return 'catalog_stale';
        if (action === 'measure' && !/^[a-f0-9]{64}$/.test(index.catalog.version)) return 'catalog_changed';
        if (activeActions.has(action)) {
            const reason = s?.actions?.[action];
            return typeof reason === 'string' ? reason : 'manual_required';
        }
        return '';
    }
    function actionButton(action, ...args) {
        const b = button(...args);
        const reason = block(action);
        if (reason) {
            b.disabled = true;
            b.title = explain(reason);
            b.setAttribute('aria-description',b.title);
        }
        return b;
    }
    const unconfirmed = () => state().guard_status === 'unconfirmed';
    async function confirm(prompt, token = binding()) {
        if (!matches(token)) return false;
        const names = [status?.active, status?.draft || draft].filter(Boolean).map(p =>
            [p.name || t('New profile','Neues Profil'),p.server && p.instance != null && 'wg' + p.instance].filter(Boolean).join(' · '));
        return await window.confirm([...new Set(names),prompt].join('\n')) && matches(token);
    }
    const saveHint = t('Save your draft first.', 'Zuerst den Entwurf speichern.');
    const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
    const notificationDraft = () => state().notifications_only || state().settings_with_notifications;
    const needsReview = () => status?.active && state().pending && !state().settings_only && !notificationDraft();
    const changedFields = p => Object.keys(p).filter(k => JSON.stringify(p[k]) !== JSON.stringify(status.active[k]));
    function canSaveSettings() {
        if (!status?.active || state().quantum_pending) return false;
        if (!dirty) return state().settings_only === true;
        // A saved draft can already include unapplied tunnel changes from another tab.
        const fields = changedFields(draft);
        return fields.length > 0 && Array.isArray(data.settings_fields) && fields.every(k => data.settings_fields.includes(k));
    }
    function updateSave(b, direct) {
        b.textContent = direct ? t('Save settings','Einstellungen speichern') : b.dataset.draftLabel;
        b.disabled = !!block('save') || unconfirmed() || (!!status && !dirty && !direct);
    }
    const sync = () => {
        get('dirty').textContent = dirty || wizardDirty() ? t('Unsaved edits', 'Ungespeicherte Änderungen') :
            status?.active && state().pending ? t('Draft saved · not active yet', 'Entwurf gespeichert · noch nicht aktiv') : '';
        get('review').hidden = dirty || !needsReview() ||
            (current === 'rotation' && get('apply')?.disabled === false);
        const direct = canSaveSettings();
        document.querySelectorAll('#mv .mv-save').forEach(b => updateSave(b,direct));
        if (get('decision')) get('decision').hidden = dirty;
    };
    function change(key, value) {
        if (!ready) return;
        view++;
        if (!dirty) get('suggestions')?.remove();
        draft[key] = value;
        dirty = !status || JSON.stringify(draft) !== JSON.stringify(status.draft);
        sync();
    }
    const fieldId = key => Object.hasOwn(sections,key) ? key + '_field' : key;
    function validation(fields) {
        get('profiles').parentNode.querySelectorAll('.mv-error').forEach(e => e.remove());
        get('profiles').parentNode.querySelectorAll('[aria-invalid]').forEach(e => e.removeAttribute('aria-invalid'));
        let first = null;
        for (const [k,v] of Object.entries(fields || {})) {
            const field = get(fieldId(k));
            if (!field || !field.matches('select,input')) continue;
            const error = el('div', explain(v), 'mv-error text-danger');
            error.setAttribute('role','alert');
            field.after(error);
            field.setAttribute('aria-invalid','true');
            first ||= field;
        }
        if (first) {
            show(first.closest('section').id.slice(3));
            const group = first.closest('details');
            if (group) group.open = true;
            first.focus();
        }
    }
    const explainError = (path, error) => explain(path === 'settings/installhelper' && error === 'quantum_conflict' ?
        'quantum_install_conflict' : error);
    async function api(path, body = null) {
        // default.volt registers jQuery's X-CSRFToken hook before this page's ready handler.
        const request = {url:'/api/mullvadrotator/' + path, dataType:'json', timeout:45000, global:false};
        if (body !== null) Object.assign(request, {
            method:'POST',data:JSON.stringify(body),contentType:'application/json; charset=utf-8'
        });
        let result;
        try {
            result = await $.ajax(request);
        } catch (e) {
            if (e.responseJSON?.error) result = e.responseJSON;
            else throw new Error(e.status === 403 ? explain('forbidden') :
                t('Request failed. Check your permissions and the service.', 'Anfrage fehlgeschlagen. Rechte und Dienst prüfen.'));
        }
        if (!result?.ok) {
            if (body !== null) validation(result?.fields);
            const issues = Object.entries(result?.fields || {}).map(([k,v]) => k + ' · ' + explain(v)).join('\n');
            throw new Error([explainError(path, result?.error), issues].filter(Boolean).join('\n'));
        }
        return result;
    }
    async function exclusive(work, token = binding()) {
        if (busy || !matches(token)) throw new Error(explain('busy'));
        busy = true;
        controls();
        try {
            return await work(() => matches(token));
        } finally {
            busy = false;
            controls();
        }
    }
    function rowFor(index, id) {
        const row = id === undefined ? index.profiles[0] : index.profiles.find(p => p.id === id);
        if (id && !row) throw new Error(t('The selected profile no longer exists.', 'Das gewählte Profil existiert nicht mehr.'));
        if (row && (!row.id || !row.rev || row.draft?.id !== row.id || (row.active && row.active.id !== row.id) ||
            index.profiles.filter(p => p.id === row.id).length !== 1)) throw new Error(explain('revision_changed'));
        return row;
    }
    function discardSamples() {
        entrySamples = null;
        get('entry_samples')?.remove();
    }
    // A partial read cannot replace the relay list. Invalidate the current
    // table before rejecting a conflicting index, never on a superseded read.
    function partialRow(index, token) {
        if (!matches(token)) throw new Error(explain('revision_changed'));
        let row;
        try {
            row = rowFor(index,token.id);
            if (identity(row) !== token.identity) throw new Error(explain('revision_changed'));
        } catch (error) {
            discardSamples();
            throw error;
        }
        if (entrySamples && !currentSamples(entrySamples,index,row,catalog)) discardSamples();
        return row;
    }
    async function freshIndex(token, action) {
        const index = await api('status/index');
        const row = partialRow(index,token);
        const reason = block(action,index,row);
        if (reason) throw new Error(explain(reason));
        if (row?.state?.guard_status === 'unconfirmed' && !['guard','audit'].includes(action)) throw new Error(explain('guard_unconfirmed'));
        return index;
    }
    async function boundPost(path, body, token) {
        const action = path.split('/')[1];
        const reason = block(action);
        if (reason) throw new Error(explain(reason));
        const global = action === 'installhelper' || action === 'refresh';
        const read = action === 'audit' || action === 'preview';
        if (!global && !token.id && action !== 'save') throw new Error(saveHint);
        if (unconfirmed() && !global && action !== 'audit') {
            if (action !== 'guard' || !state().guard_target || body.enabled !== true ||
                JSON.stringify(body.plan) !== JSON.stringify(state().guard_target)) {
                throw new Error(explain('guard_unconfirmed'));
            }
        }
        // Catch changes made outside this tab before posting. The worker also
        // validates the revision under lock, including races after this GET.
        if (token.id && !global && !read) {
            const index = await freshIndex(token, action);
            if (action === 'measure' && body.catalog !== index.catalog.version) throw new Error(explain('catalog_changed'));
            if (action === 'reassign') {
                const replacement = index.profiles.find(p => p.id === token.id).state.reassignment;
                if (!replacement?.allowed || !body.catalog || replacement.catalog !== body.catalog ||
                    body.catalog !== index.catalog.version || replacement.reason !== state().reassignment?.reason ||
                    JSON.stringify(replacement.previous) !== JSON.stringify(state().reassignment?.previous)) {
                    throw new Error(explain('revision_changed'));
                }
            }
        }
        if (!matches(token)) throw new Error(explain('revision_changed'));
        return api(path, body);
    }
    const settings = new Set(['activate','pause','resume','remove','release','baseline','clear','record','notifytest','guard','installhelper']);
    async function job(action, extra = {}, token = binding()) {
        const installing = action === 'installhelper';
        if (!installing && (dirty || (!status && action !== 'refresh'))) throw new Error(saveHint);
        return exclusive(async () => {
            const controller = settings.has(action) ? 'settings' : ['audit','preview'].includes(action) ? 'status' : 'service';
            const path = controller + '/' + action;
            const body = installing ? {confirm:true,...extra} : action === 'refresh' ? {} :
                {...extra,id:token.id,rev:token.rev};
            const response = await boundPost(path, body, token);
            if (installing && !response.job) throw new Error(explain('quantum_install'));
            if (!response.job) return response;
            const stop = Date.now() + 600000;
            const id = response.job;
            notify('');
            do {
                const info = await api('status/job/' + encodeURIComponent(id));
                get('work').textContent = id + ' · ' + explain(info.status) + ' · ' + (info.progress ?? 0) + '%';
                if (info.status === 'done') {
                    if (installing) return api('status/index');
                    const result = info.result || {};
                    if (action === 'notifytest' && result.failed?.length) {
                        notify(explain('notify_failed') + ' · ' + result.failed.join(', '), true);
                        return result;
                    }
                    if ((action === 'record' || action === 'audit') && status && result.fingerprint) {
                        if (status.state.active_review && !unconfirmed()) {
                            // Refresh action eligibility without rebuilding the in-progress evidence form.
                            const next = await freshIndex(token, 'audit');
                            const current = rowFor(next,token.id).state;
                            status.state.actions = current.actions;
                            status.state.active_review = current.active_review;
                            status.state.guard_loaded = current.guard_loaded;
                            data.permissions = next.permissions;
                            data.can_operate = next.can_operate;
                            if (next.catalog && next.catalog.version === catalog.version && Number.isFinite(next.now)) {
                                data.catalog = next.catalog;
                                data.now = next.now;
                                opened = performance.now();
                            }
                        } else if (typeof result.guard_loaded === 'boolean') {
                            status.state.guard_loaded = result.guard_loaded;
                        }
                        status.state.audit = result;
                        refreshDecisions();
                    }
                    notify([id,explain('done'),result.status && explain(result.status),
                        result.decision && explain(result.decision),result.reason && explain(result.reason)].filter(Boolean).join(' · '));
                    return result;
                }
                if (info.status === 'error') {
                    validation(info.result?.fields);
                    const code = info.error || info.result?.error;
                    throw Object.assign(new Error(id + ' · ' + explainError(path, code)), {code});
                }
                await wait(1250);
            } while (Date.now() < stop);
            throw new Error(id + ' · ' + explain('timeout') + t('. Check history before retrying.', '. Vor erneutem Versuch Verlauf prüfen.'));
        }, token);
    }
    // The catalogue digest covers keys (omitted from the public rows). Bind
    // each eligible hostname to its actual WAN address before starting a job.
    function entryEndpoints(row, list) {
        const addresses = Object.create(null);
        for (const r of list.relays) {
            const valid = r.active === true && !r.errors?.length && r.entry_reasons?.length === 0;
            addresses[r.hostname] = valid && !Object.hasOwn(addresses,r.hostname) ?
                r['ipv' + row.draft.outer + '_addr_in'] : null;
        }
        return Object.freeze(addresses);
    }
    function currentSamples(samples, next, row, list) {
        if (!samples || samples.id !== row?.id || samples.rev !== row.rev || samples.outer !== row.draft.outer ||
            samples.version !== next.catalog?.version || samples.version !== list.version || stale(next)) return null;
        const endpoints = entryEndpoints(row,list);
        const rows = samples.rows.filter(([host]) => endpoints[host] && endpoints[host] === samples.endpoints[host]);
        return rows.length ? {...samples,rows} : null;
    }
    async function run(action, extra = {}, prompt = '') {
        const token = binding();
        if (busy || !matches(token)) return;
        if (unconfirmed() && !['audit','guard','refresh'].includes(action)) return notify(explain('guard_unconfirmed'),true);
        if (block(action)) return notify(explain(block(action)),true);
        if (wizardDirty()) {
            if (!await confirm(discardQuestion,token)) return;
            discardWizard();
        }
        if (prompt && !await confirm(prompt,token)) return;
        if (!matches(token) || busy) return;
        try {
            const origin = action === 'measure' && Object.freeze({id:token.id, rev:token.rev,
                outer:status.draft.outer, version:catalog.version, endpoints:entryEndpoints(status,catalog)});
            const result = await job(action, origin ? {catalog:origin.version} : extra, token);
            if (!matches(token)) return;
            const samples = origin ? {...origin,rows:Object.entries(result)} : entrySamples;
            if (await reload(action === 'remove' ? '' : token.id, false, samples)) return result;
        } catch (err) {
            if (!busy && !dirty && matches(token) && !await reload(token.id)) return;
            if (err.code === 'manual_review_required' && reviewDetail(state().audit)) {
                err.message += '\n' + reviewDetail(state().audit);
            }
            throw err;
        }
    }
    async function reviewDraft() {
        if (dirty || busy || !ready || unconfirmed() || !needsReview()) return;
        const {id, rev} = status;
        // A failed retry must not leave the previous preview ready for activation.
        delete status.state.preview;
        renderRotation();
        show('rotation');
        get('toolbar').scrollIntoView({block:'center'});
        const token = binding();
        await job('audit',{},token);
        await job('preview',{},token);
        if (!await exclusive(() => reload(id),token)) return;
        if (status?.rev !== rev) throw new Error(explain('revision_changed'));
        notify('');
    }
    async function save(review) {
        const token = binding();
        const direct = canSaveSettings();
        if (busy || !matches(token) || unconfirmed() || (status && !dirty && !direct)) return;
        if (block('save')) return;
        if (wizardDirty()) {
            if (!await confirm(discardQuestion,token)) return;
            discardWizard();
        }
        const saved = await exclusive(async () => {
            const payload = {...draft};
            if (status) Object.assign(payload, {id:token.id, rev:token.rev});
            else {
                delete payload.id;
                delete payload.rev;
            }
            const request = {profile:payload};
            if (direct) request.apply_settings = true;
            const result = await boundPost('settings/save', request, token);
            if (!result.id || (token.id && result.id !== token.id)) throw new Error(explain('revision_changed'));
            if (!await reload(result.id)) return false;
            if (direct && result.settings_applied !== true) throw new Error(explain('settings_changed'));
            return true;
        },token);
        if (!saved) return;
        if (direct) {
            notify(explain('settings_applied'));
        } else if (review && needsReview()) {
            await reviewDraft();
        } else {
            notify(t('Draft saved.', 'Entwurf gespeichert.'));
        }
    }
    function footer(review = false) {
        const check = review && !!status?.active;
        const submit = actionButton('save', check ? t('Save and review','Speichern und prüfen') : t('Save draft','Entwurf speichern'),
            () => save(check), 'primary');
        submit.classList.add('mv-save');
        submit.dataset.draftLabel = submit.textContent;
        updateSave(submit,canSaveSettings());
        return tools(submit, el('span', t('Saves all tabs. The tunnel stays unchanged.',
            'Speichert alle Reiter. Der Tunnel bleibt unverändert.')));
    }
    function field(key, label, type, multi = false, hint = '') {
        const div = el('div', null, 'mv-control');
        const title = el('label',label);
        const input = el(Array.isArray(type) ? 'select' : 'input', null, 'form-control');
        input.id = title.htmlFor = 'mv_' + fieldId(key);
        if (Array.isArray(type)) {
            options(input, type, draft[key], multi);
            if (!multi && input.value) input.options[0].disabled = true;
            input.onchange = () => change(key, multi ? selected(input).map(v => key === 'days' ? Number(v) : v) : input.value);
        } else if (type === 'checkbox') {
            input.className = '';
            input.type = type;
            input.checked = !!draft[key];
            input.onchange = () => change(key, input.checked);
            title.prepend(input,' ');
        } else {
            input.type = type;
            input.value = draft[key] ?? '';
            input.oninput = () => change(key, type === 'number' ? input.valueAsNumber : input.value);
        }
        div.append(title);
        if (type !== 'checkbox') div.append(input);
        if (hint) div.append(el('small', hint));
        return div;
    }
    function show(key) {
        view++;
        current = key;
        sync();
        const setup = get('tunnel_setup');
        if (key !== 'profiles' && setup) setup.open = false;
        for (const id of Object.keys(sections)) {
            get(id).hidden = id !== key;
            get('link_' + id).parentNode.classList.toggle('active', id === key);
            get('link_' + id).setAttribute('aria-current', id === key ? 'page' : 'false');
        }
    }
    function renderToolbar() {
        const choices = data.profiles.map(p => [p.id, p.draft.name]);
        choices.push(['', t('New profile', 'Neues Profil')]);
        const select = selector(t('Profile', 'Profil'), choices, status?.id || '', async id => {
            select.value = status?.id || '';
            if (!busy && select.isConnected && await reload(id,true) && !id) show('profiles');
        });
        const dirtyLabel = el('span', '', 'mv-changed');
        dirtyLabel.id = 'mv_dirty';
        const review = button(t('Review draft','Entwurf prüfen'), reviewDraft);
        review.id = 'mv_review';
        get('toolbar').replaceChildren(
            el('strong','Mullvad Rotator'), select,
            button(t('New profile','Neues Profil'), async () => {
                if (!busy && await reload('',true)) show('profiles');
            }), actionButton('tunnel',t('Create tunnel','Tunnel anlegen'), async () => {
                if (busy || !ready || unconfirmed() || block('tunnel')) return;
                if (!get('tunnel_setup') && !await reload('',true)) return;
                show('profiles');
                const setup = get('tunnel_setup');
                setup.open = true;
                setup.scrollIntoView({block:'center'});
                setup.querySelector('input')?.focus({preventScroll:true});
            }), button(t('Reload','Neu laden'), async () => {
                if (!busy) await reload(status?.id || '',true);
            }),
            el('span', !status ? '' : state().quantum_pending ? t('Activation incomplete','Aktivierung unvollständig') :
                !status.active ? t('Inactive draft','Inaktiver Entwurf') :
                status.paused ? t('Profile paused','Profil pausiert') : t('Profile active','Profil aktiv')),
            tunnelState(), dirtyLabel, review
        );
        if (block('save') === 'forbidden' && block('rotate') === 'forbidden') {
            get('toolbar').append(el('span',t('Read-only access','Nur Leserechte')));
        }
        sync();
    }
    function renderNavigation() {
        get('nav').replaceChildren(...Object.entries(sections).map(([id,title]) => {
            const li = el('li');
            const a = el('a',title);
            a.href = '#mv_' + id;
            a.id = 'mv_link_' + id;
            a.onclick = e => {e.preventDefault(); if (ready && !busy) show(id);};
            li.append(a);
            return li;
        }));
    }
    function serverLabel(s) {
        return s.name + ' · ' + s.interface + t(' · instance ', ' · Instanz ') + s.instance;
    }
    function setupLinks() {
        const links = tools();
        links.append(t('Native setup', 'Native Einrichtung'));
        for (const [label,url] of [
            ['WireGuard','/ui/wireguard/general#instances'],
            ['Interfaces','/ui/interfaces/assignment'],
            ['Gateways','/ui/routing/configuration'],
            [t('Aliases','Aliase'),'/ui/firewall/alias']
        ]) {
            const link = el('a',label);
            link.href = url;
            link.target = '_blank';
            link.rel = 'noopener noreferrer';
            links.append(link);
        }
        return links;
    }
    function renderCatalog() {
        window.mvCatalog(get('catalog'), {catalog,cache:data.catalog,draft,change,confirm,field,age,refresh:block('refresh') ? null : () => run('refresh'),footer:() => footer(true),
            modeChanged: !sameMode(draft,status?.draft || data.defaults)});
    }
    function renderProfile() {
        const wizard = get('tunnel_setup');
        const inv = inventory;
        const interfaces = inv.interfaces.map(i => [i.id, i.name + ' · ' + i.id + ' (' + i.device + ')']);
        const aliases = inv.aliases.map(a => [a.name, a.name + ' · ' + a.type]);
        const gateways = family => inv.gateways.filter(g => g.family === family && g.interface === draft.interface)
            .map(g => [g.uuid, g.name + ' · ' + g.gateway]);
        const selectedServer = () => inv.servers.find(s => s.uuid === draft.server);
        const bind = (key, label, items, then = () => {}) => {
            const input = get(key);
            if (de) document.querySelector('#control_label_mv_' + key + ' b').textContent = label;
            if (de) input.setAttribute('aria-label',label);
            if (key === 'name') {
                input.value = draft.name || '';
                input.oninput = () => change(key,input.value);
                return;
            }
            options(input, items, draft[key], input.multiple);
            input.onchange = () => {
                change(key, input.multiple ? selected(input) : key === 'outer' ? Number(input.value) : input.value);
                then();
            };
        };
        function gatewaySetup() {
            const panel = get('gateway4').closest('tr').lastElementChild;
            if (unconfirmed() || block('gateway')) return panel.replaceChildren();
            window.mvGatewaySetup(panel, {
                inventory:inv, draft, exclusive, confirm, read:async () => (await freshIndex(binding(),'gateway')).inventory,
                select:gateway => {
                    inv.gateways.push(gateway);
                    change('gateway4',gateway.uuid);
                    rebind();
                    renderOverview();
                }
            });
        }
        function details() {
            gatewaySetup();
            const server = selectedServer();
            const peer = inv.clients.find(c => c.uuid === draft.peer);
            const eligible = server?.enabled && server.disableroutes && !server.carp &&
                inv.clients.filter(c => server.peers.includes(c.uuid) && c.enabled).length === 1 && peer?.enabled && inv.servers.filter(s => s.peers.includes(peer.uuid)).length === 1;
            const panel = get('profile_intro');
            panel.replaceChildren(el('h3', t('Profile draft', 'Profilentwurf') + ' · ' + mode(draft)));
            if (status?.active) panel.append(el('p',t('Active rules','Aktive Regeln') + ' · ' + mode(status.active)));
            if (status || server || peer) {
                const ids = el('details');
                ids.append(el('summary',t('Technical details','Technische Details')));
                if (status) ids.append(el('p',t('Profile UUID','Profil-UUID') + ' · ' + status.id));
                if (server) ids.append(el('p', serverLabel(server) + ' · ' + server.uuid +
                    ' · Disable Routes ' + explain(server.disableroutes)));
                if (peer) ids.append(el('p', 'Peer · ' + peer.uuid));
                panel.append(ids);
            }
            panel.append(setupLinks());
            if (server && !eligible) panel.append(note(t(
                'Check enabled state, Disable Routes, HA and peer assignment. Write access requires an exclusive enabled peer.',
                'Aktivierung, Disable Routes, HA und Peer-Zuordnung prüfen. Schreiben erfordert einen exklusiven aktiven Peer.'), 'warning'));
        }
        function rebind() {
            const server = selectedServer();
            const clients = inv.clients.filter(c => server?.peers.includes(c.uuid));
            bind('peer','Peer',clients.map(c => [c.uuid, clients.length === 1 ? c.name : c.name + ' · ' + c.uuid]),details);
            bind('interface','Zugewiesenes Interface', interfaces.filter(([id]) =>
                inv.interfaces.find(i => i.id === id).device === server?.interface), () => {
                change('gateway4',''); change('gateway6',''); rebind();
            });
            bind('gateway4','IPv4-Gateway',gateways(4),gatewaySetup);
            bind('gateway6','IPv6-Gateway',gateways(6));
            details();
        }
        bind('name','Profilname');
        const hopSwitch = get('multihop');
        hopSwitch.checked = multi(draft);
        hopSwitch.closest('tr').lastElementChild.textContent = t(
            'Use separate entry and exit servers. Otherwise use one server on UDP 51820.',
            'Getrennte Entry- und Exit-Server nutzen. Sonst einen Server über UDP 51820 nutzen.');
        const quantum = get('quantum');
        quantum.checked = draft.quantum === true;
        quantum.setAttribute('aria-label', quantumLabel);
        document.querySelector('#control_label_mv_quantum b').textContent = quantumLabel;
        const hint = quantum.closest('tr').lastElementChild;
        hint.id = 'mv_quantum_hint';
        quantum.setAttribute('aria-describedby',hint.id);
        function quantumHint() {
            quantum.disabled = !quantum.checked && !helperReady();
            const issue = quantumIssue(draft);
            hint.textContent = [quantum.disabled ? quantumHintText + explain('quantum_unavailable') : quantumWarning,
                issue && explain(issue), mtuHint(draft)].filter(Boolean).join(' ');
            const helper = data.quantum_helper;
            const labels = {
                manual:t('Manual installation · lab only','Manuelle Installation · nur im Labor'),
                verified:t('Package verified','Paket verifiziert'),
                missing:t('Helper missing','Hilfsprogramm fehlt'),
                interrupted:t('Installation interrupted. No registered helper or files remain.',
                    'Installation unterbrochen. Kein registriertes Hilfspaket und keine Dateien vorhanden.'),
                incomplete:t('Installation incomplete. Preserve files and verification state. Repair the matching package from a trusted source, reload and recheck.',
                    'Installation unvollständig. Dateien und Prüfstatus erhalten. Passendes Paket aus vertrauenswürdiger Quelle reparieren, neu laden und erneut prüfen.'),
                checking:t('Package check pending','Paketprüfung nicht abgeschlossen'),
                unverified:t('Package not yet verified','Paket noch nicht verifiziert'),
                incompatible:t('Package incompatible','Paket inkompatibel'),
                failed:explain('quantum_verify')
            };
            if (labels[helper]) hint.append(' ',el('strong',labels[helper]));
            if (helper === 'incomplete' || helper === 'manual' ||
                (helperReady() && (helper !== 'verified' || data.quantum_verifiable !== true || block('installhelper')))) return;
            if (block('installhelper')) {
                hint.append(' ',t('Configuration and firmware permissions required.',
                    'Konfigurations- und Firmware-Rechte erforderlich.'));
                return;
            }
            if (helper === 'interrupted' && data.quantum_installable !== true) {
                hint.append(' ',t('Check Firmware for the signed matching package pair before retrying.',
                    'Vor einem neuen Versuch unter Firmware das passende signierte Paketpaar prüfen.'));
                return;
            }
            const verify = ['checking','unverified','incompatible','failed','verified'].includes(helper);
            if (verify && data.quantum_verifiable !== true) {
                hint.append(' ',t('Ask an administrator with configuration and firmware permissions to recheck the package.',
                    'Eine Person mit Konfigurations- und Firmware-Rechten muss das Paket erneut prüfen.'));
                return;
            }
            if (!verify && data.quantum_installable !== true) {
                hint.append(' ', t('Use the signed SsakalisPlugins repository with a matching release and firmware permissions, or install manually.',
                    'Passende Version aus dem signierten SsakalisPlugins-Repository mit Firmware-Rechten oder manuell installieren.'));
                return;
            }
            const label = verify ? t('Recheck package','Paket erneut prüfen') : t('Install helper','Hilfsprogramm installieren');
            const install = button(label, async () => {
                const token = binding();
                const question = verify ? t('Recheck the installed mullvad-rotator-pq package? No download or installation.',
                    'Installiertes Paket mullvad-rotator-pq erneut prüfen? Kein Download und keine Installation.') : t(
                    'Install mullvad-rotator-pq for this plugin version and commit from the signed SsakalisPlugins repository? This does not save or apply your draft.',
                    'mullvad-rotator-pq für diese Plugin-Version und diesen Commit aus dem signierten SsakalisPlugins-Repository installieren? Der Entwurf wird weder gespeichert noch angewendet.');
                if (busy || !await confirm(question,token) || busy || !install.isConnected) return;
                const focused = document.activeElement;
                const request = ++helperRequest;
                let next, failure;
                try {
                    next = await job('installhelper',verify ? {verify_only:true} : {},token);
                } catch (error) {
                    // pkg may have changed files before verification failed.
                    if (!matches(token)) return;
                    failure = error;
                    next = await exclusive(() => api('status/index'),token).catch(() => ({}));
                }
                if (request !== helperRequest || !matches(token)) return;
                // Preserve the profile form, wizard and routing evidence. A helper flag
                // alone cannot authorize an action on the previously displayed peer.
                try {
                    const row = partialRow(next,token);
                    if (!next.permissions || !next.catalog ||
                        next.catalog.version !== catalog.version || !Number.isFinite(next.now) ||
                        (row && !row.state) || (row?.active && typeof row.state.actions?.rotate !== 'string') ||
                        ((verify || row?.active?.quantum) && !Object.hasOwn(labels,next.quantum_helper)) ||
                        typeof next.quantum_available !== 'boolean') throw new Error(explain('revision_changed'));
                    if (row) status.state = row.state;
                    for (const key of ['quantum_available','quantum_installable','quantum_verifiable',
                        'quantum_helper','permissions','can_operate','catalog','now']) data[key] = next[key];
                    opened = performance.now();
                } catch {
                    if (status) status.state.actions = {};
                    data.permissions = {};
                    data.quantum_available = false;
                    data.quantum_helper = 'checking';
                    failure ||= new Error(explain('revision_changed'));
                }
                quantumHint();
                renderToolbar();
                const wizard = get('tunnel_setup');
                if (wizard) wizard.inert = !!block('tunnel');
                if (status) {
                    renderAdmin();
                    refreshDecisions();
                }
                sync();
                if (document.activeElement === document.body) {
                    if (focused === install || focused === document.body) {
                        (hint.querySelector('button') || quantum).focus({preventScroll:true});
                    } else if (focused?.isConnected) focused.focus({preventScroll:true});
                }
                if (failure) throw failure;
                if (!helperReady()) throw new Error(t(
                    'Could not confirm helper availability. Check the installation.',
                    'Verfügbarkeit des Hilfsprogramms unbestätigt. Installation prüfen.'));
                notify(verify ? labels[data.quantum_helper] : t('Helper installed. Profile unchanged.', 'Hilfsprogramm installiert. Profil unverändert.'));
            });
            hint.append(' ', install);
        }
        quantumHint();
        const editMode = (key, control) => {
            change(key, control.checked);
            quantumHint();
            details();
            renderCatalog();
            renderRotation();
            renderOverview();
        };
        hopSwitch.onchange = () => editMode('multihop',hopSwitch);
        quantum.onchange = () => editMode('quantum',quantum);
        bind('server','WireGuard-Instanz',inv.servers.map(s => [s.uuid, serverLabel(s)]), () => {
            change('instance', selectedServer()?.instance ?? null);
            for (const k of ['peer','interface','gateway4','gateway6']) change(k,'');
            rebind();
        });
        bind('outer','Äußerer Transport',[[4,'IPv4'],[6,'IPv6']]);
        bind('wan','Uplink zum Server',interfaces);
        bind('uplinks','Alle direkten Internet-Uplinks',interfaces);
        bind('source_interfaces','Quell-LANs und VLANs',interfaces);
        bind('source_alias','Quellalias',aliases);
        bind('local_alias','Lokale Zielausnahmen',aliases);
        bind('alias6','IPv6-Quellalias',aliases);
        function showIPv6Policy(clearBindings = false) {
            const ipv4Only = draft.ipv6 === 'ipv4_only';
            for (const key of ['alias6','gateway6']) {
                const input = get(key);
                input.disabled = input.closest('tr').hidden = ipv4Only;
                if (ipv4Only && clearBindings) {
                    change(key,'');
                    input.value = '';
                }
            }
            const hint = get('ipv6').closest('tr').lastElementChild;
            hint.id = 'mv_ipv6_hint';
            get('ipv6').setAttribute('aria-describedby', hint.id);
            if (ipv4Only) hint.replaceChildren(note(explain('ipv4_only'), 'warning'));
            else hint.textContent = t('Enforce this policy with native firewall rules.', 'Diese Vorgabe mit Firewall-Regeln in OPNsense umsetzen.');
        }
        bind('ipv6','IPv6-Richtlinie',[
            ['block',t('Block external IPv6','Externes IPv6 sperren')],
            ['tunnel',t('Tunnel IPv6','IPv6 tunneln')],
            ['ipv4_only',t('IPv4 only · no IPv6 protection','Nur IPv4 · kein IPv6-Schutz')]
        ], () => {
            showIPv6Policy(true);
            renderOverview();
            renderWatchdog();
        });
        rebind();
        showIPv6Policy();
        get('server').closest('tr').lastElementChild.textContent = t(
            'Choose a dedicated tunnel with Disable Routes enabled.', 'Eigenen Tunnel mit aktivem „Disable Routes“ wählen.');
        get('source_alias').closest('tr').lastElementChild.textContent = t(
            'Only include the intended clients. For a single device, use a host alias with just its IP. Selection alone routes no clients.',
            'Nur die gewünschten Clients eintragen. Für ein Gerät einen Hostalias mit genau seiner IP verwenden. Die Auswahl allein routet keine Clients.');
        get('local_alias').closest('tr').lastElementChild.textContent = t(
            'Use a separate alias for local networks.', 'Einen eigenen Alias für die lokalen Netze wählen.');
        let suggestions;
        if (!status && !dirty) {
            suggestions = el('div');
            suggestions.id = 'mv_suggestions';
            get('profile_intro').querySelector('h3').after(suggestions);
        }
        const actions = get('profile_actions');
        actions.replaceChildren(footer());
        actions.append(window.mvMullvad({inventory, catalog, status, draft, now:data.now, opened, change,
            suggestions, profiles:data.profiles, confirm, refresh:block('refresh') ? null : () => run('refresh'),
            redraw:() => { renderProfile(); renderCatalog(); renderOverview(); renderRotation(); }}));
        if (!status && !block('tunnel') && (suggestions || wizard)) {
            const setup = wizard || window.mvTunnelSetup({inventory, exclusive, confirm, changed:sync, hasDraft:() => dirty, reload:async () => {
                if (!await reload('')) return;
                return inventory;
            }, select:(server,peer) => {
                get('tunnel_setup')?.remove();
                change('name', server.name);
                change('server', server.uuid);
                change('instance', server.instance);
                change('peer', peer.uuid);
                if (peer.mullvad) change('multihop', peer.mullvad.entry !== peer.mullvad.exit);
                renderProfile();
                renderCatalog();
                renderRotation();
                renderOverview();
            }});
            // Editing a draft removes suggestions. Keep the wizard itself
            // separate so that neither form can silently discard the other.
            get('profile_intro').after(setup);
        }
        renderAdmin();
    }
    function renderAdmin() {
        if (!status) return;
        get('profile_admin')?.remove();
        const admin = tools();
        admin.id = 'mv_profile_admin';
        if (status.active && !state().released && !state().quantum_pending && !(status.paused && state().reassignment)) {
            admin.append(status.paused ? actionButton('resume',t('Resume','Wiederaufnehmen'), () => run('resume')) :
                actionButton('pause',t('Pause','Pausieren'), () => run('pause')));
        }
        if (state().reassignment) {
            admin.append(el('span',explain(state().reassignment.reason)),button('Rotation',() => show('rotation')));
        } else if (quantumProtected()) {
            admin.append(el('span',explain('quantum_required')));
        } else if (state().managed && !state().released) {
            admin.append(actionButton('release',t('Release current connection','Aktuelle Verbindung zurückgeben'), () =>
                run('release',{},t('Verify the current connection and return management to WireGuard?', 'Aktuelle Verbindung prüfen und Verwaltung an WireGuard zurückgeben?'))),
                actionButton('baseline',t('Release with baseline','Mit Baseline zurückgeben'), () =>
                    run('baseline',{},[t('Restore the original peer fields and release management?', 'Ursprüngliche Peer-Felder wiederherstellen und Verwaltung abgeben?'),
                        transferWarning(),warnIP].filter(Boolean).join('\n'))));
        } else {
            admin.append(actionButton('remove',t('Remove profile','Profil entfernen'), () =>
                run('remove',{},t('Remove this profile and its local records?', 'Dieses Profil und seine lokalen Einträge entfernen?')), 'danger'));
        }
        get('profile_actions').append(admin);
    }
    function renderOverview() {
        const panel = get('overview'), p = active(), s = state();
        panel.replaceChildren(el('h3', p.name || t('Set up a profile', 'Profil einrichten')));
        if (!inventory.supported) panel.append(note('OPNsense ' + inventory.version +
            t(' · Diagnostic mode only. Target branch 26.7.', ' · Nur Diagnosemodus. Zielzweig 26.7.'),'warning'));
        if (inventory.ha || !inventory.enabled) panel.append(note(explain(inventory.ha ? 'ha_unsupported' : 'wireguard_disabled'),'warning'));
        if (!data.catalog.fetched || data.now - data.catalog.fetched > 72 * 3600 || data.catalog.error) {
            panel.append(note([t('Check the relay catalogue', 'Relay-Katalog prüfen'), age(data.catalog.fetched),
                data.catalog.error && explain(data.catalog.error)].filter(Boolean).join(' · '),'warning'));
        }
        const audit = activeReview() || s.audit || {};
        if (s.gate_status) {
            const gate = s.gate_status === 'loaded' ?
                t('Client block loaded. Rules and states checked. Confirm client traffic separately.',
                  'Client-Sperre geladen. Regeln und States geprüft. Clientverkehr separat nachweisen.') :
                s.gate_status === 'absent' ?
                t('No additional client block confirmed. Keep affected clients offline until verified.',
                  'Keine zusätzliche Client-Sperre bestätigt. Betroffene Clients bis zur Prüfung offline lassen.') :
                explain('gate_unconfirmed');
            const help = s.critical === 'orphan_critical' ?
                t('Use review-critical on the local console only after comparing the saved and running peer.',
                  'Erst gespeicherten und laufenden Peer vergleichen, dann lokal review-critical verwenden.') :
                t('Use inspect-journal on the local console. After verification use resume-journal for the same target or confirm another eligible target with replace-journal. Never delete the journal.',
                  'An der lokalen Konsole inspect-journal nutzen. Nach Prüfung mit resume-journal dasselbe Ziel oder mit replace-journal ein anderes zulässiges Ziel bestätigen. Journal nie löschen.');
            panel.append(note([gate,t('Last confirmed target','Zuletzt bestätigtes Ziel') + ' · ' + describe(s.last_confirmed),help].join(' '),'warning'));
        }
        const problems = [...new Set([s.critical,quantumIssue(status?.active),...(s.issues || [])].filter(Boolean))];
        if (problems.length) panel.append(note(explain(problems), 'danger'));
        if (s.error && s.error !== 'manual_review_required' && !problems.includes(s.error)) {
            panel.append(note(t('Last failed operation','Letzter fehlgeschlagener Vorgang') + ' · ' + explain(s.error), 'warning'));
        }
        if (s.quantum_pending) panel.append(note(explain('quantum_pending'), 'warning'));
        if (unconfirmed()) panel.append(note(explain('guard_unconfirmed'),'danger'));
        else if (s.guard_status === 'restored') panel.append(note(explain('guard_restored'),'warning'));
        if (s.reassignment) panel.append(tools(note(explain(s.reassignment.reason),'warning'),button('Rotation',()=>show('rotation'))));
        if (status?.active && s.current_allowed === false) panel.append(note(explain('excluded_current'), 'danger'));
        if (s.critical) panel.append(note(t('Automation stopped. Compare the native peer, loaded endpoint, baseline and history. Resolve conflicts before recovery.',
            'Automatik gestoppt. Nativen Peer, geladenen Endpoint, Baseline und Verlauf vergleichen. Konflikte vor der Wiederherstellung klären.'), 'danger'));
        if (!status) {
            panel.append(el('p', t('Use an existing Mullvad tunnel or create one in WireGuard. Saving a profile draft leaves WireGuard and firewall rules unchanged.',
                'Vorhandenen Mullvad-Tunnel nutzen oder einen neuen in WireGuard anlegen. Beim Speichern eines Profilentwurfs bleiben WireGuard und Firewall-Regeln unverändert.')),
                button(t('Choose or create a tunnel','Tunnel wählen oder anlegen'), () => show('profiles'), 'primary'));
            return;
        }
        const ipv4Only = p.ipv6 === 'ipv4_only';
        if (ipv4Only) panel.append(note(explain('ipv4_only'), 'warning'));
        if (s.settings_only) panel.append(footer());
        else if (notificationDraft()) panel.append(notificationButton());
        else if (!status.active || s.released || (!s.pending && !audit.verified)) {
            const steps = el('ol');
            const step = (needed, key, title) => {
                if (!needed) return;
                const line = el('li');
                line.append(button(title, () => show(key), 'link'));
                steps.append(line);
            };
            step(!data.catalog.fetched || !status.active || s.pending, 'catalog', t('Check servers and countries', 'Server und Länder prüfen'));
            step(!audit.verified, 'routing', status.draft.ipv6 === 'ipv4_only'
                ? t('Set up protection, audit the rules and document IPv4', 'Schutz einrichten, Regeln prüfen und IPv4 dokumentieren')
                : t('Set up protection, audit the rules and document both families', 'Schutz einrichten, Regeln prüfen und beide Familien dokumentieren'));
            step((!status.active || s.released) && !s.preview?.ranked?.length,'rotation', t('Preview a rotation', 'Rotation in der Vorschau prüfen'));
            step(!status.active || s.pending || s.released,'rotation',t('Apply the draft with a verified switch','Entwurf mit geprüftem Wechsel übernehmen'));
            panel.append(steps);
        }
        const server = inventory.servers.find(i => i.uuid === p.server);
        const peer = inventory.clients.find(i => i.uuid === p.peer);
        const gateway = k => inventory.gateways.find(g => g.uuid === k)?.name || unknown;
        const hop = name => {
            const row = catalog.relays?.find(r => r.hostname === name);
            return [name || unknown,row?.city_name || unknown,row?.country_code || unknown,row?.provider || unknown].join(' · ');
        };
        const check = s.last_check || {};
        const runtime = s.runtime || (!status.active?.quantum && check.runtime) || {};
        const wd = s.watchdog || {};
        const scheduleDetail = s.schedule_status && s.schedule_status !== 'ready' ?
            [explain('schedule_' + s.schedule_status),s.schedule_error && explain(s.schedule_error)].filter(Boolean).join(' · ') : '';
        const nextRun = s.schedule_status === 'stopped' ? localDate(s.next_run) : scheduleDetail || localDate(s.next_run);
        const pair = s.current || [];
        // A newly saved draft may request a different mode than the configured peer.
        const oneServer = pair.length === 2 ? pair[0] === pair[1] : !multi(p);
        const addr = s.fields;
        panel.append(el('p', t('Snapshot at ', 'Stand vom ') + localDate(data.now) + ' · ' + zone));
        // These are individual facts, not columns to compare. Keep each label
        // with its value even when there is no space for a second column.
        const details = (title, rows) => {
            const group = el('div',null,'mv-details');
            const list = el('dl');
            for (const [label, value] of rows) {
                const item = el('div');
                const description = el('dd');
                description.append(value ?? unknown);
                item.append(el('dt',label),description);
                list.append(item);
            }
            group.append(el('h4',title),list);
            return group;
        };
        const columns = el('div',null,'mv-columns');
        columns.append(details(status.active ? t('Active profile','Aktives Profil') : t('Draft','Entwurf'), [
            [t('Mode','Modus'),mode(p)],
            ...(status.active && !sameMode(draft,p) ? [[t('Draft mode','Entwurfsmodus'),mode(draft)]] : []),
            [t('Instance','Instanz'),server ? serverLabel(server) : unknown],
            ['Peer',peer?.name],['Interface',p.interface],
            ['Gateway IPv4',gateway(p.gateway4)],
            ['Gateway IPv6',ipv4Only ? t('Outside profile','Außerhalb des Profils') :
                p.ipv6 === 'tunnel' ? gateway(p.gateway6) : t('Block externally','Extern sperren')],
            [t('Source alias','Quellalias'),ipv4Only ? p.source_alias : [p.source_alias,p.alias6].filter(Boolean).join(' · ')],
            ['Kill Switch', unconfirmed() ? explain('guard_unconfirmed') : status.guard ?
                [audit.guard_error ? explain(audit.guard_error) : s.guard_loaded ? t('Rules loaded','Regeln geladen') :
                    t('Saved, verify rules','Gespeichert, Regeln prüfen'), status.guard.sources.join(', '),
                status.guard.uplinks.join(', ')].join(' · ') :
                button(t('Set up protection','Sperre einrichten'),() => show('routing'),'link')],
            [oneServer ? t('Configured server','Konfigurierter Server') : t('Configured entry','Konfigurierter Entry'),hop(pair[0])],
            [t('Configured endpoint','Konfigurierter Endpoint'),addr ? [addr.serveraddress,'UDP ' + addr.serverport].join(' · ') : unknown],
            [t('Loaded endpoint','Geladener Endpoint'),runtime.loaded_endpoint],
            ...(oneServer ? [] : [[t('Configured exit','Konfigurierter Exit'),hop(pair[1])]]),
            [t('Last external confirmation','Letzte externe Bestätigung'),s.confirmed_exit?.host ?
                hop(s.confirmed_exit.host) + ' · ' + localDate(s.confirmed_exit.time) : unknown],
            [t('Most recent exit check','Letzte Exit-Prüfung'),[explain(check.exit_status),check.exit_host].filter(Boolean).join(' · ')]
        ]), details(t('Runtime and checks','Laufzeit und Prüfungen'),[
            ...(status.active?.quantum ? [[quantumLabel, quantumSession(s) ?
                t('Session matched','Sitzung zugeordnet') + ' · ' + quantumSuite : explain('quantum_runtime')]] : []),
            [t('Handshake age','Handshake-Alter'),age(runtime.handshake)],
            [t('Measured at','Messzeit'),localDate(check.time) + ' · ' + age(check.time)],
            [t('Latency / loss','Latenz / Verlust'), number(check.ms) + ' / ' + number(check.loss,' %') +
                (check.ms > p.target_ms ? t(' · above target',' · über Zielwert') : '')],
            [t('Last run','Letzter Lauf'),localDate(s.last_run)],
            [t('Next rotation','Nächste Rotation'),status.paused ? explain('paused') : p.schedule ? nextRun : explain('disabled')],
            ...(s.schedule_status === 'stopped' ? [[t('Daily rotation','Tagesrotation'),scheduleDetail]] : []),
            ...(s.retry_at ? [[t('Next attempt','Nächster Versuch'),localDate(s.retry_at)]] : []),
            [t('Last successful rotation','Letzte erfolgreiche Rotation'),localDate(s.last_success)],
            ...(data.catalog.refresh_status ? [
                [t('Catalogue update','Katalogabruf'),[explain('refresh_' + data.catalog.refresh_status),
                    data.catalog.refresh_error && explain(data.catalog.refresh_error)].filter(Boolean).join(' · ')],
                ...(data.catalog.retry_at && s.schedule_status !== 'waiting_catalog' ?
                    [[t('Next catalogue attempt','Nächster Katalogversuch'),localDate(data.catalog.retry_at)]] : []),
                ...(data.catalog.manual_after ?
                    [[t('Manual refresh possible from','Manueller Abruf möglich ab'),localDate(data.catalog.manual_after)]] : []),
                [t('Last successful catalogue update','Letzte erfolgreiche Katalogaktualisierung'),localDate(data.catalog.last_success)]
            ] : []),
            ['Watchdog',explain(status.paused ? 'paused' : wd.status)],
            [t('Next check','Nächste Prüfung'),localDate(wd.next_check)],
            ...(wd.retry_after ? [[t('Next repair attempt at earliest','Nächste Reparatur frühestens'),localDate(wd.retry_after)]] : []),
            [t('Last rule audit','Letzte Regelprüfung'),audit.errors ? t('Contradiction', 'Widerspruch') :
                audit.fingerprint || typeof audit.verified === 'boolean' ? t('See findings', 'Siehe Befunde') : explain('unchecked')],
            [t('Manual review','Manuelle Prüfung'),reviewDetail(audit) || retainedReview(audit) ||
                (audit.verified ? t('Documented','Dokumentiert') : explain('unchecked'))],
            [t('Practical kill switch test','Praktischer Kill-Switch-Test'),button(t('See evidence per device','Nachweise pro Gerät ansehen'),() => show('routing'),'link')]
        ]));
        panel.append(columns);
    }
    function rotationFields(two) {
        const settings = el('div',null,'mv-columns');
        settings.id = 'mv_rotation_fields';
        const days = (de ? ['Montag','Dienstag','Mittwoch','Donnerstag','Freitag','Samstag','Sonntag'] :
            ['Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday']).map((day,i) => [i+1, day]);
        settings.append(
            field('schedule', t('Schedule rotations','Rotationen planen'), 'checkbox',false,
                t('Only future times are scheduled. The watchdog operates independently.',
                    'Es gelten nur künftige Termine. Der Watchdog arbeitet unabhängig.')),
            field('days',t('Weekdays','Wochentage'),days,true),
            field('at', 'Rotation · ' + zone, 'time'),
            field('refresh_at', t('Daily catalogue update','Tägliche Katalogaktualisierung') + ' · ' + zone,'time'),
            field('target_ms', t('Preferred latency (ms)','Bevorzugte Latenz (ms)'), 'number'),
            field('attempts',t('Attempts per run (1–3)','Versuche pro Lauf (1–3)'), 'number'),
            field('ban_minutes',t('Failed connection exclusion · 5–1440 min','Sperrzeit fehlerhafter Verbindungen · 5–1440 min'),'number')
        );
        if (two) settings.append(
            field('different_countries', t('Require different countries','Unterschiedliche Länder erzwingen'), 'checkbox'),
            field('different_providers', t('Require different providers','Unterschiedliche Betreiber erzwingen'), 'checkbox'),
            field('no_swap', t('Do not swap roles','Rollentausch verhindern'), 'checkbox')
        );
        return settings;
    }
    function refreshDecisions() {
        const targets = ['manual_entry','manual_exit'].map(id => [id,get(id)?.value]);
        renderOverview();
        // Retain native inputs, including partial numbers and browser validation.
        renderRotation(get('rotation_fields'));
        renderWatchdog(get('watchdog_fields'));
        for (const [id,value] of targets) if (value && get(id)) get(id).value = value;
    }
    function renderRotation(settings) {
        const panel = get('rotation'), s = state(), preview = s.preview || {};
        const two = multi(draft);
        const modeChanged = status && !sameMode(draft,status.draft);
        const schedule = el('div');
        schedule.append(el('h3',t('Schedule and preferences','Zeitplan und Präferenzen') + ' · ' + mode(draft)), settings || rotationFields(two),
            el('p',two ? t('Both relays change on scheduled runs. Prefer different providers and avoid relays used during the last seven days. The exit may be inferred from its multihop port.',
                'Bei geplanten Läufen wechseln beide Relays. Verschiedene Betreiber bevorzugen und Relays der letzten sieben Tage möglichst meiden. Der Multihop-Port kann den Exit verraten.') :
                t('A scheduled rotation changes the single server on UDP 51820. Prefer servers unused during the last seven days.',
                    'Bei einer geplanten Rotation wechselt der einzelne Server mit UDP 51820. Server der letzten sieben Tage möglichst meiden.')), footer(true));
        panel.replaceChildren(schedule);
        if (!status || modeChanged) {panel.append(note(saveHint)); return;}
        panel.append(el('h3',t('Saved draft','Gespeicherter Entwurf') + ' · ' + mode(status.draft)),
            tools(button(t('Preview','Vorschau'),() => run('preview'), status.active && s.pending ? 'default' : 'primary'),
                actionButton('measure',two ? t('Actively measure entries over WAN','Entries aktiv über WAN messen') :
                    t('Actively measure servers over WAN','Server aktiv über WAN messen'),() => run('measure',{},
                    t('Send ICMP probes to selected server addresses via the uplink?', 'ICMP-Proben über den Uplink an ausgewählte Serveradressen senden?')))),
            el('p',t('Preview uses existing measurements. It never switches peers. Lower scores rank first. Only the tunnel column measures an entire path.',
                'Vorschau nutzt vorhandene Messungen ohne Peer-Wechsel. Niedrige Werte stehen oben. Nur die Spalte Tunnel misst den vollständigen Pfad.')));
        const measurement = (ms, sent, received, when, status) => {
            const result = status === 'error' ? t('Local measurement error','Lokaler Messfehler') :
                status === 'skipped' ? t('No probe sent','Keine Probe gesendet') : number(ms);
            const replies = sent > 0 && Number.isInteger(received) ? received + '/' + sent : '';
            return [result, replies, when && age(when)].filter(Boolean).join(' · ');
        };
        if (entrySamples) {
            const group = el('div');
            group.id = 'mv_entry_samples';
            group.append(el('h4',t('Active WAN measurements','Aktive WAN-Messungen')),
                el('p',t('Re-run preview to include new results. Missing ICMP replies are inconclusive.',
                    'Für neue Ergebnisse Vorschau wiederholen. Fehlende ICMP-Antworten sind kein Ausfallnachweis.')),
                table([two ? 'Entry' : relay, zone,t('Median · replies','Median · Antworten'),t('Loss','Verlust'),'Jitter'],
                    entrySamples.rows.map(([host,r]) => [host,localDate(r.time),measurement(r.ms,r.sent,r.received,null,r.probe_status),
                        number(r.loss,' %'),number(r.jitter)]), true));
            panel.append(group);
        }
        if (Object.keys(s.blocked || {}).length) {
            panel.append(table([t('Connection','Verbindung'),t('Unavailable until','Gesperrt bis') + ' · ' + zone],
                Object.entries(s.blocked).map(([pair,until]) => [describe(pair.split('|')),localDate(until)])));
        }
        if (s.pending && status.active) {
            const changes = el('details');
            const fields = changedFields(status.draft);
            const value = v => Array.isArray(v) ? v.join(', ') : typeof v === 'boolean' ? explain(v) : v;
            changes.append(el('summary',t('Compare draft with active settings','Entwurf mit aktiven Einstellungen vergleichen')),
                table([t('Field','Feld'),t('Active','Aktiv'),t('Saved draft','Gespeicherter Entwurf')],
                fields.map(k => [k === 'quantum' ? quantumLabel : k, value(status.active[k]),value(status.draft[k])])));
            panel.append(changes);
        }
        if (preview.time) panel.append(el('p',t('Preview generated at ', 'Vorschau erstellt am ') + localDate(preview.time) + ' · ' + zone));
        if (preview.current_allowed === false) panel.append(note(t('Current connection excluded under the draft. The previous policy remains in effect until a verified switch.',
            'Aktuelle Verbindung laut Entwurf ausgeschlossen. Bis zum geprüften Wechsel gelten die bisherigen Regeln.'),'warning'));
        const reasons = [preview.reason,...(preview.issues || [])].filter(Boolean);
        if (reasons.length) panel.append(note(explain(reasons),'warning'));
        if (preview.ranked?.length) panel.append(
            el('p',t('WAN and tunnel show median RTT, ICMP replies / sent and age. The estimate uses the entry and any comparable site data. The age shown for site data is the oldest sample used.',
                'WAN und Tunnel zeigen Median, ICMP-Antworten / gesendete Proben und Alter. Die Schätzung nutzt den Entry und verfügbare Standortwerte. Das Standortalter bezieht sich auf die älteste verwendete Probe.')),
            table(
            [...(two ? ['Entry','Exit'] : [relay]), t('Score','Wertung'), two ? 'WAN · Entry' : 'WAN','Tunnel',t('Estimate','Schätzung'),
                t('Source of loss and jitter','Quelle für Verlust und Jitter'),t('Loss','Verlust'),'Jitter',t('History (days)','Historie (Tage)'),
                ...(two ? [t('Provider penalty','Betreiberaufschlag')] : []),t('Preference penalty','Präferenzaufschlag')],
            preview.ranked.map(r => {
                const tunnel = r.source === 'tunnel' || Number.isFinite(r.e2e_ms);
                const wan = r.source === 'wan' || Number.isFinite(r.entry_ms);
                return [r.entry,...(two ? [r.exit] : []),number(r.score) + (r.explore ? t(' · explore',' · erkunden') : ''),
                    measurement(r.entry_ms,r.entry_sent,r.entry_received,r.entry_time || (!tunnel && r.time),r.entry_status),
                    tunnel ? measurement(r.e2e_ms,r.sent,r.received,r.time) : unknown,
                    number(r.estimate_ms) + (r.site_time ? t(' · site ',' · Standort ') + age(r.site_time) : ''),
                    tunnel ? 'Tunnel' : wan ? 'WAN' : unknown, number(r.loss,' %'),number(r.jitter),
                    r.history_days,...(two ? [number(r.provider_penalty)] : []),number(r.preference_penalty)];
            })));
        const reapply = status.active?.quantum && !s.pending &&
            (!quantumSession(s) || s.last_check?.verified === false || s.error === 'quantum_failed');
        const warning = status.draft.quantum ? quantumWarning : quantumProtected() &&
            t('Disable quantum resistance and return to standard WireGuard?', 'Quantenresistenz ausschalten und zu normalem WireGuard zurückkehren?');
        const activate = button(reapply ? t('Reapply and switch now','Erneut anwenden und wechseln') :
            status.active ? t('Apply and switch now','Übernehmen und wechseln') :
            t('Apply rules and switch now','Regeln mit sofortigem Wechsel anwenden'),
            () => run('activate',{},[mode(status.draft), warning, mtuHint(status.draft), status.active && status.paused &&
                t('This resumes the profile.', 'Das Profil wird fortgesetzt.'), status.draft.ipv6 === 'ipv4_only' && explain('ipv4_only'),
                status.active && transferWarning(), warnIP]
                .filter(Boolean).join('\n')), reapply && !status.paused ? 'default' : 'primary');
        activate.id = 'mv_apply';
        const outdated = (preview.version && preview.version !== data.catalog.version) || (preview.rev && preview.rev !== status.rev);
        if (outdated) panel.append(note(explain('preview_required'),'warning'));
        const guardIssue = unconfirmed() ? 'guard_unconfirmed' :
            status.guard && (s.guard_loaded !== true || s.audit?.guard_loaded === false) &&
            (s.audit?.guard_error || 'guard_unloaded');
        const auditIssue = s.audit?.guard_error || (s.audit?.errors && 'routing_conflict') ||
            (s.audit?.probe_safe === false && 'probe_path') || (s.audit && !s.audit.verified && 'manual_review_required');
        // A pending tunnel draft can have its own audit. Every operation still checks the active profile on the server.
        const replacement = s.reassignment;
        const replaceIssue = replacement && (!status.guard ? 'guard_required' : s.pending ? 'draft_pending' :
            data.catalog.error === 'catalog_stale' ? 'catalog_stale' :
            !replacement.allowed ? replacement.reason :
            (!replacement.catalog || data.catalog.version !== replacement.catalog) && 'catalog_changed');
        const currentAudit = activeReview();
        const activeIssue = currentAudit?.guard_error || (currentAudit?.errors && 'routing_conflict') ||
            (currentAudit?.probe_safe === false && 'probe_path') || (currentAudit && !currentAudit.verified && 'manual_review_required');
        const switchIssue = s.critical || (status.guard && s.guard_loaded !== true && (currentAudit?.guard_error || 'guard_unloaded')) ||
            (currentAudit?.guard_loaded === false && (currentAudit.guard_error || 'guard_unloaded')) ||
            replaceIssue || quantumIssue(status.active) || activeIssue || block(replacement ? 'reassign' : 'rotate');
        const issue = s.critical || block('activate') || guardIssue || replacement?.reason || quantumIssue(status.draft) || (stale(data) && 'catalog_stale') ||
            auditIssue || reasons[0];
        const issueText = (code,audit=s.audit) => ['manual_review_required','routing_conflict'].includes(code) ?
            [reviewDetail(audit),explain(code)].filter(Boolean).join(' · ') : explain(code);
        const inspectRules = () => button(t('Check routing','Routing prüfen'),() => {
            show('routing');
            const read = get('read_rules');
            read.closest('details').open = true;
            read.focus({preventScroll:true});
            read.scrollIntoView({block:'center'});
        });
        activate.disabled = !!issue || !preview.ranked?.length || !s.audit?.verified || !!outdated;
        if (notificationDraft()) panel.append(notificationButton());
        else if (!replacement && (!status.active || needsReview() || (reapply && (!switchIssue || status.paused)))) {
            const message = issue ? issueText(issue) : !activate.disabled && reapply && !status.paused ?
                t('You can also reapply the saved rules during the switch.',
                    'Die gespeicherten Regeln lassen sich beim Wechsel optional erneut anwenden.') : !activate.disabled ?
                t('Checks passed. Confirm to switch servers.', 'Prüfungen bestanden. Zum Serverwechsel bestätigen.') :
                reapply ? t('Check routing and run a preview before reapplying.', 'Vor erneutem Anwenden Routing prüfen und Vorschau starten.') :
                status.active ? t('Select “Review draft” to check routing and preview the change.',
                    '„Entwurf prüfen“ prüft das Routing und zeigt die Vorschau.') :
                    t('Check routing, record the manual review and run a preview.',
                        'Routing prüfen, manuelle Prüfung dokumentieren und Vorschau starten.');
            const decision = tools(el('span', message), activate);
            decision.id = 'mv_decision';
            decision.hidden = dirty;
            if (!status.active || issue === 'quantum_guard' || guardIssue || auditIssue) {
                decision.append(inspectRules());
            }
            if (status.active) {
                panel.prepend(decision);
                panel.append(schedule);
            } else panel.append(decision);
            sync();
        } else if (status.paused && auditIssue) panel.prepend(tools(note(issueText(auditIssue),'warning'),inspectRules()));
        if (!status.active || (status.paused && !replacement) || s.released || s.quantum_pending) return;
        // Lead with the active profile's ordinary controls, including when a
        // quantum session is down. Pending drafts keep their own decision first.
        const controls = el('div');
        if (s.pending) panel.append(controls);
        else panel.prepend(controls);
        const actions = tools();
        const canRotate = !replacement && (!s.pending || notificationDraft());
        const consequence = replacement && [explain(replacement.reason), describe(replacement.previous),
            t('The previous target is unavailable. No automatic rollback. Check the client block in Overview after a failed verification.',
                'Bisheriges Ziel nicht verfügbar. Keine automatische Rücknahme. Nach fehlgeschlagener Prüfung die Client-Sperre in der Übersicht kontrollieren.'),disruption,
            status.paused && t('The profile remains paused.', 'Das Profil bleibt pausiert.')].filter(Boolean).join(' · ');
        if (replacement) controls.append(note(replacement.allowed ? consequence :
            [explain(replacement.reason),describe(replacement.previous)].join(' · '),'warning'));
        const switchAction = (name, title, task, css) => {
            const action = actionButton(name,title,task,css);
            action.disabled ||= !!switchIssue;
            if (switchIssue || canRotate) action.setAttribute('aria-describedby','mv_switch_status');
            return action;
        };
        const recovery = notificationDraft() ?
            t('A healthy tunnel can rotate. Repair is blocked while this draft is pending. Apply notifications without changing the tunnel first.',
                'Bei intaktem Tunnel ist eine Rotation möglich. Eine Reparatur ist bei offenem Entwurf gesperrt. Zuerst Benachrichtigungen ohne Tunnelwechsel übernehmen.') :
            status.guard && s.guard_loaded ?
            t('If two checks confirm an outage, the switch also repairs the tunnel under the saved and loaded kill switch.',
                'Bestätigen zwei Prüfungen einen Ausfall, wird der Tunnel beim Wechsel unter dem gespeicherten und geladenen Kill Switch repariert.') :
            t('A healthy tunnel can switch normally. Automatic repair during an outage requires a saved and loaded kill switch.',
                'Ein intakter Tunnel kann normal wechseln. Für die automatische Reparatur bei Ausfall muss der Kill Switch gespeichert und geladen sein.');
        const switchPrompt = [recovery,transferWarning(),
            warnIP].filter(Boolean).join('\n');
        if (canRotate) actions.append(switchAction('rotate',t('Rotate now','Jetzt rotieren'),() => run('rotate',{},switchPrompt), 'primary'));
        if (!replacement) actions.append(switchAction('restore',multi(status.active) ? t('Restore last working pair','Letztes funktionierendes Paar wiederherstellen') :
            t('Restore last working server','Letzten funktionierenden Server wiederherstellen'),() => run('restore',{},[transferWarning(),warnIP].filter(Boolean).join('\n'))));
        controls.append(el('h3',t('Active rules','Aktive Regeln') + ' · ' + mode(status.active)));
        const message = el('div');
        message.id = 'mv_switch_status';
        message.setAttribute('role','status');
        if (switchIssue) {
            const blocked = note('', 'warning');
            message.append(el('strong', t('Switch blocked', 'Wechsel gesperrt')), el('p', issueText(switchIssue,currentAudit)));
            const next = s.critical && !unconfirmed() ? button(sections.overview, () => show('overview')) :
                switchIssue === 'quantum_unavailable' || switchIssue === replacement?.reason ?
                    button(sections.profiles, () => show('profiles')) : inspectRules();
            blocked.append(message, next);
            controls.append(blocked);
        } else {
            const retained = retainedReview(currentAudit);
            if (retained) message.append(el('p',retained));
            if (canRotate) message.append(el('p',recovery));
            controls.append(message);
        }
        controls.append(actions);
        if (s.pending || two !== multi(status.active)) return;
        const choices = role => [['',two ? (role === 'entry' ? 'Entry' : 'Exit') : relay], ...catalog.relays.filter(r => r[role + '_reasons']?.length === 0)
            .map(r => [r.hostname, r.hostname + ' · ' + (r.provider || unknown)])];
        const entry = selector(two ? 'Entry' : relay,choices('entry'),'',()=>{});
        const exit = two ? selector('Exit',choices('exit'),'',()=>{}) : null;
        entry.id = 'mv_manual_entry';
        if (exit) exit.id = 'mv_manual_exit';
        const label = replacement ? t('Confirm replacement','Ersatz verbindlich zuordnen') :
            two ? t('Switch to this pair','Auf dieses Paar wechseln') : t('Switch to this server','Auf diesen Server wechseln');
        controls.append(tools(entry,...(two ? [exit] : []),switchAction(replacement ? 'reassign' : 'manual',label, () => {
            if (!entry.value || (two && !exit.value)) throw new Error(two ?
                t('Select both relays.', 'Beide Relays auswählen.') : t('Select a server.','Server auswählen.'));
            const selection = two ? {entry:entry.value,exit:exit.value} : {entry:entry.value};
            const destination = two ? entry.value + ' → ' + exit.value : entry.value + ' · UDP 51820';
            if (replacement) return run('reassign',{...selection,confirm:true,catalog:replacement.catalog},
                [consequence,t('Replacement','Ersatz') + ' · ' + destination,warnIP].join('\n'));
            return run('manual',selection, destination + '\n' + switchPrompt);
        })));
    }
    function watchdogFields() {
        const settings = el('div',null,'mv-columns');
        settings.id = 'mv_watchdog_fields';
        settings.append(field('watchdog', t('Enable watchdog independently','Watchdog unabhängig aktivieren'), 'checkbox'),
            field('targets',t('Probe targets (select at least two)','Prüfziele (mindestens zwei wählen)'),
                [['cloudflare','Cloudflare'], ['quad9','Quad9'], ['google','Google']],true),
            field('interval', t('Interval · 1–60 min','Intervall · 1–60 min'),'number'),
            field('threshold', t('Failed cycles · 1–10','Fehlerzyklen · 1–10'),'number'),
            field('retries',t('Retries · 0–2','Wiederholungen · 0–2'),'number'),
            field('grace', t('Grace period · 30–3600 s','Schonfrist · 30–3600 s'),'number'),
            field('cooldown',t('Minimum cooldown · 1–120 min','Mindestabstand · 1–120 min'),'number'),
            field('limit', t('Repairs per hour · 1–6','Reparaturen pro Stunde · 1–6'),'number'));
        return settings;
    }
    function renderWatchdog(settings = watchdogFields()) {
        const panel = get('watchdog'), wd = state().watchdog || {};
        const probeColumns = row => draft.ipv6 === 'ipv4_only' ? row.slice(0, 2) : row;
        const retained = state().guard_loaded && retainedReview(activeReview());
        panel.replaceChildren(el('h3', 'Watchdog'), settings, footer(),
            retained ? el('p',retained) : '',
            el('p',t('Automatic recovery after a confirmed outage requires a saved and loaded kill switch.',
                'Die automatische Reparatur nach einem bestätigten Ausfall erfordert einen gespeicherten und geladenen Kill Switch.')),
            note(t('ICMP and TCP 443 probes use the tunnel. WAN checks can ping the endpoint. External exit verification uses HTTPS to am.i.mullvad.net and the system DNS resolver. If the probe path is missing, see Routing for the source policy and WAN block.',
                'ICMP- und TCP-443-Proben nutzen den Tunnel. WAN-Gegenproben können den Endpoint anpingen. Externe Exit-Prüfung per HTTPS an am.i.mullvad.net mit System-DNS. Bei fehlendem Prüfpfad unter Routing die Quellregel und WAN-Sperre prüfen.')),
            table(probeColumns([t('Probe target', 'Prüfziel'),'IPv4','IPv6']),[
                ['Cloudflare','1.1.1.1','2606:4700:4700::1111'],
                ['Quad9','9.9.9.9','2620:fe::fe'],
                ['Google','8.8.8.8','2001:4860:4860::8888']
            ].map(probeColumns)));
        if (!status) return;
        panel.append(tools(actionButton('check',t('Check only · no repair', 'Nur prüfen · ohne Reparatur'), () => run('check'), 'primary'),
            el('span',[explain(status.paused ? 'paused' : wd.status),wd.reason === 'manual_review_required' && retained ?
                t('Review valid again. Awaiting the next check.', 'Prüfung wieder gültig. Nächsten Zyklus abwarten.') :
                wd.reason && explain(wd.reason),
                t('Failures','Fehlerzyklen') + ' · ' + (wd.failures ?? unknown)].filter(Boolean).join(' / '))),
            table([zone,'Status',t('Reason','Grund'),t('Latency','Latenz'),t('Loss','Verlust'),'Exit'],
                [...history.checks].reverse().map(c => [localDate(c.time),explain(c.status),explain(c.reason),
                    number(c.ms),number(c.loss, ' %'),explain(c.exit_status)]), true));
    }
    function notificationButton() {
        if (state().settings_with_notifications) {
            return actionButton('activate',t('Apply settings and notifications without changing the tunnel',
                'Einstellungen und Benachrichtigungen ohne Tunnelwechsel übernehmen'),
                () => run('activate',{},t('Apply the saved settings and notifications?',
                    'Gespeicherte Einstellungen und Benachrichtigungen übernehmen?')), 'primary');
        }
        return actionButton('activate',t('Apply notifications without changing the tunnel','Benachrichtigungen ohne Tunnelwechsel übernehmen'),
            () => run('activate',{},t('Apply the saved notification settings?','Gespeicherte Meldungseinstellungen übernehmen?')), 'primary');
    }
    function renderNotifications() {
        const panel = get('notifications');
        const activeChannels = status?.active?.notify_channels || [];
        const ready = data.notify_available || [];
        const channels = {native:t('OPNsense status bell','OPNsense-Statusglocke'),
            ntfy:'ntfy', gotify:'Gotify', webhook:'HTTPS Webhook'};
        const events = {problem:t('Problem','Störung'), recovery:t('Recovery','Erholung'),
            rotation:t('Confirmed rotation','Bestätigte Rotation')};
        const periods = [['off',t('Off','Aus')],['daily',t('Daily','Täglich')],['weekly',t('Weekly','Wöchentlich')]];
        const labels = keys => (keys || []).map(k => channels[k] || k).join(', ') || '—';
        const form = el('div',null,'mv-columns');
        const group = (key,title,items) => {
            const box = el('fieldset',null,'mv-control');
            box.id = 'mv_' + key;
            box.append(el('legend',title));
            for (const [value,name] of Object.entries(items)) {
                const label = el('label'), check = el('input');
                check.type = 'checkbox';
                check.id = 'mv_' + key + '_' + value;
                check.checked = (draft[key] || []).includes(value);
                check.onchange = () => change(key, Object.keys(items).filter(k => get(key + '_' + k).checked));
                label.append(check, ' ' + name);
                if (key === 'notify_channels' && !ready.includes(value)) {
                    label.append(el('small',t('Not configured on this firewall','Auf dieser Firewall nicht eingerichtet')));
                    check.disabled = !check.checked;
                }
                box.append(el('div',null,'checkbox'));
                box.lastChild.append(label);
            }
            return box;
        };
        form.append(group('notify_channels', t('Channels','Kanäle'), channels),
            group('notify_events',t('Events','Ereignisse'),events),
            field('notify_summary',t('Summary','Zusammenfassung'),periods,false,
                t('From 08:00 local time','Ab 08:00 Uhr Ortszeit') + ' · ' + zone));
        panel.replaceChildren(el('h3', t('Optional notifications','Optionale Benachrichtigungen')),
            el('p',t('No channels selected means no notifications. Save and activate the draft before sending. Local system logging remains enabled.',
                'Ohne ausgewählten Kanal erfolgt keine Benachrichtigung. Zum Senden den Entwurf speichern und aktivieren. Das lokale Systemprotokoll bleibt aktiv.')),
            form, footer(),
            note(t('External channels send operational data to administrator-configured HTTPS services. Keep destinations and tokens only in the root-owned file /conf/mullvadrotator/notifications.json (0600).',
                'Externe Kanäle senden Betriebsdaten an eingerichtete HTTPS-Dienste. Ziele und Tokens nur in /conf/mullvadrotator/notifications.json hinterlegen (Eigentümer root, Modus 0600).')));
        if (!status?.active) return;
        if (notificationDraft()) panel.append(notificationButton());
        panel.append(el('h4',t('Active channels','Aktive Kanäle') + ' · ' + labels(activeChannels)));
        if (activeChannels.length) {
            panel.append(tools(actionButton('notifytest',t('Send test notification','Testbenachrichtigung senden'), () =>
                run('notifytest', {}, t('Send a test to these active channels?', 'Test an diese aktiven Kanäle senden?') +
                    '\n' + labels(activeChannels)))));
        }
        const last = state().notifications;
        if (last?.time) panel.append(table([zone,t('Event','Ereignis'),t('Delivered','Zugestellt'),t('Failed','Fehlgeschlagen')],
            [[localDate(last.time), events[last.event] || explain(last.event), labels(last.delivered), labels(last.failed)]]));
    }
    function renderHistory() {
        const panel = get('history');
        panel.replaceChildren(el('h3',t('Local history','Lokaler Verlauf')),
            field('retention', t('Retention · 1–90 days', 'Aufbewahrung · 1–90 Tage'), 'number'),footer());
        if (!status) return;
        const rows = [...history.history].reverse();
        panel.append(tools(el('strong', status.draft.name), el('span', t('Change profile above to filter.', 'Oben zum Filtern das Profil wechseln.')),
            button(t('Download sanitized JSON','Bereinigtes JSON herunterladen'),() => {
                const keys = ['time','trigger','old','new','ms','loss','decision','error','rollback'];
                const clean = rows.map(r => Object.fromEntries(keys.map(k => [k,r[k]])));
                const blob = new Blob([JSON.stringify(clean,null,2)],{type:'application/json'});
                const link = el('a');
                link.href = URL.createObjectURL(blob);
                link.download = 'mullvad-rotator.json';
                link.click();
                setTimeout(() => URL.revokeObjectURL(link.href), 1500);
            }), state().quantum_pending ? '' : actionButton('clear',t('Clear history','Verlauf löschen'),() =>
                run('clear',{},t('Delete local history, checks and positive approvals? Unresolved client findings remain. Repeat the matching client tests and rule review.', 'Verlauf, Prüfungen und positive Freigaben löschen? Offene Client-Befunde bleiben gesperrt. Passende Client-Tests und Regelprüfung wiederholen.')),'danger')),
            table([zone,t('Trigger','Auslöser'),t('Old','Alt'),t('New','Neu'),t('Latency','Latenz'),t('Loss','Verlust'),
                t('Decision','Entscheidung'),t('Error','Fehler'),t('Rollback','Rücknahme')],
                rows.map(e => [localDate(e.time),e.trigger === 'manual' ? t('Manual selection','Manuelle Wahl') : explain(e.trigger),describe(e.old),describe(e.new),number(e.ms),number(e.loss,' %'),
                    explain(e.decision),e.error ? explain(e.error) : '—',!e.rollback ? '—' : explain(e.rollback)]),true));
    }
    let discardPending;
    async function reload(id, ask = false, samples = entrySamples) {
        const seq = ++generation, wasReady = discardPending?.ready ?? ready;
        const focus = discardPending?.focus || document.activeElement;
        let cancelled = false;
        ready = false;
        controls();
        try {
            if (ask && (dirty || wizardDirty())) {
                // A second picker event can arrive before an async confirmation
                // resolves. Keep one question and let only the last view commit.
                discardPending ??= {answer:window.confirm(discardQuestion),ready:wasReady,focus};
                if (!await discardPending.answer) {
                    cancelled = true;
                    if (seq === generation) ready = wasReady;
                    return false;
                }
            }
            if (seq !== generation) return false;
            discardPending = null;
            if (ask) discardWizard();
            const started = performance.now();
            const next = await api('status/index');
            if (seq !== generation) return false;
            const row = rowFor(next,id);
            const [relays, events] = await Promise.all([
                api('status/catalog' + (row ? '/' + row.id : '')),
                row ? api('status/history/' + row.id) : {history:[],checks:[],records:[]}
            ]);
            if (seq !== generation) return false;
            if ((row && [relays,events].some(r => r.id !== row.id || r.rev !== row.rev)) ||
                relays.version !== next.catalog.version ||
                ![relays.relays,events.history,events.records,events.checks].every(Array.isArray)) {
                throw new Error(explain('revision_changed'));
            }
            if (ask || row?.id !== status?.id && get('msg').classList.contains('alert-danger')) notify('');
            present(next, row, relays, events, started, currentSamples(samples,next,row,relays));
            ready = true;
            return true;
        } catch (error) {
            if (seq !== generation) return false;
            discardSamples();
            notify(error.message, true);
            get('retry')?.remove();
            const retry = button(t('Retry loading','Erneut laden'),() => !busy && reload(id,true));
            retry.id = 'mv_retry';
            get('toolbar').append(retry);
            return false;
        } finally {
            if (seq === generation) {
                discardPending = null;
                controls();
                if (cancelled && focus?.isConnected) focus.focus({preventScroll:true});
            }
        }
    }
    function present(next, row, relays, events, started, samples) {
        discardWizard();
        get('tunnel_setup')?.remove();
        data = next;
        opened = started;
        inventory = data.inventory;
        zone = inventory.timezone || 'UTC';
        entrySamples = samples;
        status = row;
        draft = structuredClone(row?.draft || data.defaults);
        if (!row) draft.schedule = false;
        draft.multihop ??= Boolean(row);
        catalog = {relays:[],...relays};
        history = {history:[],checks:[],records:[],...events};
        dirty = false;
        validation({});
        renderToolbar();
        renderNavigation();
        renderProfile();
        renderOverview();
        renderCatalog();
        renderRotation();
        renderWatchdog();
        renderNotifications();
        renderHistory();
        show(current);
        const route = get('routing');
        route.replaceChildren();
        if (status) {
            window.mvRouting(route, {actionButton,profile:profile(),inventory,status,t,api,job,notify,confirm,
                viewCurrent:() => ready && status === row,
                setGuard:(enabled,plan) => run('guard',{enabled,plan})});
        } else route.append(note(saveHint), setupLinks());
    }
    // The target selectors, evidence fields and native setup controls can
    // change the proposed operation without modifying the saved draft.
    for (const event of ['change','input']) {
        get('overview').parentNode.addEventListener(event,() => {view++;},true);
    }
    get('profile_form').onsubmit = e => {e.preventDefault();};
    window.addEventListener('beforeunload',event => {
        if (dirty || wizardDirty()) {event.preventDefault(); event.returnValue = '';}
    });
    try {
        const query = new URLSearchParams(window.location.search);
        const section = query.get('section');
        if (Object.hasOwn(sections, section)) current = section;
        notify('');
        await reload(query.get('profile') ?? undefined);
    } catch (e) {
        notify(e.message, true);
    }
};

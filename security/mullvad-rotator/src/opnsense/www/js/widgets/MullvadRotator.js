// SPDX-License-Identifier: BSD-2-Clause
// OPNsense imports this module after loading BaseWidget and jQuery.
const rootUrl = '/ui/mullvadrotator/index';
const apiUrl = '/api/mullvadrotator/';
const de = /^de/i.test(document.documentElement.lang);
const t = (en, german) => de ? german : en;
const unknown = t('Unknown', 'Unbekannt');
const labels = {
    healthy: t('Healthy', 'Gesund'),
    degraded: t('Degraded', 'Eingeschränkt'),
    failed: t('Failed', 'Gestört'),
    repairing: t('Repairing', 'Reparatur läuft'),
    cooldown: t('Cooldown', 'Abkühlzeit'),
    manual: t('Review required', 'Prüfung erforderlich'),
    runtime: t('Endpoint not verified', 'Endpoint nicht bestätigt'),
    paused: t('Paused', 'Pausiert'),
    waiting: t('Waiting for check', 'Warte auf Prüfung'),
    unavailable: t('Status unavailable', 'Status nicht verfügbar'),
    unverifiable: t('Not verifiable', 'Nicht prüfbar'),
    untested: t('No practical test', 'Nicht praktisch geprüft'),
    conflict: t('Conflict or failed test', 'Konflikt oder fehlgeschlagener Test'),
    passed: t('Passed', 'Bestanden'),
    outdated: t('Evidence expired', 'Nachweis veraltet'),
    silent: t('Tunnel silent', 'Tunnel stumm'),
    down: t('Gateway down', 'Gateway ausgefallen')
};
const errors = {
    busy: t('A job is already running.', 'Ein Auftrag läuft bereits.'),
    revision_changed: t('Profile changed. Review the current settings.', 'Profil geändert. Aktuelle Einstellungen prüfen.'),
    routing_conflict: t('Review the routing checks.', 'Routing-Prüfung kontrollieren.'),
    probe_path: t('Probe path not protected.', 'Prüfpfad fehlt.'),
    preflight_failed: t('Preflight failed. Check the tunnel.', 'Vorprüfung fehlgeschlagen. Tunnel prüfen.'),
    forbidden: t('Operation not permitted.', 'Berechtigung fehlt.')
};

function element(tag, value = '', css = '') {
    const node = document.createElement(tag);
    node.className = css;
    node.textContent = value;
    return node;
}

function age(now, time) {
    if (!time || time > now) return unknown;
    const s = now - time;
    if (s < 60) return s + ' s';
    if (s < 3600) return Math.floor(s / 60) + ' min';
    if (s < 86400) return Math.floor(s / 3600) + ' h';
    return Math.floor(s / 86400) + ' d';
}

function timestamp(time, zone) {
    return time ? new Date(time * 1000).toLocaleString(de ? 'de-DE' : 'en-GB', {
        timeZone: zone, day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit',
        timeZoneName: 'short'
    }) : '—';
}

function place(relay) {
    return relay ? [relay.country_code, relay.city_name, relay.hostname].filter(Boolean).join(' · ') : unknown;
}

function spark(samples, key, title, unit, zone) {
    // The x axis is check order. Gaps remain unmeasured, including unverified checks.
    const values = samples.map(point => point[key]);
    const maximum = key === 'loss' ? 100 : Math.max(1, ...values.filter(Number.isFinite));
    const create = (name, attrs) => {
        const node = document.createElementNS('http://www.w3.org/2000/svg', name);
        for (const [k,v] of Object.entries(attrs)) node.setAttribute(k, v);
        return node;
    };
    const graph = create('svg', {
        viewBox: '0 0 192 22', width: '100%', height: 22,
        preserveAspectRatio: 'none', role: 'img',
        'aria-label': title + ' · ' + values.map(value => Number.isFinite(value) ? value : '—').join(', ')
    });
    const accent = {ms:'#3284bf', loss:'#d97728', jitter:'#8b77c2', passed:'#249989'};
    graph.style.display = 'block';
    graph.append(create('line', {x1:0, y1:21, x2:192, y2:21, stroke:'currentColor', opacity:0.25}));
    values.forEach((value,i) => {
        if (!Number.isFinite(value)) return;
        const height = 2 + 19 * Math.max(0, Math.min(1, value / maximum));
        const bar = create('rect', {
            x:192 - (values.length - i) * 4, y:21 - height, width:3, height, fill:accent[key]
        });
        const hint = create('title', {});
        hint.textContent = timestamp(samples[i].time, zone) + ' · ' + title + ' ' + value + unit;
        bar.append(hint);
        graph.append(bar);
    });
    return graph;
}

export default class MullvadRotator extends BaseWidget {
    constructor(config) {
        super(config);
        this.tickTimeout = 60;
        this.timeoutPeriod = 45000;
        this.retryLimit = 0; // A timed-out POST may already be queued.
        this.busy = false;
        this.closed = false;
        this.selected = null;
    }

    getGridOptions() {
        return {sizeToContent: 760, minW: 2};
    }

    getMarkup() {
        return $('<div>').attr('id', 'mvr-widget-' + this.id).css({
            'overflow-wrap': 'anywhere', 'text-align':'left', 'font-variant-numeric':'tabular-nums'
        });
    }

    onWidgetClose() {
        this.closed = true;
        super.onWidgetClose();
    }

    async onWidgetTick() {
        if (this.busy || this.closed || this.reading) return;
        const request = this.reading = Symbol();
        try {
            const response = await this.ajaxCall(apiUrl + 'status/dashboard');
            if (this.closed || this.busy || request !== this.reading) return;
            if (!response?.ok || !Array.isArray(response.profiles)) throw new Error();
            this.data = response;
            this.render();
        } catch {
            if (this.closed || this.busy || request !== this.reading) return;
            this.data = {profiles: []};
            this.render(labels.unavailable);
        } finally {
            if (request === this.reading) this.reading = null;
        }
    }

    link(text, row, section = 'overview') {
        const link = element('a', text, 'btn btn-default btn-xs');
        link.href = row ? rootUrl + '?' + new URLSearchParams({profile:row.id,section}) : rootUrl;
        link.dataset.key = section;
        return link;
    }

    render(error = '') {
        const box = document.getElementById('mvr-widget-' + this.id);
        if (!box || this.closed) return;
        const focused = box.contains(document.activeElement) ? document.activeElement.dataset.key : null;
        const {profiles, now} = this.data;
        box.replaceChildren();
        if (!profiles.length) {
            box.append(element('p', error || t('No profiles yet', 'Noch keine Profile')),
                this.link('Mullvad Rotator'));
            if (this.notice) box.append(element('small', this.notice));
            return;
        }
        if (this.selected === null) this.selected = profiles[0].id;
        const row = profiles.find(p => p.id === this.selected);
        const selector = element('select', '', 'form-control input-sm');
        selector.style.cssText = 'height:34px;padding:3px 8px;line-height:normal;width:100%;max-width:100%;margin-bottom:8px';
        selector.dataset.key = 'profiles';
        selector.setAttribute('aria-label', t('Mullvad profile', 'Mullvad-Profil'));
        if (!row) selector.append(new Option(t('Select a profile', 'Profil wählen'), ''));
        profiles.forEach(p => selector.append(new Option(p.name + ' · wg' + p.instance, p.id, false, p === row)));
        selector.disabled = this.busy;
        selector.addEventListener('change', () => {
            this.selected = selector.value;
            this.notice = '';
            this.render();
            box.querySelector('select').focus();
        });
        box.append(selector);
        if (!row) return;

        const line = (title, value, css = '') => {
            const group = element('div');
            group.style.cssText = 'display:flex;justify-content:space-between;gap:8px;margin:4px 0';
            const label = element('span', title);
            label.style.opacity = '.82';
            group.append(label, element('span', value, 'text-right ' + css));
            box.append(group);
            return group;
        };
        const status = labels[row.status] || unknown;
        if (row.status === 'unavailable') {
            box.append(element('p', status), this.link(t('Details', 'Details'), row));
            return;
        }
        const flags = [row.multihop ? 'Multihop' : 'Single-Hop'];
        if (!row.active) flags.push(t('Inactive', 'Inaktiv'));
        else if (row.paused) flags.push(labels.paused);
        if (row.pending) flags.push(t('Draft pending', 'Entwurf offen'));
        const alarm = ['failed','manual','runtime'].includes(row.status);
        const headline = line(flags.join(' · '), status, 'label label-' +
            (alarm ? 'danger' : row.status === 'healthy' ? 'success' : 'default'));
        headline.style.cssText += ';font-weight:600;align-items:center;margin-bottom:8px';
        headline.lastChild.style.cssText = 'font-size:.88em;white-space:normal;color:#fff;background-color:' +
            (alarm ? '#a73333' : row.status === 'healthy' ? '#1b7055' : '#596476');
        if (!this.data.catalog_ok) box.append(element('small', t('Check relay catalog', 'Serverkatalog prüfen'), 'text-warning'));

        if (row.entry && row.entry.hostname === row.exit?.hostname) {
            line('Server', place(row.entry));
        } else {
            line('Entry', place(row.entry));
            line('Exit', place(row.exit));
        }
        line(t('Loaded endpoint', 'Geladener Endpoint'), row.loaded || unknown);
        line(t('Last exit confirmation', 'Letzte Exit-Bestätigung'), row.exit_mismatch ?
            t('Wrong exit', 'Falscher Exit') : row.confirmed ?
                timestamp(row.confirmed,row.timezone) : t('No evidence', 'Kein Nachweis'));
        line(t('Handshake age', 'Handshake-Alter'), age(now,row.handshake));

        const samples = row.samples;
        const last = samples.at(-1);
        const stale = row.stale && row.check_time ? ' · ' + t('stale or changed', 'veraltet oder geändert') : '';
        line(t('Check age', 'Prüfalter'), age(now,row.check_time) + stale);
        if (last) {
            const metrics = element('div');
            metrics.style.cssText = 'display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:9px 16px;' +
                'margin:10px 0 4px;padding:10px 0 6px;border-block:1px solid rgba(128,128,128,.27)';
            const evaluated = samples.filter(p => p.passed !== null);
            const passed = evaluated.filter(p => p.passed === 1).length;
            const ratio = evaluated.length ? Math.round(100 * passed / evaluated.length) + '% (' +
                passed + '/' + evaluated.length + ')' : '—';
            const graphs = [
                ['ms',t('Latency','Latenz'),' ms'], ['loss',t('Loss','Verlust'),' %'],
                ['jitter',t('Jitter','Schwankung'),' ms'], ['passed',t('Checks passed','Prüferfolg'),'']
            ];
            for (const [key,label,unit] of graphs) {
                const value = Number.isFinite(last[key]) ? last[key] + unit : '—';
                const panel = element('div');
                panel.style.cssText = 'display:flex;flex-direction:column;justify-content:space-between;gap:4px';
                const heading = element('div');
                heading.style.cssText = 'display:flex;flex-wrap:wrap;justify-content:space-between;align-items:baseline;gap:0 4px';
                heading.append(element('small',label + ' '), element('strong',key === 'passed' ? ratio : value));
                panel.append(heading, spark(samples, key, label, unit, row.timezone));
                metrics.append(panel);
            }
            const caption = element('small', samples.length + ' ' +
                t('checks in order · Last 24 h · Gaps unknown', 'Prüfungen in Folge · Letzte 24 h · Lücken unbekannt'));
            caption.style.cssText = 'display:block;opacity:.82;margin-bottom:10px';
            box.append(metrics, caption);
        }
        const proof = row.evidence;
        const detail = proof?.device ? [proof.device,'IPv' + proof.family,labels[proof.scenario],
            timestamp(proof.time,row.timezone)] : [];
        line(t('Alias · IPv4 hosts', 'Alias · IPv4-Hosts'), proof?.hosts4 ?? unknown);
        line(proof?.device ? t('Last manual test', 'Letzter manueller Test') : 'Kill Switch',
            [labels[proof?.result] || unknown, ...detail].join(' · '), proof?.result === 'conflict' ? 'text-danger' : '');
        line('Watchdog', labels[row.watchdog] || unknown);
        line(t('Last rotation', 'Letzter Wechsel'), timestamp(row.last_success,row.timezone));
        line(t('Next rotation', 'Nächster Wechsel'), timestamp(row.next_run,row.timezone));

        const actions = element('div');
        actions.style.cssText = 'display:flex;flex-wrap:wrap;gap:6px;margin-top:8px';
        if (this.data.can_operate === true) {
            const act = (action, text) => {
                const button = element('button', text, 'btn btn-xs btn-default');
                button.type = 'button';
                button.dataset.key = action;
                button.disabled = this.busy;
                button.addEventListener('click', () => this.run(action,row));
                actions.append(button);
            };
            if (row.can_rotate) act('rotate',t('Rotate now','Jetzt wechseln'));
            if (row.can_check) act('check',t('Check only','Nur prüfen'));
        }
        actions.append(this.link('Details', row), this.link('Rotation', row,'rotation'));
        this.output = element('small', this.notice || '');
        this.output.setAttribute('role','status');
        box.append(actions,this.output);
        if (focused) [...box.querySelectorAll('[data-key]')].find(el => el.dataset.key === focused)?.focus();
    }

    async run(action, row) {
        if (this.closed || this.busy || this.data.can_operate !== true || row.id !== this.selected ||
            !this.data.profiles.includes(row) || !(action === 'check' ? row.can_check : action === 'rotate' && row.can_rotate)) return;
        if (action === 'rotate' && !window.confirm(row.name + ' · ' +
            t('The new public IP may interrupt connections. Rotate now?',
                'Die neue öffentliche IP kann Verbindungen unterbrechen. Jetzt wechseln?'))) return;
        this.busy = true;
        this.reading = null; // A dashboard response from before the job is stale.
        this.notice = t('Submitting job…', 'Auftrag wird übermittelt…');
        this.render();
        let id = '';
        try {
            const submitted = await this.ajaxCall(apiUrl + 'service/' + action,
                JSON.stringify({id:row.id,rev:row.rev}), 'POST');
            if (!submitted?.ok || !submitted.job) throw new Error(submitted?.error);
            id = submitted.job;
            const deadline = Date.now() + 600000;
            while (!this.closed && Date.now() < deadline) {
                const info = await this.ajaxCall(apiUrl + 'status/job/' + encodeURIComponent(id));
                if (!info?.ok || info.status === 'error') throw new Error(info?.error);
                if (this.closed) return;
                if (info.status === 'done') {
                    this.notice = [id, t('Job complete', 'Auftrag beendet'), labels[info.result?.status]].filter(Boolean).join(' · ');
                    return;
                }
                this.output.textContent = id + ' · ' + (info.progress ?? 0) + '%';
                await this.sleep(1500);
            }
            throw new Error();
        } catch (error) {
            const code = error?.xhr?.status === 403 ? 'forbidden' : error?.message;
            const reason = Object.hasOwn(errors,code) ? errors[code] :
                t('Result unavailable. Check history before retrying.',
                    'Ergebnis unklar. Vor erneutem Versuch Verlauf prüfen.');
            this.notice = [id,reason].filter(Boolean).join(' · ');
        } finally {
            this.busy = false;
            if (!this.closed) {
                this.render();
                await this.onWidgetTick();
            }
        }
    }
}

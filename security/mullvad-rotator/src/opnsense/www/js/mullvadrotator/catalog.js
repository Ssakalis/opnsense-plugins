window.mvCatalog = function (element, context) {
    'use strict';
    const {t, de, unknown, explain, el, tools, note, button, selector, table} = window.mvUI;
    const {catalog, cache, draft, change, field, age, refresh, footer} = context;
    const {relays = [], summary = {}} = catalog;
    const names = new Intl.DisplayNames([de ? 'de' : 'en'], {type:'region'});
    const country = code => /^[A-Z]{2}$/.test(code) ? code + ' · ' + names.of(code) : unknown;
    const two = draft.multihop !== false;
    const roles = two ? ['entry', 'exit'] : ['entry'];
    const label = role => two ? (role === 'entry' ? 'Entry' : 'Exit') : 'Server';
    const changed = context.modeChanged;
    const eligibility = role => !two && role === 'no_entry' ? t('No eligible server', 'Kein zulässiger Server') : explain(role);
    const owned = [[ 'any', t('Any', 'Alle') ], ['owned', t('Owned', 'Eigen')], ['rented', t('Rented', 'Gemietet')]];
    const mode = [['include', t('Only selected', 'Nur ausgewählte')], ['exclude', t('All except', 'Alle außer')]];
    const countries = summary.countries || {};
    const world = Object.keys(countries).filter(code => /^[A-Z]{2}$/.test(code)).sort();
    const area = el('div');
    const filters = el('div');
    const page = el('div');
    const grid = el('div');
    element.replaceChildren(
        tools(el('h3', t('Worldwide WireGuard relays', 'WireGuard-Relays weltweit')),
            refresh ? button(t('Fetch from Mullvad', 'Von Mullvad abrufen'), refresh) : el('span',explain('forbidden')),
            el('span', t('Cache age', 'Cachealter') + ' · ' + age(cache.fetched))),
        el('p', t('HTTPS to api.mullvad.net over the firewall’s normal route. The host list is public.',
            'HTTPS zu api.mullvad.net über die normale Route der Firewall. Die Serverliste ist öffentlich.'))
    );
    element.append(el('strong', t('Draft','Entwurf') + ' · ' + (two ? 'Multihop' : 'Single-Hop · UDP 51820')));
    if (changed) element.append(note(t('Save to compute eligibility for the new mode.',
        'Zur Berechnung der Zulässigkeit im neuen Modus zuerst speichern.'), 'warning'));
    if (cache.error) element.append(note(explain(cache.error), 'warning'));
    if (!relays.length) {
        element.append(note(t('No validated catalogue. Refresh to start.', 'Kein geprüfter Katalog. Zum Start aktualisieren.'), 'warning'));
        return;
    }
    const group = el('div', null, 'mv-columns');
    const choices = key => [...new Set(relays.map(r => r[key]).filter(Boolean))].sort();
    const cityNames = new Map(relays.map(r => [r.city_code, r.city_name || unknown]));
    const cities = choices('city_code').map(c => [c,c + ' · ' + cityNames.get(c)]);
    for (const role of roles) {
        const panel = el('div');
        const advanced = el('details');
        advanced.open = draft[role + '_owned'] !== 'any' ||
            ['cities','providers','hosts'].some(key => draft[role + '_' + key].length);
        advanced.append(el('summary',t('Advanced server filters','Erweiterte Serverfilter')),
            field(role + '_owned', t('Ownership', 'Eigentum'), owned),
            field(role + '_cities', t('Cities', 'Städte'), cities, true),
            field(role + '_providers', t('Providers', 'Betreiber'), choices('provider'), true),
            field(role + '_hosts', t('Specific hosts', 'Einzelserver'), choices('hostname'), true));
        panel.append(el('h4', label(role)), field(role + '_mode', t('Country rule', 'Länderregel'), mode), advanced);
        group.append(panel);
    }
    const more = el('details');
    const extra = el('div',null,'mv-columns');
    extra.append(
        field('prefer_owned', t('Prefer Mullvad-owned servers','Mullvad-eigene Server bevorzugen'), 'checkbox'),
        field('ram_only', t('Require RAM-only (stboot)','Nur RAM-Server (stboot)'), 'checkbox',false,
            t('Excludes missing or unconfirmed stboot data.','Fehlende oder unbestätigte stboot-Angaben schließen den Server aus.')),
        field('excluded_providers', t('Exclude providers','Betreiber ausschließen'), choices('provider'),true,
            t('Also blocks unknown providers when set.','Sperrt bei Auswahl auch unbekannte Betreiber.')),
        field('preferred_cities',t('Prefer cities','Städte bevorzugen'), cities, true),
        field('preferred_hosts', t('Prefer specific servers','Bestimmte Server bevorzugen'),choices('hostname'),true,
            t('For a known data centre, select its servers. Mullvad supplies no data centre ID.',
                'Für ein bekanntes Rechenzentrum die zugehörigen Server wählen. Mullvad liefert keine Rechenzentrums-ID.')));
    more.append(el('summary',t('Optional filters and preferences','Optionale Filter und Präferenzen')),
        el('p',t('Apply to all roles. Preferences affect ranking only.','Gelten für alle Rollen. Präferenzen beeinflussen nur die Wertung.')),extra);
    more.open = !!(draft.prefer_owned || draft.ram_only || draft.excluded_providers?.length ||
        draft.preferred_cities?.length || draft.preferred_hosts?.length);
    element.append(
        el('p',t('A country must be allowed and not excluded. Leave cities, providers and hosts empty for all.',
            'Sperren haben Vorrang. Für alle Städte, Betreiber und Server die erweiterten Filter leer lassen.')),
        group, more, area
    );
    for (const list of element.querySelectorAll('select[multiple]')) {
        const items = [...list.options];
        const find = el('input',null,'form-control');
        find.type = 'search';
        find.placeholder = t('Search list','Liste durchsuchen');
        find.setAttribute('aria-label',find.placeholder + ' · ' + list.labels[0].textContent);
        find.hidden = items.length <= 8;
        let retained = [];
        find.oninput = () => {
            const query = find.value.trim().toLowerCase();
            for (const item of items) item.hidden = !item.textContent.toLowerCase().includes(query);
            retained = items.filter(item => item.hidden && item.selected);
        };
        const clear = button(t('Clear selection','Auswahl leeren'), () => {
            find.value = '';
            find.oninput();
            list.selectedIndex = -1;
            list.dispatchEvent(new Event('change'));
        });
        clear.hidden = list.selectedIndex < 0;
        // A native click can deselect hidden options. Restore them before the draft reads the list.
        list.addEventListener('change', () => {
            for (const item of retained) item.selected = true;
            clear.hidden = list.selectedIndex < 0;
        },true);
        list.before(find);
        list.after(clear);
    }
    const keys = [...roles.map(role => role + '_countries'),'excluded_countries'];
    const roleLabels = two ? ['Entry', 'Exit', t('Exclude both', 'Beide sperren')] : ['Server', t('Exclude profile-wide', 'Profilweit sperren')];
    const countryControls = new Map();
    function drawCountries() {
        const all = [...new Set([...world, ...keys.flatMap(k => draft[k] || [])])].sort();
        const rows = all.map(code => {
            const counts = countries[code];
            return [country(code), ...(keys.map((key,i) => {
                const checkbox = el('input');
                checkbox.type = 'checkbox';
                checkbox.checked = draft[key].includes(code);
                checkbox.setAttribute('aria-label', roleLabels[i] + ' · ' + country(code));
                checkbox.onchange = () => {
                    const set = new Set(draft[key]);
                    if (checkbox.checked) set.add(code);
                    else set.delete(code);
                    change(key, [...set].sort());
                    updateCounts();
                };
                return checkbox;
            })), counts ? counts.total : t('Missing', 'Fehlt'), ...(changed ? [] :
                two ? [counts?.entry ?? 0, counts?.exit ?? 0, counts?.pairs ?? 0] : [counts?.entry ?? 0])];
        });
        const headers = two ? [t('Eligible entries','Zulässige Entries'),t('Eligible exits','Zulässige Exits'),
            t('Pairs via entry','Paare über Entry')] : [t('Eligible servers','Zulässige Server')];
        grid.replaceChildren(table([t('Country','Land'),...roleLabels,t('Total','Gesamt'),...(changed ? [] : headers)], rows, true));
    }
    const shared = tools(el('strong'));
    const presets = [[t('Europe','Europa'),summary.europe],['EU',summary.eu],[t('Worldwide','Weltweit'),world]];
    const matchesEntry = codes => codes?.length === draft.entry_countries.length &&
        draft.entry_countries.every(code => codes.includes(code));
    const separate = el('details');
    function updateCounts() {
        for (const [k,v] of countryControls) v.textContent = draft[k].length;
        if (!two) return;
        shared.hidden = roles.some(r => draft[r + '_mode'] !== 'include') ||
            draft.excluded_countries.length > 0 || !matchesEntry(draft.exit_countries);
        if (shared.hidden) separate.open = true;
        else {
            const count = draft.entry_countries.length;
            const region = presets.find(([,codes]) => matchesEntry(codes))?.[0];
            shared.firstChild.textContent = [t('Entry and exit','Entry und Exit'), region,
                count + t(' countries',' Länder')].filter(Boolean).join(' · ');
        }
    }
    async function apply(key, values, preset) {
        const codes = [...new Set(values)].sort();
        const text = preset ? t('Entry and exit','Entry und Exit') + ' · ' + preset + ' (' + codes.length + ')' :
            roleLabels[keys.indexOf(key)] + ' · ' + (codes.map(country).join(', ') || t('None','Keine'));
        if (!await context.confirm(t('Replace selection?','Auswahl ersetzen?') + '\n' + text)) return;
        for (const target of preset ? ['entry_countries','exit_countries'] : [key]) change(target, codes);
        drawCountries();
        updateCounts();
    }
    if (two) {
        shared.append(...presets.map(([name,codes]) => button(name, () => apply(null,codes,name))));
        group.addEventListener('change', updateCounts);
    }
    for (const [i,key] of keys.entries()) {
        const count = el('span');
        countryControls.set(key, count);
        const row = tools(
            el('strong', roleLabels[i]), count,
            ...presets.map(([name,codes]) => button(name, () => apply(key,codes))),
            button(t('Clear all','Alle abwählen'), () => apply(key, [])),
            button(t('Invert','Auswahl umkehren'), () => apply(key,
                [...new Set([...world, ...draft[key]])].filter(c => world.includes(c) !== draft[key].includes(c))))
        );
        if (key === 'exit_countries') row.append(button(t('Copy entry selection','Entry-Auswahl kopieren'), () => apply(key, draft.entry_countries)));
        area.append(row);
    }
    updateCounts();
    drawCountries();
    area.append(grid);
    if (two) {
        separate.append(el('summary',t('Select countries separately or exclude countries',
            'Länder einzeln auswählen oder ausschließen')), ...area.childNodes);
        area.append(shared,separate);
    }
    area.append(footer());
    const orphans = Object.entries(summary.orphans || {}).filter(([,v]) => v.length);
    if (!changed && orphans.length) area.append(note(t('Currently missing', 'Zurzeit nicht vorhanden') + ' · ' +
        orphans.map(([k,v]) => k + ' = ' + v.join(', ')).join(' / '), 'warning'));
    if (!changed) area.append(note((two ? t('Eligible pairs in saved draft', 'Zulässige Paare im gespeicherten Entwurf') :
        t('Eligible servers in saved draft','Zulässige Server im gespeicherten Entwurf')) +
        ' · ' + (summary.pairs ?? unknown) + (summary.reason ? ' · ' + eligibility(summary.reason) : ''),
        summary.pairs ? 'info' : 'warning'));

    for (const role of roles) {
        const counts = Object.entries(summary[role + '_conflicts'] || {});
        if (!changed && counts.length) area.append(note(label(role) + ' · ' +
            counts.map(([why,n]) => explain(why) + ' × ' + n).join(', '),'warning'));
    }

    // Keep selections on the profile object; no table page owns the selected items.
    let index = 0, sort = 'hostname', direction = 1, role = 'entry', filter = '', query = '';
    function redraw() {
        const reasons = row => changed ? [] : row[role + '_reasons'] || [];
        const match = row => {
            if (filter === 'yes' && reasons(row).length) return false;
            if (filter === 'no' && !reasons(row).length) return false;
            if (filter === 'inactive' && row.active !== false) return false;
            const values = [country(row.country_code),row.country_name,row.city_name,row.city_code,row.hostname,row.provider,
                row.ipv4_addr_in,row.ipv6_addr_in,explain(reasons(row))];
            return !query || values.join(' ').toLowerCase().includes(query);
        };
        const sorted = relays.filter(match).sort((a,b) => direction * String(a[sort]).localeCompare(String(b[sort])));
        const rows = sorted.slice(index * 25, (index + 1) * 25).map(r => [
            country(r.country_code), r.city_name, r.hostname, r.provider,
            r.owned == null ? unknown : r.owned ? owned[1][1] : owned[2][1],
            r.stboot == null ? unknown : r.stboot ? t('Yes','Ja') : t('No','Nein'),
            ['ipv4_addr_in','ipv6_addr_in'].filter(k => r[k]).map(k => k === 'ipv4_addr_in' ? 'IPv4' : 'IPv6').join(' / ') || unknown,
            r.active === true ? t('Active', 'Aktiv') : r.active === false ? explain('inactive') : unknown,
            ...roles.map(k => changed ? unknown : r[k + '_reasons']?.length ? explain(r[k + '_reasons']) :
                r[k + '_reasons'] ? t('Eligible','Zulässig') : unknown)
        ]);
        const prev = button(t('Previous','Zurück'), () => {index--; redraw();});
        const next = button(t('Next','Weiter'), () => {index++; redraw();});
        prev.disabled = index === 0;
        next.disabled = (index + 1) * 25 >= sorted.length;
        const count = (index + 1) + ' / ' + Math.max(1, Math.ceil(sorted.length / 25)) +
            ' · ' + sorted.length + ' / ' + relays.length + t(' relays',' Relays');
        page.replaceChildren(tools(prev, el('span', count), next),
            table([t('Country','Land'),t('City','Stadt'),'Host',t('Provider','Betreiber'),
                t('Ownership','Eigentum'),'stboot','IP','Status',...roles.map(label)],rows));
    }
    const reset = () => {index = 0; redraw();};
    const search = el('input',null,'form-control');
    search.type = 'search';
    search.placeholder = t('Search relays', 'Relays suchen');
    search.setAttribute('aria-label', search.placeholder);
    search.oninput = () => {query = search.value.trim().toLowerCase(); reset();};
    filters.append(tools(search,
        ...(two ? [selector(t('Role','Rolle'), [['entry','Entry'],['exit','Exit']], role, v => {role = v; reset();})] : []),
        selector('Status', [['',t('All','Alle')],...(changed ? [] : [['yes',t('Eligible','Zulässig')],['no',t('Excluded','Ausgeschlossen')]]),
            ['inactive',explain('inactive')]], filter, v => {filter = v; reset();}),
        selector(t('Sort by','Sortierung'), [['hostname','Host'], ['country_code',t('Country','Land')],
            ['city_name',t('City','Stadt')],['provider',t('Provider','Betreiber')]],sort,v => {sort = v; reset();}),
        selector(t('Order','Reihenfolge'),[['1','A–Z'],['-1','Z–A']],direction, v => {direction = Number(v); reset();})
    ));
    element.append(el('h3', t('Relays and exclusions', 'Relays und Ausschlüsse')), filters, page);
    redraw();
};

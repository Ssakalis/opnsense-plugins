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
            button(t('Fetch from Mullvad', 'Von Mullvad abrufen'), refresh),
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
    for (const role of roles) {
        const panel = el('div');
        const choices = key => [...new Set(relays.map(r => r[key]).filter(Boolean))].sort();
        const cityNames = new Map(relays.map(r => [r.city_code, r.city_name || unknown]));
        panel.append(el('h4', label(role)),
            field(role + '_mode', t('Country rule', 'Länderregel'), mode),
            field(role + '_owned', t('Ownership', 'Eigentum'), owned),
            field(role + '_cities', t('Cities', 'Städte'), choices('city_code').map(c => [c,c + ' · ' + cityNames.get(c)]), true),
            field(role + '_providers', t('Providers', 'Betreiber'), choices('provider'), true),
            field(role + '_hosts', t('Specific hosts', 'Einzelserver'), choices('hostname'), true));
        group.append(panel);
    }
    element.append(
        note(t('Counts and exclusions refer to the saved draft. Save to recalculate. An empty positive country list allows nothing. Empty city, provider and host lists allow all. Profile exclusions always win.',
            'Zahlen und Ausschlüsse beziehen sich auf den gespeicherten Entwurf. Speichern berechnet sie neu. Eine leere Länder-Positivliste erlaubt nichts. Leere Listen für Städte, Betreiber und Hosts erlauben alle. Profilweite Ausschlüsse haben Vorrang.')),
        group, area
    );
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
    function updateCounts() {
        for (const [k,v] of countryControls) v.textContent = draft[k].length;
    }
    function apply(key, values) {
        const codes = [...new Set(values)].sort();
        const text = roleLabels[keys.indexOf(key)] + ' · ' + (codes.map(country).join(', ') || t('None','Keine'));
        if (!window.confirm(t('Replace selection?','Auswahl ersetzen?') + '\n' + text)) return;
        change(key, codes);
        drawCountries();
        updateCounts();
    }
    for (const [i,key] of keys.entries()) {
        const count = el('span');
        countryControls.set(key, count);
        const row = tools(
            el('strong', roleLabels[i]), count,
            button(t('Europe','Europa'), () => apply(key, summary.europe)),
            button('EU', () => apply(key, summary.eu)),
            button(t('Worldwide','Weltweit'), () => apply(key, world)),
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
    const orphans = Object.entries(summary.orphans || {}).filter(([,v]) => v.length);
    if (!changed && orphans.length) area.append(note(t('Currently missing', 'Zurzeit nicht vorhanden') + ' · ' +
        orphans.map(([k,v]) => k + ' = ' + v.join(', ')).join(' / '), 'warning'));
    if (!changed) area.append(note((two ? t('Eligible pairs', 'Zulässige Paare') : t('Eligible servers','Zulässige Server')) +
        ' · ' + (summary.pairs ?? unknown) + (summary.reason ? ' · ' + eligibility(summary.reason) : ''),
        summary.pairs ? 'info' : 'warning'));
    area.append(footer());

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
                t('Ownership','Eigentum'),'IP','Status',...roles.map(label)],rows));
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

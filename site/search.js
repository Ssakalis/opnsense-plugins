/* Local search. No requests, telemetry, form submission, or browser storage. */
(() => {
    'use strict';
    const panel = document.querySelector('#finder');
    const results = document.querySelector('#results');
    const field = panel.querySelector('input');
    const de = document.documentElement.lang === 'de';
    const fold = value => value.normalize('NFKD').toLowerCase().replace(/\p{M}/gu, '').replaceAll('ß', 'ss');
    const entries = window.docsIndex.map(([page, title, url, text]) =>
        ({page, title, url, titleKey: fold(page + ' ' + title), body: fold(text)}));

    function search() {
        const words = fold(field.value.trim()).split(/\s+/).filter(Boolean);
        results.replaceChildren();
        results.hidden = words.length === 0;
        if (results.hidden) return;
        const matches = [];
        for (const entry of entries) {
            let priority = 0;
            for (const word of words) {
                if (entry.titleKey.includes(word)) priority += 2;
                else if (entry.body.includes(word)) priority++;
                else { priority = 0; break; }
            }
            if (priority) matches.push({entry, priority});
        }
        matches.sort((a, b) => b.priority - a.priority);
        const count = document.createElement('span');
        count.textContent = matches.length + (de ? ' Treffer' : ' results');
        results.append(count);
        for (const {entry} of matches) {
            const link = document.createElement('a');
            link.textContent = entry.page + '  /  ' + entry.title;
            link.href = entry.url;
            results.append(link);
        }
    }

    panel.hidden = false;
    field.addEventListener('focus', search);
    field.addEventListener('input', search);
    panel.addEventListener('focusout', event => {
        if (!panel.contains(event.relatedTarget)) results.hidden = true;
    });
    results.addEventListener('click', () => { results.hidden = true; });
    document.addEventListener('keydown', event => {
        if (event.key === '/' && event.target !== field && !event.ctrlKey && !event.altKey && !event.metaKey) {
            event.preventDefault();
            field.focus();
            field.select();
        } else if (event.key === 'Escape' && panel.contains(event.target)) {
            event.preventDefault();
            field.value = '';
            field.focus();
            search();
        }
    });
})();

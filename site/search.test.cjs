const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const assert = require('node:assert/strict');
const {test} = require('node:test');
const {JSDOM} = require('jsdom');

function fixture(lang) {
    const read = file => readFileSync(join(__dirname, file), 'utf8');
    const template = read('layout.html').replace('lang="$lang"', 'lang="' + lang + '"');
    const dom = new JSDOM(template, {runScripts: 'outside-only'});
    const {window} = dom;
    window.docsIndex = [
        ['Setup', 'Other article', 'other.html', 'prüfung tunnel'],
        ['Setup', 'Tunnel <i>X</i>', 'setup.html', 'PRÜFUNG'],
        ['Start', 'Profile', 'index.html', 'unrelated']
    ];
    window.eval(read('search.js'));
    const doc = window.document;
    return {window, doc, field: doc.querySelector('input'), results: doc.querySelector('#results')};
}

for (const lang of ['de', 'en']) {
    test('Local ' + lang + ' search ranks sections, escapes text and supports the keyboard', () => {
        const {window, doc, field, results} = fixture(lang);
        doc.dispatchEvent(new window.KeyboardEvent('keydown', {key: '/'}));
        assert.equal(doc.activeElement, field);
        field.value = 'prufung TUNNEL';
        field.dispatchEvent(new window.Event('input'));
        assert.equal(results.hidden, false);
        assert.equal(results.querySelectorAll('a').length, 2);
        assert.equal(results.querySelector('a').getAttribute('href'), 'setup.html');
        assert.equal(results.querySelector('i'), null);
        assert.equal(results.querySelector('span').textContent, lang === 'de' ? '2 Treffer' : '2 results');
        results.querySelector('a').focus();
        assert.equal(results.hidden, false);
        doc.activeElement.dispatchEvent(new window.KeyboardEvent('keydown', {key: 'Escape', bubbles: true}));
        assert.equal(results.hidden, true);
        assert.equal(doc.activeElement, field);
        assert.equal(field.value, '');
        window.close();
    });
}

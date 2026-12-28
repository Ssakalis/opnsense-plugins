"""Offline publication, trust boundaries and navigation checks."""
import hashlib
import json
import re
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

from build import PAGES, build, read
from render import inline, link, render


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.links, self.ids, self.assets, self.headings = [], [], [], []
        self.content = []
        self.feed(path.read_text(encoding='utf-8'))
        self.close()

    def handle_data(self, data):
        self.content.append(data)

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if 'id' in values:
            self.ids.append(values['id'])
        if tag == 'a':
            self.links.append(values['href'])
        if tag == 'link':
            self.assets.append(values['href'])
        if tag in ('script', 'img'):
            self.assets.append(values['src'])
        if tag == 'h1':
            self.headings.append(values.get('id'))


class Documentation(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.output = self.root / 'docs'

    def test_links_assets_languages_and_search_index(self):
        build(self.output)
        pages = {file.name: Page(file) for file in self.output.glob('*.html')}
        self.assertEqual(len(pages), len(PAGES) + 2)
        self.assertIn('lab.html#abnahme-0611', pages['tests.html'].links)
        self.assertIn('lab.html#abnahme-0612', pages['tests.html'].links)
        self.assertIn('lab.html#abnahme-0613', pages['tests.html'].links)
        self.assertIn('lab.html#abnahme-0614', pages['tests.html'].links)
        self.assertIn('lab.html#abnahme-0615', pages['tests.html'].links)
        self.assertIn('lab.html#abnahme-0616', pages['tests.html'].links)
        self.assertIn('lab.html#abnahme-0617', pages['tests.html'].links)
        self.assertIn('lab.html#abnahme-0618', pages['tests.html'].links)
        for file in ('automation.html', 'compatibility.html', 'distribution.html'):
            self.assertIn(file, pages)
        for file, page in pages.items():
            self.assertEqual(len(page.ids), len(set(page.ids)), file)
            self.assertEqual(len(page.headings), 1, file)
            self.assertNotRegex(' '.join(page.content), r'\[[^\]]+\]\([^ )]+\)', file)
            self.assertEqual(page.assets, ['docs.css', 'index.js', 'search.js'])
            for asset in page.assets:
                self.assertTrue((self.output / asset).is_file())
            for target in page.links:
                if target.startswith('https://'):
                    continue
                href = urlsplit(target)
                dst = href.path or file
                self.assertIn(dst, pages, (file, target))
                if href.fragment:
                    self.assertIn(unquote(href.fragment), pages[dst].ids, (file, target))
        for file, lang, label in [('index.html', 'de', 'aus'), ('en.html', 'en', 'off')]:
            data = (self.output / file).read_text(encoding='utf-8')
            self.assertIn(f'<html lang="{lang}">', data)
            self.assertNotIn(f'Stable · {label}', data)
            self.assertNotIn('Laborversion' if lang == 'de' else 'Lab build', data)
            anchor = 'mullvad.html#installation-aus-dem-stable-kanal' if lang == 'de' else 'distribution.html#stable-channel-installation'
            self.assertIn(anchor, pages[file].links)
            self.assertIn('SsakalisPlugins', data)
            helper = 'helper.html' if lang == 'de' else 'helper-en.html'
            self.assertIn(f'href="{helper}"', data.split('<main id="main">', 1)[1])
            self.assertTrue(any(re.fullmatch(
                r'https://github[.]com/Ssakalis/opnsense-plugins/tree/[0-9a-f]{40}/security/mullvad-rotator/pq',
                url) for url in pages[helper].links), helper)
            self.assertIn('pkg check -s mullvad-rotator-pq', (self.output / helper).read_text(encoding='utf-8'))
        script = (self.output / 'index.js').read_text(encoding='utf-8')
        self.assertNotIn('<', script)
        records = json.loads(script.removeprefix('window.docsIndex=').removesuffix(';\n'))
        self.assertGreater(len(records), 30)
        for _, _, path, _ in records:
            name, fragment = path.split('#')
            self.assertIn(fragment, pages[name].ids)

    def test_repeatable_no_overwrite_no_symlinks(self):
        def contents(folder):
            return {p.name: hashlib.sha256(p.read_bytes()).digest() for p in folder.iterdir()}
        build(self.output)
        other = self.root / 'other'
        build(other)
        self.assertEqual(contents(self.output), contents(other))
        with self.assertRaises(ValueError):
            build(self.output)
        alias = self.root / 'alias'
        alias.symlink_to(self.output / 'index.html')
        with self.assertRaises(ValueError):
            read(alias)

    def test_source_and_verified_stable_are_separate_in_both_languages(self):
        for name, value in (('offline', None), ('off', ''), ('available', '1.2.3')):
            output = self.root / name
            if value is None:
                build(output)
            else:
                build(output, stable_version=value)
            for filename, source, instruction in [('index.html', 'Quellversion', 'Aus Stable installieren'),
                                                  ('en.html', 'Source version', 'Install from Stable')]:
                main = (output / filename).read_text().split('<main id="main">', 1)[1]
                self.assertIn(source, main)
                self.assertIn('Stable', main)
                self.assertEqual('1.2.3' in main, bool(value))
                self.assertEqual(instruction in main, bool(value))
        with self.assertRaises(ValueError):
            build(self.root / 'bad', stable_version='<img onerror=alert()>')

    def test_development_selection_independent_of_stable_and_history(self):
        for stable, development in [('', '1.2.4.a1780000000'), ('1.2.3', ''), ('', '')]:
            output = self.root / ('feeds-' + stable + development)
            build(output, stable_version=stable, development_version=development)
            for name, disabled in [('en.html', 'Development channel disabled'),
                                   ('index.html', 'Entwicklungskanal deaktiviert')]:
                main = (output / name).read_text().split('<main id="main">', 1)[1]
                self.assertEqual(disabled in main, not development)
                self.assertEqual('1.2.4.a1780000000' in main, bool(development))
                self.assertEqual('1.2.3' in main, bool(stable))
        for bad in ('1.2.3', 'latest', '<a>'):
            with self.assertRaises(ValueError):
                build(self.root / 'bad', development_version=bad)

    def test_no_retired_platform_in_install_links_or_active_status(self):
        for version in ('0.6.12.a1780000000', '0.6.13.a1780000000', '0.6.14.a1780000000',
                        '0.6.15.a1780000000', '0.6.16.a1780000000', '0.6.17.a1780000000',
                        '0.6.18.a1780000000'):
            output = self.root / version
            build(output, stable_version='', development_version=version)
            for filename in ('en.html', 'index.html'):
                page = Page(output / filename)
                self.assertNotIn('feed-history/', ' '.join(page.links))
                self.assertNotIn('27.1/amd64', ' '.join(page.links))
                self.assertIn(version, ' '.join(page.content))
            self.assertFalse((output / 'feed-history').exists())

    def test_untrusted_markup_is_text(self):
        paths = {'docs/a.md': 'a.html', 'README.md': 'collection.html'}
        for target in ('javascript:alert', '//other.example', 'http://example.test', 'file:///etc',
                       'data:text/html,test', '../../README.md', '../private', '\\bad', 'https://x@y'):
            self.assertIsNone(link(target, 'docs/a.md', paths))
        self.assertEqual(link('../README.md#english', 'docs/a.md', paths), 'collection.html#english')
        self.assertEqual(link('https://example.test', 'docs/a.md', paths), 'https://example.test')
        value = inline('[<img>](README.md) **<script>** <input> `</code>`', 'README.md', paths)
        self.assertEqual(value, '<a href="collection.html">&lt;img&gt;</a> <strong>&lt;script&gt;</strong> '
                                '&lt;input&gt; <code>&lt;/code&gt;</code>')
        data = '# Title\n## Repeat\n## Repeat\n\n```sh\n</pre><script>1</script>\n```'
        body, sections = render(data, 'README.md', paths)
        self.assertEqual([s['anchor'] for s in sections], ['title', 'repeat', 'repeat-1'])
        self.assertNotIn('<script>', body)
        with self.assertRaises(ValueError):
            render(data[:-3], 'README.md', paths)

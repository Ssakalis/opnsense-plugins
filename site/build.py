#!/usr/bin/env python3
"""Build a relocatable static documentation bundle with no network or credentials."""
import argparse
import json
import re
from html import escape
from pathlib import Path
from string import Template

from render import REPOSITORY, render

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PLUGIN = 'security/mullvad-rotator/'
DOCS = PLUGIN + 'docs/'
# Only listed files are public. No directory walks, build logs, secret files or feeds.
# Each entry is (relative source, output stem, primary language, navigation label).
PAGES = [
    ('README.md', 'collection', 'de', 'OPNsense Community Plugins'),
    (PLUGIN + 'README.md', 'mullvad', 'de', 'Mullvad Rotator · DE'),
    (PLUGIN + 'README.en.md', 'mullvad-en', 'en', 'Mullvad Rotator · EN'),
    (DOCS + 'Helper.md', 'helper', 'de', 'Hilfsprogramm · DE'),
    (DOCS + 'Helper.en.md', 'helper-en', 'en', 'Helper · EN'),
    (DOCS + 'Schnellstart.md', 'quickstart', 'de', 'Schnellstart'),
    (DOCS + 'GUI.md', 'setup', 'de', 'Einrichtung'),
    (DOCS + 'Gateway.md', 'gateway', 'de', 'IPv4-Gateway'),
    (DOCS + 'Selection.md', 'selection', 'de', 'Serverauswahl'),
    (DOCS + 'Mullvad.md', 'options', 'de', 'Mullvad-Optionen'),
    (DOCS + 'Widget.md', 'widget', 'de', 'Dashboard'),
    (DOCS + 'Notifications.md', 'notifications', 'de', 'Benachrichtigungen'),
    (DOCS + 'Routing.md', 'routing', 'de', 'Routing & Kill Switch'),
    (DOCS + 'Health.md', 'health', 'de', 'Watchdog'),
    (DOCS + 'Operations.md', 'operations', 'de', 'Betrieb & Datenschutz'),
    (DOCS + 'Lab.md', 'lab', 'de', 'Laborplan'),
    (DOCS + 'Tests.md', 'tests', 'de', 'Testbericht'),
    (DOCS + 'Test-results.txt', 'results', 'en', 'Test results'),
    (DOCS + 'Build.md', 'build', 'en', 'Build & install'),
    ('distribution/README.md', 'distribution', 'en', 'Package repository'),
    ('ci/README.md', 'automation', 'en', 'Build automation'),
    ('ci/Compatibility.md', 'compatibility', 'en', 'Compatibility checks'),
    (DOCS + 'API.md', 'api', 'de', 'HTTP API'),
    (DOCS + 'Adapter.md', 'adapter', 'de', 'WireGuard'),
    (PLUGIN + 'CHANGELOG.md', 'changelog', 'en', 'Changelog'),
    (DOCS + 'Upstream.md', 'upstream', 'en', 'Upstream'),
    ('CONTRIBUTING.md', 'contributing', 'en', 'Contributing'),
    ('SECURITY.md', 'security', 'en', 'Security'),
    ('LICENSE', 'license', 'en', 'Collection license'),
    (PLUGIN + 'LICENSE', 'plugin-license', 'en', 'Plugin license'),
    ('site/README.md', 'site', 'en', 'Documentation build'),
]
GROUPS = {'collection': ('Dokumentation', 'Documentation'),
          'quickstart': ('Betrieb', 'Configuration'),
          'lab': ('Tests und Pakete', 'Testing and packages'),
          'api': ('Projekt', 'Project')}
# Source references link to GitHub. Do not copy executable files into the site.
SOURCE_LINKS = [
    PLUGIN + '+PRE_INSTALL', PLUGIN + 'src/opnsense/scripts/MullvadRotator/native.php',
    'ci/compatibility.py', 'ci/transport.py', 'distribution/release.py',
]


def read(path):
    if path.resolve() != path or not path.is_file():
        raise ValueError(f'Expected a regular file, got {path}')
    return path.read_text(encoding='utf-8')


def layout(lang, active, body, title, source=''):
    def tr(de, en):
        return de if lang == 'de' else en

    home = tr('index.html', 'en.html')
    nav = []
    for _, slug, language, label in PAGES:
        if slug in GROUPS:
            nav.append('<h2>' + tr(*GROUPS[slug]) + '</h2>')
        current = ' aria-current="page"' if slug == active else ''
        badge = f'<small>{language.upper()}</small>' if language != lang and ' · ' not in label else ''
        nav.append(f'<a lang="{language}" href="{slug}.html"{current}>{escape(label)}{badge}</a>')
    src = f'{REPOSITORY}/blob/main/{source}' if source else REPOSITORY
    header = tr('Dokumentation durchsuchen', 'Search documentation')
    template = Template(read(HERE / 'layout.html'))
    return template.substitute(lang=lang, home=home, title=escape(title), search=header, body=body,
                               nav=''.join(nav), src=src, skip=tr('Zum Inhalt', 'Skip to content'),
                               menu=tr('Inhalt', 'Contents'), pages=tr('Anleitungen', 'Guides'),
                               note=tr('Unabhängiges Community-Projekt', 'Independent community project'),
                               source=tr('Quelle auf GitHub', 'Source on GitHub'))


def landing(lang, version, stable_version=None, development_version=None):
    def tr(de, en):
        return de if lang == 'de' else en

    links = [
        (tr('quickstart', 'setup'), tr('Ein Gerät einrichten', 'Configure a profile'), tr('Tunnel, Kill Switch und Rotation', 'Tunnel, servers and countries')),
        ('routing', tr('Verkehr absichern', 'Protect traffic'), tr('Aliase, Regeln und DNS', 'Aliases, rules and DNS')),
        ('lab', tr('Ausfall testen', 'Test a failure'), tr('Prüfplan für drei Geräte', 'Three-device lab plan')),
    ]
    cards = ''.join(f'<a href="{file}.html"><span>0{i} →</span><strong>{name}</strong>{desc}</a>'
                    for i, (file, name, desc) in enumerate(links, 1))
    guide = tr('mullvad.html', 'mullvad-en.html')
    intro = tr('Wechsle Mullvad-Server nach Zeitplan und überwache deinen bestehenden WireGuard-Tunnel. '
               'Jedes Profil startet mit einem Server. Einen zweiten kannst du mit Multihop ergänzen.',
               'Rotate Mullvad servers on a schedule and monitor your existing WireGuard tunnel. '
               'Each profile starts with one server. Enable multihop to add a second.')
    info = tr('Die Auswahl im Plugin routet keine Geräte. Richte Schutzregeln in OPNsense ein und prüfe sie mit echten Clients im isolierten Labor.',
              'Choosing a profile leaves client routing unchanged. Configure protection in OPNsense and test it with real clients in an isolated lab.')
    stable = tr('mullvad.html#installation-aus-dem-stable-kanal', 'distribution.html#stable-channel-installation')
    if stable_version:
        if not re.fullmatch(r'[0-9]{1,5}(?:\.[0-9]{1,5}){2}', stable_version):
            raise ValueError('Invalid Stable version')
        availability = tr('Stable zur Installation', 'Installable Stable version') + ' · ' + stable_version
        action = tr('Aus Stable installieren', 'Install from Stable')
    else:
        availability = (tr('Stable-Kanal deaktiviert', 'Stable channel disabled') if stable_version == ''
                        else tr('Stable-Verfügbarkeit ungeprüft', 'Stable availability not checked'))
        action = tr('Anleitung für Stable', 'Stable installation guide')
    if development_version:
        if not re.fullmatch(r'[0-9]{1,5}(?:\.[0-9]{1,5}){2}\.a[1-9][0-9]{8,9}', development_version):
            raise ValueError('Invalid Development version')
        development = tr('Entwicklungskanal', 'Development channel') + ' · ' + development_version
    elif development_version == '':
        development = tr('Entwicklungskanal deaktiviert', 'Development channel disabled')
    else:
        development = tr('Entwicklungskanal ungeprüft', 'Development availability not checked')
    helper = tr('helper.html', 'helper-en.html')
    release = tr('Prüfe den Fingerabdruck des öffentlichen Schlüssels über einen unabhängigen Kontakt, bevor du die '
                 'Paketquelle SsakalisPlugins auf deiner Firewall aktivierst. Die experimentelle Quantenresistenz bleibt standardmäßig aus.',
                 'Verify the public key fingerprint independently before enabling the SsakalisPlugins repository on your firewall. '
                 'Experimental quantum resistance is off by default.')
    return f"""
    <section class="feature">
      <div class="eyebrow">OPNsense CE 26.7 <span>·</span> amd64 <span>·</span> {tr('Quellversion', 'Source version')} {version}</div>
      <h1>Mullvad Rotator</h1>
      <p>{intro}</p>
      <div class="actions">
        <a class="primary" href="{guide}">{tr('Anleitung öffnen', 'Read guide')} →</a>
        <a href="tests.html">{tr('Teststand', 'Test report')}</a>
      </div>
    </section>
    <h2>{tr('Im Labor beginnen', 'Start in the lab')}</h2>
    <div class="steps">{cards}</div>
    <p>{info}</p>
    <h2>{tr('Optionale Funktionen', 'Optional features')}</h2>
    <div class="actions">
      <a href="widget.html">Dashboard</a>
      <a href="notifications.html">{tr('Benachrichtigungen', 'Notifications')}</a>
      <a href="options.html">{tr('DNS-Filter und Import', 'DNS filters and import')}</a>
      <a href="selection.html">{tr('Serverpräferenzen', 'Server preferences')}</a>
    </div>
    <p>{tr('Das optionale Hilfsprogramm handelt zusätzliche Schlüssel mit Mullvad aus.',
           'The optional helper negotiates additional keys with Mullvad.')}
      <a href="{helper}">{tr('Zugriffsrechte und Quellcode', 'Permissions and source code')} →</a></p>
    <section class="feeds">
      <h2>{tr('Paketquellen', 'Package feeds')}</h2>
      <p><strong>{availability}</strong></p>
      <p>{development}</p>
      <p>{release}</p>
      <div class="actions"><a class="primary" href="{stable}">{action} →</a>
        <a href="{REPOSITORY}/releases">GitHub Releases</a>
        <a href="build.html">{tr('Paket lokal bauen', 'Build locally')}</a></div>
    </section>"""


def build(output, *, stable_version=None, development_version=None):
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError('Use a new or empty output directory')
    paths = {source: name + '.html' for source, name, _, _ in PAGES}
    paths.update({source: f'{REPOSITORY}/blob/main/{source}' for source in SOURCE_LINKS})
    index, files = [], {}
    for source, name, lang, label in PAGES:
        text = read(ROOT / source)
        if source.endswith('.md'):
            body, sections = render(text, source, paths)
        else:
            body, sections = f'<h1>{label}</h1><pre tabindex="0">{escape(text)}</pre>', []
        page_title = sections[0]['title'] if sections else label
        toc = ''.join(f'<a href="#{s["anchor"]}">{escape(s["title"])}</a>'
                      for s in sections if s['level'] == 2)
        if toc:
            title = 'Auf dieser Seite' if lang == 'de' else 'On this page'
            toc = f'<details class="toc"><summary>{title}</summary>{toc}</details>'
        files[paths[source]] = layout(lang, name, toc + '<article>' + body + '</article>', page_title, source)
        for section in sections:
            index.append([label, section['title'], paths[source] + '#' + section['anchor'], section['text']])
    version = re.search(r'^PLUGIN_VERSION=\s*([0-9.]+)$', read(ROOT / PLUGIN / 'Makefile'), re.M)
    if not version:
        raise ValueError('Missing numeric plugin version')
    for lang, file in [('de', 'index.html'), ('en', 'en.html')]:
        home = landing(lang, version[1], stable_version, development_version)
        files[file] = layout(lang, '', home, 'OPNsense Community Plugins')
    serialized = json.dumps(index, ensure_ascii=True, separators=(',', ':')).replace('<', '\\u003c')
    files['index.js'] = 'window.docsIndex=' + serialized + ';\n'
    for asset in ('search.js', 'docs.css', 'route.svg'):
        files[asset] = read(HERE / asset)
    output.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        (output / name).write_text(data, encoding='utf-8', newline='\n')
    print(f'{len(PAGES)} documents, {len(index)} searchable sections, {len(files)} files in {output}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    build(parser.parse_args().output)

"""Small, closed Markdown subset for this repository. Escape all input HTML."""
import posixpath
import re
from html import escape
from urllib.parse import urlsplit

# Parse markup once. Do not run substitutions over generated attributes.
TOKEN = re.compile(r'`([^`\n]+)`|\*\*([^*\n]+)\*\*|\[([^\]\n]+)\]\(([^\s()]+)\)')
HEADING = re.compile(r'^(#{1,6})\s+(.+)$')
ITEM = re.compile(r'^(\d+\.|[-*])\s+(.+)$')
SEPARATOR = re.compile(r'\|(?:\s*:?-{3,}:?\s*\|)+')
REPOSITORY = 'https://github.com/Ssakalis/opnsense-plugins'


def link(target, source, paths):
    """Only explicit HTTPS links or known documentation files can be linked."""
    if any(ord(x) < 33 or x in '\\<>"' for x in target):
        return None
    try:
        parts = urlsplit(target)
    except ValueError:
        return None
    if parts.scheme or parts.netloc:
        if parts.scheme == 'https' and parts.hostname and parts.username is None:
            return target
        return None
    if parts.path.startswith('/') or parts.query:
        return None
    file = posixpath.normpath(posixpath.join(posixpath.dirname(source), parts.path)) if parts.path else source
    if file not in paths:
        return None
    return paths[file] + ('#' + parts.fragment if parts.fragment else '')


def inline(value, source, paths):
    out = []
    end = 0
    for m in TOKEN.finditer(value):
        out.append(escape(value[end:m.start()]))
        code, strong, label, url = m.groups()
        if code:
            out.append('<code>' + escape(code) + '</code>')
        elif strong:
            out.append('<strong>' + escape(strong) + '</strong>')
        else:
            href = link(url, source, paths)
            if href:
                out.append(f'<a href="{escape(href)}">{escape(label)}</a>')
            else:
                out.append(escape(m.group()))
        end = m.end()
    out.append(escape(value[end:]))
    return ''.join(out)


def slug(value):
    return re.sub(r'[^\w -]', '', value.lower()).strip().replace(' ', '-') or 'section'


def render(text, source, paths):
    """Return HTML and a local search entry for each section of a document."""
    def fmt(value):
        return inline(value, source, paths)

    html, sections, seen = [], [], set()
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        if not line.strip():
            continue
        if line.startswith('```'):
            start = i
            while i < len(lines) and lines[i].strip() != '```':
                i += 1
            if i == len(lines):
                raise ValueError(f'Unclosed code block in {source}')
            content = escape('\n'.join(lines[start:i]))
            html.append(f'<pre tabindex="0"><code>{content}</code></pre>')
            i += 1
            continue
        heading = HEADING.match(line)
        if heading:
            level = len(heading[1])
            title = heading[2].strip()
            base = slug(title)
            anchor, n = base, 1
            while anchor in seen:
                anchor = f'{base}-{n}'
                n += 1
            seen.add(anchor)
            sections.append(dict(title=title, level=level, anchor=anchor, text=''))
            html.append(f'<h{level} id="{anchor}">{fmt(title)}</h{level}>')
            continue
        if not sections:
            raise ValueError(f'Missing top heading in {source}')
        start = i - 1
        if line.startswith('|') and i < len(lines) and SEPARATOR.fullmatch(lines[i].strip()):
            i += 1
            rows = [line]
            while i < len(lines) and lines[i].startswith('|'):
                rows.append(lines[i])
                i += 1
            html.append('<div class="scroll" tabindex="0"><table><thead>')
            for index, row in enumerate(rows):
                tag = 'td' if index else 'th'
                cells = [f'<{tag}>{fmt(cell.strip())}</{tag}>' for cell in row.strip().strip('|').split('|')]
                html.append('<tr>' + ''.join(cells) + '</tr>')
                if not index:
                    html.append('</thead><tbody>')
            html.append('</tbody></table></div>')
        elif item := ITEM.match(line):
            ordered = item[1].endswith('.')
            tag = 'ol' if ordered else 'ul'
            attr = f' start="{int(item[1][:-1])}"' if ordered else ''
            html.append(f'<{tag}{attr}>')
            while item:
                body = [item[2]]
                while i < len(lines) and lines[i].startswith('  '):
                    body.append(lines[i].strip())
                    i += 1
                html.append('<li>' + fmt(' '.join(body)) + '</li>')
                if i == len(lines):
                    break
                item = ITEM.match(lines[i])
                if not item or item[1].endswith('.') != ordered:
                    break
                i += 1
            html.append(f'</{tag}>')
        else:
            while i < len(lines) and lines[i].strip() and not (
                    lines[i].startswith(('```', '|')) or ITEM.match(lines[i]) or HEADING.match(lines[i])):
                i += 1
            html.append('<p>' + fmt(' '.join(x.strip() for x in lines[start:i])) + '</p>')
        sections[-1]['text'] += ' ' + re.sub(r'\]\([^)]*\)', ' ', ' '.join(lines[start:i]))
    if not sections or sections[0]['level'] != 1:
        raise ValueError(f'Missing first heading in {source}')
    return '\n'.join(html), sections

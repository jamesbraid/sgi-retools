#!/usr/bin/env python3
"""Report how much of the device behaviour checklist each device page answers.

    retools/tools/re-run python3 retools/tools/checklist.py [--repo DIR] [--check]

Reads devices/<unit>/README.md. The page's "Behaviour checklist" table (rules and an example:
docs/checklist.md) says, per section, where it is filled, why it does not apply, or what is unknown.
One line, "Not applicable (algorithms, board wiring): reason", marks several sections at once.
Prints one line per page with a table, the repository totals, and the devices with no checklist yet:
that list is the to-do list. --check also fails when a page that says "Checklist: complete" has a
section that is neither answered, not applicable nor marked unknown with a settling route.
A "Cold read" section (docs/checklist.md) dates a review: each line also says whether the page has one and
whether the page changed since. A repository can make --check require a current one (tools/config/checklist.json).
"""
import argparse
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from _workspace import find_workspace  # noqa: E402

SECTIONS = ('register map', 'reset values', 'bring-up sequence', 'interrupts', 'DMA and descriptor formats',
            'byte order', 'error behaviour', 'timing and ordering', 'revision differences',
            'software expectations', 'pixel formats and arithmetic', 'algorithms',
            'errata and driver workarounds', 'board wiring')
STATES = ('filled', 'not applicable', 'unknown', 'absent')

HEADING = re.compile(r'^(#{1,6})\s+(.*?)\s*#*\s*$')
CHECKLIST = re.compile(r'behaviou?r checklist', re.I)
NA_LINE = re.compile(r'^\s*not applicable\s*\(([^)]*)\)\s*:\s*\S', re.I | re.M)
COLD_READ = re.compile(r'^cold read$', re.I)
STAMP = re.compile(r'last read at\s+`?([0-9a-f]{7,40})`?\s+on\s+(\d{4}-\d{2}-\d{2})[^\n]*', re.I)
PARTIAL = re.compile(r'\bpartial:', re.I)
COMPLETE = re.compile(r'^\s*checklist:\s*complete\b', re.I | re.M)
LINK = re.compile(r'\[[^\]]*\]\(([^)\s]+)\)')


def read(path):
    with open(path, encoding='utf-8', errors='replace') as f:
        return f.read()


def slug(heading):
    heading = re.sub(r'\[([^\]]*)\]\([^)]*\)', r'\1', heading).replace('`', '')
    return re.sub(r'[^\w\- ]', '', heading.lower()).strip().replace(' ', '-')


def headings(text):
    out, fence = [], False
    for line in text.splitlines():
        if line.lstrip().startswith(('```', '~~~')):
            fence = not fence
        m = None if fence else HEADING.match(line)
        if m:
            out.append((len(m.group(1)), m.group(2)))
    return out


def section_span(lines, title):
    """(heading index, end index) of the section whose heading matches title: it ends at the next heading of
    the same rank or higher."""
    start = rank = None
    for i, line in enumerate(lines):
        m = HEADING.match(line)
        if start is None:
            if m and title.search(m.group(2)):
                start, rank = i, len(m.group(1))
        elif m and len(m.group(1)) <= rank:
            return start, i
    return None if start is None else (start, len(lines))


def checklist_section(text):
    """The lines under the Behaviour checklist heading, up to the next heading of the same rank or higher."""
    lines = text.splitlines()
    span = section_span(lines, CHECKLIST)
    return None if span is None else lines[span[0] + 1:span[1]]


def cells(line):
    return [c.strip() for c in re.split(r'(?<!\\)\|', line.strip().strip('|'))]


def link_resolves(target, page):
    path, _, anchor = target.partition('#')
    if re.match(r'[a-z][a-z0-9+.-]*:', path):
        return False
    dest = os.path.join(os.path.dirname(page), path) if path else page
    if not os.path.isfile(dest):
        return False
    return not anchor or not dest.endswith('.md') or anchor in {slug(h) for _, h in headings(read(dest))}


def classify(answer, page):
    a = re.sub(r'[*_]', '', answer).strip()
    if re.match(r'not applicable:\s*\S', a, re.I):
        return 'not applicable'
    if re.search(r'\bunknown:', a, re.I):
        # A link beside an Unknown must not count the section as filled.
        return 'unknown' if re.search(r'settled by\s+\S', a, re.I) else 'absent'
    if any(link_resolves(t, page) for t in LINK.findall(answer)):
        return 'filled'
    return 'absent'


def read_page(page):
    """(counts per state, complete) for a page, or None when it has no checklist table."""
    body = checklist_section(read(page))
    if body is None:
        return None
    seen = {}
    for line in body:
        if not line.lstrip().startswith('|'):
            continue
        c = cells(line)
        key = re.sub(r'[*_`]', '', c[0]).split('(')[0].strip().lower()
        for name in SECTIONS:
            if key == name.lower() and len(c) > 1:
                seen[name] = classify(c[1], page)
    for names in NA_LINE.findall('\n'.join(body)):
        for n in names.split(','):
            for name in SECTIONS:
                if n.strip().lower() == name.lower():
                    seen.setdefault(name, 'not applicable')
    counts = dict.fromkeys(STATES, 0)
    missing = []
    for name in SECTIONS:
        state = seen.get(name, 'absent')
        counts[state] += 1
        if state == 'absent':
            missing.append(name)
    return counts, bool(COMPLETE.search('\n'.join(body))), missing


def cold_read(page):
    """('none' | 'stale' | 'partial' | 'current', date) from the page's Cold read section.

    The baseline is the commit that last wrote the stamp line, not the commit it names: a read fixes the page in
    the same commit as its stamp. Current means the page outside the section is unchanged since that commit.
    """
    lines = read(page).splitlines()
    span = section_span(lines, COLD_READ)
    m = span and STAMP.search('\n'.join(lines[span[0]:span[1]]))
    if not m:
        return 'none', None
    date = m.group(2)
    git = ['git', '-C', os.path.dirname(page)]
    name = os.path.basename(page)
    wrote = subprocess.run(git + ['log', '-1', '--format=%H', '-S' + m.group(0), '--', name],
                           capture_output=True, text=True, errors='replace').stdout.strip()
    then = wrote and subprocess.run(git + ['show', '%s:./%s' % (wrote, name)],
                                    capture_output=True, text=True, errors='replace')
    if not then or then.returncode:
        return 'stale', date
    old = then.stdout.splitlines()
    gone = section_span(old, COLD_READ)
    if gone:
        old = old[:gone[0]] + old[gone[1]:]
    if '\n'.join(old).rstrip() != '\n'.join(lines[:span[0]] + lines[span[1]:]).rstrip():
        return 'stale', date
    return ('partial' if PARTIAL.search(m.group(0)) else 'current'), date


def stamp_names_no_commit(page):
    """The stamp's commit when this repository does not have it, such as another repository's sha."""
    lines = read(page).splitlines()
    span = section_span(lines, COLD_READ)
    m = span and STAMP.search('\n'.join(lines[span[0]:span[1]]))
    if not m:
        return None
    found = subprocess.run(['git', '-C', os.path.dirname(page), 'cat-file', '-e', m.group(1) + '^{commit}'],
                           capture_output=True)
    return None if found.returncode == 0 else m.group(1)


def require_cold_read(root):
    """True when tools/config/checklist.json sets "require_cold_read": --check then fails a complete page
    without a current cold read."""
    path = os.path.join(root, 'tools', 'config', 'checklist.json')
    if not os.path.isfile(path):
        return False
    with open(path, encoding='utf-8') as f:
        try:
            cfg = json.load(f)
        except ValueError as e:
            sys.exit('%s: %s' % (path, e))
    if set(cfg) - {'require_cold_read'}:
        sys.exit('%s: unknown key %s' % (path, ', '.join(sorted(set(cfg) - {'require_cold_read'}))))
    return bool(cfg.get('require_cold_read'))


def scan(root):
    """{unit: result of read_page, or None} for every directory under devices/."""
    top = os.path.join(root, 'devices')
    out = {}
    if not os.path.isdir(top):
        return out
    for unit in sorted(os.listdir(top)):
        d = os.path.join(top, unit)
        if os.path.isdir(d) and not unit.startswith('.'):
            page = os.path.join(d, 'README.md')
            out[unit] = read_page(page) if os.path.isfile(page) else None
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('--repo', help='the workspace (default: $RETOOLS_WORKSPACE, the git work tree, the current directory)')
    ap.add_argument('--check', action='store_true',
                    help='fail when a page that declares itself complete has an absent section')
    args = ap.parse_args(argv)
    root = find_workspace(args.repo)
    results = scan(root)
    need_read = require_cold_read(root)
    total = dict.fromkeys(STATES, 0)
    reads = {'current': [], 'partial': [], 'stale': [], 'none': []}
    todo, bad = [], 0
    for unit, res in results.items():
        if res is None:
            todo.append(unit)
            continue
        counts, complete, missing = res
        for s in STATES:
            total[s] += counts[s]
        state, date = cold_read(os.path.join(root, 'devices', unit, 'README.md'))
        reads[state].append(unit)
        print('%-28s filled %2d  not applicable %2d  unknown %2d  absent %2d%s  cold read %s%s' % (
            unit, counts['filled'], counts['not applicable'], counts['unknown'], counts['absent'],
            '  complete' if complete else '', state, ' ' + date if date else ''))
        unknown = args.check and state != 'none' and stamp_names_no_commit(
            os.path.join(root, 'devices', unit, 'README.md'))
        if unknown:
            print('%s: cold read stamp names %s, which is not a commit here' % (unit, unknown), file=sys.stderr)
            bad += 1
        if args.check and need_read and complete and state != 'current':
            print('%s: declared complete without a current cold read (%s)' % (unit, state), file=sys.stderr)
            bad += 1
        if args.check and complete and missing:
            print('%s: declared complete but lacks: %s' % (unit, ', '.join(missing)), file=sys.stderr)
            bad += 1
    print('devices %d, with a checklist %d, without %d; sections filled %d, not applicable %d, unknown %d, absent %d' % (
        len(results), len(results) - len(todo), len(todo), total['filled'], total['not applicable'],
        total['unknown'], total['absent']))
    print('cold read: current %d, partial %d, stale %d, none %d' % tuple(
        len(reads[k]) for k in ('current', 'partial', 'stale', 'none')))
    for label, key in (('partial cold read', 'partial'), ('stale cold read', 'stale'), ('no cold read', 'none')):
        if reads[key]:
            print('%s: %s' % (label, ' '.join(reads[key])))
    if todo:
        print('no checklist yet: ' + ' '.join(todo))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())

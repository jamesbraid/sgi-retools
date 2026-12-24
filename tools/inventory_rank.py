"""`inventory.py status --rank-families`: the biggest groups of open routines, from the committed files.
Method and columns: docs/inventory-status-design.md ("Bulk families")."""
import collections
import os
import re

import _family_bulk
import inventory_io
from inventory_common import CHECKLIST_META, file_sha256, read_checklist_meta

DONE = ('understood', 'no-software-dependency', 'not-hardware')
RANK = {'undocumented': 0, 'named-only': 1, 'located': 2, 'no-software-dependency': 3, 'understood': 4,
        'not-hardware': -1}
TABLES = ('functions', 'mmio', 'ioctls', 'tokens', 'ucode', 'spec-registers')


def stem(name):
    """The part before the first underscore, else the lowercase run before a capital, else three letters."""
    n = name.lstrip('_')
    if not n:
        return name
    head = re.split(r'[_.$]', n, maxsplit=1)[0]
    if head != n and len(head) >= 2:
        return head
    m = re.match(r'[a-z0-9]+(?=[A-Z])', n)
    if m and len(m.group(0)) >= 2:
        return m.group(0)
    return n[:3] if re.fullmatch(r'[a-z]+\d*', n) else n[:6]


def binary_key(label):
    """The file name of a binary label, so one file in every release is one binary (`os.a(page.o)` stays whole)."""
    return os.path.basename(label)


def distinct(rows):
    """One entry per distinct routine: best grade of its copies, hardware if any copy is, ambiguous if all are."""
    best = {}
    for i, r in enumerate(rows):
        k = (r['name'], r['code_sha']) if r['name'] and r['code_sha'] else i
        e = best.get(k)
        if e is None:
            e = best[k] = {'name': r['name'], 'grade': 'undocumented', 'hw': False, 'amb': True, 'binaries': set()}
        if RANK[r['grade']] > RANK[e['grade']]:
            e['grade'] = r['grade']
        e['hw'] = e['hw'] or r['hw']
        e['amb'] = e['amb'] and bool(r.get('rejected'))
        e['binaries'].add(binary_key(r['binary']))
    return list(best.values())


def state(e):
    return 'done' if e['grade'] in DONE else 'hw' if e['hw'] else 'amb' if e['amb'] else 'open'


def tally(routines, keys):
    """{key: counts} with each routine under every key keys(routine) gives; only open ones feed binaries and names."""
    out = {}
    for e in routines:
        for k in keys(e):
            g = out.setdefault(k, {'total': 0, 'done': 0, 'open': 0, 'hw': 0, 'amb': 0,
                                   'binaries': collections.Counter(), 'names': collections.Counter()})
            st = state(e)
            g['total'] += 1
            g[st] += 1
            if st == 'open':
                g['binaries'].update(e['binaries'])
                g['names'][e['name']] += 1
    return out


def ranked(groups, top):
    rows = [dict(label=k, total=g['total'], done=g['done'], open=g['open'], hardware=g['hw'], ambiguous=g['amb'],
                 binaries=[[b, n] for b, n in sorted(g['binaries'].items(), key=lambda kv: (-kv[1], kv[0]))[:3]],
                 names=sorted(g['names'])[:3]) for k, g in groups.items() if g['open']]
    rows.sort(key=lambda r: (-r['open'], r['label']))
    return rows[:top]


def rank(rows, tables, top=20):
    """The report for function rows (with `grade`, `scope`, `_touch`, `rejected`) and the hardware tables."""
    pairs, names = _family_bulk.hardware_refs(tables)
    live = [dict(r, hw=bool(r.get('_touch')) or r['name'] in names or (r['binary'], r['name']) in pairs)
            for r in rows if r['scope'] == 'in' and not r['_unknown']]
    routines = distinct(live)
    return {'routines': len(routines), 'open': sum(1 for e in routines if state(e) == 'open'),
            'by_stem': ranked(tally(routines, lambda e: [stem(e['name'])]), top),
            'by_binary': ranked(tally(routines, lambda e: sorted(e['binaries'])), top)}


def load(out):
    """(function rows with their grade, hardware tables) from `out`; exits with the reason when the files are old
    (schema below 2), not the recorded ones, or a status made from another checklist."""
    meta = read_checklist_meta(out)
    if meta is None:
        raise SystemExit('inventory: %s/%s is missing: run `inventory.py checklist`' % (out, CHECKLIST_META))
    if meta.get('schema', 0) < 2:
        raise SystemExit('inventory: the checklist has schema %s, which predates the `_touch` flag: rebuild it with '
                         '`inventory.py checklist`' % meta.get('schema'))
    paths = {t: os.path.join(out, t + '.jsonl') for t in TABLES if os.path.isfile(os.path.join(out, t + '.jsonl'))}
    for t, p in paths.items():
        if meta.get('sha256', {}).get(t + '.jsonl') != file_sha256(p):
            raise SystemExit('inventory: %s is not the file checklist.json recorded: rebuild the checklist' % p)
    summary = os.path.join(out, 'summary.json')
    if not os.path.isfile(summary) or inventory_io.read_json(summary).get('checklist_key') != meta['key']:
        raise SystemExit('inventory: the status was not made from this checklist (summary.json is missing or has '
                         'another key): run `inventory.py status`')
    rows = inventory_io.read_jsonl(paths['functions'])
    sp = os.path.join(out, 'status', 'functions.jsonl')
    status = {s['row']: s['grade'] for s in inventory_io.read_jsonl(sp)} if os.path.isfile(sp) else {}
    if status and max(status) >= len(rows):
        raise SystemExit('inventory: status/functions.jsonl names row %d and the table has %d: run `inventory.py '
                         'status`' % (max(status), len(rows)))
    for i, r in enumerate(rows):
        r['grade'] = status.get(i, 'undocumented')
    return rows, {t: inventory_io.read_jsonl(p) for t, p in paths.items() if t != 'functions'}


def text(report):
    def table(title, key, rows):
        lines = ['', title, '%4s  %-22s %7s %7s %7s %9s %9s  %s' % (
            'rank', key, 'open', 'done', 'total', 'hardware', 'ambiguous', 'most of the open routines are in  e.g.')]
        for i, r in enumerate(rows, 1):
            lines.append('%4d  %-22s %7d %7d %7d %9d %9d  %s  e.g. %s' % (
                i, r['label'] + ('*' if key == 'stem' else ''), r['open'], r['done'], r['total'], r['hardware'],
                r['ambiguous'], ', '.join('%s %d' % (b, n) for b, n in r['binaries']), ', '.join(r['names'])))
        return lines
    head = ['%d distinct routines in scope, %d open (not Done, not reached by hardware, not ambiguous).' % (
        report['routines'], report['open']),
        'hardware: a register window, token, ioctl or hardware table reaches it. ambiguous: every copy has a name in '
        'several units or an address another name shares. A family may credit neither.']
    return '\n'.join(head + table('by name stem (members: STEM*, _STEM*)', 'stem', report['by_stem'])
                     + table('by binary (binaries: */NAME)', 'binary', report['by_binary'])) + '\n'

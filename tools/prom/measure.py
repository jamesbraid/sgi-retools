"""promkit measure: how the code file promkit build makes compares with another code file of the same image.

Routine starts and sizes, prototypes, data regions and their writable flags, and names, all counted against the
other file's entries at the same address. A region counts as matched when both files have one at its address."""
import json

from .symbols.protos import NAME_KIND


def _key(e):
    return (e['address']['segment'], int(e['address']['address'], 16))


def _label(f):
    """True for a name that is a working label (taken from the source or a shipped symbol table): not a placeholder, not ours."""
    kind = f.get('name_kind') or ('placeholder' if f.get('name', 'fn_').startswith('fn_') else NAME_KIND.get(f.get('method'), 'working-label'))
    return kind == 'working-label'


def _flag(r):
    return r.get('writable', 'unknown')


def compare(built, other, built_held=(), other_held=()):
    """{counts} of the code file built against the code file other. A held-out prototype is withheld from its code file
    and counted with the prototypes, as the heldout lists of the two files say."""
    a = {_key(f): f for f in built['functions']}
    b = {_key(f): f for f in other['functions']}
    both = a.keys() & b.keys()
    named = lambda f: not f.get('name', 'fn_').startswith('fn_')       # noqa: E731
    out = {
        'routines': {'other': len(b), 'built': len(a), 'starts matched': len(both),
                     'sizes matched': sum(1 for k in both if a[k]['size'] == b[k]['size']),
                     'only in built': len(a.keys() - b.keys()), 'only in other': len(b.keys() - a.keys())},
        'prototypes': {'other': sum('prototype' in f for f in b.values()) + len(other_held),
                       'built': sum('prototype' in f for f in a.values()) + len(built_held),
                       'held out of other': len(other_held), 'held out of built': len(built_held)},
        'names': {'other': sum(named(f) for f in b.values()), 'built': sum(named(f) for f in a.values()),
                  'equal': sum(1 for k in both if named(a[k]) and a[k]['name'] == b[k].get('name')),
                  'working labels in other': sum(_label(f) for f in b.values()), 'working labels in built': sum(_label(f) for f in a.values()),
                  'working labels equal': sum(1 for k in both if _label(a[k]) and _label(b[k]) and a[k]['name'] == b[k]['name'])},
    }
    da, db = {_key(r): r for r in built.get('data', [])}, {_key(r): r for r in other.get('data', [])}
    flags = {}
    for k in da.keys() & db.keys():
        pair = (_flag(da[k]), _flag(db[k]))
        flags[pair] = flags.get(pair, 0) + 1
    out['data'] = {'other': len(db), 'built': len(da), 'matched': len(da.keys() & db.keys()),
                   'writable true / false / unknown in other': [sum(_flag(r) is v for r in db.values()) for v in (True, False, 'unknown')],
                   'writable true / false / unknown in built': [sum(_flag(r) is v for r in da.values()) for v in (True, False, 'unknown')],
                   'built false, other true': flags.get((False, True), 0), 'built true, other false': flags.get((True, False), 0)}
    return out


def table(rows):
    """Text lines for {image: compare() result}, one block per image."""
    lines = []
    for image, res in rows.items():
        lines.append(image)
        for group, counts in res.items():
            lines.append('  %-10s %s' % (group, ', '.join('%s %s' % (k, v) for k, v in counts.items())))
    return '\n'.join(lines)


def load(path):
    with open(path, encoding='utf-8') as f:
        return json.load(f)

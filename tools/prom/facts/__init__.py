"""promkit facts: locate the tables and strings of a PROM image and describe them, from the structure and constants the
bytes show. Each table entry names the method that found it; layouts come from tools/prom/layouts/."""
import functools

from .. import layouts
from . import arcs, menus, records, space as space_mod, strings
from .code import Code
from .space import Space


class Context:
    """One image's address space, with its code decoded and swept once for every finder that needs it."""

    def __init__(self, segments, to_phys=space_mod.phys, cpu='mips'):
        self.space, self.cpu = Space(segments, to_phys), cpu

    @functools.cached_property
    def codes(self):
        return [Code(p) for p in self.space.pieces if len(p.data) >= 64 and p.kind != 'zero']

    @functools.cached_property
    def sweeps(self):
        return arcs.sweep_all(self.codes, self.space)


def _entry(space, st, rec, index):
    out = {'index': index}
    for f in st.fields:
        v = rec.get(f.name)
        if v is None or f.name.startswith('_'):     # a leading underscore marks bytes the table does not decode
            continue
        if f.match in ('string', 'string_or_null') and not isinstance(v, str):
            v = space.cstring(v) if v else ''
        elif f.match == 'string_or_small':
            v = space.cstring(v) if v >= 0x10000 else v
        elif f.match in ('code', 'code_or_null', 'pointer') or (f.type == 'ptr' and not isinstance(v, str)):
            v = '0x%x' % v if v else None
        out[f.name] = v
    if st.anchor and isinstance(out.get(st.anchor), str) and out[st.anchor].startswith('.'):
        out['hidden'] = True
    return out


def _tables_from_records(ctx):
    found = []
    for unit in layouts.units():
        for st in unit.structs:
            if st.table is None or st.anchor is None or st.runtime or st.cpu != ctx.cpu:
                continue
            for run in records.find(ctx.space, st):
                lo, hi = run['start'], run['start'] + len(run['records']) * st.size
                found.append((len(run['records']), unit, st, run, lo, hi))
    kept = []
    for item in sorted(found, key=lambda t: -t[0]):
        _, _, _, run, lo, hi = item
        if not any(k[3]['piece'] is run['piece'] and lo < k[5] and k[4] < hi for k in kept):
            kept.append(item)
    tables, count = [], {}
    for n, unit, st, run, lo, hi in sorted(kept, key=lambda t: (t[2].table, t[3]['piece'].key + t[4])):
        count[st.table] = count.get(st.table, 0) + 1
        name = st.table if count[st.table] == 1 else '%s.%d' % (st.table, count[st.table])
        tables.append({
            'name': name, 'address': ctx.space.where(run['piece'], lo), 'grade': 'established',
            'method': 'record array of layout %s.%s, anchored on pointers to known names' % (unit.name, st.name),
            'layout': '%s.%s' % (unit.name, st.name), 'stride': st.size, 'count': len(run['records']),
            'terminated': run['terminated'],
            'entries': [_entry(ctx.space, st, r, i) for i, r in enumerate(run['records'])]})
    return tables


def _menu_tables(ctx):
    writes, _ = ctx.sweeps
    tables = []
    for unit in layouts.units():
        for st in unit.structs:
            if not st.runtime:
                continue
            hit = menus.find(ctx.space, writes, st)
            if hit:
                first = min(hit['writes'], key=lambda w: w.pc)
                tables.append({
                    'name': st.table, 'address': ctx.space.place(first.pc), 'grade': 'established',
                    'method': 'stores of known labels into a run-time record array of layout %s.%s' % (unit.name, st.name),
                    'layout': '%s.%s' % (unit.name, st.name), 'stride': st.size, 'count': len(hit['records']),
                    'run_time_address': '0x%x' % (hit['base'] & 0xffffffff if hit['base'] >> 32 == 0xffffffff else hit['base']),
                    'entries': [_entry(ctx.space, st, r, i) for i, r in enumerate(hit['records'])]})
    return tables


def find(segments):
    """(tables, strings) for the analysed segments of one image, in a stable order. The controller firmware's
    segments each get their own address space, since a package's pointers name only that package."""
    mips = [s for s in segments if 'cpu' not in s.extra]
    ctx = Context(mips)
    tables = _tables_from_records(ctx) + _menu_tables(ctx) + arcs.find(ctx)
    for s in segments:
        if s.extra.get('cpu') in ('coldfire', 'powerpc'):
            tables += _tables_from_records(Context([s], space_mod.flat, s.extra['cpu']))
    return sorted(tables, key=lambda t: (t['name'], t['address']['segment'], int(t['address']['address'], 16))), \
        strings.find(Space(segments))

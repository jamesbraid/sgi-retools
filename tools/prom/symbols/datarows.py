"""Data rows beyond the ones the routines' constants lead to: a row at the target of each pointer the image stores to its own
data, an element type for a byte array that holds words, pointers or text, a typed row for each table facts decodes, and
a string row for each NUL-terminated string in a gap. Everything comes from the image's bytes and the routines'
accesses; names stay placeholders."""
import struct
from collections import defaultdict

from .. import layouts
from . import data_span, pointers, prepare, regions, settle, units

CAP = 0x100             # bytes a row at a pointer target takes when nothing after it says where it ends
MIN_TEXT = 4            # characters of a string a gap is searched for
PRINTABLE = frozenset(range(32, 127)) | {9, 10, 13}


def _text(b):
    """True when the bytes are NUL-separated printable text: no other byte, at least MIN_TEXT characters in a run."""
    if not b or b[-1] != 0 and len(b) > 1 and b[-1] not in PRINTABLE:
        return False
    run = best = 0
    for x in b:
        if x in PRINTABLE:
            run += 1
            best = max(best, run)
        elif x == 0:
            run = 0
        else:
            return False
    return best >= MIN_TEXT


def infer(img, addr, size, widths, ptrs):
    """The type of the bytes at [addr, addr + size) of the unit: char for text; a pointer, short, int or doubleword array
    when the address and size are aligned and the code accesses it at that width or the words are pointers; else bytes."""
    wide = img.base >> 32 != 0
    step = 8 if wide else 4
    off = addr - img.base
    b = img.data[off:off + size] if 0 <= off and off + size <= img.size else b''
    bytes_ = 'unsigned char[%d]' % size
    if not b:
        return bytes_
    if _text(b):
        return 'char[%d]' % size
    if size == step and not addr % step and not (widths and max(widths) < 4):      # one aligned word
        return 'unsigned long long' if wide else 'unsigned int'
    if addr % 4 or size % 4:
        return 'unsigned short[%d]' % (size // 2) if widths == {2} and not addr % 2 and not size % 2 else bytes_
    words = [b[i:i + step] for i in range(0, size - step + 1, step)] if not size % step and not addr % step else []
    mine = {a for a in ptrs if addr <= a < addr + size}
    if words and mine and all(not any(w) or addr + i * step in mine for i, w in enumerate(words)):
        return 'void *[%d]' % len(words)
    if widths and max(widths) == 8 and words:
        return 'unsigned long long[%d]' % len(words)
    if widths and max(widths) >= 4 or mine:
        return 'unsigned int[%d]' % (size // 4)
    return 'unsigned short[%d]' % (size // 2) if widths == {2} else bytes_


def _table_type(table, wide):
    """The array type of a table's records, from the layout's field sizes, or None when the layout is unknown."""
    unit, _, name = (table.get('layout') or '').partition('.')
    try:
        st = next(u for u in layouts.units() if u.name == unit).struct(name)
    except StopIteration:
        return None
    n = table['count'] * st.size
    if all(f.type == 'ptr' for f in st.fields):
        return 'void *[%d]' % (n // st.ptr_size)
    if all(f.type in ('ptr', 'u32') for f in st.fields) and st.ptr_size == 4:
        return 'unsigned int[%d]' % (n // 4)
    return 'unsigned char[%d]' % n


def _strings(img, lo, hi, taken):
    """[(address, size)] of the NUL-terminated strings of at least MIN_TEXT characters in [lo, hi) that start at a word
    boundary or right after a NUL."""
    out, off = [], lo - img.base
    end = min(hi - img.base, img.size)
    i = max(off, 0)
    while i < end:
        j = i
        while j < end and img.data[j] in PRINTABLE:
            j += 1
        if j < end and img.data[j] == 0 and j - i >= MIN_TEXT and (i % 4 == 0 or i == 0 or img.data[i - 1] == 0):
            out.append((img.base + i, j - i + 1))
            i = j + 1
        else:
            i += 1
    return out


def complete(an, doc, stats, tables, alone=False):
    """(pointer rows, left) for the code document, whose data list it extends in place: rows at the targets of the pointers the
    image stores to its data, typed rows for the tables, strings in the gaps and element types. tables is the prom
    file's. The pointers are found again against the final rows."""
    fresh = []
    first, left = pointers.find(an, doc, alone, fresh)
    sure = defaultdict(set)
    for r in first:
        if r['sure']:
            sure[r['segment']].add(int(r['address'], 16))
    ready = [(unit, prepare(unit, None, alone)) for unit, _ in units(an, alone)]
    settle([img for _, img in ready if img])
    refs = {}
    for s in stats:
        refs.setdefault(s['segment'], regions.Refs()).pool(s['refs'])
    access, taken = defaultdict(lambda: defaultdict(set)), defaultdict(set)
    for s in stats:
        taken[s['segment']] |= s['refs'].taken
        for a, w in s['refs'].access.items():
            access[s['segment']][a] |= w
    rows = defaultdict(list)
    for r in doc['data']:
        rows[r['address']['segment']].append(r)
    for unit, img in ready:
        seg = unit.segment
        if img is None or seg not in refs:
            continue
        funcs = [(int(f['address']['address'], 16), int(f['size'], 16)) for f in doc['functions'] if f['address']['segment'] == seg and f.get('size')]
        code_end = max((a + z for a, z in funcs), default=img.base)
        lo, hi = data_span(an, img, seg, code_end)
        mine = rows[seg]
        wide = img.base >> 32 != 0

        def put(addr, size, typ, name, kind):
            row = {'address': {'segment': seg, 'address': '0x%x' % addr}, 'size': '0x%x' % size, 'type': typ, 'name': name, 'name_kind': kind}
            flag = refs[seg].writable(addr, size, typ.startswith('char['))
            mine.append(row if flag is None else dict(row, writable=flag))

        def span(r):
            a = int(r['address']['address'], 16)
            return a, a + int(r['size'], 16)
        for t in tables:
            if t['address']['segment'] != seg or 'run_time_address' in t or not t.get('stride') or not t.get('count'):
                continue
            a, typ = int(t['address']['address'], 16), _table_type(t, wide)
            n = t['stride'] * t['count']
            if typ is None or a < lo or a + n > min(hi, img.base + img.size):
                continue
            hit = [r for r in mine if span(r)[0] < a + n and a < span(r)[1]]
            if any(r['name_kind'] != 'placeholder' for r in hit):
                continue
            for r in hit:
                mine.remove(r)
            put(a, n, typ, t['name'].replace('.', '_'), 'working-label')
        covered = sorted(span(r) for r in mine)
        at = max(lo, img.base)
        for x, y in covered + [(min(hi, img.base + img.size), 0)]:      # strings in the gaps
            if x > at:
                for a, z in _strings(img, at, x, ()):
                    put(a, z, 'char[%d]' % z, 'str_%08x' % a, 'placeholder')
            at = max(at, y)
        starts = {a for s, a in fresh if s == seg} | {a for a in taken[seg] if lo <= a < min(hi, img.base + img.size)}
        edges = sorted({span(r)[0] for r in mine} | starts | {hi})
        covered = sorted(span(r) for r in mine)
        for a in sorted(starts):
            if any(x <= a < y for x, y in covered):
                continue
            end = next((e for e in edges if e > a), hi)
            have = img.base + img.size - a        # bytes the image holds there; none for zero-filled data past them
            size = min(end - a, CAP, have if have > 0 else max(access[seg].get(a) or {4}))
            put(a, size, 'unsigned char[%d]' % size, 'data_%08x' % a, 'placeholder')
            covered = sorted(span(r) for r in mine)
        for r in mine:         # byte arrays that hold something wider, and rows the table pass or the pointers just made
            a, z = span(r)
            z -= a
            if r['type'].startswith('unsigned char[') and not (r['name_kind'] == 'own'):
                w = {x for k, v in access[seg].items() if a <= k < a + z for x in v}
                typ = infer(img, a, z, w, sure[seg])
                if typ != r['type']:
                    r['type'] = typ
    doc['data'] = sorted((r for rs in rows.values() for r in rs), key=lambda r: (r['address']['segment'], int(r['address']['address'], 16)))
    rows, final = pointers.find(an, doc, alone)
    return rows, dict(final, **{k: v for k, v in left.items() if k == 'at no data row'})

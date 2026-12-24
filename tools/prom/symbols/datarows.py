"""Data rows beyond the ones the routines' constants lead to: a row at the target of each pointer the image stores to its own
data, an element type for a byte array that holds words, pointers or text, a typed row for each table facts decodes, and
a string row for each NUL-terminated string in a gap. Sure stored pointers and long zero runs no row covers get rows
too; the report counts what a size limit leaves out. Everything comes from the image's bytes and the routines'
accesses; names stay placeholders."""
import struct
from bisect import bisect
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


MIN_ZEROS = 16          # bytes of zeros in a gap before they are a row of their own


def _gaps(rows, lo, hi):
    """[(low, high)] of [lo, hi) that no row covers, given the (low, high) of each row."""
    out, at = [], lo
    for x, y in sorted(rows):
        if x > at:
            out.append((at, min(x, hi)))
        at = max(at, y)
    return out + ([(at, hi)] if at < hi else [])


def _zeros(img, lo, hi):
    """[(address, size)] of the runs of zero bytes of at least MIN_ZEROS in [lo, hi), from a word boundary to one."""
    out, i, end = [], max(lo - img.base, 0) + 3 & ~3, min(hi - img.base, img.size) & ~3
    while i < end:
        j = i
        while j < end and img.data[j:j + 4] == b'\0\0\0\0':
            j += 4
        if j - i >= MIN_ZEROS:
            out.append((img.base + i, j - i))
        i = max(j, i + 4)
    return out


def _runs(slots, width):
    """[(first, count)] of the maximal runs of consecutive pointer slots (addresses, sorted)."""
    out = []
    for a in slots:
        if out and out[-1][0] + out[-1][1] * width == a:
            out[-1][1] += 1
        else:
            out.append([a, 1])
    return [tuple(x) for x in out]


MAX_TABLE = 4 * CAP     # bytes a table the code loads as words may span before it is left to the pointers


def word_tables(img, rows, access, bases, limit, over=None):
    """[(address, size, width)] of the tables the code loads as words. A table runs from an address the code takes (or a
    pointer targets) to the next such address or row. It is a word table when it holds no text, every load the code
    makes in it resolves to a constant address and is the same width (4 or 8), aligned, and there are at least two. A
    neighbour that abuts a word table, is aligned, holds no text and has no load of its own is one too, with the same
    width: the code that walks one walks the others, and its bytes would swap wrongly in an image of the other byte
    order if left as bytes."""
    spans = lambda r: (int(r['address']['address'], 16), int(r['address']['address'], 16) + int(r['size'], 16))
    edges = sorted({a for a, _ in map(spans, (r for r in rows if r['name_kind'] != 'placeholder'))} | set(bases) | {limit})
    kinds = []
    for a in sorted(bases):
        e = next(x for x in edges if x > a)
        off = a - img.base
        loads = {k: w for k, w in access.items() if a <= k < e}
        widths = {x for w in loads.values() for x in w}
        body = img.data[off:off + e - a]
        if over is not None and loads and e - a > MAX_TABLE:
            over.append(e - a)
        ok = (not any(x < e and a < y and r['name_kind'] != 'placeholder' for r in rows for x, y in [spans(r)]) and 0 < e - a <= MAX_TABLE
              and not a % 4 and not (e - a) % 4 and len(body) == e - a and not _text(body))
        if not ok:
            kinds.append((a, e, None, 0))
        elif not loads:
            kinds.append((a, e, 'quiet', 0))
        elif len(widths) == 1 and min(widths) in (4, 8) and len(loads) >= 2 and not a % min(widths) and not (e - a) % min(widths) \
                and all(not k % min(widths) for k in loads):
            kinds.append((a, e, 'word', min(widths)))
        else:
            kinds.append((a, e, None, 0))
    out, run = [], []
    for k in kinds + [(0, 0, None, 0)]:
        if run and (k[2] is None or k[0] != run[-1][1]):
            widths = {w for _, _, kind, w in run if kind == 'word'}
            if len(widths) == 1:
                out += [(a, e - a, next(iter(widths))) for a, e, _, _ in run]
            run = []
        if k[2] is not None:
            run.append(k)
    return out


NARROW = ('unsigned int', 'unsigned short', 'unsigned char')   # element types a 64-bit pointer would straddle


def fit_pointers(img, addr, size, typ, ptrs):
    """[(address, size, type)] that replace a row of narrow elements holding 8-byte pointers (ptrs: addresses of the sure
    ones), or None when it holds none. A run of pointer slots, with the zero slots between them, becomes void *[n]; the
    stretches between runs keep the row's element type, so no element straddles a pointer."""
    elem = typ.partition('[')[0]
    if elem not in NARROW:
        return None
    first = -(-addr // 8) * 8
    slots = [a for a in range(first, addr + size - 7, 8)]
    if not any(a in ptrs for a in slots):
        return None
    zero = lambda a: not any(img.data[a - img.base:a - img.base + 8])
    kind = ['P' if a in ptrs else 'Z' if zero(a) else 'O' for a in slots]
    for i, k in enumerate(kind):        # a zero slot counts as a pointer only between two pointers
        if k == 'Z':
            j, m = i, i
            while j >= 0 and kind[j] == 'Z':
                j -= 1
            while m < len(kind) and kind[m] == 'Z':
                m += 1
            kind[i] = 'p' if j >= 0 and m < len(kind) and kind[j] in 'Pp' and kind[m] == 'P' else 'O'
    runs, at = [], addr
    for a, k in zip(slots, kind):
        k = 'P' if k in 'Pp' else 'O'
        if k == 'P' and (not runs or runs[-1][0] != 'P' or runs[-1][2] != a):
            if a > at:
                runs.append(('O', at, a))
            runs.append(('P', a, a + 8))
        elif k == 'P':
            runs[-1] = ('P', runs[-1][1], a + 8)
        at = a + 8 if k == 'P' else at
    if at < addr + size:
        runs.append(('O', at, addr + size))
    width = {'unsigned int': 4, 'unsigned short': 2, 'unsigned char': 1}[elem]
    out = []
    for k, a, e in runs:
        n = (e - a) // (8 if k == 'P' else width)
        out.append((a, e - a, ('void *' if n == 1 else 'void *[%d]' % n) if k == 'P' else elem if n == 1 else '%s[%d]' % (elem, n)))
    return out


def refit(doc, ready, refs, found):
    """True when it replaced a data row whose narrow elements straddle a sure 8-byte pointer of found (the pointer rows)
    with the rows fit_pointers gives. The first piece keeps the row's name; the others take placeholder names, or the
    name and the piece's offset."""
    sure = defaultdict(set)
    for r in found:
        if r['sure'] and r['width'] == 8:
            sure[r['segment']].add(int(r['address'], 16))
    imgs = {unit.segment: img for unit, img in ready if img is not None}
    starts = defaultdict(list)
    for r in doc['data']:
        starts[r['address']['segment']].append(int(r['address']['address'], 16))
    for seg in starts:
        starts[seg].sort()
    changed, out = False, []
    for r in doc['data']:
        seg, a, z = r['address']['segment'], int(r['address']['address'], 16), int(r['size'], 16)
        k = bisect(starts[seg], a)
        nxt = starts[seg][k] if k < len(starts[seg]) else 1 << 64
        last = (a + z - 1) & ~7         # a narrow row that ends inside a sure pointer grows to hold all of it
        if r['type'].startswith(NARROW) and r['name_kind'] != 'own' and last >= a and (a + z) % 8 and last in sure[seg] and nxt >= last + 8:
            z = last + 8 - a
            r = dict(r, size='0x%x' % z)
        pieces = fit_pointers(imgs[seg], a, z, r['type'], sure[seg]) if seg in imgs and r['name_kind'] != 'own' and sure[seg] else None
        if pieces is None:
            out.append(r)
            continue
        changed = True
        for b, n, typ in pieces:
            name = r['name'] if b == a else 'data_%08x' % b if r['name_kind'] == 'placeholder' else '%s_%x' % (r['name'], b - a)
            row = {'address': {'segment': seg, 'address': '0x%x' % b}, 'size': '0x%x' % n, 'type': typ, 'name': name, 'name_kind': r['name_kind']}
            flag = refs[seg].writable(b, n, False) if seg in refs else None
            out.append(row if flag is None else dict(row, writable=flag))
    doc['data'] = sorted(out, key=lambda r: (r['address']['segment'], int(r['address']['address'], 16)))
    return changed


def complete(an, doc, stats, tables, alone=False):
    """(pointer rows, left) for the code document, whose data list it extends in place: rows at the targets of the pointers the
    image stores to its data, typed rows for the tables, strings in the gaps and element types. tables is the prom
    file's. The pointers are found again against the final rows."""
    fresh = []
    switch = []
    first, left = pointers.find(an, doc, alone, fresh, switch)
    sure = defaultdict(set)
    for r in first:
        if r['sure']:
            sure[r['segment']].add(int(r['address'], 16))
    cut, over = [], []         # what a size limit leaves without a row, for the report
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
        limit = min(hi, img.base + img.size)
        bases = sorted({a for s_, a in fresh if s_ == seg and lo <= a < limit} | {a for a in taken[seg] if lo <= a < limit})
        for a, n, w in word_tables(img, mine, access[seg], bases, limit, over):
            for r in [r for r in mine if a <= span(r)[0] < a + n and span(r)[1] <= a + n]:
                mine.remove(r)
            typ = 'unsigned int' if w == 4 else 'unsigned long long'
            put(a, n, typ if n == w else '%s[%d]' % (typ, n // w), 'data_%08x' % a, 'placeholder')
        for seg_, a, n, w in switch:         # a switch table is an array of pointers, whatever the loads of it say
            if seg_ != seg:
                continue
            hit = [r for r in mine if span(r)[0] < a + n and a < span(r)[1]]
            if all(r['name_kind'] == 'placeholder' for r in hit):
                for r in hit:
                    mine.remove(r)
                put(a, n, 'void *' if n == w else 'void *[%d]' % (n // w), 'data_%08x' % a, 'placeholder')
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
            if size == CAP and min(end - a, have) > CAP:
                cut.append(min(end - a, have) - CAP)
            put(a, size, 'unsigned char[%d]' % size, 'data_%08x' % a, 'placeholder')
            covered = sorted(span(r) for r in mine)
        width = 8 if wide else 4
        rowed = [span(r) for r in mine]
        slots = sorted({int(r['address'], 16) for r in first if r['sure'] and r['segment'] == seg and lo <= int(r['address'], 16) < limit
                        and not any(x <= int(r['address'], 16) < y for x, y in rowed)})
        for a, n in _runs(slots, width):         # stored pointers no row covers: an array of them
            put(a, n * width, 'void *' if n == 1 else 'void *[%d]' % n, 'data_%08x' % a, 'placeholder')
        for x, y in _gaps([span(r) for r in mine], lo, limit):         # zeros no row covers: nothing is known of them but their value
            for a, z in _zeros(img, x, y):
                put(a, z, 'unsigned char[%d]' % z, 'data_%08x' % a, 'placeholder')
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
    while refit(doc, ready, refs, rows):
        rows, final = pointers.find(an, doc, alone)
    final = dict(final, **{k: v for k, v in left.items() if k == 'at no data row'})
    if cut:
        final.update({'rows cut at %d bytes' % CAP: len(cut), 'bytes past a cut row': sum(cut)})
    if over:
        final.update({'loaded tables over %d bytes left to the pointers' % MAX_TABLE: len(over), 'bytes in them': sum(over)})
    return rows, final

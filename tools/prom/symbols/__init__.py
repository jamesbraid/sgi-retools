"""promkit symbols: name the routines and tables of a PROM image from a source tree, and write them to the
image's code file. Names are the only thing taken from the source: no file name, path or text is kept."""
import json
import os
import re
import sys

from . import abi as evidence
from .. import elf
from . import binary, corrections, layout, linked, match, ram, regions, source

SCHEMA_GRADE = {'image-symtab': 'established', 'string-anchor': 'inferred', 'data-table': 'inferred',
                'call-graph': 'inferred', 'constant': 'inferred'}
MIN_RETURNS = 3                 # a segment with fewer `jr ra` words is data, not code
END = {'elf': 'program-header', 'copy': 'copy-bound', 'calls': 'last-call'}
SYM_TYPES = {1: 'data', 2: 'function'}
SOURCE_BOARD = {'ip24': 'ip22', 'ip35': 'ip27'}       # catalogue boards that are built from another board's source
PLATFORM = {'ip19': 'everest', 'ip21': 'everest', 'ip25': 'everest', 'io4': 'everest',
            'ip27': 'sn0', 'io6': 'sn0', 'ip35': 'sn0'}     # boards that link the platform's shared library code


def hexs(n):
    return '0x%x' % n


def units(an, alone=False):
    """[(binary.Unit, symtab)] for each code-looking part of each segment of an Analysis. A segment with
    regions is laid out at the regions' addresses; an ELF payload at its program headers', its code what the
    section headers mark executable, or without them what layout.text_end reads off the instructions. A map made alone
    takes the stretches of a flat segment that are compressed streams, ELF files or text as not code."""
    out = []
    for seg in an.segments:
        if 'cpu' in seg.extra:      # controller firmware is not MIPS code
            continue
        data = seg.data
        parsed = elf.parse(data) if data[:4] == b'\x7fELF' else None
        if parsed:
            loads, syms = parsed
            head, lead = elf.headers(data), elf.head_end(data)
            code = [p for p in head[1] if p[0] == elf.PT_LOAD and p[4]] if head else []
            for n, (va, body, flags) in enumerate(loads):
                entry = head[0] - va if head and head[0] - va in range(len(body)) else None
                skip = lead if len(code) == len(loads) and code[n][2] == 0 else 0      # the file's own headers lead this load
                memsz = code[n][5] if len(code) == len(loads) else 0
                out.append((elf_unit(seg.name, va, body, flags, memsz, skip, entry, elf.sections(data)), syms))
            continue
        code = [r for r in seg.regions if r['kind'] == 'code']
        if seg.regions and code:
            lo = min(r['address'] for r in seg.regions)
            hi = max(r['address'] + r['length'] for r in seg.regions)
            mem = bytearray(hi - lo)
            for r in seg.regions:
                mem[r['address'] - lo:r['address'] - lo + r['length']] = data[r['offset']:r['offset'] + r['length']]
            out.append((binary.Unit(seg.name, lo, bytes(mem), [(r['address'] - lo, r['address'] - lo + r['length'])
                                                               for r in code]), []))
            continue
        out.append((binary.Unit(seg.name, seg.load, data, not_code(data) if alone else None), []))
    return out


def elf_unit(segment, va, body, flags, memsz, skip, entry, sections):
    """The binary.Unit of one loadable segment of an ELF payload."""
    mine = [s for s in sections if va <= s[2] < va + max(memsz, len(body))]
    if mine:
        regions = [{'name': name, 'kind': kind, 'address': addr, 'offset': None if off is None else addr - va,
                    'length': size, 'grade': 'established'} for name, kind, addr, off, size in mine]
        spans = [(r['address'] - va, r['address'] - va + r['length']) for r in regions if r['kind'] == 'code']
        return binary.Unit(segment, va, body, spans or [(0, 0)], entry, max((hi for _, hi in spans), default=None), regions)
    bss = {'name': 'bss', 'kind': 'zero', 'address': va + len(body), 'offset': None, 'length': memsz - len(body)} if memsz > len(body) else None
    if not flags & 1:       # not PF_X
        return binary.Unit(segment, va, body, [(0, 0)], entry, bss=bss)
    img = prepare(binary.Unit(segment, va, body, None))
    limit = layout.text_end(img) if img else None
    code = [(skip, limit or len(body))] if skip or limit else None
    return binary.Unit(segment, va, body, code, entry, limit, None, bss)


def not_code(data):
    """The byte ranges of data left when payloads.extents is taken out, or None when there are none."""
    from ..payloads import extents
    found, at, code = extents.find(data), 0, []
    for off, length, _ in found:
        if off > at:
            code.append((at, off))
        at = off + length
    return code + [(at, len(data))] if found and at < len(data) else code or None


def prepare(unit, load=None, alone=False):
    """The unit as an Image with a base address: the given or segment one, else voted from the jal targets. alone
    marks a map made from the image alone, with no corrections file (see binary.Image)."""
    base = load if load is not None else unit.base
    words = len(unit.data) // 4
    returns = sum(1 for i in range(0, words * 4, 4) if unit.data[i:i + 4] == b'\x03\xe0\x00\x08')
    if returns < MIN_RETURNS:
        return None
    if base is None:
        import struct
        w = struct.unpack('>%dI' % words, unit.data[:words * 4])
        voted = binary.detect_base(w)
        if voted is None:
            return None
        base = 0xb0000000 | voted if voted >> 20 == 0xfc else 0x80000000 | voted
    return binary.Image(unit._replace(base=base), alone)


def settle(imgs):
    """Tell each Image where the others of its image sit, so a call into a sibling is not taken for code linked elsewhere,
    and find the blocks each runs at another address."""
    for img in imgs:
        img.siblings = [(o.base & 0x0fffffff, o.size) for o in imgs if o is not img]
        img.links = []
        img.links = linked.detect(img)


def data_span(an, img, segment, code_end):
    """(low, high) address range of a unit's data: from the end of its last routine to the end of its bytes and the zero-filled
    data after them, which stops where another segment of the image is loaded."""
    others = [s.load for s in an.segments if s.load and s.name != segment and s.load > img.base]
    return code_end, min(img.base + img.size + regions.BSS, min(others, default=1 << 64))


def linked_regions(an):
    """{segment name: [region]} for the blocks of an Analysis that its code copies to RAM and runs there, from the same
    detection as the code file's linked list. A region is where the block runs (address), where its bytes are in the
    segment (offset) and how it was found (link_exact, grade). Only a flat segment with a load address has them."""
    ready = [(unit, prepare(unit)) for unit, _ in units(an)]
    settle([img for _, img in ready if img])
    flat = {s.name: s for s in an.segments if s.load is not None and not s.regions and s.format == 'flat'}
    out = {}
    for unit, img in ready:
        seg = flat.get(unit.segment)
        if img is None or seg is None or unit.data is not seg.data:
            continue
        for n, b in enumerate(img.links, 1):
            out.setdefault(seg.name, []).append({'name': 'linked' if n == 1 else 'linked%d' % n, 'address': b.link, 'offset': b.rom,
                                                 'length': b.length, 'kind': 'code', 'link_exact': b.exact,
                                                 'grade': 'established' if b.exact else 'inferred'})
    return out


def kinds_by_segment(stats):
    """{segment name: [region]} from the per-unit statistics code_document returns, for layout.apply."""
    out = {}
    for s in stats:
        out.setdefault(s['segment'], []).extend(s.get('kinds', ()))
    return out


def board_keys(board, segment):
    """Source keys a unit may take board-specific names from: its board's and its platform's, and the same for a
    board-named segment (an IO4 image holds IP19, IP21 and IP25 payloads). None when neither names a board."""
    keys = set()
    for b in (board, segment):
        if b and re.fullmatch(r'(ip|io)\d+', b.lower()):
            b = SOURCE_BOARD.get(b.lower(), b.lower())
            keys |= {b, PLATFORM.get(b, b)}
    return frozenset(keys) or None


def analyse_unit(img, idx, symtab, segment='', fixes=()):
    """(functions, matcher, {offset: (name, size, kind)} of the image's own symbols, corrections the boundary checker
    made) for one image, with the corrections for its segment applied; on an image made alone the checker's own findings
    are applied until it has none."""
    funcs = binary.analyse(img, binary.find_functions(img, ([0] if img.base & 0xfffff == 0 else []) + [e for e in [img.unit.entry] if e is not None]))
    funcs = corrections.apply(img, funcs, fixes, segment)
    found = []
    if img.alone:
        funcs, found = corrections.converge(img, funcs, segment)
    own = {}
    for name, value, size, typ in symtab:
        off = img.offset(value & 0xffffffff) if value else None
        if off is not None and typ in SYM_TYPES:
            own[off] = (name, size, SYM_TYPES[typ])
    return funcs, match.Matcher(idx, img, funcs).run(), own, found


def enter_tails(funcs):
    """(funcs, count): a shared tail that some routine calls is a routine of its own, entered at its first word by a call as
    well as by the fall-through of the code before it, so it stops being a tail. A jump into it from another routine is
    what makes it a shared tail and does not change that."""
    called = {t for f in funcs for t in f.calls if t != f.start}
    out = [f._replace(tail=False) if f.tail and f.start in called else f for f in funcs]
    return out, sum(a.tail != b.tail for a, b in zip(funcs, out))


def promote_pointed_tails(doc, rows):
    """How many tails of the code file a sure pointer aims at, which become routines: a pointer to a tail's first word is
    how code enters it from outside."""
    aimed = {r['target_row'] for r in rows if r['sure'] and r['target_kind'] == 'routine'}
    n = 0
    for f in doc['functions']:
        if f['kind'] == 'tail' and f['address']['address'] in aimed:
            f['kind'] = 'function'
            n += 1
    return n


def code_document(an, file, idx, revision, load=None, board=None, fixes=(), facts=None, alone=False):
    """The sgi-prom code file for an Analysis, and a list of per-unit statistics. Board-specific source routines of
    any board but the image's own (or its segment's) are never candidates. fixes are the boundary corrections
    (corrections.load) the map takes before names are matched."""
    functions, objects, stats, vectors, memory = [], [], [], [], []
    views = {}
    ready = [(unit, symtab, prepare(unit, load, alone)) for unit, symtab in units(an, alone)]
    settle([img for _, _, img in ready if img])
    blocks = []
    for unit, symtab, img in ready:
        if img is None:
            continue
        keys = board_keys(board, unit.segment)
        if keys not in views:
            views[keys] = idx if keys is None else idx.view(keys)
        funcs, m, sym, found = analyse_unit(img, views[keys], symtab, unit.segment, fixes)
        funcs, promoted = enter_tails(funcs)
        if img.vector_slots and img.vector_slots[0][0] == 0:      # the table at the head is a run of vector slots, no routine
            funcs = [f for f in funcs if f.start]
            vectors += layout.vector_rows(img, unit.segment)
        starts = {f.start for f in funcs}
        seg = unit.segment
        renamed = corrections.names(img, fixes, seg)
        mine, data = [], []
        for b in img.links:
            blocks.append({'address': {'segment': seg, 'address': hexs(img.base + b.rom)}, 'length': hexs(b.length),
                           'link_address': hexs(b.link), 'link_exact': b.exact, 'end': END[b.how],
                           'calls': b.hits, 'unresolved_calls': b.targets, 'grade': 'established' if b.exact else 'inferred'})
        stat = {'segment': seg, 'functions': len(funcs), 'named': 0, 'methods': {}, 'base': hexs(img.base),
                'boards': sorted(keys) if keys else None, 'corrections': len(found), 'promoted_tails': promoted}
        for f in funcs:
            e = {'kind': 'tail' if f.tail else 'function', 'address': {'segment': seg, 'address': hexs(img.base + f.start)},
                 'size': hexs(f.size), 'grade': 'unknown'}
            if f.start in sym:
                name, _, _ = sym[f.start]
                e.update(name=name, method='image-symtab', confidence=100, grade='established')
            elif f.start in renamed:
                e.update(name=renamed[f.start], method='facts', confidence=100, grade='inferred')
            elif f.start in m.names:
                nm = m.names[f.start]
                e.update(name=nm.name, method=nm.method, confidence=round(nm.confidence * 100), grade=SCHEMA_GRADE[nm.method])
                if nm.aliases:
                    e['aliases'] = list(nm.aliases)
                dep = m.departures(f.start)
                if dep:
                    e['departures'] = dep
            if 'name' in e:
                stat['named'] += 1
                stat['methods'][e['method']] = stat['methods'].get(e['method'], 0) + 1
            for b in img.links:
                if b.rom <= f.start < b.rom + b.length:
                    e['link_address'] = hexs(b.link + f.start - b.rom)
            mine.append((img.base + f.start, e))
        for off, d in m.data.items():
            data.append((img.base + off, {'kind': 'data', 'address': {'segment': seg, 'address': hexs(img.base + off)},
                                             'size': hexs(d.size) if d.size else None, 'grade': 'inferred',
                                             'name': d.name, 'method': d.method, 'confidence': round(d.confidence * 100)}))
        for off, (name, size, kind) in sym.items():
            if off not in starts:
                data.append((img.base + off, {'kind': kind, 'address': {'segment': seg, 'address': hexs(img.base + off)},
                                                 'size': hexs(size) if size else None, 'grade': 'established', 'name': name,
                                                 'method': 'image-symtab', 'confidence': 100}))
        functions += [e for _, e in sorted(mine, key=lambda x: x[0])]
        objects += [e for _, e in sorted(data, key=lambda x: x[0])]
        refs = regions.gather(img, funcs, sites=True)
        memory += ram.ranges(img, funcs, refs, seg)
        home = next((x for x in an.segments if x.name == seg), None)
        at = 0 if home is not None and unit.data is home.data else home.data.find(unit.data) if home is not None and not home.regions else -1
        if unit.regions:
            stat['kinds'] = [dict(r, offset=None if r['offset'] is None else at + r['offset']) for r in unit.regions]
        elif at >= 0:
            stat['kinds'] = layout.unit_regions(img, [(f.start, f.size) for f in funcs], [o for o, _ in img.vector_slots], at)
            stat['kinds'] += [unit.bss] if unit.bss else []
        if facts is not None:
            found, used = evidence.analyse(img, [(f.start, f.size) for f in funcs], tails=[f.start for f in funcs if f.tail])
            span = data_span(an, img, seg, img.base + max(f.start + f.size for f in funcs))
            stat.update(abi=used, evidence={img.base + 4 * k: v for k, v in found.items()}, refs=refs,
                        regions=regions.find(img, funcs, *span, [(img.base + off, d.size, d.name) for off, d in m.data.items() if d.size], refs))
        stats.append(stat)
    doc = {'schema': 'sgi-prom', 'version': 1, 'kind': 'code', 'tool': {'name': 'promkit', 'revision': revision},
           'image': {'sha256': an.sha256, 'file': file},
           'functions': functions, 'calls': [], 'device_accesses': [], 'matches': [], 'modules': [], 'objects': objects}
    if blocks:
        doc['linked'] = blocks
    if vectors:
        doc['vectors'] = vectors
    if memory:
        doc['memory'] = [dict(r, low=hexs(r['low']), high=hexs(r['high']), evidence=[hexs(e) for e in r['evidence']]) for r in memory]
    return doc, stats


def command(args, data, catalog=None):
    """promkit symbols: write <image>.code.json and print what it named. Returns the exit status."""
    from .. import analyze
    from ..model import tool_revision
    from ..schema import validate
    an = analyze(data)
    name = os.path.basename(args.image)
    row = (catalog or {}).get(an.sha256)
    board = args.board or (row['board'] if row else None)
    if not board:
        print('promkit: board unknown (not in the PROM index, no --board): every board\'s source is a candidate', file=sys.stderr)
    fixes = []
    if args.corrections:
        with open(args.corrections, encoding='utf-8') as f:
            fixes = corrections.load(f.read(), an.sha256)
    doc, stats = code_document(an, name, source.build(args.source), tool_revision(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), int(args.load, 0) if args.load else None, board, fixes)
    validate(doc)
    out = args.out or os.path.join('.cache', 'prom', an.sha256[:16])
    os.makedirs(out, exist_ok=True)
    path = os.path.join(out, name + '.code.json')
    with open(path, 'w') as f:
        json.dump(doc, f, indent=2)
        f.write('\n')
    print(path)
    for s in stats:
        by = ', '.join('%s %d' % kv for kv in sorted(s['methods'].items()))
        print('%s at %s: %d functions, %d named (%s)' % (s['segment'], s['base'], s['functions'], s['named'], by or 'none'))
    return 0

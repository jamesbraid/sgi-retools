"""promkit symbols: name the routines and tables of a PROM image from a source tree, and write them to the
image's code file. Names are the only thing taken from the source: no file name, path or text is kept."""
import json
import os
import re
import sys
from bisect import bisect
from collections import Counter

from . import abi as evidence
from .. import elf
from .bounds import _simm
from . import binary, jumptables, corrections, layout, linked, match, ram, regions, source

SCHEMA_GRADE = {'image-symtab': 'established', 'string-anchor': 'inferred', 'data-table': 'inferred',
                'call-graph': 'inferred', 'constant': 'inferred'}
M64 = (1 << 64) - 1
MIN_RETURNS = 3                 # a segment with fewer `jr ra` words is data, not code
END = {'elf': 'program-header', 'copy': 'copy-bound', 'calls': 'last-call'}
SYM_TYPES = {1: 'data', 2: 'function'}
SOURCE_BOARD = {'ip24': 'ip22', 'ip35': 'ip27'}       # catalogue boards that are built from another board's source
PLATFORM = {'ip19': 'everest', 'ip21': 'everest', 'ip25': 'everest', 'io4': 'everest',
            'ip27': 'sn0', 'io6': 'sn0', 'ip35': 'sn0'}     # boards that link the platform's shared library code


def _sext32(v):
    return (v & 0x7fffffff) - (v & 0x80000000) & M64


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


def vector_roles(tables):
    """{segment: {address: role}} of the routines an established ARC firmware vector names in the unit that builds it;
    a routine two slots share has no role."""
    t = next((t for t in tables if t['name'] == 'arcs.firmware_vector' and t['grade'] == 'established'), None)
    slots = [(int(e['target'], 16), e['role']) for e in t['entries'] if e['target'] and 'role' in e] if t else []
    used = Counter(a for a, _ in slots)
    return {t['address']['segment']: {a: role if used[a] == 1 else None for a, role in slots}} if t else {}


def entry_offsets(img, roles):
    """{byte offset in img: role} of the vector_roles targets this unit holds, at its own addresses or a copied block's."""
    out = {}
    for a, role in roles.items():
        if img.base >> 32:
            off = img.locate(a)
        else:
            off = next((b.rom + a - b.link for b in img.links if b.link <= a < b.link + b.length), None)
            if off is None:
                off = (a & 0x1fffffff) - (img.base & 0x1fffffff)
        if off is not None and 0 <= off < img.size:
            out[off] = role
    return out


def _dispatches(words, s, e):
    """True when the routine in words [s, e) jumps to an address it has just loaded: a switch, whose table a split would cut."""
    return any(words[i] >> 26 == 0 and words[i] & 63 == 8 and (words[i] >> 21) & 31 != 31
               and any(words[k] >> 26 in (0x23, 0x27, 0x37) and (words[k] >> 16) & 31 == (words[i] >> 21) & 31 for k in range(max(s, i - 4), i))
               for i in range(s, e))


def jumped(img, funcs):
    """Byte offsets where a j or b from one routine lands inside another: a shared tail that needs an entry of its own.
    The fall-through of a conditional branch is none: its routine runs straight into it."""
    words, out = img.words, set()
    spans = sorted((f.start, f.start + f.size) for f in funcs)
    starts = [s for s, _ in spans]
    code = {s for s, e in spans if all(map(binary.is_insn, words[s // 4:e // 4]))}      # a j among data is no jump
    for s, e in spans:
        for i in range(s // 4, e // 4) if s in code else ():
            to = img.offset28((words[i] & 0x3ffffff) << 2, 4 * i) if words[i] >> 26 == 2 else None
            if words[i] >> 16 == 0x1000:         # b
                to = 4 * (i + 1 + _simm(words[i]))
            if to is None or to % 4 or s <= to < e or not to or _transfers(words[to // 4 - 1]) or _falls_by_branch(words, to):
                continue
            k = bisect(starts, to) - 1
            if k >= 0 and starts[k] < to < spans[k][1] and starts[k] in code and not _dispatches(words, starts[k] // 4, spans[k][1] // 4):
                out.add(to)
    return out


def built_entries(img, funcs):
    """Byte offsets inside a routine that other code builds as a constant and passes to a call or stores, where nothing
    falls into them: a continuation or handler entered only through that value."""
    words, out = img.words, set()
    spans = sorted((f.start, f.start + f.size) for f in funcs)
    starts = [s for s, _ in spans]

    def ends(w):
        return w >> 26 == 2 or w >> 16 == 0x1000 or w >> 26 == 0 and w & 63 == 8

    def conditional(w):
        return w >> 26 in (4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17) and w >> 16 != 0x1000 or w >> 26 == 1 and (w >> 16) & 31 < 4

    def entry(value):
        if not (value >> 62 >= 2 or value >> 32 in (0, 0xffffffff) and value & 0x80000000):
            return
        to = img.locate(value)
        if to is None or to % 4 or to < (img.vectors or 0):      # a slot of the vector table is no routine
            return
        k = bisect(starts, to) - 1
        # a routine holding words that are no instruction is data read as code
        if k < 0 or not starts[k] < to < spans[k][1] or not all(map(binary.is_insn, words[starts[k] // 4:spans[k][1] // 4])):
            return
        last = to // 4 - 1
        if _transfers(words[last]):      # a delay slot is no entry
            return
        while last > 1 and not words[last]:
            last -= 1
        if not (ends(words[last]) or ends(words[last - 1])) or _dispatches(words, starts[k] // 4, spans[k][1] // 4):
            return
        # a conditional branch across it makes it a label of the routine
        if not any(conditional(words[i]) and to <= 4 * (i + 1 + _simm(words[i])) < spans[k][1] for i in range(starts[k] // 4, to // 4)):
            out.add(to)

    for s, e in spans:
        regs, after = {}, None      # after: what a transfer does once its delay slot has run
        for i in range(s // 4, min(e // 4, len(words))):
            w = words[i]
            op, rs, rt, rd, f = w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31, w & 63
            value, dest = None, None
            if op == 0xf:
                dest, value = rt, _sext32(w << 16)
            elif op in (9, 0x19) and rs in regs:
                dest, value = rt, (regs[rs] + _simm(w)) & M64
                value = _sext32(value) if op == 9 else value
            elif op == 0xd and rs in regs:
                dest, value = rt, regs[rs] | w & 0xffff
            elif op == 0 and f in (0x38, 0x3c) and rt in regs:
                dest, value = rd, regs[rt] << ((w >> 6) & 31) + (32 if f == 0x3c else 0) & M64
            elif op == 0 and f in (0x21, 0x25, 0x2d) and not (rs and rt) and (rs or rt) in regs:
                dest, value = rd, regs[rs or rt]
            elif op in (0x2b, 0x3f) and rs != 29 and rt in regs:
                entry(regs[rt])
            if dest:
                regs[dest] = value
            else:
                for r in range(1, 32):
                    if evidence.effect(w)[1] >> r & 1:
                        regs.pop(r, None)
            if after:
                if after == 'call':
                    for r in range(4, 8):         # t0-t3 are temporaries under o32
                        if r in regs:
                            entry(regs[r])
                regs, after = {}, None
            elif _transfers(w):
                after = 'call' if op == 3 or op == 0 and f == 9 else 'jump'
    return out


def split_at(img, funcs, entries, tail=False):
    """funcs with a routine starting at each offset of entries that holds code; tail marks the new ones."""
    out = {f.start: f for f in funcs}
    for at in sorted(entries):
        if at in out or at % 4:
            continue
        home = max((s for s, f in out.items() if s < at < s + f.size), default=None)
        if home is None:
            after = min((s for s in out if s > at), default=img.size)
            end = 4 * binary._end_of(img, at // 4, after // 4, {s // 4 for s in out})
        else:
            end = home + out[home].size
            out[home] = binary._scan(img, home // 4, at // 4)._replace(tail=out[home].tail)
        if end > at:
            out[at] = binary._scan(img, at // 4, end // 4)._replace(tail=tail)
    return [out[s] for s in sorted(out)]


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


def fold_cases(img, funcs):
    """funcs with the blocks a routine runs in its own frame back in it: those right after it that have no frame of
    their own, that nothing calls, and that branch back into it or fall into one that does, whether a switch targets
    them, its own branch does or a dispatch nothing here resolves."""
    fresh = binary.Image(img.unit, img.alone)
    fresh.siblings, fresh.links = img.siblings, img.links
    out = {f.start: f for f in funcs}
    spans = [(f.start // 4, (f.start + f.size) // 4, f.tail) for f in funcs if f.size]
    fresh.flow.learn([(a, b) for a, b, _ in spans], {a for a, _, _ in spans}, jumptables.blocks(spans))
    words = img.words
    kept = {t for f in funcs for t in f.calls} | {t for _, t in img.vector_slots} | img.vector_starts
    for home in sorted(out):
        if home not in out or not out[home].size:
            continue
        end = home + out[home].size
        run, at, last, kept_to, switched = [], end, None, 0, set()
        while at in out and at not in kept and out[at].size and not any(binary.is_prologue(words[i]) for i in range(at // 4, (at + out[at].size) // 4)):
            run.append(at)
            at += out[at].size
        # a case that reads what its jr's delay slot set cannot be entered alone, and nor can its siblings
        for _, t in fresh.flow.switches:
            jr = (t['jump'] - img.base) // 4
            if not home <= 4 * jr < end:
                continue
            targets, cases = {fresh.locate(v) for v in t['targets']}, []
            switched |= targets
            for s in run:
                if s not in targets:
                    break
                cases.append(s)
            if any(_reads(words, s // 4, (s + out[s].size) // 4, evidence.effect(words[jr + 1])[1]) for s in cases):
                kept_to = cases[-1] + out[cases[-1]].size
        joins, into = False, set()      # what the blocks already joined branch to
        for s in reversed(run):
            body = range(s // 4, (s + out[s].size) // 4)
            exit_ = words[body[-2]] if len(body) > 1 else 0
            falls = not (exit_ >> 16 == 0x1000 or exit_ >> 26 == 2 or exit_ >> 26 == 0 and exit_ & 63 == 8)
            # back into the middle of the routine or an earlier block of the run: a branch to its start is a call. A
            # switch target a later block branches into, its shared exit, is the routine's too
            to = {4 * (i + 1 + _simm(words[i])) for i in body if words[i] >> 26 in (1, 4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17)}
            joins = any(home < t < s for t in to) or falls and joins or s in switched and s in into
            if joins:
                into |= to
            if joins and last is None:
                last = s + out[s].size
            elif not joins and s >= kept_to:
                last = None
        last = max(last or 0, kept_to) or None
        if last is None:
            continue
        for s in run:
            if s < last:
                del out[s]
        out[home] = binary._scan(img, home // 4, last // 4)._replace(tail=out[home].tail)
    return [out[s] for s in sorted(out)]


def _reads(words, lo, hi, want):
    """True when the straight-line code at word lo reads a register of want before writing it."""
    for i in range(lo, hi):
        uses, defs = evidence.effect(words[i])
        if uses & want:
            return True
        want &= ~defs
        if not want or i > lo and _transfers(words[i - 1]):
            break
    return False


def join_fall_through(img, funcs):
    """funcs with the row after a conditional branch and its delay slot made one with the branch's own: the branch not
    taken runs on, so no routine starts there unless code calls it or a vector slot enters it."""
    entered = {t for f in funcs for t in f.calls} | {t for _, t in img.vector_slots} | img.vector_starts
    out = {f.start: f for f in funcs}
    rows = sorted((f for f in funcs if f.size), key=lambda f: f.start)
    home = rows[0] if rows else None
    for f in rows[1:]:
        if home.start + home.size == f.start and f.start not in entered and _falls_by_branch(img.words, home.start + home.size):
            del out[f.start]
            home = out[home.start] = binary._scan(img, home.start // 4, (f.start + f.size) // 4)._replace(tail=home.tail)
        else:
            home = f
    return [out[s] for s in sorted(out)]


def _falls_by_branch(words, end):
    """True when the words before byte offset end are a conditional branch and its delay slot."""
    w = words[end // 4 - 2] if end >= 8 else 0
    op, rs, rt = w >> 26, (w >> 21) & 31, (w >> 16) & 31
    return op in (5, 6, 7, 0x14, 0x15, 0x16, 0x17) or op == 4 and rs != rt or op == 1 and rt in (0, 1, 2, 3) and not (rt == 1 and not rs)


def enter_tails(funcs, vectors=()):
    """(funcs, count): a shared tail that some routine calls or a vector slot targets is a routine of its own, entered at its
    first word from outside as well as by the fall-through of the code before it, so it stops being a tail. A jump into it
    from another routine is what makes it a shared tail and does not change that."""
    called = {t for f in funcs for t in f.calls if t != f.start} | {t for _, t in vectors}
    out = [f._replace(tail=False) if f.tail and f.start in called else f for f in funcs]
    return out, sum(a.tail != b.tail for a, b in zip(funcs, out))


def _transfers(w):
    """True when the instruction w has a delay slot."""
    op, rs = w >> 26, (w >> 21) & 31
    return op in (1, 2, 3, 4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17) or op == 0 and w & 63 in (8, 9) or op == 0x11 and rs == 8


def enter_pointed(an, img, funcs, segment, alone=False):
    """funcs with an entry at each instruction inside a routine that a sure pointer aims at and code calls or jumps
    through, since a table can hold look-alike words. A delay slot stays in the routine that owns it, so the two overlap,
    and a routine's last one needs no call; anywhere else the routine ends there and falls through."""
    from . import pointers      # it imports this package
    doc = {'functions': [{'address': {'segment': segment, 'address': hexs(img.base + f.start)}, 'size': hexs(f.size),
                          'kind': 'tail' if f.tail else 'function'} for f in funcs if f.size], 'data': []}
    fresh = binary.Image(img.unit, img.alone)      # find marks switch tables on the Image it reads
    fresh.siblings, fresh.links = img.siblings, img.links
    entered, dispatched = set(), set()
    rows, _ = pointers.find(an, doc, alone, only=fresh, entered=entered, dispatched=dispatched, unreached=False)
    out, words = {f.start: f for f in funcs}, img.words
    tabled = {img.locate(v) for v in dispatched}
    entered = {img.locate(v) for v in entered}
    called = entered | tabled
    guessed = tabled - entered - {t for f in funcs for t in f.calls}
    for at in sorted({img.locate(int(r['target'], 16)) for r in rows if r['sure'] and r['target_kind'] == 'label'} - {None}):
        home = max((s for s, f in out.items() if s < at < s + f.size), default=None)
        if home is None:
            continue
        end = home + out[home].size
        slot = _transfers(words[at // 4 - 1])
        last = slot and at + 4 == end
        # A run of pointers alone does not make a target of the routine's own switch an entry.
        if not last and at in guessed and any(fresh.flow.op(i)[0] == 'jr' and at // 4 in fresh.flow.table(i, home // 4)
                                              for i in range(home // 4, end // 4)):
            continue
        # a computed jump's own labels are not entries, but a dispatch table's slot is no label of it
        if not last and (at not in called or at not in tabled and any(w >> 26 == 0 and w & 63 == 8 and (w >> 21) & 31 != 31 for w in words[home // 4:end // 4])):
            continue
        if not slot:
            out[home] = binary._scan(img, home // 4, at // 4)._replace(tail=out[home].tail)
        elif last:
            after = min((s for s in out if s > at), default=img.size)
            end = 4 * binary._end_of(img, at // 4, after // 4, {s // 4 for s in out})
        out[at] = binary._scan(img, at // 4, end // 4)
    return [out[s] for s in sorted(out)]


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


def code_document(an, file, idx, revision, load=None, board=None, fixes=(), facts=None, alone=False, roles={}):
    """The sgi-prom code file for an Analysis, and a list of per-unit statistics. Board-specific source routines of
    any board but the image's own (or its segment's) are never candidates. fixes are the boundary corrections
    (corrections.load) the map takes before names are matched. roles are vector_roles of the prom file's tables."""
    functions, objects, stats, vectors, memory = [], [], [], [], []
    held = {}       # address: the role of each vector target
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
        funcs, promoted = enter_tails(join_fall_through(img, fold_cases(img, funcs)))
        funcs = enter_pointed(an, img, funcs, unit.segment, alone)
        entries = entry_offsets(img, roles.get(unit.segment, {}))
        funcs = split_at(img, funcs, entries)       # after matching, so no other routine's name moves
        funcs = split_at(img, funcs, built_entries(img, funcs))
        funcs = split_at(img, funcs, jumped(img, funcs), tail=True)
        funcs, late = enter_tails(funcs, img.vector_slots)       # the splits above make new tails
        promoted += late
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
            role = entries.get(f.start)
            if role:
                held[hexs(img.base + f.start)] = role
            stated = facts is not None and (seg, img.base + f.start) in facts[0]       # its facts row names it
            if role and f.start not in sym and f.start not in renamed and not stated and e.get('name') != role:
                # the slot says what the routine is, so a matched name that is another role's was wrong
                old = [n for n in [e.pop('name', None), *e.pop('aliases', ())] if n and n not in held.values()]
                e.pop('departures', None)
                e.update(name=role, method='data-table', confidence=95, grade='inferred', **({'aliases': old} if old else {}))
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
    for e in functions:         # a routine the vector does not point at keeps no role it was only also known by
        aliases = [n for n in e.get('aliases', ()) if n not in held.values() or held.get(e['address']['address']) == n]
        if aliases != e.get('aliases', []):
            e.pop('aliases')
            if aliases:
                e['aliases'] = aliases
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

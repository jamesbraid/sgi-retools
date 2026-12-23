"""Pointers an image stores in its own data: words that hold the address of a routine or of a data row, which a link
step that moves code has to rewrite. A word is a candidate when it is not an instruction, is spelled as an address
of the image's kind (kseg0 or kseg1 in a 32-bit unit; the unit's own, xkphys or sign-extended spelling in a 64-bit
one) and lands on a routine start or inside a data row. It is sure only with evidence beyond the value: it sits in a
table (three or more candidates a constant stride apart, aiming at the same kind of thing), or code loads it from its
address, or through a pointer that steps along its table, and calls, jumps or loads and stores through the result, or code loads
it from its address and its value is exactly a routine start. Everything else is listed as doubtful, with what is
missing. A word inside a routine's range that no instruction reaches (a literal pool) is a candidate only when code
loads it."""
from bisect import bisect
from collections import defaultdict

from . import data_span, jumptables, prepare, settle, units
from .abi import effect
from .binary import M64, MASK32, _ALU, _SHIFTS, _sx32
from .bounds import _simm
from .regions import _decode

MAX_STRIDE = 64         # bytes between the entries of a table of structures
MIN_TABLE = 3
XKPHYS = (0x98000000, 0xa8000000)      # the high word of the cached and uncached xkphys spellings
LOADS = {0x23: 4, 0x27: 4, 0x37: 8}     # lw lwu ld: the loads that can fetch a stored pointer
MEMORY = set(range(0x20, 0x40))         # loads and stores: a pointer in rs is the base of the access
KEPT = frozenset(range(16, 24)) | {30}      # the registers a call leaves alone


def _hex(a):
    return '0x%x' % a


def _spelled(img, v, wide):
    """True when v is spelled the way this unit's addresses are."""
    if wide:
        return v >> 32 in (img.base >> 32, *XKPHYS) or v >> 32 == 0xffffffff and v >> 29 & 7 in (4, 5)
    return v >> 29 in (4, 5)


def _after_jump(words, i):
    """True when word i follows an unconditional branch or jump and its delay slot, so no instruction falls into it."""
    w = words[i - 2] if i >= 2 else 0xffffffff
    return w >> 26 == 2 or w >> 26 == 4 and (w >> 21) & 31 == (w >> 16) & 31 or w >> 26 == 0 and w & 63 == 8


def _uses(img, low, high, executed, loads, wide):
    """{word address: [(kind, instruction address)]}: where the routine f loads the word at a constant address
    (lw, lwu or ld at the width the unit holds a pointer in) and uses the result as a call or jump target
    ('call', 'jump') or as the base of a load or store ('base'); loads maps a word address to the instruction
    addresses that load it. A saved register the routine sets to one constant and otherwise only steps by a constant
    (addiu r, r, n) walks a table: a load through it, at an offset, reaches the word at the constant plus the offset plus
    any number of steps, and the key ('walk', first word address, step) says so, for the loads and the uses of the result."""
    words, mask = img.words, M64 if wide else MASK32
    reg, ptr = ({28: img.gp & mask} if img.gp is not None else {}), {}
    out = defaultdict(list)
    const, step, other, through = defaultdict(set), defaultdict(set), set(), []      # what each register is set to in the routine
    stops, edges, branch, saved = set(), defaultdict(int), {}, {}
    dispatch = False
    for i in range(low, high):
        w = words[i]
        op = w >> 26
        if i in executed and (op in (4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17) or op == 1 and (w >> 16) & 31 in (0, 1, 2, 3)):
            stops.add(i + 1 + _simm(w))
            edges[i + 1 + _simm(w)] += 1
            branch[i] = i + 1 + _simm(w)
        dispatch = dispatch or i in executed and op == 0 and w & 63 == 8 and (w >> 21) & 31 != 31
    clear, prev = -1, -2
    for i in sorted(x for x in executed if low <= x < high):
        if i != prev + 1 or i in stops:
            for r in [r for r in reg if r != 28]:
                del reg[r]
            ptr.clear()
            if i in saved and edges[i] == 1 and not dispatch and _after_jump(words, i):
                reg.update(saved[i][0])     # the branch is the only way in: its delay slot's results are known here
                ptr.update(saved[i][1])
        prev = i
        if i == clear:
            for r in [r for r in list(reg) + list(ptr) if r not in (16, 17, 18, 19, 20, 21, 22, 23, 26, 27, 28, 29, 30, 31)]:
                reg.pop(r, None)
                ptr.pop(r, None)
        w = words[i]
        op, rs, rt, rd = w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31
        at = _hex(img.base + 4 * i)
        _, dest, kind = _decode(w)
        if op == 0 and w & 63 in (8, 9) and rs in ptr and rs != 31:
            out[ptr[rs]].append(('call' if w & 63 == 9 else 'jump', at))
        elif op in MEMORY and rs in ptr:
            out[ptr[rs]].append(('base', at))
        new, newptr = None, None
        if op == 0xf:
            new = _sx32((w & 0xffff) << 16) & mask
        elif op in (9, 0x19, 8, 0x18) and rs in reg:
            new = (reg[rs] + _simm(w)) & mask
        elif op == 0xd and rs in reg:
            new = reg[rs] | (w & 0xffff)
        elif op == 0 and wide and w & 63 in _SHIFTS and rt in reg:
            new, dest = _SHIFTS[w & 63](reg[rt], (w >> 6) & 31) & mask, rd
        elif op == 0 and wide and w & 63 in _ALU and rs in reg and rt in reg:
            new, dest = _ALU[w & 63](reg[rs], reg[rt]) & mask, rd
        elif op == 0 and w & 63 in (0x21, 0x25, 0x2d) and rt == 0 and (rs in reg or rs in ptr):
            new, newptr, dest = reg.get(rs), ptr.get(rs), rd
        elif op in LOADS and rs in reg:
            off = img.offset((reg[rs] + _simm(w)) & mask)
            if LOADS[op] == (8 if wide else 4) and off is not None:
                newptr = img.base + off
                loads[newptr].append(at)
        elif op in LOADS and LOADS[op] == (8 if wide else 4) and rs in KEPT:
            newptr = ('through', rs, _simm(w))
            through.append((rs, _simm(w), at))
        defs = effect(w)[1]
        for r in KEPT:
            if defs >> r & 1:
                if op in LOADS and rs == 29:
                    continue            # the restore of a saved register before the routine returns
                if op in (9, 0x19) and rs == rt == r and r not in reg and _simm(w) > 0:
                    step[r].add(_simm(w))
                elif new is not None and r == dest:
                    if rs == r and r in reg:        # lui then addiu on one register: the pair is the constant, not the half
                        const[r].discard(reg[r])
                    const[r].add(new)
                else:
                    other.add(r)
        if dest:
            reg.pop(dest, None)
            ptr.pop(dest, None)
            if new is not None:
                reg[dest] = new
            if newptr is not None:
                ptr[dest] = newptr
        if kind == 'call':
            clear = i + 2
        if i - 1 in branch and branch[i - 1] > i:
            saved[branch[i - 1]] = (dict(reg), dict(ptr))
    walks = {r: (next(iter(const[r])), next(iter(step[r]))) for r in KEPT if r not in other and len(const[r]) == 1 and len(step[r]) == 1}
    for key in [k for k in out if isinstance(k, tuple)]:
        evs = out.pop(key)
        if key[1] in walks:
            out[('walk', img.base + (img.offset((walks[key[1]][0] + key[2]) & mask) or 0), walks[key[1]][1])] += evs
    for r, off, at in through:
        if r in walks and img.offset((walks[r][0] + off) & mask) is not None:
            loads[('walk', img.base + img.offset((walks[r][0] + off) & mask), walks[r][1])].append(at)
    return out


def _value(img, i, wide):
    return img.words[i] << 32 | img.words[i + 1] if wide else img.words[i]


def _target(img, v, wide, starts, rdata, span=None):
    """(kind, row address, target address, fresh) of the routine start or data row the stored value v aims at, else None.
    With span (low, high), the unit's data and zero-filled data, a value that aims there outside every row is a data
    target with no row yet: fresh is true and the row address is the target."""
    if v <= 0x10000 or not _spelled(img, v, wide):
        return None
    off = img.locate(v)
    if off is None:
        at = v if v >> 32 == img.base >> 32 else None
        return ('data', at, at, True) if span and at is not None and span[0] <= at < span[1] else None
    if off in starts:
        return 'routine', img.base + off, img.base + off, False
    k = next((a for a, n in rdata if a <= img.base + off < a + n), None)
    if k is not None:
        return 'data', k, img.base + off, False
    return ('data', img.base + off, img.base + off, True) if span and span[0] <= img.base + off < span[1] else None


def _tables(order, cands, width):
    """{word offset: (position, length, stride, first offset)} for the runs of MIN_TABLE or more candidates of one kind a
    constant stride (at most MAX_STRIDE) apart, with no other candidate of that kind between two entries. Candidates of
    another kind may sit between them, as in a table of records that hold a routine and a data pointer each."""
    out, nxt, last = {}, {}, {}
    for off in reversed(order):
        nxt[off] = last.get(cands[off][1])
        last[cands[off][1]] = off
    for d in range(width, MAX_STRIDE + 1, width):      # the smallest stride claims an entry first
        for off in order:
            if off in out:
                continue
            chain = [off]
            while nxt[chain[-1]] == chain[-1] + d and chain[-1] + d not in out:
                chain.append(chain[-1] + d)
            if len(chain) >= MIN_TABLE:
                out.update((a, (n + 1, len(chain), d, off)) for n, a in enumerate(chain))
    return out


def _records(order, cands, table):
    """{word offset: (position, length, first offset)} for the runs of MIN_TABLE or more routine pointers outside any
    table, each at most MAX_STRIDE from the one before: records of mixed width that hold a routine pointer each."""
    out, chain = {}, []
    for off in [o for o in order if cands[o][1] == 'routine' and o not in table] + [None]:
        if chain and (off is None or off - chain[-1] > MAX_STRIDE):
            if len(chain) >= MIN_TABLE:
                out.update((a, (n + 1, len(chain), chain[0])) for n, a in enumerate(chain))
            chain = []
        chain.append(off)
    return out


def find(an, doc, alone=False, fresh=None, tables=None, inside=None):
    """(rows, left) for an analysed image and its code document: the sorted pointer rows, and counts of the words left
    out because they aim inside a routine rather than at its start ({'inside a routine': n}). With a list as fresh, a word
    that aims at the unit's data outside every data row is a candidate too; the ones that are sure add (segment, address)
    of their target to it, and the others are left out ({'at no data row': n}). The switch tables the routines index
    and jump through (jumptables.py) give a sure row for each entry, aimed at a routine start or, as a label, inside the
    routine; with a list as tables, each one's (segment, address, size, width) is added to it."""
    rows, left = [], defaultdict(int)
    ready = [(unit, prepare(unit, None, alone)) for unit, _ in units(an, alone)]
    settle([img for _, img in ready if img])
    for unit, img in ready:
        if img is None:
            continue
        seg, wide = unit.segment, img.base >> 32 != 0
        width, step = (8, 2) if wide else (4, 1)
        funcs = sorted((int(f['address']['address'], 16) - img.base, int(f['size'], 16)) for f in doc['functions']
                       if f['address']['segment'] == seg and f.get('size'))
        starts = {s for s, _ in funcs}
        block = jumptables.blocks([(int(f['address']['address'], 16) // 4 - img.base // 4, (int(f['address']['address'], 16) + int(f['size'], 16)) // 4 - img.base // 4,
                                    f.get('kind') == 'tail') for f in doc['functions'] if f['address']['segment'] == seg and f.get('size')])
        rdata = sorted((int(r['address']['address'], 16), int(r['size'], 16)) for r in doc.get('data', []) if r['address']['segment'] == seg)
        span = data_span(an, img, seg, img.base + max((s + z for s, z in funcs), default=0)) if fresh is not None else None
        entry = {s // 4 for s in starts}
        executed = img.flow.learn([(s // 4, (s + z) // 4) for s, z in funcs], entry, block)
        found = {}
        for lo, t in img.flow.switches:
            found.setdefault(lo * 4, []).append(t)
        spans = []
        for s, z in funcs:
            seen = [i for i in range(s // 4, (s + z) // 4) if i in executed]
            if seen:
                spans.append((min(seen), max(seen)))
        pool = bytearray(len(img.words))        # words between a routine's first and last instruction that none runs
        for lo, hi in spans:
            pool[lo:hi + 1] = b'\1' * (hi + 1 - lo)
        loads, used = defaultdict(list), defaultdict(list)
        switch, entry = [], {}
        for s, z in funcs:
            for a, evs in _uses(img, s // 4, (s + z) // 4, executed, loads, wide).items():
                used[a] += evs
            for t in found.get(s, ()):
                switch.append((s, t))
                for k, (v, to) in enumerate(zip(t['entries'], t['targets'])):
                    entry.setdefault(t['address'] - img.base + k * width, (k, t, s, v, to))
                if tables is not None:
                    tables.append((seg, t['address'], t['count'] * width, width))
        cands = {}
        for i in range(0, len(img.words) - step + 1, step):
            if 4 * i in entry:
                continue
            if i in executed or any(j in executed for j in range(i, i + step)):
                continue
            hit = _target(img, _value(img, i, wide), wide, starts, rdata, span)
            if hit is None:
                v = _value(img, i, wide)
                off = img.locate(v) if v > 0x10000 and _spelled(img, v, wide) else None
                home = next((s for s, z in funcs if s < (off or 0) < s + z), None) if off is not None else None
                left['inside a routine'] += home is not None
                if home is not None and inside is not None:
                    inside.append((seg, img.base + 4 * i, img.base + off, img.base + home))
            elif not pool[i] or img.base + 4 * i in loads:      # a word among the instructions counts only when code loads it
                cands[4 * i] = (_value(img, i, wide), *hit[:3], hit[3])
        order = sorted(cands)
        table = _tables(order, cands, width)
        walked = {}     # a table walked by a stepping pointer: its entries from the first word up to the first that is no pointer
        for key, evs in used.items():
            if isinstance(key, tuple) and evs:
                first, at = key[1] - img.base, sorted(evs, key=lambda e: (e[0] != 'call', e[0] != 'jump', e[1]))[0]
                for o in range(first, 4 * len(img.words), key[2]):
                    if o not in cands:
                        break
                    walked.setdefault(o, (at, key[1], key[2]))
        records = _records(order, cands, table)
        proof = {}
        for off in order:
            v, tk, row, _, new = cands[off]
            addr = img.base + off
            facts = []
            if off in records:
                n, total, first = records[off]
                facts.append('entry %d of %d routine pointers in records at most %d bytes apart from %s' % (n, total, MAX_STRIDE, _hex(img.base + first)))
            if off in table:
                n, total, d, first = table[off]
                facts.append('entry %d of %d %s pointers %d bytes apart from %s' % (n, total, 'routine' if tk == 'routine' else 'data', d, _hex(img.base + first)))
            ev = sorted(used.get(addr, []), key=lambda e: (e[0] != 'call', e[0] != 'jump', e[1]))
            if ev:
                facts.append('code at %s loads it and %s' % (ev[0][1], {'call': 'calls through it', 'jump': 'jumps through it',
                                                                            'base': 'reads or writes through it'}[ev[0][0]]))
            elif off in walked:
                (kind_, at_), first, d = walked[off]
                facts.append('code at %s loads it through a pointer that starts at %s and steps %d bytes, and %s' % (
                    at_, _hex(first), d, {'call': 'calls through it', 'jump': 'jumps through it', 'base': 'reads or writes through it'}[kind_]))
            if not ev and not facts and tk == 'routine' and addr in loads:
                facts.append('code at %s loads it and its value is a routine start' % loads[addr][0])
            proof[off] = facts
        for off in order:       # a slot beside a sure one, in a table of three or more, shares its evidence
            if not proof[off]:
                side = next((o for o in (off - width, off + width) if proof.get(o) and cands[o][1] == cands[off][1] and o in table), None)
                if side is not None:
                    proof[off] = ['beside the sure pointer at %s' % _hex(img.base + side)]
        for off in order:
            v, tk, row, _, new = cands[off]
            addr, facts = img.base + off, proof[off]
            if new and not facts:
                left['at no data row'] += 1
                continue
            near = (off - width in cands) + (off + width in cands)
            what = 'a routine start' if tk == 'routine' else 'inside a data row'
            if facts:
                why = '; '.join(facts)
            elif pool[off // 4]:
                why = 'among the instructions, loaded by code at %s, which does not call, jump or read through the result' % loads[addr][0]
            elif near:
                why = 'value is %s; the next word is a pointer too, but that is a run of two and no code loads it' % what
            else:
                why = 'value is %s; no table around it and no code loads it' % what
            if new:
                fresh.append((seg, row))
            rows.append({'segment': seg, 'address': _hex(addr), 'width': width, 'target': _hex(v), 'target_kind': tk, 'target_row': _hex(row),
                         'sure': bool(facts), 'in_code': bool(pool[off // 4]), 'why': why})
        order_ = sorted(starts)
        for off, (k, t, home, v, to) in sorted(entry.items()):
            tk = 'routine' if to - img.base in starts else 'label'
            rows.append({'segment': seg, 'address': _hex(img.base + off), 'width': width, 'target': _hex(v), 'target_kind': tk,
                         'target_row': _hex(to if tk == 'routine' else img.base + order_[bisect(order_, to - img.base) - 1]), 'sure': True, 'in_code': bool(pool[off // 4]),
                         'why': 'entry %d of %d of the switch table at %s that code at %s indexes and jumps through' % (
                             k + 1, t['count'], _hex(t['address']), _hex(t['jump']))})
    rows.sort(key=lambda r: (r['segment'], int(r['address'], 16)))
    return rows, dict(left)

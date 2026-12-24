"""Switch tables: the arrays of code addresses a routine indexes and jumps through. The dispatch is found from its
instructions: a value is compared against a limit (sltiu, sltu against a constant, or masked with andi), scaled by the
width of an entry (sll or dsll by 2 or 3), added to a table address built from constants, loaded at that width and jumped
through. The compare limit bounds the table, and each entry must land on an instruction of the same routine."""
from collections import Counter, defaultdict

from .abi import CLOBBERED, effect
from .binary import M64, MASK32, _ALU, _SHIFTS, _sx32
from .bounds import _simm, is_insn
from .regions import _decode

LOADS = {0x23: 4, 0x27: 4, 0x37: 8}     # lw, lwu, ld
MAX_ENTRIES = 0x1000
ADD = {0x20: 0x21}      # add folds as addu does


class Bounds(dict):
    """The limit each numbered value was compared with. A value made where flows join has the largest limit of the values
    it joins, and none unless every one of them has one."""

    def __init__(self):
        super().__init__()
        self.joins = {}

    def join(self, x, y, n, r, tag):
        if x == y:
            return x
        name = ('j', n, r, tag)
        self.joins.setdefault(name, set()).update({x, y} - {name})
        return name

    def limit(self, vn, seen=()):
        if vn in self:
            return self[vn]
        if vn not in self.joins or vn in seen:
            return None
        got = [self.limit(x, seen + (vn,)) for x in self.joins[vn]]
        return None if not got or None in got else max(got)


def _join(a, b, n, r, bounds):
    """The value of a register at node n where two flows meet holding a and b."""
    if a == b:
        return a
    if a[0] == b[0] == 'v':
        return ('v', bounds.join(a[1], b[1], n, r, 'v'))
    if a[0] == b[0] == 'h':
        return ('h', bounds.join(a[1], b[1], n, r, 'h'))
    if a[0] == b[0] == 's' and a[2] == b[2]:
        return ('s', bounds.join(a[1], b[1], n, r, 's'), a[2])
    if a[0] == b[0] == 'b' and a[1] == b[1] and a[3] == b[3]:
        return ('b', a[1], bounds.join(a[2], b[2], n, r, 'b'), a[3])
    if a[0] == b[0] == 'e' and a[1] == b[1] and a[3] == b[3]:
        return ('e', a[1], bounds.join(a[2], b[2], n, r, 'e'), a[3], min(a[4], b[4]))
    return ('v', ('j', n, r, 'x'))


def _edges(img, low, high, executed):
    """{instruction: [(next instruction, clobbers)]} of the routine's executed words: a branch or jump takes effect after
    its delay slot, a call comes back to the word after the slot with the caller-saved registers changed."""
    words, succ, ctl = img.words, {}, {}
    for i in sorted(x for x in executed if low <= x < high):
        w = words[i]
        op, rt, f = w >> 26, (w >> 16) & 31, w & 63
        if op in (4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17) or op == 1 and rt in (0, 1, 2, 3, 0x10, 0x11):
            link = op == 1 and rt in (0x10, 0x11)
            always = op == 4 and (w >> 21) & 31 == rt or op == 1 and rt == 1 and (w >> 21) & 31 == 0 or link and (w >> 21) & 31 == 0 and rt == 0x11
            ctl[i] = ('call',) if link else ('goto', i + 1 + _simm(w)) if always else ('branch', i + 1 + _simm(w), op >= 0x14 and op < 0x18 or op == 1 and rt in (2, 3))
        elif op == 2:
            ctl[i] = ('goto', (((img.base + 4 * i + 4) & ~0xfffffff | (w & 0x3ffffff) << 2) - img.base) // 4)
        elif op == 3 or op == 0 and f == 9:
            ctl[i] = ('call',)
        elif op == 0 and f == 8:
            ctl[i] = ('end',)
    for i in sorted(x for x in executed if low <= x < high):
        if i - 1 in ctl:
            c = ctl[i - 1]
            if c[0] == 'call':
                succ[i] = [(i + 1, True)]
            elif c[0] == 'goto':
                succ[i] = [(c[1], False)] if c[1] is not None else []
            elif c[0] == 'branch':
                succ[i] = [(c[1], False)] + ([] if c[2] else [(i + 1, False)])
            else:
                succ[i] = []
        else:
            succ[i] = [(i + 1, False)]
        if i in ctl and ctl[i][0] == 'branch' and ctl[i][2]:      # a likely branch skips the slot when it falls through
            succ[i] = succ[i] + [(i + 2, False)]
    return succ, ctl


def dispatches(img, low, high, executed, wide):
    """[(table address, entries, width, load address, jump address)] of the dispatches in words [low, high): entries is
    the limit the index was compared with, or None when none was. Values are numbered along the routine's flow graph,
    with registers kept at a join only when every way in agrees on them, so a limit checked before a join still bounds
    the index after it."""
    words, mask = img.words, M64 if wide else MASK32
    succ, ctl = _edges(img, low, high, executed)
    jumps = [i for i in sorted(succ) if words[i] >> 26 == 0 and words[i] & 63 == 8 and (words[i] >> 21) & 31 != 31]
    if not jumps:
        return []
    entry = {r: ('v', ('e', r)) for r in range(1, 32)}
    entry[0] = ('c', 0)
    if img.gp is not None:
        entry[28] = ('c', img.gp & mask)
    state = {low: entry}
    ways = Counter(j for out_ in succ.values() for j, _ in out_)      # a word with one way in takes that way's values, not a join with its older ones
    seeded = {low}
    bound, out = Bounds(), []
    todo = sorted(x for x in executed if low <= x < high)
    work = [low]
    while True:
        while work:
            i = work.pop()
            reg = dict(state[i])
            _step(img, words, i, reg, bound, mask, None)
            for j, clob in succ.get(i, ()):
                if j not in executed:
                    continue
                nxt = reg
                if clob:
                    nxt = dict(reg)
                    for r in CLOBBERED:
                        nxt[r] = ('v', ('k', i, r))
                if j not in state or ways[j] == 1 and j not in seeded:
                    if state.get(j) != nxt:
                        state[j] = dict(nxt)
                        work.append(j)
                else:
                    have = state[j]
                    merged = {r: _join(v, nxt[r], j, r, bound) for r, v in have.items()}
                    if merged != have:
                        state[j] = merged
                        work.append(j)
        lone = next((x for x in todo if x not in state), None)      # reached only through a table: nothing is known there
        if lone is None:
            break
        state[lone] = {r: ('v', ('s', lone, r)) for r in range(1, 32)} | {0: ('c', 0)} | ({28: entry[28]} if 28 in entry else {})
        seeded.add(lone)
        work.append(lone)
    for i in jumps:
        if i in state:
            _step(img, words, i, dict(state[i]), bound, mask, out)
    return out


def _step(img, words, i, reg, bound, mask, out):
    """Apply word i to the register values in reg (numbered as dispatches describes) and note a dispatch it ends."""
    def get(r):
        return ('c', 0) if r == 0 else reg.get(r, ('v', ('e', r)))

    def fresh():
        return ('v', ('d', i))
    w = words[i]
    op, rs, rt, rd, f = w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31, w & 63
    _, dest, kind = _decode(w)
    if op == 0 and f == 8 and rs != 31:
        v = get(rs)
        if v[0] == 'e' and out is not None:
            out.append((v[1], bound.limit(v[2]), v[3], v[4], img.base + 4 * i))
        return
    res = None
    a, b = get(rs), get(rt)
    if op == 0xf:
        res = ('c', _sx32((w & 0xffff) << 16) & mask)
    elif op in (9, 0x19, 8, 0x18):
        res = ('c', (a[1] + _simm(w)) & mask) if a[0] == 'c' else a if _simm(w) == 0 else fresh()
    elif op == 0xd:
        res = ('c', a[1] | (w & 0xffff)) if a[0] == 'c' else fresh()
    elif op == 0xc:
        res = ('c', a[1] & (w & 0xffff)) if a[0] == 'c' else fresh()
        if a[0] != 'c' and (w & 0xffff) & ((w & 0xffff) + 1) == 0:
            bound[res[1]] = (w & 0xffff) + 1
    elif op == 0xb and 0 < _simm(w) < 0x8000:
        if a[0] == 'v':
            bound[a[1]] = _simm(w)
    elif op == 0 and f == 0x3c and not (w >> 6) & 31 and b[0] == 'v':       # dsll32 then dsrl32 zero-extends the index
        res = ('h', b[1])
    elif op == 0 and b[0] == 'h' and f == 0x3e and not (w >> 6) & 31:
        res = ('v', b[1])
    elif op == 0 and b[0] == 'h' and f == 0x3a and (w >> 6) & 31 in (29, 30):    # and dsrl 29 also scales it by 8
        res = ('s', b[1], 32 - ((w >> 6) & 31))
    elif op == 0 and f in (0x00, 0x38) and (w >> 6) & 31 and rd:
        k = (w >> 6) & 31
        res = ('c', _SHIFTS[f](b[1], k) & mask) if b[0] == 'c' else ('s', b[1], k) if b[0] == 'v' else fresh()
    elif op == 0 and f in _SHIFTS and b[0] == 'c':
        res = ('c', _SHIFTS[f](b[1], (w >> 6) & 31) & mask)
    elif op == 0 and f == 0x2b and b[0] == 'c' and a[0] == 'v' and 0 < b[1] < 0x8000:
        bound[a[1]] = b[1]
    elif op == 0 and f in (0x20, 0x21, 0x2c, 0x2d, 0x25) and (rs == 0 or rt == 0):
        res = b if rs == 0 else a
    elif op == 0 and f in (0x20, 0x21, 0x2c, 0x2d):
        if a[0] == 'c' and b[0] == 'c':
            res = ('c', _ALU[ADD.get(f, f)](a[1], b[1]) & mask)
        elif a[0] == 'c' and b[0] == 's':
            res = ('b', a[1], b[1], b[2])
        elif b[0] == 'c' and a[0] == 's':
            res = ('b', b[1], a[1], a[2])
    elif op in LOADS and a[0] == 'b' and 1 << a[3] == LOADS[op]:
        res = ('e', (a[1] + _simm(w)) & mask, a[2], LOADS[op], img.base + 4 * i)
    elif op in LOADS and rs == 28 and a[0] == 'c':
        got = img.got((a[1] + _simm(w)) & mask, LOADS[op])
        if got is not None:
            res = ('c', _sx32(got) & mask if LOADS[op] == 4 else got)
    if dest:
        reg[dest] = res if res is not None else fresh()


def blocks(pieces):
    """{low word: (low, high)} of the words a switch table in each piece [(low, high, is a tail)] may lead to: the piece, and
    the pieces joined to it end to end by a tail, since a map may cut one routine into a routine and its tails."""
    pieces = sorted(pieces)
    group = []
    for k, (lo, hi, tail) in enumerate(pieces):
        joined = k and pieces[k - 1][1] == lo and (tail or pieces[k - 1][2])
        group.append(group[-1] if joined else k)
    out = {}
    for k, (lo, hi, tail) in enumerate(pieces):
        last = max(j for j in range(k, len(pieces)) if group[j] == group[k])
        out[lo] = (pieces[group[k]][0], pieces[last][1])
    return out


def tables(img, low, high, executed, wide, cuts, extent=None):
    """[{address, count, width, load, jump, entries}] of the switch tables of the routine in words [low, high), each
    entry the address the table holds. extent (low, high) is the words an entry may land in, the routine alone unless a
    map splits one routine into pieces. cuts is the set of start words nothing calls or jumps to, which an entry may
    also land on: a case block the map cut off as a routine of its own. A dispatch with no limit, a table that runs outside the unit, or an entry that is
    not an instruction there is not a table: it is counted in the second result, the number refused."""
    elo, ehi = extent or (low, high)
    found, refused, seen = [], 0, set()
    for table, n, width, load, jump in dispatches(img, low, high, executed, wide):
        if table in seen:
            continue
        off = img.offset(table)
        if n is None or not 0 < n <= MAX_ENTRIES or off is None or off % width or off + n * width > img.size:
            refused += 1
            continue
        entries = [img.got(img.base + off + k * width, width) for k in range(n)]
        spots = [img.locate(v) if v is not None and v > 0x10000 else None for v in entries]
        if any(s is None or s % 4 or not (elo <= s // 4 < ehi or s // 4 in cuts) or s // 4 not in executed and not is_insn(img.words[s // 4]) for s in spots):
            refused += 1
            continue
        seen.add(table)
        found.append({'address': img.base + off, 'count': n, 'width': width, 'load': load, 'jump': jump, 'entries': entries,
                      'targets': [img.base + s for s in spots]})
    return found, refused

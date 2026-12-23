"""Switch tables: the arrays of code addresses a routine indexes and jumps through. The dispatch is found from its
instructions: a value is compared against a limit (sltiu, sltu against a constant, or masked with andi), scaled by the
width of an entry (sll or dsll by 2 or 3), added to a table address built from constants, loaded at that width and jumped
through. The compare limit bounds the table, and each entry must land on an instruction of the same routine."""
from collections import defaultdict

from .abi import CLOBBERED, effect
from .binary import M64, MASK32, _ALU, _SHIFTS, _sx32
from .bounds import _simm
from .regions import _decode

LOADS = {0x23: 4, 0x27: 4, 0x37: 8}     # lw, lwu, ld
MAX_ENTRIES = 0x1000
ADD = {0x20: 0x21}      # add folds as addu does


def dispatches(img, low, high, executed, wide):
    """[(table address, entries, width, load address, jump address)] of the dispatches in words [low, high): entries is
    the limit the index was compared with, or None when none was. Values are followed through the straight line the routine
    runs from each branch target, as pointers._uses does for constants."""
    words, mask = img.words, M64 if wide else MASK32
    reg = {28: ('c', img.gp & mask)} if img.gp is not None else {}
    bound, out, count = {}, [], [0]
    stops = set()
    for i in range(low, high):
        w = words[i]
        op = w >> 26
        if i in executed and (op in (4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17) or op == 1 and (w >> 16) & 31 in (0, 1, 2, 3)):
            stops.add(i + 1 + _simm(w))

    def fresh():
        count[0] += 1
        return ('v', count[0])

    def get(r):
        if r == 0:
            return ('c', 0)
        if r not in reg:
            reg[r] = fresh()
        return reg[r]
    clear, prev = -1, -2
    for i in sorted(x for x in executed if low <= x < high):
        if i != prev + 1 or i in stops:
            for r in [r for r in reg if r != 28]:
                del reg[r]
        prev = i
        if i == clear:
            for r in CLOBBERED:
                reg.pop(r, None)
        w = words[i]
        op, rs, rt, rd, f = w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31, w & 63
        _, dest, kind = _decode(w)
        if kind == 'call':
            clear = i + 2
        if op == 0 and f == 8 and rs != 31:
            v = reg.get(rs)
            if v and v[0] == 'e':
                out.append((v[1], bound.get(v[2]), v[3], v[4], img.base + 4 * i))
            continue
        res = None
        a, b = get(rs), get(rt)
        if op == 0xf:
            res = ('c', _sx32((w & 0xffff) << 16) & mask)
        elif op in (9, 0x19, 8, 0x18):
            res = ('c', (a[1] + _simm(w)) & mask) if a[0] == 'c' else fresh()
            if a[0] != 'c' and _simm(w) == 0:
                res = a
        elif op == 0xd:
            res = ('c', a[1] | (w & 0xffff)) if a[0] == 'c' else fresh()
        elif op == 0xc:
            res = ('c', a[1] & (w & 0xffff)) if a[0] == 'c' else fresh()
            if a[0] != 'c' and (w & 0xffff) & ((w & 0xffff) + 1) == 0:
                bound[res[1]] = (w & 0xffff) + 1
        elif op == 0xb and 0 < _simm(w) < 0x8000:
            if a[0] == 'v':
                bound[a[1]] = _simm(w)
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
        if dest and dest != 0:
            reg[dest] = res if res is not None else fresh()
    return out


def tables(img, low, high, executed, wide, starts):
    """[{address, count, width, load, jump, entries}] of the switch tables of the routine in words [low, high), each
    entry the address the table holds. A dispatch with no limit, a table that runs outside the unit, or an entry that is
    not an instruction of the routine is not a table: it is counted in the second result, the number refused."""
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
        if any(s is None or s % 4 or not low <= s // 4 < high or s // 4 not in executed for s in spots):
            refused += 1
            continue
        seen.add(table)
        found.append({'address': img.base + off, 'count': n, 'width': width, 'load': load, 'jump': jump, 'entries': entries,
                      'targets': [img.base + s for s in spots]})
    return found, refused

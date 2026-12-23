"""Data a unit's routines reference by absolute address: strings and global variables. A lui/addiu/ori constant is
followed to the loads and stores that use it; knowledge ends at a call or branch target. Typed by use: text, or access
width. Each region also gets a writable flag from the stores that resolve into it (see Refs.writable)."""
from bisect import bisect_left
from collections import defaultdict

from .binary import M64, MASK32, _ALU, _SHIFTS, _sx32
from .bounds import _simm

WIDTH = {0x20: 1, 0x24: 1, 0x28: 1, 0x21: 2, 0x25: 2, 0x29: 2, 0x23: 4, 0x27: 4, 0x2b: 4, 0x31: 4, 0x39: 4, 0x37: 8, 0x3f: 8,
         0x35: 8, 0x3d: 8}
TYPES = {1: 'unsigned char', 2: 'unsigned short', 4: 'unsigned int', 8: 'unsigned long long'}
STORES = {0x28: 1, 0x29: 2, 0x2a: 4, 0x2b: 4, 0x2c: 8, 0x2d: 8, 0x2e: 4, 0x38: 4, 0x39: 4, 0x3a: 4, 0x3c: 8, 0x3d: 8,
          0x3e: 8, 0x3f: 8}         # sb sh swl sw sdl sdr swr sc swc1 swc2 scd sdc1 sdc2 sd, with the bytes each can write
ARGS32, ARGS64 = (4, 5, 6, 7), tuple(range(4, 12))        # argument registers: o32, then n32 and n64
UNALIGNED = {0x2a, 0x2c, 0x2d, 0x2e}        # swl sdl sdr swr write up to a word or doubleword either side of the address
BSS = 0x100000          # how far past a unit's bytes zero-filled data is looked for
MIN_STRING = 2          # a string shorter than this (with its NUL) is more likely a number than text


def _targets(img, start, end):
    """Word indexes in [start, end) that a branch or jump inside the range can reach."""
    out = set()
    for i in range(start, end):
        w = img.words[i]
        op = w >> 26
        if op in (4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17) or op == 1 and (w >> 16) & 31 in (0, 1, 2, 3):
            out.add(i + 1 + _simm(w))
    return out


def _decode(w):
    """(source registers, destination or None, kind) of an instruction word, for following where a constant goes.
    kind: cmp (a compare or branch, which cannot write through the value), mem (a load or store through rs), store
    (rt is stored too), calc (the result goes to the destination, or is lost when it has none), call, jump, ret, plain."""
    op, rs, rt, rd, f = w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31, w & 63
    if op == 0:
        if f in (0, 2, 3, 0x38, 0x3a, 0x3b, 0x3c, 0x3e, 0x3f):
            return (rt,), rd, 'calc'
        if f in (0x2a, 0x2b):
            return (rs, rt), rd, 'cmp'
        if f in (0x30, 0x31, 0x32, 0x33, 0x34, 0x36):
            return (rs, rt), None, 'cmp'
        if f in (0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f):
            return (rs, rt), None, 'calc'
        if f in (0x11, 0x13):
            return (rs,), None, 'calc'
        if f == 8:
            return (rs,), None, 'ret' if rs == 31 else 'jump'
        if f == 9:
            return (rs,), rd, 'call'
        if f in (0x10, 0x12):
            return (), rd, 'plain'
        if f in (4, 6, 7, 0xa, 0xb, 0x14, 0x16, 0x17) or 0x20 <= f <= 0x2f:
            return (rs, rt), rd, 'calc'
        return (), None, 'plain'
    if op == 1:
        return (rs,), None, 'cmp'
    if op == 3:
        return (), 31, 'call'
    if op in (4, 5, 0x14, 0x15):
        return (rs, rt), None, 'cmp'
    if op in (6, 7, 0x16, 0x17):
        return (rs,), None, 'cmp'
    if op in (0xa, 0xb):
        return (rs,), rt, 'cmp'
    if op in (8, 9, 0xc, 0xd, 0xe, 0x18, 0x19):
        return (rs,), rt, 'calc'
    if op == 0xf:
        return (), rt, 'plain'
    if op in (0x10, 0x11, 0x12, 0x13):
        sub = rs
        return ((rt,), None, 'calc') if sub in (4, 5, 6) else ((), rt, 'plain') if sub in (0, 1, 2) else ((), None, 'plain')
    if op in (0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x3f):
        return (rs, rt), None, 'store'
    if op in (0x38, 0x3c):
        return (rs, rt), rt, 'store'
    if op in (0x1a, 0x1b, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x30, 0x34, 0x37):
        return (rs,), rt, 'mem'
    if op in (0x2f, 0x31, 0x32, 0x33, 0x35, 0x36, 0x39, 0x3a, 0x3d, 0x3e):
        return (rs,), None, 'mem'
    return (), None, 'plain'


def scan(img, start, end, sites=None):
    """({address: set of access widths}, {address: how it was built}, stores, escapes) for the routine in words
    [start, end). stores is [(low, high)] byte ranges a store resolves into. escapes is the constants held in a
    register that then reaches something this scan cannot follow: stored to memory, passed to a call, combined with an
    unknown value, or still in a register past a branch target or call that forgets it. In an image at a 64-bit address
    a constant is followed through the doubleword ops that build it (lui, daddiu, dsll32, dadd); in one at a 32-bit
    address it wraps at 32 bits. sites, when given, collects (kind, word index, low, high) of each store or load that
    resolves to a constant address (kinds store and load) and of each step that gives $sp a constant value, a frame adjust of $sp excepted (kind sp)."""
    words = img.words
    wide = img.base >> 32 != 0
    mask = M64 if wide else MASK32
    reg, lost = ({28: img.gp & mask} if img.gp is not None else {}), {}        # $gp holds one value for the whole image
    seen, built, stores, escapes = defaultdict(set), {}, [], set()
    stops = _targets(img, start, end)
    clear = pend = -1
    partial = False
    args = ARGS64 if wide else ARGS32
    out = ()

    def forget(keep=()):
        for r in [r for r in reg if r not in keep and r != 28]:
            lost[r] = reg.pop(r)

    def reaches(regs):
        escapes.update(v for r in regs for v in (reg.get(r), lost.get(r)) if v is not None)
    for i in range(start, end):
        if i in stops:
            forget()
        if i == pend:
            reaches(out)
        if i == clear:
            forget(set(range(16, 24)) | {26, 27, 28, 29, 30, 31})
        w = words[i]
        op, rs, rt, rd = w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31
        sp = reg.get(29)
        srcs, dest, kind = _decode(w)
        known = {r: reg[r] for r in srcs if r and r in reg}
        if kind != 'cmp':
            escapes.update(lost[r] for r in srcs if r in lost)
        if op in STORES and rs in reg:
            a = reg[rs] + _simm(w)
            lo = a - STORES[op] + 1 if op in UNALIGNED else a
            stores.append((lo & mask, (a + STORES[op]) & mask))
            if sites is not None:
                sites.append(('store', i, lo & mask, (a + STORES[op]) & mask))
        if op == 0xf:
            reg[rt] = _sx32((w & 0xffff) << 16) & mask
        elif op in (9, 0x19, 8, 0x18) and rs in reg:
            reg[rt] = (reg[rs] + _simm(w)) & mask
            built[i] = reg[rt]
        elif op == 0xd and rs in reg:
            reg[rt] = reg[rs] | (w & 0xffff)
            built[i] = reg[rt]
        elif op in (0x23, 0x27, 0x37) and rs == 28 and img.gp is not None:      # a pointer loaded from the global table
            v = img.got((img.gp + _simm(w)) & M64, 8 if op == 0x37 else 4)
            if v is None:
                reg.pop(rt, None)
            else:
                reg[rt] = _sx32(v) & mask if op == 0x23 else v & mask
                built[i] = reg[rt]
        elif op in WIDTH:
            if rs in reg:
                seen[(reg[rs] + _simm(w)) & mask].add(WIDTH[op])
                if sites is not None and op not in STORES:
                    a = (reg[rs] + _simm(w)) & mask
                    sites.append(('load', i, a, a + WIDTH[op]))
            if op in (0x20, 0x21, 0x23, 0x24, 0x25, 0x27, 0x37, 0x31, 0x35):
                reg.pop(rt, None)
        elif op in (3,) or op == 0 and w & 63 == 9:
            clear = i + 2
        elif op == 0 and wide and w & 63 in _SHIFTS and rt in reg:
            reg[rd] = _SHIFTS[w & 63](reg[rt], (w >> 6) & 31) & mask
            built[i] = reg[rd]
        elif op == 0 and wide and w & 63 in _ALU and rs in reg and rt in reg:
            reg[rd] = _ALU[w & 63](reg[rs], reg[rt]) & mask
            built[i] = reg[rd]
        elif op == 0 and w & 63 in (0x21, 0x25, 0x2d) and rt == 0 and rs in reg:
            reg[rd] = reg[rs]
        elif op in (0x10, 0x11, 0x12) and rs in (0, 1, 2):
            reg.pop(rt, None)
        elif op in (0x1a, 0x1b, 0x22, 0x26, 0x30, 0x34, 0x38, 0x3c):
            reg.pop(rt, None)
        elif op == 0:
            if w & 63 not in (8, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0xc, 0xd, 0x11, 0x13):
                reg.pop(rd, None)
        elif 8 <= op <= 0xe or op in (0x18, 0x19):
            reg.pop(rt, None)
        if dest:
            lost.pop(dest, None)
        if kind == 'store' and rt in known:
            escapes.add(known[rt])
        elif kind == 'calc':
            escapes.update(v for v in known.values() if dest is None or dest not in reg)
        elif kind in ('call', 'jump', 'ret'):
            pend, out = i + 2, {'call': args, 'jump': args + (2,), 'ret': (2,)}[kind]
        if 29 in reg and reg[29] != sp:
            adjust = op in (8, 9, 0x18, 0x19) and rs == 29 and (not partial or -0x1000 <= _simm(w) < 0)       # a small drop of $sp is a frame, not a build
            partial = not adjust and (op == 0xf or op == 0 and w & 63 in _SHIFTS)
            if sites is not None and not adjust:
                sites.append(('sp', i, reg[29], reg[29]))
    if pend >= end:
        reaches(out)
    return seen, built, stores, escapes


class Refs:
    """What a unit's routines do with constant addresses: the accesses and built constants that find() types data
    from, and the stores and escapes that say whether a region is written."""

    def __init__(self):
        self.access, self.taken, self.stores, self.escapes = defaultdict(set), set(), [], set()
        self.sites = []         # (kind, address of the instruction, low, high) of the constant stores, loads and $sp values, when gathered with sites
        self._index = None

    def pool(self, other):
        """Add the stores and escapes of another unit of the same segment; returns self."""
        self.stores += other.stores
        self.escapes |= other.escapes
        self.sites += other.sites
        return self

    def writable(self, addr, size, string=False):
        """True when a store resolves into [addr, addr+size). Otherwise a string is False. Anything else is False only
        when no pointer into it left the scan's sight (see scan), else None: a write through that pointer would be
        invisible, so it is unknown."""
        if self._index is None or self._index[0] != (len(self.stores), len(self.escapes)):
            self.stores.sort()
            self._index = ((len(self.stores), len(self.escapes)), [lo for lo, _ in self.stores], sorted(self.escapes))
        _, lows, esc = self._index
        for lo, hi in self.stores[bisect_left(lows, addr - 16):]:
            if lo >= addr + size:
                break
            if hi > addr:
                return True
        if string:
            return False
        at = bisect_left(esc, addr)
        return None if at < len(esc) and esc[at] < addr + size else False


def pointers(img, funcs):
    """The words of the unit outside funcs that hold an address inside the unit or its zero-filled data: a routine can
    load one and write through it, which no scan of the routines sees."""
    wide = img.base >> 32 != 0
    mask = M64 if wide else MASK32
    lo, hi = img.base & mask, (img.base + img.size + BSS) & mask
    covered = bytearray(len(img.words))
    for f in funcs:
        covered[f.start // 4:(f.start + f.size) // 4] = b'\1' * (f.size // 4)
    out = set()
    for i, w in enumerate(img.words):
        if covered[i]:
            continue
        if lo <= w < hi and not wide:
            out.add(w)
        elif wide and i % 2 == 0 and i + 1 < len(img.words):
            v = w << 32 | img.words[i + 1]
            if lo <= v < hi:
                out.add(v)
    return out


def gather(img, funcs, sites=False):
    """The Refs of the funcs (binary.Func) of one unit, with the pointers the unit holds in its data. With sites, refs.sites
    lists where in the code each constant address is stored to, loaded from or put in $sp."""
    refs = Refs()
    refs.escapes |= pointers(img, funcs)
    for f in funcs:
        a = f.start // 4
        got = [] if sites else None
        seen, built, stores, escapes = scan(img, a, a + f.size // 4, got)
        refs.sites += [(k, img.base + 4 * i, lo, hi) for k, i, lo, hi in got or ()]
        for addr, widths in seen.items():
            refs.access[addr] |= widths
        refs.taken |= set(built.values())
        refs.stores += stores
        refs.escapes |= escapes
    return refs


def find(img, funcs, code_end, bss_end, named=(), refs=None):
    """[{address, size, type, name}] sorted by address, for the data the funcs (binary.Func) reference. Addresses in
    [code_end, bss_end) count, whether the image holds bytes there or it is zero-filled. named is [(address, size,
    name)] of tables the matcher already named; they win over what is found here. refs is gather(img, funcs) when the
    caller has it. An entry from named carries label: True."""
    refs = refs or gather(img, funcs)
    taken, access = refs.taken, refs.access
    out = {}

    def inside(addr):
        return code_end <= addr < bss_end
    for addr, size, name in named:
        out[addr] = {'size': size, 'type': 'unsigned char[%d]' % size, 'name': name, 'label': True}
    for addr in sorted(taken):
        off = img.offset(addr)
        if not inside(addr) or off is None:
            continue
        text = img.string_at(off)
        if text and len(text) + 1 >= MIN_STRING and addr not in out:
            out[addr] = {'size': len(text) + 1, 'type': 'char[%d]' % (len(text) + 1), 'name': 'str_%08x' % addr}
    for addr, widths in sorted(access.items()):
        if inside(addr) and addr not in out:
            w = max(widths)
            if addr % w == 0:
                out[addr] = {'size': w, 'type': TYPES[w], 'name': 'var_%08x' % addr}
    kept, end, used = [], 0, set()
    for addr in sorted(out):
        if addr >= end:
            name = out[addr]['name']
            kept.append(dict(out[addr], address=addr, name=name + '_%08x' % addr if name in used else name))
            used.add(name)
            end = addr + out[addr]['size']
    return kept

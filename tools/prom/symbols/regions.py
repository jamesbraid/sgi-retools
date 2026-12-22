"""Data a unit's routines reference by absolute address: strings and global variables. A lui/addiu/ori constant is
followed to the loads and stores that use it; knowledge ends at a call or branch target. Typed by use: text, or access width."""
from collections import defaultdict

from .binary import M64, MASK32, _ALU, _SHIFTS, _sx32
from .bounds import _simm

WIDTH = {0x20: 1, 0x24: 1, 0x28: 1, 0x21: 2, 0x25: 2, 0x29: 2, 0x23: 4, 0x27: 4, 0x2b: 4, 0x31: 4, 0x39: 4, 0x37: 8, 0x3f: 8,
         0x35: 8, 0x3d: 8}
TYPES = {1: 'unsigned char', 2: 'unsigned short', 4: 'unsigned int', 8: 'unsigned long long'}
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


def scan(img, start, end):
    """({address: set of access widths}, {address: how it was built}) for the routine in words [start, end). In an
    image at a 64-bit address a constant is followed through the doubleword ops that build it (lui, daddiu, dsll32,
    dadd); in one at a 32-bit address it wraps at 32 bits."""
    words = img.words
    wide = img.base >> 32 != 0
    mask = M64 if wide else MASK32
    reg = {}
    seen, built = defaultdict(set), {}
    stops = _targets(img, start, end)
    clear = -1
    for i in range(start, end):
        if i in stops:
            reg.clear()
        if i == clear:
            for r in (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 24, 25):
                reg.pop(r, None)
        w = words[i]
        op, rs, rt, rd = w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31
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
    return seen, built


def find(img, funcs, code_end, bss_end, named=()):
    """[{address, size, type, name}] sorted by address, for the data the funcs (binary.Func) reference. Addresses in
    [code_end, bss_end) count, whether the image holds bytes there or it is zero-filled. named is [(address, size,
    name)] of tables the matcher already named; they win over what is found here."""
    taken, access = set(), defaultdict(set)
    for f in funcs:
        a = f.start // 4
        seen, built = scan(img, a, a + f.size // 4)
        for addr, widths in seen.items():
            access[addr] |= widths
        taken |= set(built.values())
    out = {}

    def inside(addr):
        return code_end <= addr < bss_end
    for addr, size, name in named:
        out[addr] = {'size': size, 'type': 'unsigned char[%d]' % size, 'name': name}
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

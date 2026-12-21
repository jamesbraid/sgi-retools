"""Decoded code of one piece, split into routines, and a linear sweep that follows register constants through it.
Registers are 64-bit, so the same sweep reads 32-bit and 64-bit code."""
from collections import namedtuple

from ..assets.mips import decode_all, routine_at, routines

M64 = (1 << 64) - 1
BRANCHES = (1, 2, 4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17)
SIZES = {0x28: 1, 0x29: 2, 0x2b: 4, 0x3f: 8, 0x20: 1, 0x24: 1, 0x21: 2, 0x25: 2, 0x23: 4, 0x27: 4, 0x37: 8}
STORES, LOADS = (0x28, 0x29, 0x2b, 0x3f), (0x20, 0x21, 0x23, 0x24, 0x25, 0x27, 0x37)
Write = namedtuple('Write', 'pc addr size value')
Call = namedtuple('Call', 'pc target args')


def sx32(v):
    v &= 0xffffffff
    return (v | ~0xffffffff & M64) if v & 0x80000000 else v


class Code:
    """base is the physical address of the piece, so a jal target keeps its low 29 bits."""

    def __init__(self, piece):
        self.piece = piece
        self.base = piece.key
        self.ins = decode_all(piece.data, self.base)
        self.starts = routines(self.ins)

    def span(self, index):
        lo, hi = routine_at(self.starts, index)
        while lo < index and self.ins[lo].word == 0:
            lo += 1
        return lo, len(self.ins) if hi is None else hi

    def address(self, index):
        """The run-time address of instruction index."""
        return self.piece.address + 4 * index


class Sweeper:
    """Executes instructions in order from a start to an end, ignoring branches (their delay slots run in sequence).
    Registers hold an int or None (unknown); stores and calls are recorded."""

    def __init__(self, code, space=None):
        self.code, self.space, self.r = code, space, [0] * 32
        self.mem, self.writes, self.calls = {}, [], []

    def reg(self, n):
        return 0 if n == 0 else self.r[n]

    def put(self, n, v):
        if n:
            self.r[n] = None if v is None else v & M64

    def run(self, lo, hi):
        i = lo
        while i < hi:
            c = self.code.ins[i]
            if c.op == 3 or (c.op == 0 and c.fn == 9):
                if i + 1 < len(self.code.ins):
                    self.exec(self.code.ins[i + 1])
                target = (c.pc & 0xf0000000) | (c.word & 0x3ffffff) << 2 if c.op == 3 else self.reg(c.rs)
                self.calls.append(Call(self.code.address(i), target, [self.reg(n) for n in (4, 5, 6, 7)]))
                for n in (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 24, 25):
                    self.r[n] = None
                self.r[2] = 0
                i += 2
                continue
            if c.op not in BRANCHES and not (c.op == 0 and c.fn == 8):
                self.exec(c)
            i += 1

    def load(self, c):
        """The value of a load: what an earlier store put there, else what the image holds at that address."""
        base = self.reg(c.rs)
        if base is None or SIZES[c.op] < 4:
            return None
        addr = (base + c.imm) & M64
        if addr in self.mem:
            return self.mem[addr]
        raw = self.space.read(addr, SIZES[c.op]) if self.space else None
        if raw is None:
            return None
        v = int.from_bytes(raw, 'big')
        return sx32(v) if c.op == 0x23 else v

    def exec(self, c):
        a, b = self.reg(c.rs), self.reg(c.rt)
        if c.op in STORES:
            base = self.reg(c.rs)
            if base is not None:
                addr = (base + c.imm) & M64
                v = self.reg(c.rt)
                self.mem[addr] = v
                if v is not None:
                    self.writes.append(Write(self.code.address((c.pc - self.code.base) // 4), addr, SIZES[c.op],
                                             v & ((1 << 8 * SIZES[c.op]) - 1)))
        elif c.op in LOADS:
            self.put(c.rt, self.load(c))
        elif c.op == 0xf:
            self.put(c.rt, sx32(c.uimm << 16))
        elif c.op in (9, 0x18, 0x19, 0xd, 0xc, 0xa, 0xb):
            if a is None:
                return self.put(c.rt, None)
            if c.op == 9:
                self.put(c.rt, sx32(a + c.imm))
            elif c.op in (0x18, 0x19):
                self.put(c.rt, a + c.imm)
            elif c.op == 0xd:
                self.put(c.rt, a | c.uimm)
            elif c.op == 0xc:
                self.put(c.rt, a & c.uimm)
            else:
                self.put(c.rt, None)
        elif c.op == 0:
            self.special(c, a, b)
        elif c.op in (0x34, 0x35):          # unhandled ALU-like opcodes leave the target unknown
            self.put(c.rt, None)

    def special(self, c, a, b):
        f, sh = c.fn, c.sh
        if f in (0, 2, 3, 0x38, 0x3a, 0x3b, 0x3c, 0x3e, 0x3f):
            if b is None:
                return self.put(c.rd, None)
            if f == 0:
                v = sx32(b << sh)
            elif f == 2:
                v = sx32((b & 0xffffffff) >> sh)
            elif f == 3:
                v = sx32(b) >> sh if not sx32(b) >> 63 else (sx32(b) - (1 << 64)) >> sh
            elif f == 0x38:
                v = b << sh
            elif f == 0x3a:
                v = b >> sh
            elif f == 0x3c:
                v = b << (sh + 32)
            elif f == 0x3e:
                v = b >> (sh + 32)
            else:
                v = (b - (1 << 64) if b >> 63 else b) >> (sh + 32) if f == 0x3f else (b - (1 << 64) if b >> 63 else b) >> sh
            return self.put(c.rd, v)
        if f in (0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x2c, 0x2d, 0x2e, 0x2f, 0x2a, 0x2b):
            if a is None or b is None:
                return self.put(c.rd, None)
            v = {0x21: sx32(a + b), 0x20: sx32(a + b), 0x23: sx32(a - b), 0x22: sx32(a - b), 0x24: a & b, 0x25: a | b,
                 0x26: a ^ b, 0x27: ~(a | b), 0x2d: a + b, 0x2c: a + b, 0x2f: a - b, 0x2e: a - b}.get(f)
            return self.put(c.rd, v)
        if f in (0x10, 0x12, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0xa, 0xb):
            return self.put(c.rd, None)

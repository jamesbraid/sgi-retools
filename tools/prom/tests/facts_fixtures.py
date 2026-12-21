"""Synthetic ROM images for the facts tests: hand-assembled MIPS words and invented tables. No SGI bytes."""
import struct

from prom.model import Segment

ROM = 0xbfc00000
ZERO, T0, T1, T2, T3, A0, A1, A2, V0, RA = 0, 8, 9, 10, 11, 4, 5, 6, 2, 31


def lui(rt, imm):
    return 0x3c000000 | rt << 16 | imm & 0xffff


def ori(rt, rs, imm):
    return 0x34000000 | rs << 21 | rt << 16 | imm & 0xffff


def addiu(rt, rs, imm):
    return 0x24000000 | rs << 21 | rt << 16 | imm & 0xffff


def sw(rt, off, base):
    return 0xac000000 | base << 21 | rt << 16 | off & 0xffff


def sd(rt, off, base):
    return 0xfc000000 | base << 21 | rt << 16 | off & 0xffff


def sh(rt, off, base):
    return 0xa4000000 | base << 21 | rt << 16 | off & 0xffff


def dsll32(rd, rt, sa):
    return rt << 16 | rd << 11 | sa << 6 | 0x3c


def jal(target):
    return 0x0c000000 | target >> 2 & 0x3ffffff


JR_RA, NOP = 0x03e00008, 0


def li32(rt, value):
    return [lui(rt, value >> 16), ori(rt, rt, value & 0xffff)]


class Rom:
    """A flat ROM at 0xbfc00000 built word by word; `at` is the next free offset."""

    def __init__(self, size=0x4000):
        self.data = bytearray(size)
        for i in range(0, size, 4):         # filler that is neither text nor zero, so is_code accepts it
            self.data[i:i + 4] = struct.pack('>I', 0x27bdffe8)
        self.at = 0x100

    def addr(self, off):
        return ROM + off

    def words(self, off, ws):
        for i, w in enumerate(ws):
            struct.pack_into('>I', self.data, off + 4 * i, w & 0xffffffff)
        return off + 4 * len(ws)

    def text(self, s):
        """Place a C string at the next 4-byte boundary; return its address."""
        off = self.at
        end = (off + len(s) + 1 + 3) & ~3
        self.data[off:end] = s.encode().ljust(end - off, b'\0')
        self.at = end
        return ROM + off

    def u32s(self, ws, align=4):
        off = (self.at + align - 1) & ~(align - 1)
        self.at = self.words(off, ws)
        return ROM + off

    def segment(self):
        s = Segment('image', bytes(self.data), 0)
        s.stored_length = len(self.data)
        return s


def command_table(rom, names):
    """Records {name, handler, usage}, then a null record; handlers are fresh code addresses."""
    recs = []
    for i, n in enumerate(names):
        recs += [rom.text(n), ROM + 0x2000 + 0x40 * i, rom.text('usage of ' + n)]
    return rom.u32s(recs + [0, 0, 0])


def spb_builder(rom, off, fv_src, fv_len, pv_src, pv_len, patch=None):
    """Code that stores an ARCS block at 0xa0001000 and copies two vectors into it, as the real builders do."""
    code = [JR_RA, NOP] + li32(T0, 0xa0001000) + li32(T1, 0x53435241) + [
        sw(T1, 0, T0), addiu(T2, 0, 0x48), sw(T2, 4, T0),
        addiu(T2, 0, 1), sh(T2, 8, T0), addiu(T2, 0, 10), sh(T2, 10, T0)]
    code += li32(T3, 0xa0001800) + [addiu(T2, 0, fv_len), sw(T2, 0x1c, T0), sw(T3, 0x20, T0)]
    code += li32(T3, 0xa0001c00) + [addiu(T2, 0, pv_len), sw(T2, 0x24, T0), sw(T3, 0x28, T0)]
    code += [JR_RA, NOP]
    # the copy calls: bcopy(src, dst, length) with the length in the delay slot
    for src, dst, length in ((fv_src, 0xa0001800, fv_len), (pv_src, 0xa0001c00, pv_len)):
        code += li32(A0, src) + li32(A1, dst) + [jal(ROM + 0x3000), addiu(A2, 0, length)]
    code += [JR_RA, NOP]
    if patch:               # a later store of a code address into vector slot 3
        code += li32(T1, patch) + li32(T0, 0xa0001800) + [sw(T1, 12, T0), JR_RA, NOP]
    rom.words(off, code)


def vector(rom, n, zero=()):
    return rom.u32s([0 if i in zero else ROM + 0x2400 + 8 * i for i in range(n)])

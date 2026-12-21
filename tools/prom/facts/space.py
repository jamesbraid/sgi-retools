"""An image's segments seen by run-time address, so a table's pointers can be followed."""
import struct
from collections import namedtuple

BOOT_ROM = 0xbfc00000      # where a flat boot ROM with no load address runs
Piece = namedtuple('Piece', 'segment address offset data kind key')


def phys(value):
    """The physical address a MIPS pointer names: KSEG0 and KSEG1 (32-bit, or sign-extended), the 0xc000... window
    the 64-bit PROMs link at, and the 64-bit physical windows (0x9000..., 0x9800..., 0xa800...). None for anything
    else, which includes every small integer."""
    hi, lo = value >> 32, value & 0xffffffff
    if hi in (0, 0xffffffff, 0xc0000000) and lo >> 29 in (4, 5) or hi == 0xc0000000 and lo < 0x20000000:
        return lo & 0x1fffffff
    if value >> 62 == 2 and value >> 40 & 0x7ffff == 0:
        return value & 0xffffffffff
    return None


def printable(b):
    return bool(b) and all(32 <= c < 127 or c in (9, 10) for c in b)


def flat(value):
    """The address a 32-bit CPU's pointer names (controller firmware has no address windows); None for a wider value."""
    return value if value >> 32 == 0 else None


class Space:
    def __init__(self, segments, to_phys=phys):
        self.phys = to_phys
        self.pieces = []
        self._index = {}
        for s in segments:
            runs = [(r['address'], r['offset'], r['length'], r['kind']) for r in s.regions if r['offset'] is not None] \
                or [(s.load if s.load is not None else BOOT_ROM, 0, len(s.data), 'unknown')]
            for address, offset, length, kind in runs:
                p = self.phys(address)
                self.pieces.append(Piece(s.name, address, offset, s.data[offset:offset + length], kind,
                                         address if p is None else p))

    def find(self, value):
        """(piece, byte offset in the piece) of the address value names, or None."""
        p = self.phys(value)
        key = value if p is None else p
        for piece in self.pieces:
            if piece.key <= key < piece.key + len(piece.data) and (p is None) == (self.phys(piece.address) is None):
                return piece, key - piece.key
        return None

    def pointers_to(self, key, width):
        """[(piece, offset)] of the aligned words of the given width (4 or 8) that point at physical address key."""
        if width not in self._index:
            index = {}
            for piece in self.pieces:
                n = len(piece.data) // width
                for i, v in enumerate(struct.unpack('>%d%s' % (n, 'I' if width == 4 else 'Q'), piece.data[:n * width])):
                    p = self.phys(v)
                    if p is not None:
                        index.setdefault(p, []).append((piece, i * width))
            self._index[width] = index
        return self._index[width].get(key, [])

    def read(self, value, n):
        hit = self.find(value)
        if hit is None or hit[1] + n > len(hit[0].data):
            return None
        return hit[0].data[hit[1]:hit[1] + n]

    def u32(self, value):
        b = self.read(value, 4)
        return None if b is None else struct.unpack('>I', b)[0]

    def cstring(self, value, limit=256):
        """The NUL-terminated printable text value points at (without the NUL; empty is allowed), or None."""
        hit = self.find(value)
        if hit is None:
            return None
        data, o = hit[0].data, hit[1]
        end = data.find(b'\0', o, o + limit + 1)
        if end < o or (end > o and not printable(data[o:end])):
            return None
        return data[o:end].decode('ascii')

    def is_code(self, value):
        """A word-aligned address in code, or (where the image does not say which parts are code) one whose first
        word is not text."""
        if value & 3:
            return False
        hit = self.find(value)
        if hit is None:
            return False
        piece, o = hit
        if piece.kind in ('readonly', 'data', 'zero'):
            return False
        word = piece.data[o:o + 4]
        return len(word) == 4 and (piece.kind == 'code' or (word != b'\0\0\0\0' and not printable(word)))

    def place(self, value):
        """The schema's address object for a run-time address, in the form the segment's own address is written."""
        piece, o = self.find(value)
        return self.where(piece, o)

    def where(self, piece, o):
        """The address object for byte o of a piece, using the address the piece runs at."""
        return {'segment': piece.segment, 'address': '0x%x' % (piece.address + o), 'offset': '0x%x' % (piece.offset + o)}

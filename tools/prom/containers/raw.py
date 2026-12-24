"""Any bytes: one segment, the whole image. Always the last container tried."""
import struct

from ..model import Segment

NAME = 'raw'
BOOT_ROM = 0xbfc00000       # where the CPU fetches after reset
MIN_SLOTS = 64


def probe(data):
    return 'fallback'


def vector_table(data):
    """Bytes of the vector table at the head of a boot PROM, or 0. The reset slot jumps just past the table, and every
    8-byte slot of it is a jump into the image's own boot ROM address and a nop."""
    if len(data) < MIN_SLOTS * 8 or data[0] >> 2 != 2:
        return 0
    end = ((struct.unpack_from('>I', data)[0] & 0x3ffffff) << 2) - (BOOT_ROM & 0x0fffffff)
    if not MIN_SLOTS * 8 <= end < len(data) or end % 8:
        return 0
    words = struct.unpack_from('>%dI' % (end // 4), data)
    for jump, delay in zip(words[::2], words[1::2]):
        target = ((jump & 0x3ffffff) << 2) - (BOOT_ROM & 0x0fffffff)
        if jump >> 26 != 2 or delay or not 0 <= target < len(data):
            return 0
    return end


def unpack(data):
    seg = Segment('image', data, stored_length=len(data))
    end = vector_table(data)
    if end:
        seg.load = seg.entry = BOOT_ROM
        seg.default_regions = [{'name': 'vectors', 'address': BOOT_ROM, 'offset': 0, 'length': end, 'kind': 'vectors', 'grade': 'inferred'},
                               {'name': 'code', 'address': BOOT_ROM + end, 'offset': end, 'length': len(data) - end, 'kind': 'code',
                                'grade': 'inferred'}]
    return [seg], None

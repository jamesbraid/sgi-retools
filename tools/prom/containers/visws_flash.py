"""The Visual Workstation 320/540 flash: an `SHDR` module table, then byte-pair packed modules (chips firmware page)."""
import struct

from ..model import Check, ContainerError, Segment
from ..payloads import bpe

NAME = 'visws-flash'
PREFIXES = (0, 0x200)       # the update package's .bin files carry a 0x200-byte text header before the flash
FLASH_TOP = 0xfff80000      # section sources are addresses of the 512 KiB flash shadow
TABLE = 0x20
MODULE_BASE = 0x70          # the module data starts here and `SHDR` length counts from there
COPY, ZERO, MAIN, DATA = 1, 2, 3, 4


def _base(data):
    for base in PREFIXES:
        if data[base:base + 4] == b'SHDR' and data[base + 8:base + 12] == b'firm' and len(data) >= base + TABLE:
            return base
    return None


def probe(data):
    return 'SHDR firm' if _base(data) is not None else None


def _sections(flash):
    count = flash[0xc]
    if TABLE + 16 * count > len(flash):
        raise ContainerError('section table is past the end of the flash')
    return [struct.unpack_from('<IIII', flash, TABLE + 16 * i) for i in range(count)]


def unpack(data):
    base = _base(data)
    flash = data[base:]
    length, entry = struct.unpack_from('<I12xI', flash, 4)
    end = MODULE_BASE + length
    if end > len(flash):
        raise ContainerError('SHDR says the modules end at %#x, the flash holds %#x' % (end, len(flash)))
    sections = _sections(flash)
    sources = sorted(src - FLASH_TOP for kind, src, _, _ in sections if kind != ZERO)
    out, names, zeroed = [], {}, []
    for kind, src, dst, size in sections:
        if kind not in (COPY, ZERO, MAIN, DATA):
            raise ContainerError('unknown section type %d' % kind)
        if kind == ZERO:
            zeroed.append({'name': 'zero%d' % len(zeroed), 'address': dst, 'offset': None, 'length': size, 'kind': 'zero'})
            continue
        start = src - FLASH_TOP
        if not MODULE_BASE <= start < end:
            raise ContainerError('section source %#x is outside the modules' % start)
        stem = {MAIN: 'main', DATA: 'data', COPY: 'copy'}[kind]
        names[stem] = names.get(stem, 0) + 1
        name = stem if stem == 'main' and names[stem] == 1 else '%s%d' % (stem, names[stem])
        checks = []
        if kind == COPY:
            if start + size > end:
                raise ContainerError('copied section runs past the modules')
            body, packed, compression = flash[start:start + size], size, 'none'
        else:
            body, used = bpe.decompress(flash[start:], size)
            packed, compression = used, 'bpe'
            # the next module starts on the next 4-byte boundary after the packed bytes
            nxt = min([s for s in sources if s > start] + [end])
            gap = nxt - (start + used)
            checks.append(Check('visws-packed-end', 0 <= gap <= 3, '' if 0 <= gap <= 3 else 'next module is %d bytes past the packed end' % gap))
        seg = Segment(name, body, base + start, packed, compression, 'flat', load=dst,
                      entry=entry if dst == entry else None, checks=checks)
        seg.regions.append({'name': name, 'address': dst, 'offset': 0, 'length': len(body), 'kind': 'code' if kind == MAIN else 'data'})
        out.append(seg)
    if not out:
        raise ContainerError('no sections')
    out[0].regions += zeroed       # zero-filled sections hold no bytes, so they ride on the first segment
    covered = flash[:end]
    total = sum(struct.unpack_from('<%dI' % (len(covered) // 4), covered)) & 0xffffffff if len(covered) % 4 == 0 else None
    out[0].checks.append(Check('visws-table-word-sum', total == 0, '' if total == 0 else 'sum is %s' % ('%#x' % total if total is not None else 'not a whole number of words')))
    return out, None

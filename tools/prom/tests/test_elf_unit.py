#!/usr/bin/env python3
"""An ELF file that is a whole segment: its entry starts a routine and its headers hold no code. MIPS words assembled here (no SGI bytes or text).

Run: python3 tools/prom/tests/test_elf_unit.py
"""
import os
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom import analyze  # noqa: E402
from prom.symbols import binary, code_document, source, units  # noqa: E402
from test_bounds import NOP, T0, addiu, pop, push  # noqa: E402


def elf(entry_at, body, notes=0x20):
    """A big-endian 64-bit ELF file whose one loadable segment holds the whole file at VA: header, two program headers, a
    note-like segment (notes bytes), then body."""
    va = 0xc000000011c00000
    table = 0x40 + 2 * 56
    code = table + notes
    head = b'\x7fELF\x02\x02\x01' + bytes(9) + struct.pack('>HHIQQQIHHHHHH', 2, 8, 1, va + code + entry_at, 0x40, 0, 0, 0x40, 56, 2, 0x40, 0, 0)
    note = struct.pack('>IIQQQQQQ', 0x70000002, 4, table, va + table, va + table, notes, notes, 8)
    load = struct.pack('>IIQQQQQQ', 1, 5, 0, va, va, code + len(body), code + len(body), 0x1000)
    return head + load + note + bytes(notes) + body, code


class ElfHead(unittest.TestCase):
    def test_an_elf_files_headers_are_no_code_and_its_entry_starts_a_routine(self):
        words = [addiu(T0, T0, 1), *[NOP] * 3, *push(), *pop(), *push(), *pop(), NOP]
        body = struct.pack('>%dI' % len(words), *words)
        blob, code = elf(0, body)
        an = analyze(struct.pack('>%dI' % 27, *[*push(), *pop()] * 3, *[NOP] * 12))
        an.segments[0].data = blob
        (unit, _), = units(an, True)
        self.assertEqual((unit.base, unit.entry, unit.code), (0xc000000011c00000, code, [(code, len(blob))]))
        img = binary.Image(unit, True)
        funcs = binary.analyse(img, binary.find_functions(img, [e for e in [unit.entry] if e is not None]))
        self.assertEqual(funcs[0].start, code)
        self.assertFalse([f for f in funcs if f.start < code])

    def test_a_file_that_does_not_start_at_its_load_has_no_headers_to_skip(self):
        blob, code = elf(0, bytes(48))
        an = analyze(struct.pack('>%dI' % 27, *[*push(), *pop()] * 3, *[NOP] * 12))
        an.segments[0].data = blob[:0x40] + struct.pack('>IIQQQQQQ', 1, 5, 0x100, 0xc000000011c00000, 0, 16, 16, 0x1000) + blob[0x78:0x100] + bytes(16)
        (unit, _), = units(an, True)
        self.assertIsNone(unit.code)


def payload(table):
    """A writable, executable ELF file as promkit unpacks one: three routines and a jump stub, then data and bss. With
    table, section headers for .text, .rodata and .bss follow the loaded bytes."""
    va = 0xc000000011c00000
    head = 0x40 + 56
    words = [*push(), *pop(), *push(), *pop(), *push(), *pop(), 0x00400008, NOP]      # ... jr v0
    text = struct.pack('>%dI' % len(words), *words)
    text += bytes(-(head + len(text)) % 16)
    body = text + struct.pack('>4I', 0xc0000000, 0x11c00000, 0xc0000000, 0x11c00040)
    size = head + len(body)
    names = b'\0.text\0.rodata\0.bss\0.shstrtab\0'
    shoff = size + len(names) if table else 0x100000
    blob = (b'\x7fELF\x02\x02\x01' + bytes(9)
            + struct.pack('>HHIQQQIHHHHHH', 2, 8, 1, va + head, 0x40, shoff, 0, 0x40, 56, 1, 0x40, 5, 4)
            + struct.pack('>IIQQQQQQ', 1, 7, 0, va, va, size, size + 0x80, 0x1000) + body)
    if table:
        blob += names
        for n, t, flags, at, length in ((0, 0, 0, 0, 0), (1, 1, 6, head, len(text)), (7, 1, 2, head + len(text), 16),
                                        (15, 8, 3, size, 0x80), (20, 3, 0, 0, len(names))):
            off = size if t == 3 else at
            blob += struct.pack('>IIQQQQIIQQ', n, t, flags, va + at if flags else 0, off, length, 0, 0, 1, 0)
    return blob, head, head + len(text)


class ElfPayload(unittest.TestCase):
    def regions(self, table):
        blob, head, end = payload(table)
        an = analyze(struct.pack('>%dI' % 27, *[*push(), *pop()] * 3, *[NOP] * 12))
        an.segments[0].data = blob
        doc, stats = code_document(an, 'x', source.Index().finish(), '')
        last = doc['functions'][-1]
        self.assertEqual(int(last['address']['address'], 16) + int(last['size'], 16) - 0xc000000011c00000, end)
        got = [(r['kind'], r.get('name'), r['address'] - 0xc000000011c00000, r['length']) for r in stats[0]['kinds']]
        return got, head, end, len(blob)

    def test_without_section_headers_code_ends_after_the_last_stub_and_memory_past_the_file_is_bss(self):
        got, head, end, size = self.regions(False)
        self.assertEqual(got, [('data', None, 0, head), ('code', None, head, end - head),
                               ('data', None, end, size - end), ('zero', 'bss', size, 0x80)])

    def test_section_headers_give_the_regions_by_name(self):
        got, head, end, _ = self.regions(True)
        self.assertEqual(got, [('code', '.text', head, end - head), ('readonly', '.rodata', end, 16),
                               ('zero', '.bss', end + 16, 0x80)])


EXTRA = [*push(), *pop(), *push(), *pop(), *[NOP] * 4]       # enough returns for the unit to count as code


if __name__ == '__main__':
    unittest.main()

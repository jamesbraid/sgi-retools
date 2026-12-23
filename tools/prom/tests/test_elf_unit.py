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
from prom.symbols import binary, units  # noqa: E402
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


EXTRA = [*push(), *pop(), *push(), *pop(), *[NOP] * 4]       # enough returns for the unit to count as code


if __name__ == '__main__':
    unittest.main()

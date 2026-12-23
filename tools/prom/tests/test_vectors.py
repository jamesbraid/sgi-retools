#!/usr/bin/env python3
"""The vector table at the head of a unit: its slots are vectors, no routine holds them. MIPS words assembled here (no SGI bytes or text).

Run: python3 tools/prom/tests/test_vectors.py
"""
import os
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom import analyze  # noqa: E402
from prom.schema import validate  # noqa: E402
from prom.symbols import binary, code_document, source  # noqa: E402
from test_bounds import BASE, JR_RA, NOP, T0, T1, addiu, assemble, pop, push  # noqa: E402

SLOTS = 6


def table(extra=()):
    """A unit that begins with a j to its reset code, SLOTS j-and-nop slots (the first is that j), a header of words, a
    run of zeros, then the reset code and two routines it calls."""
    slots = [('j', 'reset'), NOP] + [x for k in range(1, SLOTS) for x in (('j', 'one' if k % 2 else 'two'), NOP)]
    return [*slots, 0x61626364, 0x65666768, *[NOP] * 6, ('label', 'reset'), *push(), ('jal', 'one'), NOP, ('jal', 'two'), NOP, *pop(),
            *extra, ('label', 'one'), addiu(T0, T0, 1), JR_RA, NOP, ('label', 'two'), addiu(T1, T1, 2), JR_RA, NOP, *[NOP] * 4]


def doc_of(items, **kw):
    data, at = assemble(items)
    an = analyze(data)
    doc, stats = code_document(an, 'blob.bin', source.Index().finish(), 'test', BASE, alone=True, **kw)
    return an, doc, stats, at


class Vectors(unittest.TestCase):
    def test_a_run_of_jump_and_nop_slots_at_the_head_is_the_vector_table_and_a_shorter_one_is_not(self):
        data, at = assemble(table())
        img = binary.Image(binary.Unit('seg', BASE, data, None), True)
        binary.find_functions(img, [0])
        self.assertEqual([o for o, _ in img.vector_slots], [8 * k for k in range(SLOTS)])
        self.assertEqual(img.vector_slots[0][1], at['reset'])
        short = [('j', 'reset'), NOP, ('j', 'one'), NOP, ('j', 'two'), NOP, 0x61626364, ('label', 'reset'), *push(), *pop(),
                 ('label', 'one'), JR_RA, NOP, ('label', 'two'), JR_RA, NOP]
        img = binary.Image(binary.Unit('seg', BASE, assemble(short)[0], None), True)
        binary.find_functions(img, [0])
        self.assertFalse(img.vector_slots)

    def test_the_code_file_lists_the_slots_as_vectors_and_no_routine_holds_them(self):
        an, doc, _, at = doc_of(table())
        validate(doc)
        self.assertEqual([(int(v['address']['address'], 16) - BASE, v['size']) for v in doc['vectors']], [(8 * k, '0x8') for k in range(SLOTS)])
        self.assertEqual(doc['vectors'][0]['target'], hex(BASE + at['reset']))
        self.assertEqual(doc['vectors'][1]['target'], hex(BASE + at['one']))
        starts = [int(f['address']['address'], 16) - BASE for f in doc['functions']]
        self.assertEqual(starts[:3], [at['reset'], at['one'], at['two']])

    def test_a_unit_with_no_table_has_no_vectors_list(self):
        _, doc, _, _ = doc_of([*push(), *pop(), *push(), *pop(), *push(), *pop(), *[NOP] * 4])
        self.assertNotIn('vectors', doc)


if __name__ == '__main__':
    unittest.main()

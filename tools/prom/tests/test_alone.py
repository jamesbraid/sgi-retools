#!/usr/bin/env python3
"""How a routine map made from the image alone differs from one a corrections file will fix: where routines end and
start, and which bytes are not code. MIPS words assembled here (no SGI bytes or text).

Run: python3 tools/prom/tests/test_alone.py
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom.symbols import binary  # noqa: E402
from test_bounds import A0, BASE, JR_RA, NOP, T0, T1, addiu, assemble, i_type, jr, sltiu  # noqa: E402


def image(items, alone=True):
    data, at = assemble(items)
    return binary.Image(binary.Unit('seg', BASE, data, None), alone), at


def end(img, start=0):
    return binary._end_of(img, start // 4, len(img.words), set()) * 4


class Ends(unittest.TestCase):
    vector = [('label', 'vec'), ('la', T0, 'slot'), i_type(0x23, T0, T1, 0), jr(T1), NOP, ('label', 'slot'), ('word', 'vec'), JR_RA, NOP]

    def test_a_jump_through_a_pointer_at_a_fixed_address_ends_the_routine_it_is_in(self):
        img, at = image(self.vector)
        self.assertEqual(end(img), at['slot'])
        img, at = image(self.vector, alone=False)
        self.assertEqual(end(img), len(img.words) * 4)         # the corrections file's map ran on to the next return

    def test_a_jump_table_switch_keeps_its_cases(self):
        items = [('label', 'a'), sltiu(1, A0, 2), ('b0', 1, 'done'), NOP, ('la', 1, 'table'), i_type(0x23, 1, 2, 0), jr(2), NOP,
                 ('label', 'case0'), addiu(T0, T0, 1), ('b', 'done'), NOP, ('label', 'case1'), addiu(T0, T0, 2),
                 ('label', 'done'), JR_RA, NOP, ('label', 'table'), ('word', 'case0'), ('word', 'case1')]
        img, at = image(items)
        self.assertEqual(end(img), at['table'])


if __name__ == '__main__':
    unittest.main()

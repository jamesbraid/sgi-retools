#!/usr/bin/env python3
"""A code address built as a constant and handed on is an entry. MIPS words assembled here (no SGI bytes or text).

Run: python3 tools/prom/tests/test_built_entries.py
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom.symbols import binary, built_entries  # noqa: E402
from test_bounds import A0, A1, JR_RA, NOP, T0, addiu, unit  # noqa: E402


class BuiltEntries(unittest.TestCase):
    def entries(self, items):
        img, spans, at = unit([*items, *[NOP] * 8], ('a',))
        return built_entries(img, [binary.Func(0, at['end'], (), [], (), 0, False)]), at

    def body(self, before, build):
        return [('label', 'a'), *build, ('jal', 'callee'), NOP, *before, ('label', 'next'), addiu(T0, T0, 1), JR_RA, NOP,
                ('label', 'callee'), JR_RA, NOP, ('label', 'end')]

    def test_an_address_passed_to_a_call_where_nothing_falls_in_is_an_entry(self):
        got, at = self.entries(self.body([('b', 'end'), NOP], [('la', A1, 'next')]))
        self.assertEqual(got, {at['next']})

    def test_an_address_the_code_falls_into_is_no_entry(self):
        got, _ = self.entries(self.body([addiu(A0, A0, 1)], [('la', A1, 'next')]))
        self.assertEqual(got, set())

    def test_an_address_that_is_not_built_is_no_entry(self):
        got, _ = self.entries(self.body([('b', 'end'), NOP], []))
        self.assertEqual(got, set())

    def test_a_slot_of_the_vector_table_is_no_entry(self):
        img, spans, at = unit([*self.body([('b', 'end'), NOP], [('la', A1, 'next')]), *[NOP] * 8], ('a',))
        img.vectors = at['end']
        self.assertEqual(built_entries(img, [binary.Func(0, at['end'], (), [], (), 0, False)]), set())

    def test_an_address_in_a_run_of_data_is_no_entry(self):
        got, _ = self.entries(self.body([('b', 'end'), NOP, 0xffffffff], [('la', A1, 'next')]))
        self.assertEqual(got, set())

    def test_a_delay_slot_is_no_entry(self):
        got, _ = self.entries(self.body([('b', 'end')], [('la', A1, 'next')]))
        self.assertEqual(got, set())

    def test_a_label_a_conditional_branch_reaches_is_no_entry(self):
        items = self.body([('b', 'end'), NOP], [('bnez', T0, 'next'), NOP, ('la', A1, 'next')])
        self.assertEqual(self.entries(items)[0], set())


if __name__ == '__main__':
    unittest.main()

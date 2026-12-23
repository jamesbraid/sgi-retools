#!/usr/bin/env python3
"""The memory a unit uses beyond its own bytes: stacks, constant stores and copied blocks. MIPS words assembled here (no SGI bytes or text).

Run: python3 tools/prom/tests/test_ram.py
"""
import os
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom import analyze  # noqa: E402
from prom.schema import validate  # noqa: E402
from prom.symbols import code_document, ram, source  # noqa: E402
from test_bounds import BASE, NOP, SP, T0, T1, addiu, i_type, lui, pop, push  # noqa: E402
from test_vectors import doc_of  # noqa: E402


EXTRA = [*push(), *pop(), *push(), *pop(), *[NOP] * 4]       # enough returns for the unit to count as code


def sp_for(value):
    return [lui(SP, (value + 0x8000) >> 16), addiu(SP, SP, value)]


class Memory(unittest.TestCase):
    def memory(self, items):
        an, doc, _, at = doc_of(items)
        validate(doc)
        return {(m['kind'], m['low']): m for m in doc.get('memory', [])}, at

    def test_the_window_comes_from_the_top_bits_of_the_address(self):
        self.assertEqual(ram.window(0x80001000), ('kseg0', 'cached by Config'))
        self.assertEqual(ram.window(0xa0001000), ('kseg1', 'uncached'))
        self.assertEqual(ram.window(0x9200000001000000), ('xkphys-2', 'uncached'))
        self.assertEqual(ram.window(0xa800000000104000), ('xkphys-5', 'cached'))
        self.assertEqual(ram.window(0x20000000)[1], 'mapped')

    def test_sp_set_from_a_constant_is_a_stack_that_grows_down_by_the_frames_of_the_direct_calls(self):
        got, at = self.memory([*sp_for(0x80200400), *push(40), ('jal', 'leaf'), NOP, *pop(40), ('label', 'leaf'), *push(16), *pop(16), *EXTRA])
        (s,) = [m for k, m in got.items() if k[0] == 'stack']
        self.assertEqual((s['high'], s['low'], s['sure'], s['sites']), (hex(0x80200400), hex(0x80200400 - 56), True, 1))
        self.assertEqual(s['evidence'], [hex(BASE + 4)])        # the addiu that finishes the value
        self.assertEqual((s['window'], s['cache']), ('kseg0', 'cached by Config'))

    def test_a_small_drop_of_sp_after_the_constant_is_a_frame_and_the_top_is_the_constant(self):
        got, _ = self.memory([lui(SP, 0x8020), *push(24), *pop(24), *EXTRA])
        self.assertEqual([m['high'] for k, m in got.items() if k[0] == 'stack'], [hex(0x80200000)])

    def test_a_constant_in_a_mapped_window_is_not_a_stack(self):
        got, _ = self.memory([lui(SP, 0x2030), *push(24), *pop(24), *EXTRA])
        self.assertFalse([k for k in got if k[0] == 'stack'])

    def test_an_indirect_call_or_a_recursive_one_makes_the_depth_a_lower_bound(self):
        got, _ = self.memory([*sp_for(0x80200000), *push(), ('jal', 'a'), NOP, *pop(), ('label', 'a'), *push(), ('jal', 'a'), NOP, *pop(), *EXTRA])
        self.assertFalse([m for k, m in got.items() if k[0] == 'stack'][0]['sure'])
        got, _ = self.memory([*sp_for(0x80200000), *push(), T0 << 21 | 31 << 11 | 9, NOP, *pop(), *EXTRA])
        self.assertFalse([m for k, m in got.items() if k[0] == 'stack'][0]['sure'])

    def test_stores_to_constant_addresses_make_ranges_and_a_bridged_gap_is_not_sure(self):
        def store(reg, off):
            return i_type(0x2b, reg, 0, off)
        items = [*push(), lui(T0, 0xa000), store(T0, 0x1000), store(T0, 0x1004), store(T0, 0x1040), lui(T1, 0xb800), store(T1, 0), *pop(), *EXTRA]
        got, _ = self.memory(items)
        near = got[('written', hex(0xa0001000))]
        self.assertEqual((near['high'], near['sites'], near['sure']), (hex(0xa0001044), 3, False))
        far = got[('written', hex(0xb8000000))]
        self.assertEqual((far['high'], far['sites'], far['sure'], far['window']), (hex(0xb8000004), 1, True, 'kseg1'))
        self.assertEqual(near['evidence'], [hex(BASE + 4 * k) for k in (3, 4, 5)])

    def test_a_store_into_the_units_own_bytes_is_not_beyond_it(self):
        got, _ = self.memory([*push(), lui(T0, BASE >> 16), i_type(0x2b, T0, 0, 0x40), *pop(), *EXTRA])
        self.assertFalse([k for k in got if k[0] == 'written'])

    def test_a_block_copied_to_ram_is_a_range_with_the_instructions_that_show_it(self):
        from test_linked import COUNT, build
        data, block, end = build()
        an = analyze(data)
        doc, _ = code_document(an, 'blob.bin', source.Index().finish(), 'test', BASE, alone=True)
        (b,) = [m for m in doc['memory'] if m['kind'] == 'copy-target']
        self.assertEqual((b['low'], b['high'], b['sure'], b['sites']), (hex(0xa0004000), hex(0xa0004000 + end - block), True, 2))
        self.assertEqual(len(b['evidence']), 2)

    def test_two_runs_give_the_same_ranges(self):
        items = [*sp_for(0x80200400), *push(40), *pop(40), *EXTRA]
        self.assertEqual(doc_of(items)[1]['memory'], doc_of(items)[1]['memory'])


if __name__ == '__main__':
    unittest.main()

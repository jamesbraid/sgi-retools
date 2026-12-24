#!/usr/bin/env python3
"""Switch tables: a routine compares an index with a limit, scales it, loads an address from an array and jumps through it.
MIPS words assembled here (no SGI bytes or text).

Run: python3 tools/prom/tests/test_jumptables.py
"""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom import build  # noqa: E402
from prom.schema import validate_pointers  # noqa: E402
from prom.symbols import binary, jumptables  # noqa: E402
from test_bounds import A0, BASE, JR_RA, NOP, T0, T1, addiu, assemble, daddu, i_type, jr, main_calling, pop, push, sltiu  # noqa: E402

SLL2 = lambda rd, rt: rt << 16 | rd << 11 | 2 << 6        # noqa: E731


def image(limit=3, wild=False):
    items = [*main_calling('sw', 'other'),
             ('label', 'sw'), sltiu(T1, A0, limit), ('b0', T1, 'dflt'), NOP,
             SLL2(T1, A0), ('la', T0, 'tab'), *daddu(T0, T0, T1), i_type(0x23, T0, T0, 0), jr(T0), NOP,
             ('label', 'c0'), addiu(2, 0, 10), JR_RA, NOP,
             ('label', 'c1'), addiu(2, 0, 11), JR_RA, NOP,
             ('label', 'c2'), addiu(2, 0, 12), JR_RA, NOP,
             ('label', 'dflt'), addiu(2, 0, 0), JR_RA, NOP,
             ('label', 'other'), *push(), addiu(T0, T0, 1), *pop(),
             *[NOP] * 8,
             ('label', 'tab'), ('word', 'c0'), ('word', 'c1'), ('word', 'other' if wild else 'c2'), ('word', 'other')]
    return assemble(items)


def run(**kw):
    data, at = image(**kw)
    out, rep = build.build(data, 'blob.img', None, [], None)
    return json.loads(out['blob.img.pointers.json']), json.loads(out['blob.img.code.json']), at, rep


def limits(items):
    """The entry counts dispatches() finds in the words of items, all of them taken as executed."""
    data, _ = assemble(items)
    img = binary.Image(binary.Unit('seg', BASE, data, None))
    n = len(data) // 4
    return [t[1] for t in jumptables.dispatches(img, 0, n, set(range(n)), True)]


def dsll32(rd, rt): return rt << 16 | rd << 11 | 0x3c
def dsrl32(rd, rt): return rt << 16 | rd << 11 | 0x3e
def dsrl(rd, rt, k): return rt << 16 | rd << 11 | k << 6 | 0x3a
def dsll(rd, rt, k): return rt << 16 | rd << 11 | k << 6 | 0x38


LD = lambda rt, base: i_type(0x37, base, rt, 0)        # noqa: E731


class Dispatch(unittest.TestCase):
    def test_an_index_zero_extended_by_dsll32_and_scaled_by_dsrl_29_keeps_its_limit(self):
        items = [dsll32(T1, A0), dsrl32(2, T1), sltiu(2, 2, 3), dsrl(T1, T1, 29), ('la', T0, 'tab'), *daddu(T0, T0, T1),
                 LD(T0, T0), jr(T0), NOP, ('label', 'tab'), 0]
        self.assertEqual(limits(items), [3])

    def test_a_case_that_loops_back_to_the_head_does_not_lose_the_limit_below_it(self):
        items = [addiu(A0, 0, 0), ('label', 'head'), addiu(2, A0, 0), sltiu(T1, 2, 3), ('b0', T1, 'head'), dsll(2, 2, 3), ('la', T0, 'tab'),
                 *daddu(T0, T0, 2), LD(T0, T0), jr(T0), NOP,
                 addiu(A0, A0, 1), ('b0', 0, 'head'), NOP, ('label', 'tab'), 0]
        self.assertEqual(limits(items), [3])


class Switch(unittest.TestCase):
    def test_a_table_bounded_by_the_compare_gives_a_sure_row_per_entry_inside_the_routine(self):
        rows, _, at, _ = run()
        validate_pointers(rows)
        mine = [r for r in rows if r['address'] >= hex(BASE + at['tab'])]
        self.assertEqual([(r['address'], r['target'], r['target_kind'], r['target_row'], r['sure']) for r in mine],
                         [(hex(BASE + at['tab'] + 4 * k), hex(BASE + at[c]), 'label', hex(BASE + at['sw']), True)
                          for k, c in enumerate(('c0', 'c1', 'c2'))])
        self.assertRegex(mine[1]['why'], r'^entry 2 of 3 of the switch table at 0x[0-9a-f]+ that code at 0x[0-9a-f]+ indexes and jumps through$')

    def test_the_table_is_one_array_of_pointers_in_the_data_rows(self):
        _, code, at, _ = run()
        row = next(r for r in code['data'] if r['address']['address'] == hex(BASE + at['tab']))
        self.assertEqual((row['type'], row['size']), ('void *[3]', '0xc'))

    def test_a_limit_that_reaches_an_entry_outside_the_routine_refuses_the_table(self):
        rows = run(limit=4)[0]
        self.assertEqual([r for r in rows if r['target_kind'] == 'label'], [])

    def test_an_entry_that_is_another_routine_makes_the_whole_table_refused(self):
        rows = run(wild=True)[0]
        self.assertEqual([r for r in rows if r['target_kind'] == 'label'], [])

    def test_a_jump_through_a_loaded_address_with_no_compare_is_not_a_table(self):
        items = [*main_calling('sw'),
                 ('label', 'sw'), SLL2(T1, A0), ('la', T0, 'tab'), *daddu(T0, T0, T1), i_type(0x23, T0, T0, 0), jr(T0), NOP,
                 ('label', 'c0'), JR_RA, NOP, *[NOP] * 8, ('label', 'tab'), ('word', 'c0'), ('word', 'c0')]
        data, _ = assemble(items)
        out, _ = build.build(data, 'blob.img', None, [], None)
        self.assertEqual([r for r in json.loads(out['blob.img.pointers.json']) if r['target_kind'] == 'label'], [])

    def test_two_runs_write_the_same_bytes(self):
        data, _ = image()
        a = build.build(data, 'blob.img', None, [], None)[0]['blob.img.pointers.json']
        self.assertEqual(a, build.build(data, 'blob.img', None, [], None)[0]['blob.img.pointers.json'])


if __name__ == '__main__':
    unittest.main()

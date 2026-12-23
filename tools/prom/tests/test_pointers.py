#!/usr/bin/env python3
"""The pointers promkit build finds in an image's data: sure with a table or a use by code, doubtful otherwise. MIPS
words assembled here (no SGI bytes or text).

Run: python3 tools/prom/tests/test_pointers.py
"""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom import analyze, build  # noqa: E402
from prom.schema import SchemaError, validate_pointers  # noqa: E402
from prom.symbols import pointers  # noqa: E402
from test_bounds import BASE, JR_RA, NOP, T0, T1, addiu, assemble, i_type, lw, main_calling, pop, push  # noqa: E402

T9 = 25
JALR_T9 = T9 << 21 | 31 << 11 | 9
S1 = 17


def image():
    items = [*main_calling('a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k'),
             ('label', 'a'), *push(), addiu(T0, T0, 1), ('label', 'a_mid'), addiu(T0, T0, 2), *pop(),
             ('label', 'b'), *push(), addiu(T0, T0, 3), *pop(),
             ('label', 'c'), *push(), addiu(T0, T0, 4), *pop(),
             ('label', 'd'), *push(), addiu(T0, T0, 5), *pop(),
             ('label', 'e'), *push(), ('la', T0, 'slot'), lw(T9, 0, T0), JALR_T9, NOP, *pop(),
             ('label', 'f'), *push(), ('la', 8, 'text'), i_type(0x24, 8, 9, 0), *pop(),
             ('label', 'g'), *push(), ('la', T0, 'lit'), lw(T9, 0, T0), JALR_T9, NOP, ('b', 'g_end'), NOP, ('label', 'lit'), ('word', 'b'),
             ('label', 'g_end'), *pop(),
             ('label', 'h'), *push(), ('la', T0, 'lit2'), lw(9, 0, T0), ('b', 'h_end'), NOP, ('label', 'lit2'), ('word', 'c'),
             ('label', 'h_end'), *pop(),
             ('label', 'i'), *push(), ('la', S1, 'walk'), ('label', 'i_loop'), lw(T9, 0, S1), JALR_T9, NOP, addiu(S1, S1, 8), ('b', 'i_loop'), NOP, *pop(),
             ('label', 'j'), *push(), ('la', T0, 'lit3'), lw(9, 0, T0), ('b', 'j_end'), NOP, ('label', 'lit3'), ('word', 'text'),
             ('label', 'j_end'), *pop(),
             ('label', 'k'), *push(), ('la', T1, 'walk2'), ('bnez', T0, 'k_set'), NOP, ('b', 'k_end'), NOP,
             ('label', 'k_set'), addiu(S1, T1, 0), ('label', 'k_loop'), lw(T9, 4, S1), JALR_T9, NOP, addiu(S1, S1, 12), ('b', 'k_loop'), NOP,
             ('label', 'k_end'), *pop(),
             *[NOP] * 8,
             ('label', 'table'), ('word', 'a'), ('word', 'b'), ('word', 'c'), 0, 0,
             ('label', 'lone'), ('word', 'd'), *[0] * 18,
             ('label', 'pair'), ('word', 'b'), ('word', 'text'), *[0] * 18,
             ('label', 'slot'), ('word', 'b'), *[0] * 18,
             ('label', 'walk'), ('word', 'b'), 0, ('word', 'd'), 0, 0, 0, *[0] * 18,
             ('label', 'walk2'), 0, ('word', 'b'), 0, 0, ('word', 'd'), 0, 0, 0, 0, *[0] * 18,
             ('label', 'recs'), ('word', 'a'), 0, ('word', 'b'), 0, 0, ('word', 'c'), 0, *[0] * 18,
             ('label', 'middle'), ('word', 'a_mid'), 0, 0,
             ('label', 'plain'), 0x00000040, BASE + 0x1000000, 0x1fc00000 + 8, 0,
             ('label', 'text'), 0x68656c6c, 0x6f20776f, 0x726c6400, 0]
    data, at = assemble(items)
    return data, at


def run():
    data, at = image()
    out, rep = build.build(data, 'blob.img', None, [], None)
    rows = json.loads(out['blob.img.pointers.json'])
    return rows, at, rep, json.loads(out['blob.img.code.json'])


class Pointers(unittest.TestCase):
    def setUp(self):
        self.rows, self.at, self.rep, self.code = run()
        self.by = {int(r['address'], 16): r for r in self.rows}

    def row(self, label):
        return self.by[BASE + self.at[label]]

    def test_a_table_of_routine_pointers_is_sure_and_says_which_entry(self):
        for n, label in enumerate(('table', 'table+4', 'table+8'), 1):
            at = BASE + self.at['table'] + 4 * (n - 1)
            r = self.by[at]
            self.assertEqual((r['sure'], r['target_kind'], r['width'], r['in_code']), (True, 'routine', 4, False))
            self.assertIn('entry %d of 3 routine pointers 4 bytes apart' % n, r['why'])
        self.assertEqual(self.by[BASE + self.at['table']]['target'], hex(BASE + self.at['a']))
        self.assertEqual(self.by[BASE + self.at['table']]['target_row'], hex(BASE + self.at['a']))

    def test_a_pointer_that_code_loads_and_calls_through_is_sure_without_a_table(self):
        r = self.row('slot')
        self.assertEqual((r['sure'], r['target'], r['target_kind']), (True, hex(BASE + self.at['b']), 'routine'))
        self.assertRegex(r['why'], r'code at 0x[0-9a-f]+ loads it and calls through it')

    def test_a_lone_value_that_matches_is_doubtful_and_says_what_is_missing(self):
        r = self.row('lone')
        self.assertEqual((r['sure'], r['target'], r['target_kind']), (False, hex(BASE + self.at['d']), 'routine'))
        self.assertIn('no table around it and no code loads it', r['why'])

    def test_a_pointer_into_a_data_row_names_the_row_and_a_pair_is_not_a_table(self):
        r = self.by[BASE + self.at['pair'] + 4]
        self.assertEqual((r['sure'], r['target_kind'], r['target_row']), (False, 'data', hex(BASE + self.at['text'])))
        self.assertIn('run of two', r['why'])

    def test_a_literal_pool_word_among_the_instructions_is_listed_only_because_code_loads_it(self):
        used, idle = self.row('lit'), self.row('lit3')
        self.assertEqual((used['in_code'], used['sure'], used['target']), (True, True, hex(BASE + self.at['b'])))
        self.assertEqual((idle['in_code'], idle['sure'], idle['target_kind']), (True, False, 'data'))
        self.assertIn('loaded by code at', idle['why'])
        self.assertEqual({r['address'] for r in self.rows if r['in_code']}, {used['address'], idle['address'], self.row('lit2')['address']})

    def test_a_loaded_word_that_is_exactly_a_routine_start_is_sure_with_no_call_through_it(self):
        r = self.row('lit2')
        self.assertEqual((r['sure'], r['target_kind']), (True, 'routine'))
        self.assertRegex(r['why'], r'code at 0x[0-9a-f]+ loads it and its value is a routine start')

    def test_the_entries_of_a_table_a_stepping_pointer_walks_are_sure_up_to_the_first_that_is_not_a_pointer(self):
        first, second = self.row('walk'), self.by[BASE + self.at['walk'] + 8]
        for r in (first, second):
            self.assertEqual(r['sure'], True)
            self.assertRegex(r['why'], r'loads it through a pointer that starts at 0x[0-9a-f]+ and steps 8 bytes, and calls through it')
        self.assertEqual(first['why'][first['why'].index('starts'):], second['why'][second['why'].index('starts'):])

    def test_a_walked_table_is_found_when_a_branch_that_is_the_only_way_in_sets_the_register_up(self):
        for k, name in enumerate(('b', 'd')):
            r = self.by[BASE + self.at['walk2'] + 4 + 12 * k]
            self.assertEqual((r['sure'], r['target']), (True, hex(BASE + self.at[name])))
            self.assertRegex(r['why'], r'steps 12 bytes, and calls through it')

    def test_routine_pointers_in_records_of_different_widths_are_sure_when_three_lie_within_64_bytes(self):
        for k, (off, name) in enumerate(((0, 'a'), (8, 'b'), (20, 'c')), 1):
            r = self.by[BASE + self.at['recs'] + off]
            self.assertEqual((r['sure'], r['target']), (True, hex(BASE + self.at[name])))
            self.assertIn('entry %d of 3 routine pointers in records at most 64 bytes apart from %s' % (k, hex(BASE + self.at['recs'])), r['why'])

    def test_values_that_are_not_pointers_are_not_listed(self):
        for label in ('middle', 'plain'):
            for k in range(4):
                self.assertNotIn(BASE + self.at[label] + 4 * k, self.by, label)

    def test_a_value_inside_a_routine_is_counted_and_not_listed(self):
        self.assertEqual(self.rep['pointers_left'], {'inside a routine': 1})

    def test_no_instruction_is_listed_and_every_row_validates(self):
        validate_pointers(self.rows)
        self.assertEqual([r for r in self.rows if int(r['address'], 16) < BASE + self.at['table'] and not r['in_code']], [])
        self.assertEqual([int(r['address'], 16) for r in self.rows], sorted(int(r['address'], 16) for r in self.rows))
        with self.assertRaises(SchemaError):
            validate_pointers([dict(self.rows[0], width=2)])

    def test_two_runs_write_the_same_bytes(self):
        data, _ = image()
        a = build.build(data, 'blob.img', None, [], None)[0]['blob.img.pointers.json']
        b = build.build(data, 'blob.img', None, [], None)[0]['blob.img.pointers.json']
        self.assertEqual(a, b)

    def test_a_map_a_corrections_file_fixes_lists_the_same_pointers(self):
        data, _ = image()
        rows, _ = pointers.find(analyze(data), self.code, alone=False)
        self.assertEqual([(r['address'], r['sure']) for r in rows], [(r['address'], r['sure']) for r in self.rows])


if __name__ == '__main__':
    unittest.main()

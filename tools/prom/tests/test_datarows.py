#!/usr/bin/env python3
"""Data rows from the pointers an image stores to its own data, element types from the bytes and the code's accesses, typed
rows for decoded tables and strings in the gaps. MIPS words assembled here (no SGI bytes or text).

Run: python3 tools/prom/tests/test_datarows.py
"""
import json
import os
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom import build  # noqa: E402
from prom.symbols import binary, datarows  # noqa: E402
from test_bounds import BASE, NOP, T0, T1, addiu, assemble, i_type, lw, main_calling, pop, push  # noqa: E402


def image():
    items = [*main_calling('a', 'b', 'c', 'd'),
             ('label', 'a'), *push(), ('la', T0, 'arr'), lw(9, 4, T0), *pop(),
             ('label', 'b'), *push(), addiu(T0, T0, 1), *pop(),
             ('label', 'c'), *push(), addiu(T0, T0, 2), *pop(),
             ('label', 'd'), *push(), addiu(T0, T0, 3), *pop(),
             *[NOP] * 8,
             ('label', 'ptrs'), ('word', 'v1'), ('word', 'v2'), ('word', 'arr'), 0, 0,
             ('label', 'orphan_ref'), ('word', 'orphan'), 0, 0,
             ('label', 'v1'), 1, 2, 0, 0,
             ('label', 'v2'), 0x68656c6c, 0x6f000000,
             ('label', 'arr'), 0x01010101, 0x02020202, 0x03030303, 0x04040404,
             ('label', 'pool'), 0x61626364, 0x65660000, 0x67686900, 0,
             ('label', 'orphan'), 0x05050505, 0, 0, 0]
    data, at = assemble(items)
    return data, at


def long_target():
    """A pointer pair at data with more bytes after the second target than one row takes."""
    items = [*main_calling('a', 'b', 'c', 'd'),
             *[x for n, f in enumerate('abcd') for x in (('label', f), *push(), addiu(T0, T0, n), *pop())],
             *[NOP] * 8,
             ('label', 'ptrs'), ('word', 'short'), ('word', 'long'), ('word', 'short'), 0,
             ('label', 'short'), 1, 2,
             ('label', 'long'), *[0x01010101] * (datarows.CAP // 4 + 8)]
    return assemble(items)


def run():
    data, at = image()
    out, rep = build.build(data, 'blob.img', None, [], None)
    return json.loads(out['blob.img.code.json']), json.loads(out['blob.img.pointers.json']), at, rep


class Rows(unittest.TestCase):
    def setUp(self):
        self.code, self.ptrs, self.at, self.rep = run()
        self.rows = {int(r['address']['address'], 16): r for r in self.code['data']}

    def test_a_run_of_pointers_to_data_is_sure_and_each_target_gets_a_row_up_to_the_next_one(self):
        by = {int(r['address'], 16): r for r in self.ptrs}
        for n, label in enumerate(('ptrs', 'ptrs+4', 'ptrs+8'), 1):
            r = by[BASE + self.at['ptrs'] + 4 * (n - 1)]
            self.assertEqual((r['sure'], r['target_kind']), (True, 'data'))
            self.assertIn('entry %d of 3 data pointers 4 bytes apart' % n, r['why'])
        for label, size in (('v1', 0x10), ('v2', 6)):
            r = self.rows[BASE + self.at[label]]
            self.assertEqual((int(r['size'], 16), r['name_kind']), (size, 'placeholder'), label)
            self.assertEqual(by[BASE + self.at['ptrs'] + 4 * ('v1', 'v2').index(label)]['target_row'], hex(BASE + self.at[label]))

    def test_a_row_is_typed_by_its_bytes_and_the_widths_the_code_reads(self):
        self.assertEqual(self.rows[BASE + self.at['v2']]['type'], 'char[6]')
        self.assertEqual(self.rows[BASE + self.at['arr']]['type'], 'unsigned int')      # its first word is a pointer target and the routine loads the next

    def test_a_lone_pointer_to_data_no_row_covers_is_not_listed_and_is_counted(self):
        self.assertNotIn(hex(BASE + self.at['orphan_ref']), {r['address'] for r in self.ptrs})
        self.assertNotIn(BASE + self.at['orphan'], self.rows)
        self.assertEqual(self.rep['pointers_left'].get('at no data row'), 1)

    def test_zeros_nothing_points_at_get_a_byte_row_of_their_own(self):
        pad = BASE + self.at['ptrs'] - 32
        self.assertEqual((self.rows[pad]['type'], self.rows[pad]['size']), ('unsigned char[32]', '0x20'))

    def test_a_string_in_a_gap_gets_a_row(self):
        r = self.rows[BASE + self.at['pool']]
        self.assertEqual((r['type'], r['size']), ('char[7]', '0x7'))


class Types(unittest.TestCase):
    def img(self, words, base=0x80100000):
        data = struct.pack('>%dI' % len(words), *words)
        return binary.Image(binary.Unit('seg', base, data, None))

    def test_text_is_char_and_aligned_words_are_ints_only_with_evidence(self):
        img = self.img([0x68656c6c, 0x6f000000, 0x11223344, 0x55667788])
        self.assertEqual(datarows.infer(img, img.base, 8, set(), set()), 'char[8]')
        self.assertEqual(datarows.infer(img, img.base + 8, 8, set(), set()), 'unsigned char[8]')
        self.assertEqual(datarows.infer(img, img.base + 8, 8, {4}, set()), 'unsigned int[2]')
        self.assertEqual(datarows.infer(img, img.base + 8, 8, {2}, set()), 'unsigned short[4]')
        self.assertEqual(datarows.infer(img, img.base + 8, 4, set(), set()), 'unsigned int')

    def test_a_row_whose_nonzero_words_are_all_sure_pointers_is_a_pointer_array(self):
        img = self.img([0x80100000, 0, 0x80100004, 0x11223344])
        self.assertEqual(datarows.infer(img, img.base, 12, set(), {img.base, img.base + 8}), 'void *[3]')
        self.assertEqual(datarows.infer(img, img.base, 16, set(), {img.base, img.base + 8}), 'unsigned int[4]')

    def test_strings_in_a_gap_start_at_a_word_or_after_a_nul(self):
        img = self.img([0x61626364, 0x65000000, 0x00686900, 0x12345678, 0x6f6b6179, 0x00000000])
        self.assertEqual(datarows._strings(img, img.base, img.base + 24, ()),
                         [(img.base, 6), (img.base + 16, 5)])


class Gaps(unittest.TestCase):
    def img(self, words, base=0x80100000):
        return binary.Image(binary.Unit('seg', base, struct.pack('>%dI' % len(words), *words), None))

    def test_a_run_of_zero_words_is_a_row_only_from_sixteen_bytes_and_on_word_boundaries(self):
        img = self.img([1, 0, 0, 0, 0, 2, 0, 0, 0, 3])
        self.assertEqual(datarows._zeros(img, img.base, img.base + 40), [(img.base + 4, 16)])
        self.assertEqual(datarows._zeros(img, img.base + 2, img.base + 40), [(img.base + 4, 16)])

    def test_consecutive_pointer_slots_make_one_array_and_a_gap_starts_another(self):
        self.assertEqual(datarows._runs([8, 12, 16, 32], 4), [(8, 3), (32, 1)])

    def test_the_gaps_are_what_no_row_covers(self):
        self.assertEqual(datarows._gaps([(8, 12), (4, 10)], 0, 20), [(0, 4), (12, 20)])


def tables_image():
    """A routine that takes the addresses of three tables and loads words from the first two, a byte from the third, and
    a fourth table nothing loads from that abuts the second; then text."""
    items = [*main_calling('a', 'b', 'c', 'd'),
             ('label', 'a'), *push(), ('la', T0, 'one'), lw(9, 0, T0), lw(9, 12, T0), ('la', T0, 'two'), lw(9, 4, T0), lw(9, 8, T0),
             ('la', T0, 'mixed'), lw(9, 0, T0), i_type(0x20, T0, 9, 4), ('la', T0, 'quiet'), ('la', T0, 'text'), *pop(),
             ('label', 'b'), *push(), addiu(T1, T1, 1), *pop(),
             ('label', 'c'), *push(), addiu(T1, T1, 2), *pop(),
             ('label', 'd'), *push(), addiu(T1, T1, 3), *pop(),
             *[NOP] * 8,
             ('label', 'one'), 0x7400000a, 0x74aaaa88, 0, 0x7500002a,
             ('label', 'two'), 0x75554555, 0x74000155, 0, 0x7400004d,
             ('label', 'quiet'), 0x76a8f888, 0x7714ff04, 0x78620f42,
             ('label', 'mixed'), 0x01020304, 0x05060708, 0x090a0b0c,
             ('label', 'text'), 0x68656c6c, 0x6f000000, 0]
    return assemble(items)


class WordTables(unittest.TestCase):
    def setUp(self):
        data, self.at = tables_image()
        out, _ = build.build(data, 'blob.img', None, [], None)
        self.rows = {int(r['address']['address'], 16): r for r in json.loads(out['blob.img.code.json'])['data']}

    def test_every_byte_of_a_table_the_code_loads_as_words_is_in_a_word_row_and_so_is_an_untouched_one_that_abuts_it(self):
        for label, end in (('one', 'two'), ('two', 'quiet'), ('quiet', 'mixed')):
            r = self.rows[BASE + self.at[label]]
            self.assertEqual((r['type'], int(r['size'], 16)), ('unsigned int[%d]' % ((self.at[end] - self.at[label]) // 4), self.at[end] - self.at[label]), label)

    def test_a_table_loaded_at_two_widths_or_holding_text_is_not_made_words(self):
        self.assertNotEqual(self.rows[BASE + self.at['mixed']]['type'], 'unsigned int[3]')
        self.assertEqual(self.rows[BASE + self.at['text']]['type'], 'char[6]')

    def test_bytes_that_read_as_text_are_not_a_string_inside_a_word_table(self):
        self.assertFalse([a for a, r in self.rows.items() if r['type'].startswith('char[') and BASE + self.at['one'] <= a < BASE + self.at['mixed']])


class Limits(unittest.TestCase):
    def test_a_row_cut_at_the_limit_is_reported_with_the_bytes_past_it(self):
        _, rep = build.build(long_target()[0], 'blob.img', None, [], None)
        self.assertEqual((rep['pointers_left']['rows cut at 256 bytes'], rep['pointers_left']['bytes past a cut row']), (1, 32))

    def test_a_loaded_table_over_the_limit_is_reported_and_not_made_words(self):
        base, n = 0x80100000, datarows.MAX_TABLE + 16
        img = binary.Image(binary.Unit('seg', base, b'\1' * n, None))
        over = []
        self.assertEqual(datarows.word_tables(img, [], {base: {4}, base + 4: {4}}, [base], base + n, over), [])
        self.assertEqual(over, [n])


class Refit(unittest.TestCase):
    BASE = 0xc000000011c00000

    def refit(self, extra=()):
        img = type('Img', (), {'base': self.BASE, 'data': struct.pack('>4I', 0xc0000000, 0x11c00100, 0, 0)})()
        unit = type('Unit', (), {'segment': 'seg'})()
        doc = {'data': [{'address': {'segment': 'seg', 'address': '0x%x' % self.BASE}, 'size': '0x2', 'type': 'unsigned char[2]',
                         'name': 'data_x', 'name_kind': 'placeholder'}, *extra]}
        datarows.refit(doc, [(unit, img)], {}, [{'segment': 'seg', 'sure': True, 'width': 8, 'address': '0x%x' % self.BASE}])
        return doc['data']

    def test_a_row_shorter_than_the_sure_pointer_it_starts_grows_to_the_pointer(self):
        self.assertEqual([(r['type'], r['size']) for r in self.refit()], [('void *', '0x8')])

    def test_it_stays_when_another_row_starts_inside_the_pointer(self):
        other = {'address': {'segment': 'seg', 'address': '0x%x' % (self.BASE + 4)}, 'size': '0x4', 'type': 'unsigned int',
                 'name': 'data_y', 'name_kind': 'placeholder'}
        self.assertEqual(self.refit([other])[0]['size'], '0x2')


class FitPointers(unittest.TestCase):
    BASE = 0xc000000011c00000

    def fit(self, words, typ, ptrs, start=0):
        data = b''.join(struct.pack('>I', w) for w in words)
        img = type('Img', (), {'base': self.BASE, 'data': data})()
        return datarows.fit_pointers(img, self.BASE + start, len(data) - start, typ, {self.BASE + p for p in ptrs})

    def test_a_row_of_pointers_and_other_words_splits_at_the_pointers(self):
        got = self.fit([0, 0x10, 0, 0x20, 5, 6, 0, 0x30], 'unsigned int[8]', [0, 8, 24])
        self.assertEqual(got, [(self.BASE, 16, 'void *[2]'), (self.BASE + 16, 8, 'unsigned int[2]'), (self.BASE + 24, 8, 'void *')])

    def test_a_zero_slot_between_two_pointers_joins_them_and_one_at_the_edge_does_not(self):
        got = self.fit([0, 0x10, 0, 0, 0, 0x20, 0, 0], 'unsigned int[8]', [0, 16])
        self.assertEqual(got, [(self.BASE, 24, 'void *[3]'), (self.BASE + 24, 8, 'unsigned int[2]')])
        self.assertEqual(self.fit([0, 0, 0, 0x20], 'unsigned int[4]', [8]), [(self.BASE, 8, 'unsigned int[2]'), (self.BASE + 8, 8, 'void *')])

    def test_a_row_that_starts_off_a_slot_keeps_its_head_as_words(self):
        got = self.fit([5, 7, 0, 0x10, 9], 'unsigned int[4]', [8], start=4)
        self.assertEqual(got, [(self.BASE + 4, 4, 'unsigned int'), (self.BASE + 8, 8, 'void *'), (self.BASE + 16, 4, 'unsigned int')])

    def test_rows_without_a_sure_pointer_or_of_wide_or_text_elements_are_left_alone(self):
        self.assertIsNone(self.fit([1, 2, 3, 4], 'unsigned int[4]', []))
        self.assertIsNone(self.fit([0, 0x10, 0, 0x20], 'unsigned long long[2]', [0, 8]))
        self.assertIsNone(self.fit([0, 0x10, 0, 0x20], 'char[16]', [0, 8]))


if __name__ == '__main__':
    unittest.main()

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
from test_bounds import BASE, NOP, T0, addiu, assemble, lw, main_calling, pop, push  # noqa: E402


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


if __name__ == '__main__':
    unittest.main()

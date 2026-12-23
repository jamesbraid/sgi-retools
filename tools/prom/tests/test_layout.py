#!/usr/bin/env python3
"""The kind of each stretch of a segment: code, vectors or data, from the routines and slots found. MIPS words assembled here (no SGI bytes or text).

Run: python3 tools/prom/tests/test_layout.py
"""
import os
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom import ghidra_plan, schema  # noqa: E402
from prom.model import document  # noqa: E402
from prom.schema import validate  # noqa: E402
from prom.symbols import binary, kinds_by_segment, layout  # noqa: E402
from test_bounds import BASE, NOP, assemble, pop, push  # noqa: E402
from test_vectors import SLOTS, doc_of, table  # noqa: E402


class Kinds(unittest.TestCase):
    def test_the_segment_is_split_into_vectors_code_and_data(self):
        an, doc, stats, at = doc_of(table())
        got = kinds_by_segment(stats)[an.segments[0].name]
        self.assertEqual([(r['kind'], r['offset'], r['length']) for r in got],
                         [('vectors', 0, 8 * SLOTS), ('data', 8 * SLOTS, at['reset'] - 8 * SLOTS), ('code', at['reset'], at['two'] + 12 - at['reset']),
                          ('data', at['two'] + 12, 16)])
        self.assertTrue(all(r['address'] == BASE + r['offset'] for r in got))

    def test_a_short_gap_of_zeros_between_two_routines_is_padding_and_part_of_the_code(self):
        data, at = assemble([*push(), *pop(), NOP, NOP, *push(), *pop(), *[NOP] * 20, 0x61626364, 0x65666768])
        img = binary.Image(binary.Unit('seg', BASE, data, None))
        got = layout.unit_regions(img, [(0, 20), (28, 20)], [], 0)
        self.assertEqual([(r['kind'], r['length']) for r in got], [('code', 48), ('data', 88)])

    def test_the_prom_file_gets_the_regions_but_a_segment_with_regions_of_its_own_keeps_them(self):
        an, doc, stats, at = doc_of(table())
        prom = document(an, 'blob.bin', {0: 's0'}, None, 'x')
        layout.apply(prom, kinds_by_segment(stats))
        validate(prom)
        self.assertEqual([(r['name'], r['kind'], r['grade']) for r in prom['segments'][0]['regions']],
                         [('vectors', 'vectors', 'inferred'), ('data', 'data', 'inferred'), ('code', 'code', 'inferred'), ('data2', 'data', 'inferred')])
        own = document(an, 'blob.bin', {0: 's0'}, None, 'x')
        own['segments'][0]['regions'] = [{'name': 'text', 'address': hex(BASE), 'offset': '0x0', 'length': '0x10', 'kind': 'readonly'}]
        layout.apply(own, kinds_by_segment(stats))
        self.assertEqual([r['name'] for r in own['segments'][0]['regions']], ['text'])

    def test_every_region_kind_the_schema_allows_has_a_permission_in_the_ghidra_plan(self):
        self.assertEqual(set(ghidra_plan.PERMS), set(schema.SCHEMA['$defs']['region']['properties']['kind']['enum']))

    def test_a_block_copied_to_ram_stays_a_region_after_the_kinds(self):
        an, doc, stats, at = doc_of(table())
        prom = document(an, 'blob.bin', {0: 's0'}, None, 'x', {an.segments[0].name: [{'name': 'linked', 'address': 0xa0004000, 'offset': 0x100,
                                                                                         'length': 0x40, 'kind': 'code', 'link_exact': True, 'grade': 'established'}]})
        layout.apply(prom, kinds_by_segment(stats))
        validate(prom)
        names = [r['name'] for r in prom['segments'][0]['regions']]
        self.assertEqual(names, ['vectors', 'data', 'code', 'data2', 'linked'])


if __name__ == '__main__':
    unittest.main()

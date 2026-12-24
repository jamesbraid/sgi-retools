#!/usr/bin/env python3
"""How a routine map made from the image alone differs from one a corrections file will fix: where routines end and
start, and which bytes are not code. MIPS words assembled here (no SGI bytes or text).

Run: python3 tools/prom/tests/test_alone.py
"""
import gzip
import os
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom import analyze  # noqa: E402
from prom.payloads import extents  # noqa: E402
from prom.symbols import binary, corrections, not_code, units  # noqa: E402
from test_symbols import link, sample_blob  # noqa: E402
from test_bounds import A0, BASE, JR_RA, NOP, T0, T1, addiu, assemble, i_type, jr, main_calling, pop, push, sltiu  # noqa: E402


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


class Starts(unittest.TestCase):
    def starts(self, items):
        img, at = image(items)
        return binary.find_functions(img, [0]), at

    def test_a_routine_after_data_and_past_the_last_call_starts_at_its_prologue(self):
        text = [0x61626364] * 6
        items = [*main_calling('a'), ('label', 'a'), *push(), *pop(), *text, NOP, ('label', 'late'), *push(), addiu(T0, T0, 1), *pop(),
                 ('label', 'leaf'), addiu(T1, T1, 1), JR_RA, NOP, *[NOP] * 12]
        got, at = self.starts(items)
        self.assertIn(at['late'], got)
        self.assertIn(at['leaf'], got)

    def test_a_table_after_a_return_starts_no_routine(self):
        items = [*main_calling('a'), ('label', 'a'), *push(), *pop(), ('label', 'table'), *[0x9fc01ec0, 0x74000155] * 40]
        got, at = self.starts(items)
        self.assertIn(at['a'], got)
        self.assertNotIn(at['table'], got)

    def test_zero_padding_names_no_routine(self):
        items = [*main_calling('a'), ('label', 'a'), *push(), *pop(), *[NOP] * 20, JR_RA, NOP]
        got, at = self.starts(items)
        self.assertEqual(got, [0, at['a'], 128])         # the nops in between name nothing

    def test_a_unit_that_begins_with_a_branch_starts_a_routine_where_it_goes(self):
        items = [('b', 'entry'), NOP, *[0x53484452] * 4, ('label', 'entry'), *push(), addiu(T0, T0, 1), *pop()]
        data, at = assemble(items)
        img = binary.Image(binary.Unit('seg', BASE + 0x400, data, None), True)
        self.assertIn(at['entry'], binary.find_functions(img, []))
        self.assertNotIn(at['entry'], binary.find_functions(binary.Image(binary.Unit('seg', BASE + 0x400, data, None)), []))


    def test_a_unit_that_begins_with_a_jump_starts_a_routine_where_it_goes(self):
        items = [('j', 'reset'), NOP, ('j', 'other'), NOP, *[NOP] * 4, ('label', 'reset'), *push(), addiu(T0, T0, 1), *pop(),
                 ('label', 'other'), *push(), *pop()]
        got, at = self.starts(items)
        self.assertIn(at['reset'], got)


    def test_the_jumps_in_the_vector_table_at_the_head_of_a_unit_start_routines_and_the_table_is_one_entry(self):
        items = [('j', 'reset'), NOP, ('j', 'one'), NOP, NOP, NOP, ('j', 'two'), NOP, *[NOP] * 3, ('label', 'reset'), *push(), *pop(),
                 ('label', 'one'), addiu(T0, T0, 1), JR_RA, NOP, ('label', 'two'), addiu(T1, T1, 1), JR_RA, NOP]
        img, at = image(items)
        got = binary.find_functions(img, [0])
        self.assertEqual(got[:4], [0, at['reset'], at['one'], at['two']])
        self.assertEqual([(f.start, f.size) for f in binary.analyse(img, got)][0], (0, at['reset']))

    VECTORS = [('j', 'reset'), NOP, ('j', 'one'), NOP, NOP, NOP, ('j', 'two'), NOP, *[NOP] * 3, ('label', 'reset'), *push(), *pop(),
               ('label', 'one'), addiu(T0, T0, 1), JR_RA, NOP, ('label', 'two'), addiu(T1, T1, 1), JR_RA, NOP]

    def test_a_map_a_corrections_file_will_fix_starts_the_same_vector_routines(self):
        alone, at = image(self.VECTORS)
        fixed, _ = image(self.VECTORS, alone=False)
        got = binary.find_functions(fixed, [0])
        self.assertEqual(got[:4], [0, at['reset'], at['one'], at['two']])
        self.assertEqual((fixed.vectors, fixed.vector_starts), (at['reset'], {0, at['reset'], at['one'], at['two']}))
        self.assertEqual([(f.start, f.size) for f in binary.analyse(fixed, got)][:2], [(0, at['reset']), (at['reset'], at['one'] - at['reset'])])

    def test_a_vector_that_is_a_stub_jumping_on_starts_a_routine_where_it_goes(self):
        items = [('j', 'reset'), NOP, ('j', 'stub'), NOP, NOP, NOP, ('j', 'two'), NOP, *[NOP] * 3, ('label', 'reset'), *push(), *pop(),
                 ('label', 'stub'), ('j', 'handler'), NOP, ('label', 'two'), addiu(T1, T1, 1), JR_RA, NOP,
                 ('label', 'handler'), addiu(T0, T0, 1), JR_RA, NOP]
        for alone in (True, False):
            img, at = image(items, alone)
            binary.find_functions(img, [0])
            self.assertIn(at['handler'], img.vector_starts)
            self.assertIn(at['handler'], [f.start for f in binary.analyse(img, binary.find_functions(img, [0]))])

    def refused(self, kind, **fields):
        img, at = image(self.VECTORS, alone=False)
        funcs = binary.analyse(img, binary.find_functions(img, [0]))
        found = [(kind, dict({'segment': 'seg'}, **{k: hex(BASE + at[v]) for k, v in fields.items()}))]
        with self.assertRaisesRegex(corrections.CorrectionError, 'vector table'):
            corrections.apply(img, funcs, found, 'seg')

    def test_a_correction_that_undoes_a_vector_entry_is_refused_by_name(self):
        self.refused('merge', address='one', into='reset')
        self.refused('remove', address='two')
        self.refused('trim', address='reset', to='one')
        self.refused('split', address='one')

    def test_one_jump_at_the_head_is_not_a_vector_table(self):
        items = [('j', 'reset'), NOP, ('label', 'gap'), NOP, NOP, ('label', 'reset'), *push(), *pop()]
        img, at = image(items)
        self.assertIsNone(img.vectors or None)
        binary.find_functions(img, [0])
        self.assertIsNone(img.vectors)


class Extents(unittest.TestCase):
    def test_a_gzip_stream_and_text_are_found_with_their_extents(self):
        body = gzip.compress(bytes(range(256)) * 8, mtime=0)
        data = struct.pack('>2I', JR_RA, NOP) + body + b'\0' * 6 + b'a long enough string to count, and more\0\0\0' + struct.pack('>I', JR_RA)
        found = extents.find(data)
        self.assertEqual([(o, n, k) for o, n, k in found if k == 'gzip'], [(8, len(body), 'gzip')])
        text, = [e for e in found if e[2] == 'text']
        self.assertIn(b'long enough', data[text[0]:text[0] + text[1]])
        self.assertLess(text[0] + text[1], len(data))

    def test_an_elf_file_is_found_by_its_headers(self):
        ehdr = bytearray(52)
        ehdr[:7] = b'\x7fELF\x01\x02\x01'
        struct.pack_into('>II', ehdr, 28, 52, 0)
        struct.pack_into('>HHHH', ehdr, 42, 32, 1, 40, 0)
        phdr = struct.pack('>8I', 1, 84, 0, 0, 16, 16, 5, 4)
        elf = bytes(ehdr) + phdr + b'\0' * 16
        data = struct.pack('>2I', JR_RA, NOP) + elf + struct.pack('>2I', JR_RA, NOP)
        self.assertEqual(extents.find(data), [(8, len(elf), 'elf')])

    def test_words_that_only_look_like_text_to_a_byte_test_are_code(self):
        moves = [0x44213000, 0x44243800, 0x44254000, 0x44264800, 0x44225000, 0x44235800, 0x442c6000, JR_RA, NOP]
        self.assertEqual(extents.find(struct.pack('>9I', *moves)), [])

    def test_code_ranges_leave_out_the_extents_and_only_for_a_map_made_alone(self):
        body = gzip.compress(b'x' * 4096, mtime=0)
        data = struct.pack('>2I', JR_RA, NOP) + body + b'\0' * (-len(body) % 4) + struct.pack('>2I', JR_RA, NOP)
        self.assertEqual(not_code(data), [(0, 8), (8 + len(body), len(data))])
        self.assertEqual(not_code(struct.pack('>2I', JR_RA, NOP)), None)

    def test_a_unit_made_alone_does_not_cover_a_payload_in_its_segment(self):
        code = link(sample_blob)[0]
        an = analyze(code + gzip.compress(b'x' * 4096, mtime=0))
        unit, = [u for u, _ in units(an, True)]
        self.assertTrue(unit.code and all(hi <= len(code) for _, hi in unit.code))
        self.assertIsNone([u for u, _ in units(an)][0].code)


if __name__ == '__main__':
    unittest.main()

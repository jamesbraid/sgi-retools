#!/usr/bin/env python3
"""Code a unit copies to RAM and runs there: found from its calls and the copy's constants, never declared, and
resolved through its link address. MIPS words assembled here (no SGI bytes or text).

Run: python3 tools/prom/tests/test_linked.py
"""
import os
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom import analyze  # noqa: E402
from prom.model import document  # noqa: E402
from prom.schema import validate  # noqa: E402
from prom.symbols.bounds import is_insn  # noqa: E402
from prom.symbols import binary, code_document, linked, linked_regions, pointers, settle, source  # noqa: E402
from test_bounds import BASE, NOP, T0, T1, addiu, lui, pop, push  # noqa: E402

LINK = 0xa0004000
COUNT = 40
SIZES = [(7 + (k * 2654435761 >> 7) % 11) * 4 for k in range(COUNT)]     # push, jal and its slot, pop, and more words; no pattern
OFFS = [sum(SIZES[:k]) for k in range(COUNT + 1)]


def jal(target):
    return 3 << 26 | (target >> 2) & 0x3ffffff


def build(constants=True, calls=COUNT - 1):
    """(bytes, block offset, block end). A boot routine, padding, then COUNT routines that each call the next at its
    link address; the boot routine builds the copy's source, end and destination when constants is true."""
    block = 0x80
    end = block + OFFS[COUNT]
    words = [*push(), *([x for reg, v in ((T0, BASE + block), (T1, BASE + end), (4, LINK)) for x in (lui(reg, v >> 16), addiu(reg, reg, v & 0xffff))]
                        if constants else [NOP] * 6), 4 << 21 | 31 << 11 | 9, NOP, *pop()]
    words += [NOP] * (block // 4 - len(words))
    for k in range(COUNT):
        call = jal(LINK + OFFS[k + 1]) if k < calls else NOP
        words += [*push(), call, NOP, *[addiu(T0, T0, k)] * (SIZES[k] // 4 - 7), *pop()]
    words += [*push(), *pop(), *[NOP] * 8]       # a routine after the block, and padding
    return struct.pack('>%dI' % len(words), *words), block, end


def image(constants=True, calls=COUNT - 1, alone=True):
    data, block, end = build(constants, calls)
    img = binary.Image(binary.Unit('seg', BASE, data, None), alone)
    settle([img])
    return img, block, end


class Detect(unittest.TestCase):
    def test_a_block_whose_copy_the_unit_builds_constants_for_is_found_with_its_link_address_and_bound(self):
        for alone in (True, False):
            img, block, end = image(alone=alone)
            self.assertEqual([(b.rom, b.length, b.link, b.exact, b.how, b.hits) for b in img.links],
                             [(block, end - block, LINK, True, 'copy', COUNT - 1)])

    def test_each_call_target_starts_a_routine_and_a_call_inside_the_block_resolves_through_the_link_address(self):
        img, block, end = image()
        got = binary.find_functions(img, [0])
        self.assertEqual([s for s in got if block <= s < end], [block + o for o in OFFS[:COUNT]])
        self.assertEqual(img.offset28((LINK + OFFS[3]) & 0x0fffffff, block + 8), block + OFFS[3])
        self.assertIsNone(img.offset28((LINK + OFFS[3]) & 0x0fffffff, 0))         # a call from outside the block does not reach it
        self.assertIsNone(img.offset28((LINK + OFFS[COUNT]) & 0x0fffffff, block + 8))
        funcs = binary.analyse(img, got)
        self.assertEqual([f.size for f in funcs if f.start == block], [SIZES[0]])

    def test_a_call_into_a_block_from_a_table_or_onto_a_delay_slot_starts_no_routine(self):
        bad = 0x00010008        # jr with a field it needs zero: no instruction
        self.assertFalse(is_insn(bad))
        words = [NOP] * 20
        self.assertTrue(binary._call_ok(words, 10, 40))
        words[9] = 0x03e00008       # jr ra before the target: the target is its delay slot
        self.assertFalse(binary._call_ok(words, 10, 40))
        words[9] = 0x08000000       # so is the slot of a j
        self.assertFalse(binary._call_ok(words, 10, 40))
        words[9] = NOP
        words[12] = bad             # a word near the call that no instruction reads as: a table
        self.assertFalse(binary._call_ok(words, 10, 40))

    def test_a_file_inside_the_unit_gives_its_loadable_segment_as_the_block_and_its_headers_are_not_code(self):
        data, block, end = build()
        data = bytearray(data)
        elf = bytearray(64 + 56)
        elf[:7] = b'\x7fELF\x02\x02\x01'
        struct.pack_into('>QQ', elf, 24, 0xc000000013000040, 64)         # entry, program header offset
        struct.pack_into('>HH', elf, 54, 56, 1)
        struct.pack_into('>IIQQQQ', elf, 64, 1, 5, 0, 0xc000000013000000, 0xc000000013000000, len(data) - 0x400)
        struct.pack_into('>Q', elf, 96, len(data) - 0x400)
        data[0x400 - len(elf):0x400] = elf                    # the file starts below its load: file offset 0 is at 0x400 - len(elf)
        start = 0x400 - len(elf)
        img = binary.Image(binary.Unit('seg', BASE, bytes(data) + bytes(0x400), None), True)
        settle([img])
        got = [(b.rom, b.length, b.link, b.exact, b.how, b.entry) for b in img.links if b.how == 'elf']
        self.assertEqual(got, [(start, len(data) - 0x400, 0xc000000013000000, True, 'elf', start + 0x40)])
        starts = binary.find_functions(img, [0])
        self.assertIn(start + 0x40, starts)
        self.assertEqual([s for s in starts if start <= s < start + 0x40], [])

    def test_an_elf_file_that_sits_where_it_loads_is_not_a_block(self):
        data = bytearray(build()[0])
        elf = bytearray(120)
        elf[:7] = b'\x7fELF\x02\x02\x01'
        struct.pack_into('>QQ', elf, 24, BASE, 64)
        struct.pack_into('>HH', elf, 54, 56, 1)
        struct.pack_into('>IIQQQQ', elf, 64, 1, 5, 0, BASE, BASE, len(data))
        data[:120] = elf
        img = binary.Image(binary.Unit('seg', BASE, bytes(data), None), True)
        settle([img])
        self.assertEqual([b for b in img.links if b.how == 'elf'], [])

    def test_a_block_with_no_constants_is_found_from_its_calls_alone_with_only_the_bits_a_call_holds(self):
        img, block, end = image(constants=False)
        self.assertEqual([(b.rom, b.exact, b.how, b.link, b.hits) for b in img.links], [(block, False, 'calls', BASE & 0xf0000000 | LINK & 0x0fffffff, COUNT - 1)])
        self.assertEqual(img.links[0].link28, LINK & 0x0fffffff)
        self.assertGreaterEqual(img.links[0].rom + img.links[0].length, end - SIZES[-1])

    def test_calls_that_agree_on_no_offset_are_not_a_block(self):
        words = [w for k in range(12) for w in (*push(), jal(0x3000000 + k * 0x1234 * 4), NOP, *pop())] + [NOP] * 4
        data = struct.pack('>%dI' % len(words), *words)
        img = binary.Image(binary.Unit('seg', BASE, data, None), True)
        settle([img])
        self.assertEqual(img.links, [])

    def test_calls_into_another_unit_of_the_image_are_not_a_block(self):
        img, _, _ = image()
        img.siblings, img.links = [(LINK & 0x0fffffff, 0x1000)], []
        self.assertEqual(linked.detect(img), [])

    def test_too_few_calls_are_not_a_block(self):
        img, _, _ = image(calls=linked.MIN_HITS - 2)
        self.assertEqual(img.links, [])


class Locate(unittest.TestCase):
    def test_a_stored_link_address_is_a_pointer_to_the_routine_where_the_bytes_are(self):
        img, block, _ = image()
        starts = set(binary.find_functions(img, [0]))
        for k in (1, 2, 3):
            self.assertEqual(pointers._target(img, LINK + OFFS[k], False, starts, []), ('routine', BASE + block + OFFS[k], BASE + block + OFFS[k], False))
        self.assertIsNone(pointers._target(img, LINK + OFFS[COUNT], False, starts, []))

    def test_a_link_address_the_unit_never_builds_is_not_located(self):
        img, block, _ = image(constants=False)
        self.assertIsNone(img.locate(LINK + OFFS[2]))


class Document(unittest.TestCase):
    def run_doc(self, **kw):
        data, block, end = build(**kw)
        an = analyze(data)
        doc, stats = code_document(an, 'blob.bin', source.Index().finish(), 'test', BASE, alone=True)
        return an, doc, stats, block, end

    def test_the_code_file_lists_the_block_and_gives_each_routine_in_it_its_link_address(self):
        _, doc, stats, block, end = self.run_doc()
        validate(doc)
        self.assertEqual(doc['linked'], [{'address': {'segment': doc['functions'][0]['address']['segment'], 'address': hex(BASE + block)},
                                          'length': hex(end - block), 'link_address': hex(LINK), 'link_exact': True, 'end': 'copy-bound',
                                          'calls': COUNT - 1, 'unresolved_calls': COUNT - 1, 'grade': 'established'}])
        rows = {int(f['address']['address'], 16): f for f in doc['functions']}
        self.assertEqual({a - BASE: f['link_address'] for a, f in rows.items() if 'link_address' in f},
                         {block + OFFS[k]: hex(LINK + OFFS[k]) for k in range(COUNT)})
        self.assertEqual(rows[BASE + block + OFFS[2]]['address']['address'], hex(BASE + block + OFFS[2]))

    def test_a_block_found_from_calls_alone_is_inferred(self):
        _, doc, _, _, _ = self.run_doc(constants=False)
        validate(doc)
        self.assertEqual([(b['link_exact'], b['end'], b['grade']) for b in doc['linked']], [(False, 'last-call', 'inferred')])

    def test_an_image_with_no_block_has_no_linked_list_and_no_link_addresses(self):
        data = struct.pack('>%dI' % 24, *[*push(), NOP, *pop()] * 3, *[NOP] * 6)
        doc, _ = code_document(analyze(data), 'blob.bin', source.Index().finish(), 'test', BASE, alone=True)
        validate(doc)
        self.assertNotIn('linked', doc)
        self.assertFalse([f for f in doc['functions'] if 'link_address' in f])


class Manifest(unittest.TestCase):
    def manifest(self, **kw):
        data, block, end = build(**kw)
        an = analyze(data)
        an.segments[0].load = BASE
        doc = document(an, 't.bin', {0: 's0'}, None, 'x', linked_regions(an))
        validate(doc)
        return doc['segments'][0]['regions'], block, len(data), document(an, 't.bin', {0: 's0'}, None, 'x')['segments'][0]

    def test_a_block_is_a_second_region_where_it_runs_with_the_offset_of_its_bytes(self):
        regions, block, size, _ = self.manifest()
        self.assertEqual(regions, [
            {'name': 'rom', 'address': hex(BASE), 'offset': '0x0', 'length': hex(size), 'kind': 'unknown'},
            {'name': 'linked', 'address': hex(LINK), 'offset': hex(block), 'length': hex(OFFS[COUNT]), 'kind': 'code',
             'link_exact': True, 'grade': 'established'}])

    def test_a_block_known_only_from_its_calls_is_inferred(self):
        regions, _, _, _ = self.manifest(constants=False)
        self.assertEqual([(r['name'], r['link_exact'], r['grade']) for r in regions[1:]], [('linked', False, 'inferred')])

    def test_an_image_with_no_block_has_the_manifest_it_had(self):
        regions, _, _, plain = self.manifest(calls=3)
        self.assertEqual((regions, plain['regions']), ([], []))


if __name__ == '__main__':
    unittest.main()

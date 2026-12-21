#!/usr/bin/env python3
"""promkit facts and layouts, against ROM images built here (never SGI bytes).

Run: python3 tools/prom/tests/test_facts.py
"""
import json
import os
import shutil
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, HERE)
import facts_fixtures as fx  # noqa: E402
import fixtures as images  # noqa: E402
from prom import analyze, cli, facts, layouts  # noqa: E402
from prom.facts import arcs, strings  # noqa: E402
from prom.facts.code import Code, Sweeper  # noqa: E402
from prom.facts.space import Space, phys  # noqa: E402
from prom.schema import validate  # noqa: E402

COMMANDS = ['auto', 'boot', '.dump', 'help', 'hinv', 'init', 'ls', 'printenv', 'setenv', 'version']
VARIABLES = ['console', 'dbaud', 'rbaud', 'AutoLoad', 'TimeZone', 'netaddr', 'volume', 'OSLoader']


def tables(rom):
    found, _ = facts.find([rom.segment()])
    return {t['name']: t for t in found}


spb_builder, vector = fx.spb_builder, fx.vector


class Layouts(unittest.TestCase):
    def test_spb_offsets(self):
        st = layouts.load('arcs').struct('system_parameter_block')
        self.assertEqual({f.name: f.offset for f in st.fields}['firmware_vector'], 0x20)
        self.assertEqual((st.size, st.field('adapter_count').offset), (0x30, 0x2c))

    def test_pointer_width_changes_offsets(self):
        st = layouts.load('monitor').struct('command_name_handler_usage64')
        self.assertEqual([f.offset for f in st.fields], [0, 8, 16])
        self.assertEqual(st.size, 24)

    def test_padding_is_natural_alignment(self):
        doc = {'struct': [{'name': 's', 'field': [{'name': 'a', 'type': 'u8'}, {'name': 'b', 'type': 'u32'},
                                                   {'name': 'c', 'type': 'u16'}]}]}
        st = layouts.parse(doc, 'x').struct('s')
        self.assertEqual(([f.offset for f in st.fields], st.size), ([0, 4, 8], 12))

    def test_bad_definitions_are_refused(self):
        for doc in ({'struct': [{'name': 's', 'field': [{'name': 'a', 'type': 'u128'}]}]},
                    {'struct': [{'name': 's', 'field': [{'name': 'a', 'type': 'u8', 'match': 'nope'}]}]},
                    {'struct': [{'name': 's', 'field': [{'name': 'a', 'type': 'u8'}, {'name': 'a', 'type': 'u8'}]}]},
                    {'struct': [{'name': 's', 'ptr_size': 3, 'field': [{'name': 'a', 'type': 'u8'}]}]}):
            with self.assertRaises(layouts.LayoutError):
                layouts.parse(doc, 'x')

    def test_generated_files_are_current(self):
        self.assertEqual(layouts.stale(), [])

    def test_generated_text_names_every_field(self):
        files = layouts.generate()
        self.assertIn('uint32_t firmware_vector; /* +0x20 */', files['arcs.h'])
        self.assertIn('pub firmware_vector: u32, // +0x20', files['arcs.rs'])
        self.assertIn('#define PROM_FIRMWARE_VECTOR_OPEN 23', files['arcs.h'])
        doc = json.loads(files['arcs.json'])
        self.assertEqual(next(s for s in doc['structs'] if s['name'] == 'memory_descriptor')['size'], 12)

    def test_check_flags_a_stale_file(self):
        out = tempfile.mkdtemp()
        try:
            layouts.write(out)
            self.assertEqual(layouts.stale(out), [])
            with open(os.path.join(out, 'arcs.h'), 'a') as f:
                f.write('/* edited */\n')
            self.assertEqual(layouts.stale(out), ['arcs.h'])
        finally:
            shutil.rmtree(out)


class Addresses(unittest.TestCase):
    def test_phys_windows(self):
        self.assertEqual(phys(0x9fc00010), 0x1fc00010)
        self.assertEqual(phys(0xffffffffbfc00010), 0x1fc00010)
        self.assertEqual(phys(0xc00000001fc00010), 0x1fc00010)
        self.assertEqual(phys(0xa800000001fc0010), 0x1fc0010)
        self.assertEqual(phys(0x98000000_1fc00010), 0x1fc00010)
        self.assertIsNone(phys(0x1000))
        self.assertIsNone(phys(0x7fff0000))

    def test_pointers_follow_the_alias(self):
        rom = fx.Rom()
        a = rom.text('hello')
        sp = Space([rom.segment()])
        self.assertEqual(sp.cstring(a), 'hello')
        self.assertEqual(sp.cstring(a & 0x1fffffff | 0x80000000), 'hello')
        self.assertIsNone(sp.cstring(0x1234))

    def test_region_addresses_are_used_when_the_segment_has_a_load_map(self):
        rom = fx.Rom()
        s = rom.segment()
        s.regions = [{'name': 'text', 'address': 0x81000000, 'offset': 0, 'length': 0x100, 'kind': 'code'},
                     {'name': 'data', 'address': 0x81100000, 'offset': 0x100, 'length': 0x100, 'kind': 'data'}]
        sp = Space([s])
        self.assertEqual(sp.find(0x81100010)[1], 0x10)
        self.assertTrue(sp.is_code(0x81000000))
        self.assertFalse(sp.is_code(0x81100000))        # data is not code
        self.assertEqual(sp.place(0x81100010), {'segment': 'image', 'address': '0x81100010', 'offset': '0x110'})


class Tables(unittest.TestCase):
    def test_command_table_is_found_with_hidden_flag(self):
        rom = fx.Rom()
        base = fx.command_table(rom, COMMANDS)
        t = tables(rom)['monitor.commands']
        self.assertEqual((t['count'], t['stride'], t['terminated'], t['layout']), (10, 12, True, 'monitor.command_name_handler_usage32'))
        self.assertEqual(t['address']['address'], '0x%x' % base)
        self.assertEqual([e['name'] for e in t['entries']], COMMANDS)
        self.assertTrue(t['entries'][2]['hidden'])
        self.assertNotIn('hidden', t['entries'][1])
        self.assertEqual(t['entries'][1]['usage'], 'usage of boot')
        self.assertEqual(t['entries'][1]['handler'], '0x%x' % (fx.ROM + 0x2000 + 0x40))

    def test_a_table_with_too_few_known_names_is_not_reported(self):
        rom = fx.Rom()
        fx.command_table(rom, ['alpha', 'beta', 'gamma', 'delta', 'epsilon', 'zeta', 'help', 'init'])
        self.assertNotIn('monitor.commands', tables(rom))

    def test_a_bad_handler_ends_the_run(self):
        rom = fx.Rom()
        recs = []
        for i, n in enumerate(COMMANDS):
            recs += [rom.text(n), (fx.ROM + 0x2000 + 4 * i) if i != 6 else rom.text('not code'), rom.text('u')]
        rom.u32s(recs + [0, 0, 0])
        # the break at record 6 leaves 6 good records: the minimum, and only 6 known names
        t = tables(rom).get('monitor.commands')
        self.assertTrue(t is None or t['count'] <= 6)

    def test_inline_name_nvram_records(self):
        rom = fx.Rom()
        recs = []
        for i, n in enumerate(VARIABLES):
            raw = n.encode().ljust(32, b'\0')
            recs += list(struct.unpack('>8I', raw)) + [rom.text('x'), 4 * i, 3]
        recs += [0] * 11
        base = rom.u32s(recs)
        t = tables(rom)['environment.nvram']
        self.assertEqual((t['count'], t['stride'], t['address']['address']), (8, 44, '0x%x' % base))
        self.assertEqual((t['entries'][1]['name'], t['entries'][1]['offset'], t['entries'][1]['length']), ('dbaud', 4, 3))

    def test_defaults_table_with_null_default(self):
        rom = fx.Rom()
        recs = []
        for n in VARIABLES:
            recs += [rom.text(n), rom.text('9600') if n == 'dbaud' else 0, 0]
        rom.u32s(recs + [0, 0, 0])
        t = tables(rom)['environment.defaults']
        self.assertEqual([e['default'] for e in t['entries']][:3], ['', '9600', ''])

    def test_64_bit_pointers(self):
        rom = fx.Rom()
        words = []
        for i, n in enumerate(COMMANDS):
            for ptr in (rom.text(n), fx.ROM + 0x2000 + 0x40 * i, rom.text('u')):
                words += [0xffffffff, ptr]
        rom.u32s(words + [0] * 6, align=8)
        t = tables(rom)['monitor.commands']
        self.assertEqual((t['count'], t['stride']), (10, 24))
        self.assertEqual(t['entries'][3]['name'], 'help')

    def test_two_tables_of_one_kind_are_both_kept(self):
        rom = fx.Rom()
        fx.command_table(rom, COMMANDS)
        fx.command_table(rom, COMMANDS)
        t = tables(rom)
        self.assertEqual((t['monitor.commands']['count'], t['monitor.commands.2']['count']), (10, 10))

    def test_device_names(self):
        rom = fx.Rom()
        recs = []
        for i, n in enumerate(['scsi', 'disk', 'rdisk', 'serial', 'video', 'keyboard', 'pointer', 'network', 'tape', 'cdrom']):
            recs += [rom.text(n), 4, 10 + i]
        rom.u32s(recs + [0, 0, 0])
        t = tables(rom)['arcs.device_names']
        self.assertEqual((t['count'], t['entries'][7]['keyword'], t['entries'][7]['component_type']), (10, 'network', 17))


class Arcs(unittest.TestCase):
    def build(self, patch=None, fv_zero=(8, 19)):
        rom = fx.Rom()
        fv = vector(rom, 35, fv_zero)
        pv = vector(rom, 13)
        spb_builder(rom, 0x1000, fv, 0x8c, pv, 0x34, patch)
        return rom, fv, pv

    def test_block_fields_and_vectors(self):
        rom, fv, pv = self.build()
        t = tables(rom)
        spb = t['arcs.system_parameter_block']
        self.assertEqual(spb['address']['address'], '0x%x' % (fx.ROM + 0x1008))
        self.assertEqual(spb['run_time_address'], '0xa0001000')
        self.assertEqual(spb['fields'], {
            'signature': '0x53435241', 'length': '0x48', 'version': '0x1', 'revision': '0xa',
            'firmware_vector_length': '0x8c', 'firmware_vector': '0xa0001800',
            'private_vector_length': '0x34', 'private_vector': '0xa0001c00'})
        v = t['arcs.firmware_vector']
        self.assertEqual((v['address']['address'], v['count'], v['method'], v['grade']), ('0x%x' % fv, 35, 'copy call', 'established'))
        self.assertEqual([e['role'] for e in v['entries'] if 'role' in e][:4], ['Load', 'Invoke', 'Execute', 'Halt'])
        self.assertIsNone(v['entries'][8]['target'])
        self.assertNotIn('role', v['entries'][8])
        self.assertEqual(v['entries'][23]['role'], 'Open')
        self.assertEqual(t['arcs.private_vector']['address']['address'], '0x%x' % pv)
        self.assertEqual(t['arcs.private_vector']['count'], 13)

    def test_a_later_store_into_the_vector_is_a_patch(self):
        rom, *_ = self.build(patch=0xbfc01234)
        e = tables(rom)['arcs.firmware_vector']['entries']
        self.assertEqual((e[3]['patched_to'], 'patched_to' in e[2]), ('0xbfc01234', False))

    def test_no_copy_call_falls_back_to_a_structural_search_and_says_so(self):
        rom, fv, pv = self.build()
        rom.words(0x1000 + 4 * 20, [0] * 80)       # wipe the jal sequences, keep the block stores
        spb_only = tables(rom)
        v = spb_only.get('arcs.firmware_vector')
        self.assertTrue(v is None or v['method'] == 'structural search')
        if v:
            self.assertEqual(v['grade'], 'inferred')

    def test_signature_word_in_data_is_not_a_builder(self):
        rom = fx.Rom()
        rom.u32s([0x53435241] * 4)
        self.assertNotIn('arcs.system_parameter_block', tables(rom))

    def test_64_bit_builder(self):
        rom = fx.Rom()
        # 0xa800000000001000 built with lui, dsll32 and ori; the signature stored with sd
        code = [fx.lui(fx.T0, 0xa800), fx.dsll32(fx.T0, fx.T0, 0), fx.ori(fx.T0, fx.T0, 0x1000)] + fx.li32(fx.T1, 0x53435241) + [
            fx.sd(fx.T1, 0, fx.T0), fx.addiu(fx.T2, 0, 0x90), fx.sd(fx.T2, 8, fx.T0),
            fx.addiu(fx.T2, 0, 0x40), fx.sh(fx.T2, 0x10, fx.T0), fx.JR_RA, fx.NOP]
        rom.words(0x1000, code)
        spb = tables(rom)['arcs.system_parameter_block']
        self.assertEqual(spb['layout'], 'arcs.system_parameter_block64')
        self.assertEqual(spb['run_time_address'], '0xa800000000001000')
        self.assertEqual((spb['fields']['length'], spb['fields']['version']), ('0x90', '0x40'))

    def test_load_from_the_image_resolves_a_base_held_in_a_table(self):
        rom = fx.Rom()
        cell = rom.u32s([0, 0xa0001000], align=8)       # an eight-byte cell holding the block's address
        code = fx.li32(fx.T0, cell) + [0xdc000000 | fx.T0 << 21 | fx.T0 << 16] + fx.li32(fx.T1, 0x53435241) + [
            fx.sw(fx.T1, 0, fx.T0), fx.JR_RA, fx.NOP]
        rom.words(0x1000, code)
        spb = tables(rom)['arcs.system_parameter_block']
        self.assertEqual(spb['run_time_address'], '0xa0001000')

    def test_sweeper_follows_constants_through_a_call(self):
        rom = fx.Rom()
        rom.words(0x1000, fx.li32(fx.A0, 0x12345678) + [fx.jal(fx.ROM + 0x3000), fx.addiu(fx.A2, 0, 7), fx.JR_RA, fx.NOP])
        code = Code(Space([rom.segment()]).pieces[0])
        m = Sweeper(code)
        lo, hi = code.span(0x1000 // 4)
        m.run(lo, hi)
        self.assertEqual((m.calls[0].args[0], m.calls[0].args[2], m.calls[0].target & 0x1fffffff), (0x12345678, 7, 0x1fc03000))


class Menus(unittest.TestCase):
    def test_labels_stored_into_ram_make_a_menu(self):
        rom = fx.Rom()
        labels = ['Start System', 'Install System Software', 'Run Diagnostics', 'Recover System']
        code = fx.li32(fx.T0, 0x81060c50)
        for i, label in enumerate(labels):
            code += fx.li32(fx.T1, rom.text(label)) + fx.li32(fx.T2, fx.ROM + 0x2000 + 0x40 * i) + [
                fx.sw(fx.T1, 16 * i, fx.T0), fx.sw(fx.T2, 16 * i + 4, fx.T0)]
        rom.words(0x1000, code + [fx.JR_RA, fx.NOP])
        t = tables(rom)['monitor.menu']
        self.assertEqual((t['count'], t['run_time_address']), (4, '0x81060c50'))
        self.assertEqual(t['entries'][1]['label'], 'Install System Software')
        self.assertEqual(t['entries'][2]['handler'], '0x%x' % (fx.ROM + 0x2080))


class Strings(unittest.TestCase):
    def test_banners_are_found_once_each(self):
        rom = fx.Rom()
        rom.text('SGI Version 5.3 Rev E IP22 Jan 29, 1996')
        rom.text('PROM Monitor (BE)')
        rom.text('unrelated text')
        found = strings.find(Space([rom.segment()]))
        self.assertEqual([s['text'] for s in found], ['SGI Version 5.3 Rev E IP22 Jan 29, 1996', 'PROM Monitor (BE)'])
        self.assertTrue(all(s['grade'] == 'established' for s in found))


class Controllers(unittest.TestCase):
    NAMES = ['flash', 'reboot_l1', 'version|ver', 'pbay', 'test|tst', 'scan']

    def test_the_l1_command_table_and_banners_are_found_at_their_addresses(self):
        body, _ = images.l1_body(self.NAMES)
        found, strs = facts.find(analyze(images.estf(body, rev=2)).segments)
        (table,) = found
        self.assertEqual((table['name'], table['address']['address'], table['count'], table['terminated'], table['stride']),
                         ('l1.commands', '0xffe01000', 6, True, 108))
        self.assertEqual(table['entries'][2], {'index': 2, 'name': 'version|ver', 'next': 0, 'handler': '0xffe00400',
                                               'help': 'help for version|ver', 'hidden': 0})
        self.assertEqual(table['entries'][1]['next'], 3)
        self.assertEqual([(s['address']['address'], s['text']) for s in strs],
                         [('0xffe00501', 'SGI SN1 L1 Controller'), ('0xffe00800', '20010322143728 1.4.1')])

    def test_the_l2_kernel_banner_is_found_in_the_inflated_kernel(self):
        kernel = b'\0' * 64 + b'Linux version 2.4.7-test (invented)\n'
        _, strs = facts.find(analyze(images.estf(images.l2_body(kernel), 0xfe000000, rev=3)).segments)
        self.assertEqual([(s['address']['segment'], s['text']) for s in strs],
                         [('kernel', 'Linux version 2.4.7-test (invented)'), ('l2', 'SGI L2 Controller ROM 0.01'),
                          ('l2', '20010101120000 1.2.3')])
        self.assertEqual([s['address']['address'] for s in strs[:2]], ['0x40', '0xfe000008'])


class Cli(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        rom = fx.Rom()
        fx.command_table(rom, COMMANDS)
        self.image = os.path.join(self.dir, 'rom.bin')
        with open(self.image, 'wb') as f:
            f.write(bytes(rom.data))
        self.index = os.path.join(self.dir, 'index.json')
        with open(self.index, 'w') as f:
            f.write('{"proms": []}')

    def run_cli(self, *args):
        return cli.main(list(args) + ['--catalog', self.index, self.image, '--out', os.path.join(self.dir, 'out')])

    def doc(self):
        with open(os.path.join(self.dir, 'out', 'rom.bin.prom.json')) as f:
            return json.load(f)

    def test_facts_fills_tables_and_strings_and_validates(self):
        self.assertEqual(self.run_cli('facts'), 0)
        doc = self.doc()
        validate(doc)
        self.assertEqual([t['name'] for t in doc['tables']], ['monitor.commands'])

    def test_unpack_keeps_what_facts_wrote(self):
        self.run_cli('facts')
        self.run_cli('unpack')
        self.assertEqual([t['name'] for t in self.doc()['tables']], ['monitor.commands'])

    def test_output_is_deterministic(self):
        path = os.path.join(self.dir, 'out', 'rom.bin.prom.json')
        self.run_cli('facts')
        with open(path) as f:
            first = f.read()
        self.run_cli('facts')
        with open(path) as f:
            self.assertEqual(first, f.read())

    def test_layouts_check_passes_on_the_committed_files(self):
        self.assertEqual(cli.main(['layouts', '--check']), 0)


if __name__ == '__main__':
    unittest.main()

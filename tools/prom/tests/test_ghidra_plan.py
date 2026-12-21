#!/usr/bin/env python3
"""The Ghidra load plan for an unpacked PROM, against ROM images built here (never SGI bytes).

Run: python3 tools/prom/tests/test_ghidra_plan.py
"""
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, HERE)
import facts_fixtures as fx  # noqa: E402
from prom import cli, ghidra_plan  # noqa: E402
from prom.ghidra_plan import PlanError  # noqa: E402

COMMANDS = ['auto', 'boot', '.dump', 'help', 'hinv', 'init', 'ls', 'printenv', 'setenv', 'version']


def rom_with_tables():
    rom = fx.Rom()
    fv = fx.vector(rom, 35, (8, 19))
    pv = fx.vector(rom, 13)
    fx.spb_builder(rom, 0x1000, fv, 0x8c, pv, 0x34, patch=0xbfc01234)
    fx.command_table(rom, COMMANDS)
    rom.text('PROM Monitor (BE)')
    return rom


class Plan(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.image = os.path.join(self.dir, 'rom.bin')
        with open(self.image, 'wb') as f:
            f.write(bytes(rom_with_tables().data))
        index = os.path.join(self.dir, 'index.json')
        with open(index, 'w') as f:
            f.write('{"proms": []}')
        cli.main(['facts', '--catalog', index, self.image, '--out', os.path.join(self.dir, 'out')])
        self.manifest = os.path.join(self.dir, 'out', 'rom.bin.prom.json')

    def plan(self, **kw):
        return ghidra_plan.plan(self.manifest, kw.pop('image', self.image), job=os.path.join(self.dir, 'job'), **kw)

    def rows(self, name):
        with open(os.path.join(self.dir, 'job', 'prom', name)) as f:
            return [line.rstrip('\n').split('\t') for line in f]

    def test_a_rom_is_one_block_at_the_boot_address_in_the_narrow_language(self):
        out = self.plan()
        self.assertEqual((out['language'], out['base'], out['entry'], out['skipped']), (ghidra_plan.NARROW, 0xbfc00000, 0xbfc00000, 0))
        self.assertEqual(self.rows('blocks.tsv'), [['image', '0xbfc00000', '16384', 'rwx', '00-image.bin']])
        with open(os.path.join(self.dir, 'job', 'prom', '00-image.bin'), 'rb') as f, open(self.image, 'rb') as g:
            self.assertEqual(f.read(), g.read())

    def test_each_command_gets_its_pointers_and_a_function_named_from_it(self):
        self.plan()
        rows = self.rows('labels.tsv')
        table = next(int(r[0], 16) for r in rows if r[3] == 'prom_monitor_commands')
        self.assertEqual([r[1:4] for r in rows if table <= int(r[0], 16) < table + 12 and r[3].startswith('prom_monitor_commands_0')],
                         [['ptr', '4', 'prom_monitor_commands_0_name'], ['ptr', '4', 'prom_monitor_commands_0_handler'],
                          ['ptr', '4', 'prom_monitor_commands_0_usage']])
        handlers = {r[3]: r[0] for r in rows if r[1] == 'function' and r[3].startswith('cmd_')}
        self.assertEqual(handlers['cmd_boot'], '0x%x' % (fx.ROM + 0x2040))
        self.assertIn('cmd_dump', handlers)             # the hidden command's leading dot is not part of a name

    def test_the_vectors_are_pointer_arrays_whose_targets_are_functions_named_for_the_slot(self):
        self.plan()
        rows = self.rows('labels.tsv')
        fns = {r[3]: r[0] for r in rows if r[1] == 'function'}
        self.assertEqual(fns['arcs_Load'], '0x%x' % (fx.ROM + 0x2400))
        self.assertEqual(fns['arcs_Halt_patched'], '0xbfc01234')
        self.assertIn('arcs_private_12', fns)
        self.assertEqual(sum(1 for r in rows if r[3].startswith('prom_arcs_firmware_vector_') and r[1] == 'ptr'), 35)

    def test_the_parameter_block_is_a_label_on_its_builder_with_no_data(self):
        self.plan()
        spb = [r for r in self.rows('labels.tsv') if r[3] == 'prom_arcs_system_parameter_block_builder']
        self.assertEqual((spb[0][0], spb[0][1]), ('0x%x' % (fx.ROM + 0x1008), 'label'))
        self.assertIn('0xa0001000', spb[0][4])

    def test_banners_are_strings(self):
        self.plan()
        self.assertIn('string', {r[1] for r in self.rows('labels.tsv') if r[4] == 'PROM Monitor (BE)'})

    def test_the_output_is_deterministic(self):
        self.plan()
        first = [self.rows('labels.tsv'), self.rows('blocks.tsv')]
        self.plan()
        self.assertEqual(first, [self.rows('labels.tsv'), self.rows('blocks.tsv')])

    def test_another_image_is_refused(self):
        other = os.path.join(self.dir, 'other.bin')
        with open(other, 'wb') as f:
            f.write(b'\0' * 16)
        with self.assertRaisesRegex(PlanError, 'not the image'):
            self.plan(image=other)

    def test_a_segment_file_that_changed_is_refused(self):
        with open(os.path.join(self.dir, 'out', 'segments', 'image.bin'), 'ab') as f:
            f.write(b'x')
        with self.assertRaisesRegex(PlanError, 'sha256'):
            self.plan()

    def test_facts_of_a_different_image_are_refused(self):
        with open(self.manifest) as f:
            doc = json.load(f)
        doc['identity']['sha256'] = '0' * 64
        other = os.path.join(self.dir, 'other.prom.json')
        with open(other, 'w') as f:
            json.dump(doc, f)
        with self.assertRaisesRegex(PlanError, 'different image'):
            self.plan(facts=other)

    def test_an_unknown_program_names_the_choices(self):
        with self.assertRaisesRegex(PlanError, 'the choices are: image'):
            self.plan(program='nope')

    def test_a_64_bit_address_selects_the_wide_language_and_drops_labels_outside_it(self):
        with open(self.manifest) as f:
            doc = json.load(f)
        doc['segments'][0]['load'] = '0xc000000011c00000'
        wide = os.path.join(self.dir, 'out', 'wide.prom.json')
        with open(wide, 'w') as f:
            json.dump(doc, f)
        out = ghidra_plan.plan(wide, self.image, job=os.path.join(self.dir, 'job'), facts=self.manifest)
        self.assertEqual((out['language'], out['base'], out['rows']), (ghidra_plan.WIDE, 0xc000000011c00000, 0))
        self.assertGreater(out['skipped'], 0)


class Programs(unittest.TestCase):
    def seg(self, name, load, container='raw'):
        return {'name': name, 'parent': None, 'file': name + '.bin', 'load': load, 'regions': [], 'length': '0x100', 'entry': None}

    def doc(self, container, *segs):
        return {'identity': {'container': container}, 'segments': list(segs)}

    def test_segments_that_do_not_overlap_also_form_one_program(self):
        d = self.doc('ip32-flash', self.seg('a', '0xbfc00000'), self.seg('b', '0x81000000'))
        self.assertEqual(list(ghidra_plan.programs(d)), ['a', 'b', 'all'])
        self.assertEqual(ghidra_plan.default_program(ghidra_plan.programs(d)), 'all')

    def test_cpu_payloads_of_an_io4_image_are_separate_programs_and_there_is_no_default(self):
        d = self.doc('io4-flat', self.seg('ip19', '0x81800000'), self.seg('ip21', '0xa800000001800000'))
        progs = ghidra_plan.programs(d)
        self.assertEqual(list(progs), ['ip19', 'ip21'])
        with self.assertRaisesRegex(PlanError, 'choose one of: ip19, ip21'):
            ghidra_plan.default_program(progs)

    def test_overlapping_segments_are_not_one_program(self):
        d = self.doc('raw', self.seg('a', '0x81000000'), self.seg('b', '0x81000080'))
        self.assertNotIn('all', ghidra_plan.programs(d))


class Translator(unittest.TestCase):
    def test_an_alias_or_sign_extended_form_of_a_block_address_lands_in_the_block(self):
        at = ghidra_plan.translator([('rom', 0xbfc00000, 0x4000, 'rwx', None, 0)])
        self.assertEqual([at(a) for a in (0xbfc00010, 0x9fc00010, 0xffffffff9fc00010, 0x81000000, 0xbfc04000)],
                         [0xbfc00010, 0xbfc00010, 0xbfc00010, None, None])

    def test_a_block_stays_apart_from_an_address_of_another_physical_range(self):
        at = ghidra_plan.translator([('fw', 0x81000000, 0x1000, 'rx', None, 0)])
        self.assertIsNone(at(0xa0001800))


if __name__ == '__main__':
    unittest.main()

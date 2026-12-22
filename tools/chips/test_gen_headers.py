#!/usr/bin/env python3
"""Tests for macro naming in gen_headers.py (through the defs/ source it writes) and for the address-space key in join.py.

Run: python3 tools/chips/test_gen_headers.py
A symbol-less PROM is cut into pseudo-functions named after their start address. Those names must never reach
a define or its comment, and a register must keep the name its named routines gave it when a PROM image is added.
A register keeps the name of its own accessors, not those of a neighbour in the same 8-byte-aligned slot. An
access through a separate address-space window (the boot space) never merges with a register row at the same
offset, and a define whose meaning moved there keeps its old name as an alias.
"""
import collections
import csv
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gen_headers  # noqa: E402

sys.path.insert(0, os.path.join(HERE, '..', 'defs'))
from defslib import gen_c, loader  # noqa: E402
from defslib.model import normalize  # noqa: E402


def macros(chip):
    """(macro -> value, alias -> target) of the C header the generated source produces."""
    unit, _ = gen_headers.gen(chip, gen_headers.CHIPS[chip])
    _, names = gen_c.gen_c(normalize(unit), 'x')
    return names, unit['c'].get('aliases', {})

ROW = ['variant', 'offset', 'idx', 'name', 'access_seen', 'widths', 'halves', 'sites', 'functions', 'images']
SITE = ['image', 'function', 'addr', 'insn', 'rw', 'width', 'offset', 'idx', 'variant', 'basis']


def write(path, head, rows):
    os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
    with open(path, 'w', newline='') as f:
        w = csv.writer(f, delimiter='\t')
        w.writerow(head)
        w.writerows(rows)


class Naming(unittest.TestCase):
    def setUp(self):
        self.old = os.getcwd()
        self.addCleanup(os.chdir, self.old)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        os.chdir(tmp.name)
        d = 'chips/bedrock/census/'
        row = lambda off, idx, acc, imgs: ['bedrock', off, idx, '', acc, '8', '0', '1', '1', imgs]
        write(d + 'census.tsv', ROW, [
            row('0x20', '0', 'rw', 'ip35-kernel,ip35-prom'),   # named by a kernel routine, PROM sites outnumber it
            row('0x40', '0', 'r', 'ip35-prom'),                # reached only by the PROM
            row('0x800040', '0', 'r', 'ip35-prom'),            # PROM-only, same slot as an indexed kernel row
            row('0x800040', '1', 'r', 'ip35-kernel'),
        ])
        site = lambda img, fn, off, idx: [img, fn, '0', 'ld', 'r', '8', off, idx, 'bedrock', 'image-hint']
        write(d + 'census-sites.tsv', SITE, [
            site('ip35-kernel', 'get_slice', '0x20', '0'),
        ] + [site('ip35-prom', 'prom_c00000001fc00000', '0x20', '0')] * 5 + [
            site('ip35-prom', 'prom_c00000001fc01284', '0x40', '0'),
            site('ip35-prom', 'prom_c00000001fc01284', '0x800040', '0'),
            site('ip35-kernel', 'hub_error_init', '0x800040', '1'),
        ])
        write(d + 'fields.tsv', ['variant', 'register', 'kind', 'bits_or_value', 'source', 'sites'], [])
        self.defs, self.aliases = macros('bedrock')
        self.text = ' '.join(self.defs)

    def test_pseudo_function_names_stay_out(self):
        self.assertNotIn('prom_', self.text)
        self.assertNotIn('PROM_C0', self.text)

    def test_named_register_keeps_its_name(self):
        self.assertEqual(self.defs.get('BEDROCK_GET_SLICE'), 0x20)

    def test_prom_only_register_is_named_by_offset(self):
        self.assertEqual(self.defs.get('BEDROCK_REG_000040'), 0x40)

    def test_prom_only_row_does_not_take_a_kernel_rows_name(self):
        self.assertEqual(self.defs.get('BEDROCK_REG_800040'), 0x800040)
        self.assertEqual(self.defs.get('BEDROCK_HUB_ERROR_INIT'), None)
        self.assertEqual(self.aliases.get('BEDROCK_HUB_ERROR_INIT'), 'BEDROCK_REG_800040')


class SlotNaming(unittest.TestCase):
    """Chips with 4-byte (and byte) registers: names are matched to the row's own offset and width."""

    def setUp(self):
        self.old = os.getcwd()
        self.addCleanup(os.chdir, self.old)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        os.chdir(tmp.name)
        os.makedirs('tools/configs')
        json.dump({'slot_rules': [{'lo': 0, 'hi': '0x20000', 'bytes': 4}, {'lo': '0x20000', 'hi': '0x40000', 'bytes': 1}]},
                  open('tools/configs/ioc3.json', 'w'))
        d = 'chips/ioc3/census/'
        row = lambda off, w: ['?', off, '0', '', 'rw', w, '0', '1', '1', 'ip27-ioc3']
        write(d + 'census.tsv', ROW, [row('0x0', '4'), row('0x4', '4'), row('0x8', '4'), row('0x20000', '1'), row('0x20001', '1')])
        site = lambda fn, off, w: ['ip27-ioc3', fn, '0', 'lw', 'r', w, off, '0', '?', 'image-hint']
        # the first name in each pair is the one the sort order would hand to both registers if the 8-byte
        # alignment mask bled them together (it is also the more frequent)
        write(d + 'census-sites.tsv', SITE, [
            site('first_a', '0x0', '4'), site('first_a', '0x0', '4'), site('next_b', '0x4', '4'),
            site('only_c', '0x8', '4'),
            site('byte_a', '0x20000', '1'), site('byte_b', '0x20001', '1'),
        ])
        write(d + 'fields.tsv', ['variant', 'register', 'kind', 'bits_or_value', 'source', 'sites'], [])
        self.defs, _ = macros('ioc3')

    def test_four_byte_neighbours_keep_their_own_names(self):
        self.assertEqual(self.defs.get('IOC3_FIRST_A'), 0)
        self.assertEqual(self.defs.get('IOC3_NEXT_B'), 4)
        self.assertEqual(self.defs.get('IOC3_ONLY_C'), 8)

    def test_byte_registers_keep_their_own_names(self):
        self.assertEqual(self.defs.get('IOC3_BYTE_A'), 0x20000)
        self.assertEqual(self.defs.get('IOC3_BYTE_B'), 0x20001)

    def test_a_name_never_crosses_a_width(self):
        # a 4-byte site at the offset of an 8-byte row is not that row's accessor
        names = gen_headers.SiteNames.__new__(gen_headers.SiteNames)
        names.slot_of = lambda off, space='': off & ~7
        names.exact = {('', 0x10, 4, '0'): [collections.Counter({'half_reader': 1}), 0],
                       ('', 0x10, 8, '0'): [collections.Counter({'full_reader': 1}), 0]}
        names.by_slot = {('', 0x10, '0'): list(names.exact)}
        got, _ = names.of_row({'space': '', 'offset': '0x10', 'idx': '0', 'widths': '8'})
        self.assertEqual(got, ['full_reader'])


class Resets(unittest.TestCase):
    """Reset values a source states are kept in a file the config names and land on the register they name."""

    def setUp(self):
        self.old = os.getcwd()
        self.addCleanup(os.chdir, self.old)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        os.chdir(tmp.name)
        os.makedirs('tools/configs')
        d = 'chips/bedrock/census/'
        write(d + 'census.tsv', ROW, [['bedrock', '0x20', '0', '', 'rw', '8', '0', '1', '1', 'ip35-kernel']])
        write(d + 'census-sites.tsv', SITE, [['ip35-kernel', 'get_slice', '0', 'ld', 'r', '8', '0x20', '0', 'bedrock', 'image-hint']])
        write(d + 'fields.tsv', ['variant', 'register', 'kind', 'bits_or_value', 'source', 'sites'], [])

    def config(self, resets):
        json.dump(resets, open('tools/configs/bedrock-resets.json', 'w'))
        json.dump({'register_resets': 'tools/configs/bedrock-resets.json'}, open('tools/configs/bedrock.json', 'w'))

    def test_reset_lands_on_the_named_register_with_its_source(self):
        self.config({'get_slice': {'value': 5, 'from': 'a table'}})
        unit, _ = gen_headers.gen('bedrock', gen_headers.CHIPS['bedrock'])
        reg = unit['registers']['get_slice']
        self.assertEqual((reg['reset'], reg['reset_grade'], reg['reset_from']), (5, 'established', 'a table'))

    def test_an_explicit_reset_grade_is_kept(self):
        self.config({'get_slice': {'value': 5, 'from': 'a table', 'grade': 'established'}})
        unit, _ = gen_headers.gen('bedrock', gen_headers.CHIPS['bedrock'])
        self.assertEqual(unit['registers']['get_slice']['reset_grade'], 'established')

    def test_register_arrays_gives_count_and_stride(self):
        json.dump({'register_arrays': {'0x20': {'count': 15, 'stride': 0x20}}}, open('tools/configs/bedrock.json', 'w'))
        reg = gen_headers.gen('bedrock', gen_headers.CHIPS['bedrock'])[0]['registers']['get_slice']
        self.assertEqual((reg['count'], reg['stride']), (15, 0x20))

    def test_a_register_the_census_lacks_is_an_error(self):
        self.config({'no_such_register': {'value': 1, 'from': 'a table'}})
        with self.assertRaises(SystemExit):
            gen_headers.gen('bedrock', gen_headers.CHIPS['bedrock'])


class NameAudit(unittest.TestCase):
    """A config's name_audit renames a register and records where names come from."""

    def setUp(self):
        self.old = os.getcwd()
        self.addCleanup(os.chdir, self.old)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        os.chdir(tmp.name)
        os.makedirs('tools/configs')
        d = 'chips/bedrock/census/'
        write(d + 'census.tsv', ROW, [['bedrock', '0x20', '0', '', 'rw', '8', '0', '1', '1', 'ip35-kernel'],
                                      ['bedrock', '0x28', '0', '', 'rw', '8', '0', '1', '1', 'ip35-kernel']])
        write(d + 'census-sites.tsv', SITE, [['ip35-kernel', 'get_slice', '0', 'ld', 'r', '8', '0x20', '0', 'bedrock', 'image-hint'],
                                             ['ip35-kernel', 'put_slice', '0', 'ld', 'r', '8', '0x28', '0', 'bedrock', 'image-hint']])
        write(d + 'fields.tsv', ['variant', 'register', 'kind', 'bits_or_value', 'source', 'sites'], [])

    def gen(self, audit):
        json.dump({'name_audit': audit}, open('tools/configs/bedrock.json', 'w'))
        return gen_headers.gen('bedrock', gen_headers.CHIPS['bedrock'])[0]

    def test_rename_and_per_register_source(self):
        unit = self.gen({'unit': {'source': 'ours', 'cite': 'a'},
                         'registers': {'0x20': {'name': 'slice_get', 'source': 'public', 'cite': 'b'}}})
        self.assertEqual((unit['name_source'], unit['name_cite']), ('ours', 'a'))
        self.assertEqual(sorted(unit['registers']), ['put_slice', 'slice_get'])
        self.assertEqual((unit['registers']['slice_get']['name_source'], unit['registers']['slice_get']['name_cite']),
                         ('public', 'b'))
        self.assertNotIn('name_source', unit['registers']['put_slice'])

    def test_the_unit_source_reaches_the_written_source(self):
        import tomllib
        self.gen({'unit': {'source': 'ours', 'cite': 'a'}})
        got = tomllib.loads(gen_headers.toml_of('bedrock', gen_headers.CHIPS['bedrock']))
        self.assertEqual((got['name_source'], got['name_cite']), ('ours', 'a'))

    def test_the_name_source_may_differ_by_variant(self):
        for source, want in (({'bedrock': 'the header', 'other': 'a table'}, 'the header'), ('one text', 'one text')):
            json.dump({'name_source': source}, open('tools/configs/bedrock.json', 'w'))
            unit = gen_headers.gen('bedrock', gen_headers.CHIPS['bedrock'])[0]
            self.assertTrue(unit['from'].endswith('names from ' + want), unit['from'])
        json.dump({'name_source': {'other': 'a table'}}, open('tools/configs/bedrock.json', 'w'))
        with self.assertRaises(SystemExit):
            gen_headers.gen('bedrock', gen_headers.CHIPS['bedrock'])

    def test_a_row_the_census_lacks_is_an_error(self):
        with self.assertRaises(SystemExit):
            self.gen({'unit': {'source': 'ours', 'cite': 'a'}, 'registers': {'0x99': {'source': 'public', 'cite': 'b'}}})


class NameAuditRows(unittest.TestCase):
    """name_audit needs no unit entry, a source needs no cite, and a row of an address space is keyed SPACE/OFFSET."""

    def setUp(self):
        self.old = os.getcwd()
        self.addCleanup(os.chdir, self.old)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        os.chdir(tmp.name)
        os.makedirs('tools/configs')
        d = 'chips/bedrock/census/'
        write(d + 'census.tsv', ['variant', 'space', 'offset', 'idx', 'name', 'access_seen', 'widths', 'halves', 'sites', 'functions', 'images'],
              [['bedrock', '', '0x78', '0', '', 'r', '8', '0', '1', '1', 'ip35-kernel'],
               ['bedrock', 'boot-space', '0x78', '0', '', 'r', '8', '0', '1', '1', 'ip35-kernel']])
        write(d + 'census-sites.tsv', SITE[:-1] + ['space', 'basis'],
              [['ip35-kernel', 'reads_reg', '0', 'ld', 'r', '8', '0x78', '0', 'bedrock', '', 'image-hint'],
               ['ip35-kernel', 'reads_boot', '0', 'ld', 'r', '8', '0x78', '0', 'bedrock', 'boot-space', 'image-hint']])
        write(d + 'fields.tsv', ['variant', 'register', 'kind', 'bits_or_value', 'source', 'sites'], [])
        json.dump({'address_spaces': {'window-18': {'space': 'boot-space', 'slot_bytes': 4}},
                   'unit_note': 'Rows the sibling units name are left out.',
                   'name_audit': {'registers': {'0x78': {'name': 'reg_a', 'source': 'ours'},
                                                'boot-space/0x78': {'name': 'off_000078'}}}},
                  open('tools/configs/bedrock.json', 'w'))

    def test_registers_are_renamed_without_a_unit_entry_or_a_cite(self):
        unit = gen_headers.gen('bedrock', gen_headers.CHIPS['bedrock'])[0]
        self.assertEqual(sorted(unit['registers']), ['boot_space_off_000078', 'reg_a'])
        self.assertEqual(unit['registers']['reg_a']['name_source'], 'ours')
        self.assertNotIn('name_cite', unit['registers']['reg_a'])
        self.assertNotIn('name_source', unit)

    def test_unit_note_is_part_of_the_unit_doc(self):
        unit = gen_headers.gen('bedrock', gen_headers.CHIPS['bedrock'])[0]
        self.assertIn('Rows the sibling units name are left out.', unit['doc'])

    def test_audited_names_do_not_claim_routine_names(self):
        unit = gen_headers.gen('bedrock', gen_headers.CHIPS['bedrock'])[0]
        self.assertNotIn('accessor routine names', unit['doc'])


class AddressTaken(unittest.TestCase):
    """A row that mixes an address taken with word accesses is a register; an address taken alone is a constant."""

    def test_flag_beside_word_accesses_is_a_register(self):
        old = os.getcwd()
        self.addCleanup(os.chdir, old)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        os.chdir(tmp.name)
        d = 'chips/bedrock/census/'
        write(d + 'census.tsv', ROW, [['bedrock', '0x28', '0', '', 'arw', '0,4', '0', '9', '2', 'ip35-kernel'],
                                      ['bedrock', '0x30', '0', '', 'a', '0', '0', '1', '1', 'ip35-kernel']])
        write(d + 'census-sites.tsv', SITE, [])
        write(d + 'fields.tsv', ['variant', 'register', 'kind', 'bits_or_value', 'source', 'sites'], [])
        unit = gen_headers.gen('bedrock', gen_headers.CHIPS['bedrock'])[0]
        reg = unit['registers']['28']
        self.assertEqual((reg['access'], reg['width']), ('rw', 32))
        self.assertIn('address also taken', reg['from'])
        self.assertNotIn('28', unit.get('constants', {}))
        self.assertIn('30', unit['constants'])
        self.assertNotIn('30', unit['registers'])


class RegisterAccess(unittest.TestCase):
    """A config's register_access overrides a census direction."""

    def setUp(self):
        self.old = os.getcwd()
        self.addCleanup(os.chdir, self.old)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        os.chdir(tmp.name)
        os.makedirs('tools/configs')
        d = 'chips/bedrock/census/'
        write(d + 'census.tsv', ROW, [['bedrock', '0x20', '0', '', 'w', '8', '0', '1', '1', 'ip35-kernel']])
        write(d + 'census-sites.tsv', SITE, [])
        write(d + 'fields.tsv', ['variant', 'register', 'kind', 'bits_or_value', 'source', 'sites'], [])

    def gen(self, over):
        json.dump({'register_access': over}, open('tools/configs/bedrock.json', 'w'))
        return gen_headers.gen('bedrock', gen_headers.CHIPS['bedrock'])[0]

    def test_override_sets_access_and_keeps_the_note(self):
        reg = self.gen({'0x20': {'access': 'rw', 'from': 'read back by a table walk'}})['registers']['20']
        self.assertEqual(reg['access'], 'rw')
        self.assertIn('read back by a table walk', reg['from'])

    def test_override_of_a_missing_row_is_an_error(self):
        with self.assertRaises(SystemExit):
            self.gen({'0x99': {'access': 'rw', 'from': 'x'}})

    def test_override_with_a_bad_access_is_an_error(self):
        with self.assertRaises(SystemExit):
            self.gen({'0x20': {'access': 'x', 'from': 'x'}})


class Overlay(unittest.TestCase):
    """A chip written as an overlay (XBridge on Bridge) loads to the unit the census gave it."""

    def test_overlay_merges_to_the_full_unit(self):
        import tomllib
        old = os.getcwd()
        self.addCleanup(os.chdir, old)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        os.chdir(tmp.name)
        os.makedirs('chips/bridge/census')
        row = lambda v, off, acc, sites: [v, off, '0', '', acc, '4', '4', sites, '1', 'ip27-kernel']
        write('chips/bridge/census/census.tsv', ROW, [row('bridge', '0x0', 'r', '5'), row('xbridge', '0x0', 'r', '3'),
                                                        row('xbridge', '0x170', 'r', '2')])
        write('chips/bridge/census/census-sites.tsv', SITE, [])
        write('chips/bridge/census/fields.tsv', ['variant', 'register', 'kind', 'bits_or_value', 'source', 'sites'], [])
        base = tomllib.loads(gen_headers.toml_of('bridge', gen_headers.CHIPS['bridge']))
        ov = tomllib.loads(gen_headers.overlay_of('xbridge', 'bridge'))
        merged = loader.apply_overlay(base, ov, 'x', 'xbridge')
        full, _ = gen_headers.gen('xbridge', gen_headers.CHIPS['xbridge'])
        want = normalize(full)
        got = normalize(merged)
        self.assertEqual(got['registers'], want['registers'])
        self.assertEqual(got['constants'], want['constants'])
        self.assertEqual(got['prefix'], 'XBRIDGE')
        self.assertEqual(got['c']['legacy_header'], 'include/xbridge.h')
        self.assertEqual(list(ov['add']['registers']), ['170'])


class CurrentLayout(unittest.TestCase):
    """A workspace that has moved: census tables under devices/, register maps written beside them."""

    def setUp(self):
        old = os.getcwd()
        self.addCleanup(os.chdir, old)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        os.chdir(tmp.name)
        row = lambda v, off, acc, sites: [v, off, '0', '', acc, '4', '4', sites, '1', 'ip27-kernel']
        write('devices/bridge/census/census.tsv', ROW, [row('bridge', '0x0', 'r', '5'), row('xbridge', '0x0', 'r', '3'),
                                                        row('xbridge', '0x170', 'r', '2')])
        write('devices/bridge/census/census-sites.tsv', SITE, [])
        write('devices/bridge/census/fields.tsv', ['variant', 'register', 'kind', 'bits_or_value', 'source', 'sites'], [])

    def test_census_is_read_from_devices_and_the_unit_has_no_forwarding_header(self):
        self.assertTrue(gen_headers.current())
        rows, _ = gen_headers.load('bridge', 'bridge')
        self.assertEqual(len(rows), 1)
        unit, _ = gen_headers.gen('bridge', gen_headers.CHIPS['bridge'])
        self.assertNotIn('legacy_header', unit['c'])

    def test_main_writes_register_maps_under_devices(self):
        gen_headers.main()
        self.assertTrue(os.path.isfile('devices/bridge/registers.toml'))
        self.assertTrue(os.path.isfile('devices/bridge/registers.xbridge.toml'))
        self.assertFalse(os.path.exists('devices/xbridge/registers.toml'))
        self.assertFalse(os.path.exists('defs'))
        # the synthetic census has no register names, so the maps do not load; the layout is what is tested
        found = [(x.rel, x.kind) for x in loader.Layout('.').register_sources() if x.dir == 'devices/bridge']
        self.assertEqual(found, [('devices/bridge/registers.toml', 'base'), ('devices/bridge/registers.xbridge.toml', 'overlay')])
        with open('devices/bridge/registers.xbridge.toml') as f:
            self.assertIn('It patches devices/bridge/registers.toml.', f.read())
        with open('devices/bridge/registers.toml') as f:
            self.assertIn('from devices/bridge/census/.', f.readline())


class BootSpace(unittest.TestCase):
    """Boot-space accesses keep their own rows, and the header keeps old names as aliases."""

    CFG = {'address_spaces': {'window-18': {'space': 'boot-space', 'slot_bytes': 4}},
           'deprecated_defines': [
               {'name': 'BEDROCK_OLD_NAME', 'space': 'boot-space', 'offset': '0x78', 'why': 'was a boot-space row'},
               {'name': 'BEDROCK_OLD_NAME_B_0', 'space': '', 'offset': '0x78', 'field': '_B_0', 'why': 'was a boot-space row'}]}
    SCAN = ['image', 'function', 'addr', 'insn', 'rw', 'width', 'partial', 'window', 'offset', 'idx', 'variant', 'basis']

    def setUp(self):
        self.old = os.getcwd()
        self.addCleanup(os.chdir, self.old)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        os.chdir(tmp.name)
        os.makedirs('tools/configs')
        cfg = dict(self.CFG, asic='bedrock', mode='no-spec', variant_model={'default': {'access': 'dw64'}})
        json.dump(cfg, open('tools/configs/bedrock.json', 'w'))
        site = lambda fn, win, insn, w, off: ['ip35-kernel', fn, '1000', insn, 'r', w, '0', win, off, '0', 'bedrock', 'image-hint']
        write('sites.tsv', self.SCAN, [
            site('reg_reader', 'local-block-window', 'ld', '8', '0x78'),
            site('reg_reader', 'local-block-window', 'ld', '8', '0x98'),
            site('boot_reader', 'window-18', 'ld', '8', '0x78'),
            site('boot_word', 'window-18', 'lwu', '4', '0x9c'),
        ])
        json.dump({}, open('ref.json', 'w'))
        subprocess.run([sys.executable, os.path.join(HERE, 'join.py'), 'tools/configs/bedrock.json', '--sites', 'sites.tsv',
                        '--ref', 'ref.json', '--out', 'out'], check=True, capture_output=True)
        self.rows = list(csv.DictReader(open('out-census.tsv'), delimiter='\t'))

    def test_window_is_part_of_the_row_key(self):
        got = sorted((r['space'], r['offset'], r['widths'], r['sites']) for r in self.rows)
        self.assertEqual(got, [('', '0x78', '8', '1'), ('', '0x98', '8', '1'),
                               ('boot-space', '0x78', '8', '1'), ('boot-space', '0x9c', '4', '1')])

    def test_boot_space_row_is_not_compared_and_has_no_register_flag(self):
        boot = [r for r in self.rows if r['space']]
        self.assertTrue(all(r['model'] == 'out-of-scope' and not r['flags'] for r in boot))

    def test_register_row_keeps_its_width(self):
        reg = {r['offset']: r for r in self.rows if not r['space']}
        self.assertEqual(reg['0x98']['widths'], '8')

    def test_sites_carry_their_space(self):
        sites = list(csv.DictReader(open('out-census-sites.tsv'), delimiter='\t'))
        self.assertEqual({(s['function'], s['space']) for s in sites},
                         {('reg_reader', ''), ('boot_reader', 'boot-space'), ('boot_word', 'boot-space')})

    def test_header_separates_the_spaces_and_keeps_old_names(self):
        d = 'chips/bedrock/census/'
        os.makedirs(d)
        for f in ('census', 'census-sites'):
            os.replace('out-%s.tsv' % f, d + f + '.tsv')
        write(d + 'fields.tsv', ['variant', 'space', 'register', 'source', 'kind', 'bits_or_value', 'sites', 'functions', 'example'],
              [['bedrock', '', '0x78', 'load', 'mask', '0', '1', '1', 'x']])
        defs, aliases = macros('bedrock')
        self.assertEqual(defs.get('BEDROCK_REG_READER'), 0x78)
        self.assertEqual(defs.get('BEDROCK_BOOT_SPACE_BOOT_READER'), 0x78)
        self.assertEqual(defs.get('BEDROCK_BOOT_SPACE_BOOT_WORD'), 0x9c)
        self.assertEqual(aliases.get('BEDROCK_OLD_NAME'), 'BEDROCK_BOOT_SPACE_BOOT_READER')


class HubAccessMerge(unittest.TestCase):
    """The Hub keeps one register per offset; its access is the union over the idx-0 and idx-1 rows."""

    def test_read_row_and_alias_store_row_make_a_read_write_register(self):
        old = os.getcwd()
        self.addCleanup(os.chdir, old)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        os.chdir(tmp.name)
        d = 'chips/hub/census/'
        row = lambda off, idx, acc, name: ['?', off, idx, name, acc, '8', '0', '1', '1', 'ip27-unix']
        write(d + 'census.tsv', ROW, [
            row('0x18', '0', 'r', 'PI_REGION_PRESENT'),
            row('0x18', '1', 'w', 'PI_REGION_PRESENT'),
            row('0x20', '0', 'r', 'PI_CPU_NUM'),
        ])
        write(d + 'census-sites.tsv', SITE, [])
        write(d + 'fields.tsv', ['variant', 'register', 'kind', 'bits_or_value', 'source', 'sites'], [])
        unit, _ = gen_headers.gen('hub', gen_headers.CHIPS['hub'])
        regs = unit['registers']
        self.assertEqual(regs['pi_region_present']['access'], 'rw')
        self.assertEqual(regs['pi_cpu_num']['access'], 'r')
        self.assertIn('(r)', regs['pi_region_present']['from'])
        self.assertIn('(w, indexed)', regs['pi_region_present']['from'])


class AliasFold(unittest.TestCase):
    """A config's alias_folds puts a register reached through a second alias on the first alias's offset."""

    def setUp(self):
        self.old = os.getcwd()
        self.addCleanup(os.chdir, self.old)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        os.chdir(tmp.name)
        os.makedirs('tools/configs')
        d = 'chips/bedrock/census/'
        write(d + 'census.tsv', ROW, [['bedrock', '0x20', '0', '', 'r', '8', '0', '1', '1', 'ip35-kernel'],
                                      ['bedrock', '0x800020', '1', '', 'w', '8', '0', '1', '1', 'ip35-kernel'],
                                      ['bedrock', '0x800100', '0', '', 'r', '8', '0', '1', '1', 'ip35-kernel']])
        write(d + 'census-sites.tsv', SITE, [['ip35-kernel', 'get_slice', '0', 'ld', 'r', '8', '0x20', '0', 'bedrock', 'image-hint'],
                                             ['ip35-kernel', 'put_slice', '0', 'sd', 'w', '8', '0x800020', '1', 'bedrock', 'image-hint'],
                                             ['ip35-kernel', 'only_alias', '0', 'ld', 'r', '8', '0x800100', '0', 'bedrock', 'image-hint']])
        write(d + 'fields.tsv', ['variant', 'register', 'kind', 'bits_or_value', 'source', 'sites'],
              [['bedrock', '0x800020', 'mask', '3:0', 'load', '1']])
        json.dump({'alias_folds': [{'lo': '0x800000', 'hi': '0x1000000', 'sub': '0x800000'}]}, open('tools/configs/bedrock.json', 'w'))
        self.unit = gen_headers.gen('bedrock', gen_headers.CHIPS['bedrock'])[0]

    def test_both_aliases_are_one_register_at_the_first_offset(self):
        regs = {r['offset']: (n, r) for n, r in self.unit['registers'].items()}
        self.assertEqual(sorted(regs), [0x20, 0x100])
        self.assertEqual(regs[0x20][1]['access'], 'rw')
        self.assertEqual(regs[0x100][0], 'only_alias')

    def test_fields_of_the_alias_follow_the_register(self):
        self.assertEqual(self.unit['constants']['GET_SLICE_B_3_0']['value'], 0xf)

    def test_without_the_config_the_aliases_stay_apart(self):
        os.remove('tools/configs/bedrock.json')
        unit = gen_headers.gen('bedrock', gen_headers.CHIPS['bedrock'])[0]
        self.assertEqual(sorted(r['offset'] for r in unit['registers'].values()), [0x20, 0x800020, 0x800100])


class UnitPrefixNotDoubled(unittest.TestCase):
    def test_symbol_starting_with_the_chip_name_is_not_prefixed_twice(self):
        old = os.getcwd()
        self.addCleanup(os.chdir, old)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        os.chdir(tmp.name)
        d = 'chips/hub/census/'
        write(d + 'census.tsv', ROW, [['?', '0x4002c8', '0', '', 'r', '8', '0', '1', '1', 'ip27-unix'],
                                      ['?', '0x20', '0', '', 'r', '8', '0', '1', '1', 'ip27-unix'],
                                      ['?', '0x28', '0', 'HUB_GIVEN', 'r', '8', '0', '1', '1', 'ip27-unix']])
        site = lambda fn, off: ['ip27-unix', fn, '0', 'ld', 'r', '8', off, '0', '?', 'direct']
        write(d + 'census-sites.tsv', SITE, [site('hub_error_devenable', '0x4002c8'), site('get_slice', '0x20')])
        write(d + 'fields.tsv', ['variant', 'register', 'kind', 'bits_or_value', 'source', 'sites'], [])
        unit, _ = gen_headers.gen('hub', gen_headers.CHIPS['hub'])
        self.assertIn('error_devenable', unit['registers'])
        self.assertNotIn('hub_error_devenable', unit['registers'])
        self.assertIn('get_slice', unit['registers'])
        self.assertIn('hub_given', unit['registers'])       # an explicit name is the register's own


if __name__ == '__main__':
    unittest.main()

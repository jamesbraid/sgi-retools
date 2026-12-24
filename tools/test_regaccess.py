#!/usr/bin/env python3
"""Tests of regaccess.py's naming and classification of Ghidra's rows, and of how `inventory.py status` reads them.
The walk itself is tested by ghidra/scripts/tests/flow_synthetic.py.

Run: tools/re-run python3 retools/tools/test_regaccess.py
"""
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, 'defs'))
import regaccess  # noqa: E402

try:
    import inventory_grade as grade
    import inventory_io
except ImportError:      # the toolchain image has pyelftools; a bare host may not
    grade = None

CFG = {'windows': [{'name': 'CRIME', 'physical': '0x14000000', 'size': '0x1000'},
                   {'name': 'RAM', 'physical': '0x30000000', 'size': '0x100', 'memory': True}]}
MAP = '''[[region]]
platform = "ip27"
name = "hub"
base = 0x0
length = 0x800000
space = "node-local"
base_formula = "0x9200000001000000 | base"
unit = "hub"
kind = "registers"
grade = "established"
from = "x.md"

[[region]]
platform = "ip27"
name = "work area"
base = 0x380000
length = 0x1000
unit = "none"
kind = "ram"
grade = "established"
from = "x.md"
'''
HUB = ('{"rows":[{"kind":"register","name":"pi_cpu_num","offset":32,"width":64,"count":2,"stride":8,"space":null}]}')


def xref(directory, sites):
    with open(os.path.join(directory, 'functions.tsv'), 'w') as f:
        f.write('entry\tname\tunplaced\n0x100\tf\t2\n')
    with open(os.path.join(directory, 'sites.tsv'), 'w') as f:
        f.write('function\tsite\tkind\taddress\tphysical\twidth\tvalue\tuses\tgrade\thow\n')
        for address, how in sites:
            f.write('0x100\t0x104\tstore\t%s\t\t8\t0x1\t\testablished\t%s\n' % (address, how))


class Rows(unittest.TestCase):
    def test_devices_are_named_and_memory_is_only_counted(self):
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, 'devices'))
            os.makedirs(os.path.join(root, 'generated', 'json'))
            with open(os.path.join(root, 'devices', 'address-map.toml'), 'w') as f:
                f.write(MAP)
            with open(os.path.join(root, 'generated', 'json', 'hub.json'), 'w') as f:
                f.write(HUB)
            xref(root, [('0xb4000008', 'absolute'),            # KSEG1 form of a physical window
                        ('0x9200000001000028', 'absolute'),    # the second of a register pair in the map
                        ('0xbf000000', 'absolute'),            # uncached, nothing names it
                        ('0x30000010', 'absolute'),            # a memory window
                        ('0xa0380004', 'absolute'),            # memory through its uncached alias
                        ('0x12345678', 'absolute'),            # plain memory
                        ('', 'mapping ge+0x40'),
                        ('0x14000010', 'indexed')])            # a structure field that looks like a window
            rows, counts = regaccess.rows_of(root, 'IP27/unix', 'ab' * 32, regaccess.Names(root, CFG))
        self.assertEqual([(r.get('window'), r.get('offset'), r['registers']) for r in rows],
                         [('CRIME', '0x8', []), (None, None, ['hub.pi_cpu_num[1]']), (None, None, []), ('ge', '0x40', [])])
        self.assertEqual((counts['memory'], counts['unplaced']), (4, 2))


class Seeds(unittest.TestCase):
    def test_a_binary_gets_the_rules_that_name_it(self):
        cfg = {'gp_literals': [{'binaries': ['*IP27'], 'sections': ['.sdata']}],
               'bases': [{'type': 'argument', 'function': 'f', 'reg': 4, 'window': 'HUB', 'binaries': ['*IP27']},
                         {'type': 'return', 'function': 'g', 'window': 'IOC3'}]}
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, 'tools', 'config'))
            with open(os.path.join(root, 'tools', 'config', 'inventory-config.json'), 'w') as f:
                json.dump(cfg, f)
            regaccess.write_seeds(root, 'unix.IP27', 'a', 5)
            regaccess.write_seeds(root, 'unix.IP30', 'b')
            seeds = os.path.join(root, regaccess.WORK, 'seeds')
            with open(os.path.join(seeds, 'a.tsv')) as f, open(os.path.join(seeds, 'b.tsv')) as g:
                self.assertEqual(f.read(), 'gp\t5\nliteral\t.sdata\nargument\tf\ta0\tHUB\t0\nreturn\tg\tIOC3\t0\n')
                self.assertEqual(g.read(), 'return\tg\tIOC3\t0\n')


@unittest.skipUnless(grade, 'no pyelftools here')
class Grading(unittest.TestCase):
    def test_an_observed_register_is_located_with_its_values(self):
        out = {'mmio': [{'window': 'CRIME', 'offset': '0x8', 'status': 'undocumented'},
                        {'window': 'CRIME', 'offset': '0x10', 'status': 'undocumented'}],
               'spec-registers': [{'window': 'CRIME', 'offset': '0x0', 'count': 2, 'stride': 8, 'width': 64,
                                   'status': 'understood'}]}
        row = {'window': 'CRIME', 'offset': '0x8', 'access': 'w', 'width': 8, 'value': '0x1|0x0', 'binary': 'b',
               'site': '0x104'}
        with tempfile.NamedTemporaryFile('w', suffix='.jsonl') as f:
            f.write(inventory_io.jsonl_text([{'access_schema': 1}, row]))
            f.flush()
            grade.apply_access(f.name, out, [])
        self.assertEqual([(r['status'], r.get('section')) for r in out['mmio']],
                         [('located', 'w8=0x0|0x1, 1 sites'), ('undocumented', None)])
        self.assertEqual(out['spec-registers'][0]['status'], 'understood')


if __name__ == '__main__':
    unittest.main()

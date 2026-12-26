#!/usr/bin/env python3
"""Tests of regaccess.py's naming and classification of Ghidra's rows, and of how `inventory.py status` reads them.
The walk itself is tested by ghidra/scripts/tests/flow_synthetic.py.

Run: tools/re-run python3 retools/tools/test_regaccess.py
"""
import json
import os
import struct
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

CFG = {'bases': [{'type': 'constant', 'window': 'BOARD', 'lo': '0x15000000', 'hi': '0x15001000', 'computed': True}],
       'windows': [{'name': 'CRIME', 'physical': '0x14000000', 'size': '0x1000'},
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
                        ('', 'unplaced ge'),
                        ('0x14000010', 'indexed'),             # a structure field that looks like a window
                        ('0x15000000', 'indexed')])            # a window's bare base: no register is known
            rows, counts = regaccess.rows_of(root, 'IP27/unix', 'ab' * 32, regaccess.Names(root, CFG))
        self.assertEqual([(r.get('window'), r.get('offset'), r['registers']) for r in rows],
                         [('CRIME', '0x8', []), (None, None, ['hub.pi_cpu_num[1]']), (None, None, []), ('ge', '0x40', []),
                          ('ge', None, []), (None, None, [])])
        self.assertEqual((counts['memory'], counts['unaddressed']), (4, 2))

    def test_a_sent_number_outside_the_ranges_is_not_an_ioctl(self):
        with tempfile.TemporaryDirectory() as root:
            xref(root, [])
            with open(os.path.join(root, 'sites.tsv'), 'a') as f:
                for value, how in (('0x6d670002', 'sent'), ('0x5', 'sent'), ('0x123', 'handled')):
                    f.write('0x100\t0x104\tioctl\t\t\t4\t%s\t\testablished\t%s\n' % (value, how))
            cfg = {'ioctls': {'ranges': [['0x6d670000', '0x6d67ffff']]}}
            rows, counts = regaccess.rows_of(root, 'gfx', 'ab' * 32, regaccess.Names(root, cfg))
        self.assertEqual([(r['value'], r['how']) for r in rows], [('0x6d670002', 'sent'), ('0x123', 'handled')])
        self.assertEqual(counts['ioctl sites'], 2)

    @unittest.skipUnless(grade, 'no pyelftools here')
    def test_a_token_counts_where_no_store_to_its_port_came_first(self):
        cfg = {'tokens': {'sources': [{'type': 'stores', 'window': 'FIFO', 'lo': 0, 'hi': 8, 'kind': 'token',
                                       'value_mask': '0xffff', 'first_store_only': True, 'partial_words': True}]}}
        site = '0x100\t%s\tstore\t\t\t4\t%s\t\tinferred\tmapping FIFO+0x%x\t%s\t%d\n'
        with tempfile.TemporaryDirectory() as root:
            xref(root, [])
            with open(os.path.join(root, 'sites.tsv'), 'w') as f:
                f.write('function\tsite\tkind\taddress\tphysical\twidth\tvalue\tuses\tgrade\thow\tbits\tblock\n')
                f.write('0x100\t0x100\tcfg\t\t\t\t3;0>1,0>2,\t\t\t\t\t\n')
                f.write(site % ('0x104', '0x10001', 0, '', 0))
                f.write(site % ('0x108', '0x2', 4, '', 1))                   # follows the first on every path
                f.write(site % ('0x10c', '?', 4, '0x61:0xff9e', 2))          # so does this one
            rows, _ = regaccess.rows_of(root, 'gfx', 'ab' * 32, regaccess.Names(root, cfg))
        self.assertEqual([r['value'] for r in rows if r['access'] == 'token'], ['0x1'])


class Rules(unittest.TestCase):
    def test_decoders_and_packet_headers_name_more_registers(self):
        cfg = {'windows': [{'name': 'board', 'size': '0x500000'}, {'name': 'display', 'size': '0x4000'}],
               'decoders': [{'type': 'stride', 'window': 'board', 'lo': '0x1000', 'hi': '0x2000', 'stride': 8,
                             'to_window': 'display'},
                            {'type': 'port-field', 'window': 'board', 'offset': '0x10', 'to_window': 'display',
                             'when': [{'shift': 28, 'mask': '0xf', 'in': [3]}], 'field': {'shift': 14, 'mask': '0x3fff'}}],
               'packets': [{'window': 'board', 'type': {'shift': 30, 'mask': 3, 'eq': 0}, 'count': {'shift': 16, 'mask': '0x3fff'},
                            'index': {'mask': '0x1fff'}}]}
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, 'functions.tsv'), 'w') as f:
                f.write('entry\tname\tunplaced\n0x100\tf\t0\n')
            with open(os.path.join(root, 'sites.tsv'), 'w') as f:
                f.write('function\tsite\tkind\taddress\tphysical\twidth\tvalue\tuses\tgrade\thow\n')
                f.write('0x100\t0x104\tload\t\t\t4\t\t\tinferred\tmapping board+0x1010\n')
                f.write('0x100\t0x108\tstore\t\t\t4\t0x30014000\t\tinferred\tmapping board+0x10\n')
                # two data words, and the pointer is stepped past them
                f.write('0x100\t0x10c\tcursor\t0x10c\t\t4\t0x10010\t\tinferred\t0 12 0\n')
                f.write('0x100\t0x110\tcursor\t0x10c\t\t4\t0xffffffff\t\tinferred\t4 12 4\n')
                f.write('0x100\t0x114\tcursor\t0x10c\t\t4\t0xffffffff\t\tinferred\t8 12 8\n')
            rows, counts = regaccess.rows_of(root, 'unix.IP30', 'ab' * 32, regaccess.Names(root, cfg))
        self.assertEqual([(r['access'], r['window'], r['offset']) for r in rows],
                         [('r', 'display', '0x2'), ('w', 'board', '0x10'), ('w', 'display', '0x5'),
                          ('packet', 'board', '0x40'), ('packet', 'board', '0x44')])

    def test_walk_switches_follow_the_file_name(self):
        rules = regaccess.walk_rules('/nonexistent')
        self.assertEqual(regaccess.walk_options(rules, 'root/x/unix.IP30'), '--returning cmn_err,icmn_err')
        self.assertIn('IrixGp.java', regaccess.walk_options(rules, 'root/x/libGLcore.so.1'))


def relocatable():
    """An n32 ET_REL: a global function `f` in .text whose first word has a RELA HI16 against `g` + 4."""
    names = [b'', b'.text', b'.rela.text', b'.symtab', b'.strtab', b'.shstrtab']
    shstr = b'\0'.join(names) + b'\0'
    strtab = b'\0f\0g\0'
    symtab = bytes(16) + struct.pack('>IIIBBH', 1, 0, 8, 0x12, 0, 1) + struct.pack('>IIIBBH', 3, 0, 0, 0x10, 0, 0)
    bodies = [b'', struct.pack('>II', 0x3c020000, 0x03e00008), struct.pack('>IIi', 0, (2 << 8) | 5, 4), symtab, strtab, shstr]
    offsets, pos = [], 52
    for b in bodies:
        offsets.append(pos)
        pos += len(b)
    head = [(0, 0, 0, 0, 0), (1, 6, 0, 0, 0), (4, 0, 3, 1, 12), (2, 0, 4, 1, 16), (3, 0, 0, 0, 0), (3, 0, 0, 0, 0)]
    sections = b''.join(struct.pack('>10I', shstr.index(n + b'\0') if n else 0, kind, flags, 0, o, len(b), link, info, 4, size)
                        for n, b, o, (kind, flags, link, info, size) in zip(names, bodies, offsets, head))
    return (b'\x7fELF\x01\x02\x01' + bytes(9) +
            struct.pack('>HHIIIIIHHHHHH', 1, 8, 1, 0, 0, pos, 0x20000020, 52, 0, 0, 40, len(names), 5)
            + b''.join(bodies) + sections)


@unittest.skipUnless(grade, 'no pyelftools here')
class Preparing(unittest.TestCase):
    def test_an_object_names_its_functions_and_unrelocated_halves(self):
        data = relocatable()
        with tempfile.NamedTemporaryFile() as f:
            f.write(data)
            f.flush()
            lines = regaccess.elf_seeds(data, None, f.name)
            sizes = {}
            regaccess.elf_seeds(data, {'group': {'string_names': 'f'}, 'data': data}, f.name, sizes)
        self.assertEqual(sizes['f'], 8)
        self.assertEqual(lines, [('hi16', '.text', '0', 'g', '4'), ('function', '.text', '0', 'f'), ('fill', '.text')])

    def test_a_pointer_passed_between_objects_is_seeded_and_walked_again(self):
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, regaccess.WORK, 'seeds'))
            entries = [('a.o', 'x.a(a.o)', 'aa', ''), ('b.o', 'x.a(b.o)', 'bb', '')]
            with open(os.path.join(root, regaccess.WORK, 'plan.tsv'), 'w') as f:
                f.writelines('\t'.join(e) + '\n' for e in entries)
            for (path, _, sha, _), function, passed in zip(entries, ('caller', 'callee'), ('callee regs 16', None)):
                open(os.path.join(root, regaccess.WORK, 'seeds', sha + '.tsv'), 'w').close()
                d = regaccess.ghidra_dir(root, path)
                os.makedirs(d)
                with open(os.path.join(d, 'functions.tsv'), 'w') as f:
                    f.write('entry\tname\tunplaced\n0x100\t%s\t0\n' % function)
                with open(os.path.join(d, 'sites.tsv'), 'w') as f:
                    f.write('function\tsite\tkind\taddress\tphysical\twidth\tvalue\tuses\tgrade\thow\n')
                    if passed:
                        f.write('0x100\t0x104\tpass\t0x0\t\t0\t\t\tinferred\t%s\n' % passed)
            regaccess.link(None, root)
            with open(os.path.join(root, regaccess.WORK, 'seeds', 'bb.tsv')) as f:
                self.assertEqual(f.read(), 'argument\t\\Qcallee\\E\ta0\tregs\t16\n')
            with open(os.path.join(root, regaccess.WORK, 'rewalk.tsv')) as f:
                self.assertEqual(f.read().split('\t')[1], 'x.a(b.o)')


class Fragments(unittest.TestCase):
    def test_an_unnamed_function_inside_a_named_ones_size_takes_its_name(self):
        functions = {e: {'name': n} for e, n in (('0x100', 'ioctl'), ('0x180', ''), ('0x200', ''), ('0x300', 'g'))}
        regaccess.name_fragments(functions, {'ioctl': 0x100})
        self.assertEqual([f['name'] for f in functions.values()], ['ioctl', 'ioctl', '', 'g'])


class Heap(unittest.TestCase):
    def test_only_a_large_object_gets_a_larger_heap(self):
        self.assertEqual(regaccess.heap_option(2 << 20), '')
        self.assertEqual(regaccess.heap_option(12 << 20), ' --heap 14G')


class Seeds(unittest.TestCase):
    def test_a_binary_gets_the_rules_that_name_it(self):
        cfg = {'gp_literals': [{'binaries': ['*IP27'], 'sections': ['.sdata']}],
               'bases': [{'type': 'argument', 'function': 'f', 'reg': 4, 'window': 'HUB', 'binaries': ['*IP27']},
                         {'type': 'return', 'function': 'g', 'window': 'IOC3'},
                         {'type': 'field', 'disp': 8, 'window': 'X', 'binaries': ['*IP32']}]}
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, 'tools', 'config'))
            with open(os.path.join(root, 'tools', 'config', 'inventory-config.json'), 'w') as f:
                json.dump(cfg, f)
            regaccess.write_seeds(root, 'unix.IP27', 'unix.IP27', 'a', 5)
            regaccess.write_seeds(root, 'unix.IP30', 'unix.IP30', 'b')
            regaccess.write_seeds(root, 'unix.IP32', 'unix.IP32', 'c')
            seeds = os.path.join(root, regaccess.WORK, 'seeds')
            with open(os.path.join(seeds, 'c.tsv')) as f:
                self.assertEqual([l.split('\t')[3] for l in f if l.startswith('field')], ['4', '8'])
            with open(os.path.join(seeds, 'a.tsv')) as f, open(os.path.join(seeds, 'b.tsv')) as g:
                self.assertEqual(f.read(), 'gp\t5\nliteral\t.sdata\nargument\tf\ta0\tHUB\t0\nreturn\tg\tIOC3\t0\npasses\n')
                self.assertEqual(g.read(), 'return\tg\tIOC3\t0\npasses\n')

    def test_ioctl_rules_are_passed_to_the_walk(self):
        cfg = {'ioctls': {'send_functions': ['ioctl'],
                          'constants': {'mask': '0xff00', 'value': '0x6400'},
                          'dispatchers': [{'type': 'compare', 'functions': 'gfx_ioctl', 'range': ['0x100', '0x1ff']},
                                          {'type': 'jump-table', 'function': 'x'}]}}
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, 'tools', 'config'))
            with open(os.path.join(root, 'tools', 'config', 'inventory-config.json'), 'w') as f:
                json.dump(cfg, f)
            regaccess.write_seeds(root, 'unix', 'unix', 'a')
            with open(os.path.join(root, regaccess.WORK, 'seeds', 'a.tsv')) as f:
                self.assertEqual(f.read(), 'sender\tioctl\nnumber\t65280\t25600\n'
                                 'dispatcher\tgfx_ioctl\t256\t511\npasses\n')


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

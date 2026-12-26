#!/usr/bin/env python3
"""promkit symbols, against a MIPS blob assembled here and a source tree written here (never SGI bytes or text).

Run: python3 tools/prom/tests/test_symbols.py
"""
import contextlib
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom import analyze, cli  # noqa: E402
from prom.schema import validate  # noqa: E402
from prom import elf  # noqa: E402
from prom.symbols import binary, code_document, source  # noqa: E402

BASE = 0xbfc00000
V0, A0, A1, SP, RA = 2, 4, 5, 29, 31


def i_type(op, rs, rt, imm):
    return op << 26 | rs << 21 | rt << 16 | imm & 0xffff


def lui(rt, imm):
    return i_type(0xf, 0, rt, imm)


def addiu(rt, rs, imm):
    return i_type(9, rs, rt, imm)


def ori(rt, rs, imm):
    return i_type(0xd, rs, rt, imm)


def jal(target):
    return 3 << 26 | (target >> 2) & 0x3ffffff


JR_RA, NOP = 0x03e00008, 0


class Asm:
    """A tiny two-pass assembler: functions made of words, string loads and calls by name, then a string area."""

    def __init__(self):
        self.items = []             # ('fn', name) | ('w', word) | ('str', reg, text) | ('call', name)

    def func(self, name, *body):
        self.items.append(('fn', name))
        self.items.append(('w', addiu(SP, SP, -24)))
        for x in body:
            self.items.append(x if isinstance(x, tuple) else ('w', x))
        self.items += [('w', JR_RA), ('w', addiu(SP, SP, 24))]

    def link(self):
        """(image bytes, {function: offset}, {string: offset})."""
        fn, off = {}, 0
        for it in self.items:
            if it[0] == 'fn':
                fn[it[1]] = off
            else:
                off += 8 if it[0] == 'str' else 4
        texts = []
        for it in self.items:
            if it[0] == 'str' and it[2] not in texts:
                texts.append(it[2])
        at, area = {}, b''
        for t in texts:
            at[t] = off + 0x400 + len(area)
            area += t.encode() + b'\0'
        words = []
        for it in self.items:
            if it[0] == 'w':
                words.append(it[1])
            elif it[0] == 'call':
                words.append(jal(BASE + fn[it[1]]))
            elif it[0] == 'str':
                addr = BASE + at[it[2]]
                words += [lui(it[1], ((addr + 0x8000) >> 16) & 0xffff), addiu(it[1], it[1], addr & 0xffff)]
        return struct.pack('>%dI' % len(words), *words) + b'\0' * 0x400 + area, fn, at


def S(text, reg=A0):
    return ('str', reg, text)


def C(name):
    return ('call', name)


class Tree:
    """A source tree written to a temporary directory that the test removes."""

    def __init__(self, files, case):
        self.dir = tempfile.TemporaryDirectory()
        case.addCleanup(self.dir.cleanup)
        for name, text in files.items():
            path = os.path.join(self.dir.name, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, 'w') as f:
                f.write(text)

    @property
    def root(self):
        return self.dir.name


C_SOURCE = r'''
#define LIMIT 0x4321
static int helper(void);

int
alpha(int x)
{
    printf("alpha says %d: reading the quux register\n", x);
    return beta(x) + gamma_leaf();
}

int
beta(x)
int x;
{
    char *s = "beta banner line, long enough to anchor";
    printf("%s\n", s);
    return helper() + 1;
}

static int
helper(void)
{
    return gamma_leaf() ^ LIMIT;
}

int
gamma_leaf(void)
{
    return 0x1234abcd;
}

unrelated(void)
{
    printf("a message nothing in the image carries\n");
}
'''


def sample_blob(b):
    b.func('alpha', S('alpha says %d: reading the quux register\n'), C('beta'), NOP, C('gamma_leaf'), NOP)
    b.func('beta', S('beta banner line, long enough to anchor'), S('%s\n'), C('helper'), NOP)
    b.func('helper', C('gamma_leaf'), NOP, ori(V0, V0, 0x4321))
    b.func('gamma_leaf', lui(V0, 0x1234), ori(V0, V0, 0xabcd))


def link(blob_fn):
    b = Asm()
    blob_fn(b)
    return b.link()


class SourceTests(unittest.TestCase):
    def test_index_reads_functions_strings_calls_and_constants(self):
        t = Tree({'one.c': C_SOURCE}, self)
        idx = source.build(t.root)
        by = {r.name: r for r in idx.routines}
        self.assertEqual(set(by), {'alpha', 'beta', 'helper', 'gamma_leaf', 'unrelated'})
        self.assertEqual(by['alpha'].strings, ('alpha says %d: reading the quux register\n',))
        self.assertEqual(by['alpha'].calls[:2], ('printf', 'beta'))
        self.assertIn(0x1234abcd, by['gamma_leaf'].consts)
        self.assertIn(0x4321, by['helper'].consts)             # a file-local #define resolves
        self.assertEqual(by['beta'].strings[0][:4], 'beta')    # an old-style definition is a function too

    def test_assembly_entry_points_and_tables(self):
        t = Tree({'x.s': 'LEAF(spin)\n  jal other\n  j done\n  END(spin)\n  .data\nmsg: .asciiz "hello\\n"\n',
                  'y.c': 'int tbl[] = { "go", run_it, "go help", 0 };\nrun_it() { return 1; }\n'}, self)
        idx = source.build(t.root)
        spin = next(r for r in idx.routines if r.name == 'spin')
        self.assertEqual((spin.kind, spin.calls, spin.strings), ('asm', ('other', 'done'), ('hello\n',)))
        tbl = next(x for x in idx.tables if x.name == 'tbl')
        self.assertEqual(tbl.items, (('str', 'go'), ('id', 'run_it'), ('str', 'go help'), ('num', 0)))


class BinaryTests(unittest.TestCase):
    def test_functions_strings_calls_and_constants(self):
        data, fn, at = link(sample_blob)
        img = binary.Image(binary.Unit('image', BASE, data, None))
        starts = binary.find_functions(img, [0])
        self.assertEqual([s for s in starts if s in fn.values()], sorted(fn.values()))
        funcs = {f.start: f for f in binary.analyse(img, starts)}
        self.assertEqual([t for _, t in funcs[fn['beta']].strings],
                         ['beta banner line, long enough to anchor', '%s\n'])
        self.assertEqual(funcs[fn['alpha']].calls, (fn['beta'], fn['gamma_leaf']))
        self.assertIn(0x1234abcd, funcs[fn['gamma_leaf']].consts)

    def test_load_address_is_voted_from_calls(self):
        data, fn, at = link(sample_blob)
        words = struct.unpack('>%dI' % (len(data) // 4), data[:len(data) // 4 * 4])
        self.assertEqual(binary.detect_base(words) & 0xfffffff, BASE & 0xfffffff)


class MatchTests(unittest.TestCase):
    def run_pipeline(self, files=None):
        t = Tree(files or {'one.c': C_SOURCE}, self)
        data, fn, at = link(sample_blob)
        doc, stats = code_document(analyze(data), 'blob.bin', source.build(t.root), 'test', BASE)
        by = {int(f['address']['address'], 16) - BASE: f for f in doc['functions']}
        return doc, by, fn, stats

    def test_strings_anchor_and_calls_propagate(self):
        doc, by, fn, stats = self.run_pipeline()
        self.assertEqual(by[fn['alpha']]['name'], 'alpha')
        self.assertEqual(by[fn['alpha']]['method'], 'string-anchor')
        self.assertEqual(by[fn['beta']]['name'], 'beta')
        self.assertEqual(by[fn['gamma_leaf']]['name'], 'gamma_leaf')       # no string: named through its caller
        self.assertEqual(by[fn['gamma_leaf']]['method'], 'call-graph')
        self.assertEqual(by[fn['helper']]['name'], 'helper')

    def test_a_rename_correction_replaces_the_matchers_name(self):
        t = Tree({'one.c': C_SOURCE}, self)
        data, fn, at = link(sample_blob)
        an = analyze(data)
        fix = [('rename', {'segment': an.segments[0].name, 'address': hex(BASE + fn['alpha']), 'name': 'my_alpha', 'why': 'w'})]
        doc, _ = code_document(an, 'blob.bin', source.build(t.root), 'test', BASE, None, fix)
        validate(doc)
        by = {int(f['address']['address'], 16) - BASE: f for f in doc['functions']}
        self.assertEqual((by[fn['alpha']]['name'], by[fn['alpha']]['method']), ('my_alpha', 'facts'))
        self.assertEqual(by[fn['beta']]['name'], 'beta')

    def test_output_validates_orders_by_address_and_names_no_file(self):
        doc, by, fn, stats = self.run_pipeline()
        validate(doc)
        addrs = [int(f['address']['address'], 16) for f in doc['functions']]
        self.assertEqual(addrs, sorted(addrs))
        text = json.dumps(doc)
        self.assertNotIn('one.c', text)
        self.assertNotIn('.c"', text)
        self.assertEqual(doc['image']['sha256'], analyze(link(sample_blob)[0]).sha256)

    def test_departures_report_a_constant_that_differs(self):
        src = C_SOURCE.replace('0x1234abcd', '0x1234abce')
        doc, by, fn, stats = self.run_pipeline({'one.c': src})
        dep = by[fn['gamma_leaf']]['departures']
        self.assertEqual(dep['constants_only_in_binary'], ['0x1234abcd'])
        self.assertEqual(dep['constants_only_in_source'], ['0x1234abce'])

    def test_unmatched_function_stays_unnamed(self):
        def blob(b):
            sample_blob(b)
            b.func('mystery', lui(V0, 0x7777), ori(V0, V0, 0x1111))
        t = Tree({'one.c': C_SOURCE}, self)
        data, fn, at = link(blob)
        doc, _ = code_document(analyze(data), 'blob.bin', source.build(t.root), 'test', BASE)
        got = {int(f['address']['address'], 16) - BASE: f for f in doc['functions']}
        self.assertNotIn('name', got[fn['mystery']])
        self.assertEqual(got[fn['mystery']]['grade'], 'unknown')

    def test_one_function_standing_for_two_routines_keeps_both_names(self):
        src = 'one(void) { puts("first routine text, quite long"); }\ntwo(void) { puts("second routine text, also long"); }\n'

        def blob(b):
            b.func('merged', S('first routine text, quite long'), C('puts'), NOP,
                   S('second routine text, also long'), C('puts'), NOP)
            b.func('puts', lui(V0, 0x3333), ori(V0, V0, 0x4444))
            b.func('spare', lui(V0, 0x2222), ori(V0, V0, 0x1111))
        t = Tree({'m.c': src}, self)
        data, fn, at = link(blob)
        doc, _ = code_document(analyze(data), 'blob.bin', source.build(t.root), 'test', BASE)
        got = {int(f['address']['address'], 16) - BASE: f for f in doc['functions']}
        e = got[fn['merged']]
        self.assertEqual((e['name'], e['aliases']), ('one', ['two']))

    def test_a_routine_its_strings_named_keeps_the_name_when_a_caller_of_its_earlier_calls_joins_it(self):
        src = ('down(void) { stop_one(); stop_two(); }\n'
               'boot(void) { puts("boot banner text, long enough to anchor"); }\n'
               'stop_one(void) { puts("stopping the first unit of the machine"); }\n'
               'stop_two(void) { puts("stopping the second unit of the machine"); }\n')

        def blob(b):
            b.func('entry', C('stop_one'), NOP, C('stop_two'), NOP, S('boot banner text, long enough to anchor'), C('puts'), NOP)
            b.func('stop_one', S('stopping the first unit of the machine'), C('puts'), NOP)
            b.func('stop_two', S('stopping the second unit of the machine'), C('puts'), NOP)
            b.func('puts', lui(V0, 0x3333), ori(V0, V0, 0x4444))
        t = Tree({'m.c': src}, self)
        data, fn, at = link(blob)
        doc, _ = code_document(analyze(data), 'blob.bin', source.build(t.root), 'test', BASE)
        e = {int(f['address']['address'], 16) - BASE: f for f in doc['functions']}[fn['entry']]
        self.assertEqual((e['name'], e['aliases']), ('boot', ['down']))

    def test_a_name_from_a_weak_string_match_gives_way_to_a_caller_that_joins_it(self):
        src = ('down(void) { stop_one(); stop_two(); }\n'
               'boot(void) { puts("boot banner text, long enough to anchor"); }\n'
               'stop_one(void) { puts("stopping the first unit of the machine"); }\n'
               'stop_two(void) { puts("stopping the second unit of the machine"); }\n')

        def blob(b):
            b.func('entry', C('stop_one'), NOP, C('stop_two'), NOP, S('boot banner text, long enough to anchor'), C('puts'), NOP,
                   S('a string no source routine holds'), C('puts'), NOP)
            b.func('stop_one', S('stopping the first unit of the machine'), C('puts'), NOP)
            b.func('stop_two', S('stopping the second unit of the machine'), C('puts'), NOP)
            b.func('puts', lui(V0, 0x3333), ori(V0, V0, 0x4444))
        t = Tree({'m.c': src}, self)
        data, fn, at = link(blob)
        doc, _ = code_document(analyze(data), 'blob.bin', source.build(t.root), 'test', BASE)
        e = {int(f['address']['address'], 16) - BASE: f for f in doc['functions']}[fn['entry']]
        self.assertEqual((e['name'], e['aliases']), ('down', ['boot']))

    def test_a_foreign_board_routine_never_names_a_function(self):
        text = 'void %s(void) { puts("shared banner text, long enough"); puts("second line of the banner text"); }\n'

        def blob(b):
            b.func('init', S('shared banner text, long enough'), C('puts'), NOP, S('second line of the banner text'), C('puts'), NOP)
            b.func('puts', lui(V0, 0x3333), ori(V0, V0, 0x4444))
            b.func('spare', lui(V0, 0x2222), ori(V0, V0, 0x1111))
        t = Tree({'IP22prom/a.c': text % 'local_init', 'IP30prom/b.c': text % 'foreign_init',
                  'lib/c.c': 'int unrelated_lib(void) { return 0x5a5a; }\n'}, self)
        data, fn, at = link(blob)

        def named(board):
            doc, stats = code_document(analyze(data), 'blob.bin', source.build(t.root), 'test', BASE, board)
            return {int(f['address']['address'], 16) - BASE: f.get('name') for f in doc['functions']}, stats
        got, stats = named('ip22')
        self.assertEqual(got[fn['init']], 'local_init')
        self.assertEqual(stats[0]['boards'], ['ip22'])
        self.assertNotEqual(named(None)[0][fn['init']], 'local_init')       # both candidates without a board
        self.assertNotIn(named('ip30')[0][fn['init']], ('local_init', None))

    def test_the_ip35_prom_takes_names_from_the_ip27_source_and_not_from_other_boards(self):
        text = 'void %s(void) { puts("shared banner text, long enough"); puts("second line of the banner text"); }\n'

        def blob(b):
            b.func('init', S('shared banner text, long enough'), C('puts'), NOP, S('second line of the banner text'), C('puts'), NOP)
            b.func('puts', lui(V0, 0x3333), ori(V0, V0, 0x4444))
            b.func('spare', lui(V0, 0x2222), ori(V0, V0, 0x1111))
        t = Tree({'IP27prom/a.c': text % 'hub_init', 'lib/c.c': 'int unrelated_lib(void) { return 0x5a5a; }\n'}, self)
        data, fn, at = link(blob)
        doc, stats = code_document(analyze(data), 'blob.bin', source.build(t.root), 'test', BASE, 'ip35')
        got = {int(f['address']['address'], 16) - BASE: f.get('name') for f in doc['functions']}
        self.assertEqual(got[fn['init']], 'hub_init')
        self.assertEqual(stats[0]['boards'], ['ip27', 'sn0'])
        doc, _ = code_document(analyze(data), 'blob.bin', source.build(t.root), 'test', BASE, 'ip30')
        self.assertNotEqual({int(f['address']['address'], 16) - BASE: f.get('name') for f in doc['functions']}[fn['init']], 'hub_init')

    def test_pointer_table_names_its_handlers_and_itself(self):
        src = ('struct cmd { char *n; int (*f)(); char *h; };\nstatic struct cmd cmds[] = {\n'
               ' { "alpha", run_a, "alpha help text" }, { "beta", run_b, "beta help text" },\n'
               ' { "gamma", run_c, "gamma help text" } };\n'
               'run_a() { return 1; }\nrun_b() { return 2; }\nrun_c() { return 3; }\n')

        def blob(b):
            for n in ('run_a', 'run_b', 'run_c'):
                b.func(n, lui(V0, 0x5000 + ord(n[-1])), ori(V0, V0, 0x1111))
            b.func('strings', *[S(x) for x in ('alpha', 'beta', 'gamma', 'alpha help text', 'beta help text',
                                              'gamma help text')])
        t = Tree({'t.c': src}, self)
        data, fn, at = link(blob)
        # the table: a pointer row per command, appended after the strings
        data = data + b'\0' * (-len(data) % 4)
        start = len(data)
        rows = []
        for n, r in (('alpha', 'run_a'), ('beta', 'run_b'), ('gamma', 'run_c')):
            rows += [BASE + at[n], BASE + fn[r], BASE + at[n + ' help text']]
        data += struct.pack('>%dI' % len(rows), *rows)
        doc, _ = code_document(analyze(data), 'blob.bin', source.build(t.root), 'test', BASE)
        got = {int(f['address']['address'], 16) - BASE: f for f in doc['functions']}
        self.assertEqual([got[fn[n]].get('name') for n in ('run_a', 'run_b', 'run_c')], ['run_a', 'run_b', 'run_c'])
        self.assertEqual(got[fn['run_a']]['method'], 'data-table')
        obj = doc['objects'][0]
        self.assertEqual((obj['name'], obj['address']['address'], obj['size']), ('cmds', '0x%x' % (BASE + start), '0x24'))


def tiny_elf(symbols, wide=False):
    """A big-endian ELF, 32-bit or 64-bit, with one loadable segment and a symbol table."""
    code = struct.pack('>6I', JR_RA, NOP, JR_RA, NOP, JR_RA, NOP)
    strtab = b'\0' + b''.join(n.encode() + b'\0' for n, *_ in symbols)
    syms, off = b'\0' * 16, 1
    for n, value, size in symbols:
        syms += struct.pack('>IIIBBH', off, value, size, 2, 0, 1)
        off += len(n) + 1
    body = code
    sym_off = 52 + 32 + len(body)
    str_off = sym_off + len(syms)
    sh_off = str_off + len(strtab)
    if wide:
        return wide_elf(code, symbols)
    ehdr = b'\x7fELF\x01\x02\x01' + b'\0' * 9 + struct.pack('>HHIIIIIHHHHHH', 2, 8, 1, 0x80100000, 52, sh_off, 0, 52, 32, 1, 40, 3, 0)
    phdr = struct.pack('>IIIIIIII', 1, 84, 0x80100000, 0x80100000, len(body), len(body), 5, 4)
    sh = b'\0' * 40
    sh += struct.pack('>IIIIIIIIII', 0, 2, 0, 0, sym_off, len(syms), 2, 1, 4, 16)
    sh += struct.pack('>IIIIIIIIII', 0, 3, 0, 0, str_off, len(strtab), 0, 0, 1, 0)
    return ehdr + phdr + body + syms + strtab + sh


def wide_elf(code, symbols):
    strtab = b'\0' + b''.join(n.encode() + b'\0' for n, *_ in symbols)
    syms, off = b'\0' * 24, 1
    for n, value, size in symbols:
        syms += struct.pack('>IBBHQQ', off, 2, 0, 1, value, size)
        off += len(n) + 1
    sym_off = 64 + 56 + len(code)
    str_off = sym_off + len(syms)
    sh_off = str_off + len(strtab)
    ehdr = b'\x7fELF\x02\x02\x01' + b'\0' * 9 + struct.pack('>HHIQQQIHHHHHH', 2, 8, 1, 0x80100000, 64, sh_off, 0, 64, 56, 1, 64, 3, 0)
    phdr = struct.pack('>IIQQQQQQ', 1, 5, 120, 0x80100000, 0x80100000, len(code), len(code), 4)
    sh = b'\0' * 64
    sh += struct.pack('>IIQQQQIIQQ', 0, 2, 0, 0, sym_off, len(syms), 2, 1, 8, 24)
    sh += struct.pack('>IIQQQQIIQQ', 0, 3, 0, 0, str_off, len(strtab), 0, 0, 1, 0)
    return ehdr + phdr + code + syms + strtab + sh


class ElfTests(unittest.TestCase):
    def test_a_64_bit_symbol_table_is_read(self):
        loads, syms = elf.parse(tiny_elf([('start_here', 0x80100000, 8)], wide=True))
        self.assertEqual(loads[0][0], 0x80100000)
        self.assertEqual(syms, [('start_here', 0x80100000, 8, 2)])

    def test_symbol_table_is_read(self):
        loads, syms = elf.parse(tiny_elf([('start_here', 0x80100000, 8)]))
        self.assertEqual(loads[0][0], 0xffffffff80100000)
        self.assertEqual(syms, [('start_here', 0x80100000, 8, 2)])

    def test_names_the_image_carries_come_first_at_full_confidence(self):
        data = tiny_elf([('first', 0x80100000, 8), ('second', 0x80100008, 8)])
        doc, _ = code_document(analyze(data), 'tiny.elf', source.Index().finish(), 'test')
        named = [(f['name'], f['method'], f['confidence'], f['grade']) for f in doc['functions'] if 'name' in f]
        self.assertEqual(named[:2], [('first', 'image-symtab', 100, 'established'), ('second', 'image-symtab', 100, 'established')])


class CliTests(unittest.TestCase):
    def test_symbols_writes_a_valid_code_file(self):
        t = Tree({'one.c': C_SOURCE}, self)
        data, fn, at = link(sample_blob)
        with tempfile.TemporaryDirectory() as d:
            image = os.path.join(d, 'blob.bin')
            with open(image, 'wb') as f:
                f.write(data)
            out = os.path.join(d, 'out')
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(['symbols', image, '--source', t.root, '--out', out, '--load', hex(BASE)]), 0)
            with open(os.path.join(out, 'blob.bin.code.json')) as f:
                doc = json.load(f)
            validate(doc)
            self.assertEqual(sum(1 for x in doc['functions'] if 'name' in x), 4)

    def test_output_does_not_depend_on_hash_seed(self):
        t = Tree({'one.c': C_SOURCE}, self)
        data = link(sample_blob)[0]
        with tempfile.TemporaryDirectory() as d:
            image = os.path.join(d, 'blob.bin')
            with open(image, 'wb') as f:
                f.write(data)
            outs = []
            for seed in ('1', '2'):
                out = os.path.join(d, 'out' + seed)
                subprocess.run([sys.executable, os.path.join(os.path.dirname(HERE), 'promkit'), 'symbols', image, '--source',
                                t.root, '--out', out, '--load', hex(BASE)], env=dict(os.environ, PYTHONHASHSEED=seed),
                               check=True, capture_output=True)
                with open(os.path.join(out, 'blob.bin.code.json'), 'rb') as f:
                    outs.append(f.read())
            self.assertEqual(outs[0], outs[1])


if __name__ == '__main__':
    unittest.main()

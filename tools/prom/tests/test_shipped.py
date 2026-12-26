#!/usr/bin/env python3
"""Routines named from the function bodies of shipped ELF files with symbols, against MIPS words assembled here (never
SGI bytes or text).

Run: python3 tools/prom/tests/test_shipped.py
"""
import contextlib
import io
import json
import os
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom import analyze, build, cli  # noqa: E402
from prom.schema import validate  # noqa: E402
from prom import elf  # noqa: E402
from prom.symbols import code_document, shipped, source  # noqa: E402
from test_symbols import BASE, C, NOP, Asm, S, addiu, i_type, lui, ori  # noqa: E402

FILL = [ori(8, 8, k) for k in range(1, 24)]


def blob(b, lead=0):
    """Three routines of 20 or more words, with lead words of another routine before them so that every address moves."""
    if lead:
        b.func('lead', *[addiu(9, 9, k) for k in range(lead)])
    b.func('first', S('first routine says hello world %d\n'), C('second'), NOP, *FILL)
    b.func('second', S('second routine banner text here %d\n'), *FILL[::-1])
    b.func('third', S('third routine closing words %d\n'), *FILL[3:])


def image(lead=0):
    b = Asm()
    blob(b, lead)
    data, fn, _ = b.link()
    an = analyze(data)
    doc, _ = code_document(an, 'x.img', source.Index().finish(), '', alone=True)
    return data, an, doc, fn


def words_of(data, doc, name_at):
    f = next(f for f in doc['functions'] if int(f['address']['address'], 16) == BASE + name_at)
    start = name_at
    return struct.unpack('>%dI' % (int(f['size'], 16) // 4), data[start:start + int(f['size'], 16)])


def elf_with(symbols):
    """A 32-bit big-endian relocatable ELF whose .text holds each (name, words) and whose symbol table names them."""
    text, syms, names = b'', b'\0' * 16, b'\0'
    for name, words in symbols:
        syms += struct.pack('>IIIBBH', len(names), len(text), len(words) * 4, 0x12, 0, 1)
        names += name.encode() + b'\0'
        text += struct.pack('>%dI' % len(words), *words)
    sh_off = 52 + len(text) + len(syms) + len(names)
    ehdr = b'\x7fELF\x01\x02\x01' + b'\0' * 9 + struct.pack('>HHIIIIIHHHHHH', 1, 8, 1, 0, 0, sh_off, 0, 52, 0, 0, 40, 4, 0)
    sh = b'\0' * 40
    sh += struct.pack('>IIIIIIIIII', 0, 1, 6, 0, 52, len(text), 0, 0, 4, 0)
    sh += struct.pack('>IIIIIIIIII', 0, 2, 0, 0, 52 + len(text), len(syms), 3, 1, 4, 16)
    sh += struct.pack('>IIIIIIIIII', 0, 3, 0, 0, 52 + len(text) + len(syms), len(names), 0, 0, 1, 0)
    return ehdr + text + syms + names + sh


class Keys(unittest.TestCase):
    def test_what_a_link_relocates_does_not_change_the_key(self):
        a = [lui(4, 0x1000), addiu(4, 4, 0x20), i_type(0x23, 4, 5, 8), 3 << 26 | 0x100, 0x03e00008]
        b = [lui(4, 0x2000), addiu(4, 4, 0x70), i_type(0x23, 4, 5, 8), 3 << 26 | 0x2ff, 0x03e00008]
        self.assertEqual(shipped.body_key(a), shipped.body_key(b))

    def test_a_different_constant_or_instruction_changes_it(self):
        a = [ori(8, 8, 1), addiu(8, 8, 0x20), 0x03e00008]
        self.assertNotEqual(shipped.body_key(a), shipped.body_key([ori(8, 8, 2), addiu(8, 8, 0x20), 0x03e00008]))
        self.assertNotEqual(shipped.body_key(a), shipped.body_key([ori(8, 8, 1), addiu(8, 8, 0x21), 0x03e00008]))


class ElfFunctions(unittest.TestCase):
    def test_function_symbols_with_a_size_give_their_bodies(self):
        words = [ori(8, 8, k) for k in range(12)]
        self.assertEqual(elf.functions(elf_with([('spin', words), ('turn', words[:4])])), [('spin', tuple(words)), ('turn', tuple(words[:4]))])

    def test_a_file_without_section_headers_gives_nothing(self):
        self.assertEqual(elf.functions(elf_with([('spin', [NOP] * 12)])[:52]), [])


class Names(unittest.TestCase):
    def test_a_routine_with_the_body_of_a_shipped_function_takes_its_name_wherever_it_is_linked(self):
        data0, _, doc0, fn0 = image(0)
        files = [elf_with([('shipped_first', words_of(data0, doc0, fn0['first']))])]
        data, an, doc, fn = image(40)
        self.assertEqual(shipped.apply(an, doc, files), 1)
        named = {f['name']: f for f in doc['functions'] if f.get('method') == 'symtab-match'}
        self.assertEqual(list(named), ['shipped_first'])
        self.assertEqual((named['shipped_first']['confidence'], named['shipped_first']['grade']), (85, 'inferred'))
        self.assertEqual(int(named['shipped_first']['address']['address'], 16), BASE + fn['first'])

    def test_a_body_in_two_functions_with_two_names_or_twice_in_the_image_names_nothing(self):
        data, an, doc, fn = image(0)
        w = words_of(data, doc, fn['first'])
        self.assertEqual(shipped.apply(an, doc, [elf_with([('one', w), ('two', w)])]), 0)
        b = Asm()
        b.func('main', C('a'), NOP, C('b'), NOP, C('c'), NOP)
        b.func('a', *FILL)
        b.func('b', *FILL)
        b.func('c', *FILL[::2])
        data2, fn2, _ = b.link()
        an2 = analyze(data2)
        doc2, _ = code_document(an2, 'y.img', source.Index().finish(), '', alone=True)
        self.assertEqual(shipped.apply(an2, doc2, [elf_with([('one', words_of(data2, doc2, fn2['a']))])]), 0)
        self.assertEqual(shipped.apply(an2, doc2, [elf_with([('only', words_of(data2, doc2, fn2['c']))])]), 1)

    def test_a_short_body_names_nothing(self):
        data, an, doc, fn = image(0)
        w = words_of(data, doc, fn['first'])
        self.assertEqual(shipped.apply(an, doc, [elf_with([('short', w[:shipped.MIN_WORDS - 1])])]), 0)

    def test_a_call_graph_guess_is_replaced_and_a_string_anchored_name_is_not(self):
        data, an, doc, fn = image(0)
        files = [elf_with([('one', words_of(data, doc, fn['first'])), ('two', words_of(data, doc, fn['second']))])]
        first, second = (next(f for f in doc['functions'] if int(f['address']['address'], 16) == BASE + fn[k]) for k in ('first', 'second'))
        first.update(name='guess', method='call-graph', confidence=60, grade='inferred')
        second.update(name='kept', method='string-anchor', confidence=90, grade='inferred')
        self.assertEqual(shipped.apply(an, doc, files), 1)
        self.assertEqual((first['name'], second['name']), ('one', 'kept'))


class CommandLine(unittest.TestCase):
    def test_build_takes_symbols_and_validates(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        data, an, doc, fn = image(0)
        path, sym, index = (os.path.join(tmp.name, n) for n in ('x.img', 'sash', 'index.json'))
        with open(path, 'wb') as f:
            f.write(data)
        with open(sym, 'wb') as f:
            f.write(elf_with([('shipped_first', words_of(data, doc, fn['first']))]))
        with open(index, 'w') as f:
            json.dump({'proms': []}, f)
        out = os.path.join(tmp.name, 'out')
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(['build', path, '--symbols', sym, '--catalog', index, '--out', out]), 0)
        self.assertIn('1 named from ELF symbols', err.getvalue())
        with open(os.path.join(out, 'x.img.code.json')) as f:
            code = json.load(f)
        validate(code)
        self.assertEqual([f['name'] for f in code['functions'] if f.get('method') == 'symtab-match'], ['shipped_first'])
        self.assertEqual(build.build(data, 'x.img', None, [], None, [])[1]['shipped'], 0)


if __name__ == '__main__':
    unittest.main()

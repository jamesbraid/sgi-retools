#!/usr/bin/env python3
"""Tests of ucodedis.py on a made-up instruction set. They need no microcode file.

Run from the repository root: tools/re-run python3 tools/ucode/test_ucodedis.py
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ucodedis  # noqa: E402

TOY = '''
word_bits = 16
[header]
bytes = 8
base = { at = 0, bytes = 2 }
count = { at = 2, bytes = 2 }
skip = { at = 4, bytes = 2, scale = 2 }
[tables]
kind = { 1 = { name = "ld", scale = 4 }, 2 = { name = "st", scale = 2 } }
reg = ["a", "b"]
[fields]
op = [15, 12]
size = { bits = [11, 10], names = "kind" }
r = { bits = [9, 8], names = "reg" }
off = { bits = [7, 0], signed = true, scale = "size.scale" }
[[insn]]
name = "nop"
match = { word = 0 }
[[insn]]
name = "{size}"
match = { op = 1 }
operands = "{r},{off}"
[[insn]]
name = "br"
layout = "branch"
match = { op = { min = 2, max = 3 } }
operands = [["link", "link "], "{to:x}"]
[layout.branch]
link = [11, 11]
to = { bits = [[10, 8], [3, 0]], signed = true, scale = 2, pcrel = 2 }
'''


class Toy(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.isa_path = self.write('toy.toml', TOY.encode())
        self.isa = ucodedis.load(self.isa_path)

    def write(self, name, data):
        path = os.path.join(self.dir.name, name)
        with open(path, 'wb') as fh:
            fh.write(data)
        return path

    def run_main(self, *argv):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            status = ucodedis.main(['--isa', self.isa_path, *argv])
        return status, out.getvalue().splitlines()

    def test_table_scale_and_signed_immediate(self):
        self.assertEqual(self.isa.decode(0x15ff).text, 'ld b,-4')
        self.assertEqual(self.isa.decode(0x19ff).text, 'st b,-2')

    def test_a_value_outside_a_table_does_not_decode(self):
        for word in (0x1c00, 0x1600, 0xf000):
            self.assertIsNone(self.isa.decode(word).mnemonic)

    def test_split_field_relative_target_and_optional_operand(self):
        i = self.isa.decode(0x2f0f, 0x10)          # bits 10:8 and 3:0 make -1
        self.assertEqual((i.text, i.targets), ('br link 10', {'to': 0x10}))
        self.assertEqual(self.isa.decode(0x2002, 0x10).text, 'br 16')

    def test_header_labels_and_jsonl(self):
        # base 0x100, two words, one 2-byte unit of data before the code
        image = self.write('a.bin', bytes.fromhex('0100 0002 0001 0000 dead 2000 270f'.replace(' ', '')))
        status, lines = self.run_main(image, '--auto-labels')
        self.assertEqual(status, 0)
        self.assertEqual(lines, ['0100: 2000  br 102  <L_0102>', 'L_0102:', '0102: 270f  br 102  <L_0102>'])
        row = json.loads(self.run_main(image, '--jsonl')[1][0])
        self.assertEqual((row['address'], row['word'], row['mnemonic'], row['fields']['to']),
                         (0x100, '2000', 'br', 0x102))

    def test_offset_length_base_and_check(self):
        image = self.write('b.bin', bytes.fromhex('ffff0000f000'))
        status, lines = self.run_main(image, '--raw', '--offset', '2', '--base', '0x40', '--check')
        self.assertEqual((status, lines), (1, ['%s: 2 words, 1 undecoded' % image]))
        self.assertEqual(self.run_main(image, '--raw', '--offset', '2', '--length', '2')[1], ['0002: 0000  nop'])

    def test_elf_section(self):
        # A 32-bit big-endian object with one section, .text, at address 0x200.
        names = b'\0.text\0.shstrtab\0'
        code = bytes.fromhex('000015ff')
        shoff = 52 + len(code) + len(names)
        head = b'\x7fELF\x01\x02\x01' + bytes(9) + b''.join(
            v.to_bytes(n, 'big') for v, n in ((1, 2), (8, 2), (1, 4), (0, 4), (0, 4), (shoff, 4), (0, 4),
                                              (52, 2), (0, 2), (0, 2), (40, 2), (3, 2), (2, 2)))
        section = lambda *v: b''.join(x.to_bytes(4, 'big') for x in v)
        sections = bytes(40) + section(1, 1, 6, 0x200, 52, len(code), 0, 0, 2, 0) + \
            section(7, 3, 0, 0, 52 + len(code), len(names), 0, 0, 1, 0)
        image = self.write('c.o', head + code + names + sections)
        self.assertEqual(self.run_main(image, '--section', '.text')[1], ['0200: 0000  nop', '0202: 15ff  ld b,-4'])

    def test_a_misspelt_field_is_refused(self):
        path = self.write('bad.toml', TOY.replace('{r},{off}', '{rr},{off}').encode())
        with self.assertRaisesRegex(ValueError, "no field 'rr'"):
            ucodedis.load(path)


if __name__ == '__main__':
    unittest.main()

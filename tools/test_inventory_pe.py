#!/usr/bin/env python3
"""Tests of the x86 PE function rows in inventory_pe.py, on a synthetic DLL built here.

Run from the repository root: python3 tools/test_inventory_pe.py
"""
import contextlib
import importlib.util
import io
import os
import shutil
import struct
import sys
import tempfile
import unittest

try:
    import capstone
    import pefile
except ImportError:      # the toolchain image has both; a bare host may not
    capstone = pefile = None

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
spec = importlib.util.spec_from_file_location('inventory', os.path.join(HERE, 'inventory.py'))
inv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inv)
import inventory_pe as ipe  # noqa: E402

BASE = 0x10000000


def build_dll(ndirs=16):
    """A DLL at BASE. .text (RVA 0x1000): `Exp` calls an unexported routine and `Sw`, a switch whose jump table
    sits right behind its last case. `cb` is reached only through a relocated pointer in .data (RVA 0x2000), and
    other relocated pointers aim at a string, a data address and an import slot placed in .text. A pointer table
    in .text, never decoded, aims at one more routine. The routines at 0x200 and up are for plausible()."""
    text = bytearray(b'\xcc' * 0x400)
    text[0x00:0x0f] = (b'\x55\x8b\xec\xe8' + struct.pack('<i', 0x10 - 0x08)
                      + b'\xe8' + struct.pack('<i', 0x100 - 0x0d) + b'\x5d\xc3')
    text[0x10:0x16] = b'\x55\x8b\xec\x33\xc0\xc3'
    text[0x20:0x25] = b'\x8b\x44\x24\x04\xc3'
    text[0x30:0x3c] = b'Hello world\0'
    # export directory at RVA 0x1040: name, ordinal base, counts, then the three arrays and the strings
    text[0x40:0x80] = struct.pack('<IIHHIIIIIII', 0, 0, 0, 0, 0x1078, 1, 1, 1, 0x1068, 0x106c, 0x1070).ljust(0x28, b'\0') \
        + struct.pack('<IIH', 0x1000, 0x1074, 0).ljust(0xc, b'\0') + b'Exp\0x.dll\0'.ljust(0xc, b'\0')
    text[0x100:0x10b] = b'\x8b\x44\x24\x04\xff\x24\x85' + struct.pack('<I', BASE + 0x111b)       # jmp [eax*4 + table]
    text[0x110:0x113] = b'\x33\xc0\xc3'
    text[0x118:0x123] = b'\x33\xc0\x40' + struct.pack('<II', BASE + 0x1110, BASE + 0x1118)    # falls into its table
    text[0x140:0x144] = struct.pack('<I', BASE + 0x1150)
    text[0x150:0x153] = b'\x33\xc0\xc3'
    text[0x180:0x183] = b'\x33\xc0\xc3'
    text[0x200:0x208] = b'DISPLAY\0'
    text[0x220:0x229] = struct.pack('<II', BASE + 0x1090, BASE + 0x1090) + b'\xc3'
    text[0x240:0x247] = b'\x55\x8b\xec\x80\x00\x01\xc3'
    text[0x260:0x266] = b'TUSVW\xc3'
    text[0x280:0x284] = b'\x33\xc0\xcf\x60'
    text[0x2a0:0x2a5] = b'\x33\xc0\xf3\xc3\x60'
    data = bytearray(0x200)
    data[0:16] = struct.pack('<IIII', BASE + 0x1020, BASE + 0x1030, BASE + 0x1180, BASE + 0x2040)
    data[0x40:0x43] = b'\x33\xc0\xc3'
    reloc = (struct.pack('<II', 0x1000, 16) + struct.pack('<HHHH', 0x311b, 0x311f, 0x3140, 0)
             + struct.pack('<II', 0x2000, 16) + struct.pack('<HHHH', 0x3000, 0x3004, 0x3008, 0x300c)).ljust(0x200, b'\0')
    secs = [(b'.text', 0x1000, bytes(text), 0x60000020), (b'.data', 0x2000, bytes(data), 0xc0000040),
            (b'.reloc', 0x3000, reloc, 0x42000040)]
    dirs = [(0, 0)] * 16
    dirs[0], dirs[5], dirs[12] = (0x1040, 0x40), (0x3000, 32), (0x1180, 8)     # the import address table is in .text
    opt = struct.pack('<HBB9I6H4I2H6I', 0x10b, 6, 0, 0x200, 0x400, 0, 0, 0x1000, 0x2000, BASE, 0x1000, 0x200,
                      4, 0, 0, 0, 4, 0, 0, 0x4000, 0x400, 0, 2, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, ndirs)
    opt += b''.join(struct.pack('<II', *d) for d in dirs[:ndirs])
    nt = b'PE\0\0' + struct.pack('<HHIIIHH', 0x14c, len(secs), 0, 0, 0, len(opt), 0x2102) + opt
    table, body = b'', b''
    for name, rva, raw, flags in secs:
        table += struct.pack('<8sIIIIIIHHI', name, len(raw), rva, len(raw), 0x400 + len(body), 0, 0, 0, 0, flags)
        body += raw
    return (b'MZ'.ljust(0x3c, b'\0') + struct.pack('<I', 0x40) + nt + table).ljust(0x400, b'\0') + body


def sub(off):
    return 'sub_%x' % (BASE + off)


@unittest.skipIf(pefile is None or capstone is None, 'pefile and capstone are not installed')
class PeFunctions(unittest.TestCase):
    def setUp(self):
        self.dll = build_dll()

    def funcs(self, data=None):
        data = data or self.dll
        return ipe.functions_of(ipe.pe_of(data), data)

    def walk(self):
        pe = ipe.pe_of(self.dll)
        return ipe.Walk(ipe.Image(pe, self.dll))

    def unit(self, data):
        """analyse_unit on one file called x.dll: (result, what it wrote to stderr)."""
        repo = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, repo)
        os.makedirs(os.path.join(repo, 'root'))
        with open(os.path.join(repo, 'root', 'x.dll'), 'wb') as f:
            f.write(data)
        real_repo, real_objdump = inv.REPO, inv.run_objdump
        inv.REPO = repo
        inv.run_objdump = lambda path: self.fail('the MIPS replay read a PE')
        self.addCleanup(setattr, inv, 'REPO', real_repo)
        self.addCleanup(setattr, inv, 'run_objdump', real_objdump)
        cfg = {'binaries': [{'group': 'g', 'role': 'r', 'paths': ['x.dll']}]}
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            res = inv.analyse_unit((cfg, inv.scope(cfg), repo, repo))
        return res, err.getvalue()

    def test_an_export_a_call_target_and_a_relocated_pointer_are_functions(self):
        # the last routine runs to the section's end, as in an ELF
        funcs, info = self.funcs()
        got = {n: (e[0], e[1] - BASE - 0x1000, e[2], sorted(e[3])) for n, e in funcs.items()}
        self.assertEqual(got, {'Exp': ('.text', 0, 0x10, ['export']),
                               sub(0x1010): ('.text', 0x10, 0x10, ['call']),
                               sub(0x1020): ('.text', 0x20, 0xe0, ['reloc']),
                               sub(0x1100): ('.text', 0x100, 0x300, ['call'])})
        self.assertEqual(info['address_source'], 'call+export+reloc')

    def test_a_pointer_to_a_string_is_not_a_function(self):
        self.assertNotIn(sub(0x1030), self.funcs()[0])

    def test_a_pointer_to_the_import_table_is_not_a_function(self):
        self.assertNotIn(sub(0x1180), self.funcs()[0])
        # without a directory entry for it (a header may list fewer than 13) the same pointer is taken as code
        self.assertIn(sub(0x1180), self.funcs(build_dll(ndirs=12))[0])

    def test_a_pointer_to_data_is_not_a_function(self):
        self.assertNotIn(sub(0x2040), self.funcs()[0])

    def test_a_pointer_in_undecoded_code_is_not_a_function(self):
        self.assertNotIn(sub(0x1150), self.funcs()[0])

    def test_a_jump_table_is_read_and_its_cases_are_not_functions(self):
        walk = self.walk()
        walk.run(BASE + 0x1100)
        self.assertEqual(walk.tables, {BASE + 0x111b, BASE + 0x111f})
        self.assertTrue(walk.is_covered(BASE + 0x1110) and walk.is_covered(BASE + 0x1118))
        # the table is decoded as code too (case 2 falls into it), so only its slots keep it from being a start
        self.assertTrue(walk.is_covered(BASE + 0x111b))
        funcs = self.funcs()[0]
        self.assertNotIn(sub(0x1110), funcs)
        self.assertNotIn(sub(0x1118), funcs)

    def test_plausible_code_and_what_is_not(self):
        walk = self.walk()
        ok = lambda off: walk.plausible(BASE + 0x1000 + off)
        self.assertTrue(ok(0x20))
        self.assertFalse(ok(0x200), 'text')
        self.assertFalse(ok(0x220), 'a table of addresses')
        self.assertFalse(ok(0x240), 'a byte-sized add after the first instruction')
        self.assertTrue(ok(0x260), 'push ebp/ebx/esi/edi spell TUSVW')
        self.assertTrue(ok(0x280), 'iretd ends a routine')
        self.assertTrue(ok(0x2a0), 'repz ret ends a routine')

    def test_a_decoded_byte_under_another_section_is_not_marked(self):
        self.walk().mark(BASE + 0x2000, 4)

    def test_a_header_with_few_directories_is_read(self):
        funcs, _ = self.funcs(build_dll(ndirs=12))
        self.assertIn('Exp', funcs)

    def test_a_truncated_file_is_data_not_a_crash(self):
        for n in range(0x40, 0x1c0, 4):       # inside the headers
            res, _ = self.unit(self.dll[:n])
            self.assertIn(res['kind']['x.dll'], ('data', 'shared-object'), n)

    def test_a_section_table_cut_short_is_skipped_as_data(self):
        cut = 0x40 + 24 + 224 + 40          # after the first of three section headers: pefile keeps no error
        res, err = self.unit(self.dll[:cut])
        self.assertEqual((res['kind']['x.dll'], res['abi']['x.dll'], res['funcs']['x.dll']), ('data', '-', {}))
        self.assertIn('skip x.dll: not a usable x86 PE', err)

    def test_a_section_cut_mid_data_is_skipped_as_data(self):
        res, err = self.unit(self.dll[:0x600])      # .text's raw data runs 0x400-0x800
        self.assertEqual((res['kind']['x.dll'], res['abi']['x.dll'], res['funcs']['x.dll']), ('data', '-', {}))
        self.assertIn('skip x.dll: not a usable x86 PE', err)

    def test_a_file_the_reader_chokes_on_is_data_and_named(self):
        def boom(pe, data):
            raise TypeError('boom')
        real = ipe.functions_of
        ipe.functions_of = boom
        self.addCleanup(setattr, ipe, 'functions_of', real)
        res, err = self.unit(self.dll)
        self.assertEqual((res['kind']['x.dll'], res['abi']['x.dll'], res['funcs']['x.dll']), ('data', '-', {}))
        self.assertIn('skip x.dll: boom', err)

    def test_a_unit_reads_the_pe_without_the_mips_replay(self):
        res, err = self.unit(self.dll)
        self.assertEqual((res['abi']['x.dll'], res['kind']['x.dll']), ('i386', 'shared-object'))
        self.assertNotIn('skip', err)
        self.assertEqual(sorted(res['funcs']['x.dll']), sorted(['Exp', sub(0x1010), sub(0x1020), sub(0x1100)]))


if __name__ == '__main__':
    unittest.main()

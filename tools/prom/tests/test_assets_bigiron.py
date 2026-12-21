#!/usr/bin/env python3
"""Synthetic tests for promgen64 and visws asset readers (no SGI bytes).

Run: python3 tools/prom/tests/test_assets_bigiron.py
"""
import contextlib
import gzip
import io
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
import fixtures as fx  # noqa: E402
from prom import analyze, cli  # noqa: E402
from prom.assets import AssetError, glyphs, png, promgen64, visws  # noqa: E402
from prom.schema import validate  # noqa: E402


def _pack_rows(rows):
    out = b''
    for row in rows:
        row = list(row) + [0] * (-len(row) % 16)
        out += b''.join(struct.pack('>H', int(''.join(map(str, row[i:i + 16])), 2)) for i in range(0, len(row), 16))
    return out


def _encode_rle(rows):
    out = bytearray()
    for row in rows:
        x, ink = 0, 0
        while x < len(row):
            n = 0
            while x + n < len(row) and row[x + n] == ink:
                n += 1
            out += b'\xff\0' * (n // 255) + bytes([n % 255]) if n >= 255 else bytes([n])
            x += n
            ink ^= 1
    return bytes(out)


def _synth_elf64(body, vaddr=0xc000000011c00000):
    ehdr = bytearray(64)
    ehdr[0:7] = b'\x7fELF\x02\x02\x01'
    struct.pack_into('>HHIQQQIHHHHHH', ehdr, 16, 2, 8, 1, vaddr + 0x140, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    total = 64 + 56 + len(body)
    phdr = struct.pack('>IIQQQQQQ', 1, 7, 0, vaddr, vaddr, total, total, 0x1000)
    return bytes(ehdr) + phdr + body


def _synth_font(count, width, height):
    pool = bytearray()
    table = bytearray()
    rows = [[(x + y + 1) % 2 for x in range(width)] for y in range(height)]
    glyph_bytes = _pack_rows(rows)
    for i in range(count):
        off_hw = len(pool) // 2
        if i == 0:
            table += struct.pack('>hBBbbH', off_hw, 1, 1, 0, 0, width + 1)
            pool += _pack_rows([[0]])
        else:
            table += struct.pack('>hBBbbH', off_hw, width, height, 0, 0, width + 1)
            pool += glyph_bytes
    pad = (-len(pool)) % 8
    return bytes(pool) + b'\0' * pad + bytes(table), len(pool)


def _synth_wordmark(count=19):
    pool = bytearray()
    table = bytearray()
    glyph_bytes = _pack_rows([[1, 0, 1]] * 6)
    for i in range(count):
        table += struct.pack('>hBBbbH', len(pool) // 2, 3, 6, 0, 0, 4)
        pool += glyph_bytes
    index = bytes([i % count for i in range(20)]) + b'\xff'
    return bytes(pool) + bytes(table) + index


def _synth_dialog_and_borders(body_start, vaddr):
    parts = bytearray()
    # 5 dialog icons matching DIALOG_SIZES
    tbl_entries = bytearray()
    for w, h in promgen64.DIALOG_SIZES:
        off = body_start + len(parts)
        rb = glyphs.stride(w) * 2
        parts += bytes([0xaa]) * (rb * h)
        tbl_entries += struct.pack('>HHIQ', w, h, 0, vaddr + off)
    parts += b'\0' * ((-len(parts)) % 8)
    parts += tbl_entries

    # 17 border frames (each 12 rows of 16-bit words, spaced 0x18)
    frame_offs = []
    for k in range(17):
        parts += b'\0' * ((-len(parts)) % 8)
        frame_offs.append(body_start + len(parts))
        parts += struct.pack('>12H', *([0x8000 >> (k % 12)] * 12))
        parts += b'\0' * (promgen64.BORDER_STRIDE - 24)
    # Reuse frame 1 as entry 6 to match the structural signature.
    frame_offs[6] = frame_offs[1]
    parts += b'\0' * ((-len(parts)) % 8)
    for fo in frame_offs:
        parts += struct.pack('>Q', vaddr + fo)
    return bytes(parts)


def _make_promgen64_image(name, elf, wrap_gzip=False):
    if wrap_gzip:
        payload = b'\0' * 0x40 + gzip.compress(elf)
    else:
        payload = b'\0' * 0x40 + elf
    return fx.promgen64([(name, payload, 0xc00000001fc00000, False)])


class Promgen64Assets(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)

    def _run_cli(self, image, filename):
        path = os.path.join(self.dir, filename)
        idx = os.path.join(self.dir, 'index.json')
        out = os.path.join(self.dir, 'out')
        with open(path, 'wb') as f:
            f.write(image)
        with open(idx, 'w') as f:
            f.write('{"proms": []}')
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = cli.main(['assets', path, '--out', out, '--catalog', idx])
        with open(os.path.join(out, filename + '.prom.json')) as f:
            doc = json.load(f)
        validate(doc)
        return rc, doc, out

    def test_uncompressed_and_gzipped_ip35_extract_logos_and_fonts(self):
        rows = [[1 if (x + y) % 5 == 0 else 0 for x in range(872)] for y in range(174)]
        rle = _encode_rle(rows)
        hdr = struct.pack('>IIII', 0x1000, 872, 0x200000ae, len(rle))
        fuel_rows = [[1 if x < 10 else 0 for x in range(964)] for _ in range(237)]
        fuel_rle = _encode_rle(fuel_rows)
        fuel_rle += b'\0' * ((-len(fuel_rle)) % 4)
        fuel_trl = struct.pack('>II', 964, 0x200000ed)
        f0, _ = _synth_font(190, 8, 12)
        f1, _ = _synth_font(95, 10, 20)
        f2, _ = _synth_font(95, 7, 12)
        body = hdr + rle + b'\0' * ((-len(hdr + rle)) % 8) + fuel_rle + fuel_trl + b'\0' * 8 + f0 + b'\0' * 8 + f1 + b'\0' * 8 + f2
        elf = _synth_elf64(body)

        for wrap in (False, True):
            with self.subTest(wrap_gzip=wrap):
                rc, doc, out = self._run_cli(_make_promgen64_image('ip35prom', elf, wrap_gzip=wrap), 'ip35.img')
                self.assertEqual(rc, 0)
                names = {a['name'] for a in doc['assets']}
                self.assertIn('infinite-reality', names)
                self.assertIn('fuel', names)
                self.assertIn('font-console', names)
                self.assertIn('font-large', names)
                self.assertIn('font-small', names)
                with open(os.path.join(out, 'assets/logos/infinite-reality.png'), 'rb') as f:
                    w, h, _, _ = png.decode(f.read())
                self.assertEqual((w, h), (872, 174))

    def test_io6_extracts_wordmark_dialog_icons_and_border_frames(self):
        vaddr = 0xc000000011c00000
        wm = _synth_wordmark(19)
        f0, _ = _synth_font(190, 8, 12)
        prefix = f0 + b'\0' * 8 + wm + b'\0' * 8
        prefix += b'\0' * ((-len(prefix)) % 8)
        dlg = _synth_dialog_and_borders(64 + 56 + len(prefix), vaddr)
        elf = _synth_elf64(prefix + dlg, vaddr=vaddr)
        image = fx.promgen64([('io6prom', elf, vaddr, True)])
        rc, doc, out = self._run_cli(image, 'io6.img')
        self.assertEqual(rc, 0)
        names = {a['name'] for a in doc['assets']}
        self.assertIn('eof-wordmark', names)
        self.assertIn('border-frames', names)
        for k in range(len(promgen64.DIALOG_SIZES)):
            self.assertIn('dialog-%d' % k, names)
        with open(os.path.join(out, 'assets/icons/dialog-0.png'), 'rb') as f:
            w, h, _, _ = png.decode(f.read())
        self.assertEqual((w, h), promgen64.DIALOG_SIZES[0])

    def test_empty_elf_is_refused(self):
        elf = _synth_elf64(b'\0' * 256)
        an = analyze(_make_promgen64_image('ip35prom', elf))
        with self.assertRaises(AssetError):
            promgen64.extract(an.segments[0], self.dir)


class ViswsAssets(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)

    def _build_data2(self, base=0xfa7800):
        buf = bytearray(b'\0' * 32)
        # Splash LUT + 512x384 4bpp low-nibble-first image
        buf += visws.SPLASH_LUT
        buf += bytes([(i % 16) | (((i + 1) % 16) << 4) for i in range(visws.SPLASH_BYTES)])
        buf += b'\0' * ((-len(buf)) % 16)
        # VGA 8x16 font starting with standard IBM CP437 anchor
        font = bytearray(visws.VGA_BYTES)
        font[0:len(visws.VGA_ANCHOR)] = visws.VGA_ANCHOR
        font[65 * 16:65 * 16 + 16] = b'\x18\x24\x42\x42\x7e\x42\x42\x42' + b'\0' * 8
        buf += font
        buf += b'\0' * ((-len(buf)) % 4)
        # One 2-layer icon object
        bmp_off = len(buf)
        buf += _pack_rows([[1, 1, 1, 1]] * 4)
        lst_off = len(buf)
        buf += struct.pack('<iiiiII', 7, 0, 0, 4, 4, base + bmp_off)
        buf += struct.pack('<iiiiII', 0, 0, 0, 0, 0, 0)
        buf += struct.pack('<IIiiI', 8, 8, 0, 0, base + lst_off)
        return bytes(buf)

    def test_visws_extracts_splash_palette_font_and_icons(self):
        data2 = self._build_data2()
        image = fx.visws_flash([(3, 0xf00000, b'\x90' * 64), (4, 0xf9bc00, b'\0' * 32), (4, 0xfa7800, data2)])
        path = os.path.join(self.dir, 'vw.bin')
        idx = os.path.join(self.dir, 'index.json')
        out = os.path.join(self.dir, 'out')
        with open(path, 'wb') as f:
            f.write(image)
        with open(idx, 'w') as f:
            f.write('{"proms": []}')
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = cli.main(['assets', path, '--out', out, '--catalog', idx])
        self.assertEqual(rc, 0)
        with open(os.path.join(out, 'vw.bin.prom.json')) as f:
            doc = json.load(f)
        validate(doc)
        names = {a['name'] for a in doc['assets']}
        self.assertIn('splash-lut', names)
        self.assertIn('splash-backdrop', names)
        self.assertIn('vga-8x16', names)
        self.assertIn('icon-00', names)
        with open(os.path.join(out, 'assets/logos/backdrop.png'), 'rb') as f:
            w, h, _, _ = png.decode(f.read())
        self.assertEqual((w, h), (512, 384))
        with open(os.path.join(out, 'assets/fonts/vga-8x16.bdf')) as f:
            bdf = f.read()
        self.assertIn('CHARS 256', bdf)


if __name__ == '__main__':
    unittest.main()

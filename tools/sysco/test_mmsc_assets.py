#!/usr/bin/env python3
"""Tests of the MMSC splash and MetaFONT asset extractor.

Run: python3 tools/sysco/test_mmsc_assets.py
The synthetic cases need no firmware image. The real-image case runs when
MMSC_IMAGE points to an mmscfw.bin and is skipped otherwise.
"""
import hashlib
import json
import os
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ASSETS_DIR = os.path.normpath(os.path.join(HERE, '..', 'prom', 'assets'))
for _p in (HERE, ASSETS_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import mmsc_aout  # noqa: E402
import mmsc_assets  # noqa: E402
import png  # noqa: E402

BASE = 0x108000


def _build_aout(text, data, bss, syms):
    names = b''
    recs = b''
    for name, typ, val in syms:
        recs += struct.pack('<IBbhI', 4 + len(names), typ, 0, 0, val)
        names += name.encode() + b'\0'
    hdr = struct.pack('<8I', 0o407, len(text), len(data), bss, len(recs), BASE,
                      0x5aa5a55a, 0)
    return hdr + text + data + recs + struct.pack('<I', 4 + len(names)) + names


def _build_palette(colors):
    return b''.join(struct.pack('>3H', r, g, b) for r, g, b in colors)


def _build_splash(width, height, planes, pixel_indices, truncate=0):
    row_bytes = (width + 7) // 8
    plane_size = row_bytes * height
    payload = bytearray(plane_size * planes)
    for y in range(height):
        for x in range(width):
            idx = pixel_indices[y * width + x]
            for p in range(planes):
                if (idx >> p) & 1:
                    payload[p * plane_size + y * row_bytes + (x >> 3)] |= 1 << (7 - (x & 7))
    hdr = struct.pack('<6H', width, height, 0, row_bytes, 1, planes)
    body = bytes(payload[:len(payload) - truncate]) if truncate else bytes(payload)
    return hdr + body


def _build_font(name, min_char, max_char, width, height, ascent, descent, glyph_patterns):
    """Build a synthetic MetaFONT record using the same header layout as mmsc_assets."""
    raw_name = name.encode('ascii')
    prefix = bytearray(mmsc_assets.FONT_PREFIX_LEN)
    prefix[0:2] = b'\x22\x01'
    prefix[2] = len(raw_name)
    prefix[3:3 + len(raw_name)] = raw_name

    # Place bitmap right after header + descriptor + terminator table.
    row_bytes = ((max_char - 1 + 1) * width + 7) // 8
    pix_width = row_bytes * 8
    off_bmp = 0x180
    bmp_size = row_bytes * height
    fsize = off_bmp + bmp_size

    m = bytearray(fsize)
    m[0:8] = b'METAFONT'
    struct.pack_into('<H', m, 0x08, 0x50)
    struct.pack_into('<I', m, 0x0a, fsize)
    m[0x22] = min_char
    m[0x23] = max_char
    struct.pack_into('<2H', m, 0x24, width, height)
    struct.pack_into('<3H', m, 0x2a, ascent, descent, height + 2)
    struct.pack_into('<I', m, 0x3c, 0x100)
    struct.pack_into('<I', m, 0x40, 0x120)
    struct.pack_into('<I', m, 0x54, off_bmp)

    desc_off = 0xd6
    struct.pack_into('<3H', m, desc_off, row_bytes, pix_width, height)
    m[desc_off + 10:desc_off + 16] = mmsc_assets.FONT_DESC_MARK

    # bitImage starts at record offset off_bmp (m offset off_bmp - FONT_PREFIX_LEN).
    bmp_base = off_bmp - mmsc_assets.FONT_PREFIX_LEN
    for code, rows in glyph_patterns.items():
        bx = (code - 1) * width
        for r, row in enumerate(rows):
            for x, bit in enumerate(row):
                if bit:
                    m[bmp_base + r * row_bytes + ((bx + x) >> 3)] |= 1 << (7 - ((bx + x) & 7))
    return bytes(prefix) + bytes(m)


def _synthetic_image(truncate_splash=0):
    palette = [
        (0x10, 0x20, 0x30),
        (0x40, 0x50, 0x60),
        (0x70, 0x80, 0x90),
        (0xa0, 0xb0, 0xc0),
        (0x11, 0x22, 0x33),
        (0x44, 0x55, 0x66),
        (0x77, 0x88, 0x99),
        (0xee, 0xee, 0xee),
    ]
    # 16x2 image exercising indices 8..15 (plane 3 all 1s), mapping to palette 0..7.
    top = [8 + (x % 8) for x in range(16)]
    bot = [15 - (x % 8) for x in range(16)]
    splash_bytes = _build_splash(16, 2, 4, top + bot, truncate=truncate_splash)
    pal_bytes = _build_palette(palette)

    pat_a = [
        [0, 1, 1, 0, 0, 0],
        [1, 0, 0, 1, 0, 0],
        [1, 1, 1, 1, 0, 0],
        [1, 0, 0, 1, 0, 0],
    ]
    pat_b = [
        [1, 1, 1, 0, 0, 0],
        [1, 0, 0, 1, 0, 0],
        [1, 1, 1, 0, 0, 0],
        [1, 1, 1, 0, 0, 0],
    ]
    font_sym = _build_font('TEST 6x4', 0x20, 0x21, 6, 4, 3, 1, {
        0x20: [[0] * 6 for _ in range(4)],
        0x21: pat_a,
    })
    font_anon = _build_font('anon 8x4', 0x20, 0x21, 8, 4, 3, 1, {
        0x20: [[0] * 8 for _ in range(4)],
        0x21: [row + [0, 0] for row in pat_b],
    })

    # Place a bare METAFONT literal in text to confirm discovery stays in data.
    text = b'\x55\x89\xe5METAFONT\x90\x90\x90\xc3'
    data_addr = BASE + len(text)
    data = bytearray()
    pal_addr = data_addr + len(data)
    data += pal_bytes
    splash_addr = data_addr + len(data)
    data += splash_bytes
    font1_addr = data_addr + len(data)
    data += font_sym
    # Deliberately omit an nlist symbol for font_anon.
    data += font_anon
    data_end = data_addr + len(data)
    syms = [
        ('_sysInit', 5, BASE),
        ('_etext', 5, data_addr),
        ('_imgPal', 7, pal_addr),
        ('_backimg', 7, splash_addr),
        ('_sys_96_10x24', 7, font1_addr),
        ('_edata', 7, data_end),
        ('_end', 9, data_end),
    ]
    return mmsc_aout.Image(_build_aout(text, bytes(data), 0, syms)), palette, top + bot, pat_a, pat_b


class SplashTests(unittest.TestCase):
    def test_decodes_plane_major_and_masks_plane_three(self):
        img, palette, indices, _, _ = _synthetic_image()
        meta, raw_png = mmsc_assets.decode_splash(img)
        w, h, ctype, px = png.decode(raw_png)
        self.assertEqual((w, h, ctype), (16, 2, png.RGBA))
        self.assertEqual(meta['planes'], 4)
        self.assertEqual(meta['truncated_bytes'], 0)
        for i, idx in enumerate(indices):
            r, g, b = palette[idx & 7]
            self.assertEqual(px[i * 4:(i + 1) * 4], bytes((r, g, b, 255)))

    def test_pads_truncated_trailing_plane_with_ff(self):
        img, _, _, _, _ = _synthetic_image(truncate_splash=2)
        meta, raw_png = mmsc_assets.decode_splash(img)
        self.assertEqual(meta['truncated_bytes'], 2)
        w, h, _, _ = png.decode(raw_png)
        self.assertEqual((w, h), (16, 2))

    def test_missing_symbols_raise_asset_error(self):
        img = mmsc_aout.Image(_build_aout(b'\xc3', b'\0' * 8, 0, [('_etext', 5, BASE + 1), ('_edata', 7, BASE + 9), ('_end', 9, BASE + 9)]))
        with self.assertRaises(mmsc_assets.AssetError):
            mmsc_assets.decode_splash(img)


class FontTests(unittest.TestCase):
    def test_finds_symbol_anchored_and_anonymous_fonts(self):
        img, _, _, pat_a, pat_b = _synthetic_image()
        fonts = mmsc_assets.find_fonts(img)
        self.assertEqual(len(fonts), 2)
        by_name = {f['name']: f for f in fonts}
        self.assertEqual(by_name['TEST 6x4']['symbol'], '_sys_96_10x24')
        self.assertIsNone(by_name['anon 8x4']['symbol'])
        g_a = next(g for g in by_name['TEST 6x4']['glyphs'] if g['encoding'] == 0x21)
        self.assertEqual(list(reversed(g_a['rows'])), pat_a)
        g_b = next(g for g in by_name['anon 8x4']['glyphs'] if g['encoding'] == 0x21)
        self.assertEqual(list(reversed(g_b['rows'])), [row + [0, 0] for row in pat_b])

    def test_extract_all_writes_expected_artifacts_and_hashes(self):
        img, _, _, _, _ = _synthetic_image()
        with tempfile.TemporaryDirectory() as td:
            manifest = mmsc_assets.extract_all(img, td)
            self.assertEqual(len(manifest['fonts']), 2)
            splash_path = os.path.join(td, manifest['splash']['file'])
            with open(splash_path, 'rb') as f:
                self.assertEqual(hashlib.sha256(f.read()).hexdigest(), manifest['splash']['sha256'])
            for entry in manifest['fonts']:
                for kind in ('bdf', 'json', 'png'):
                    p = os.path.join(td, entry['files'][kind])
                    with open(p, 'rb') as f:
                        raw = f.read()
                    self.assertEqual(hashlib.sha256(raw).hexdigest(), entry['sha256'][kind])
                    if kind == 'bdf':
                        self.assertIn(b'STARTFONT 2.1', raw)
                    elif kind == 'json':
                        doc = json.loads(raw.decode('utf-8'))
                        self.assertEqual(len(doc['glyphs']), entry['count'])
                    elif kind == 'png':
                        w, h, ctype, _ = png.decode(raw)
                        self.assertEqual(ctype, png.GRAY_ALPHA)
                        self.assertGreater(w, 0)
                        self.assertGreater(h, 0)
            self.assertTrue(os.path.isfile(os.path.join(td, 'manifest.json')))


@unittest.skipUnless(os.environ.get('MMSC_IMAGE'), 'MMSC_IMAGE not set')
class RealImage(unittest.TestCase):
    def setUp(self):
        with open(os.environ['MMSC_IMAGE'], 'rb') as f:
            self.img = mmsc_aout.Image(f.read())

    def test_extracts_splash_and_both_fonts(self):
        meta, raw_png = mmsc_assets.decode_splash(self.img)
        w, h, ctype, _ = png.decode(raw_png)
        self.assertEqual((w, h, ctype), (640, 400, png.RGBA))
        self.assertEqual(len(meta['palette_rgb']), 8)
        fonts = mmsc_assets.find_fonts(self.img)
        self.assertEqual([(f['name'], f['width'], f['height'], f['count']) for f in fonts], [
            ('SYS 96 10x24', 10, 24, 96),
            ('sys08 8x8', 8, 8, 96),
        ])


if __name__ == '__main__':
    unittest.main()

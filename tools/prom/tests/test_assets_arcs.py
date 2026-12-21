#!/usr/bin/env python3
"""Synthetic unit tests for the raw ARCS and IO4 PROM asset readers (no SGI bytes).

Run: python3 tools/prom/tests/test_assets_arcs.py
"""
import contextlib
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
from prom.assets import arcs, io4, mips, png  # noqa: E402
from prom.model import Segment  # noqa: E402
from prom.schema import validate  # noqa: E402
from test_assets import encode_rle, font_data, li32, pack_rows, pen_glyph  # noqa: E402


def daddiu(rt, rs, imm):
    return 0x19 << 26 | rs << 21 | rt << 16 | (imm & 0xffff)


def daddu(rd, rs, rt):
    return rs << 21 | rt << 16 | rd << 11 | 0x2d


def dsll32(rd, rt, sh):
    return rt << 16 | rd << 11 | sh << 6 | 0x3c


def ld(rt, off, rs):
    return 0x37 << 26 | rs << 21 | rt << 16 | (off & 0xffff)


def sd(rt, off, rs):
    return 0x3f << 26 | rs << 21 | rt << 16 | (off & 0xffff)


def _read(path, mode='rb'):
    with open(path, mode) as f:
        return f.read()


def palette_n64_routine(iterations=120):
    # n64 passes arg 5 (blue) in $t0 (reg 8) and uses daddiu/daddu/ld/sd.
    setup = [
        daddiu(29, 29, -64), sd(16, 0, 29),
        fx.lui(18, 0x5f), fx.or_(17, 18, 0), fx.lui(19, 0x8f), daddiu(16, 0, 0),
        fx.ori(20, 0, 0x8199), fx.ori(21, 0, 0xb800), fx.ori(22, 0, 0xb333),
        fx.lw(25, 8, 24), daddiu(5, 0, 1), daddiu(6, 0, 12), daddiu(7, 0, 34), fx.jalr(25), daddiu(8, 0, 56),
    ]
    body = [
        fx.lw(25, 8, 24), daddiu(5, 16, 96), fx.sra(6, 17, 16), fx.sra(7, 18, 16), fx.jalr(25), fx.sra(8, 19, 16),
        daddu(17, 17, 20), daddu(18, 18, 21), daddu(19, 19, 22),
        daddiu(16, 16, 1), daddiu(1, 0, iterations), fx.bne(16, 1, -12 & 0xffff), fx.NOP,
        ld(16, 0, 29), daddiu(29, 29, 64), fx.JR_RA, fx.NOP,
    ]
    return setup + body


def palette_o32_routine(iterations=64):
    setup = [
        fx.addiu(29, 29, -64),
        fx.lui(18, 0x5f), fx.or_(17, 18, 0), fx.lui(19, 0x8f), fx.addiu(16, 0, 0),
        fx.lw(25, 8, 24), fx.addiu(5, 0, 1), fx.addiu(6, 0, 200), fx.addiu(8, 0, 42),
        fx.sw(8, 16, 29), fx.jalr(25), fx.addiu(7, 0, 100),
    ]
    body = [
        fx.sra(9, 19, 16), fx.sw(9, 16, 29), fx.lw(25, 8, 24), fx.addiu(5, 16, 96),
        fx.sra(6, 17, 16), fx.jalr(25), fx.sra(7, 18, 16),
        fx.ori(1, 0, 0x8199), fx.addu(17, 17, 1),
        fx.ori(1, 0, 0xb800), fx.addu(18, 18, 1),
        fx.ori(1, 0, 0xb333), fx.addu(19, 19, 1),
        fx.addiu(1, 0, iterations), fx.addiu(16, 16, 1),
        fx.bne(16, 1, -16 & 0xffff), fx.NOP,
        fx.JR_RA, fx.NOP,
    ]
    return setup + body


class Mips64(unittest.TestCase):
    def test_n64_alu_and_doubleword_stack_roundtrip(self):
        base = 0x81000000
        code = mips.decode_all(fx.mips(
            daddiu(29, 29, -16),
            daddiu(8, 0, 0x1234),
            sd(8, 0, 29),
            daddiu(8, 0, 0),
            ld(9, 0, 29),
            daddu(10, 9, 9),
            dsll32(11, 9, 0),
            daddiu(29, 29, 16),
            fx.JR_RA,
            fx.NOP,
        ), base)
        m = mips.Machine(code, base)
        m.run(base)
        self.assertEqual((m.r[9], m.r[10], m.r[11]), (0x1234, 0x2468, 0))


class ArcsPalette(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)

    def test_n64_palette_reads_blue_from_t0(self):
        data = fx.mips(*palette_n64_routine(120))
        w = arcs.Writer('image', base=0x9fc00000)
        rgb = arcs.extract_palette(w, self.dir, data, base=0x9fc00000)
        self.assertEqual(rgb[1], [12, 34, 56])
        self.assertEqual(rgb[0x60], [0x5f, 0x5f, 0x8f])
        doc = json.loads(_read(os.path.join(self.dir, 'assets/palette.json'), 'r'))
        self.assertEqual(doc['abi'], 'n64')
        self.assertEqual(doc['ramp']['count'], 120)

    def test_o32_palette_reads_blue_from_stack0(self):
        data = fx.mips(*palette_o32_routine())
        w = arcs.Writer('image', base=0x9fc00000)
        rgb = arcs.extract_palette(w, self.dir, data, base=0x9fc00000)
        self.assertEqual(rgb[1], [200, 100, 42])
        doc = json.loads(_read(os.path.join(self.dir, 'assets/palette.json'), 'r'))
        self.assertEqual(doc['abi'], 'o32')


class ArcsWordmarks(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)

    def _rows(self, w, h):
        return [[1 if 10 <= x < 60 and 5 <= y < h - 5 else 0 for x in range(w)] for y in range(h)]

    def test_single_height_and_double_height_wordmarks(self):
        w, h = 160, 80
        single = encode_rle(self._rows(w, h))
        single += b'\0' * (-len(single) % 4)
        blob = b'\xaa' * 16 + single + struct.pack('>II', w, h)
        dbl = encode_rle(self._rows(w, 2 * h))
        dbl += b'\0' * (-len(dbl) % 4)
        blob += b'\xbb' * 16 + dbl + struct.pack('>II', w, 0x40000000 | h)

        wms = arcs.find_rle_wordmarks(blob)
        self.assertEqual(len(wms), 2)
        self.assertEqual((wms[0]['width'], wms[0]['total_height'], wms[0]['flags']), (w, h, 0))
        self.assertEqual((wms[1]['width'], wms[1]['total_height'], wms[1]['flags']), (w, 2 * h, 0x40000000))

        wr = arcs.Writer('image')
        arcs.export_wordmarks(wr, self.dir, wms)
        self.assertEqual(png.decode(_read(os.path.join(self.dir, 'assets/wordmark.png')))[:2], (w, h))
        self.assertEqual(png.decode(_read(os.path.join(self.dir, 'assets/wordmark-1.png')))[:2], (w, 2 * h))
        self.assertEqual(png.decode(_read(os.path.join(self.dir, 'assets/wordmark-1-half-0.png')))[:2], (w, h))
        self.assertEqual(png.decode(_read(os.path.join(self.dir, 'assets/wordmark-1-half-1.png')))[:2], (w, h))

    def test_flag_word_and_8byte_zero_padding_before_header(self):
        w, h = 160, 72
        rle = encode_rle(self._rows(w, h))
        # Pad with 4..7 zero bytes so the header stays 4-byte aligned.
        pad = b'\0' * (4 + ((-len(rle)) % 4))
        blob = b'\xaa' * 16 + rle + pad + struct.pack('>II', w, 0x20000000 | h)
        wms = arcs.find_rle_wordmarks(blob)
        self.assertEqual(len(wms), 1)
        self.assertEqual((wms[0]['width'], wms[0]['total_height'], wms[0]['flags']), (w, h, 0x20000000))


class ArcsFontsAndTagline(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)

    def test_tagline_font_and_composed_png(self):
        specs = [(pen_glyph(k + 1, 6, 8), 0, -1 if k % 3 == 0 else 0, 7) for k in range(19)]
        pool, table = font_data(specs)
        seq = bytes(list(range(1, 16))) + b'\xff'
        blob = b'\0' * 16 + pool + table + seq + b'\0' * 16

        fonts = arcs.scan_fonts(blob)
        self.assertEqual(len(fonts), 1)
        self.assertEqual(fonts[0]['kind'], 'tagline')
        self.assertEqual(fonts[0]['entry_count'], 19)

        wr = arcs.Writer('image')
        doc = arcs.export_tagline(wr, self.dir, blob, fonts[0])
        self.assertEqual(len(doc['index']), 15)
        tw, th, _, _ = png.decode(open(os.path.join(self.dir, 'assets/tagline-rendered.png'), 'rb').read())
        self.assertGreaterEqual(tw, 15 * 7)
        self.assertGreaterEqual(th, 8)

    def test_fc_before_raster_layout_is_detected(self):
        specs = [(pen_glyph(k + 1, 7, 9), 0, 2, 9) for k in range(20)]
        pool, table = font_data(specs)
        blob = b'\0' * 16 + table + pool + b'\0' * 16
        fonts = arcs.scan_fonts(blob)
        self.assertEqual(len(fonts), 1)
        self.assertEqual(fonts[0]['layout'], 'fc_before_raster')

    def test_yorig_negation_for_early_console_font(self):
        # Verify export_font flips yoffset sign when negate_yorig is set.
        specs = [(pen_glyph(k + 1, 7, 9), 0, 2, 9) for k in range(20)]
        pool, table = font_data(specs)
        blob = pool + table
        ef = {
            'kind': 'console_9x13', 'fc_offset': len(pool), 'raster_offset': 0,
            'pad': 0, 'layout': 'raster_before_fc', 'entry_count': 20,
            'raster_shorts': len(pool) // 2, 'max_w': 7, 'max_h': 9,
            'negate_yorig': True, 'bad_pad_bits': 0, 'tagline': None,
        }
        wr = arcs.Writer('image')
        arcs.export_font(wr, self.dir, blob, ef, 0)
        doc = json.load(open(os.path.join(self.dir, 'assets/font-0.json')))
        self.assertEqual(doc['entries'][0]['yoffset'], -2)
        bdf = open(os.path.join(self.dir, 'assets/font-0.bdf')).read()
        self.assertIn('BBX 7 9 0 -2', bdf)


class ArcsIcons(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)

    def _build_image(self, psz=4, base=0x9fc00000):
        buf = bytearray(0x400)
        ptrs = []
        pos = 0x40
        for _, w, h in arcs.DIALOG_SPECS:
            stride = 4 if w > 16 else 2
            for r in range(h):
                buf[pos + r * stride] = 0x80
            ptrs.append((base + pos, w, h))
            pos += stride * h
        tbl_off = (pos + 7) & ~7
        for k, (ptr, w, h) in enumerate(ptrs):
            if psz == 4:
                struct.pack_into('>I2H', buf, tbl_off + 8 * k, ptr, w, h)
            else:
                struct.pack_into('>Q2HI', buf, tbl_off + 16 * k, ptr, w, h, 0)
        pos = tbl_off + 5 * (8 if psz == 4 else 16)
        pos = (pos + 7) & ~7
        # One 12x10 multi-layer icon with 1 layer of colour index 1.
        bm_off = pos
        bm = pack_rows([[1] * 12 for _ in range(10)])
        buf[bm_off:bm_off + len(bm)] = bm
        pos = (bm_off + len(bm) + 7) & ~7
        lst_off = pos
        if psz == 4:
            struct.pack_into('>6I', buf, lst_off, 1, 0, 0, 12, 10, base + bm_off)
            obj_off = lst_off + 48
            struct.pack_into('>2I2iI', buf, obj_off, 12, 10, 0, 0, base + lst_off)
        else:
            struct.pack_into('>6IQ', buf, lst_off, 1, 0, 0, 12, 10, 0, base + bm_off)
            obj_off = lst_off + 64
            struct.pack_into('>2I2iQ', buf, obj_off, 12, 10, 0, 0, base + lst_off)
        return bytes(buf)

    def test_32bit_and_64bit_icons_and_dialog_table(self):
        for psz, base in ((4, 0x9fc00000), (8, 0xffffffff9fc00000)):
            with self.subTest(psz=psz):
                out = tempfile.mkdtemp()
                self.addCleanup(shutil.rmtree, out)
                wr = arcs.Writer('image')
                doc = arcs.export_icons(wr, out, self._build_image(psz, base), {1: [0x10, 0x20, 0x30]})
                self.assertEqual(doc['pointer_size'], psz)
                self.assertEqual(len(doc['dialog_icons']), 5)
                self.assertEqual(len(doc['icons']), 1)
                w, h, _, px = png.decode(open(os.path.join(out, doc['icons'][0]['composite']), 'rb').read())
                self.assertEqual((w, h, px[:4]), (12, 10, b'\x10\x20\x30\xff'))


class Io4AndCli(unittest.TestCase):
    def _seg_payload(self):
        specs = [(pen_glyph(k + 1, 6, 8), 0, 0, 7) for k in range(19)]
        pool, table = font_data(specs)
        seq = bytes(list(range(1, 16))) + b'\xff'
        rle = encode_rle([[1 if 20 <= x < 80 and 10 <= y < 60 else 0 for x in range(160)] for y in range(72)])
        rle += b'\0' * (-len(rle) % 4)
        return fx.mips(*palette_o32_routine()) + b'\0' * 16 + rle + struct.pack('>II', 160, 72) + b'\0' * 16 + pool + table + seq + b'\0' * 16

    def test_io4_segmented_extracts_both_cpu_segments(self):
        payload = self._seg_payload()
        image = fx.jksw([(0x105, payload), (0x205, payload)])
        out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out)
        files = io4.extract(analyze(image), out)
        segs = {f['address']['segment'] for f in files}
        self.assertEqual(segs, {'ip19', 'ip21'})
        self.assertTrue(os.path.isfile(os.path.join(out, 'assets/ip19/wordmark.png')))
        self.assertTrue(os.path.isfile(os.path.join(out, 'assets/ip21/tagline-rendered.png')))

    def test_cli_assets_validates_against_schema(self):
        image = self._seg_payload()
        out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out)
        img_path = os.path.join(out, 'synth.bin')
        idx_path = os.path.join(out, 'index.json')
        open(img_path, 'wb').write(image)
        open(idx_path, 'w').write('{"format": 1, "proms": []}')
        with contextlib.redirect_stdout(io.StringIO()):
            rc = cli.main(['assets', img_path, '--out', os.path.join(out, 'res'), '--catalog', idx_path])
        self.assertEqual(rc, 0)
        doc = json.load(open(os.path.join(out, 'res', 'synth.bin.prom.json')))
        validate(doc)
        self.assertGreater(len(doc['assets']), 0)


if __name__ == '__main__':
    unittest.main()

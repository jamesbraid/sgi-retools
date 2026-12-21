#!/usr/bin/env python3
"""Synthetic unit tests for the composite boot screen renderer (no SGI bytes).

Run: python3 tools/prom/tests/test_assets_screen.py
"""
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, HERE)
from prom import cli  # noqa: E402
from prom.assets import glyphs, png, screen  # noqa: E402


def _write_mask(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'wb') as f:
        f.write(png.mask_png(rows))


def _write_rgba(path, w, h, rgb):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    px = bytes((rgb[0], rgb[1], rgb[2], 255)) * (w * h)
    with open(path, 'wb') as f:
        f.write(png.png(w, h, px, png.RGBA))


def _write_json(path, doc):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(doc, f)


def _write_synth_font(font_dir, stem, role, height=14, descent=3):
    """Write a minimal synthetic promkit-font covering ASCII 0x20..0x7e."""
    bmp_rows = [[1, 0, 1, 0] for _ in range(8)]
    items = [(i, bmp_rows) for i in range(95)]
    sheet, cells = glyphs.atlas(items, width=128)
    _write_mask(os.path.join(font_dir, stem + '.png'), sheet)
    doc = {
        'format': 'promkit-font',
        'version': 1,
        'role': role,
        'height': height,
        'descent': descent,
        'atlas': {
            'file': stem + '.png',
            'width': len(sheet[0]),
            'height': len(sheet),
            'cells': [
                {'index': i, 'x': cells[i][0], 'y': cells[i][1], 'width': 4, 'height': 8}
                for i in range(95)
            ],
        },
        'entries': [
            {'index': i, 'off': 0, 'width': 4, 'height': 8, 'xoffset': 0, 'yoffset': 0, 'advance': 6}
            for i in range(95)
        ],
    }
    _write_json(os.path.join(font_dir, stem + '.json'), doc)


def _px_at(buf, w, x, y):
    o = (y * w + x) * 4
    return tuple(buf[o:o + 4])


class CanvasPrimitives(unittest.TestCase):
    def test_gradient_runs_from_bottom_to_top(self):
        pal = screen._default_palette()
        cv = screen.Canvas(16, 160)
        cv.fill_gradient(pal)
        self.assertEqual(_px_at(cv.buf, 16, 0, 159)[:3], pal[0x60])
        self.assertEqual(_px_at(cv.buf, 16, 0, 0)[:3], pal[0xff])

    def test_bevel_and_blit_mask_gl(self):
        cv = screen.Canvas(40, 40, fill=(10, 10, 10))
        cv.bevel_box(4, 4, 20, 20, (100, 100, 100), (200, 200, 200), (30, 30, 30), border=2)
        self.assertEqual(_px_at(cv.buf, 40, 4, 4)[:3], (200, 200, 200))
        self.assertEqual(_px_at(cv.buf, 40, 19, 19)[:3], (30, 30, 30))
        cv.blit_mask_gl([[1, 1], [1, 0]], 0, 0, (255, 0, 0))
        self.assertEqual(_px_at(cv.buf, 40, 0, 38)[:3], (255, 0, 0))
        self.assertEqual(_px_at(cv.buf, 40, 1, 39)[:3], (10, 10, 10))

    def test_rgba_alpha_blend_and_font_measure(self):
        cv = screen.Canvas(20, 20, fill=(100, 100, 100))
        src = bytes((200, 0, 0, 128))
        cv.blit_rgba(1, 1, src, 5, 5)
        r, g, b, a = _px_at(cv.buf, 20, 5, 5)
        self.assertTrue(140 <= r <= 160 and 45 <= g <= 55 and a == 255)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        _write_synth_font(d, 'font-2', 'serif_26x23')
        font = screen._BitmapFont.load(os.path.join(d, 'font-2.json'))
        self.assertEqual(font.measure('AB'), 12)
        cv.draw_text_gl(font, 'A', 2, 2, (0, 255, 0))
        self.assertEqual(_px_at(cv.buf, 20, 2, 17)[:3], (0, 255, 0))


class ScreenCompositors(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)

    def _populate_arcs_assets(self, wm_w=400, wm_h=120, num_icons=6):
        adir = os.path.join(self.dir, 'assets')
        os.makedirs(os.path.join(adir, 'icons'), exist_ok=True)
        pal = screen._default_palette()
        _write_json(os.path.join(adir, 'palette.json'), {
            'entries': [{'index': k, 'rgb': list(v)} for k, v in sorted(pal.items())],
        })
        _write_mask(os.path.join(adir, 'wordmark.png'), [[1 if (x + y) % 3 == 0 else 0 for x in range(wm_w)] for y in range(wm_h)])
        _write_mask(os.path.join(adir, 'tagline-rendered.png'), [[1] * 80 for _ in range(12)])
        _write_synth_font(adir, 'font-2', 'serif_26x23', height=23, descent=5)
        _write_synth_font(adir, 'font-3', 'sans_13x14', height=14, descent=3)
        icons = []
        for i in range(num_icons):
            rel = 'assets/icons/menu-%d.png' % i
            _write_rgba(os.path.join(self.dir, rel), 24, 24, (40 * i, 120, 200))
            icons.append({'name': 'menu-%d' % i, 'composite': rel, 'xoffset': 0, 'yoffset': 0})
        _write_json(os.path.join(adir, 'icons', 'icons.json'), {'icons': icons})

    def test_arcs_splash_and_menu_dimensions(self):
        self._populate_arcs_assets()
        entries = screen._render_arcs_or_ip32(None, self.dir, {'board': 'ip22'})
        self.assertEqual([e['name'] for e in entries], ['splash', 'menu'])
        for e in entries:
            with open(os.path.join(self.dir, e['file']), 'rb') as f:
                w, h, ct, _ = png.decode(f.read())
            self.assertEqual((w, h, ct), (1280, 1024, png.RGBA))

    def test_ip20_splash_only_1024x768(self):
        self._populate_arcs_assets(wm_w=512, wm_h=256, num_icons=0)
        entries = screen._render_arcs_or_ip32(None, self.dir, {'board': 'ip20'})
        self.assertEqual([e['name'] for e in entries], ['splash'])
        with open(os.path.join(self.dir, entries[0]['file']), 'rb') as f:
            w, h, ct, _ = png.decode(f.read())
        self.assertEqual((w, h, ct), (1024, 768, png.RGBA))

    def test_io4_renders_reality_and_ir(self):
        sdir = os.path.join(self.dir, 'assets', 'ip19')
        _write_synth_font(sdir, 'font-2', 'serif_26x23', height=23, descent=5)
        _write_mask(os.path.join(sdir, 'wordmark.png'), [[1] * 512 for _ in range(256)])
        _write_mask(os.path.join(sdir, 'wordmark-1.png'), [[1] * 872 for _ in range(174)])
        _write_mask(os.path.join(sdir, 'tagline-rendered.png'), [[1] * 60 for _ in range(10)])
        entries = screen._render_io4(self.dir)
        self.assertEqual([e['file'] for e in entries], [
            'screens/splash-ip19-reality.png',
            'screens/splash-ip19-infinite-reality.png',
        ])

    def test_promgen64_skips_eof_wordmark(self):
        adir = os.path.join(self.dir, 'assets')
        _write_synth_font(os.path.join(adir, 'fonts'), 'font-large', 'font-large', height=23, descent=5)
        _write_mask(os.path.join(adir, 'logos', 'eof-wordmark.png'), [[1] * 100 for _ in range(16)])
        _write_mask(os.path.join(adir, 'logos', 'fuel.png'), [[1] * 640 for _ in range(140)])
        _write_mask(os.path.join(adir, 'logos', 'tezro.png'), [[1] * 620 for _ in range(160)])
        entries = screen._render_promgen64(self.dir)
        self.assertEqual([e['file'] for e in entries], ['screens/splash-fuel.png', 'screens/splash-tezro.png'])

    def test_visws_frames_backdrop(self):
        _write_rgba(os.path.join(self.dir, 'assets', 'logos', 'backdrop.png'), 512, 384, (140, 150, 160))
        entries = screen._render_visws(self.dir)
        self.assertEqual(len(entries), 1)
        with open(os.path.join(self.dir, entries[0]['file']), 'rb') as f:
            w, h, ct, _ = png.decode(f.read())
        self.assertEqual((w, h, ct), (640, 480, png.RGBA))

    def test_cli_render_registered_and_runs(self):
        import fixtures as fx
        from prom.assets import visws
        data2 = visws.SPLASH_LUT + bytes([(i % 16) | (((i + 1) % 16) << 4) for i in range(visws.SPLASH_BYTES)])
        image = fx.visws_flash([(3, 0xf00000, b'\x90' * 64), (4, 0xf9bc00, b'\0' * 32), (4, 0xfa7800, data2)])
        img_path = os.path.join(self.dir, 'visws.bin')
        with open(img_path, 'wb') as f:
            f.write(image)
        cat = os.path.join(self.dir, 'index.json')
        _write_json(cat, {'proms': []})
        out = os.path.join(self.dir, 'out')
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(['render', img_path, '--catalog', cat, '--out', out])
        self.assertEqual(rc, 0)
        manifest_path = os.path.join(out, 'screens', 'manifest.json')
        self.assertTrue(os.path.isfile(manifest_path))
        with open(manifest_path, encoding='utf-8') as f:
            manifest = json.load(f)
        self.assertEqual(manifest['format'], 'promkit-screens')
        self.assertEqual(manifest['screens'][0]['file'], 'screens/splash.png')


if __name__ == '__main__':
    unittest.main()

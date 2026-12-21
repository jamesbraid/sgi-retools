"""Asset reader for Visual Workstation 320/540 flash (visws-flash) images.

Formats follow chips software/firmware/visws/prom-assets.md.
"""
import hashlib
import json
import os
import shutil
import struct

from . import AssetError, glyphs, png

SPLASH_W, SPLASH_H = 512, 384
SPLASH_BYTES = SPLASH_W * SPLASH_H // 2
SPLASH_LUT = bytes([
    0xac, 0xb1, 0xb2, 0xb3, 0xb4, 0xbc, 0xc4, 0xcc,
    0xd4, 0xdc, 0xe4, 0xe6, 0xec, 0xf4, 0xfc, 0x00,
])

# Standard IBM PC VGA BIOS CP437 8x16 glyphs 0..2 (null, outline smiley, filled smiley).
VGA_ANCHOR = bytes.fromhex(
    '00000000000000000000000000000000'
    '00007e81a58181bd9981817e00000000'
    '00007effdbffffc3e7ffff7e00000000'
)
VGA_BYTES = 256 * 16

MAX_ICON, MAX_LAYERS = 128, 32


def _dumps(doc):
    return json.dumps(doc, indent=1, sort_keys=False) + '\n'


def _colour_rgb(idx):
    """Map an icon layer colour index to an RGB triple (LUT grayscale or deterministic tint)."""
    if idx == 0:
        return (0, 0, 0)
    if idx < 16:
        v = 17 * idx
        return (v, v, v)
    v = max(24, min(255, (idx * 255) // 63))
    return (v, v, v)


class _Writer:
    def __init__(self, segment):
        self.segment = segment
        self.data = segment.data
        self.base = segment.load
        self.files = []

    def add(self, out, kind, name, rel, data, off, grade, **extra):
        path = os.path.join(out, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if isinstance(data, str):
            data = data.encode()
        with open(path, 'wb') as f:
            f.write(data)
        entry = {
            'kind': kind, 'name': name,
            'address': {'segment': self.segment.name, 'address': '0x%x' % (self.base + off), 'offset': '0x%x' % off},
            'file': rel, 'grade': grade, 'sha256': hashlib.sha256(data).hexdigest(),
        }
        entry.update(extra)
        self.files.append(entry)


def _splash(writer, out):
    data = writer.data
    lut_off = data.find(SPLASH_LUT)
    if lut_off < 0 or lut_off + 16 + SPLASH_BYTES > len(data):
        return False
    if data.find(SPLASH_LUT, lut_off + 1) >= 0:
        raise AssetError('visws splash LUT occurs more than once in %s' % writer.segment.name)
    lut = list(data[lut_off:lut_off + 16])
    pal_doc = {
        'format': 'promkit-palette', 'version': 1, 'name': 'splash-lut',
        'entries': [{'index': i, 'value': v, 'rgb': [v, v, v]} for i, v in enumerate(lut)],
    }
    writer.add(out, 'palette', 'splash-lut', 'assets/palette.json', _dumps(pal_doc), lut_off, 'established')
    swatch = bytearray()
    for y in range(64):
        for x in range(256):
            v = lut[x // 16]
            swatch += bytes((v, v, v, 255))
    writer.add(out, 'palette', 'splash-lut swatch', 'assets/palette.png', png.png(256, 64, bytes(swatch), png.RGBA),
               lut_off, 'established', details={'cells': '16 entries, 16x64 pixels each'})

    raw = data[lut_off + 16:lut_off + 16 + SPLASH_BYTES]
    px = bytearray()
    for b in raw:
        for nib in (b & 0x0f, (b >> 4) & 0x0f):
            v = lut[nib]
            px += bytes((v, v, v, 255))
    writer.add(out, 'logo', 'splash-backdrop', 'assets/logos/backdrop.png',
               png.png(SPLASH_W, SPLASH_H, bytes(px), png.RGBA), lut_off + 16, 'established',
               details={'width': SPLASH_W, 'height': SPLASH_H, 'encoding': '4bpp low-nibble-first'})
    return True


def _vga_font(writer, out):
    data = writer.data
    off = data.find(VGA_ANCHOR)
    if off < 0 or off + VGA_BYTES > len(data):
        return False
    raw = data[off:off + VGA_BYTES]
    chars = []
    items = []
    for code in range(256):
        gbytes = raw[code * 16:(code + 1) * 16]
        # BDF and glyphs.atlas expect bottom row first.
        rows = [[(b >> (7 - x)) & 1 for x in range(8)] for b in reversed(gbytes)]
        chars.append({
            'encoding': code, 'name': 'cp437_%02X' % code,
            'width': 8, 'height': 16, 'xoffset': 0, 'yoffset': 0, 'advance': 8, 'rows': rows,
        })
        items.append((code, rows))
    writer.add(out, 'font', 'vga-8x16', 'assets/fonts/vga-8x16.bdf',
               glyphs.bdf('vga-8x16', 16, 0, chars), off, 'established', format='bdf')
    sheet, cells = glyphs.atlas(items, width=16 * 9)
    writer.add(out, 'font', 'vga-8x16 atlas', 'assets/fonts/vga-8x16.png',
               png.mask_png(sheet), off, 'established', format='png mask')
    doc = {
        'format': 'promkit-font', 'version': 1, 'name': 'vga-8x16',
        'height': 16, 'descent': 0, 'entry_count': 256,
        'atlas': {'file': 'vga-8x16.png', 'width': len(sheet[0]), 'height': len(sheet),
                  'cells': [{'index': i, 'x': cells[i][0], 'y': cells[i][1], 'width': 8, 'height': 16}
                            for i, _ in items]},
    }
    writer.add(out, 'font', 'vga-8x16 metadata', 'assets/fonts/vga-8x16.json', _dumps(doc), off, 'established')
    return True


def _icon_at(data, base, off):
    if off + 20 > len(data):
        return None
    w, h, xo, yo, lst = struct.unpack_from('<IIiiI', data, off)
    if not (1 <= w <= MAX_ICON and 1 <= h <= MAX_ICON and abs(xo) <= 16 and abs(yo) <= 16):
        return None
    if not (base <= lst and lst + 24 <= base + len(data)):
        return None
    lo = lst - base
    layers = []
    while len(layers) <= MAX_LAYERS:
        if lo + 24 * (len(layers) + 1) > len(data):
            return None
        colour, x, y, lw, lh, bmp = struct.unpack_from('<iiiiII', data, lo + 24 * len(layers))
        if bmp == 0:
            break
        rb = glyphs.stride(lw) * 2
        if not (0 <= colour < 256 and 1 <= lw and 1 <= lh and 0 <= x and 0 <= y and
                x + lw <= w and y + lh <= h and base <= bmp and bmp + rb * lh <= base + len(data)):
            return None
        layers.append({'colour': colour, 'x': x, 'y': y, 'width': lw, 'height': lh, 'bitmap': bmp - base})
    else:
        return None
    return {'offset': off, 'width': w, 'height': h, 'xoffset': xo, 'yoffset': yo, 'layers': layers} if layers else None


def _icons(writer, out):
    data, base = writer.data, writer.base
    found = [ic for off in range(0, len(data) - 19, 4) if (ic := _icon_at(data, base, off))]
    if not found:
        return 0
    listing = []
    for n, ic in enumerate(found):
        w, h = ic['width'], ic['height']
        canvas = [[(0, 0, 0, 0)] * w for _ in range(h)]
        for ly in ic['layers']:
            rb = glyphs.stride(ly['width']) * 2
            rows = glyphs.unpack_rows(data[ly['bitmap']:ly['bitmap'] + rb * ly['height']], ly['width'], ly['height'])
            rgb = _colour_rgb(ly['colour'])
            for yy, row in enumerate(rows):
                for xx, val in enumerate(row):
                    if val:
                        canvas[h - 1 - ly['y'] - yy][ly['x'] + xx] = rgb + (255,)
        px = b''.join(bytes(p) for row in canvas for p in row)
        rel = 'assets/icons/icon-%02d.png' % n
        writer.add(out, 'icon', 'icon-%02d' % n, rel, png.png(w, h, px, png.RGBA), ic['offset'], 'established',
                   details={'width': w, 'height': h, 'layers': len(ic['layers'])})
        listing.append({
            'name': 'icon-%02d' % n, 'offset': '0x%x' % ic['offset'],
            'width': w, 'height': h, 'xoffset': ic['xoffset'], 'yoffset': ic['yoffset'],
            'file': rel, 'layer_count': len(ic['layers']),
        })
    doc = {'format': 'promkit-icons', 'version': 1, 'count': len(listing), 'icons': listing}
    writer.add(out, 'icon', 'icon list', 'assets/icons/icons.json', _dumps(doc), found[0]['offset'], 'established')
    return len(found)


def extract(segment, out):
    """Extract the splash backdrop, LUT, CP437 8x16 font, and multi-layer icons from visws data2."""
    writer = _Writer(segment)
    stage = os.path.join(out, '.assets-stage')
    shutil.rmtree(stage, ignore_errors=True)
    try:
        has_splash = _splash(writer, stage)
        has_font = _vga_font(writer, stage)
        icon_count = _icons(writer, stage)
        if not (has_splash or has_font or icon_count):
            raise AssetError('no splash backdrop, VGA font, or icons found in %s' % segment.name)
        shutil.rmtree(os.path.join(out, 'assets'), ignore_errors=True)
        os.replace(os.path.join(stage, 'assets'), os.path.join(out, 'assets'))
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return writer.files

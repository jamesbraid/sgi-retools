#!/usr/bin/env python3
"""Extract the MMSC LCD splash image and MetaFONT tables from an mmscfw.bin image.

    mmsc_assets.py IMAGE --list
    mmsc_assets.py IMAGE --out DIR

Pure Python standard library; reuses mmsc_aout, tools/prom/assets/png, and glyphs.
Format notes: software/firmware/mmsc/lcd-assets.md in the sysco repository.
"""

import argparse
import hashlib
import json
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ASSETS_DIR = os.path.normpath(os.path.join(HERE, '..', 'prom', 'assets'))
for _p in (HERE, ASSETS_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import glyphs  # noqa: E402
import mmsc_aout  # noqa: E402
import png  # noqa: E402

SPLASH_HDR = struct.Struct('<6H')
FONT_PREFIX_LEN = 0x32
FONT_MAGIC = b'METAFONT'
FONT_DESC_MARK = b'\x01\x00\x01\x00\xbc\x03'
FONT_HDR_LEN = 0x50
FONT_CANDIDATE_SYMS = ('_sys_96_10x24', '_sys08', 'sys08')


class AssetError(Exception):
    pass


def _slug(name):
    return re.sub(r'[^a-z0-9]+', '_', name.lower()).strip('_') or 'font'


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_palette(img, sym_name='_imgPal'):
    hits = img.find(sym_name)
    if not hits:
        raise AssetError('missing symbol %s' % sym_name)
    sym = hits[0]
    raw = img.read(sym.value, sym.size)
    if len(raw) < 6 or len(raw) % 6 != 0:
        raise AssetError('%s size %d is not a multiple of 6 bytes' % (sym_name, len(raw)))
    # Each entry is three big-endian uint16 R, G, B words (0..255 in the low byte).
    entries = []
    for i in range(0, len(raw), 6):
        r, g, b = struct.unpack_from('>3H', raw, i)
        entries.append((r & 0xff, g & 0xff, b & 0xff))
    return sym, entries


def decode_splash(img, img_sym='_backimg', pal_sym='_imgPal'):
    hits = img.find(img_sym)
    if not hits:
        raise AssetError('missing symbol %s' % img_sym)
    sym = hits[0]
    psym, palette = read_palette(img, pal_sym)
    blob = img.read(sym.value, sym.size)
    if len(blob) < SPLASH_HDR.size:
        raise AssetError('%s shorter than 12-byte header' % img_sym)
    width, height, align, row_bytes, bpp, planes = SPLASH_HDR.unpack_from(blob, 0)
    if width < 1 or height < 1 or row_bytes < 1 or planes < 1 or bpp != 1:
        raise AssetError('unsupported %s geometry %dx%d bpp=%d planes=%d row_bytes=%d'
                         % (img_sym, width, height, bpp, planes, row_bytes))
    plane_size = row_bytes * height
    need = plane_size * planes
    payload = blob[SPLASH_HDR.size:]
    # Trailing all-0xff bytes in the last plane can sit past the next linker symbol.
    if len(payload) < need:
        payload = payload + b'\xff' * (need - len(payload))
    mask = len(palette) - 1
    is_pow2 = len(palette) > 0 and (len(palette) & mask) == 0
    pixels = bytearray(width * height * 4)
    for y in range(height):
        row_off = y * row_bytes
        for x in range(width):
            bi = row_off + (x >> 3)
            shift = 7 - (x & 7)
            idx = 0
            for p in range(planes):
                idx |= ((payload[p * plane_size + bi] >> shift) & 1) << p
            idx = idx & mask if is_pow2 else idx % len(palette)
            r, g, b = palette[idx]
            o = (y * width + x) * 4
            pixels[o] = r
            pixels[o + 1] = g
            pixels[o + 2] = b
            pixels[o + 3] = 255
    meta = {
        'symbol': sym.name,
        'addr': hex(sym.value),
        'size': sym.size,
        'palette_symbol': psym.name,
        'palette_addr': hex(psym.value),
        'palette_size': psym.size,
        'width': width,
        'height': height,
        'align': align,
        'row_bytes': row_bytes,
        'bpp': bpp,
        'planes': planes,
        'truncated_bytes': max(0, need - (len(blob) - SPLASH_HDR.size)),
        'palette_rgb': ['#%02x%02x%02x' % rgb for rgb in palette],
    }
    return meta, png.png(width, height, bytes(pixels), png.RGBA)


def _parse_font_at(img, addr, sym_name=None):
    seg = img.segment('data')
    seg_end = seg.addr + seg.size
    if addr < seg.addr or addr + FONT_PREFIX_LEN + 0x58 > seg_end:
        return None
    hdr = img.read(addr, FONT_PREFIX_LEN + 0x58)
    if hdr[:2] != b'\x22\x01':
        return None
    name_len = hdr[2]
    if name_len == 0 or 3 + name_len > FONT_PREFIX_LEN:
        return None
    name = hdr[3:3 + name_len].decode('ascii', 'replace')
    m = hdr[FONT_PREFIX_LEN:]
    if m[:8] != FONT_MAGIC:
        return None
    hdr_len = struct.unpack_from('<H', m, 0x08)[0]
    fsize = struct.unpack_from('<I', m, 0x0a)[0]
    if hdr_len != FONT_HDR_LEN or fsize < 0x100:
        return None
    if addr + FONT_PREFIX_LEN + fsize > seg_end:
        return None
    min_char, max_char = m[0x22], m[0x23]
    max_width, height = struct.unpack_from('<2H', m, 0x24)
    ascent, descent, line_height = struct.unpack_from('<3H', m, 0x2a)
    off_loc = struct.unpack_from('<I', m, 0x3c)[0]
    off_wid = struct.unpack_from('<I', m, 0x40)[0]
    off_bmp = struct.unpack_from('<I', m, 0x54)[0]
    if min_char > max_char or max_width == 0 or height == 0:
        return None
    mdata = img.read(addr + FONT_PREFIX_LEN, fsize)
    desc_pos = mdata.find(FONT_DESC_MARK, 0x58, min(len(mdata), 0x200))
    if desc_pos < 10:
        return None
    row_bytes, pix_width, pix_height = struct.unpack_from('<3H', mdata, desc_pos - 10)
    if row_bytes == 0 or pix_height != height or row_bytes * pix_height != fsize - off_bmp:
        return None
    # off_bmp is relative to the start of the font record (right after the width terminator).
    if addr + off_bmp + row_bytes * pix_height > seg_end:
        return None
    bmp = img.read(addr + off_bmp, row_bytes * pix_height)
    count = max_char - min_char + 1
    glyph_list = []
    # Fixed-cell strip indexed from code 1 (bit 0) so space (0x20) starts at 31 * max_width.
    for i in range(count):
        code = min_char + i
        bx = (code - 1) * max_width
        if bx + max_width > row_bytes * 8:
            return None
        rows_top = [
            [(bmp[r * row_bytes + ((bx + x) >> 3)] >> (7 - ((bx + x) & 7))) & 1
             for x in range(max_width)]
            for r in range(height)
        ]
        glyph_list.append({
            'encoding': code,
            'name': 'char%02x' % code,
            'width': max_width,
            'height': height,
            'xoffset': 0,
            'yoffset': -descent,
            'advance': max_width,
            'rows': list(reversed(rows_top)),
        })
    return {
        'name': name,
        'slug': _slug(name),
        'symbol': sym_name,
        'addr': hex(addr),
        'font_size': fsize,
        'total_size': FONT_PREFIX_LEN + fsize,
        'min_char': min_char,
        'max_char': max_char,
        'count': count,
        'width': max_width,
        'height': height,
        'ascent': ascent,
        'descent': descent,
        'line_height': line_height,
        'row_bytes': row_bytes,
        'pix_width': pix_width,
        'off_loc': off_loc,
        'off_wid': off_wid,
        'off_bmp': off_bmp,
        'glyphs': glyph_list,
    }


def find_fonts(img):
    found = []
    seen = set()
    for sym_name in FONT_CANDIDATE_SYMS:
        for sym in img.find(sym_name):
            if sym.kind == 'data' and sym.value not in seen:
                font = _parse_font_at(img, sym.value, sym_name=sym.name)
                if font is not None:
                    seen.add(sym.value)
                    found.append(font)
    seg = img.segment('data')
    dbytes = img.blob[seg.fileoff:seg.fileoff + seg.size]
    pos = 0
    while True:
        hit = dbytes.find(FONT_MAGIC, pos)
        if hit < 0:
            break
        pos = hit + len(FONT_MAGIC)
        if hit < FONT_PREFIX_LEN:
            continue
        addr = seg.addr + hit - FONT_PREFIX_LEN
        if addr in seen:
            continue
        sym_name = next((s.name for s in img.symbols
                         if s.kind == 'data' and not s.marker and s.value == addr), None)
        font = _parse_font_at(img, addr, sym_name=sym_name)
        if font is not None:
            seen.add(addr)
            found.append(font)
    return sorted(found, key=lambda f: int(f['addr'], 16))


def _font_json(font):
    row_bytes = (font['width'] + 7) // 8
    out_glyphs = []
    for g in font['glyphs']:
        rows_hex = []
        for row in reversed(g['rows']):
            val = 0
            for x, bit in enumerate(row):
                val |= (bit & 1) << (row_bytes * 8 - 1 - x)
            rows_hex.append('%0*x' % (row_bytes * 2, val))
        out_glyphs.append({
            'encoding': g['encoding'],
            'width': g['width'],
            'height': g['height'],
            'advance': g['advance'],
            'rows_hex': rows_hex,
        })
    meta = {k: v for k, v in font.items() if k != 'glyphs'}
    meta['glyphs'] = out_glyphs
    return json.dumps(meta, indent=2) + '\n'


def extract_all(img, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    splash_meta, splash_png = decode_splash(img)
    splash_path = os.path.join(out_dir, 'splash.png')
    with open(splash_path, 'wb') as f:
        f.write(splash_png)
    splash_meta['file'] = 'splash.png'
    splash_meta['sha256'] = _sha256(splash_png)

    fonts_out = []
    for font in find_fonts(img):
        slug = font['slug']
        bdf_text = glyphs.bdf(font['name'], font['height'], font['descent'], font['glyphs'])
        bdf_bytes = bdf_text.encode('ascii')
        json_bytes = _font_json(font).encode('utf-8')
        items = [(g['encoding'], g['rows']) for g in font['glyphs']]
        sheet, _ = glyphs.atlas(items, width=max(16 * (font['width'] + 1), 160))
        sheet_png = png.mask_png(sheet)

        files = {
            'bdf': '%s.bdf' % slug,
            'json': '%s.json' % slug,
            'png': '%s.png' % slug,
        }
        hashes = {}
        for kind, raw in (('bdf', bdf_bytes), ('json', json_bytes), ('png', sheet_png)):
            with open(os.path.join(out_dir, files[kind]), 'wb') as f:
                f.write(raw)
            hashes[kind] = _sha256(raw)
        entry = {k: v for k, v in font.items() if k != 'glyphs'}
        entry['files'] = files
        entry['sha256'] = hashes
        fonts_out.append(entry)

    manifest = {
        'segments': [
            {'name': s.name, 'addr': hex(s.addr), 'size': s.size}
            for s in img.segments
        ],
        'splash': splash_meta,
        'fonts': fonts_out,
    }
    manifest_path = os.path.join(out_dir, 'manifest.json')
    with open(manifest_path, 'w', encoding='utf-8') as f:
        json.dump(manifest, f, indent=2)
        f.write('\n')
    return manifest


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('image')
    ap.add_argument('--list', action='store_true')
    ap.add_argument('--out', metavar='DIR')
    a = ap.parse_args(argv)
    try:
        with open(a.image, 'rb') as f:
            img = mmsc_aout.Image(f.read())
        if a.list:
            meta, _ = decode_splash(img)
            print('splash  %s  %dx%d  %d planes  pal=%s (%d colors)' % (
                meta['addr'], meta['width'], meta['height'], meta['planes'],
                meta['palette_addr'], len(meta['palette_rgb'])))
            for font in find_fonts(img):
                print('font    %s  %-14s  %dx%d  %d glyphs (%#x..%#x)  sym=%s' % (
                    font['addr'], font['name'], font['width'], font['height'],
                    font['count'], font['min_char'], font['max_char'],
                    font['symbol'] or '-'))
        if a.out:
            manifest = extract_all(img, a.out)
            print('extracted splash + %d font(s) to %s' % (len(manifest['fonts']), a.out))
    except (AssetError, mmsc_aout.ImageError) as e:
        print('mmsc_assets: %s' % e, file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())

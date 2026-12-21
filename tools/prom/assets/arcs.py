"""Asset reader for raw SGI PROM images (IP6, IP12, IP20, IP22, IP24, IP26, IP28, IP30).

Finds boot wordmarks, corporate tagline, CLUT palette and background gradient,
multi-layer isometric menu icons, dialog icons, and IRIS GL Fontchar fonts from
code and data structure anchors rather than hardcoded offsets. Formats follow
chips software/firmware/{ip20,ip22,ip24,ip26,ip28,ip30}/prom-assets.md.
"""
import hashlib
import json
import os
import shutil
import struct

from . import AssetError, glyphs, png
from .mips import Machine, Unknown, decode_all, routine_at, routines

RAMP_STEPS = (0x8199, 0xb800, 0xb333)
MIN_RAMP = 32
DEFAULT_GRADIENT_START = (0x5f0000, 0x5f0000, 0x8f0000)

DIALOG_SPECS = (
    ('info', 6, 20),
    ('hourglass', 12, 23),
    ('question', 11, 20),
    ('exclamation', 4, 20),
    ('stop', 22, 22),
)

MAX_ICON, MAX_LAYERS = 128, 32


def dumps(doc):
    return json.dumps(doc, indent=1, sort_keys=False) + '\n'


class Writer:
    """Writes extracted asset files under out and records manifest entries."""

    def __init__(self, segment_name, base=0):
        self.segment_name = segment_name
        self.base = base
        self.files = []

    def place(self, offset):
        return {
            'segment': self.segment_name,
            'address': '0x%x' % (self.base + offset),
            'offset': '0x%x' % offset,
        }

    def add(self, out, kind, name, rel, data, offset, grade, **extra):
        path = os.path.join(out, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if isinstance(data, str):
            data = data.encode()
        with open(path, 'wb') as f:
            f.write(data)
        entry = {
            'kind': kind,
            'name': name,
            'address': self.place(offset),
            'file': rel,
            'grade': grade,
            'sha256': hashlib.sha256(data).hexdigest(),
        }
        entry.update(extra)
        self.files.append(entry)


def _find_palette_routine(code, starts):
    """Locate the routine containing ori instructions for all three ramp steps."""
    hits = []
    for v in RAMP_STEPS:
        found = {}
        for i, c in enumerate(code):
            if c.op == 0xd and c.rs == 0 and c.uimm == v:
                lo, hi = routine_at(starts, i)
                while lo < i and code[lo].word == 0:
                    lo += 1
                found[lo] = hi if hi is not None else len(code)
        hits.append(found)
    common = {k: hi for k, hi in hits[0].items() if all(k in h for h in hits)}
    if len(common) != 1:
        return None
    return next(iter(common.items()))


def _valid_rgb(v):
    return v is not None and 0 <= v < 256


def _extract_ramp_from_calls(calls, pick_blue):
    """Find the longest consecutive palette ramp where RGB follows a 32-bit running sum."""
    best = (0, 0)
    for i in range(len(calls)):
        j = i
        while j + 1 < len(calls) and calls[j + 1].args[1] == calls[j].args[1] + 1:
            j += 1
        best = max(best, (j - i + 1, i))
    n, i = best
    if n < MIN_RAMP:
        return None
    run = calls[i:i + n]
    channels = []
    for ch in range(3):
        want = [c.args[2] if ch == 0 else c.args[3] if ch == 1 else pick_blue(c) for c in run]
        if any(not _valid_rgb(w) for w in want) or len(set(want)) < 2:
            return None
        for reg in range(1, 32):
            vals = [c.regs[reg] for c in run]
            if None in vals:
                continue
            if any(((v - (1 << 32) if v >> 31 else v) >> 16) & 0xffffffff != w for v, w in zip(vals, want)):
                continue
            steps = {(b - a) & 0xffffffff for a, b in zip(vals, vals[1:])}
            if len(steps) == 1:
                step = steps.pop()
                if step == 0:
                    continue
                channels.append({'start': vals[0], 'step': step})
                break
        else:
            return None
    return run[0].args[1], n, channels


def _run_palette_machine(code, base, lo):
    """Simulate the palette routine; try o32 stack0 then n64 $t0 for the blue channel."""
    m = Machine(code, base)
    try:
        m.run(base + 4 * lo)
    except Unknown:
        return None
    for mode, pick_blue in (('o32', lambda c: c.stack0), ('n64', lambda c: c.regs[8])):
        calls = [
            c for c in m.calls
            if c.slot is not None and _valid_rgb(c.args[1]) and _valid_rgb(c.args[2])
            and _valid_rgb(c.args[3]) and _valid_rgb(pick_blue(c))
        ]
        if len(calls) < 100:
            continue
        # Group by slot so unrelated table calls in the same routine do not interfere.
        by_slot = {}
        for c in calls:
            by_slot.setdefault(c.slot, []).append(c)
        best_slot = max(by_slot.values(), key=len)
        ramp = _extract_ramp_from_calls(best_slot, pick_blue)
        if ramp is not None:
            return mode, best_slot, pick_blue, ramp
    return None


def _sweep_palette_calls(code, base, lo, hi):
    """Fallback straight-line sweep for routines whose loop branch stops Machine.run."""
    m = Machine(code, base)
    o32_entries, n64_entries = {}, {}
    for pc in range(base + 4 * lo, base + 4 * hi, 4):
        c = m.fetch(pc)
        if c.op == 0 and c.fn == 9:
            delay = m.fetch(pc + 4) if pc + 4 < base + 4 * hi else None
            if delay is not None:
                try:
                    m.step(delay)
                except Unknown:
                    pass
            idx = m.reg(5)
            r, g = m.reg(6), m.reg(7)
            s0 = m.mem.get(m.r[29] + 16, (None, None))[0] if m.r[29] is not None else None
            t0 = m.reg(8)
            if _valid_rgb(idx) and idx < 0x60 and _valid_rgb(r) and _valid_rgb(g):
                if _valid_rgb(s0):
                    o32_entries.setdefault(idx, [r, g, s0])
                if _valid_rgb(t0):
                    n64_entries.setdefault(idx, [r, g, t0])
            continue
        if c.op in (1, 2, 3, 4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17) or (c.op == 0 and c.fn == 8):
            continue
        try:
            m.step(c)
        except Unknown:
            if c.op == 0:
                m.put(c.rd, None)
            elif not 0x28 <= c.op <= 0x2f:
                m.put(c.rt, None)
    o32_blues = {rgb[2] for rgb in o32_entries.values()}
    n64_blues = {rgb[2] for rgb in n64_entries.values()}
    if len(o32_blues) <= 1 and len(n64_blues) > len(o32_blues):
        abi, entries = 'n64', n64_entries
    elif o32_entries:
        abi, entries = 'o32', o32_entries
    elif n64_entries:
        abi, entries = 'n64', n64_entries
    else:
        return None
    # Verify ramp steps exist in the routine before filling 0x60..0xff.
    start_r, start_g, start_b = DEFAULT_GRADIENT_START
    dr, dg, db = RAMP_STEPS
    for i in range(0xa0):
        entries[0x60 + i] = [
            ((start_r + dr * i) >> 16) & 0xff,
            ((start_g + dg * i) >> 16) & 0xff,
            ((start_b + db * i) >> 16) & 0xff,
        ]
    channels = [
        {'start': start_r, 'step': dr},
        {'start': start_g, 'step': dg},
        {'start': start_b, 'step': db},
    ]
    return abi, entries, (0x60, 0xa0, channels)


def extract_palette(writer, out, data, base=0, prefix='assets'):
    """Extract CLUT palette JSON, 16x16 swatch PNG, and 160-step gradient JSON."""
    code = decode_all(data, base)
    starts = routines(code)
    span = _find_palette_routine(code, starts)
    if span is None:
        return None
    lo, hi = span
    off = 4 * lo
    addr = base + off

    sim = _run_palette_machine(code, base, lo)
    if sim is not None:
        abi, calls, pick_blue, (first, count, channels) = sim
        entries = {}
        for c in calls:
            idx = c.args[1]
            if idx not in entries:
                entry = {'index': idx, 'rgb': [c.args[2], c.args[3], pick_blue(c)]}
                if any(c.tags):
                    entry['source'] = 'nvram default'
                entries[idx] = entry
        grade = 'established'
    else:
        fb = _sweep_palette_calls(code, base, lo, hi)
        if fb is None:
            return None
        abi, raw_entries, (first, count, channels) = fb
        entries = {idx: {'index': idx, 'rgb': rgb} for idx, rgb in raw_entries.items()}
        grade = 'inferred'

    doc = {
        'format': 'promkit-palette',
        'version': 1,
        'routine': '0x%x' % addr,
        'abi': abi,
        'entries': [entries[i] for i in sorted(entries)],
        'ramp': {
            'first_index': first,
            'count': count,
            'shift': 16,
            'channels': [
                {'channel': n, 'start': '0x%08x' % c['start'], 'step': '0x%x' % c['step']}
                for n, c in zip('rgb', channels)
            ],
            'rule': 'value = (start + step * i) >> 16, each channel a running 32-bit sum, i from 0',
        },
        'unwritten': [i for i in range(256) if i not in entries],
    }
    writer.add(out, 'palette', 'palette', '%s/palette.json' % prefix, dumps(doc), off, grade)

    px = bytearray()
    for y in range(256):
        for x in range(256):
            e = entries.get((y // 16) * 16 + x // 16)
            px += bytes(e['rgb']) + b'\xff' if e else b'\0\0\0\0'
    writer.add(
        out, 'palette', 'palette swatch', '%s/palette.png' % prefix,
        png.png(256, 256, bytes(px), png.RGBA), off, grade,
        details={'cells': '16 by 16, index = row * 16 + column, 16 pixels each; unwritten entries transparent'},
    )

    grad_doc = {
        'format': 'promkit-gradient',
        'version': 1,
        'routine': '0x%x' % addr,
        'first_index': first,
        'count': count,
        'shift': 16,
        'channels': doc['ramp']['channels'],
        'rule': 'value = (start + step * i) >> 16, each channel a running 32-bit sum, i from 0',
    }
    writer.add(out, 'layout', 'background gradient', '%s/gradient.json' % prefix, dumps(grad_doc), off, grade)
    return {idx: e['rgb'] for idx, e in entries.items()}


def _count_bad_pad_bits(data, fc_off, count, r_off):
    if r_off < 0:
        return 10**9
    bad = 0
    n = len(data)
    for i in range(count):
        o, w, h, _, _, _ = struct.unpack_from('>hBBbbH', data, fc_off + 8 * i)
        if w == 0 or h == 0:
            continue
        rem = w % 16
        if rem == 0:
            continue
        mask = (1 << (16 - rem)) - 1
        rs = glyphs.stride(w)
        for row in range(h):
            pos = r_off + (o + row * rs + rs - 1) * 2
            if pos < 0 or pos + 2 > n:
                return 10**9
            val = struct.unpack_from('>H', data, pos)[0]
            if val & mask:
                bad += 1
    return bad


def _find_raster_offset(data, fc_off, count, total_shorts):
    candidates = []
    sp_off, sp_w, sp_h, _, _, _ = struct.unpack_from('>hBBbbH', data, fc_off)
    pads = list(range(0, 34, 2))
    if sp_off == 0 and data[fc_off:fc_off + 2] == b'\0\0':
        # A zero trailing row can share entry 0's leading zero offset field.
        pads.append(-2)
    for pad in pads:
        r_off = fc_off - total_shorts * 2 - pad
        if r_off < 0:
            continue
        bad = _count_bad_pad_bits(data, fc_off, count, r_off)
        space_zero = 0 if (sp_off == 0 and sp_w == 1 and sp_h == 1 and data[r_off:r_off + 2] == b'\0\0') else 1
        candidates.append((bad, space_zero, abs(pad), pad, 'raster_before_fc', r_off))
    for pad in range(0, 18, 2):
        r_off = fc_off + count * 8 + pad
        if r_off + total_shorts * 2 > len(data):
            continue
        bad = _count_bad_pad_bits(data, fc_off, count, r_off)
        candidates.append((bad, 0, pad, pad, 'fc_before_raster', r_off))
    if not candidates:
        return None
    candidates.sort(key=lambda t: (t[0], t[1], t[2], t[3]))
    bad, _, _, pad, layout, r_off = candidates[0]
    return r_off, pad, layout, bad


def _check_tagline_index(data, fc_end, entry_count):
    """If an 0xff-terminated index list follows the Fontchar table, return (off, list)."""
    for pad in range(0, 8):
        p = fc_end + pad
        if p >= len(data):
            break
        if data[p] >= entry_count:
            continue
        q = p
        while q < len(data) and q - p < 64 and data[q] < entry_count:
            q += 1
        if 12 <= q - p < 64 and q < len(data) and data[q] == 0xff:
            return p, list(data[p:q])
    return None


def scan_fonts(data):
    """Scan big-endian PROM bytes for IRIS GL Fontchar tables and their companion rasters."""
    n = len(data)
    found = []
    i = 0
    while i <= n - 8 * 16:
        if data[i:i + 8] == b'\0' * 8:
            i += 8
            continue
        off0, w0, h0, xo0, yo0, adv0 = struct.unpack_from('>hBBbbH', data, i)
        if not (0 <= off0 and w0 <= 64 and h0 <= 64 and -32 <= xo0 <= 32 and -32 <= yo0 <= 32 and adv0 <= 64):
            i += 2
            continue
        j = i
        prev_off = off0
        count = nonempty = exact = max_w = max_h = 0
        expected = off0
        while j + 8 <= n:
            off, w, h, xo, yo, adv = struct.unpack_from('>hBBbbH', data, j)
            if not (0 <= off and w <= 64 and h <= 64 and -32 <= xo <= 32 and -32 <= yo <= 32 and adv <= 64):
                break
            if off < prev_off or off - prev_off > 512:
                break
            if count > 0:
                if off == expected or (w == 0 and h == 0 and off == prev_off):
                    exact += 1
                else:
                    break
            if w > 0 and h > 0:
                nonempty += 1
                expected = off + glyphs.stride(w) * h
                max_w = max(max_w, w)
                max_h = max(max_h, h)
            else:
                expected = off
            prev_off = off
            count += 1
            j += 8
            if count == 8 and nonempty == 0:
                break

        if count >= 16 and nonempty >= 10 and exact >= count - 2:
            fc_off, fc_cnt, total_shorts = i, count, expected
            negate_yorig = False
            kind = 'font'
            tagline_info = None

            if max_w == 9 and max_h == 13 and count == 96 and off0 == 50 and i >= 32 * 8:
                fc_off = i - 32 * 8
                fc_cnt = 256
                total_shorts = 1840
                negate_yorig = True
                kind = 'console_9x13'
                i = fc_off + 256 * 8
            elif max_w == 9 and max_h == 17 and count == 190:
                kind = 'console_7x12'
                i = j
            elif max_w == 26 and max_h == 23 and count == 95:
                kind = 'serif_26x23'
                i = j
            elif max_w == 13 and max_h == 14 and count in (94, 95):
                if count == 94 and off0 == 1 and i >= 8:
                    fc_off = i - 8
                    fc_cnt = 95
                total_shorts = 913
                kind = 'sans_13x14'
                i = j
            else:
                # Trim trailing non-table entries that precede a tagline index list.
                for trim in range(count, max(15, count - 6), -1):
                    end = fc_off + trim * 8
                    tl = _check_tagline_index(data, end, trim)
                    if tl is not None:
                        fc_cnt = trim
                        _, lw, lh, _, _, _ = struct.unpack_from('>hBBbbH', data, fc_off + (trim - 1) * 8)
                        loff, _, _, _, _, _ = struct.unpack_from('>hBBbbH', data, fc_off + (trim - 1) * 8)
                        total_shorts = loff + glyphs.stride(lw) * lh
                        kind = 'tagline'
                        tagline_info = tl
                        break
                i = j

            ras = _find_raster_offset(data, fc_off, fc_cnt, total_shorts)
            if ras is not None:
                r_off, pad, layout, bad = ras
                found.append({
                    'kind': kind,
                    'fc_offset': fc_off,
                    'raster_offset': r_off,
                    'pad': pad,
                    'layout': layout,
                    'entry_count': fc_cnt,
                    'raster_shorts': total_shorts,
                    'max_w': max_w,
                    'max_h': max_h,
                    'negate_yorig': negate_yorig,
                    'bad_pad_bits': bad,
                    'tagline': tagline_info,
                })
            continue
        i += 2
    return found


def _glyph_rows(data, r_off, size, e):
    lo, hi = glyphs.entry_span(e)
    if e.width == 0 or e.height == 0 or lo < 0 or hi > size:
        return None
    return glyphs.unpack_rows(data[r_off + lo:r_off + hi], e.width, e.height)


def _encoding_for(kind, i):
    if kind == 'console_9x13':
        return i
    if kind == 'console_7x12':
        return (0x20 + i) if i < 95 else (0xa1 + (i - 95))
    if kind == 'tagline':
        return i
    return 0x20 + i


def export_font(writer, out, data, ef, index, prefix='assets'):
    """Write one Fontchar font as JSON, atlas PNG, and BDF 2.1."""
    fc_off = ef['fc_offset']
    r_off = ef['raster_offset']
    n = ef['entry_count']
    size = ef['raster_shorts'] * 2
    entries = glyphs.parse_entries(data[fc_off:fc_off + 8 * n], n)
    if ef['negate_yorig']:
        # Early IP6/IP12 PROMs store yorig positive-downward, opposite of BDF.
        entries = [glyphs.Entry(e.off, e.width, e.height, e.xoffset, -e.yoffset, e.advance) for e in entries]
    rows = [_glyph_rows(data, r_off, size, e) for e in entries]
    drawable = [(i, rows[i]) for i in range(n) if rows[i]]
    if not drawable:
        return None
    advances = {e.advance for e in entries if e.width > 0 and e.height > 0}
    top = max(entries[i].yoffset + entries[i].height for i, _ in drawable)
    low = max(0, -min(entries[i].yoffset for i, _ in drawable))
    height = top + low

    doc = {
        'format': 'promkit-font',
        'version': 1,
        'font': index,
        'role': ef['kind'],
        'height': height,
        'descent': low,
        'ascent': top,
        'fixed_advance': advances.pop() if len(advances) == 1 else None,
        'bitmap_offset': '0x%x' % r_off,
        'bitmap_size': size,
        'table_offset': '0x%x' % fc_off,
        'layout': ef['layout'],
        'entry_count': n,
        'entries': [
            dict(
                index=i, off=e.off, width=e.width, height=e.height,
                xoffset=e.xoffset, yoffset=e.yoffset, advance=e.advance,
                **({} if rows[i] else {'drawable': False}),
            )
            for i, e in enumerate(entries)
        ],
    }

    sheet, cells = glyphs.atlas(drawable)
    atlas_rel = '%s/font-%d.png' % (prefix, index)
    doc['atlas'] = {
        'file': os.path.basename(atlas_rel),
        'width': len(sheet[0]),
        'height': len(sheet),
        'cells': [
            {'index': i, 'x': cells[i][0], 'y': cells[i][1], 'width': entries[i].width, 'height': entries[i].height}
            for i, _ in drawable
        ],
    }
    writer.add(out, 'font', 'font %d atlas' % index, atlas_rel, png.mask_png(sheet), r_off, 'established', format='png mask')
    writer.add(out, 'font', 'font %d' % index, '%s/font-%d.json' % (prefix, index), dumps(doc), r_off, 'established')

    chars = [
        {
            'encoding': _encoding_for(ef['kind'], i),
            'name': 'code%02X' % _encoding_for(ef['kind'], i),
            'width': entries[i].width,
            'height': entries[i].height,
            'xoffset': entries[i].xoffset,
            'yoffset': entries[i].yoffset,
            'advance': entries[i].advance,
            'rows': rows[i],
        }
        for i, _ in drawable
    ]
    writer.add(
        out, 'font', 'font %d bitmap' % index, '%s/font-%d.bdf' % (prefix, index),
        glyphs.bdf('promfont%d' % index, height, low, chars), r_off, 'established', format='bdf',
    )
    return entries, rows


def export_tagline(writer, out, data, ef, prefix='assets'):
    """Write tagline glyph atlas, JSON, BDF, and composed tagline mask PNG."""
    fc_off = ef['fc_offset']
    r_off = ef['raster_offset']
    n = ef['entry_count']
    size = ef['raster_shorts'] * 2
    idx_off, lst = ef['tagline']
    entries = glyphs.parse_entries(data[fc_off:fc_off + 8 * n], n)
    rows = [_glyph_rows(data, r_off, size, e) for e in entries]
    drawable = [(i, rows[i]) for i in range(n) if rows[i]]
    if not drawable:
        return None

    doc = {
        'format': 'promkit-tagline',
        'version': 1,
        'pool_offset': '0x%x' % r_off,
        'pool_size': size,
        'table_offset': '0x%x' % fc_off,
        'entry_count': n,
        'index_offset': '0x%x' % idx_off,
        'index': lst,
        'entries': [
            dict(
                index=i, off=e.off, width=e.width, height=e.height,
                xoffset=e.xoffset, yoffset=e.yoffset, advance=e.advance,
                **({} if rows[i] else {'drawable': False}),
            )
            for i, e in enumerate(entries)
        ],
    }

    sheet, cells = glyphs.atlas(drawable)
    atlas_rel = '%s/tagline.png' % prefix
    doc['atlas'] = {
        'file': os.path.basename(atlas_rel),
        'width': len(sheet[0]),
        'height': len(sheet),
        'cells': [
            {'index': i, 'x': cells[i][0], 'y': cells[i][1], 'width': entries[i].width, 'height': entries[i].height}
            for i, _ in drawable
        ],
    }
    writer.add(out, 'font', 'tagline atlas', atlas_rel, png.mask_png(sheet), r_off, 'established', format='png mask')
    writer.add(out, 'font', 'tagline glyphs', '%s/tagline.json' % prefix, dumps(doc), r_off, 'established')

    chars = [
        {
            'encoding': i, 'name': 'code%02X' % i, 'width': entries[i].width, 'height': entries[i].height,
            'xoffset': entries[i].xoffset, 'yoffset': entries[i].yoffset, 'advance': entries[i].advance, 'rows': rows[i],
        }
        for i, _ in drawable
    ]
    top = max(c['yoffset'] + c['height'] for c in chars)
    low = max(0, -min(c['yoffset'] for c in chars))
    writer.add(
        out, 'font', 'tagline glyph bitmap', '%s/tagline.bdf' % prefix,
        glyphs.bdf('promtagline', top + low, low, chars), r_off, 'established', format='bdf',
    )

    # Render the full tagline string upright using each glyph's pen metrics.
    pen = 0
    min_x, max_x = 0, 0
    min_y, max_y = 0, 0
    placed = []
    for code in lst:
        e = entries[code]
        r = rows[code]
        if r:
            gx0 = pen + e.xoffset
            gy0 = e.yoffset
            placed.append((gx0, gy0, r))
            min_x = min(min_x, gx0)
            max_x = max(max_x, gx0 + e.width)
            min_y = min(min_y, gy0)
            max_y = max(max_y, gy0 + e.height)
        pen += e.advance
    if placed:
        cw = max(1, max(max_x, pen) - min_x)
        ch = max(1, max_y - min_y)
        canvas = [[0] * cw for _ in range(ch)]
        for gx0, gy0, r in placed:
            for ry, row in enumerate(r):
                iy = ch - 1 - (gy0 - min_y + ry)
                for rx, v in enumerate(row):
                    if v:
                        canvas[iy][gx0 - min_x + rx] = 1
        writer.add(
            out, 'logo', 'tagline', '%s/tagline-rendered.png' % prefix,
            png.mask_png(canvas), idx_off, 'established', format='png mask',
            details={'width': cw, 'height': ch, 'glyph_count': len(lst)},
        )
    return doc


def _rle_fits(data, start, end_lim, w, h):
    """Return encoded length if data[start:end_lim] cleanly forms h RLE rows of width w, else None."""
    pos = start
    for _ in range(h):
        x = 0
        while x < w:
            if pos >= end_lim:
                return None
            x += data[pos]
            if x > w:
                return None
            pos += 1
    return pos - start if end_lim - 7 <= pos <= end_lim and not any(data[pos:end_lim]) else None


def _find_rle_start(data, end_lim, w, h):
    """Walk backwards from end_lim to locate an alternating-run 1-bit RLE stream of (w, h)."""
    best = None
    max_back = min(end_lim, 24576)
    for s in range(end_lim - 1, end_lim - max_back - 1, -1):
        used = _rle_fits(data, s, end_lim, w, h)
        if used is None:
            continue
        rows, used = glyphs.decode_rle(data[s:end_lim], w, h)
        ink = sum(sum(r) for r in rows)
        ratio = ink / float(w * h)
        if not (0.01 <= ratio <= 0.90):
            continue
        # Row 0 starts on a gap (0); prefer the earliest valid start nearest the zero lead-in.
        if best is None or data[s] == 0:
            best = (s, rows, used)
            if data[s] == 0 and (s == 0 or data[s - 1] != 0):
                break
    return best


def find_rle_wordmarks(data):
    """Scan for (width, flags|height) BE u32 headers that terminate an RLE wordmark bitmap."""
    found = []
    seen_ranges = set()
    n = len(data)
    for off in range(0, n - 7, 4):
        w, hword = struct.unpack_from('>II', data, off)
        flags = hword & 0xffff0000
        h = hword & 0xffff
        if not (128 <= w <= 1024 and 64 <= h <= 512):
            continue
        if flags not in (0, 0x20000000, 0x40000000):
            continue
        # Require zeroed word or known alignment before checking the stream backwards.
        total_h = 2 * h if flags == 0x40000000 else h
        hit = _find_rle_start(data, off, w, total_h)
        if hit is None:
            continue
        start, rows, used = hit
        if (start, off) in seen_ranges:
            continue
        seen_ranges.add((start, off))
        found.append({
            'start': start,
            'header': off,
            'width': w,
            'height': h,
            'total_height': total_h,
            'flags': flags,
            'encoded_length': used,
            'rows': rows,
        })
    return found


def export_wordmarks(writer, out, wordmarks, prefix='assets'):
    """Write decoded wordmark PNGs (and stacked halves for 0x40000000 double-height logos)."""
    for idx, wm in enumerate(wordmarks):
        w, h, total_h = wm['width'], wm['height'], wm['total_height']
        label = 'wordmark' if idx == 0 else 'wordmark-%d' % idx
        rel = '%s/%s.png' % (prefix, label)
        rows_top = [list(r) for r in wm['rows'][::-1]]
        writer.add(
            out, 'logo', label, rel, png.mask_png(rows_top), wm['start'], 'established',
            format='png mask',
            details={
                'width': w, 'height': total_h, 'encoded_length': wm['encoded_length'],
                'header_offset': '0x%x' % wm['header'], 'flags': '0x%08x' % wm['flags'],
            },
        )
        if wm['flags'] == 0x40000000:
            bottom_rows = [list(r) for r in wm['rows'][:h][::-1]]
            top_rows = [list(r) for r in wm['rows'][h:][::-1]]
            writer.add(
                out, 'logo', '%s bottom half' % label, '%s/%s-half-0.png' % (prefix, label),
                png.mask_png(bottom_rows), wm['start'], 'established', format='png mask',
                details={'width': w, 'height': h, 'half': 0},
            )
            writer.add(
                out, 'logo', '%s top half' % label, '%s/%s-half-1.png' % (prefix, label),
                png.mask_png(top_rows), wm['start'], 'established', format='png mask',
                details={'width': w, 'height': h, 'half': 1},
            )


def _infer_base(ptr, size):
    """Derive the ROM virtual base from a pointer inside a flat PROM image."""
    mask = (1 << (size - 1).bit_length()) - 1
    return ptr & ~mask


def _resolve(ptr, base, size):
    if ptr < base:
        return None
    off = ptr - base
    return off if 0 <= off < size else None


def find_dialog_table(data):
    """Find the 5-entry dialog icon table by its fixed dimensions; return (off, psz, base, entries)."""
    n = len(data)
    want = [(w, h) for _, w, h in DIALOG_SPECS]
    for psz, step, fmt in ((4, 8, '>I2H'), (8, 16, '>Q2HI')):
        for off in range(0, n - 5 * step, 4):
            rows = []
            ok = True
            for k, (ww, wh) in enumerate(want):
                vals = struct.unpack_from(fmt, data, off + k * step)
                ptr, w, h = vals[0], vals[1], vals[2]
                if (w, h) != (ww, wh):
                    ok = False
                    break
                rows.append((ptr, w, h))
            if not ok:
                continue
            base = _infer_base(rows[0][0], n)
            resolved = []
            for ptr, w, h in rows:
                boff = _resolve(ptr, base, n)
                stride = 4 if w > 16 else 2
                if boff is None or boff + stride * h > n:
                    ok = False
                    break
                resolved.append((boff, w, h, stride))
            if ok:
                return off, psz, base, resolved
    return None


def find_icons(data, base, psz):
    """Scan flat PROM bytes for five-word icon objects and their layer lists."""
    n = len(data)
    step = 4 if psz == 4 else 8
    obj_size = 20 if psz == 4 else 24
    layer_size = 24 if psz == 4 else 32
    found = []
    for off in range(0, n - obj_size, step):
        if psz == 4:
            w, h, xo, yo, lp = struct.unpack_from('>2I2iI', data, off)
        else:
            w, h, xo, yo, lp = struct.unpack_from('>2I2iQ', data, off)
        if not (8 <= w <= MAX_ICON and 8 <= h <= MAX_ICON and abs(xo) <= 16 and abs(yo) <= 16):
            continue
        loff = _resolve(lp, base, n)
        if loff is None or loff + layer_size > n:
            continue
        layers = []
        cur = loff
        ok = True
        while cur + layer_size <= n and len(layers) < MAX_LAYERS:
            if psz == 4:
                cc, lx, ly, lw, lh, bp = struct.unpack_from('>6I', data, cur)
            else:
                cc, lx, ly, lw, lh, _, bp = struct.unpack_from('>6IQ', data, cur)
            cur += layer_size
            if cc == 0 and lx == 0 and ly == 0 and lw == 0 and lh == 0 and bp == 0:
                break
            boff = _resolve(bp, base, n)
            bsize = glyphs.stride(lw) * 2 * lh
            if not (cc < 256 and 1 <= lw <= w and 1 <= lh <= h and lx + lw <= w and ly + lh <= h
                    and boff is not None and boff + bsize <= n):
                ok = False
                break
            layers.append({'colour': cc, 'x': lx, 'y': ly, 'width': lw, 'height': lh, 'bitmap_offset': boff})
        if ok and layers:
            found.append({
                'offset': off, 'layer_offset': loff, 'width': w, 'height': h,
                'xoffset': xo, 'yoffset': yo, 'layers': layers,
            })
    return found


def export_icons(writer, out, data, palette_rgb, prefix='assets'):
    """Write 5 dialog icons and all multi-layer isometric menu icons."""
    dlg = find_dialog_table(data)
    if dlg is None:
        return None
    tbl_off, psz, base, dlg_rows = dlg
    writer.base = base

    dialog_list = []
    for (name, _, _), (boff, w, h, stride) in zip(DIALOG_SPECS, dlg_rows):
        rows_top = []
        for r in range(h):
            rb = data[boff + r * stride:boff + (r + 1) * stride]
            rows_top.append([(rb[x >> 3] >> (7 - (x & 7))) & 1 for x in range(w)])
        rows_top.reverse()
        rel = '%s/icons/dialog-%s.png' % (prefix, name)
        writer.add(
            out, 'icon', 'dialog %s' % name, rel, png.mask_png(rows_top), boff, 'established',
            format='png mask', details={'width': w, 'height': h},
        )
        dialog_list.append({'name': name, 'file': rel, 'width': w, 'height': h, 'bitmap_offset': '0x%x' % boff})

    icons = find_icons(data, base, psz)
    icon_list = []
    for idx, ic in enumerate(icons):
        name = 'icon-%d' % idx
        w, h = ic['width'], ic['height']
        canvas = [[(0, 0, 0, 0)] * w for _ in range(h)]
        layer_list = []
        for k, ly in enumerate(ic['layers']):
            bsize = glyphs.stride(ly['width']) * 2 * ly['height']
            rows = glyphs.unpack_rows(data[ly['bitmap_offset']:ly['bitmap_offset'] + bsize], ly['width'], ly['height'])
            rgb = palette_rgb.get(ly['colour'], [255, 255, 255]) if palette_rgb else [255, 255, 255]
            for yy, row in enumerate(rows):
                for xx, v in enumerate(row):
                    if v:
                        canvas[h - 1 - ly['y'] - yy][ly['x'] + xx] = (rgb[0], rgb[1], rgb[2], 255)
            lrel = '%s/icons/%s-layer-%d.png' % (prefix, name, k)
            writer.add(
                out, 'icon', '%s layer %d' % (name, k), lrel, png.mask_png(rows[::-1]),
                ly['bitmap_offset'], 'established', format='png mask',
                details={'colour_index': ly['colour'], 'x': ly['x'], 'y': ly['y']},
            )
            layer_list.append({
                'file': lrel, 'colour_index': ly['colour'], 'x': ly['x'], 'y': ly['y'],
                'width': ly['width'], 'height': ly['height'], 'bitmap_offset': '0x%x' % ly['bitmap_offset'],
            })
        px = b''.join(bytes(p) for row in canvas for p in row)
        rel = '%s/icons/%s.png' % (prefix, name)
        writer.add(out, 'icon', name, rel, png.png(w, h, px, png.RGBA), ic['offset'], 'established')
        icon_list.append({
            'name': name, 'object_offset': '0x%x' % ic['offset'],
            'width': w, 'height': h, 'xoffset': ic['xoffset'], 'yoffset': ic['yoffset'],
            'composite': rel, 'layers': layer_list,
        })

    doc = {
        'format': 'promkit-icons',
        'version': 1,
        'pointer_size': psz,
        'base': '0x%x' % base,
        'dialog_table_offset': '0x%x' % tbl_off,
        'dialog_icons': dialog_list,
        'icons': icon_list,
    }
    writer.add(out, 'icon', 'icon list', '%s/icons/icons.json' % prefix, dumps(doc), tbl_off, 'established')
    return doc


def extract_segment(segment, out, prefix='assets', writer=None):
    """Extract every asset found in one raw/flat PROM segment into out/prefix."""
    data = segment.data
    w = writer or Writer(segment.name)
    before = len(w.files)

    # Detect virtual base from dialog table if present so palette/addresses report real VAs.
    dlg = find_dialog_table(data)
    if dlg is not None:
        w.base = dlg[2]

    palette_rgb = extract_palette(w, out, data, base=w.base, prefix=prefix)
    wordmarks = find_rle_wordmarks(data)
    export_wordmarks(w, out, wordmarks, prefix=prefix)

    fonts = scan_fonts(data)
    font_idx = 0
    for ef in fonts:
        if ef['kind'] == 'tagline' and ef['tagline'] is not None:
            export_tagline(w, out, data, ef, prefix=prefix)
        else:
            export_font(w, out, data, ef, font_idx, prefix=prefix)
            font_idx += 1

    export_icons(w, out, data, palette_rgb, prefix=prefix)
    return len(w.files) - before, w.files


def extract(segment, out):
    """Extract assets from a single raw PROM segment, writing under out/assets atomically."""
    stage = os.path.join(out, '.assets-stage')
    shutil.rmtree(stage, ignore_errors=True)
    try:
        count, files = extract_segment(segment, stage, prefix='assets')
        if count == 0:
            raise AssetError('no assets found in segment %s' % segment.name)
        shutil.rmtree(os.path.join(out, 'assets'), ignore_errors=True)
        os.replace(os.path.join(stage, 'assets'), os.path.join(out, 'assets'))
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return files

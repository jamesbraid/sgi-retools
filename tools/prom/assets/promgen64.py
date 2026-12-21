"""Asset reader for 64-bit promgen images (IP27, IO6, IP35) carrying an inner big-endian ELF64 payload.

Formats follow chips software/firmware/ip27/prom-assets.md and
software/firmware/ip35/prom-assets.md.
"""
import gzip
import hashlib
import json
import os
import shutil
import struct
import zlib

from . import AssetError, glyphs, png

EM_MIPS = 8
ET_EXEC = 2
PT_LOAD = 1

# Logo geometries identified by their header or trailer dimension words (width, flags | height).
KNOWN_LOGOS = (
    ('infinite-reality', 872, 174, 0x20000000),
    ('fuel', 964, 237, 0x20000000),
    ('tezro', 891, 283, 0x20000000),
    ('onyx-infinite-performance', 1162, 142, 0),
    ('ultimate-vision', 772, 139, 0x20000000),
)

DIALOG_SIZES = ((6, 20), (12, 23), (11, 20), (4, 20))
BORDER_FRAMES = 17
BORDER_STRIDE = 0x18
BORDER_ROWS = 12


def _dumps(doc):
    return json.dumps(doc, indent=1, sort_keys=False) + '\n'


def _is_elf64_mips(data, off):
    if off + 64 > len(data) or data[off:off + 7] != b'\x7fELF\x02\x02\x01':
        return False
    e_type, e_machine = struct.unpack_from('>HH', data, off + 16)
    e_phentsize, e_phnum = struct.unpack_from('>HH', data, off + 54)
    return e_type == ET_EXEC and e_machine == EM_MIPS and e_phentsize == 56 and 1 <= e_phnum <= 16


def find_inner_elf64(data):
    """Return (elf_bytes, offset_in_segment, compression) for the inner MIPS64 ELF."""
    if _is_elf64_mips(data, 0):
        return data, 0, 'none'
    idx = 0
    while (idx := data.find(b'\x1f\x8b\x08', idx)) >= 0:
        try:
            dec = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(data[idx:])
        except zlib.error:
            try:
                dec = gzip.decompress(data[idx:])
            except (OSError, zlib.error):
                idx += 1
                continue
        if _is_elf64_mips(dec, 0):
            return dec, idx, 'gzip'
        idx += 1
    idx = 0
    while (idx := data.find(b'\x7fELF\x02\x02\x01', idx)) >= 0:
        if _is_elf64_mips(data, idx):
            return data[idx:], idx, 'none'
        idx += 1
    raise AssetError('no inner big-endian MIPS64 ELF found in segment')


def elf64_load(elf):
    """Return (p_offset, p_vaddr, p_filesz) for the first PT_LOAD segment."""
    e_phoff, = struct.unpack_from('>Q', elf, 32)
    e_phentsize, e_phnum = struct.unpack_from('>HH', elf, 54)
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + 56 > len(elf):
            break
        p_type, _, p_off, p_vaddr, _, p_filesz = struct.unpack_from('>IIQQQQ', elf, off)
        if p_type == PT_LOAD:
            return p_off, p_vaddr, p_filesz
    raise AssetError('inner ELF64 has no PT_LOAD segment')


class _Writer:
    def __init__(self, segment, inner_off, inner_comp, p_vaddr):
        self.segment = segment
        self.inner_off = inner_off
        self.inner_comp = inner_comp
        self.vaddr = p_vaddr
        self.files = []

    def add(self, out, kind, name, rel, data, elf_off, grade, **extra):
        path = os.path.join(out, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if isinstance(data, str):
            data = data.encode()
        with open(path, 'wb') as f:
            f.write(data)
        addr = {'segment': self.segment.name, 'address': '0x%x' % (self.vaddr + elf_off)}
        if self.inner_comp == 'none':
            addr['offset'] = '0x%x' % (self.inner_off + elf_off)
        entry = {
            'kind': kind, 'name': name, 'address': addr, 'file': rel,
            'grade': grade, 'sha256': hashlib.sha256(data).hexdigest(),
        }
        entry.update(extra)
        self.files.append(entry)


def _decode_from_trailer(elf, trl, width, height):
    """Walk backwards from a (width, height) trailer to find the start of the RLE stream."""
    for s in range(trl - 1, max(-1, trl - 32768), -1):
        try:
            rows, used = glyphs.decode_rle(elf[s:trl], width, height)
        except ValueError:
            continue
        if trl - s - 7 <= used <= trl - s:
            return s, rows, used
    return None


def _find_logo(elf, width, height, flags):
    """Find a logo anchored by a 16-byte header (max, w, fl|h, len) or trailing (w, fl|h)."""
    hdr = struct.pack('>III', 0x1000, width, flags | height)
    pos = elf.find(hdr)
    if pos >= 0 and pos + 16 <= len(elf):
        length, = struct.unpack_from('>I', elf, pos + 12)
        start = pos + 16
        if start + length <= len(elf):
            try:
                rows, used = glyphs.decode_rle(elf[start:start + length], width, height)
                return start, rows, used
            except ValueError:
                pass
    trl_pat = struct.pack('>II', width, flags | height)
    pos = 0
    while (pos := elf.find(trl_pat, pos)) >= 0:
        if pos % 4 == 0:
            hit = _decode_from_trailer(elf, pos, width, height)
            if hit is not None:
                return hit
        pos += 4
    return None


def _logos(elf, writer, out):
    found = 0
    for name, w, h, fl in KNOWN_LOGOS:
        hit = _find_logo(elf, w, h, fl)
        if hit is None:
            continue
        start, rows, used = hit
        writer.add(
            out, 'logo', name, 'assets/logos/%s.png' % name,
            png.mask_png([list(r) for r in rows[::-1]]), start, 'established',
            format='png mask', details={'width': w, 'height': h, 'encoded_length': used},
        )
        found += 1
    return found


def find_fontchar_tables(elf):
    """Locate Fontchar descriptor tables (>hBBbbH) whose offsets tile a preceding 1-bit pool."""
    hits = []
    n = len(elf)
    pos = 0
    while pos + 8 * 19 <= n:
        off0, w0, h0, xo0, yo0, adv0 = struct.unpack_from('>hBBbbH', elf, pos)
        if off0 != 0 or w0 > 32 or h0 > 40 or adv0 > 40 or abs(xo0) > 16 or abs(yo0) > 20:
            pos += 2
            continue
        entries = []
        used = 0
        p = pos
        while p + 8 <= n and len(entries) < 256:
            off, w, h, xo, yo, adv = struct.unpack_from('>hBBbbH', elf, p)
            if (off, w, h, xo, yo, adv) == (0, 0, 0, 0, 0, 0):
                break
            if off < 0 or w > 40 or h > 48 or abs(xo) > 16 or abs(yo) > 24 or adv > 48:
                break
            if w == 0 or h == 0:
                if off != used and off != 0:
                    break
            else:
                if off != used:
                    break
                used = off + h * glyphs.stride(w)
            entries.append(glyphs.Entry(off, w, h, xo, yo, adv))
            p += 8
        if len(entries) >= 19 and used >= 100 and sum(1 for e in entries if e.width and e.height) >= 15:
            pool_bytes = used * 2
            down = (pos - pool_bytes) & ~7
            up = (pos - pool_bytes + 7) & ~7
            # Font bitmap pools sit on an 8-byte boundary ending at the table; pick the one holding glyph 0.
            pool_off = up if (down != up and down >= 0 and elf[down:down + 2] != b'\x00\x00' and elf[up:up + 2] == b'\x00\x00') else down
            if pool_off >= 0:
                hits.append((pos, pool_off, pool_bytes, entries))
                pos = p
                continue
        pos += 2
    return hits


def _read_wordmark_index(elf, after, count):
    """Read a 0xff-terminated byte index list immediately after a small Fontchar table."""
    lst = []
    p = after
    while p < len(elf) and len(lst) < 128:
        b = elf[p]
        if b == 0xff:
            return lst if len(lst) >= 4 else None
        if b >= count:
            return None
        lst.append(b)
        p += 1
    return None


def _render_wordmark(entries, row_list, index):
    pen_x = 0
    placed = []
    for idx in index:
        e = entries[idx]
        rows = row_list[idx]
        if rows:
            placed.append((pen_x + e.xoffset, e.yoffset, e.width, e.height, rows))
        pen_x += e.advance
    if not placed:
        return None
    min_x = min(0, min(x for x, _, _, _, _ in placed))
    min_y = min(0, min(y for _, y, _, _, _ in placed))
    max_x = max(pen_x, max(x + w for x, _, w, _, _ in placed))
    max_y = max(y + h for _, y, _, h, _ in placed)
    width, height = max_x - min_x, max_y - min_y
    canvas = [[0] * width for _ in range(height)]
    for x0, y0, _, h, rows in placed:
        for ry, row in enumerate(rows):
            cy = height - 1 - (y0 - min_y + ry)
            for rx, val in enumerate(row):
                if val:
                    canvas[cy][x0 - min_x + rx] = 1
    return canvas


def _fonts(elf, writer, out):
    tables = find_fontchar_tables(elf)
    for tbl_off, pool_off, pool_bytes, entries in tables:
        n = len(entries)
        row_list = []
        for e in entries:
            lo, hi = glyphs.entry_span(e)
            if e.width == 0 or e.height == 0 or lo < 0 or hi > pool_bytes:
                row_list.append(None)
            else:
                row_list.append(glyphs.unpack_rows(elf[pool_off + lo:pool_off + hi], e.width, e.height))
        index = _read_wordmark_index(elf, tbl_off + 8 * n, n) if n < 40 else None
        if index is not None:
            name = 'eof-wordmark'
            bdf_chars = [
                {'encoding': i, 'name': 'g%02d' % i, 'width': e.width, 'height': e.height,
                 'xoffset': e.xoffset, 'yoffset': e.yoffset, 'advance': e.advance, 'rows': row_list[i]}
                for i, e in enumerate(entries) if row_list[i]
            ]
            wm = _render_wordmark(entries, row_list, index)
            if wm is not None:
                writer.add(
                    out, 'logo', 'eof-wordmark', 'assets/logos/eof-wordmark.png',
                    png.mask_png(wm), pool_off, 'established',
                    format='png mask', details={'entry_count': n, 'index_length': len(index), 'index': index},
                )
        else:
            if n >= 180:
                name = 'font-console'
            elif max(e.height for e in entries) >= 18:
                name = 'font-large'
            else:
                name = 'font-small'
            bdf_chars = []
            for i, e in enumerate(entries):
                if not row_list[i]:
                    continue
                code = 0x20 + i if i < 0x5f else 0x41 + i
                bdf_chars.append({
                    'encoding': code, 'name': 'code%02X' % code, 'width': e.width, 'height': e.height,
                    'xoffset': e.xoffset, 'yoffset': e.yoffset, 'advance': e.advance, 'rows': row_list[i],
                })
        top = max(c['yoffset'] + c['height'] for c in bdf_chars)
        low = max(0, -min(c['yoffset'] for c in bdf_chars))
        height, descent = top + low, low
        writer.add(
            out, 'font', name, 'assets/fonts/%s.bdf' % name,
            glyphs.bdf(name, height, descent, bdf_chars), tbl_off, 'established', format='bdf',
        )
        items = [(i, row_list[i]) for i in range(n) if row_list[i]]
        sheet, cells = glyphs.atlas(items)
        writer.add(
            out, 'font', name + ' atlas', 'assets/fonts/%s.png' % name,
            png.mask_png(sheet), pool_off, 'established', format='png mask',
        )
        doc = {
            'format': 'promkit-font', 'version': 1, 'name': name,
            'height': height, 'descent': descent, 'entry_count': n,
            'pool_bytes': pool_bytes,
            'atlas': {
                'file': '%s.png' % name, 'width': len(sheet[0]), 'height': len(sheet),
                'cells': [{'index': i, 'x': cells[i][0], 'y': cells[i][1],
                           'width': entries[i].width, 'height': entries[i].height} for i, _ in items],
            },
            'entries': [
                {'index': i, 'off': e.off, 'width': e.width, 'height': e.height,
                 'xoffset': e.xoffset, 'yoffset': e.yoffset, 'advance': e.advance}
                for i, e in enumerate(entries)
            ],
        }
        if index is not None:
            doc['index'] = index
        writer.add(out, 'font', name + ' metadata', 'assets/fonts/%s.json' % name, _dumps(doc), tbl_off, 'established')
    return len(tables)


def _find_dialog_icons(elf, p_vaddr):
    """Find the 5-entry {uint16 w, uint16 h, uint32 pad, uint64 ptr} dialog icon table."""
    n = len(elf)
    for i in range(0, n - len(DIALOG_SIZES) * 16 + 1, 8):
        ok = True
        recs = []
        for k, (ew, eh) in enumerate(DIALOG_SIZES):
            w, h, pad, ptr = struct.unpack_from('>HHIQ', elf, i + k * 16)
            off = ptr - p_vaddr
            rb = glyphs.stride(w) * 2
            if (w, h) != (ew, eh) or pad != 0 or not (0 <= off and off + rb * h <= n):
                ok = False
                break
            recs.append((w, h, off))
        if ok:
            return i, recs
    return None


def _find_border_frames(elf, p_vaddr):
    """Find the 17-entry 64-bit pointer table for diagonal border animation frames."""
    n = len(elf)
    end = p_vaddr + n
    for i in range(0, n - BORDER_FRAMES * 8 + 1, 8):
        ptrs = struct.unpack_from('>%dQ' % BORDER_FRAMES, elf, i)
        if not all(p_vaddr <= p < end - BORDER_ROWS * 2 for p in ptrs):
            continue
        diffs = [b - a for a, b in zip(ptrs, ptrs[1:])]
        if ptrs[1] == ptrs[6] and diffs.count(BORDER_STRIDE) >= 10:
            return i, [p - p_vaddr for p in ptrs]
    return None


def _icons(elf, p_vaddr, writer, out):
    count = 0
    dlg = _find_dialog_icons(elf, p_vaddr)
    if dlg is not None:
        tbl_off, recs = dlg
        for k, (w, h, off) in enumerate(recs):
            rb = glyphs.stride(w) * 2
            rows = glyphs.unpack_rows(elf[off:off + rb * h], w, h)
            writer.add(
                out, 'icon', 'dialog-%d' % k, 'assets/icons/dialog-%d.png' % k,
                png.mask_png(rows[::-1]), off, 'established',
                format='png mask', details={'width': w, 'height': h, 'table_offset': '0x%x' % tbl_off},
            )
            count += 1
    brd = _find_border_frames(elf, p_vaddr)
    if brd is not None:
        tbl_off, offs = brd
        sheet_w = BORDER_FRAMES * 18
        sheet = [[0] * sheet_w for _ in range(BORDER_ROWS)]
        for k, off in enumerate(offs):
            rows = glyphs.unpack_rows(elf[off:off + BORDER_ROWS * 2], 16, BORDER_ROWS)
            for ry, row in enumerate(rows[::-1]):
                sheet[ry][k * 18:k * 18 + 16] = row
        writer.add(
            out, 'icon', 'border-frames', 'assets/icons/border-frames.png',
            png.mask_png(sheet), tbl_off, 'established',
            format='png mask', details={'frames': BORDER_FRAMES, 'frame_size': [16, BORDER_ROWS]},
        )
        count += 1
    return count


def extract(segment, out):
    """Extract logos, Fontchar fonts, EOF wordmark, and UI icons from a promgen64 segment."""
    elf, inner_off, inner_comp = find_inner_elf64(segment.data)
    _, p_vaddr, _ = elf64_load(elf)
    writer = _Writer(segment, inner_off, inner_comp, p_vaddr)
    stage = os.path.join(out, '.assets-stage')
    shutil.rmtree(stage, ignore_errors=True)
    try:
        logos = _logos(elf, writer, stage)
        fonts = _fonts(elf, writer, stage)
        icons = _icons(elf, p_vaddr, writer, stage)
        if logos == 0 and fonts == 0 and icons == 0:
            raise AssetError('no logos, fonts, or icons found in %s' % segment.name)
        shutil.rmtree(os.path.join(out, 'assets'), ignore_errors=True)
        os.replace(os.path.join(stage, 'assets'), os.path.join(out, 'assets'))
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return writer.files

"""Composite boot screen renderer using only extracted PROM assets and png.py."""
import hashlib
import json
import os
import struct

from . import AssetError, extract, png

DEFAULT_GRADIENT_FIRST = 0x60
DEFAULT_GRADIENT_COUNT = 160
DEFAULT_GRADIENT_START = (0x5f0000, 0x5f0000, 0x8f0000)
DEFAULT_GRADIENT_STEP = (0x008199, 0x00b800, 0x00b333)

DEFAULT_PALETTE = {
    0x00: (0, 0, 0),
    0x07: (255, 255, 255),
    0x09: (0x40, 0x40, 0x55),
    0x23: (0x30, 0x30, 0x30),
    0x24: (0x55, 0x55, 0x55),
    0x25: (0x77, 0x77, 0x77),
    0x26: (0x99, 0x99, 0x99),
    0x27: (0xcc, 0xcc, 0xcc),
    0x30: (255, 255, 0),
    0x31: (75, 0, 131),
    0x32: (95, 95, 146),
}

MENU_ITEMS = (
    'Start System',
    'Install System Software',
    'Run Diagnostics',
    'Recover System',
    'Enter Command Monitor',
    'Select Keyboard Layout',
)
WELCOME_TEXT = 'W   E   L   C   O   M   E     T   O'
MENU_TITLE = 'System Maintenance Menu'
MENU_HINT = 'Use the mouse or arrow keys to choose an item, then press Enter.'


def _default_palette():
    pal = dict(DEFAULT_PALETTE)
    sr, sg, sb = DEFAULT_GRADIENT_START
    dr, dg, db = DEFAULT_GRADIENT_STEP
    for i in range(DEFAULT_GRADIENT_COUNT):
        pal[DEFAULT_GRADIENT_FIRST + i] = (
            ((sr + dr * i) >> 16) & 0xff,
            ((sg + dg * i) >> 16) & 0xff,
            ((sb + db * i) >> 16) & 0xff,
        )
    return pal


def _load_json(path):
    with open(path, encoding='utf-8') as f:
        return json.load(f)


def _load_palette(path):
    pal = _default_palette()
    if os.path.isfile(path):
        doc = _load_json(path)
        for entry in doc.get('entries', ()):
            rgb = entry.get('rgb')
            if isinstance(rgb, list) and len(rgb) == 3:
                pal[entry['index']] = (int(rgb[0]), int(rgb[1]), int(rgb[2]))
    return pal


def _load_mask_png(path):
    """Return (width, height, rows_top) of a GRAY_ALPHA PNG mask as 0/1 rows."""
    with open(path, 'rb') as f:
        w, h, color_type, px = png.decode(f.read())
    if color_type == png.GRAY_ALPHA:
        rows = [[1 if px[(y * w + x) * 2 + 1] >= 128 else 0 for x in range(w)] for y in range(h)]
    elif color_type == png.RGBA:
        rows = [[1 if px[(y * w + x) * 4 + 3] >= 128 else 0 for x in range(w)] for y in range(h)]
    else:
        raise AssetError('unsupported PNG color type %d in %s' % (color_type, path))
    return w, h, rows


def _load_rgba_png(path):
    with open(path, 'rb') as f:
        w, h, color_type, px = png.decode(f.read())
    if color_type == png.RGBA:
        return w, h, px
    if color_type == png.GRAY_ALPHA:
        out = bytearray(w * h * 4)
        for i in range(w * h):
            v, a = px[i * 2], px[i * 2 + 1]
            out[i * 4:i * 4 + 4] = bytes((v, v, v, a))
        return w, h, bytes(out)
    raise AssetError('unsupported PNG color type %d in %s' % (color_type, path))


class _BitmapFont:
    """In-memory glyph lookup built from an extracted promkit-font JSON and PNG atlas."""

    def __init__(self, doc, atlas_w, atlas_h, atlas_rows):
        self.role = doc.get('role') or doc.get('name', '')
        self.height = int(doc.get('height', 16))
        self.descent = int(doc.get('descent', 0))
        self.lookup = doc.get('lookup')
        self.entries = {e['index']: e for e in doc.get('entries', ())}
        self.bitmaps = {}
        for cell in doc.get('atlas', {}).get('cells', ()):
            idx = cell['index']
            cx, cy, cw, ch = cell['x'], cell['y'], cell['width'], cell['height']
            self.bitmaps[idx] = [atlas_rows[cy + r][cx:cx + cw] for r in range(ch)]

    @classmethod
    def load(cls, json_path):
        doc = _load_json(json_path)
        atlas_rel = doc.get('atlas', {}).get('file')
        if not atlas_rel:
            return None
        atlas_path = os.path.join(os.path.dirname(json_path), atlas_rel)
        if not os.path.isfile(atlas_path):
            return None
        aw, ah, rows = _load_mask_png(atlas_path)
        return cls(doc, aw, ah, rows)

    def _index_for(self, code):
        if self.lookup:
            if code < self.lookup.get('small_code_limit', 0):
                return None
            if code < self.lookup.get('high_bit', 0x80):
                idx = code - self.lookup.get('subtract_low', 0x20)
            else:
                idx = code - self.lookup.get('subtract_high', 0x42)
            return idx if idx in self.entries else None
        if 0x20 <= code <= 0x7e:
            idx = code - 0x20
            return idx if idx in self.entries else None
        if code >= 0xa1 and (95 + code - 0xa1) in self.entries:
            return 95 + code - 0xa1
        return None

    def measure(self, text):
        pen = 0
        for ch in text:
            idx = self._index_for(ord(ch))
            if idx is not None:
                pen += self.entries[idx]['advance']
        return pen


class Canvas:
    """RGBA framebuffer with top-down and GL bottom-left drawing helpers."""

    def __init__(self, width, height, fill=(0, 0, 0)):
        self.width = width
        self.height = height
        self.buf = bytearray(bytes((fill[0], fill[1], fill[2], 255)) * (width * height))

    def fill_gradient(self, pal, first=DEFAULT_GRADIENT_FIRST, count=DEFAULT_GRADIENT_COUNT):
        w = self.width
        h = self.height
        step = (count << 16) // max(1, h - 1)
        row_cache = {}
        for gy in range(h):
            idx = min(first + count - 1, ((first << 16) + gy * step) >> 16)
            rgb = pal.get(idx, (95, 95, 143))
            rb = row_cache.get(rgb)
            if rb is None:
                rb = bytes((rgb[0], rgb[1], rgb[2], 255)) * w
                row_cache[rgb] = rb
            y_top = h - 1 - gy
            off = y_top * w * 4
            self.buf[off:off + w * 4] = rb

    def fill_rect(self, x0, y0, x1, y1, rgb):
        w, h = self.width, self.height
        x0, x1 = max(0, x0), min(w, x1)
        y0, y1 = max(0, y0), min(h, y1)
        if x1 <= x0 or y1 <= y0:
            return
        span = bytes((rgb[0], rgb[1], rgb[2], 255)) * (x1 - x0)
        n = len(span)
        for y in range(y0, y1):
            off = (y * w + x0) * 4
            self.buf[off:off + n] = span

    def bevel_box(self, x0, y0, x1, y1, fill, hi, lo, border=2, sunken=False):
        top_c, bot_c = (lo, hi) if sunken else (hi, lo)
        self.fill_rect(x0, y0, x1, y1, fill)
        self.fill_rect(x0, y0, x1, y0 + border, top_c)
        self.fill_rect(x0, y0, x0 + border, y1, top_c)
        self.fill_rect(x0, y1 - border, x1, y1, bot_c)
        self.fill_rect(x1 - border, y0, x1, y1, bot_c)

    def blit_mask(self, rows, x, y, rgb):
        w, h = self.width, self.height
        pix = bytes((rgb[0], rgb[1], rgb[2], 255))
        buf = self.buf
        for ry, row in enumerate(rows):
            yy = y + ry
            if yy < 0 or yy >= h:
                continue
            row_off = yy * w
            for rx, val in enumerate(row):
                if val:
                    xx = x + rx
                    if 0 <= xx < w:
                        o = (row_off + xx) * 4
                        buf[o:o + 4] = pix

    def blit_mask_gl(self, rows, gx, gy, rgb):
        self.blit_mask(rows, gx, self.height - gy - len(rows), rgb)

    def blit_rgba(self, sw, sh, src, x, y):
        w, h = self.width, self.height
        buf = self.buf
        for ry in range(sh):
            yy = y + ry
            if yy < 0 or yy >= h:
                continue
            dst_row = yy * w * 4
            src_row = ry * sw * 4
            for rx in range(sw):
                xx = x + rx
                if xx < 0 or xx >= w:
                    continue
                so = src_row + rx * 4
                a = src[so + 3]
                if a == 0:
                    continue
                do = dst_row + xx * 4
                if a == 255:
                    buf[do:do + 4] = src[so:so + 4]
                else:
                    inv = 255 - a
                    buf[do] = (src[so] * a + buf[do] * inv) // 255
                    buf[do + 1] = (src[so + 1] * a + buf[do + 1] * inv) // 255
                    buf[do + 2] = (src[so + 2] * a + buf[do + 2] * inv) // 255
                    buf[do + 3] = 255

    def blit_rgba_gl(self, sw, sh, src, gx, gy):
        self.blit_rgba(sw, sh, src, gx, self.height - gy - sh)

    def draw_text_gl(self, font, text, gx, gy, rgb):
        pen = 0
        for ch in text:
            idx = font._index_for(ord(ch))
            if idx is None:
                continue
            e = font.entries[idx]
            bmp = font.bitmaps.get(idx)
            if bmp:
                self.blit_mask_gl(bmp, gx + pen + e['xoffset'], gy + e['yoffset'], rgb)
            pen += e['advance']

    def to_png(self):
        return png.png(self.width, self.height, bytes(self.buf), png.RGBA)


def _compose_tagline_mask(tagline_json_path):
    """Compose a 1-bit top-down mask from tagline.json + tagline.png."""
    doc = _load_json(tagline_json_path)
    atlas_rel = doc.get('atlas', {}).get('file')
    lst = doc.get('index', ())
    if not atlas_rel or not lst:
        return None
    atlas_path = os.path.join(os.path.dirname(tagline_json_path), atlas_rel)
    if not os.path.isfile(atlas_path):
        return None
    _, _, atlas_rows = _load_mask_png(atlas_path)
    entries = {e['index']: e for e in doc.get('entries', ())}
    bitmaps = {}
    for cell in doc.get('atlas', {}).get('cells', ()):
        cx, cy, cw, ch = cell['x'], cell['y'], cell['width'], cell['height']
        bitmaps[cell['index']] = [atlas_rows[cy + r][cx:cx + cw] for r in range(ch)]
    pen = 0
    min_x = max_x = min_y = max_y = 0
    placed = []
    for code in lst:
        e = entries.get(code)
        if not e:
            continue
        bmp = bitmaps.get(code)
        if bmp:
            gx0 = pen + e['xoffset']
            gy0 = e['yoffset']
            placed.append((gx0, gy0, bmp))
            min_x = min(min_x, gx0)
            max_x = max(max_x, gx0 + e['width'])
            min_y = min(min_y, gy0)
            max_y = max(max_y, gy0 + e['height'])
        pen += e['advance']
    if not placed:
        return None
    cw = max(1, max(max_x, pen) - min_x)
    ch = max(1, max_y - min_y)
    canvas = [[0] * cw for _ in range(ch)]
    for gx0, gy0, bmp in placed:
        bh = len(bmp)
        for ry, row in enumerate(bmp):
            iy = ch - 1 - (gy0 - min_y + (bh - 1 - ry))
            for rx, v in enumerate(row):
                if v:
                    canvas[iy][gx0 - min_x + rx] = 1
    return cw, ch, canvas


def _load_fonts(font_dir):
    fonts = {}
    if not os.path.isdir(font_dir):
        return fonts
    for fn in sorted(os.listdir(font_dir)):
        if not fn.endswith('.json'):
            continue
        if not (fn.startswith('font-') or fn.startswith('font_')):
            continue
        f = _BitmapFont.load(os.path.join(font_dir, fn))
        if f is None:
            continue
        role = f.role
        if role in ('serif_26x23', 'font-large') or 'serif bold 23' in role:
            fonts['serif'] = f
        elif role in ('sans_13x14', 'font-small') or 'sans 14' in role:
            fonts['sans'] = f
        elif role in ('console_7x12', 'console_9x13', 'font-console') or 'console text' in role:
            fonts['console'] = f
    return fonts


def _load_tagline(asset_dir):
    rendered = os.path.join(asset_dir, 'tagline-rendered.png')
    if os.path.isfile(rendered):
        return _load_mask_png(rendered)
    eof_wm = os.path.join(asset_dir, 'logos', 'eof-wordmark.png')
    if os.path.isfile(eof_wm):
        return _load_mask_png(eof_wm)
    tg_json = os.path.join(asset_dir, 'tagline.json')
    if os.path.isfile(tg_json):
        return _compose_tagline_mask(tg_json)
    return None


def _draw_splash(width, height, pal, logo_mask, fonts, tagline):
    """Render a WELCOME TO + logo + tagline splash screen on the 160-step gradient."""
    cv = Canvas(width, height)
    cv.fill_gradient(pal)
    c_tag = pal[0x30]
    c_ink = pal[0x31]
    c_shd = pal[0x32]

    lw, lh, lrows = logo_mask
    if lw >= 601:
        logo_x = max(40, (width - lw) // 2)
        logo_y = max(140, (height - lh) // 2 - 40)
        text_x = max(65, logo_x)
        wt_y = logo_y + lh + 70
        shd_dx, shd_dy = 7, -10
    elif width >= 1051:
        logo_x, logo_y = 530, 80
        text_x, wt_y = 150, 200
        shd_dx, shd_dy = 10, -14
    else:
        logo_x, logo_y = 445, 80
        text_x, wt_y = 65, 200
        shd_dx, shd_dy = 10, -14

    if logo_x + lw > width - 20:
        logo_x = max(20, width - lw - 20)
    if logo_y + lh > height - 20:
        logo_y = max(20, height - lh - 20)

    cv.blit_mask_gl(lrows, logo_x + shd_dx, logo_y + shd_dy, c_shd)
    cv.blit_mask_gl(lrows, logo_x, logo_y, c_ink)

    title_font = fonts.get('serif') or fonts.get('console')
    if title_font is not None:
        if wt_y + title_font.height > height - 20:
            wt_y = max(logo_y + lh + 20, height - title_font.height - 20)
        cv.draw_text_gl(title_font, WELCOME_TEXT, text_x + 2, wt_y - 2, c_shd)
        cv.draw_text_gl(title_font, WELCOME_TEXT, text_x, wt_y, c_ink)

    if tagline is not None:
        tw, th, trows = tagline
        if lw >= 601:
            tx = max(40, min(width - tw - 40, logo_x + lw - tw))
            ty = max(36, logo_y - th - 28)
        else:
            tx = min(width - tw - 24, text_x + 520)
            ty = 50
        cv.blit_mask_gl(trows, tx, ty, c_tag)

    return cv


def _load_menu_icons(out_dir, icons_json_path):
    if not os.path.isfile(icons_json_path):
        return []
    doc = _load_json(icons_json_path)
    items = doc.get('icons', ())
    menu = [ic for ic in items if ic.get('name', '').startswith('menu-')]
    # In arcs.py output the install-dialog icons precede the 6 System Maintenance Menu icons.
    chosen = menu[:6] if len(menu) >= 6 else items[-6:]
    out = []
    for ic in chosen:
        rel = ic.get('composite')
        if not rel:
            continue
        p = os.path.join(out_dir, rel)
        if not os.path.isfile(p):
            continue
        iw, ih, px = _load_rgba_png(p)
        out.append((iw, ih, px, int(ic.get('xoffset', 0)), int(ic.get('yoffset', 0))))
    return out


def _draw_menu(width, height, pal, logo_mask, fonts, tagline, icons):
    """Render the ARCS System Maintenance Menu at 1280x1024 using PROM fonts and icons."""
    cv = Canvas(width, height)
    cv.fill_gradient(pal)

    c_black = pal[0x00]
    c_white = pal[0x07]
    c_winbg = pal[0x09]
    c_dark = pal[0x23]
    c_mid_dark = pal[0x24]
    c_panel = pal[0x26]
    c_hi = pal[0x27]
    c_tag = pal[0x30]
    c_ink = pal[0x31]
    c_shd = pal[0x32]

    lw, lh, lrows = logo_mask
    # Place wordmark in the upper band, leaving clean room for the menu frame.
    top_pad = 36
    if lh > 240:
        logo_top = 16
    else:
        logo_top = top_pad
    logo_x = max(20, (width - lw) // 2)
    logo_y_gl = height - logo_top - lh
    cv.blit_mask_gl(lrows, logo_x + 8, logo_y_gl - 10, c_shd)
    cv.blit_mask_gl(lrows, logo_x, logo_y_gl, c_ink)

    # Window geometry anchored below the wordmark.
    win_w = 780
    title_h = 46
    row_pitch = 72
    row_pad_y = 26
    hint_h = 44
    win_h = title_h + row_pad_y * 2 + row_pitch * len(MENU_ITEMS) - 18 + hint_h
    win_x = (width - win_w) // 2
    min_win_y = logo_top + lh + 28
    win_y = max(min_win_y, min(height - win_h - 68, (height - win_h) // 2 + 120))

    # Drop shadow + outer frame + bevelled Motif panel.
    cv.fill_rect(win_x + 8, win_y + 8, win_x + win_w + 8, win_y + win_h + 8, c_mid_dark)
    cv.fill_rect(win_x - 1, win_y - 1, win_x + win_w + 1, win_y + win_h + 1, c_black)
    cv.bevel_box(win_x, win_y, win_x + win_w, win_y + win_h, c_panel, c_hi, c_dark, border=3)
    # Title bar.
    cv.bevel_box(win_x + 8, win_y + 8, win_x + win_w - 8, win_y + 8 + title_h, c_winbg, c_hi, c_dark, border=2, sunken=True)

    title_font = fonts.get('serif') or fonts.get('console')
    hint_font = fonts.get('sans') or fonts.get('console') or title_font

    if title_font is not None:
        tw = title_font.measure(MENU_TITLE)
        tx = win_x + (win_w - tw) // 2
        ty_top = win_y + 8 + (title_h - title_font.height) // 2
        ty_gl = height - (ty_top + title_font.height) + title_font.descent
        cv.draw_text_gl(title_font, MENU_TITLE, tx + 1, ty_gl - 1, c_black)
        cv.draw_text_gl(title_font, MENU_TITLE, tx, ty_gl, c_white)

    # Menu rows with 50x50 bevelled icon buttons.
    btn_sz = 50
    btn_x = win_x + 56
    start_y_top = win_y + 8 + title_h + row_pad_y
    for i, label in enumerate(MENU_ITEMS):
        by_top = start_y_top + i * row_pitch
        cv.fill_rect(btn_x - 1, by_top - 1, btn_x + btn_sz + 1, by_top + btn_sz + 1, c_black)
        cv.bevel_box(btn_x, by_top, btn_x + btn_sz, by_top + btn_sz, c_panel, c_hi, c_dark, border=2)
        if i < len(icons):
            iw, ih, ipx, xo, yo = icons[i]
            bx_gl = btn_x
            by_gl = height - (by_top + btn_sz)
            ix = bx_gl + ((btn_sz - iw + 1) >> 1) + xo
            iy = by_gl + ((btn_sz - ih + 1) >> 1) + yo
            cv.blit_rgba_gl(iw, ih, ipx, ix, iy)
        if title_font is not None:
            ly_top = by_top + (btn_sz - title_font.height) // 2
            ly_gl = height - (ly_top + title_font.height) + title_font.descent
            cv.draw_text_gl(title_font, label, btn_x + btn_sz + 26, ly_gl, c_black)

    # Hint footer.
    if hint_font is not None:
        hw = hint_font.measure(MENU_HINT)
        hx = win_x + (win_w - hw) // 2
        hy_top = win_y + win_h - 32
        hy_gl = height - (hy_top + hint_font.height) + hint_font.descent
        cv.draw_text_gl(hint_font, MENU_HINT, hx, hy_gl, c_dark)

    if tagline is not None:
        tw, th, trows = tagline
        tx = max(24, width - tw - 48)
        ty_gl = 22
        cv.blit_mask_gl(trows, tx, ty_gl, c_tag)

    return cv


def _draw_visws_splash(backdrop_path):
    """Frame the native 512x384 VisWS splash backdrop inside a 640x480 bevelled canvas."""
    bw, bh, bpx = _load_rgba_png(backdrop_path)
    cv = Canvas(640, 480, fill=(0x20, 0x20, 0x2c))
    fx = (cv.width - bw) // 2
    fy = (cv.height - bh) // 2
    cv.bevel_box(fx - 6, fy - 6, fx + bw + 6, fy + bh + 6, (0x38, 0x38, 0x48), (0x88, 0x88, 0x99), (0x10, 0x10, 0x18), border=3)
    cv.blit_rgba(bw, bh, bpx, fx, fy)
    return cv


def _save_screen(screens_dir, name, filename, canvas, kind, **extra):
    os.makedirs(screens_dir, exist_ok=True)
    data = canvas.to_png()
    rel = 'screens/%s' % filename
    path = os.path.join(screens_dir, filename)
    with open(path, 'wb') as f:
        f.write(data)
    entry = {
        'kind': kind,
        'name': name,
        'file': rel,
        'width': canvas.width,
        'height': canvas.height,
        'sha256': hashlib.sha256(data).hexdigest(),
    }
    entry.update(extra)
    return entry


def _pick_primary_wordmark(asset_dir):
    wm = os.path.join(asset_dir, 'wordmark.png')
    if os.path.isfile(wm):
        return wm
    logo = os.path.join(asset_dir, 'logo.png')
    if os.path.isfile(logo):
        return logo
    return None


def _render_arcs_or_ip32(analysis, out, catalog_row):
    asset_dir = os.path.join(out, 'assets')
    screens_dir = os.path.join(out, 'screens')
    pal = _load_palette(os.path.join(asset_dir, 'palette.json'))
    fonts = _load_fonts(asset_dir)
    tagline = _load_tagline(asset_dir)
    icons = _load_menu_icons(out, os.path.join(asset_dir, 'icons', 'icons.json'))
    wm_path = _pick_primary_wordmark(asset_dir)
    if wm_path is None:
        raise AssetError('no wordmark or logo found under %s' % asset_dir)
    logo_mask = _load_mask_png(wm_path)

    board = (catalog_row or {}).get('board', '').lower()
    is_ip20 = board == 'ip20' or (len(icons) < 6 and logo_mask[0] == 512)
    splash_w, splash_h = (1024, 768) if is_ip20 else (1280, 1024)

    entries = []
    splash = _draw_splash(splash_w, splash_h, pal, logo_mask, fonts, tagline)
    entries.append(_save_screen(screens_dir, 'splash', 'splash.png', splash, 'splash'))

    if len(icons) >= 6:
        menu_wm = logo_mask
        half0 = os.path.join(asset_dir, 'wordmark-half-0.png')
        if os.path.isfile(half0) and logo_mask[1] > 240:
            menu_wm = _load_mask_png(half0)
        menu = _draw_menu(1280, 1024, pal, menu_wm, fonts, tagline, icons)
        entries.append(_save_screen(screens_dir, 'menu', 'menu.png', menu, 'menu'))
    return entries


def _io4_logo_label(w, h, idx):
    if (w, h) == (512, 256):
        return 'reality'
    if (w, h) == (872, 174):
        return 'infinite-reality'
    return 'wordmark-%d' % idx


def _render_io4(out):
    asset_root = os.path.join(out, 'assets')
    screens_dir = os.path.join(out, 'screens')
    entries = []
    for seg in sorted(os.listdir(asset_root)):
        seg_dir = os.path.join(asset_root, seg)
        if not os.path.isdir(seg_dir):
            continue
        pal = _load_palette(os.path.join(seg_dir, 'palette.json'))
        fonts = _load_fonts(seg_dir)
        tagline = _load_tagline(seg_dir)
        wms = []
        for fn in sorted(os.listdir(seg_dir)):
            if fn == 'wordmark.png' or (fn.startswith('wordmark-') and fn.endswith('.png') and '-half-' not in fn):
                wms.append(os.path.join(seg_dir, fn))
        wms.sort(key=lambda p: (os.path.basename(p) != 'wordmark.png', p))
        for idx, wm_path in enumerate(wms):
            mask = _load_mask_png(wm_path)
            label = _io4_logo_label(mask[0], mask[1], idx)
            fn = 'splash-%s-%s.png' % (seg, label)
            cv = _draw_splash(1280, 1024, pal, mask, fonts, tagline)
            entries.append(_save_screen(screens_dir, '%s %s' % (seg, label), fn, cv, 'splash', segment=seg, logo=label))
    if not entries:
        raise AssetError('no IO4 wordmarks found to render')
    return entries


def _render_promgen64(out):
    asset_dir = os.path.join(out, 'assets')
    logos_dir = os.path.join(asset_dir, 'logos')
    screens_dir = os.path.join(out, 'screens')
    pal = _load_palette(os.path.join(asset_dir, 'palette.json'))
    fonts = _load_fonts(os.path.join(asset_dir, 'fonts'))
    tagline = _load_tagline(asset_dir)
    if not os.path.isdir(logos_dir):
        raise AssetError('no logos directory found under %s' % asset_dir)
    entries = []
    for fn in sorted(os.listdir(logos_dir)):
        if not fn.endswith('.png') or fn == 'eof-wordmark.png':
            continue
        label = fn[:-4]
        mask = _load_mask_png(os.path.join(logos_dir, fn))
        cv = _draw_splash(1280, 1024, pal, mask, fonts, tagline)
        entries.append(_save_screen(screens_dir, label, 'splash-%s.png' % label, cv, 'splash', logo=label))
    if not entries:
        raise AssetError('no promgen64 boot logos found to render')
    return entries


def _render_visws(out):
    backdrop = os.path.join(out, 'assets', 'logos', 'backdrop.png')
    if not os.path.isfile(backdrop):
        raise AssetError('visws splash backdrop not found at %s' % backdrop)
    screens_dir = os.path.join(out, 'screens')
    cv = _draw_visws_splash(backdrop)
    return [_save_screen(screens_dir, 'splash', 'splash.png', cv, 'splash')]


def render(analysis, out, catalog_row=None):
    """Extract assets and render composite boot screen PNGs under out/screens/."""
    extract(analysis, out)
    containers = analysis.containers
    if 'visws-flash' in containers:
        entries = _render_visws(out)
    elif 'promgen64' in containers:
        entries = _render_promgen64(out)
    elif 'io4-segmented' in containers or 'io4-flat' in containers:
        entries = _render_io4(out)
    elif 'ip32-flash' in containers or (('raw' in containers or 'installer' in containers) and analysis.byte_order == 'big'):
        entries = _render_arcs_or_ip32(analysis, out, catalog_row)
    else:
        raise AssetError('no screen renderer for this image container (%s)' % '>'.join(containers))

    screens_dir = os.path.join(out, 'screens')
    os.makedirs(screens_dir, exist_ok=True)
    manifest = {
        'format': 'promkit-screens',
        'version': 1,
        'sha256': analysis.sha256,
        'container': '>'.join(containers),
        'screens': entries,
    }
    manifest_path = os.path.join(screens_dir, 'manifest.json')
    with open(manifest_path, 'w', encoding='utf-8') as f:
        json.dump(manifest, f, indent=2)
        f.write('\n')
    return manifest_path, manifest

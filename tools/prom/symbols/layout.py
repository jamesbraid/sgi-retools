"""What each stretch of a segment is, from the routines and vector slots the analysis found: code, vectors or data. The
slots are the entries of a vector table at the head of a unit (binary.slot_runs); the routines are the code file's."""

from .bounds import _text, is_insn

PAD = 0x20      # a zero gap this short between two routines is alignment padding (nops), part of the code around it


def text_end(img):
    """Byte offset where the code of a unit ends and its data begins, or None: past the last return and the stubs that
    follow it and end in a jump, then zero padding up to 16. For an ELF file with one writable, executable segment."""
    words, n = img.words, len(img.words)
    end = max((i + 2 for i, w in enumerate(words) if w == 0x03e00008), default=None)
    while end is not None:
        at = end
        while at < n and words[at] == 0:
            at += 1
        seen = img.flow.reach(at, ())[0] if at < n else ()
        if not seen:
            break
        stop = max(seen) + 1
        w, body = words[stop - 2], words[at:stop]
        jumps = w >> 26 == 2 or w >> 26 == 0 and w & 63 == 8 or w >> 26 == 4 and w & 0x8000
        if not jumps or not all(map(is_insn, body)) or any(all(map(_text, body[k:k + 3])) for k in range(len(body) - 2)):
            break
        end = stop
    if end is None:
        return None
    while end % 4 and end < n and words[end] == 0:
        end += 1
    return 4 * min(end, n)


def vector_rows(img, segment):
    """The code file's vectors list for one unit: an 8-byte slot (a jump and its nop) per slot of the unit's vector table."""
    out = []
    for off, target in img.vector_slots:
        row = {'address': {'segment': segment, 'address': '0x%x' % (img.base + off)}, 'size': '0x8', 'grade': 'inferred'}
        if target is not None:
            row['target'] = '0x%x' % (img.base + target)
        out.append(row)
    return out


def unit_regions(img, spans, slots, at):
    """[region] covering the unit's bytes. spans is [(offset, size)] of its routines, slots [offset] of its vector
    slots and at the unit's offset in its segment. Routines and the padding between them are code, slots are vectors,
    the rest (headers, tables, text, zeros) data."""
    n = img.size // 4
    kind = ['data'] * n
    for off, size in spans:
        kind[off // 4:(off + size) // 4] = ['code'] * (size // 4)
    for off in slots:
        kind[off // 4:off // 4 + 2] = ['vectors', 'vectors']
    i = 0
    while i < n:
        if kind[i] == 'data' and i and kind[i - 1] == 'code':
            j = i
            while j < n and kind[j] == 'data' and img.words[j] == 0:
                j += 1
            if j < n and kind[j] == 'code' and (j - i) * 4 <= PAD:
                kind[i:j] = ['code'] * (j - i)
            i = max(j, i + 1)
        else:
            i += 1
    out, i = [], 0
    while i < n:
        j = i
        while j < n and kind[j] == kind[i]:
            j += 1
        out.append((kind[i], 4 * i, 4 * j))
        i = j
    if out and img.size < len(img.data):
        out[-1] = (out[-1][0], out[-1][1], len(img.data))
    return [{'kind': k, 'address': img.base + a, 'offset': at + a, 'length': b - a} for k, a, b in out]


def apply(prom, parts, defaults=()):
    """Give the segments of the prom file regions by kind. parts is {segment name: [region of unit_regions]}. A segment
    that has regions of its own from its container keeps them (those named in defaults are only the head's reading, which
    these replace); one without gets these, with the blocks it copies to RAM
    (regions with link_exact) kept after them."""
    for seg in prom['segments']:
        got = parts.get(seg['name'])
        if not got or seg['name'] not in defaults and any('link_exact' not in r and r['kind'] != 'unknown' for r in seg['regions']):
            continue
        blocks = [r for r in seg['regions'] if 'link_exact' in r]
        count = {}
        regions = []
        for r in sorted(got, key=lambda r: (r['offset'] is None, r['offset'] or 0)):
            count[r['kind']] = count.get(r['kind'], 0) + 1
            regions.append({'name': r.get('name') or (r['kind'] if count[r['kind']] == 1 else '%s%d' % (r['kind'], count[r['kind']])),
                            'address': '0x%x' % r['address'], 'offset': None if r['offset'] is None else '0x%x' % r['offset'],
                            'length': '0x%x' % r['length'], 'kind': r['kind'], 'grade': r.get('grade', 'inferred')})
        seg['regions'] = regions + blocks

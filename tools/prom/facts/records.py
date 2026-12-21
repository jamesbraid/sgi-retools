"""Find arrays of fixed-size records from a layout definition: anchor on names the table is known to hold, then
extend over every neighbouring record that fits the definition's field constraints."""
import struct

from . import space as sp


def read_field(space, piece, o, f, st):
    """(value, ok) of field f of the record whose bytes start at piece offset o; ok says it meets f.match."""
    a = o + f.offset
    raw = piece.data[a:a + f.size]
    if len(raw) < f.size:
        return None, False
    if f.type.startswith('char['):
        text, _, rest = raw.partition(b'\0')
        ok = f.match != 'string' or (sp.printable(text) and not rest.strip(b'\0'))
        return text.decode('latin-1'), ok
    value = int.from_bytes(raw, 'big')
    m = f.match
    if f.type == 'ptr' or m in ('string', 'string_or_null', 'code', 'code_or_null', 'pointer'):
        if m is None or m == 'int':
            return value, True
        if m == 'string_or_small' and value < 0x10000:
            return value, True
        if value == 0:
            return value, m in ('string_or_null', 'code_or_null', 'zero')
        if m in ('string', 'string_or_null', 'string_or_small'):
            return value, bool(space.cstring(value)) or (m == 'string_or_null' and space.cstring(value) is not None)
        if m in ('code', 'code_or_null'):
            return value, space.is_code(value)
        return value, space.find(value) is not None
    return value, m != 'zero' or value == 0 if m != 'small' else value < 0x100000


def decode(space, piece, o, st):
    """The record's fields as a dict, or None when a field breaks its constraint."""
    out = {}
    for f in st.fields:
        v, ok = read_field(space, piece, o, f, st)
        if not ok:
            return None
        out[f.name] = v
    return out


def decode_end(space, piece, o, st):
    """True when the record at o has a null name (and null handler), which closes a table."""
    raw = piece.data[o + st.field(st.anchor).offset:o + st.field(st.anchor).offset + st.field(st.anchor).size]
    return len(raw) == st.field(st.anchor).size and not any(raw)


def name_of(space, st, rec):
    v = rec[st.anchor]
    return v if isinstance(v, str) else space.cstring(v)


def _candidates(space, st, names):
    """(piece, record offset) for every place an anchor name could be this struct's anchor field."""
    f = st.field(st.anchor)
    found = []
    for piece in space.pieces:
        d = piece.data
        for name in names:
            raw = name.encode()
            at = d.find(raw + b'\0')
            while at >= 0:
                if at == 0 or d[at - 1] == 0:
                    if f.type.startswith('char['):
                        o = at - f.offset
                        if o >= 0 and o % 4 == 0:
                            found.append((piece, o))
                    else:
                        for hp, ho in space.pointers_to(piece.key + at, f.size):
                            o = ho - f.offset
                            if o >= 0 and o % 4 == 0:
                                found.append((hp, o))
                at = d.find(raw + b'\0', at + 1)
    return found


def find(space, st):
    """Runs of records of struct st: [{'piece', 'start', 'records', 'terminated'}], longest first."""
    runs, seen = [], set()
    for piece, o in _candidates(space, st, st.anchor_names):
        if (id(piece), o) in seen or decode(space, piece, o, st) is None:
            continue
        lo = o
        while lo - st.size >= 0 and decode(space, piece, lo - st.size, st) is not None:
            lo -= st.size
        recs, hi = [], lo
        while hi + st.size <= len(piece.data):
            r = decode(space, piece, hi, st)
            if r is None:
                break
            recs.append(r)
            seen.add((id(piece), hi))
            hi += st.size
        end = decode_end(space, piece, hi, st)
        terminated = st.terminated and end
        names = {name_of(space, st, r) for r in recs} & set(st.anchor_names)
        if len(recs) >= st.min_entries and len(names) >= st.min_anchors:
            runs.append({'piece': piece, 'start': lo, 'records': recs, 'terminated': terminated})
    return sorted(runs, key=lambda r: -len(r['records']))

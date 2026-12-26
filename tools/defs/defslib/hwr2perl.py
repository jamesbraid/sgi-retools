"""Register tables written by SGI's hwr2perl: one Perl file per chip.

    %<id>_flds = ( "NAME" => [ index, pos, len, mask, mode, flag, reset, "description" ], ... );
    %<id>_def  = ( NAME => "..", ADDRESS => n, NOTE => "..", RESET => n, FIELDS => \\%<id>_flds );

The Perl is parsed as data and never run. Anything the data does not settle is
kept raw in `notes` or left unknown, and everything changed on the way is warned about.
"""
import hashlib
import itertools
import os
import re

from .model import RE_REG, mask

START = re.compile(r"^%(\w+_(?:flds|def))\s*=\s*\(", re.M)
TOKEN = re.compile(r"""\s+|\#[^\n]*|(?P<str>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|(?P<num>0[xX][0-9a-fA-F]+|\d+)
                       |(?P<word>\w+)|(?P<punct>=>|\\%|[\[\](),;])""", re.X | re.S)
RESERVED = re.compile(r"^(rsvd|reserved|unused)_?\d*$", re.I)


class Field:
    def __init__(self, name, pos, length, bitmask, mode, flag, reset, doc):
        self.name, self.pos, self.length, self.mask = name, pos, length, bitmask
        self.mode, self.flag, self.reset, self.doc = mode, flag, reset, doc


class Register:
    def __init__(self, name, address, doc, reset, fields):
        self.name, self.address, self.doc, self.reset, self.fields = name, address, doc, reset, fields

    @property
    def reset_bits(self):
        """Bits whose reset value the table states: those of the fields with the flag set."""
        bits = 0
        for f in self.fields:
            if f.flag:
                bits |= f.mask
        return bits


class Table:
    def __init__(self, filename, path, sha256, registers):
        self.filename, self.path, self.sha256, self.registers = filename, path, sha256, registers

    @property
    def has_reset(self):
        """A table with no nonzero reset anywhere has an unpopulated reset column, whatever its flags say."""
        return any(r.reset or any(f.reset for f in r.fields) for r in self.registers)


NO_RESET = "no nonzero reset anywhere in the table, so its reset column is unpopulated"


def _group(text, pos, where):
    """The values up to the closer of the bracket just opened at `pos`."""
    out = []
    while True:
        m = TOKEN.match(text, pos)
        if not m:
            raise ValueError("%s: cannot parse at offset %d: %r" % (where, pos, text[pos:pos + 30]))
        pos = m.end()
        kind, tok = m.lastgroup, m.group(m.lastgroup) if m.lastgroup else None
        if kind is None or tok in (",", "=>"):
            continue
        if tok in (")", "]"):
            return out, pos
        if tok == "[":
            v, pos = _group(text, pos, where)
        elif kind == "str":
            v = re.sub(r"\\(.)", r"\1", tok[1:-1], flags=re.S)
        elif kind == "num":
            v = int(tok, 16) if tok[:2].lower() == "0x" else int(tok)
        elif tok == "\\%":
            continue
        elif kind == "word":
            v = tok
        else:
            raise ValueError("%s: unexpected %r" % (where, tok))
        out.append(v)


def _cite_path(path, root):
    """The path as the repo at `root` knows the file; as given when it lies outside."""
    rel = os.path.relpath(os.path.abspath(path), os.path.abspath(root))
    return path if rel.split(os.sep)[0] == os.pardir else rel


def parse(path, root="."):
    with open(path, "rb") as f:
        raw = f.read()
    text = raw.decode("latin-1")
    hashes = {}
    for m in START.finditer(text):
        items, _ = _group(text, m.end(), "%s %%%s" % (os.path.basename(path), m[1]))
        if len(items) % 2:
            raise ValueError("%s: %%%s is not key/value pairs" % (path, m[1]))
        hashes[m[1]] = list(zip(items[::2], items[1::2]))
    registers = []
    for name, pairs in hashes.items():
        if not name.endswith("_def"):
            continue
        d = dict(pairs)
        try:
            fields = [Field(k, v[1], v[2], v[3], v[4], v[5], v[6], v[7]) for k, v in hashes[d["FIELDS"]]]
            registers.append(Register(d["NAME"], d["ADDRESS"], d["NOTE"], d["RESET"], fields))
        except (KeyError, IndexError) as e:
            raise ValueError("%s: %%%s is incomplete: %s" % (path, name, e)) from None
    if not registers:
        raise ValueError("%s: no %%..._def register tables found" % path)
    return Table(os.path.basename(path), _cite_path(path, root), hashlib.sha256(raw).hexdigest(), registers)


def _ident(name):
    s = re.sub(r"[^a-z0-9_]+", "_", name.lower()).strip("_")
    return s if RE_REG.match(s) else "f_" + s


def _bits(f, width, where, warn):
    """[hi, lo] from position and length, or from the mask when those do not fit the register."""
    lo, n = f.pos, f.length
    if f.mask != mask(n) << lo or lo + n > width:
        lo = (f.mask & -f.mask).bit_length() - 1
        n = f.mask.bit_length() - lo
        if not f.mask or f.mask != mask(n) << lo or f.mask > mask(width):
            warn("%s: dropped, position %d length %d mask 0x%x do not describe bits" % (where, f.pos, f.length, f.mask))
            return None
        warn("%s: position %d length %d disagrees with mask 0x%x; used the mask" % (where, f.pos, f.length, f.mask))
    return [lo + n - 1, lo]


def select(table, only=None):
    """Registers whose name matches `only`, in address order."""
    rx = re.compile(only) if only else None
    return sorted((r for r in table.registers if not rx or rx.search(r.name)), key=lambda r: (r.address, r.name))


def short_name(name, prefix):
    if prefix and name.upper().startswith(prefix.upper() + "_"):
        name = name[len(prefix) + 1:]
    return _ident(name)


def _width(address, top, addresses):
    """The table states no width. Take the widest access that is aligned, stops short of the next
    register and holds the fields."""
    for w in (64, 32, 16, 8):
        if address % (w // 8) == 0 and top <= w and not any(address + i in addresses for i in range(1, w // 8)):
            return w
    return 64


def to_unit(table, unit, prefix=None, base=0, only=None, grade="established"):
    """(unit dict in the registers.toml schema, warnings)."""
    warnings = []
    warn = warnings.append
    has_reset = table.has_reset
    if not has_reset:
        warn("%s: %s; no resets written" % (table.filename, NO_RESET))
    cite = "%s sha256 %s" % (table.path, table.sha256)
    source = "hwr2perl register table %s" % table.filename
    chosen = select(table, only)
    addresses = {r.address for r in table.registers}
    registers, at = {}, {}
    for r in chosen:
        if r.address < base:
            warn("%s: skipped, address 0x%x is below the base" % (r.name, r.address))
            continue
        top = max((f.mask.bit_length() for f in r.fields if not RESERVED.match(f.name)), default=0)
        width = _width(r.address, top, addresses)
        out = {"offset": r.address - base, "access": "unknown", "width": width, "grade": grade, "cite": cite}
        if r.doc:
            out["doc"] = r.doc
        fields, spans, reserved, notes, repaired = {}, {}, 0, [], set()
        for f in r.fields:
            where = "%s.%s" % (r.name, f.name)
            if RESERVED.match(f.name):
                reserved |= f.mask & mask(width)
                continue
            bits = _bits(f, width, where, warn)
            if not bits:
                notes.append("field %s not imported: pos %d len %d mask 0x%x" % (f.name, f.pos, f.length, f.mask))
                continue
            name = _ident(f.name)
            if name != f.name.lower():
                warn("%s: renamed to %s" % (where, name))
            while name in fields:
                name += "_dup"
                warn("%s: duplicate field name, imported as %s" % (where, name))
            fields[name] = {"bits": bits, "grade": grade}
            spans[name] = mask(bits[0] - bits[1] + 1) << bits[1]
            if bits != [f.pos + f.length - 1, f.pos]:
                repaired.add(name)
            if f.doc:
                fields[name]["doc"] = f.doc
            if f.mode:
                notes.append("field %s mode 0x%02x" % (name, f.mode))
        # A field whose own numbers disagreed gives way; otherwise the data cannot say which is wrong.
        worse = [n for n in repaired if any(spans[n] & spans[o] for o in fields if o not in repaired)]
        for n in worse:
            hi, lo = fields.pop(n)["bits"]
            notes.append("field %s not imported: bits %d:%d overlap a consistent field" % (n, hi, lo))
            warn("%s.%s: dropped, bits %d:%d overlap a field whose position and mask agree" % (r.name, n, hi, lo))
        for n, o in itertools.combinations(fields, 2):
            if spans[n] & spans[o]:
                notes.append("fields %s and %s overlap" % (n, o))
                warn("%s: fields %s and %s overlap; both kept, remove the wrong one" % (r.name, n, o))
        composed = 0
        for f in r.fields:
            composed |= (f.reset << f.pos) & f.mask
        if composed != r.reset:
            warn("%s: register reset 0x%x differs from its fields' 0x%x" % (r.name, r.reset, composed))
        if has_reset and (r.reset_bits or r.reset):
            out["reset"] = r.reset & mask(width)
            out["reset_from"] = source
            unstated = sum(f.mask for f in r.fields if not f.flag and not RESERVED.match(f.name)) & mask(width)
            if unstated:
                notes.append("reset is not stated by the table for bits 0x%x (flag 0)" % unstated)
        if reserved:
            out["rsvd"] = reserved
        if notes:
            out["notes"] = "\n".join(notes)
        if fields:
            out["fields"] = fields
        name = short_name(r.name, prefix)
        if name in registers:
            a = registers[name]
            if (a["offset"], _layout(a)) == (out["offset"], _layout(out)):
                warn("%s: listed twice with the same layout; kept the first" % r.name)
                continue
            while name in registers:
                name += "_dup"
            warn("%s: listed twice and the two differ; second imported as %s" % (r.name, name))
        if out["offset"] in at:
            warn("%s: same address 0x%x as %s" % (r.name, r.address, at[out["offset"]]))
        at.setdefault(out["offset"], r.name)
        registers[name] = out
    return {"unit": unit, "prefix": prefix or unit.upper(), "from": source, "registers": registers}, warnings


def _layout(reg):
    return reg.get("reset"), {n: f["bits"] for n, f in reg.get("fields", {}).items()}

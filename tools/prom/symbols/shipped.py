"""Names for routines whose body is the body of a function in a shipped ELF file that carries symbols (a standalone
program linked from the same libraries). The body is compared with every field a link relocates masked; a routine is
named only when exactly one body in the image and one name among the files have it."""
import hashlib
from collections import defaultdict

from .. import elf

MIN_WORDS = 10          # shorter bodies are the same in unrelated routines
CONFIDENCE = 85
_ADDRESS_OPS = {0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x18, 0x19, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29,
                0x2a, 0x2b, 0x2e, 0x2f, 0x30, 0x31, 0x34, 0x35, 0x37, 0x38, 0x39, 0x3c, 0x3d, 0x3f}
_BUILD_OPS = {0x08, 0x09, 0x0d, 0x18, 0x19}


def body_key(words):
    """A digest of the words with the fields a link relocates masked: jump targets, lui immediates and the immediates
    of an instruction off $gp or off a register a lui loaded."""
    out, high = [], set()
    for w in words:
        op, rs, rt = w >> 26, (w >> 21) & 31, (w >> 16) & 31
        if op in (2, 3):
            out.append(w & 0xfc000000)
        elif op == 0xf:
            out.append(w & 0xffff0000)
            high.add(rt)
        elif op in _ADDRESS_OPS:
            out.append(w & 0xffff0000 if rs == 28 or rs in high else w)
            if op in _BUILD_OPS and rs in high:
                high.add(rt)
            elif rt in high and op < 0x28:
                high.discard(rt)
        else:
            out.append(w)
            if op == 0:
                high.discard((w >> 11) & 31)
    return hashlib.sha1(repr(out).encode()).hexdigest()[:16]


def shipped(files):
    """{body key: {names}} of the functions of the ELF files (their bytes) that are long enough to compare."""
    out = defaultdict(set)
    for data in files:
        for name, words in elf.functions(data):
            if len(words) >= MIN_WORDS:
                out[body_key(words)].add(name)
    return out


def apply(an, doc, files):
    """Name the routines of a code file from the files' functions. A routine with no name, or one the matcher's call graph or
    constants gave below this confidence, takes the name. Returns how many were named."""
    from . import prepare, units
    known = shipped(files)
    spans = {(f['address']['segment'], int(f['address']['address'], 16)): f for f in doc['functions']}
    keyed = {}
    for unit, _ in units(an, True):
        img = prepare(unit, None, True)
        for (segment, address), f in spans.items():
            start, size = address - img.base if img else -1, int(f['size'], 16)
            if segment == unit.segment and 0 <= start and start + size <= img.size and size // 4 >= MIN_WORDS:
                keyed[segment, address] = body_key(img.words[start // 4:(start + size) // 4])
    twice = defaultdict(int)
    for key in keyed.values():
        twice[key] += 1
    done = 0
    for at, key in keyed.items():
        names = known.get(key)
        f = spans[at]
        if not names or len(names) != 1 or twice[key] != 1:
            continue
        name = next(iter(names))
        if f.get('name') and f['method'] != 'address' and (f['name'] == name or f['method'] not in ('call-graph', 'constant') or f['confidence'] >= CONFIDENCE):
            continue
        f.update(name=name, method='symtab-match', confidence=CONFIDENCE, grade='inferred')
        f.pop('aliases', None)
        f.pop('departures', None)
        done += 1
    return done

"""One text block per routine for a reader that names it: size, what the calling-convention evidence says, the strings
it uses (including those reached through the global pointer table), who calls it and whom it calls, and its
disassembly when a listing is given. Everything comes from the image; no source text is involved."""
import re
from collections import defaultdict

from . import regions
from .bounds import Flow

LISTING = re.compile(r'^\s*([0-9a-f]+):\t(?:[0-9a-f]{8} )\t(.*)$')
MAX_STRING = 90


def listing(text):
    """{address: 'mnemonic operands'} from objdump -D text."""
    out = {}
    for line in text.splitlines():
        m = LISTING.match(line)
        if m:
            out[int(m.group(1), 16)] = ' '.join(m.group(2).split())
    return out


def edges(img, funcs):
    """{routine start: [callee start]} for the jal and bal calls and tail jumps inside each routine's extent."""
    flow = Flow(img)
    starts = {f.start // 4 for f in funcs}
    out = {}
    for f in funcs:
        got = []
        for i in range(f.start // 4, (f.start + f.size) // 4):
            kind, tgt = flow.op(i)
            if kind in ('call', 'jump') and tgt in starts and tgt != f.start // 4 and tgt not in got:
                got.append(tgt)
        out[f.start // 4] = got
    return out


def strings(img, f):
    """The text the routine's constant addresses point at, in address order."""
    seen, built = regions.scan(img, f.start // 4, (f.start + f.size) // 4)[:2]
    found = {}
    for addr in sorted(set(built.values()) | set(seen)):
        off = img.offset(addr)
        text = img.string_at(off) if off is not None else None
        if text and len(text) >= 3:
            found[addr] = text
    return list(found.values())


def shape(w):
    """A word with what a rebuild moves removed: registers, addresses and large constants. Operations and small
    constants stay, so two builds of one routine agree and different routines mostly do not."""
    op = w >> 26
    if op in (2, 3, 0xf, 1) or 4 <= op <= 7 or 0x14 <= op <= 0x17:
        return (op,)
    if op == 0:
        f = w & 63
        return (0, f, (w >> 6) & 31) if f in (0, 2, 3, 0x38, 0x3a, 0x3b, 0x3c, 0x3e, 0x3f) else (0, f)
    if op in (8, 9, 0xa, 0xb, 0xc, 0xd, 0xe, 0x18, 0x19):
        imm = w & 0xffff
        imm -= 0x10000 if imm & 0x8000 else 0
        return (op, imm if abs(imm) < 0x400 else None)
    if op in (0x10, 0x11, 0x12):
        return (op, (w >> 21) & 31, (w >> 11) & 31)
    return (op,)


def like(img, funcs, other, other_funcs, other_names):
    """{byte offset: name} for the routines of img that have exactly one match among the named routines of another
    image, by the shape of their instructions, with the match also unique in img."""
    def key(i, f):
        return tuple(shape(w) for w in i.words[f.start // 4:(f.start + f.size) // 4])
    there, here = defaultdict(list), defaultdict(list)
    for f in other_funcs:
        there[key(other, f)].append(f.start)
    for f in funcs:
        here[key(img, f)].append(f.start)
    return {s[0]: other_names[there[k][0]] for k, s in here.items()
            if len(s) == 1 and len(there.get(k, ())) == 1 and there[k][0] in other_names}


def build(img, funcs, ev, names, disasm=None, max_lines=100, likes=None):
    """{routine start byte offset: text}. ev is abi.analyse's evidence by word index; names {byte offset: name}."""
    called = edges(img, funcs)
    callers = defaultdict(list)
    for s, targets in called.items():
        for t in targets:
            callers[t].append(s)

    def label(w):
        return '0x%x %s' % (img.base + 4 * w, names.get(4 * w, '(unnamed)'))
    out = {}
    for f in funcs:
        w, e = f.start // 4, ev[f.start // 4]
        lines = ['== 0x%x size 0x%x %s%s' % (img.base + f.start, f.size, names.get(f.start, '(unnamed)'), ' [shared tail]' if f.tail else '')]
        lines.append('evidence: args_used=%d stack_args=%d returns=%s (%s) varargs=%s frame=%d callers=%d' % (
            e['args_used'], e['stack_args'], e['returns'], e['basis'], e['varargs'], e['frame'], e['callers']))
        for text in strings(img, f)[:12]:
            lines.append('string: %r' % (text[:MAX_STRING] + ('...' if len(text) > MAX_STRING else '')))
        if likes and f.start in likes:
            lines.append('similar routine in the other image: %s (same instructions apart from addresses)' % likes[f.start])
        lines.append('calls: ' + (', '.join(label(t) for t in called[w]) or 'none'))
        lines.append('called by: ' + (', '.join(label(c) for c in sorted(callers[w])[:8]) or 'none')
                     + (' and %d more' % (len(callers[w]) - 8) if len(callers[w]) > 8 else ''))
        if disasm:
            body = [(a, disasm[a]) for a in range(img.base + f.start, img.base + f.start + f.size, 4) if a in disasm]
            shown = body[:max_lines]
            lines += ['  %x: %s' % (a & 0xfffffff, t) for a, t in shown]
            if len(body) > len(shown):
                lines.append('  ... %d more instructions' % (len(body) - len(shown)))
        out[f.start] = '\n'.join(lines)
    return out

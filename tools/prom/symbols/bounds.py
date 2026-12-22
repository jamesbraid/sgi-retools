"""Check a routine map against the instructions of its image: where each routine really ends, which map entries
are halves of one routine, which code several routines share, and which entries are not routines at all.

Everything comes from the words of the image. An entry's extent is what its entry word can run: branches and
jumps inside it are followed, calls return, a return, a trap or an indirect jump with no table ends a path. A
`jr` that loads its target from a table indexed under a `sltiu` bound follows the table. Findings are corrections
(see corrections.py), each with the evidence that raised it."""
import bisect
from collections import defaultdict, namedtuple

SP, RA = 29, 31
CALLEE_SAVED = frozenset(range(16, 24)) | {28, 30, 31}
MAX_TABLE = 1024
Finding = namedtuple('Finding', 'kind address into why')       # kind: merge, tail, split, remove, trim


def _simm(w):
    v = w & 0xffff
    return v - 0x10000 if v & 0x8000 else v


class Flow:
    """Decode and walk one unit. Word indexes count from the unit's base."""

    def __init__(self, img):
        self.img = img
        self.words = img.words
        self.n = len(img.words)
        self._ops = {}
        self._tables = {}

    def in_code(self, off):
        return any(lo <= off < hi for lo, hi in self.img.unit.code or [(0, self.img.size)])

    def op(self, i):
        """(kind, target word index or None). kinds: seq, branch (maybe taken), goto (always taken), call (returns
        to i+2), jump (j), jr (indirect, not a return), ret, icall (jalr), stop (trap, eret)."""
        if i not in self._ops:
            self._ops[i] = self._decode(i)
        return self._ops[i]

    def _decode(self, i):
        w = self.words[i]
        op, rs, rt = w >> 26, (w >> 21) & 31, (w >> 16) & 31
        if op in (4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17):
            return ('goto' if op in (4, 0x14) and rs == rt else 'branch'), i + 1 + _simm(w)
        if op == 1:
            if rt in (0, 1, 2, 3):
                return ('goto' if rt == 1 and rs == 0 else 'branch'), i + 1 + _simm(w)
            if rt in (0x10, 0x11, 0x12, 0x13):
                return 'call', i + 1 + _simm(w)
        if op in (0x10, 0x11, 0x12) and rs == 8:
            return 'branch', i + 1 + _simm(w)
        if op in (2, 3):
            tgt = self.img.offset(((self.img.base + 4 * (i + 1)) & 0xf0000000) | (w & 0x3ffffff) << 2)
            return ('jump' if op == 2 else 'call'), None if tgt is None else tgt // 4
        if op == 0:
            f = w & 63
            if f == 8:
                return ('ret' if rs == RA else 'jr'), None
            if f == 9:
                return 'icall', None
            if f == 0xd:
                return 'stop', None
        if op == 0x10 and w & 0x02000000 and w & 0x3f in (0x18, 0x1f):
            return 'stop', None
        return 'seq', None

    def table(self, i):
        """Word indexes a `jr` at word i can reach through a jump table, or [] when none is found. The table is
        the `lui` and `lw` that built the target, its length the `sltiu` bound before them; a `jr` with no
        bound is left unresolved rather than guessed."""
        if i not in self._tables:
            reg = (self.words[i] >> 21) & 31
            base = addr = bound = None
            built = False
            for at in range(i - 1, max(i - 24, -1), -1):
                w = self.words[at]
                op, rs, rt = w >> 26, (w >> 21) & 31, (w >> 16) & 31
                if base is None:
                    if op == 0x23 and rt == reg:                # lw reg, off(base)
                        base, addr = rs, _simm(w)
                elif not built:
                    if op == 0xf and rt == base:
                        addr, built = ((w & 0xffff) << 16) + addr, True
                    elif op in (9, 0x19) and rt == base == rs:
                        addr += _simm(w)
                elif op == 0xb and rs:                          # sltiu idx, N
                    bound = w & 0xffff
                    break
            self._tables[i] = self._read_table(addr, bound) if built and bound else []
        return self._tables[i]

    def _read_table(self, addr, bound):
        start = self.img.offset(addr & 0xffffffff)
        out = []
        if start is None or start % 4:
            return out
        for k in range(start // 4, min(self.n, start // 4 + min(bound, MAX_TABLE))):
            w = self.words[k]
            t = self.img.offset(w) if w & 3 == 0 and w > 0x10000 else None
            if t is None or not self.in_code(t):
                break
            out.append(t // 4)
        return out

    def successors(self, i):
        """[(word index, how, last word run)] after the instruction at i; how is fall, branch, jump or table."""
        k, t = self.op(i)
        if k == 'seq':
            return [(i + 1, 'fall', i)]
        if k == 'branch':
            return [(t, 'branch', i), (i + 2, 'fall', i + 1)]
        if k == 'goto':
            return [(t, 'branch', i)]
        if k in ('call', 'icall'):
            return [(i + 2, 'fall', i + 1)]
        if k == 'jump':
            return [] if t is None else [(t, 'jump', i)]
        if k == 'jr':
            return [(x, 'table', i) for x in self.table(i)]
        return []

    def reach(self, start, stops):
        """(visited word indexes, [(from, to, how)]) for the code the entry word can run. Walking stops at any
        word in stops other than start: that is another entry, reached by the edge reported."""
        seen, edges, todo = set(), [], [start]
        while todo:
            i = todo.pop()
            if i in seen or not 0 <= i < self.n:
                continue
            seen.add(i)
            if self.op(i)[0] not in ('seq', 'stop') and i + 1 < self.n:
                seen.add(i + 1)
            for dst, how, src in self.successors(i):
                edges.append((src, dst, how))
                if dst not in stops or dst == start:
                    todo.append(dst)
        return seen, edges


def references(flow, starts):
    """{entry word: set of how} for the ways code or data outside the flow names an entry: call (jal, bal),
    pointer (a word holding its address) and address (lui with addiu or ori building it)."""
    img, words = flow.img, flow.words
    out = defaultdict(set)
    for i in range(flow.n):
        k, t = flow.op(i)
        if k == 'call' and t in starts:
            out[t].add('call')
        w = words[i]
        if w & 3 == 0 and w > 0x10000:
            off = img.offset(w)
            if off is not None and off // 4 in starts:
                out[off // 4].add('pointer')
    hi = {}
    for i in range(flow.n):
        w = words[i]
        op, rs, rt, rd = w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31
        if op == 0xf:
            hi[rt] = (w & 0xffff) << 16
            continue
        if op in (9, 0xd) and rs in hi:
            off = img.offset((hi[rs] + (_simm(w) if op == 9 else w & 0xffff)) & 0xffffffff)
            if off is not None and off % 4 == 0 and off // 4 in starts:
                out[off // 4].add('address')
        if op == 0:
            hi.pop(rd, None)
        elif 8 <= op <= 0xe or op in (0x18, 0x19) or 0x20 <= op <= 0x27 or op == 0x37:
            hi.pop(rt, None)
    return out


def saves_and_restores(flow, visited):
    """(registers stored to the stack, registers loaded from it) by the visited words."""
    saved, loaded = set(), set()
    for i in visited:
        w = flow.words[i]
        if (w >> 21) & 31 == SP:
            if w >> 26 in (0x2b, 0x3f):
                saved.add((w >> 16) & 31)
            elif w >> 26 in (0x23, 0x37):
                loaded.add((w >> 16) & 31)
    return saved, loaded


def _printable(b):
    return b in (9, 10, 13) or 32 <= b < 127


def _text(w):
    """A word of C-string text: printable bytes, with NULs only where a string ends or the next begins."""
    bs = w.to_bytes(4, 'big')
    return sum(map(_printable, bs)) >= 2 and all(b == 0 or _printable(b) for b in bs)


def dead_head(flow, start, end):
    """Number of leading words (at most the entry's) that cannot be the first of a routine: stack given back
    that the entry never took (addiu sp,sp,+N), or a run of three or more words of text, which may run on past
    the entry, with its last word and the zero padding after it."""
    k, words = 0, flow.words
    while start + k < end:
        w = words[start + k]
        run = 0
        while start + k + run < flow.n and words[start + k + run] and _text(words[start + k + run]):
            run += 1
        if w >> 26 in (9, 0x19) and (w >> 21) & 31 == SP == (w >> 16) & 31 and not w & 0x8000 and w & 0xffff:
            k += 1
        elif run >= 3:
            k += run
            if start + k < flow.n and words[start + k] & 0xffffff == 0 and _printable(words[start + k] >> 24):      # a string's last byte
                k += 1
            while start + k < flow.n and words[start + k] == 0:
                k += 1
        else:
            break
    return min(k, end - start)


def check(img, entries, tails=()):
    """Findings for a map. entries: [(byte offset, byte size)] in the unit; tails: byte offsets already marked
    as shared tails. Returns a list of Finding with byte offsets."""
    flow = Flow(img)
    ent = sorted((s // 4, (s + z) // 4) for s, z in entries)
    starts = {s for s, _ in ent}
    first = [s for s, _ in ent]
    known = {t // 4 for t in tails}
    end = dict(ent)
    ref = references(flow, starts)
    inbound = defaultdict(lambda: defaultdict(set))         # entry -> how -> source entries
    middle = defaultdict(set)                               # word inside or between entries -> source entries
    reached = {}
    for s, e in ent:
        seen, edges = flow.reach(s, starts)
        reached[s] = seen
        for src, dst, how in edges:
            if s <= src < e and not s <= dst < e:
                if dst in starts:
                    inbound[dst][how].add(s)
                else:
                    middle[dst].add(s)
    out = []
    for x, xe in ent:
        if x in known:
            continue
        ins = inbound[x]
        roots = ref.get(x, set())
        k = dead_head(flow, x, xe)
        if roots and k == xe - x and any(_text(w) for w in flow.words[x:xe] if w):
            out.append(Finding('remove', x, None, 'it holds only text'))
            continue
        srcs = set().union(*ins.values()) if ins else set()
        if roots:
            if ins.get('fall'):
                out.append(Finding('tail', x, None, 'entered by fall-through from %s and also called or addressed' % _hex(flow, ins['fall'])))
            continue
        if srcs:
            prev = [e for e in srcs if end[e] == x]
            if len(srcs) == 1 and prev:
                out.append(Finding('merge', x, prev[0], 'only code that reaches it is %s, which ends where it starts' % _hex(flow, srcs)))
            else:
                out.append(Finding('tail', x, None, 'reached only from %s' % _hex(flow, srcs)))
            continue
        run = reached[x] if not k else flow.reach(x + k, starts)[0] if x + k < xe else set()
        if not any(flow.op(i)[0] in ('ret', 'stop', 'jump', 'jr', 'goto') for i in run if i < flow.n):
            out.append(Finding('remove', x, None, 'nothing reaches it and no path through it returns, jumps or stops'))
            continue
        saved, loaded = saves_and_restores(flow, run)
        unsaved = (loaded & CALLEE_SAVED) - saved
        if k:
            out.append(Finding('trim', x, x + k, 'nothing reaches it and its first %d word(s) are stack given back or text, not code' % k))
        elif unsaved:
            out.append(Finding('remove', x, None, 'nothing reaches it and it restores %s without saving them' % _regs(unsaved)))
    for dst, srcs in sorted(middle.items()):
        k = bisect.bisect_right(first, dst) - 1
        if k < 0 or dst >= ent[k][1] or dst == ent[k][0] or ent[k][0] in known:
            continue
        out.append(Finding('split', dst, None, 'inside the entry at %s; also reached from %s' % (_hex(flow, [ent[k][0]]), _hex(flow, srcs))))
    return [f._replace(address=f.address * 4, into=None if f.into is None else f.into * 4) for f in sorted(out, key=lambda f: f.address)]


def _hex(flow, words):
    return ', '.join('0x%x' % (flow.img.base + 4 * w) for w in sorted(words))


def _regs(regs):
    return ', '.join('$%d' % r for r in sorted(regs))

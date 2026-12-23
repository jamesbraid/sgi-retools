"""Check a routine map against the instructions of its image: where each routine really ends, which map entries
are halves of one routine, which code several routines share, and which entries are not routines at all.

Everything comes from the words of the image. An entry's extent is what its entry word can run: branches and
jumps inside it are followed, calls return, a return, a trap or an indirect jump with no table ends a path. A
`jr` that loads its target from a table indexed under a `sltiu` bound follows the table, whether the table holds
32-bit or 64-bit addresses. A path that reaches a word no MIPS IV CPU decodes has left the code for data. Findings
are corrections (see corrections.py), each with the evidence that raised it."""
import bisect
import itertools
from collections import Counter, defaultdict, namedtuple

SP, RA = 29, 31
CALLEE_SAVED = frozenset(range(16, 24)) | {28, 30, 31}
MAX_TABLE = 1024
M64 = (1 << 64) - 1
CALL_CLOBBERS = tuple(range(1, 16)) + (24, 25, 31)
WINDOW = 64                                                 # words before a `jr` read to find its table
Finding = namedtuple('Finding', 'kind address into why')       # kind: merge, tail, split, remove, trim, cut


def _simm(w):
    v = w & 0xffff
    return v - 0x10000 if v & 0x8000 else v


SPECIAL_SA0 = frozenset((4, 6, 7, 0x14, 0x16, 0x17) + tuple(range(0x20, 0x28)) + (0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f))
REGIMM = frozenset((0, 1, 2, 3, 8, 9, 0xa, 0xb, 0xc, 0xe, 0x10, 0x11, 0x12, 0x13))
COP1X = frozenset((0, 1, 5, 8, 9, 0xd, 0xf, 0x1e, 0x20, 0x21, 0x26, 0x28, 0x29, 0x2e, 0x30, 0x31, 0x36, 0x38, 0x39, 0x3e))


def is_insn(w):
    """False for a word MIPS IV does not decode: a reserved opcode or function, or a field the instruction needs
    zero that is not. Code a compiler wrote has none; text, tables and pointers soon do. True does not mean code."""
    op, rs, rt, rd, sa, f = w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31, (w >> 6) & 31, w & 63
    if op == 0:
        if f in (0, 2, 3, 0x38, 0x3a, 0x3b, 0x3c, 0x3e, 0x3f):
            return rs == 0
        if f in SPECIAL_SA0:
            return sa == 0
        if f == 8:
            return not rt and not rd
        if f in (9, 1, 0xa, 0xb, 0xc, 0xd, 0xf) or 0x30 <= f <= 0x36:
            return True
        if f in (0x10, 0x12):
            return not rs and not rt and not sa
        if f in (0x11, 0x13):
            return not rt and not rd and not sa
        return 0x18 <= f <= 0x1f and not rd and not sa
    if op == 1:
        return rt in REGIMM
    if op in (6, 7, 0x16, 0x17):
        return not rt
    if op == 0xf:
        return not rs
    if op == 0x11:
        return rs in (0, 1, 2, 3, 4, 5, 6, 7, 8, 0x10, 0x11, 0x14, 0x15, 0x16)
    if op == 0x13:
        return f in COP1X
    return op not in (0x1d, 0x1e, 0x3b)


def _lin(c, terms=()):
    """A value as a constant plus whole multiples of symbols: (constant, ((symbol, multiple), ...))."""
    t = {}
    for s, k in terms:
        t[s] = t.get(s, 0) + k
    return c, tuple(sorted((s, k) for s, k in t.items() if k))


def _sum(a, b, sign):
    return _lin(a[0] + sign * b[0], list(a[1]) + [(s, sign * k) for s, k in b[1]])


def _shl(a, n):
    return _lin(a[0] << n, [(s, k << n) for s, k in a[1]])


class Flow:
    """Decode and walk one unit. Word indexes count from the unit's base."""

    def __init__(self, img):
        self.img = img
        self.words = img.words
        self.n = len(img.words)
        self._ops = {}
        self._tables = {}
        self._gp_value = False
        self.table_words = set()                             # words of every jump table read so far
        self.extra = {}                                      # jr word index -> word indexes of a switch table found by learn
        self.switches = []                                   # (low word, table) of each switch table learn found

    def in_code(self, off):
        return any(lo <= off < hi for lo, hi in self.img.unit.code or [(0, self.img.size)])

    def op(self, i):
        """(kind, target word index or None). kinds: seq, branch (maybe taken), goto (always taken), call (returns
        to i+2), jump (j), jr (indirect, not a return), ret, icall (jalr), stop (trap, eret)."""
        if i not in self._ops:
            self._ops[i] = self._decode(i)
        return self._ops[i]

    def _decode(self, i):
        kind = self._call(i)
        if kind[0] == 'call' and kind[1] == i + 2:           # a call to the word after its delay slot only reads the pc
            return 'seq', None
        return kind

    def _call(self, i):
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
            tgt = self.img.offset28((w & 0x3ffffff) << 2, 4 * i)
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

    def table(self, i, floor=0):
        """Word indexes a `jr` at word i can reach, or [] when none is found: one word for a jump to an address
        the code built, or the entries of a jump table. The table is the load that produced the target, indexed by
        a register that a `sltiu` just before bounded; a `jr` with no bound is left unresolved rather than guessed."""
        if i in self.extra:
            return self.extra[i]
        lo = max(floor, i - WINDOW)
        if (i, lo) not in self._tables:
            self._tables[i, lo] = self._targets(i, lo)
        return self._tables[i, lo]

    def learn(self, ranges, entry, blocks=None, rounds=4):
        """Find the switch tables of the routines in ranges [(low word, high word)] from their dispatch instructions
        (see jumptables.py) and let reach follow them: the code a table leads to is found, and may hold more switches, so
        this repeats up to rounds times. blocks maps a range's low word to the words (low, high) an entry may land in, the
        routine itself when absent. entry is the set of routine start words."""
        from . import jumptables
        wide = self.img.base >> 32 != 0
        ran = {}
        for lo, hi in ranges:
            ran[lo] = {i for i in self.reach(lo, entry)[0] if lo <= i < hi}
        executed = set().union(*ran.values()) if ran else set()
        called = {t for lo, hi in ranges for i in range(lo, hi) for k, t in [self.op(i)] if k in ('call', 'jump') and t is not None and not lo <= t < hi}
        cuts = entry - called
        dirty, found = set(ranges), {}
        for _ in range(rounds):
            more = set()
            for lo, hi in sorted(dirty):
                found[lo] = jumptables.tables(self.img, lo, hi, executed, wide, cuts, (blocks or {}).get(lo))[0]
                for t in found[lo]:
                    self.extra[(t['jump'] - self.img.base) // 4] = sorted({(x - self.img.base) // 4 for x in t['targets']})
            self._tables.clear()
            for lo, hi in ranges:
                grown = {i for i in self.reach(lo, entry)[0] if lo <= i < hi}
                if grown - ran[lo]:
                    ran[lo] |= grown
                    executed |= grown
                    more.add((lo, hi))
            dirty = more
            if not dirty:
                break
        self.switches = [(lo, t) for lo, ts in sorted(found.items()) for t in ts]
        return executed

    def _targets(self, i, lo):
        env, loads, bound = self._run(lo, i, self.gp())
        v = env.get((self.words[i] >> 21) & 31) or (0, ((('r', 0), 1),))
        if not v[1]:
            t = self.img.offset(v[0] & M64)
            return [t // 4] if t is not None and t % 4 == 0 and self.in_code(t) else []
        if len(v[1]) != 1 or v[1][0][1] != 1 or v[0] or v[1][0][0] not in loads:
            return []
        addr, width = loads[v[1][0][0]]
        if len(addr[1]) != 1 or addr[1][0][1] != width or addr[1][0][0] not in bound:
            return []
        lo, hi = bound[addr[1][0][0]]
        return self._read_table((addr[0] + width * lo) & M64, hi - lo, width)

    def vector(self, i, floor=0):
        """True when the `jr` at word i jumps to an address held at a constant address: a vector to somewhere else, not a
        switch, which indexes its table."""
        env, loads, _ = self._run(max(floor, i - WINDOW), i, self.gp())
        v = env.get((self.words[i] >> 21) & 31)
        return bool(v and len(v[1]) == 1 and v[1][0][1] == 1 and v[1][0][0] in loads and not loads[v[1][0][0]][0][1])

    def gp(self):
        """The value the image builds into $gp from constants, the commonest if it builds several, or None."""
        if self._gp_value is False:
            seen = Counter()
            for j, w in enumerate(self.words):
                n = self.words[j + 1] if j + 1 < self.n else 0
                if w >> 26 in (9, 0x19, 0xd) and (w >> 16) & 31 == 28 == (w >> 21) & 31 and not (n >> 26 == 0 and n & 63 in (0x38, 0x3c) and (n >> 11) & 31 == 28 == (n >> 16) & 31):
                    v = self._run(max(0, j - 8), j + 1)[0].get(28)
                    if v and not v[1]:
                        seen[v[0] & M64] += 1
            self._gp_value = seen.most_common(1)[0][0] if seen else None
        return self._gp_value

    def _run(self, lo, hi, gp=None):
        """Walk the words lo to hi in order, as if straight-line, keeping each register as a constant plus multiples
        of unknown values. Returns (registers, loads, bounds): loads maps the unknown a load produced to its
        address and width; bounds maps a register's value to the range a `sltiu` allowed. A load from a constant
        address inside the image gives the word stored there."""
        env, loads, bound, fresh = {0: (0, ())}, {}, {}, itertools.count()
        if gp is not None:
            env[28] = (gp, ())

        def get(r):
            return env.get(r) or (0, ((('r', r), 1),))

        def put(r, v):
            if r:
                env[r] = v

        def new(r):
            put(r, (0, ((('f', next(fresh)), 1),)))

        for at in range(lo, hi):
            w = self.words[at]
            op, rs, rt, rd, sa, f = w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31, (w >> 6) & 31, w & 63
            imm = _simm(w)
            if op == 0:
                if f in (0, 0x38, 0x3c):                    # sll, dsll, dsll32
                    n = sa + 32 * (f == 0x3c)
                    put(rd, _shl(get(rt), n))
                elif f in (0x20, 0x21, 0x2c, 0x2d):         # add, addu, dadd, daddu
                    put(rd, _sum(get(rs), get(rt), 1))
                elif f in (0x22, 0x23, 0x2e, 0x2f):         # sub, subu, dsub, dsubu
                    put(rd, _sum(get(rs), get(rt), -1))
                elif f == 0x25 and not rt:                  # or rd, rs, $zero is a move
                    put(rd, get(rs))
                elif f == 0x25 and not rs:
                    put(rd, get(rt))
                elif f == 0x25 and not get(rs)[1] and not get(rt)[1]:
                    put(rd, _lin(get(rs)[0] | get(rt)[0]))
                elif f == 9:
                    for r in CALL_CLOBBERS:
                        new(r)
                elif f not in (8, 0xc, 0xd, 0xf, 0x11, 0x13, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f) and f < 0x30:
                    new(rd)
            elif op in (8, 9, 0x18, 0x19):
                put(rt, _sum(get(rs), _lin(imm), 1))
            elif op == 0xf:
                put(rt, _lin(imm << 16))
            elif op == 0xd and not get(rs)[1]:
                put(rt, _lin(get(rs)[0] | w & 0xffff))
            elif op == 0xb and rs:                          # sltiu: the index register is below an immediate
                v = get(rs)
                if len(v[1]) == 1 and v[1][0][1] == 1:
                    bound[v[1][0][0]] = (-v[0], -v[0] + (w & 0xffff))
                new(rt)
            elif op in (0xa, 0xc, 0xd, 0xe, 0x1a, 0x1b, 0x20, 0x21, 0x22, 0x24, 0x25, 0x26, 0x30, 0x34):
                new(rt)
            elif op in (0x23, 0x27, 0x37) and rt:           # lw, lwu, ld: remember what the loaded value is
                where, size = _sum(get(rs), _lin(imm), 1), 8 if op == 0x37 else 4
                stored = self._stored(where[0], size, op == 0x23) if not where[1] else None
                if stored is None:
                    new(rt)
                    loads[env[rt][1][0][0]] = (where, size)
                else:
                    put(rt, _lin(stored))
            elif op in (0x10, 0x11, 0x12) and rs < 4:
                new(rt)
            elif op == 3 or op == 1 and rt in (0x10, 0x11, 0x12, 0x13):
                for r in CALL_CLOBBERS:
                    new(r)
        return env, loads, bound

    def _stored(self, addr, size, signed):
        """The word the image holds at a constant address, or None when the address is outside it."""
        at = self.img.offset(addr & M64)
        if at is None or at % size or at + size > self.img.size:
            return None
        v = self.words[at // 4] if size == 4 else self.words[at // 4] << 32 | self.words[at // 4 + 1]
        return v - (v >> 31 << 32) if signed and size == 4 and v >> 31 else v

    def _read_table(self, addr, count, width):
        start = self.img.offset(addr)
        out = []
        if start is None or start % width:
            return out
        for k in range(start // 4, min(self.n, start // 4 + min(count, MAX_TABLE) * width // 4), width // 4):
            w = self.words[k] if width == 4 else self.words[k] << 32 | self.words[min(k + 1, self.n - 1)]
            t = self.img.offset(w) if w & 3 == 0 and w > 0x10000 else None
            if t is None or not self.in_code(t):
                break
            out.append(t // 4)
            self.table_words.update(range(k, k + width // 4))
        return out

    def successors(self, i, floor=0):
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
            return [(x, 'table', i) for x in self.table(i, floor)]
        return []

    def reach(self, start, stops):
        """(visited word indexes, [(from, to, how)], strays) for the code the entry word can run. Walking stops at
        any word in stops other than start: that is another entry, reached by the edge reported. It also stops at a
        word that is no instruction (see is_insn), which is listed in strays: the path has left the code."""
        seen, edges, strays, todo = set(), [], set(), [start]
        while todo:
            i = todo.pop()
            if i in seen or i in strays or not 0 <= i < self.n:
                continue
            if not is_insn(self.words[i]):
                strays.add(i)
                continue
            seen.add(i)
            if self.op(i)[0] not in ('seq', 'stop') and i + 1 < self.n:
                seen.add(i + 1)
            for dst, how, src in self.successors(i, start):
                edges.append((src, dst, how))
                if dst not in stops or dst == start:
                    todo.append(dst)
        return seen, edges, strays


def references(flow, starts):
    """{entry word: {how: words that name it}} for the ways code or data outside the flow names an entry: jump (j, as
    in a vector table the walk never enters), call (jal, bal), pointer (a word holding its address) and address (lui
    with addiu or ori building it)."""
    img, words = flow.img, flow.words
    out = defaultdict(lambda: defaultdict(set))
    for i in range(flow.n):
        k, t = flow.op(i)
        if k == 'call' and t in starts:
            out[t]['call'].add(i)
        if k == 'jump' and t in starts:
            out[t]['jump'].add(i)
        w = words[i]
        if w & 3 == 0 and w > 0x10000:
            off = img.offset(w)
            if off is not None and off // 4 in starts:
                out[off // 4]['pointer'].add(i)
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
                out[off // 4]['address'].add(i)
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
    known = {t // 4 for t in tails}
    ref = references(flow, starts)
    out, gone, cut = [], set(), {}
    walked = {x: flow.reach(x, starts) for x, _ in ent}
    live = set().union(*(w[0] for w in walked.values() if not w[2]))
    waiting = {x for x in walked if walked[x][2]}
    grew = True
    while grew:                                             # data pointers and noise name entries too: only code that runs counts
        grew = False
        for x in sorted(waiting):
            named = set().union(*(ref[x].get(how, set()) for how in ('call', 'address')))
            if x not in walked[x][2] and named & live:
                live |= walked[x][0]
                waiting.discard(x)
                grew = True
    for x, xe in ent:                                       # entries whose code runs into data
        if x in waiting:
            out.append(Finding('remove', x, None, 'walking it reaches %s, which is no instruction, and no code that runs calls it' % _hex(flow, [min(walked[x][2])])))
            gone.add(x)
        elif walked[x][2] and x < min(walked[x][2]) < xe and not _text(flow.words[x]):
            cut[x] = min(walked[x][2])
            out.append(Finding('cut', x, cut[x], 'its code ends before %s, which is no instruction' % _hex(flow, [cut[x]])))
    ent = [(s, cut.get(s, e)) for s, e in ent if s not in gone]
    starts = {s for s, _ in ent}
    first = [s for s, _ in ent]
    end = dict(ent)

    def in_entry(w):
        k = bisect.bisect_right(first, w) - 1
        return k >= 0 and w < ent[k][1]
    for how in ('call', 'address'):                         # a jal or address built in data, outside any entry, names nothing
        for x in ref:
            ref[x][how] = {w for w in ref[x][how] if in_entry(w)}
    inbound = defaultdict(lambda: defaultdict(set))         # entry -> how -> source entries
    middle = defaultdict(set)                               # word inside or between entries -> source entries
    reached = {}
    for s, e in ent:
        seen, edges, _ = flow.reach(s, starts)
        reached[s] = seen
        for src, dst, how in edges:
            if s <= src < e and not s <= dst < e:
                if dst in starts:
                    inbound[dst][how].add(s)
                else:
                    middle[dst].add(s)
    owner = {}                                              # entry merged into the entry before it -> that entry

    def own(a):
        while a in owner:
            a = owner[a]
        return a
    def drop(x, xe, why):
        """A remove finding for an entry nothing reaches, or a merge when the entry before it branches into it: the
        entry is the rest of that routine, split off by a stray start."""
        prev = next((e for e in end if end[e] == x and e not in owner), None)
        if prev is not None and any(x < dst < xe and prev in {own(a) for a in srcs} for dst, srcs in middle.items()):
            owner[x], end[prev] = prev, xe
            return Finding('merge', x, prev, 'the entry before it, %s, branches into it and nothing else reaches it' % _hex(flow, [prev]))
        return Finding('remove', x, None, why)
    for x, xe in ent:
        if x in known:
            continue
        ins = inbound[x]
        roots = {how: w for how, w in ((h, ws - flow.table_words) for h, ws in ref.get(x, {}).items()) if w}
        k = dead_head(flow, x, xe)
        if roots and k == xe - x and any(_text(w) for w in flow.words[x:xe] if w):
            out.append(Finding('remove', x, None, 'it holds only text'))
            continue
        srcs = {own(a) for a in set().union(*ins.values())} if ins else set()
        if roots:
            if ins.get('fall'):
                out.append(Finding('tail', x, None, 'entered by fall-through from %s and also called or addressed' % _hex(flow, ins['fall'])))
            continue
        if srcs:
            prev = [e for e in srcs if end[e] == x]
            if len(srcs) == 1 and prev:
                out.append(Finding('merge', x, prev[0], 'only code that reaches it is %s, which ends where it starts' % _hex(flow, srcs)))
                owner[x], end[prev[0]] = prev[0], xe
            else:
                out.append(Finding('tail', x, None, 'reached only from %s' % _hex(flow, srcs)))
            continue
        run = reached[x] if not k else flow.reach(x + k, starts)[0] if x + k < xe else set()
        if not any(flow.op(i)[0] in ('ret', 'stop', 'jump', 'jr', 'goto') for i in run if i < flow.n):
            onto = {dst for _, dst, how in flow.reach(x + k, starts)[1] if how == 'fall' and dst in starts and dst != x and ref[dst].get('jump')} if x + k < xe else set()
            if onto and not k:         # runs on into an entry some jump names (a vector): the first part of that handler
                out.append(Finding('tail', x, None, 'nothing names it and its code runs on into the entry at %s' % _hex(flow, onto)))
                continue
            out.append(drop(x, xe, 'nothing reaches it and no path through it returns, jumps or stops'))
            continue
        saved, loaded = saves_and_restores(flow, run)
        unsaved = (loaded & CALLEE_SAVED) - saved
        if k:
            out.append(Finding('trim', x, x + k, 'nothing reaches it and its first %d word(s) are stack given back or text, not code' % k))
        elif unsaved:
            out.append(drop(x, xe, 'nothing reaches it and it restores %s without saving them' % _regs(unsaved)))
    removed = {f.address for f in out if f.kind == 'remove'}
    for dst, srcs in sorted(middle.items()):
        k = bisect.bisect_right(first, dst) - 1
        if k < 0 or dst >= ent[k][1] or dst == ent[k][0] or ent[k][0] in known or ent[k][0] in removed or {own(a) for a in srcs} == {own(ent[k][0])}:
            continue
        out.append(Finding('split', dst, None, 'inside the entry at %s; also reached from %s' % (_hex(flow, [ent[k][0]]), _hex(flow, srcs))))
    dropped = {f.address for f in out if f.kind in ('remove', 'merge')}
    moved = {f.address: f.into for f in out if f.kind == 'trim'}
    kept = sorted((moved.get(x, x), end[x]) for x in first if x not in dropped)
    for (a, ae), (b, _) in zip(kept, kept[1:]):             # an extent that runs into the entry after it
        if ae > b and not any(f.kind == 'cut' and f.address == a for f in out):
            slot = a < b - 1 and flow.op(b - 1)[0] in ('ret', 'jr', 'jump', 'goto')
            out.append(Finding('cut', a, b, ('the delay slot of its last jump is the first word of the entry at %s' if slot
                                             else 'it runs into the entry at %s') % _hex(flow, [b])))
    return [f._replace(address=f.address * 4, into=None if f.into is None else f.into * 4) for f in sorted(out, key=lambda f: f.address)]


def _hex(flow, words):
    return ', '.join('0x%x' % (flow.img.base + 4 * w) for w in sorted(words))


def _regs(regs):
    return ', '.join('$%d' % r for r in sorted(regs))

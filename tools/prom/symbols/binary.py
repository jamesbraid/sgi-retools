"""Read a flat or ELF MIPS image the way the matcher needs: where the functions start, and for each one the
strings it refers to, the routines it calls and the constants it builds. No disassembly text is produced."""
import struct
from collections import Counter, namedtuple

from . import linked
from .bounds import _text, is_insn

MASK32 = 0xffffffff
BAL_REACH = 1024        # words of a bal's target that may precede its return
MAX_NOPS = 8            # zero words in a row that a routine may hold: more is padding between routines
BAL_WINDOW = 8          # words either side of a bal that must decode for its target to count as a routine
# code: [(lo, hi)] byte offsets, or None for all of it; entry: byte offset a file's header names as where it starts running;
# limit: no routine runs past it; regions: an ELF file's own, replacing the analysis's; bss: the zero region after it
Unit = namedtuple('Unit', 'segment base data code entry limit regions bss', defaults=(None, None, None, None))
Func = namedtuple('Func', 'start size strings calls consts pos tail', defaults=(False,))


def phys(addr):
    """The address with its segment bits dropped, so kseg0, kseg1 and xkphys spellings of one place agree."""
    return addr & 0x1fffffff


class Image:
    """One loaded unit with the lookups the analysis needs."""

    def __init__(self, unit, alone=False):
        self.alone = alone      # a map made from the image alone: finds more routines than a corrections file would
        self.unit = unit
        self.base = unit.base
        self.data = unit.data
        self.words = struct.unpack('>%dI' % (len(unit.data) // 4), unit.data[:len(unit.data) // 4 * 4])
        self.size = len(self.words) * 4
        self._cache = {}
        self._gp = False
        self._flow = None
        self.vectors = None     # byte offset where the vector table at the head of the unit ends, once found
        self.vector_starts = frozenset()    # the table's entry points: routines whatever a corrections file says
        self.vector_slots = ()  # (byte offset, target offset or None) of each j or jal and nop slot of the table's runs of four or more
        self.siblings = ()      # (low 28 bits of base, size) of the other units of the image: calls into them are not this unit's
        self.links = None       # linked.Link of each block that runs at another address, once found (see linked.py)
        self.noncode = ()       # (lo, hi) byte ranges inside the unit that hold no code (an embedded ELF file's headers)

    @property
    def flow(self):
        """The bounds.Flow of the unit, made once."""
        if self._flow is None:
            from .bounds import Flow
            self._flow = Flow(self)
        return self._flow

    @property
    def gp(self):
        """The value the image builds into $gp from constants, or None."""
        if self._gp is False:
            self._gp = self.flow.gp()
        return self._gp

    def got(self, slot, size):
        """The unsigned size-byte word the image holds at address slot ($gp plus an offset), or None outside it."""
        at = self.offset(slot)
        if at is None or at % size or at + size > self.size:
            return None
        w = self.words[at // 4]
        return w if size == 4 else w << 32 | self.words[at // 4 + 1]

    def offset(self, value):
        """Byte offset in the unit of an address value, or None when it is outside."""
        off = (phys(value) - phys(self.base)) & 0x1fffffff
        return off if off < self.size else None

    def locate(self, value):
        """Byte offset in the unit of an address value: where the unit sits, else where a block whose link address the
        unit built as a constant sits in it."""
        off = self.offset(value)
        if off is None:
            for b in self.links or ():
                at = (value - b.link) & M64 if b.link >> 32 else ((value & MASK32) - b.link) & MASK32
                if b.exact and at < b.length:
                    return b.rom + at
        return off

    def offset28(self, target, site=None):
        """Byte offset in the unit of the 28 bits a jal or j holds: where the unit sits, else where a block that runs at
        another address sits in it, for a call from inside that block (site, the call's byte offset)."""
        off = (target - (self.base & 0x0fffffff)) & 0x0fffffff
        if off < self.size:
            return off
        for b in self.links or ():
            at = (target - b.link28) & 0x0fffffff
            if at < b.length and site is not None and b.rom <= site < b.rom + b.length:
                return b.rom + at
        return None

    def block_of(self, off):
        """The linked.Link whose bytes hold byte offset off, or None."""
        return next((b for b in self.links or () if b.rom <= off < b.rom + b.length), None)

    def string_at(self, off):
        """The NUL-terminated printable text at off, else None."""
        if off in self._cache:
            return self._cache[off]
        end = self.data.find(b'\0', off, off + 400)
        text = None
        if end > off and (off == 0 or self.data[off - 1] == 0):
            raw = self.data[off:end]
            if all(32 <= b < 127 or b in (9, 10, 13) for b in raw):
                text = raw.decode('latin-1')
        self._cache[off] = text
        return text


def is_prologue(w):
    """addiu or daddiu sp,sp,-N."""
    return (w >> 16) in (0x27bd, 0x67bd) and w & 0x8000 != 0


def detect_base(words):
    """The load address (low 28 bits, so only the layout of the image) that makes the most jal targets land on
    function prologues, voted from the most-called targets."""
    prologues = [i * 4 for i, w in enumerate(words) if is_prologue(w)]
    calls = Counter((w & 0x3ffffff) << 2 for w in words if w >> 26 == 3)
    votes = Counter()
    for target, _ in calls.most_common(120):
        for off in prologues:
            base = (target - off) & 0x0fffffff
            if base & 0xfff == 0:
                votes[base] += 1
    return votes.most_common(1)[0][0] if votes else None


def _end_of(img, start, limit, starts):
    """Index one past the last word of the function that starts at word index start: its first return (or
    tail jump) that no forward branch or jump inside the function passes."""
    words = img.words
    reach = start
    i = start
    n = min(len(words), limit)
    if start == 0 and img.vectors:
        return img.vectors // 4
    while i < n:
        w = words[i]
        op = w >> 26
        if op in (4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17) or (op == 1 and (w >> 16) & 0x1f in (0, 1, 2, 3)):     # bal and bltzal call, they do not branch
            off = w & 0xffff
            tgt = i + 1 + (off - 0x10000 if off & 0x8000 else off)
            if tgt > reach:
                reach = tgt
        if op == 2:                                  # a forward j to a non-function is a jump inside this one
            off = img.offset28((w & 0x3ffffff) << 2, 4 * i)
            tgt = -1 if off is None else off // 4
            if i < tgt < len(words) and tgt not in starts:
                reach = max(reach, tgt)
                i += 1
                continue
        back = op == 4 and (w >> 21) & 31 == (w >> 16) & 31 and w & 0x8000   # an unconditional branch backwards
        if img.alone and op == 0 and w & 0x3f == 8 and (w >> 21) & 31 != 31:     # jr through a table or an address the code built
            found = img.flow.table(i, start)
            if len(found) > 1 or found and i < found[0] < len(words) and found[0] not in starts:
                reach = max(reach, max(found))
            elif (found or img.flow.vector(i, start)) and i + 2 > reach:
                return i + 2
        if (w == 0x03e00008 or op == 2 or back) and i + 2 > reach:
            return i + 2
        i += 1
        if i in starts and i > start:
            return i
    return n


def find_functions(img, extra_starts=()):
    """Sorted byte offsets where functions start: every jal target inside the code, the given entries, pointers
    into the code that land on a prologue, and the word after each function's end up to the last called one."""
    words = img.words
    code = img.unit.code or [(0, img.size)]
    if img.links is None:
        img.links = []
        img.links = linked.detect(img)

    def in_code(off):
        return off is not None and off % 4 == 0 and any(lo <= off < hi for lo, hi in code) and not any(lo <= off < hi for lo, hi in img.noncode)

    def decodes(i, tgt):
        """True when the words around a bal at i all decode and the code at its target decodes up to a return: a bal
        word in a table or text rarely has code on both sides."""
        if i < BAL_WINDOW or i + BAL_WINDOW >= len(words) or not all(is_insn(w) for w in words[i - BAL_WINDOW:i + BAL_WINDOW + 1]):
            return False
        for k in range(tgt, min(len(words), tgt + BAL_REACH)):
            if not is_insn(words[k]):
                return False
            if words[k] == 0x03e00008:
                return True
        return False

    starts = set()
    for i, w in enumerate(words):
        if w >> 26 == 3:
            tgt = (w & 0x3ffffff) << 2
            off = img.offset28(tgt, 4 * i)
            if in_code(off) and off != 4 * (i + 2):      # a jal to the word after its delay slot only reads the pc
                if (tgt - img.base) & 0x0fffffff >= img.size and not _call_ok(words, i, off):
                    continue            # a call from a block to the block: a word in a table or a delay slot is no routine
                starts.add(off)
    reach = max(starts, default=0) + 0x400               # past the last called routine the words are data or noise
    for i, w in enumerate(words[:reach // 4]):
        if w >> 26 == 1 and (w >> 16) & 0x1f in (0x10, 0x11, 0x12, 0x13):   # bal: a call, unless it only reads the pc
            tgt = i + 1 + _simm(w)
            if not i <= tgt <= i + 2 and 0 <= tgt < len(words) and in_code(4 * tgt) and decodes(i, tgt):
                starts.add(4 * tgt)
    for w in words:                                  # function pointers in data and constant tables
        off = img.offset(w) if w & 3 == 0 and w > 0x10000 else None
        if in_code(off) and is_prologue(words[off // 4]):
            starts.add(off)
    for e in extra_starts:
        if in_code(e):
            starts.add(e)
    starts |= {b.rom for b in img.links if b.how == 'copy' and in_code(b.rom)}     # the copy's source is the entry it jumps to at the link address
    starts |= {b.entry for b in img.links if b.entry is not None and in_code(b.entry)}
    if img.alone and words and (words[0] >> 26 == 2 or 0 not in starts and words[0] >> 26 == 4 and (words[0] >> 21) & 31 == (words[0] >> 16) & 31):
        head = img.offset28((words[0] & 0x3ffffff) << 2) if words[0] >> 26 == 2 else 4 * (1 + _simm(words[0]))
        if head and in_code(head):         # a unit that begins with a jump or branch to its entry has a header or vectors between
            starts.add(head)
    head = img.offset28((words[0] & 0x3ffffff) << 2) if words and words[0] >> 26 == 2 else None
    if head and in_code(head):             # also for a map a corrections file will fix: the CPU enters these, nothing calls them
        slots = [(i, img.offset28((words[i] & 0x3ffffff) << 2)) for i in range(0, head // 4 - 1, 2)
                 if words[i] >> 26 == 2 and words[i + 1] == 0]
        if len(slots) > 1:         # a table of jumps in 8-byte slots, entered by the CPU: one entry, its targets routines
            img.vectors = head
            hit = {t for _, t in slots if t is not None and in_code(t)}
            stubs = {img.offset28((words[t // 4] & 0x3ffffff) << 2) for t in hit if t // 4 + 1 < len(words) and words[t // 4] >> 26 == 2 and words[t // 4 + 1] == 0}
            stubs = {x for x in stubs if x is not None and in_code(x)}      # a stub's jump goes on to the handler
            img.vector_starts = hit | stubs | {0, head}
            img.vector_slots = slot_runs(img, head)
            starts |= hit | {0, head} if img.alone else img.vector_starts      # a map made alone gets the handlers from the checker
    if img.alone:
        starts = {x for x in starts if any(words[x // 4:x // 4 + MAX_NOPS])}         # a call into padding names nothing
    # flow sweep: the word after a function's end starts the next one, up to the last function something calls
    zone = max((o for o in starts), default=0)
    done, swept = set(), set()
    todo = sorted(starts)
    while todo:
        s = todo.pop()
        if s in done:
            continue
        done.add(s)
        e = _end_of(img, s // 4, len(words), {x // 4 for x in starts})
        while e < len(words) and words[e] == 0:
            e += 1
        if e * 4 <= zone + 0x400 and e < len(words) and e * 4 not in starts and in_code(e * 4):
            starts.add(e * 4)
            swept.add(e * 4)
            todo.append(e * 4)
    if img.alone:
        index = {x // 4 for x in starts}      # a table after the last routine's return is no routine: it holds words that are no instruction
        starts -= {x for x in swept if not all(is_insn(w) for w in words[x // 4:_end_of(img, x // 4, len(words), index)])}
        starts |= _unreached(img, starts, in_code)
    return sorted(starts)


MIN_SLOTS = 4           # a run of this many j or jal and nop slots in a row is a vector table; fewer is a header word that decodes so


def slot_runs(img, end):
    """[(byte offset, target offset or None)] of the slots of every run of MIN_SLOTS or more 8-byte j or jal and nop slots
    in [0, end)."""
    words, out, run = img.words, [], []
    for i in range(0, end // 4 - 1, 2):
        if words[i] >> 26 in (2, 3) and words[i + 1] == 0:
            run.append((4 * i, img.offset28((words[i] & 0x3ffffff) << 2, 4 * i)))
            continue
        out += run if len(run) >= MIN_SLOTS else []
        run = []
    return out + (run if len(run) >= MIN_SLOTS else [])


CALL_WINDOW = 4         # words either side of a call into a block that must decode for the call to count


def _call_ok(words, i, off):
    """True when the jal at word i can start a routine at byte offset off of a block: its target is not the delay slot of
    a branch or jump, and the words around the call all decode."""
    w = words[off // 4 - 1] if off >= 4 else 0
    op, f = w >> 26, w & 63
    if op in (2, 3, 4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17) or op == 1 and (w >> 16) & 0x1f in (0, 1, 2, 3, 0x10, 0x11, 0x12, 0x13) or op == 0 and f in (8, 9):
        return False
    return all(is_insn(x) for x in words[max(0, i - CALL_WINDOW):i + CALL_WINDOW + 1])


def _decodes(img, s, starts):
    """The end word index of the routine at word s when its words are all instructions, it ends in a return, a jump or a
    branch back (a loop that never leaves) and no three words in a row read as text, else None."""
    words = img.words
    e = _end_of(img, s, len(words), starts)
    if e - s < 2 or e > len(words) or not all(is_insn(w) for w in words[s:e]) or not (words[e - 2] == 0x03e00008 or words[e - 2] >> 26 == 2 or
                                                                                    words[e - 2] >> 26 == 4 and words[e - 2] & 0x8000):
        return None
    zero = [w == 0 for w in words[s:e]]
    if any(all(zero[k:k + MAX_NOPS]) for k in range(len(zero) - MAX_NOPS + 1)):       # padding decodes as nops
        return None
    return None if any(_text(a) and _text(b) and _text(c) for a, b, c in zip(words[s:e], words[s + 1:e], words[s + 2:e])) else e


def _unreached(img, starts, in_code):
    """Routines nothing calls that sit past the last one something does, or inside an entry that began in data: each
    starts where the one before ends, and after words that are no routine the next prologue that decodes to a return
    starts one. The walk from a start that is data, or from the end of the last routine that decodes, stops at the next
    routine that decodes."""
    words, n = img.words, len(img.words)
    sset = {x // 4 for x in starts}
    ends = {x // 4: _decodes(img, x // 4, sset) for x in starts}
    good = {x for x, e in ends.items() if e is not None}
    found = set()

    def walk(p):
        while p < n and p not in good:
            while p < n and words[p] == 0:
                p += 1
            e = _decodes(img, p, sset | found) if p < n and p not in good and in_code(4 * p) else None
            if e is None:
                p += 1
                while p < n and p not in good and not (is_prologue(words[p]) and in_code(4 * p)):
                    p += 1
                continue
            found.add(p)
            p = e
    tail = max(good, default=None)
    for x in sorted(sset - good) + ([] if tail is None else [ends[tail]]):
        walk(x)
    return {4 * x for x in found}


def _simm(w):
    v = w & 0xffff
    return v - 0x10000 if v & 0x8000 else v


M64 = (1 << 64) - 1
CALLER_SAVED = (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 24, 25)
# R-type function -> how a known operand pair gives a known result
_SHIFTS = {0x00: lambda v, n: (v << n) & MASK32, 0x02: lambda v, n: (v & MASK32) >> n,
           0x38: lambda v, n: (v << n) & M64, 0x3a: lambda v, n: v >> n,
           0x3c: lambda v, n: (v << (n + 32)) & M64, 0x3e: lambda v, n: v >> (n + 32)}
_ALU = {0x2c: lambda a, b: (a + b) & M64, 0x2e: lambda a, b: (a - b) & M64, 0x21: lambda a, b: (a + b) & MASK32, 0x2d: lambda a, b: (a + b) & M64, 0x25: lambda a, b: a | b,
        0x24: lambda a, b: a & b, 0x23: lambda a, b: (a - b) & MASK32, 0x2f: lambda a, b: (a - b) & M64}


def _sx32(v):
    v &= MASK32
    return v | (M64 ^ MASK32) if v & 0x80000000 else v


def analyse(img, starts):
    """Func records for the given sorted starts: the next start (or the end of the code) bounds each one."""
    words = img.words
    sset = {s // 4 for s in starts}
    out = []
    for n, s in enumerate(starts):
        cap = starts[n + 1] // 4 if n + 1 < len(starts) else len(words)
        a = s // 4
        if img.unit.limit and s < img.unit.limit:
            cap = min(cap, img.unit.limit // 4)
        b = _end_of(img, a, cap, sset)
        out.append(_scan(img, a, b))
    return out


def _scan(img, a, b):
    """Walk the function's words once, tracking the 64-bit value each register holds when the code built it
    from immediates, and note the strings, calls and constants that result."""
    words = img.words
    reg = [None] * 32
    reg[0] = 0
    strings, calls, consts, pos = [], [], set(), {}
    clear_at = -1

    def put(r, v, at):
        if r:
            reg[r] = v
            if v is not None:
                _ref(img, v, strings, consts, pos, (at - a) * 4)

    for i in range(a, b):
        w = words[i]
        op = w >> 26
        rs, rt, rd = (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31
        if i == clear_at:
            for r in CALLER_SAVED:
                reg[r] = None
        imm = _simm(w)
        src = reg[rs]
        if op == 0xf:
            if rt:
                reg[rt] = _sx32((w & 0xffff) << 16)
        elif op in (8, 9):
            if src is not None and rt:
                put(rt, _sx32(src + imm), i)
            else:
                _imm(consts, imm, rs)
                if rt:
                    reg[rt] = None
        elif op in (0x18, 0x19):
            if src is not None and rt:
                put(rt, (src + imm) & M64, i)
            else:
                _imm(consts, imm, rs)
                if rt:
                    reg[rt] = None
        elif op in (0xc, 0xd, 0xe):
            u = w & 0xffff
            if src is not None and rt:
                put(rt, src & u if op == 0xc else src | u if op == 0xd else src ^ u, i)
            else:
                _imm(consts, u, rs)
                if rt:
                    reg[rt] = None
        elif op in (0xa, 0xb):
            _imm(consts, imm, rs)
            if rt:
                reg[rt] = None
        elif 0x20 <= op <= 0x2f or op in (0x34, 0x37, 0x3c, 0x3f, 0x31, 0x39):
            if src is not None:
                _ref(img, (src + imm) & M64, strings, consts, pos, (i - a) * 4, load=True)
            if op in (0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x37, 0x1a, 0x1b, 0x34) and rt:
                reg[rt] = None
        elif op == 3:
            tgt = img.offset28((w & 0x3ffffff) << 2, 4 * i)
            calls.append(tgt if tgt is not None else -1)
            pos.setdefault(('c', tgt), (i - a) * 4)
            clear_at = i + 2
        elif op == 0:
            f = w & 63
            if f in _SHIFTS and reg[rt] is not None:
                put(rd, _SHIFTS[f](reg[rt], (w >> 6) & 31), i)
            elif f in _ALU and reg[rs] is not None and reg[rt] is not None:
                put(rd, _ALU[f](reg[rs], reg[rt]), i)
            elif f in _SHIFTS or f in _ALU:
                _clobber(reg, rd)
            elif f == 9:
                clear_at = i + 2
                _clobber(reg, rd)
            elif f not in (8, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0xc, 0xd, 0x11, 0x13):
                _clobber(reg, rd)
        elif op in (1, 4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17, 0x10, 0x11, 0x12, 0x13):
            pass
        elif rt:
            reg[rt] = None
    return Func(a * 4, (b - a) * 4, tuple(strings), tuple(calls), frozenset(consts), pos)


def _clobber(reg, r):
    if r:
        reg[r] = None


def _imm(consts, imm, rs):
    if rs != 29:
        v = imm & MASK32
        if abs(imm) >= 0x100:
            consts.add(v)


def _ref(img, val, strings, consts, pos, at, load=False):
    """A register that holds val: a string of the image or a constant (addresses of anything else are dropped)."""
    v32 = val & MASK32
    hi = val >> 32
    address_like = (hi in (0, 0xffffffff) and (v32 >= 0x80000000 or 0x100000 <= v32 < 0x20000000)) or hi >> 30 in (2, 3)
    off = img.offset(val) if address_like else None
    if off is None:
        if hi in (0, 0xffffffff) and abs(v32 if v32 < 1 << 31 else v32 - (1 << 32)) >= 0x100:
            consts.add(v32)
        return
    text = None if load else img.string_at(off)
    if text is not None:
        strings.append((off, text))
        pos.setdefault(('s', text), at)

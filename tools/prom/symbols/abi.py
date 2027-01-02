"""What each routine's instructions say about its calling convention: argument registers read before written,
whether it returns a value, whether it is variadic. Backward liveness over bounds.py's walk, delay slots included,
with callee arity iterated to a fixed point. This is evidence, not a prototype: protos.py compares against it."""
from collections import defaultdict

from .bounds import Flow, SP, RA, _simm

ABIS = {
    # argument registers; where stack arguments start above the routine's frame; bytes per stack slot;
    # whether the caller reserves home slots for the register arguments (o32 does, n32 does not)
    'o32': {'regs': (4, 5, 6, 7), 'stack': 16, 'slot': 4, 'home': True},
    'n32': {'regs': tuple(range(4, 12)), 'stack': 0, 'slot': 8, 'home': False},
}
V0, V1 = 2, 3
CLOBBERED = frozenset({1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 24, 25, 31})     # a call may change these
NOT_ARGS = frozenset(range(16, 24)) | {0, 26, 27, 28, 29, 30, 31}       # saved, zero, kernel, gp, sp, fp, ra
MAX_ROUNDS = 40


# The loads and stores, whose rs field is a memory address.
MEMORY_OPS = frozenset({0x1a, 0x1b, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e,
                        0x30, 0x31, 0x34, 0x35, 0x37, 0x38, 0x39, 0x3c, 0x3d, 0x3f})


# Bytes a plain load or store moves (the partial ones, lwl and its kin, are left out), and the pointer each makes.
ACCESS = {0x20: 1, 0x24: 1, 0x28: 1, 0x21: 2, 0x25: 2, 0x29: 2, 0x23: 4, 0x27: 4, 0x2b: 4, 0x37: 8, 0x3f: 8}
ELEMENTS = {1: 'unsigned char', 2: 'unsigned short', 4: 'unsigned int', 8: 'unsigned long long'}


# What an instruction does with a register's width, for the 64-bit ABIs. The low 32 bits are all these read ...
W32_SPECIAL = frozenset({0, 2, 3, 4, 6, 7, 0x18, 0x19, 0x1a, 0x1b, 0x20, 0x21, 0x22, 0x23})
# ... these read all 64 (doubleword arithmetic and shifts, jumps through the register) ...
WIDE_SPECIAL = frozenset({8, 9, 0x14, 0x16, 0x17, 0x1c, 0x1d, 0x1e, 0x1f, 0x2c, 0x2d, 0x2e, 0x2f, 0x38, 0x3a, 0x3b, 0x3c, 0x3e, 0x3f})
STORES = {0x28: 'w32', 0x29: 'w32', 0x2b: 'w32', 0x2a: 'w32', 0x2e: 'w32', 0x38: 'w32', 0x3f: 'wide', 0x2c: 'wide', 0x2d: 'wide', 0x3c: 'wide'}
# ... and what leaves a value that is a sign-extended 32-bit one
INT_SPECIAL = frozenset({0, 2, 3, 4, 6, 7, 0x20, 0x21, 0x22, 0x23, 0x2a, 0x2b})
INT_OPS = frozenset({8, 9, 0xa, 0xb, 0xc, 0xf, 0x20, 0x21, 0x23, 0x24, 0x25})


def use_kind(w, reg):
    """'w32', 'wide', 'compare' or 'neutral' for what the instruction w does with the value in reg, which it reads."""
    op, rs, rt = w >> 26, (w >> 21) & 31, (w >> 16) & 31
    if op in (1, 4, 5, 6, 7, 0xa, 0xb, 0x14, 0x15, 0x16, 0x17):
        return 'compare'            # a branch, a set-less-than or a trap tests the whole register
    if op == 0:
        f = w & 63
        if f in (0x2a, 0x2b) or 0x30 <= f <= 0x36 or f in (0xa, 0xb) and rt == reg:
            return 'compare'
        if f in (0, 2, 3):
            return 'w32'
        if f in (4, 6, 7):
            return 'w32' if rt == reg else 'neutral'
        if f in (0x14, 0x16, 0x17):
            return 'wide' if rt == reg else 'neutral'
        return 'w32' if f in W32_SPECIAL else 'wide' if f in WIDE_SPECIAL else 'neutral'
    if op in (8, 9):
        return 'w32'
    if op in (0x18, 0x19):
        return 'wide'
    if op in STORES:
        return STORES[op] if rt == reg and rs != reg else 'wide'        # the value stored, else the base of the address
    if op in (0x1a, 0x1b, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x39, 0x3d):
        return 'wide'               # the base of a load, store or cache operation: an address
    if op in (0x10, 0x11, 0x12) and rs in (4, 5, 6):
        return 'wide' if rs == 5 else 'w32' if rs == 4 else 'neutral'
    return 'neutral'


def produces_int(w):
    """True when the instruction w leaves a sign-extended 32-bit value in its target register."""
    op, rs, f = w >> 26, (w >> 21) & 31, w & 63
    if op == 0:
        return f in INT_SPECIAL or f in (0x21, 0x25, 0x2d) and rs == 0 == (w >> 16) & 31     # move zero
    if op == 0xd:
        return rs == 0              # a small constant; ori on another register may not stay 32 bits
    if op in (0x10, 0x11):
        return rs == 0              # mfc0, mfc1
    return op in INT_OPS


def bit(r):
    return 1 << r if r else 0


def mask(*regs):
    m = 0
    for r in regs:
        m |= bit(r)
    return m


CLOBBER_MASK = mask(*CLOBBERED)


def seq(a, b):
    """The effect of a then b: what the pair reads from before it, and what it writes. An effect is (uses, defs)."""
    return (a[0] | (b[0] & ~a[1]), a[1] | b[1])


def effect(w):
    """(uses, defs) of one instruction, general registers only. A conditional write (movz, movn, movf, movt) reads
    its target and does not define it. A partial load (lwl, lwr, ldl, ldr) defines its target without reading it,
    since the pair that completes a load comes in either order."""
    op, rs, rt, rd = w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31
    if op == 0:
        f = w & 63
        if f in (0, 2, 3, 0x38, 0x3a, 0x3b, 0x3c, 0x3e, 0x3f):
            return mask(rt), mask(rd)
        if f in (4, 6, 7, 0x14, 0x16, 0x17, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f):
            return mask(rs, rt), mask(rd)
        if f in (0xa, 0xb):
            return mask(rs, rt, rd), 0
        if f == 1:
            return mask(rs, rd), 0
        if f in (8, 0x11, 0x13):
            return mask(rs), 0
        if f == 9:
            return mask(rs), mask(rd)
        if f in (0x10, 0x12):
            return 0, mask(rd)
        if f in (0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f) or 0x30 <= f <= 0x36:
            return mask(rs, rt), 0
        return 0, 0
    if op == 1:
        return mask(rs), mask(RA) if rt in (0x10, 0x11, 0x12, 0x13) else 0
    if op == 3:
        return 0, mask(RA)
    if op in (4, 5, 0x14, 0x15):
        return mask(rs, rt), 0
    if op in (6, 7, 0x16, 0x17):
        return mask(rs), 0
    if op in (8, 9, 0xa, 0xb, 0xc, 0xd, 0xe, 0x18, 0x19):
        return mask(rs), mask(rt)
    if op == 0xf:
        return 0, mask(rt)
    if op in (0x10, 0x11, 0x12):
        if rs in (0, 1, 2):
            return 0, mask(rt)
        if rs in (4, 5, 6):
            return mask(rt), 0
        return 0, 0
    if op == 0x13:
        return (mask(rs, rt), 0) if w & 63 in (0, 1, 8, 9, 0xf) else (0, 0)
    if op in (0x1a, 0x1b, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x30, 0x34, 0x37):
        return mask(rs), mask(rt)
    if op in (0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x3f):
        return mask(rs, rt), 0
    if op in (0x38, 0x3c):
        return mask(rs, rt), mask(rt)
    if op in (0x2f, 0x31, 0x32, 0x33, 0x35, 0x36, 0x39, 0x3a, 0x3d, 0x3e):
        return mask(rs), 0
    if op == 0x1c:
        return mask(rs, rt), mask(rd)
    return 0, 0


def likely(w):
    """True for a branch that annuls its delay slot when it is not taken."""
    op, rt = w >> 26, (w >> 16) & 31
    return op in (0x14, 0x15, 0x16, 0x17) or op == 1 and rt in (2, 3, 0x12, 0x13) or \
        op in (0x10, 0x11, 0x12) and (w >> 21) & 31 == 8 and rt & 2 != 0


def detect(words):
    """'o32' or 'n32' from how the code saves its return address: a word store is o32, a doubleword store n32."""
    sw = sum(1 for w in words if w >> 16 == 0xafbf)         # sw ra,N(sp)
    sd = sum(1 for w in words if w >> 16 == 0xffbf)         # sd ra,N(sp)
    return 'n32' if sd > 2 * sw else 'o32'


class Routine:
    """The graph of one routine: a node per instruction that starts an execution step, with delay slots folded in.
    nodes[i] = (own effect, [(successor word index, effect on the edge)], call) where call is ('call', target or
    None) when the routine calls, or ('tail', target) when it jumps into another entry."""

    def __init__(self, flow, start, end, starts, spill=frozenset()):
        self.start, self.end, self.spill = start, end, spill
        self.nodes, self.exits = {}, []
        self.delay, self.annulled = set(), set()        # nodes whose next word is their delay slot; likely branches
        self.opaque = self.indirect = self.escapes = 0
        self.leaves = set()     # returns and jumps to nowhere known
        self.calls, self.tails = [], []
        self._build(flow, starts)

    def eff(self, flow, i):
        return (0, 0) if i in self.spill or i >= flow.n else effect(flow.words[i])

    def _build(self, flow, starts):
        todo, seen = [self.start], set()
        while todo:
            i = todo.pop()
            if i in seen:
                continue
            seen.add(i)
            if not self.start <= i < self.end or i >= flow.n:
                self.escapes += 1
                continue
            kind, tgt = flow.op(i)
            e, d = self.eff(flow, i), self.eff(flow, i + 1)
            if kind not in ('seq', 'stop'):
                self.delay.add(i)
            if kind == 'seq':
                self.nodes[i] = (e, [(i + 1, (0, 0))], None)
                todo.append(i + 1)
            elif kind == 'stop':
                self.nodes[i] = (e, [], None)
            elif kind == 'branch':
                if likely(flow.words[i]):
                    self.annulled.add(i)
                    self.nodes[i] = (e, [(tgt, d), (i + 2, (0, 0))], None)
                else:
                    self.nodes[i] = (seq(e, d), [(tgt, (0, 0)), (i + 2, (0, 0))], None)
                todo += [tgt, i + 2]
            elif kind == 'goto':
                self.nodes[i] = (seq(e, d), [(tgt, (0, 0))], None)
                todo.append(tgt)
            elif kind == 'ret':
                self.nodes[i] = (seq(e, d), [], None)
                self.exits.append(i)
                self.leaves.add(i)
            elif kind == 'jump':
                if tgt is not None and tgt in starts and tgt != self.start:
                    self.nodes[i] = (seq(e, d), [], ('tail', tgt))
                    self.exits.append(i)
                    self.tails.append((i, tgt))
                elif tgt is not None:
                    self.nodes[i] = (seq(e, d), [(tgt, (0, 0))], None)
                    todo.append(tgt)
                else:
                    self.nodes[i] = (seq(e, d), [], None)
                    self.opaque += 1
                    self.leaves.add(i)
            elif kind == 'jr':
                cases = flow.table(i)
                self.nodes[i] = (seq(e, d), [(c, (0, 0)) for c in cases], None)
                todo += cases
                self.opaque += not cases
                if not cases:
                    self.leaves.add(i)
            else:                                           # call or icall: returns to the word after the delay slot
                tgt = tgt if kind == 'call' else None
                self.indirect += kind == 'icall'
                self.nodes[i] = (seq(e, d), [(i + 2, (0, 0))], ('call', tgt))
                self.calls.append((i, tgt))
                todo.append(i + 2)

    def liveness(self, arity, regs, ret=0):
        """{node: registers live on entry to it}, iterated to a fixed point. A return reads the registers in ret: none
        unless the routine is known to hand a result to its caller in them."""
        live = dict.fromkeys(self.nodes, 0)
        order = sorted(self.nodes, reverse=True)
        leaves = {i for i in self.exits if not self.nodes[i][2]}
        changed = True
        while changed:
            changed = False
            for i in order:
                eff, succ, call = self.nodes[i]
                out = ret if i in leaves else 0
                for t, x in succ:
                    out |= x[0] | (live.get(t, 0) & ~x[1])
                if call:
                    uses = mask(*regs[:arity.get(call[1], 0)]) if call[1] is not None else 0
                    out = uses | (out & ~CLOBBER_MASK)
                new = eff[0] | (out & ~eff[1])
                if new != live[i]:
                    live[i], changed = new, True
        return live

    def written(self, reg):
        """{return: (level, callees)} for how reg was set on the worst path: 3 written and unread since (a returned
        value), 2 written then read (scratch), 1 by a call (its callees, None if indirect), 0 not set."""
        state, todo = {self.start: (0, frozenset())}, [self.start]
        out = {}
        none = frozenset()
        while todo:
            i = todo.pop()
            eff, succ, call = self.nodes[i]
            level, calls = state[i]
            if eff[0] & bit(reg) and level == 3:
                level = 2
            after = (1, frozenset([call[1]])) if call else (3, none) if eff[1] & bit(reg) else (level, calls if level == 1 else none)
            if i in self.exits:
                out[i] = after
            for t, x in succ:
                s = (3, none) if x[1] & bit(reg) else (2, none) if x[0] & bit(reg) and after[0] == 3 else after
                if t not in self.nodes:                 # leaves the routine for a shared tail: its callee's business
                    out[-t - 1] = (1, frozenset([None]))
                elif t not in state:
                    state[t] = s
                    todo.append(t)
                elif s[0] < state[t][0] or s[0] == state[t][0] == 1 and not s[1] <= state[t][1]:
                    state[t] = (s[0], s[1] | state[t][1] if s[0] == 1 else none)
                    todo.append(t)
        return out


    def _words(self, flow, i):
        """The word indexes a node runs, in order: the instruction and, when it has one, its delay slot."""
        return [j for j in ((i, i + 1) if i in self.delay else (i,)) if j < flow.n and j not in self.spill]

    def flow_kinds(self, flow, seeds, arity, regs, bits):
        """[set of use kinds] for each of bits values that start in registers. seeds is {node: {register: bit mask over the values}}: the
        values that sit in registers when the node starts. A value is followed through the registers that copy it whole
        (or, and, xor, nor, ori, xori, a conditional move) and through the ones a call keeps; a result of a word
        instruction, a load or a constant is a new value. Kinds: 'w32' a consumer of the low 32 bits, 'wide' one that
        takes all 64, 'compare' a test of the whole register, 'neutral' one that does not say (logic), 'pass' a call
        that may take it or a return that hands it on in v0 or v1. A copy's 'w32' and 'neutral' uses do not count."""
        kinds, full = [set() for _ in range(bits)], (1 << bits) - 1

        def note(m, kind):      # bit n is value n itself, bit n + bits a copy of it: a copy can only rule out an int
            for n in range(2 * bits):
                if m >> n & 1 and (n < bits or kind in ('wide', 'compare', 'pass')):
                    kinds[n % bits].add(kind)

        def copy(m):
            return ((m | m >> bits) & full) << bits
        state, todo = {i: dict(r) for i, r in seeds.items()}, list(seeds)
        while todo:
            i = todo.pop()
            if i not in self.nodes:
                continue
            cur = dict(state[i])
            for j in self._words(flow, i):
                w = flow.words[j]
                u, d = effect(w)
                op, rs, rt, rd = w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31
                for r in [r for r in cur if u >> r & 1]:
                    note(cur[r], use_kind(w, r))
                if not d or j == i + 1 and i in self.annulled:
                    continue
                if op == 0 and w & 63 in (0x24, 0x25, 0x26, 0x27):
                    new = copy(cur.get(rs, 0) | cur.get(rt, 0))
                elif op == 0 and w & 63 in (0xa, 0xb):
                    new = copy(cur.get(rs, 0) | cur.get(rd, 0))
                elif op in (0xd, 0xe):
                    new = copy(cur.get(rs, 0))
                else:
                    new = 0
                for r in range(32):
                    if d >> r & 1:
                        if new and r:
                            cur[r] = new
                        else:
                            cur.pop(r, None)
            call = self.nodes[i][2]
            if call:
                n = len(regs) if call[1] is None else min(arity.get(call[1], 0), len(regs))
                for r in regs[:n]:
                    note(cur.get(r, 0), 'pass')
                if call[0] == 'call':
                    cur = {r: m for r, m in cur.items() if not CLOBBER_MASK >> r & 1}
            if i in self.exits:
                for r in (V0, V1):
                    note(cur.get(r, 0), 'pass')
            for t, _ in self.nodes[i][1]:
                old = state.get(t)
                if old is None:
                    state[t] = dict(cur)
                    todo.append(t)
                    continue
                grew = False
                for r, m in cur.items():
                    if m | old.get(r, 0) != old.get(r, 0):
                        old[r] = old.get(r, 0) | m
                        grew = True
                if grew:
                    todo.append(t)
        return kinds

    def arg_kinds(self, flow, regs, arity):
        """[set of use kinds] of each argument register's value on entry (see flow_kinds), for the arity[start] arguments."""
        n = min(arity[self.start], len(regs))
        return self.flow_kinds(flow, {self.start: {regs[k]: 1 << k for k in range(n)}}, arity, regs, n)

    def base_args(self, flow, regs, arity):
        """{argument index: element type or None} of the registers that are the base of a load or store while, on every
        path there, they still hold their value on entry. The element is one scalar's type when every such access is at
        offset 0 with one width and the value is used for nothing else."""
        seen = defaultdict(set)     # register: (width, offset) of its accesses, or 'other' for a use that says more

        def walk(i, live, found):
            """(registers still unwritten after node i, after its annulled slot)"""
            slot = live
            for j in self._words(flow, i):
                w = flow.words[j]
                op, rs = w >> 26, (w >> 21) & 31
                annulled = j == i + 1 and i in self.annulled
                if op in MEMORY_OPS and live >> rs & 1:
                    found.add(rs)
                    seen[rs].add((ACCESS.get(op), _simm(w)))
                compare = op in (1, 4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17) or op == 0 and w & 63 in (0x2a, 0x2b)
                used = effect(w)[0] & live & ~(bit(rs) if op in MEMORY_OPS else 0)
                if used and not compare:
                    for r in regs:
                        if used >> r & 1:
                            seen[r].add('other')
                if annulled:
                    slot = live & ~effect(w)[1]
                else:
                    live &= ~effect(w)[1]
                    slot = live
            call = self.nodes[i][2]
            if call:
                for r in regs[:arity.get(call[1], 0)]:
                    if live >> r & 1:
                        seen[r].add('other')
            if call and call[0] == 'call':
                live &= ~CLOBBER_MASK
                slot = live
            return live, slot
        state, todo = {self.start: mask(*regs)}, [self.start]
        while todo:
            i = todo.pop()
            live, slot = walk(i, state[i], set())
            for n, (t, _) in enumerate(self.nodes[i][1]):
                if t not in self.nodes:
                    continue
                new = slot if i in self.annulled and n == 0 else live       # a likely branch runs its slot when taken
                new &= state.get(t, new)
                if state.get(t) != new:
                    state[t] = new
                    todo.append(t)
        found = set()
        for i, live in state.items():
            walk(i, live, found)
        def element(uses):
            widths = {u[0] for u in uses if u != 'other'}
            alone = 'other' not in uses and all(u[1] == 0 for u in uses) and len(widths) == 1
            return ELEMENTS.get(next(iter(widths))) if alone else None
        return {k: element(seen[r]) for k, r in enumerate(regs) if r in found}

    def only_saves(self, flow, r):
        """True when every instruction that reads register r stores it: a register save, as setjmp's, takes no argument."""
        reads = [flow.words[j] for i in self.nodes for j in self._words(flow, i) if effect(flow.words[j])[0] & bit(r)]
        return all(w >> 26 in (0x2b, 0x3f) and (w >> 16) & 31 == r != (w >> 21) & 31 for w in reads)

    def result_kinds(self, flow, node, arity, regs):
        """The use kinds of the value a call at node leaves in v0, followed to where v0 is rewritten."""
        out = set()
        for t, _ in self.nodes[node][1]:
            out |= self.flow_kinds(flow, {t: {V0: 1}}, arity, regs, 1)[0]
        return out

    def v0_defs(self, flow):
        """The ways v0 can hold its value at a return: a set of word indexes of the instructions that write it, ('call', target
        or None) for a callee's result, and None for a path that never sets it. Each way is a bit of a mask while it spreads."""
        ways = {}

        def way(x):
            return 1 << ways.setdefault(x, len(ways))
        out, state, order, changed = 0, {self.start: way(None)}, sorted(self.nodes), True
        while changed:             # passes in address order until nothing grows: a few, however long the routine
            changed = False
            for i in order:
                if i not in state:
                    continue
                have = state[i]
                call = self.nodes[i][2]
                for j in self._words(flow, i):
                    if effect(flow.words[j])[1] & bit(V0) and not (j == i + 1 and i in self.annulled):
                        have = way(j)
                if call and call[0] == 'call':
                    have = way(('call', call[1]))
                if call and call[0] == 'tail':
                    out |= way(('call', call[1]))
                elif i in self.exits:
                    out |= have
                for t, x in self.nodes[i][1]:
                    new = (way(i + 1) if x[1] & bit(V0) else have) | state.get(t, 0)
                    if t in self.nodes and new != state.get(t):
                        state[t], changed = new, True
        return {x for x, k in ways.items() if out >> k & 1}


def frame_size(flow, start, end):
    """Bytes the routine takes off the stack in its first straight-line words (up to a branch or call), 0 when it takes none."""
    for i in range(start, min(end, start + 32, flow.n)):
        w = flow.words[i]
        if w >> 26 in (9, 0x19) and (w >> 21) & 31 == SP == (w >> 16) & 31 and w & 0x8000:
            return -_simm(w)
        if flow.op(i)[0] != 'seq':
            break
    return 0


def stack_use(flow, start, end, frame, abi):
    """(stack argument slots read, home slots stored to by the register that belongs there, home slots loaded back,
    whether the address of the home area is taken). A slot is a word (o32) or doubleword (n32) argument."""
    regs, first, slot = abi['regs'], abi['stack'] + frame, abi['slot']
    top, stored, loaded, taken, spills = 0, set(), set(), False, set()
    for i in range(start, min(end, flow.n)):
        w = flow.words[i]
        op, rs, rt = w >> 26, (w >> 21) & 31, (w >> 16) & 31
        if rs != SP:
            continue
        off = _simm(w)
        home = abi['home'] and frame <= off < frame + 16
        if op in (0x20, 0x21, 0x23, 0x24, 0x25, 0x27, 0x37, 0x1a, 0x1b) and off >= first:
            top = max(top, (off - first) // slot + 1)
        if op in (0x2b, 0x3f, 0x29, 0x28) and home and rt in regs and regs.index(rt) == (off - frame) // 4:
            stored.add(regs.index(rt))
            spills.add(i)
        elif op in (0x23, 0x37, 0x21, 0x25, 0x20, 0x24) and home:
            loaded.add((off - frame) // 4)
        elif op in (9, 0x19) and home and rt != SP:
            taken = True
    if not abi['home']:
        stored, loaded, taken, spills = save_area(flow, start, end, frame, abi)
    return top, stored, loaded, taken, frozenset(spills)


def save_area(flow, start, end, frame, abi):
    """The register save area of a variable-argument routine where the caller reserves no home slots (n32, n64): the
    callee stores the argument registers k..last to consecutive slots of its own frame and passes the address of the
    first one on. (stored indexes, loaded indexes, whether that address is taken, store instructions)"""
    regs, slot = abi['regs'], abi['slot']
    stores = defaultdict(dict)                  # base offset -> {register index: instruction}
    taken = set()
    for i in range(start, min(end, flow.n)):
        w = flow.words[i]
        op, rs, rt = w >> 26, (w >> 21) & 31, (w >> 16) & 31
        if rs != SP:
            continue
        if op in (0x2b, 0x3f) and rt in regs and 0 <= _simm(w) < frame:
            k = regs.index(rt)
            stores[_simm(w) - slot * k].setdefault(k, i)
        elif op in (9, 0x19) and rt != SP:
            taken.add(_simm(w))
    for base, got in sorted(stores.items()):
        run = [k for k in range(len(regs)) if all(j in got for j in range(k, len(regs)))]
        if run and run[0] < len(regs) - 1 and any(base + slot * k in taken for k in range(run[0], len(regs))):
            spill = range(run[0], len(regs))
            return set(spill), set(), True, {got[k] for k in spill}
    return set(), set(), False, set()


def highest(mask_, regs):
    n = 0
    for k, r in enumerate(regs):
        if mask_ & bit(r):
            n = k + 1
    return n


def _propagate(graphs, live, written, callers, readers, arity, regs):
    """Count the callers that read v0 and v1 once the routines that return a value are known to hand it on: a routine
    that returns a value leaves v0 live at its returns, and at a jump into another routine, so the routine it calls
    or jumps to last is read too. Adds to readers [v0 counts, v1 counts], changes live of the routines that return a value,
    and returns [the set returning v0, the set returning v1]. A routine returns a register when its own code leaves
    a value in it for the return, or a caller reads it and something writes it first."""
    def value(s, k):        # also unsure: a caller reads a result that some path leaves unset, so it is typed as a value
        return (written[s][k] == 3 and not k) or readers[k][s] > 0
    kept = [set(), set()]
    counted = {(s, i, j): True for s, g in graphs.items() for i, tgt in g.calls for j, reg in enumerate((V0, V1)) if live[s].get(i + 2, 0) & bit(reg)}
    todo = [(s, k) for s in graphs for k in (0, 1) if value(s, k)]
    while todo:
        s, k = todo.pop()
        if s in kept[k]:
            continue
        kept[k].add(s)
        g = graphs[s]
        mask_ = sum(bit((V0, V1)[j]) for j in (0, 1) if s in kept[j])
        live[s] = g.liveness(arity, regs, mask_)
        for i, tgt in g.calls:
            if tgt not in graphs:
                continue
            for j, reg in enumerate((V0, V1)):
                if live[s].get(i + 2, 0) & bit(reg) and not counted.get((s, i, j)):
                    counted[(s, i, j)] = True
                    readers[j][tgt] += 1
                    todo.append((tgt, j))
        for i, tgt in g.tails:
            if tgt in graphs and (s, i, k) not in counted and not g.nodes[i][0][1] & bit((V0, V1)[k]):
                counted[(s, i, k)] = True
                readers[k][tgt] += 1
                todo.append((tgt, k))
    return kept


def _returning(graphs):
    """The routines with a path back to their caller. A call to one without such a path ends the caller's path too, and a
    jump or a run into another routine returns only if that one does."""
    back, grew = set(), True
    while grew:
        grew = False
        for s, g in graphs.items():
            todo, seen = [s] if s not in back else [], set()
            while todo:
                i = todo.pop()
                if i in seen:
                    continue
                seen.add(i)
                if i in g.nodes:
                    _, succ, call = g.nodes[i]
                    kind, tgt = call or (None, None)
                    if i in g.leaves or kind == 'tail' and (tgt not in graphs or tgt in back):
                        break
                    if not (kind == 'call' and tgt in graphs and tgt not in back):
                        todo += [t for t, _ in succ]
                elif i not in graphs or i in back:      # code the map does not have, or a routine that returns
                    break
            else:
                continue
            back.add(s)
            grew = True
    return back


def analyse(img, entries, abi=None, tails=()):
    """{entry word index: evidence dict} for entries [(byte offset, byte size)] of a unit, and the ABI used. tails
    are the byte offsets of entries that are fragments of another routine: with no prologue their frame is unknown,
    so their stack reads say nothing about arguments."""
    flow = Flow(img)
    abi = abi or detect(flow.words)
    spec = ABIS[abi]
    regs = spec['regs']
    ents = sorted((s // 4, (s + z) // 4) for s, z in entries)
    starts = {s for s, _ in ents}
    from . import jumptables
    flow.learn(ents, starts, jumptables.blocks([(lo, hi, lo in {t // 4 for t in tails}) for lo, hi in ents]))
    frames = {s: frame_size(flow, s, e) for s, e in ents}
    fragment = {t // 4 for t in tails}
    stack = {s: stack_use(flow, s, e, frames[s], spec) if s not in fragment else (0, set(), set(), False, frozenset())
             for s, e in ents}
    # a variadic routine stores every argument register to its home slot; that store is not a use of the argument
    graphs = {s: Routine(flow, s, e, starts, stack[s][4]) for s, e in ents}
    reloaded = {s: max((k + 1 for k in stack[s][2] if k < len(regs)), default=0) for s in graphs}
    arity = defaultdict(int)
    for _ in range(MAX_ROUNDS):
        grew = False
        for s, g in graphs.items():
            n = max(highest(g.liveness(arity, regs).get(s, 0), regs), reloaded[s])
            if n > arity[s]:
                arity[s], grew = n, True
        if not grew:
            break
    live = {s: g.liveness(arity, regs) for s, g in graphs.items()}
    wanted = {s: x.get(s, 0) for s, x in live.items()}      # what the routine reads on entry, before a returned value keeps v0 alive
    written = {s: [min((x[0] for x in g.written(reg).values()), default=0) for reg in (V0, V1)] for s, g in graphs.items()}
    callers, readers, calls = defaultdict(int), [defaultdict(int), defaultdict(int)], {}
    for s, g in graphs.items():
        for i, tgt in g.calls:
            if tgt in graphs:
                callers[tgt] += 1
                for k, reg in enumerate((V0, V1)):
                    readers[k][tgt] += bool(live[s].get(i + 2, 0) & bit(reg))
        for i, tgt in g.tails:
            callers[tgt] += 1
    back = _returning(graphs)
    direct = dict(readers[0])           # jal callers that read v0 themselves, before returns are made to keep it live
    returning = _propagate(graphs, live, written, callers, readers, arity, regs)
    out, callees = {}, {}
    for s, g in graphs.items():
        top, stored, loaded, taken, spills = stack[s]
        entry = wanted[s]
        bases = g.base_args(flow, regs, arity)
        everything = Routine(flow, s, g.end, starts).liveness(arity, regs).get(s, 0) if spills else entry
        spilled = sorted(k for k in stored if not entry & bit(regs[k]) and k not in loaded)
        evidence = {
            'args': highest(everything, regs), 'args_used': arity[s], 'stack_args': top, 'arg_ptr': sorted(bases), 'arg_elem': bases,
            'spilled_only': spilled, 'home_address_taken': taken,
            'varargs': bool(spec['home'] and (2 in spilled and 3 in spilled and taken or {1, 2, 3} <= set(spilled))
                            or not spec['home'] and taken and spilled),
            'other_regs': sorted(x for x in range(1, 26) if entry & bit(x) and x not in regs and x not in NOT_ARGS
                                 and not g.only_saves(flow, x)),
            'callers': callers[s], 'callers_read_v0': readers[0][s], 'callers_read_v1': readers[1][s], 'indirect_calls': g.indirect, 'unresolved': g.opaque,
            'frame': frames[s], 'fragment': s in fragment, 'never_returns': s not in back, 'jal_reads_v0': direct.get(s, 0),
        }
        for reg, name in ((V0, 'v0'), (V1, 'v1')):
            exits = list(g.written(reg).values())
            level = written[s][reg == V1]
            evidence[name] = ('none', 'call', 'read', 'own')[level]
            if name == 'v0' and level == 1:
                calls[s] = set().union(*(x[1] for x in exits if x[0] == 1))
        if abi == 'n32':
            evidence['arg_int'] = [_int_arg(k) for k in g.arg_kinds(flow, regs, arity)]
            defs = g.v0_defs(flow)
            evidence['ret_int'] = bool(defs) and all(d is not None and (produces_int(flow.words[d]) if isinstance(d, int) else d[1] is not None)
                                                     for d in defs)
            callees[s] = {d[1] for d in defs if isinstance(d, tuple) and d[1] is not None}
        out[s] = evidence
    resolve(out, calls)
    if abi == 'n32':
        _wide_results(flow, graphs, out, callees, arity, regs)
    for _ in range(MAX_ROUNDS):         # a result that is a callee's is an int when every callee's is; an unknown callee's is not
        moved = False
        for s, targets in callees.items():
            if out[s]['ret_int'] and not all(t in out and out[t].get('ret_int') for t in targets):
                out[s]['ret_int'], moved = False, True
        if not moved:
            break
    return out, abi


def _wide_results(flow, graphs, out, callees, arity, regs):
    """Make long the result of a routine whose caller takes v0 as a 64-bit value, and of the routines whose result it
    returns on: a caller's doubleword use of an int result leaves the decompiler a half it has no value for."""
    wide = set()
    for s, g in graphs.items():
        for i, tgt in g.calls:
            if tgt in out and out[tgt].get('ret_int') and tgt not in wide and 'wide' in g.result_kinds(flow, i, arity, regs):
                wide.add(tgt)
    todo = list(wide)
    while todo:
        for t in callees.get(todo.pop(), ()):
            if t in out and t not in wide:
                wide.add(t)
                todo.append(t)
    for s in wide:
        out[s]['ret_int'] = False


def _int_arg(kinds):
    """True when an argument's uses show it is a 32-bit value: it is read as one, never tested or read whole, or passed on."""
    return 'w32' in kinds and not kinds & {'wide', 'compare', 'pass'}


def resolve(out, calls):
    """Set each routine's 'returns' (value, void or unsure) and 'basis'. A routine whose result comes from a call
    may be a wrapper that drops it or one that passes it on. A caller seen reading v0 says it passes it on; callers
    that all ignore it, or a void callee, say it drops it."""
    for ev in out.values():
        ev['returns'], ev['basis'] = returns(ev)
    for _ in range(MAX_ROUNDS):
        moved = False
        for s, targets in calls.items():
            ev = out[s]
            if ev['returns'] != 'unsure' or None in targets:
                continue
            if {out[t]['returns'] if t in out else 'unsure' for t in targets} == {'void'}:
                ev['returns'], ev['basis'] = 'void', 'callee returns nothing'
                moved = True
        if not moved:
            break


def returns(ev):
    """(verdict, basis) from how the routine sets v0 and what its callers do with it. A write that nothing reads
    before the return is a returned value; one that something reads is a scratch register. A caller that reads v1
    after the call is read as one that reads v0 would be."""
    reads, calls = ev['callers_read_v0'], ev['callers']
    # a caller that reads v0 wins: a stub that panics still returns a value in its source
    if ev.get('never_returns') and not ev.get('jal_reads_v0'):
        return 'void', 'it never returns'
    if ev['v0'] == 'own':
        return 'value', 'v0 is written for the return'
    if reads:
        return ('value', 'a caller reads v0') if ev['v0'] != 'none' else ('unsure', 'a caller reads v0 on a path that leaves it unset')
    if ev['callers_read_v1']:
        return ('value', 'a caller reads v1') if ev['v1'] != 'none' else ('unsure', 'a caller reads v1 on a path that leaves it unset')
    if ev['v0'] == 'call' and not calls:
        return 'unsure', 'v0 comes from a call and nothing calls it'
    return 'void', 'no caller reads v0' if calls else 'v0 is unset or scratch'

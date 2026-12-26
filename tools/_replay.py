"""Dataflow over objdump text of MIPS code: which registers, tokens and ioctl numbers each function reaches.
reach.py builds on it; the inventory's rows come from the register-access walk (regaccess.py)."""
import bisect
import collections
import re

import inventory as inv
from _rules import Rules, cond_ok, packet_header
from inventory_common import num
from inventory import ARG_REGS, CALLS, LOADS, MEMOP, REG, STORES, branch_target, is_branch, run_objdump, split_runs, translate, ImageInfo

def s64(v):
    v &= (1 << 64) - 1
    return v - (1 << 64) if v >> 63 else v


def s32(v):
    v &= 0xffffffff
    return v - (1 << 32) if v >> 31 else v


FPMEM = {'lwc1', 'ldc1', 'lwc2', 'ldc2', 'lwxc1', 'ldxc1'}


LIKELY = {'beql', 'bnel', 'blezl', 'bgtzl', 'bltzl', 'bgezl', 'bc1tl', 'bc1fl', 'bc0tl', 'bc0fl',
          'bc2tl', 'bc2fl', 'bgezall', 'bltzall'}


NO_DEST = set('''mult multu dmult dmultu div divu ddiv ddivu madd maddu msub msubu mtc0 dmtc0 mtc1 dmtc1 ctc1
mtc2 dmtc2 ctc2 mthi mtlo nop sync break syscall cache teq tne tlt tltu tge tgeu teqi tnei tlti tltiu tgei
tgeiu tlbwi tlbwr tlbp tlbr eret pref prefx ssnop deret wait c.f c.un c.eq c.ueq c.olt c.ult c.ole c.ule
c.sf c.ngle c.seq c.ngl c.lt c.nge c.le c.ngt'''.split())


PTR_STEPS = {'addiu', 'daddiu', 'addu', 'daddu', 'or'}


CALLER_SAVED = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 24, 25, 31]


PARTIAL_OPS = ('sll', 'srl', 'andi', 'ori', 'and', 'or')


def known_bits(v):
    """(bits known to be 1, bits known to be 0) in the low 32 bits of a register value."""
    if v and v[0] == 'c':
        u = v[1] & 0xffffffff
        return u, ~u & 0xffffffff
    if v and v[0] == 'k':
        return v[1], v[2]
    return 0, 0


def partial_word(mn, ops, val):
    """The result of a shift, mask or `or` whose operands are not all constants, as ('k', ones, zeros): the
    bits it has in common with every value the operands could hold. None when no bit is known."""
    full = 0xffffffff
    o1, z1 = known_bits(val(ops[1]))
    if mn in ('sll', 'srl'):
        sa = num(ops[2]) & 31
        if mn == 'sll':
            ones, zeros = (o1 << sa) & full, ((z1 << sa) & full) | ((1 << sa) - 1)
        else:
            ones, zeros = o1 >> sa, (z1 >> sa) | (full & ~(full >> sa))
    elif mn in ('andi', 'ori'):
        imm = num(ops[2]) & 0xffff
        if mn == 'andi':
            ones, zeros = o1 & imm, z1 | (full & ~imm)
        else:
            ones, zeros = o1 | imm, z1 & ~imm
    else:
        o2, z2 = known_bits(val(ops[2]))
        ones, zeros = (o1 & o2, z1 | z2) if mn == 'and' else (o1 | o2, z1 & z2)
    # Only a 32-bit shift gives a whole register (its result is the sign extension of the low word); the other
    # operations leave bits 63:32 unknown even when the low word is known.
    if ones | zeros == full and mn in ('sll', 'srl'):
        return ('c', s32(ones))
    return ('k', ones, zeros) if ones | zeros else None


def meet(a, b):
    """The value two paths agree on: equal values, or a window base with an untraced offset."""
    if a == b:
        return a
    if a and b and a[0] == 'w' and b[0] == 'w' and a[1] == b[1]:
        return ('w', a[1], None, a[3])
    return None


def dest_keys(ins):
    addr, mn, ops, rel, sym = ins
    if mn in CALLS:
        return set(CALLER_SAVED) | {2, 3}
    if mn in STORES:
        mm = MEMOP.match(ops[-1]) if len(ops) >= 2 else None
        if mm and mm.group(2) == '29':
            return {('m', num(mm.group(1)))}
        return set()
    if is_branch(mn) or mn in NO_DEST or not ops:
        return set()
    r = REG.match(ops[0])
    return {int(r.group(1))} if r else set()


class Replay(Rules, inv.Unit):
    """Replay of every function of one file in scope (an archive's members together)."""

    def __init__(self, model, cfg, images):
        super().__init__(model, cfg, images)
        self.unresolved = collections.Counter()
        self.tokens, self.ioctl = {}, {}
        self.recording = False
        self.mode = 'record'
        self.shadow = {}
        self.pk_cands, self.pk_pos, self.pk_end = [], collections.defaultdict(set), {}
        self.pk_const = collections.defaultdict(dict)

    def run(self):
        # parse every image once
        self.code = []
        for img in self.images:
            # the replay reads MIPS: an ELF of another machine has function rows and no register accesses
            if img['elf'] is None or img['elf']['e_machine'] != 'EM_MIPS' or img['group'].get('scan') is False:
                continue
            lits = [sec for r in self.cfg.get('gp_literals', []) if self.applies(r, img) for sec in r['sections']]
            info = ImageInfo(img['elf'], lits)
            funcs = split_runs(run_objdump(img['tmp']), img.get('functab', {}))
            self.code.append((img, info, funcs))
        # the routine each run starts, by address: a call into a routine objdump did not label names the
        # routine, not the label before it
        self.entry_names = {id(img): {insns[0][0]: name for name, insns in funcs if name and insns}
                            for img, info, funcs in self.code}
        defined = collections.defaultdict(list)
        for k, (img, info, funcs) in enumerate(self.code):
            for j, (name, insns) in enumerate(funcs):
                if name:
                    defined[name].append((k, j))
        self.defined = defined
        seeds_arg, seeds_ret = {}, {}
        for p in range(4):
            self.calls = collections.defaultdict(list)
            self.rets = collections.defaultdict(list)
            self.reset()
            for k, (img, info, funcs) in enumerate(self.code):
                for j, (name, insns) in enumerate(funcs):
                    self.replay(img, info, name, insns, seeds_arg.get((k, j), {}), seeds_ret)
            na, nr = self.derive_seeds()
            if na == seeds_arg and nr == seeds_ret:
                break
            seeds_arg, seeds_ret = na, nr
        return self

    def reset(self):
        self.out_mmio, self.tokens, self.ioctl, self.touch = {}, {}, {}, set()
        self.unresolved, self.sites = collections.Counter(), collections.Counter()

    def derive_seeds(self):
        na = {}
        for callee, sites in sorted(self.calls.items()):
            targets = self.defined.get(callee)
            if not targets:
                continue
            seed = {}
            for r in ARG_REGS:
                vals = [s.get(r) for s in sites]
                if vals and all(v and v[0] == 'w' for v in vals) and len({v[1] for v in vals}) == 1:
                    offs = {v[2] for v in vals}
                    seed[r] = ('w', vals[0][1], offs.pop() if len(offs) == 1 else None, 'caller argument')
            if seed:
                for t in targets:
                    na[t] = seed
        nr = {}
        for name, vals in sorted(self.rets.items()):
            if vals and all(v and v[0] == 'w' for v in vals) and len({v[1] for v in vals}) == 1:
                offs = {v[2] for v in vals}
                nr[name] = ('w', vals[0][1], offs.pop() if len(offs) == 1 else None, 'callee return')
        return na, nr

    def replay(self, img, info, fname, insns, seed, seeds_ret):
        """Data flow over the function's basic blocks to a fixed point, then one recording pass.
        A register or stack slot keeps a value at a join only when every path into it agrees."""
        m = self.m
        entry = {}
        for b in m.bases:
            if b['type'] == 'argument' and self.applies(b, img) and re.fullmatch(b['function'], fname or ''):
                entry[int(b['reg'])] = ('w', b['window'], num(b.get('offset', 0)), b.get('label', 'argument'))
        entry.update(seed)
        self.img, self.info, self.fname = img, info, fname
        self.compare_rules = [d for d in m.ioctl_compare
                              if self.applies(d, img) and re.search(d['functions'], fname or '')]
        n = len(insns)
        if not n:
            return
        self.pk_cands, self.pk_pos, self.pk_end = [], collections.defaultdict(set), {}
        self.pk_const = collections.defaultdict(dict)
        index = {ins[0]: i for i, ins in enumerate(insns)}
        leaders = {0}
        for i, ins in enumerate(insns):
            mn = ins[1]
            if is_branch(mn) and mn not in CALLS:
                leaders.add(i + 2)
                t = branch_target(ins)
                if t is not None and t in index:
                    leaders.add(index[t])
        starts = sorted(x for x in leaders if x < n)
        blocks = []
        for k, st in enumerate(starts):
            blocks.append((st, starts[k + 1] if k + 1 < len(starts) else n))
        bindex = {st: k for k, (st, en) in enumerate(blocks)}
        preds = collections.defaultdict(int)
        edges = []
        for k, (st, en) in enumerate(blocks):
            for succ, _ in self.block_succ(insns, index, bindex, st, en, None):
                preds[succ] += 1
                edges.append((k, succ))
        IN = [None] * len(blocks)
        IN[0] = dict(entry)
        FIRST = [None] * len(blocks)
        FIRST[0] = dict(entry)
        for k in range(1, len(blocks)):
            st, en = blocks[k]
            if not preds[k] and not (en - st == 1 and not is_branch(insns[st][1])):
                # unreached, so a switch target or dead code. A lone instruction nothing reaches is
                # a nop pad or a copy of a branch's delay slot placed before its target; it would
                # feed an empty state into the block after it and lose every window base there
                IN[k] = {}
        self.recording = False
        work = sorted(k for k in range(len(blocks)) if IN[k] is not None)
        queued = set(work)
        rounds = 0
        while work and rounds < 50 * len(blocks):
            rounds += 1
            k = work.pop(0)
            queued.discard(k)
            st, en = blocks[k]
            for succ, state in self.block_succ(insns, index, bindex, st, en, dict(IN[k]), seeds_ret):
                old = IN[succ]
                if old is None:
                    new = dict(state)
                    FIRST[succ] = dict(state)
                else:
                    new = {}
                    for q, v in old.items():
                        mv = meet(v, state.get(q))
                        if mv is not None:
                            new[q] = mv
                if new != old:
                    IN[succ] = new
                    if succ not in queued:
                        queued.add(succ)
                        bisect.insort(work, succ)
        # The first pass into a loop gives the offsets of its first iteration: an access the
        # converged state cannot place uses them, and still counts as unresolved.
        self.recording = True
        self.mode = 'shadow'
        self.shadow = collections.defaultdict(list)
        for k, (st, en) in enumerate(blocks):
            if FIRST[k] is not None and FIRST[k] != IN[k]:
                for _ in self.block_succ(insns, index, bindex, st, en, dict(FIRST[k]), seeds_ret):
                    pass
        self.mode = 'record'
        self.first_stores = collections.defaultdict(list)
        for k, (st, en) in enumerate(blocks):
            self.cur_block = k
            for _ in self.block_succ(insns, index, bindex, st, en, dict(IN[k] or {}), seeds_ret):
                pass
        self.first_stores_flush(len(blocks), edges)
        self.packets_flush()

    def block_succ(self, insns, index, bindex, st, en, regs, seeds_ret=None):
        """Run one block; yield (successor block, state on that edge). With regs None, only
        the successors."""
        i = st
        while i < en:
            addr, mn, ops, rel, sym = insns[i]
            if regs is not None and self.recording and self.mode == 'record' and self.compare_rules:
                self.compare(mn, ops, addr, self.compare_rules)
            if not is_branch(mn):
                if regs is not None:
                    self.step(regs, addr, mn, ops, rel, seeds_ret)
                i += 1
                continue
            likely = mn in LIKELY
            pre = dict(regs) if (likely and regs is not None) else None
            callee = self.callee(mn, ops, rel, sym, regs) if (mn in CALLS and regs is not None) else None
            if i + 1 < len(insns) and regs is not None:
                s = insns[i + 1]
                if self.recording and self.mode == 'record' and self.compare_rules:
                    self.compare(s[1], s[2], s[0], self.compare_rules)
                self.step(regs, s[0], s[1], s[2], s[3], seeds_ret)
            nxt = bindex.get(i + 2)
            if mn in CALLS:
                if regs is not None:
                    self.after_call(regs, callee, addr, seeds_ret)
                i += 2
                continue
            if mn in ('jr', 'jr.hb'):
                if regs is not None and self.recording and self.mode == 'record' and ops and ops[0] == '$31':
                    self.rets[self.fname].append(regs.get(2))
                return
            t = branch_target(insns[i])
            tb = bindex.get(index.get(t)) if t is not None else None
            uncond = mn == 'j' or (mn == 'beq' and ops[:2] == ['$0', '$0']) or (mn in ('bgez', 'bgezl') and ops[:1] == ['$0'])
            if tb is not None:
                yield tb, regs
            if not uncond and nxt is not None:
                yield nxt, (pre if likely else regs)
            return
        nxt = bindex.get(en)
        if nxt is not None:
            yield nxt, regs

    def callee(self, mn, ops, rel, sym, regs):
        if rel and rel[0] in ('R_MIPS_26', 'R_MIPS_CALL16', 'R_MIPS_JALR', 'R_MIPS_PC16'):
            return rel[1]
        if mn in ('jalr', 'jalr.hb'):
            r = REG.match(ops[-1]) if ops else None
            v = regs.get(int(r.group(1))) if r else None
            if v and v[0] == 's':
                return v[1]
            return None
        if ops:
            try:
                t = int(ops[-1], 16)
            except ValueError:
                return sym
            if t in self.info.stubs:
                return self.info.stubs[t]
            if t in self.entry_names.get(id(self.img), {}):
                return self.entry_names[id(self.img)][t]
        if sym and not sym.startswith('.'):
            return sym
        return None

    def after_call(self, regs, callee, addr, seeds_ret):
        m = self.m
        if callee:
            if self.recording and self.mode == 'record':
                self.calls[callee].append({r: regs.get(r) for r in ARG_REGS})
            for a in m.accessors:
                if a['function'] == callee and self.applies(a, self.img):
                    v = regs.get(int(a['address_reg']))
                    val = regs.get(int(a['value_reg'])) if 'value_reg' in a else None
                    self.access(v, 0, a['access'], int(a.get('width', 4)), addr, val,
                                'accessor ' + callee, force=True)
            if callee in m.ioctl_send:
                v = regs.get(5)
                if v and v[0] == 'c':
                    c = v[1] & 0xffffffff
                    if any(lo <= c <= hi for lo, hi in m.ioctl_ranges):
                        self.note_ioctl(c, 'sent', addr)
        for r in CALLER_SAVED:
            regs.pop(r, None)
            regs.pop(('pp', r), None)
        if callee and callee in seeds_ret:
            regs[2] = seeds_ret[callee]
        for b in m.bases:
            if b['type'] == 'return' and callee and re.fullmatch(b['function'], callee) and \
                    self.applies(b, self.img):
                # a null offset says the routine returns a pointer into the window at an offset the caller
                # chose (a mapping routine's address argument): later accesses count as unresolved
                off = b.get('offset', 0)
                regs[2] = ('w', b['window'], None if off is None else num(off), b.get('label', 'return of ' + callee))

    def compare(self, mn, ops, addr, rules):
        if len(ops) != 3:
            return
        role = None
        if mn in ('addiu', 'daddiu', 'ori') and ops[1] == '$0':
            role = 'handled'
        elif mn in ('sltiu', 'slti'):
            role = 'boundary'
        if role is None:
            return
        try:
            v = num(ops[2]) & 0xffff
        except ValueError:
            return
        for d in rules:
            lo, hi = num(d['range'][0]), num(d['range'][1])
            if lo <= v <= hi:
                self.note_ioctl(v, role, addr)

    def note_ioctl(self, v, role, addr):
        if not self.recording or self.mode == 'shadow':
            return
        e = self.ioctl.setdefault(v, {'roles': set(), 'funcs': set(), 'bins': set(), 'ex': None})
        e['roles'].add(role)
        self.touch.add((self.img['label'], self.fname))
        e['funcs'].add(self.fname)
        e['bins'].add(self.img['label'])
        ex = '%s:%s' % (self.img['label'], self.fname)
        if e['ex'] is None or ex < e['ex']:
            e['ex'] = ex

    def const(self, v, addr):
        if not self.recording or self.mode == 'shadow':
            return
        c = self.m.ioctl_const
        if c and self.applies(c, self.img):
            w = v & 0xffffffff
            if w & num(c['mask']) == num(c['value']):
                self.note_ioctl(w, 'constant', addr)

    def classify(self, v, computed=False):
        """(window, offset, rule) of a constant address, or None. A computed address (a constant
        plus an unknown) counts only for rules that say the constant can only be an address."""
        for b in self.m.bases:
            if b['type'] != 'constant' or not self.applies(b, self.img):
                continue
            if computed and not b.get('computed'):
                continue
            p = translate(b, v)
            lo, hi = num(b['lo']), num(b['hi'])
            if lo <= p < hi:
                return b['window'], p - lo + num(b.get('offset', 0)), b.get('label', 'constant address')
        return None

    def access(self, base, disp, acc, width, addr, value, how=None, force=False):
        """Record a load or store whose address is base + disp."""
        if not self.recording:
            return
        if base is None:
            if force:
                self.unres('unknown window')
            return
        if base[0] == 'w':
            win, off, ev = base[1], base[2], how or base[3]
            if off is None:
                if self.mode == 'shadow':
                    return
                self.unres(win)
                for args in self.shadow.get(addr, ()):
                    self.place(*args)
                return
            off += disp
        elif base[0] == 'c':
            c = self.classify(base[1] + disp)
            if c is None:
                if force:
                    self.unres('unknown window')
                return
            win, off, ev = c
            if how:
                ev = how
        elif base[0] == 'cu':
            c = self.classify(base[1] + disp, computed=True)
            if c is not None:
                self.unres(c[0])
            elif force:
                self.unres('unknown window')
            return
        else:
            if force:
                self.unres('unknown window')
            return
        if self.mode == 'shadow':
            self.shadow[addr].append((win, off, acc, width, addr, value, ev))
            return
        self.place(win, off, acc, width, addr, value, ev)

    def unres(self, win):
        if self.mode != 'shadow':
            self.unresolved[(self.img['label'], win)] += 1
            self.touch.add((self.img['label'], self.fname))

    def place(self, win, off, acc, width, addr, value, ev):
        w = self.m.windows.get(win)
        if w is None or not (0 <= off < w['size']):
            return
        alias = False
        for a in self.m.aliases:
            if a['window'] == win and a['lo'] <= off < a['hi'] and off & a['bit']:
                off &= ~a['bit']
                alias = True
        self.sites[self.img['label']] += 1
        if value is not None and acc == 'w' and value[0] in ('c', 'k'):
            self.sink(win, off, value, width, addr)
        for d in self.m.decoders:
            if d['window'] != win:
                continue
            if d['type'] == 'stride' and num(d['lo']) <= off < num(d['hi']):
                idx = (off - num(d['lo'])) // int(d['stride'])
                part = (off - num(d['lo'])) % int(d['stride'])
                self.record(d['to_window'], idx, acc, width, ev, addr, alias,
                            d.get('label', 'stride window') + (' +%d' % part if part else ''))
                return
            if d['type'] == 'port-field' and off == num(d['offset']) and acc == 'w' and value and value[0] == 'c':
                v = value[1] & ((1 << 64) - 1)
                word = v >> 32 if width == 8 else v & 0xffffffff
                if all(cond_ok(c, word) for c in d['when']):
                    f = d['field']
                    self.record(d['to_window'], (word >> f.get('shift', 0)) & num(f['mask']), acc, width,
                                ev, addr, False, d.get('label', 'port field'))
        self.record(win, off, acc, width, ev, addr, alias)

    def packet_step(self, regs, mn, ops, val):
        """A store pointer moved by a constant: `addiu d,p,N`, `daddu d,p,r` with r a known constant, or a
        copy. The result is (d, new epoch position) when p is a tracked store pointer, so d continues p's
        epoch, and the epoch records how far the stream has advanced."""
        mp, md = REG.match(ops[1]), REG.match(ops[0])
        if not md:
            return None
        pp = regs.get(('pp', int(mp.group(1)))) if mp else None
        step = None
        if mn in ('addiu', 'daddiu'):
            try:
                step = num(ops[2])
            except ValueError:
                return None
        else:
            other = val(ops[2])
            if pp is None and REG.match(ops[2]):
                # the pointer is the second operand: `daddu d,r,p`
                q = regs.get(('pp', int(REG.match(ops[2]).group(1))))
                other, pp = val(ops[1]), q
            if mn == 'or' and ops[2] != '$0' and ops[1] != '$0':
                return None
            if other and other[0] == 'c':
                step = other[1]
        if pp is None or step is None:
            return None
        new = (pp[0], pp[1] + step)
        if self.recording and self.mode == 'record':
            self.pk_end[pp[0]] = max(self.pk_end.get(pp[0], new[1]), new[1])
        return int(md.group(1)), new

    def packet_store(self, regs, bk, disp, mn, width, value, addr):
        """A store through a pointer that is no window, global or frame address. The pointer's epoch is the
        run of code over which it keeps one value, moved only by constant steps; positions in the epoch are
        the step total plus the displacement, so a packet's header and data words get consecutive positions
        however the compiler spread the steps between them. A constant that fits a header form is kept as a
        candidate; packets_flush credits it when the stores and steps around it look like a stream."""
        pp = regs.get(('pp', bk))
        if pp is None:
            pp = regs[('pp', bk)] = (addr, 0)
        if not (self.recording and self.mode == 'record'):
            return
        pos = pp[1] + disp
        key = pp[0]
        if width in (4, 8):
            self.pk_pos[key].update(range(pos, pos + width, 4))
        if mn != 'sw' or not value or value[0] != 'c':
            return
        self.pk_const[key][pos] = value[1] & 0xffffffff
        for rule in self.m.packets:
            if not self.applies(rule, self.img, self.fname) or \
                    any(re.fullmatch(x, self.fname or '') for x in rule['exclude']) or \
                    (rule['max_disp'] is not None and abs(disp) > rule['max_disp']):
                continue
            h = packet_header(rule, value[1])
            if h is not None:
                self.pk_cands.append((rule, key, pos, h, addr, value[1] & 0xffffffff))

    def step(self, regs, addr, mn, ops, rel, seeds_ret):
        n = len(ops)

        def val(tok):
            mm = REG.match(tok)
            if not mm:
                return None
            k = int(mm.group(1))
            return ('c', 0) if k == 0 else regs.get(k)

        moved = self.m.packets and mn in PTR_STEPS and n == 3 and self.packet_step(regs, mn, ops, val)

        def setr(tok, v):
            mm = REG.match(tok)
            if mm and int(mm.group(1)) != 0:
                k = int(mm.group(1))
                regs.pop(('pp', k), None)
                if v is None:
                    regs.pop(k, None)
                else:
                    regs[k] = v
                    if v[0] == 'c':
                        self.const(v[1], addr)

        if mn in LOADS or mn in STORES:
            mm = MEMOP.match(ops[-1]) if n >= 2 else None
            if not mm:
                if mn in LOADS and n and mn not in FPMEM:
                    setr(ops[0], None)
                return
            disp = num(mm.group(1))
            bk = int(mm.group(2))
            bv = ('c', 0) if bk == 0 else regs.get(bk)
            if bv and bv[0] == 'sp':
                # a frame pointer set to sp plus a constant: its slots are sp slots
                bk, disp, bv = 29, disp + bv[1], None
            width = LOADS.get(mn) or STORES[mn]
            if mn in STORES:
                value = val(ops[0]) if mn not in ('swc1', 'sdc1', 'swc2', 'sdc2') else None
                if bk == 29:
                    if value is not None:
                        regs[('m', disp)] = value
                    else:
                        regs.pop(('m', disp), None)
                    return
                if bv is None and bk != 28 and self.m.packets:
                    self.packet_store(regs, bk, disp, mn, width, value, addr)

                self.access(bv, disp, 'w', width, addr, value)
                if value and value[0] == 'c' and bk != 29:
                    for s in self.m.sinks:
                        if s.get('any_store') and self.applies(s, self.img):
                            self.token(value[1], width, s, None)
                return
            # loads
            self.access(bv, disp, 'r', width, addr, None)
            if mn in FPMEM:
                return
            setr(ops[0], self.load_value(regs, bk, bv, disp, rel, width, mn))
            return
        if mn in NO_DEST or mn.startswith('c.') or not ops:
            return
        d = ops[0]
        v = None
        if mn == 'lui' and n == 2:
            if rel:
                v = ('s', rel[1], rel[2] + (num(ops[1]) << 16 if not rel[2] else 0))
            else:
                v = ('c', s32(num(ops[1]) << 16))
        elif mn in ('addiu', 'daddiu', 'addi', 'daddi') and n == 3:
            s = val(ops[1])
            imm = num(ops[2])
            if ops[1] == '$29' and not rel:
                v = ('sp', imm)
            elif rel and rel[0] in ('R_MIPS_LO16', 'R_MIPS_GOT_OFST', 'R_MIPS_GPREL16', 'R_MIPS_GOT_LO16'):
                if s and s[0] == 's' and s[1] == rel[1]:
                    v = ('s', rel[1], s[2] + imm + rel[2])
                else:
                    v = ('s', rel[1], imm + rel[2])
            elif s and s[0] == 'c':
                v = ('c', s32(s[1] + imm) if mn in ('addiu', 'addi') else s64(s[1] + imm))
            elif s and s[0] == 'sp':
                v = ('sp', s[1] + imm)
            elif s and s[0] == 'w':
                v = ('w', s[1], None if s[2] is None else s[2] + imm, s[3])
            elif s and s[0] in ('s', 'cu'):
                v = (s[0], s[1], s[2] + imm) if s[0] == 's' else ('cu', s[1] + imm)
        elif mn in ('li', 'dli') and n == 2:
            v = ('c', num(ops[1]))
        elif mn in ('ori', 'xori', 'andi') and n == 3:
            s = val(ops[1])
            imm = num(ops[2])
            if rel and mn == 'ori':
                v = ('s', rel[1], (s[2] if s and s[0] == 's' else 0) + imm + rel[2])
            elif s and s[0] == 'c':
                v = ('c', s[1] | imm if mn == 'ori' else (s[1] ^ imm if mn == 'xori' else s[1] & imm))
            elif s and s[0] == 'w' and mn == 'ori' and s[2] is not None:
                v = ('w', s[1], s[2] | imm, s[3])
            elif s and s[0] == 's' and mn == 'ori':
                v = ('s', s[1], s[2] + imm)
        elif mn in ('addu', 'daddu', 'add', 'dadd', 'or', 'xor', 'subu', 'dsubu', 'sub', 'dsub') and n == 3:
            a, c = val(ops[1]), val(ops[2])
            sub = mn in ('subu', 'dsubu', 'sub', 'dsub')
            if mn in ('or', 'addu', 'daddu') and ops[2] == '$0':
                v = a
            elif mn in ('or', 'addu', 'daddu') and ops[1] == '$0':
                v = c
            elif a and c and {a[0], c[0]} == {'cp', 'ci'} and a[1] == c[1] and mn in ('addu', 'daddu'):
                v = ('cq', a[1])
            elif a and c and a[0] == 'c' and c[0] == 'c':
                if mn == 'or':
                    r = a[1] | c[1]
                elif mn == 'xor':
                    r = a[1] ^ c[1]
                elif sub:
                    r = a[1] - c[1]
                else:
                    r = a[1] + c[1]
                v = ('c', s32(r) if mn in ('addu', 'add', 'subu', 'sub') else s64(r))
            elif mn != 'xor':
                if not sub and c and c[0] == 'w' and not (a and a[0] == 'w'):
                    a, c = c, a
                elif not sub and c and c[0] in ('s', 'cu') and a and a[0] == 'c':
                    a, c = c, a
                if a and a[0] == 'w':
                    if c and c[0] == 'c' and a[2] is not None:
                        v = ('w', a[1], a[2] - c[1] if sub else (a[2] | c[1] if mn == 'or' else a[2] + c[1]), a[3])
                    elif not (c and c[0] == 'w'):
                        v = ('w', a[1], None, a[3])
                elif a and a[0] == 's' and c and c[0] == 'c' and not sub:
                    v = ('s', a[1], a[2] + c[1])
                elif a and a[0] in ('c', 'cu') and not sub and not (c and c[0] in ('w', 's')):
                    v = ('cu', a[1])
        elif mn in ('sll', 'dsll', 'dsll32', 'srl', 'dsrl', 'dsrl32', 'sra', 'dsra', 'dsra32') and n == 3:
            s = val(ops[1])
            sa = num(ops[2]) + (32 if mn.endswith('32') else 0)
            if s and s[0] == 'c':
                u = s[1] & ((1 << 64) - 1)
                if mn == 'sll':
                    v = ('c', s32(u << sa))
                elif mn.startswith('dsll'):
                    v = ('c', s64(u << sa))
                elif mn == 'srl':
                    v = ('c', s32((u & 0xffffffff) >> sa))
                elif mn.startswith('dsrl'):
                    v = ('c', s64(u >> sa))
                elif mn == 'sra':
                    v = ('c', s32(s32(u) >> sa))
                else:
                    v = ('c', s64(s64(u) >> sa))
            elif s and s[0] == 's' and mn.startswith('dsll'):
                v = s
            elif s and s[0] == 'ci' and mn in ('sll', 'dsll'):
                v = s
        elif mn in ('movn', 'movz'):
            v = None
        if v is None and n == 3 and mn in PARTIAL_OPS:
            v = partial_word(mn, ops, val)
        setr(d, v)
        if moved:
            regs[('pp', moved[0])] = moved[1]

    def load_value(self, regs, bk, bv, disp, rel, width, mn):
        info, img = self.info, self.img
        if bk == 29:
            return regs.get(('m', disp))
        # configured record chains
        for b in self.m.bases:
            if b['type'] != 'chain' or not self.applies(b, img, self.fname):
                continue
            if mn not in b.get('loads', ('lw', 'ld', 'lwu')):
                continue
            cid = b.get('label', 'chain')
            if bk not in (0, 29) and disp == num(b['index_disp']):
                return ('ci', cid)
            if disp == num(b['array_disp']) and bk not in (0, 29) and not (bv and bv[0] in ('c', 's')):
                return ('cp', cid)
            if bv and bv[0] == 'cq' and bv[1] == cid and disp == 0:
                return ('cr', cid)
            if bv and bv[0] == 'cr' and bv[1] == cid:
                for f in b['fields']:
                    if num(f['disp']) == disp:
                        return ('w', f['window'], num(f.get('offset', 0)), f.get('label', cid + ' +%d' % disp))
        # configured pointer fields and globals
        for b in self.m.bases:
            t = b['type']
            if t not in ('field', 'global') or not self.applies(b, img, self.fname):
                continue
            if b.get('loads') and mn not in b['loads']:
                continue
            if t == 'field':
                if num(b['disp']) == disp and bk not in (0, 28, 29) and not (bv and bv[0] in ('c', 's')):
                    return ('w', b['window'], num(b.get('offset', 0)), b.get('label', 'field +%d' % disp))
            else:
                g = None
                if bv and bv[0] == 's':
                    g = (bv[1], bv[2] + disp)
                elif rel and rel[0] in ('R_MIPS_GPREL16', 'R_MIPS_LO16', 'R_MIPS_LITERAL'):
                    g = (rel[1], rel[2] + (disp if bk != 28 else 0))
                if g and g[0] == b['symbol'] and g[1] == num(b.get('disp', 0)):
                    return ('w', b['window'], num(b.get('offset', 0)), b.get('label', 'global ' + b['symbol']))
        # GOT and literal pools
        if rel:
            rt, sym, add = rel
            if rt in ('R_MIPS_CALL16', 'R_MIPS_GOT16', 'R_MIPS_GOT_DISP', 'R_MIPS_GOT_PAGE', 'R_MIPS_CALL_LO16',
                      'R_MIPS_GOT_LO16'):
                return ('s', sym, add if rt != 'R_MIPS_GOT16' else add)
            if rt in ('R_MIPS_GPREL16', 'R_MIPS_LITERAL') and sym.startswith('.'):
                w = 8 if mn == 'ld' else 4
                c = info.read_sec(sym, disp + info.gp0 + add, w) if mn in ('ld', 'lw', 'lwu') else None
                return ('c', c) if c is not None else None
            if rt == 'R_MIPS_LO16' and bv and bv[0] == 's' and sym.startswith('.'):
                c = info.read_sec(sym, bv[2] + disp, 8 if mn == 'ld' else 4) if mn in ('ld', 'lw') else None
                return ('c', c) if c is not None else None
            return None
        if bk == 28 and not info.rel:
            nm = info.got_names.get(disp)
            if nm:
                return ('s', nm, 0)
            loc = info.got_local.get(disp)
            if loc is not None:
                return ('c', loc)
            if info.gp_lit and mn in ('ld', 'lw', 'lwu'):
                c = info.read_gp(disp, 8 if mn == 'ld' else 4)
                if c is not None:
                    return ('c', c)
            return None
        if bv and bv[0] == 'c' and not info.rel and mn in ('ld', 'lw', 'lwu'):
            c = info.read(bv[1] + disp, 8 if mn == 'ld' else 4)
            if c is not None:
                return ('c', c)
        return None

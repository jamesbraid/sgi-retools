#!/usr/bin/env python3
"""Which functions can reach hardware, and why.

    retools/tools/re-run python3 retools/tools/reach.py                      # the workspace: config and root/
    retools/tools/re-run python3 retools/tools/reach.py FILE... [--range LO-HI] [--ioctl N|LO-HI]

Reads big-endian MIPS ELF files (o32, n32, n64; objects, archives, executables, shared objects) and writes one
JSON object per function, strongest verdict first. In a workspace it takes the files in scope, the register windows, base pointers and
ioctl numbers from tools/config/inventory-config.json and writes generated/inventory/reach.jsonl, which
`inventory.py status` reads. With FILE arguments it writes to stdout. --range and --ioctl add device
address ranges and ioctl numbers; uncached KSEG1 and XKPHYS constants are always device addresses.

verdict, strongest first; `depth` is the number of calls to the evidence, `via` the callees on the way:
  direct        the routine touches a device itself (register window, ioctl, mapping call, CP0 operation)
  reaches       it calls, directly or not, a routine that does
  indirect      a call or jump through a pointer the analysis cannot follow is on some path
  external      a call that leaves the analysed file, or a system call, is on some path
  pointer       it dereferences a pointer whose origin is unknown, which may be a mapped device
  not-hardware  none of the above

not-hardware rests on these assumptions and no others: pointer arithmetic on a stack, global, constant-data or
heap address stays in that object; an exported routine of a file is what a call to its name in that file runs;
the standard library routines in CONTRACTS and PURE behave as the C standard says.
"""
import argparse
import bisect
import collections
import json
import multiprocessing
import os
import re
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import inventory as inv  # noqa: E402
import _replay  # noqa: E402
import inventory_io  # noqa: E402
from _layout import Layout  # noqa: E402
from inventory_common import num, read_checklist_meta  # noqa: E402

# calls that are hardware access whatever their arguments: device ioctls, mappings, kernel PIO and probes
PRIMITIVES = {'ioctl', '_ioctl', '__ioctl', 'mmap', '_mmap', '__mmap', 'mmap64', '_mmap64', 'syssgi', '_syssgi',
              '__syssgi', 'pio_bcopyin', 'pio_bcopyout', 'pio_map_alloc', 'pio_mapaddr', 'pio_andh_rmw',
              'dma_map_alloc', 'dma_map', 'badaddr', 'wbadaddr', 'badaddr_val'}
# routine -> the argument registers it dereferences (C standard library); it touches nothing else
CONTRACTS = {'memcpy': (0, 1), 'memmove': (0, 1), 'memcmp': (0, 1), 'memset': (0,), 'bcopy': (0, 1), 'bcmp': (0, 1),
             'bzero': (0,), 'strcmp': (0, 1), 'strncmp': (0, 1), 'strcasecmp': (0, 1), 'strncasecmp': (0, 1),
             'strcpy': (0, 1), 'strncpy': (0, 1), 'strcat': (0, 1), 'strncat': (0, 1), 'strlen': (0,),
             'strchr': (0,), 'strrchr': (0,), 'strstr': (0, 1), 'atoi': (0,), 'atol': (0,), 'free': (0,),
             'realloc': (0,)}
# routines that take no pointer
PURE = set('''abs labs llabs sin cos tan asin acos atan atan2 sinf cosf tanf asinf acosf atanf atan2f sinh cosh tanh
sqrt sqrtf fsqrt cbrt exp expf log logf log2 log10 log10f pow powf floor floorf ceil ceilf fabs fabsf fmod fmodf
rint trunc copysign isnan rand srand random srandom getpid getuid geteuid malloc calloc memalign valloc
sginap sleep usleep __ll_mul __ll_div __ull_div __ll_rem __ull_rem __ll_lshift __ll_rshift __ull_rshift __ll_mod
__d_to_ll __d_to_ull __ll_to_d __ull_to_d __f_to_ll __f_to_ull __ll_to_f __ull_to_f'''.split())
ALLOCATORS = {'malloc', 'calloc', 'realloc', 'memalign', 'valloc'}
CP0 = re.compile(r'(d?m[tf]c0|tlbwi|tlbwr|tlbp|tlbr|cache|eret)$')
UNCACHED = ((0xffffffffa0000000, 0xffffffffc0000000), (0xa0000000, 0xc0000000),
            (0x9000000000000000, 0x9800000000000000))
CLEAN = ('sp', 's', 'heap', 'obj')
MAY = ('indirect', 'external', 'pointer')
UNKNOWN = 'top'

_meet = _replay.meet


def meet(a, b):
    """_replay.meet, plus: two addresses that are both inside non-device objects stay one."""
    v = _meet(a, b)
    if v is None and a and b:
        if a[0] in CLEAN and b[0] in CLEAN:
            return ('obj', 0)
    return v


_replay.meet = meet


class Node:
    def __init__(self, img, name, insns):
        self.img, self.name, self.insns = img, name, insns
        self.start = insns[0][0]
        self.clear()

    def clear(self):
        self.facts = {}     # class -> (why) of the first site, in instruction order
        self.needs = {}     # argument index -> why, for dereferences the caller can discharge
        self.edges = []     # (target node, [argument provenance] or None)

    def fact(self, cls, why):
        self.facts.setdefault(cls, why)


class Reach(_replay.Replay):
    """The register replay, also recording what each routine dereferences and calls."""

    def __init__(self, model, cfg, images, ranges, ioctls):
        super().__init__(model, cfg, images)
        self.ranges, self.ioctls = ranges, ioctls
        self.node = None
        self.nodes, self.by_insns = [], {}

    def reset(self):
        super().reset()
        if not self.nodes:
            for img, info, funcs in self.code:
                alloc = [] if info.rel else sorted(
                    (s['sh_addr'], s['sh_addr'] + s['sh_size']) for s in img['elf'].iter_sections()
                    if s['sh_flags'] & 2 and s['sh_addr'])
                if not alloc and not info.rel:
                    alloc = sorted((s['p_vaddr'], s['p_vaddr'] + s['p_memsz']) for s in img['elf'].iter_segments()
                                   if s['p_type'] == 'PT_LOAD')
                img['alloc'] = alloc
                symtab = img['elf'].get_section_by_name('.symtab') or img['elf'].get_section_by_name('.dynsym')
                img['exports'] = {x.name for x in (symtab.iter_symbols() if symtab else ())
                                  if x['st_info']['bind'] != 'STB_LOCAL' and x['st_shndx'] != 'SHN_UNDEF'}
                for name, insns in funcs:
                    if insns:
                        n = Node(img, name, insns)
                        self.nodes.append(n)
                        self.by_insns[id(insns)] = n
            self.at = {(id(n.img), n.start): n for n in self.nodes}
            self.starts = collections.defaultdict(list)
            self.named = collections.defaultdict(list)
            for n in self.nodes:
                self.starts[id(n.img)].append(n.start)
                if n.name:
                    self.named[n.name].append(n)
            # sections of an object all start at 0: an address alone does not name a routine there
            self.overlap = {k for k, v in self.starts.items() if len(set(v)) != len(v)}
            for v in self.starts.values():
                v.sort()
        for n in self.nodes:
            n.clear()

    # ------------------------------------------------------------ evidence from the register replay

    def live(self):
        return self.recording and self.mode == 'record' and self.node is not None

    def window_fact(self, win, why):
        if self.live() and not self.m.windows.get(win, {}).get('memory'):
            self.node.fact('direct', why)

    def record(self, win, off, acc, width, ev, addr, alias, note=''):
        super().record(win, off, acc, width, ev, addr, alias, note)
        self.window_fact(win, 'window %s+0x%x at 0x%x' % (win, off, addr))

    def unres(self, win):
        super().unres(win)
        self.window_fact(win, 'window %s, offset untraced' % win)

    def note_ioctl(self, v, role, addr):
        super().note_ioctl(v, role, addr)
        if self.live() and role != 'constant':
            self.node.fact('direct', 'ioctl %d %s at 0x%x' % (v, role, addr))

    def token(self, v, width, s, reg):
        super().token(v, width, s, reg)
        if self.live():
            self.node.fact('direct', 'command token stored (%s)' % s.get('label', 'code'))

    # ------------------------------------------------------------ pointer provenance

    def image_address(self, v):
        a = self.node.img['alloc']
        v &= (1 << 64) - 1
        for x in (v, v & 0xffffffff):
            i = bisect.bisect_right(a, (x, 1 << 65)) - 1
            if i >= 0 and x < a[i][1]:
                return True
        return False

    def device_range(self, v):
        v &= (1 << 64) - 1
        return any(lo <= v < hi for lo, hi in self.ranges)

    def constant(self, v, addr=None):
        """Provenance of a constant used as an address; `addr` is the access, None for a call argument (which
        need not be an address at all)."""
        if self.image_address(v) or v == 0:
            return None
        if addr is not None and self.device_range(v):
            self.node.fact('direct', 'device address 0x%x at 0x%x' % (v & ((1 << 64) - 1), addr))
            return None
        return UNKNOWN

    def provenance(self, v, disp=0, addr=None, site=None):
        """None for an address that cannot be a device, ('a', i) for argument i, else UNKNOWN."""
        if v is None:
            return UNKNOWN
        if v[0] in CLEAN:
            return None
        if v[0] == 'a':
            return v
        if v[0] in ('c', 'cu'):
            return self.constant(v[1] + disp, addr)
        if v[0] == 'w':
            self.window_fact(v[1], 'pointer into window %s at 0x%x' % (v[1], site if addr is None else addr))
            return None
        return UNKNOWN

    def deref(self, regs, mn, ops, rel, addr):
        mm = inv.MEMOP.match(ops[-1]) if len(ops) >= 2 else None
        if not mm:
            if len(ops) >= 2 and '(' in ops[-1]:
                self.node.fact('pointer', 'indexed access at 0x%x' % addr)
            return
        disp, bk = num(mm.group(1)), int(mm.group(2))
        if bk in (28, 29):
            return
        v = ('c', 0) if bk == 0 else regs.get(bk)
        if bk == 0:
            if disp and self.constant(disp, addr) == UNKNOWN:
                self.node.fact('pointer', 'absolute address 0x%x at 0x%x' % (disp & ((1 << 64) - 1), addr))
            return
        if rel and rel[0] in ('R_MIPS_LO16', 'R_MIPS_GOT_OFST', 'R_MIPS_GPREL16') and (v is None or v[0] == 's'):
            return
        p = self.provenance(v, disp, addr)
        what = 'load' if mn in inv.LOADS else 'store'
        if p == UNKNOWN:
            self.node.fact('pointer', '%s through an untraced pointer at 0x%x' % (what, addr))
        elif p:
            self.node.needs.setdefault(p[1], '%s through argument %d at 0x%x' % (what, p[1], addr))

    def step(self, regs, addr, mn, ops, rel, seeds_ret):
        if self.live():
            if mn in inv.LOADS or mn in inv.STORES:
                self.deref(regs, mn, ops, rel, addr)
            elif mn == 'syscall':
                v = regs.get(2)
                self.node.fact('external', 'system call %s at 0x%x' % (v[1] if v and v[0] == 'c' else '?', addr))
            elif CP0.match(mn):
                self.node.fact('direct', 'CP0 %s at 0x%x' % (mn, addr))
        # an address plus anything stays in its object, which inventory's values drop
        derived = None
        if ops and mn in ('addu', 'daddu', 'addiu', 'daddiu', 'or', 'subu', 'dsubu', 'ori') and len(ops) == 3:
            vals = [regs.get(int(m.group(1))) if (m := inv.REG.match(o)) else None for o in ops[1:]]
            # a difference is an address only when the minuend is one
            obj = [v for v in (vals[:1] if 'sub' in mn else vals) if v and (v[0] in CLEAN or (
                   v[0] in ('c', 'cu') and self.node is not None and self.image_address(v[1])))]
            if obj and not any(v and v[0] == 'w' for v in vals):
                derived = ('obj', 0)
            elif mn in ('addiu', 'daddiu', 'ori', 'subu', 'dsubu', 'addu', 'daddu', 'or'):
                a, b = vals
                const = b is None and inv.REG.match(ops[2]) is None or ops[2] == '$0' or bool(b and b[0] == 'c')
                if a and a[0] == 'a' and const:
                    derived = a
                elif b and b[0] == 'a' and (ops[1] == '$0' or a and a[0] == 'c') and not mn.startswith(('sub', 'dsub')):
                    derived = b
        super().step(regs, addr, mn, ops, rel, seeds_ret)
        if derived and (m := inv.REG.match(ops[0])) and int(m.group(1)) not in (0, 29):
            if regs.get(int(m.group(1))) is None:
                regs[int(m.group(1))] = derived

    # ------------------------------------------------------------ calls and jumps

    def replay(self, img, info, fname, insns, seed, seeds_ret):
        self.node = self.by_insns.get(id(insns))
        abi_args = inv.ARG_REGS if img['elf'].elfclass == 64 or img['elf'].header['e_flags'] & 0x20 else (4, 5, 6, 7)
        args = {r: ('a', i) for i, r in enumerate(abi_args)}
        args.update(seed)
        super().replay(img, info, fname, insns, args, seeds_ret)
        if self.node is not None:
            self.fallthrough()
        self.node = None

    def containing(self, img, addr):
        if id(img) in self.overlap:
            return None
        n = self.at.get((id(img), addr))
        if n is None:
            s = self.starts[id(img)]
            i = bisect.bisect_right(s, addr) - 1
            n = self.at[(id(img), s[i])] if i >= 0 else None
        return n

    def inside(self, node, addr):
        return node.start < addr <= node.insns[-1][0]

    def targets(self, name):
        """The routines of this file a name means: the calling image's own definition first."""
        found = self.named.get(name, [])
        return [n for n in found if n.img is self.node.img] or [n for n in found if name in n.img['exports']]

    def fallthrough(self):
        insns = self.node.insns
        i = len(insns) - 1
        while i > 0 and insns[i][1] in ('nop', 'ssnop'):
            i -= 1
        for k in (i, i - 1):
            if k >= 0:
                mn, ops = insns[k][1], insns[k][2]
                if mn in ('j', 'jr', 'jr.hb', 'b', 'eret') or (mn == 'beq' and ops[:2] == ['$0', '$0']):
                    return
        s = self.starts[id(self.node.img)]
        k = bisect.bisect_right(s, self.node.start)
        if id(self.node.img) in self.overlap:
            self.node.fact('indirect', 'falls through at 0x%x in an object with several code sections' % insns[i][0])
        elif k < len(s):
            self.node.edges.append((self.at[(id(self.node.img), s[k])], None))

    def block_succ(self, insns, index, bindex, st, en, regs, seeds_ret=None):
        yield from super().block_succ(insns, index, bindex, st, en, regs, seeds_ret)
        if regs is None or not self.live():
            return
        for i in range(st, en):
            addr, mn, ops, rel, sym = insns[i]
            if inv.is_branch(mn) and mn not in inv.CALLS:
                break
        else:
            return
        if mn in ('jr', 'jr.hb'):
            if ops and ops[0] != '$31':
                m = inv.REG.match(ops[0])
                v = regs.get(int(m.group(1))) if m else None
                if v and v[0] == 's' and not v[2]:
                    self.call(regs, v[1], None, 'tail call', addr)
                elif v and v[0] == 'c' and (id(self.node.img), v[1]) in self.at:
                    self.call(regs, None, v[1], 'tail call', addr)
                else:
                    self.node.fact('indirect', 'jump through %s at 0x%x' % (ops[0], addr))
            return
        t = inv.branch_target(insns[i])
        if rel and rel[0] == 'R_MIPS_26':
            self.call(regs, rel[1], rel[2] or t, 'jump', addr)
        elif t is not None and t != self.node.start and not self.inside(self.node, t):
            self.call(regs, None, t, 'jump', addr)

    def callee(self, mn, ops, rel, sym, regs):
        name = super().callee(mn, ops, rel, sym, regs)
        target = None
        if mn in ('jalr', 'jalr.hb'):
            m = inv.REG.match(ops[-1]) if ops else None
            v = regs.get(int(m.group(1))) if m else None
            if name is None and v and v[0] == 'c' and (id(self.img), v[1]) in self.at:
                target = v[1]
        elif ops:
            try:
                target = int(ops[-1], 16)
            except ValueError:
                target = None
            if rel and rel[2]:
                target = rel[2]
        self.target = target
        return name

    def after_call(self, regs, callee, addr, seeds_ret):
        if self.live():
            t = self.target
            own = t is not None and self.inside(self.node, t) and (id(self.node.img), t) not in self.at
            if not own:
                self.call(regs, callee, t, 'call', addr)
        # a callee handed a frame address may overwrite any slot
        if any((regs.get(r) or ('',))[0] in ('sp', 'obj') for r in inv.ARG_REGS):
            for k in [k for k in regs if isinstance(k, tuple) and k[0] == 'm']:
                del regs[k]
        super().after_call(regs, callee, addr, seeds_ret)
        if callee in ALLOCATORS:
            regs[2] = ('heap', 0)

    def call(self, regs, name, target, how, addr):
        node = self.node
        nargs = 8 if node.img['elf'].elfclass == 64 or node.img['elf'].header['e_flags'] & 0x20 else 4
        if name in PRIMITIVES or name in self.m.ioctl_send:
            note = ''
            v = regs.get(5)
            if name.endswith('ioctl') and v and v[0] == 'c':
                n = v[1] & 0xffffffff
                known = any(lo <= n <= hi for lo, hi in self.ioctls)
                note = ' %d%s' % (n, '' if known or not self.ioctls else ' (not a configured number)')
            node.fact('direct', '%s %s%s at 0x%x' % (how, name, note, addr))
            return
        args = [self.provenance(regs.get(4 + i), site=addr) for i in range(nargs)]
        if name and not name.startswith('.'):
            found = self.targets(name)
        else:
            found = []
        if not found and target is not None and (name is None or name.startswith('.')):
            n = self.containing(node.img, target)
            found = [n] if n is not None else []
        if found:
            node.edges += [(n, args) for n in found]
        elif name in CONTRACTS:
            for i in CONTRACTS[name]:
                if args[i] == UNKNOWN:
                    node.fact('pointer', '%s of an untraced pointer at 0x%x' % (name, addr))
                elif args[i]:
                    node.needs.setdefault(args[i][1], '%s of argument %d at 0x%x' % (name, args[i][1], addr))
        elif name in PURE:
            return
        elif name and not name.startswith('.'):
            node.fact('external', '%s %s at 0x%x' % (how, name, addr))
        else:
            node.fact('indirect', '%s through a pointer at 0x%x' % (how, addr))


def propagate(nodes):
    """{node: (verdict, depth, why, via)}. Reverse breadth-first over the call graph, so `via` is a shortest path;
    argument dereferences are first discharged or passed up at each call."""
    changed = True
    while changed:
        changed = False
        for n in nodes:
            for t, args in n.edges:
                if 'pointer' not in n.facts and 'pointer' in t.facts:
                    n.facts['pointer'] = (t,)
                    changed = True
                for i in sorted(t.needs):
                    a = args[i] if args and i < len(args) else UNKNOWN
                    if a == UNKNOWN:
                        if 'pointer' not in n.facts:
                            n.facts['pointer'] = (t,)
                            changed = True
                    elif a and a[1] not in n.needs:
                        n.needs[a[1]] = (t,)
                        changed = True
    callers = collections.defaultdict(list)
    for n in nodes:
        for t, _ in n.edges:
            callers[t].append(n)
    best = {}
    for cls in ('direct', 'indirect', 'external'):
        dist = {n: (0, None) for n in nodes if cls in n.facts}
        queue = collections.deque(n for n in nodes if n in dist)
        while queue:
            t = queue.popleft()
            for n in callers[t]:
                if n not in dist:
                    dist[n] = (dist[t][0] + 1, t)
                    queue.append(n)
        for n, (d, nxt) in dist.items():
            if n in best:
                continue
            via, x = [], n
            while dist[x][1] is not None:
                x = dist[x][1]
                via.append(x)
            verdict = cls if cls != 'direct' else 'direct' if d == 0 else 'reaches'
            best[n] = (verdict, d, x.facts[cls], via)
    for n in nodes:
        if n not in best and ('pointer' in n.facts or n.needs):
            via, x, seen = [], n, set()
            why = n.facts.get('pointer') or n.needs[min(n.needs)]
            while isinstance(why, tuple) and why[0] not in seen:
                x = why[0]
                seen.add(x)
                via.append(x)
                why = x.facts.get('pointer') or (x.needs[min(x.needs)] if x.needs else '')
            best[n] = ('pointer', len(via), why if isinstance(why, str) else 'untraced pointer in a call cycle', via)
        best.setdefault(n, ('not-hardware', 0, 'no device access, unknown call or untraced pointer on any path', []))
    return best


def analyse(args):
    """Rows of one file (an archive's members together)."""
    cfg, imgs, tmp, ranges, ioctls = args
    work = tempfile.mkdtemp(dir=tmp)
    rows = []
    try:
        for k, img in enumerate(imgs):
            img['elf'] = None
            if img.get('fw') or img['data'][:4] != b'\x7fELF':
                continue
            try:
                elf = inv.elf_of(img['data'])
                if elf['e_machine'] != 'EM_MIPS' or elf.little_endian:
                    continue
            except Exception as ex:
                print('skip %s: %s' % (img['label'], ex), file=sys.stderr)
                continue
            img['elf'] = elf
            img['tmp'] = os.path.join(work, '%d.elf' % k)
            with open(img['tmp'], 'wb') as f:
                f.write(img['data'])
            img['functab'], _ = inv.functions_of(img, elf, img['tmp'])
        u = Reach(inv.Model(cfg), cfg, imgs, ranges, ioctls).run()
        best = propagate(u.nodes)
        for img in imgs:
            if img['elf'] is None:
                continue
            mine = [n for n in u.nodes if n.img is img]
            at = collections.defaultdict(list)
            named = collections.defaultdict(list)
            for n in mine:
                at[n.start].append(n)
                named[n.name].append(n)
            for name, e in sorted(img['functab'].items()):
                # no run starts at a routine's address: no verdict, which a reader takes as unknown
                n = next((x for x in named[name] if x.start == e[1]), None) or \
                    (at[e[1]][0] if len(at[e[1]]) == 1 else None)
                if n is None:
                    continue
                verdict, depth, why, via = best[n]
                rows.append({'binary': img['label'], 'name': name, 'address': '0x%x' % e[1], 'verdict': verdict,
                             'depth': depth, 'why': why, 'via': [x.name or '0x%x' % x.start for x in via[:8]],
                             'sha256': img['sha'][:16]})
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return rows


def span(text):
    lo, _, hi = text.partition('-')
    return num(lo), num(hi or lo)


def file_images(paths, cfg):
    group = {'role': '', 'group': '', 'paths': []}
    out = []
    for p in paths:
        data = open(p, 'rb').read()
        sha = inv.hashlib.sha256(data).hexdigest()
        members = inv.unpack_ar(data) if data[:8] == b'!<arch>\n' else [('', data)]
        out.append([{'label': '%s(%s)' % (p, m) if m else p, 'path': p, 'member': m, 'group': group, 'data': body,
                     'sha': inv.hashlib.sha256(body).hexdigest() if m else sha, 'copies': [], 'fw': None}
                    for m, body in members])
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('files', nargs='*')
    ap.add_argument('--repo', help='the workspace (default: found from the current directory)')
    ap.add_argument('--config', help='default tools/config/inventory-config.json of the workspace')
    ap.add_argument('--out', help='default generated/inventory/reach.jsonl in a workspace, else stdout')
    ap.add_argument('--range', action='append', default=[], metavar='LO-HI', help='device addresses, end exclusive')
    ap.add_argument('--ioctl', action='append', default=[], metavar='N|LO-HI', help='hardware ioctl numbers')
    ap.add_argument('--jobs', type=int, default=4)
    a = ap.parse_args(argv)
    ranges = list(UNCACHED) + [span(r) for r in a.range]
    ioctls = [span(r) for r in a.ioctl]
    meta = None
    if a.files:
        cfg = json.load(open(a.config, encoding='utf-8')) if a.config else {}
        units = file_images(a.files, cfg)
    else:
        lay = Layout(inv.REPO)
        config = a.config or os.path.join(inv.REPO, 'tools', 'config', 'inventory-config.json')
        cfg = json.load(open(config, encoding='utf-8'))
        grouped = collections.OrderedDict()
        for img in inv.scope(cfg):
            if img['group'].get('scan') is not False and not img['group'].get('string_names'):
                grouped.setdefault(img['path'], []).append(img)
        units = list(grouped.values())
        ioctls += [(num(lo), num(hi)) for lo, hi in cfg.get('ioctls', {}).get('ranges', [])]
        inventory_dir = os.path.join(inv.REPO, lay.inventory_dir)
        a.out = a.out or os.path.join(inventory_dir, 'reach.jsonl')
        meta = {'reach_schema': 1, 'checklist_key': (read_checklist_meta(inventory_dir) or {}).get('key', ''),
                'tool': inventory_io.tool_digest()}
    tmp = tempfile.mkdtemp(prefix='reach-')
    try:
        if not a.files:
            for cmd in cfg.get('prepare', []):
                inv.subprocess.run([sys.executable if c == 'python3' else inv.fmt(c, tmp) for c in cmd], check=True,
                                   capture_output=True, cwd=inv.REPO)
        jobs = [(cfg, u, tmp, ranges, ioctls) for u in units]
        jobs.sort(key=lambda j: -sum(len(i['data']) for i in j[1]))
        if a.jobs > 1 and len(jobs) > 1:
            with multiprocessing.get_context('spawn').Pool(a.jobs, maxtasksperchild=4) as pool:
                rows = [r for part in pool.imap(analyse, jobs, 1) for r in part]
        else:
            rows = [r for j in jobs for r in analyse(j)]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    rank = ('direct', 'reaches') + MAY + ('not-hardware',)
    rows.sort(key=lambda r: (rank.index(r['verdict']), r['depth'], r['binary'], r['name']))
    text = inventory_io.jsonl_text(([meta] if meta else []) + rows)
    if a.out:
        with open(a.out, 'w', encoding='utf-8') as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    counts = collections.Counter(r['verdict'] for r in rows)
    print('%d functions: %s' % (len(rows), ', '.join('%s %d' % (v, counts[v]) for v in
          rank)), file=sys.stderr)


if __name__ == '__main__':
    main()

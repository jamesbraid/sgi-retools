"""The memory a unit uses beyond its own bytes, read from its instructions alone: where $sp is set and how deep the stack
goes, the addresses stores write to, and where blocks are copied. Each range names the instructions that show it and
whether it is sure. The ranges are what the instructions touch at constant addresses: the unit may use more."""
from .binary import M64, MASK32

CLUSTER = 0x100         # stores this close or nearer to one another make one range (the bridged gap is not sure)
EVIDENCE = 6            # instruction addresses kept per range
NEAR_SP = 8             # $sp steps this many words apart or fewer are one assignment (lui, then ori)
FRAME_WORDS = 16        # a routine's prologue: where its frame adjust is looked for
CCA = {2: 'uncached', 3: 'cached', 4: 'cached', 5: 'cached', 7: 'uncached'}


def wide(addr):
    """A 32-bit address as the 64-bit one the CPU uses."""
    return addr | 0xffffffff00000000 if addr >> 31 == 1 and not addr >> 32 else addr


def window(addr):
    """(name, cache) of the address window a 64-bit or sign-extended 32-bit address falls in, from its top bits."""
    a = wide(addr)
    if a >> 62 == 2:
        cca = a >> 59 & 7
        return 'xkphys-%d' % cca, CCA.get(cca, 'unspecified')
    if a >> 29 == 0x7fffffffc:
        return 'kseg0', 'cached by Config'
    if a >> 29 == 0x7fffffffd:
        return 'kseg1', 'uncached'
    if a >> 29 in (0x7fffffffe, 0x7ffffffff):
        return 'kseg%d' % (2 if a >> 29 == 0x7fffffffe else 3), 'mapped'
    return ('xkseg' if a >> 62 == 3 else 'xkuseg' if a >> 62 == 0 else 'xksseg'), 'mapped'


def frame(img, f):
    """Bytes of the frame the routine f (binary.Func) takes in its first FRAME_WORDS words, 0 when it takes none."""
    for w in img.words[f.start // 4:f.start // 4 + min(FRAME_WORDS, f.size // 4)]:
        if w >> 16 in (0x27bd, 0x67bd) and w & 0x8000:
            return 0x10000 - (w & 0xffff)
    return 0


def indirect(img, f):
    """True when the routine f (binary.Func) holds a jalr: a call this scan cannot follow."""
    return any(w >> 26 == 0 and w & 63 == 9 for w in img.words[f.start // 4:(f.start + f.size) // 4])


def depth(img, funcs, at):
    """(bytes, sure) the stack grows from the routine that holds byte offset at: its frame and the deepest frames along
    direct calls. sure is False when a call on the way is indirect or part of a cycle (the depth is a lower bound)."""
    by = {f.start: f for f in funcs}
    root = next((f.start for f in funcs if f.start <= at < f.start + f.size), None)
    if root is None:
        return 0, False
    best, sure, onpath = {}, [not indirect(img, by[root])], set()
    todo = [(root, iter(by[root].calls))]
    onpath.add(root)
    while todo:
        node, it = todo[-1]
        for c in it:
            if c not in by:         # an indirect call, or one into code this unit does not hold
                sure[0] = False
                continue
            if c in onpath:
                sure[0] = False
            elif c not in best:
                sure[0] = sure[0] and not indirect(img, by[c])
                onpath.add(c)
                todo.append((c, iter(by[c].calls)))
                break
        else:
            todo.pop()
            onpath.discard(node)
            best[node] = frame(img, by[node]) + max((best.get(c, 0) for c in by[node].calls if c in by and c != node), default=0)
    return best[root], sure[0]


def stack_tops(refs):
    """[(address of the instruction, value)] where a routine gives $sp a constant: of the steps that build it (lui, ori)
    the last one."""
    out = []
    steps = sorted(((pc, lo) for k, pc, lo, _ in refs.sites if k == 'sp'))
    for n, (pc, v) in enumerate(steps):
        if n + 1 < len(steps) and steps[n + 1][0] - pc <= 4 * NEAR_SP:
            continue
        out.append((pc, v))
    return out


def ranges(img, funcs, refs, segment):
    """[range] the unit's instructions show it uses beyond its own bytes. A range is {segment, low, high (not included),
    kind (stack, written or copy-target), window, cache, evidence (instruction addresses), sites, sure, why}."""
    out = []
    mask = M64 if img.base >> 32 else MASK32

    def own(lo):        # inside the bytes of the unit, in any spelling of its window
        return (lo - img.base) & mask < img.size if img.base >> 32 else img.offset(lo) is not None

    def entry(lo, hi, kind, ev, sites, sure, why):
        w, c = window(lo)
        return {'segment': segment, 'low': lo, 'high': hi, 'kind': kind, 'window': w, 'cache': c,
                'evidence': sorted(ev)[:EVIDENCE], 'sites': sites, 'sure': sure, 'why': why}
    stacks = []
    for pc, top in stack_tops(refs):
        if window(top) != ('xkseg', 'mapped') and window(top)[1] == 'mapped':       # a PROM runs with no TLB entry of its own: not a stack
            continue
        at = (pc - img.base) // 4 * 4
        deep, sure = depth(img, funcs, at)
        deep = max(deep, 8)
        stacks.append(entry(top - deep, top, 'stack', [pc], 1, sure,
                            ('$sp is set to the high end; the stack grows down by the frames of the deepest direct-call chain from the routine that sets it' if sure
                             else '$sp is set to the high end; it grows down by at least the frames of the deepest direct-call chain from the routine that sets it, which also calls indirectly or recurses')))
    merged = {}
    for s in stacks:        # one top set in several places: the range is the deepest chain's
        got = merged.get(s['high'])
        if got is None:
            merged[s['high']] = s
            continue
        pick = s if s['low'] < got['low'] else got
        merged[s['high']] = dict(pick, evidence=sorted(set(s['evidence']) | set(got['evidence']))[:EVIDENCE], sites=s['sites'] + got['sites'])
    out += list(merged.values())
    low = sorted((lo, hi, pc) for k, pc, lo, hi in refs.sites if k == 'store' and not own(lo) and not any(s['low'] <= lo < s['high'] for s in out))
    cur = None
    for lo, hi, pc in low:
        if cur and lo <= cur['high'] + CLUSTER and window(lo) == (cur['window'], cur['cache']):
            if lo > cur['high']:
                cur['sure'], cur['why'] = False, 'stores resolve to constant addresses within %#x of one another; the gaps between are bridged' % CLUSTER
            cur['high'] = max(cur['high'], hi)
            cur['sites'] += 1
            cur['evidence'] = sorted(set(cur['evidence']) | {pc})[:EVIDENCE]
        else:
            cur = entry(lo, hi, 'written', [pc], 1, True, 'stores resolve to these constant addresses')
            out.append(cur)
    for b in img.links or ():
        out.append(entry(b.link, b.link + b.length, 'copy-target', [img.base + o for o in b.at], len(b.at), b.exact,
                         {'elf': 'the block is the loadable segment of an ELF file in the unit, which gives where it runs',
                          'copy': 'the unit builds the source, the link address and the end of the copy as constants',
                          'calls': 'the calls into the block fit one link address; its extent is the routines around the first and last'}[b.how]))
    return sorted(out, key=lambda r: (r['low'], r['high'], r['kind']))

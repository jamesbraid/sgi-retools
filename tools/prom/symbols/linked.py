"""Find code a unit holds that runs at another address: a block the unit copies to RAM and jumps into, linked there
rather than where it sits in the ROM. An ELF file inside the unit gives the block exactly (its loadable segment). Without
one, calls carry the link address, so they land in no unit; they all land on routine starts of one block when the link
address is subtracted. Nothing is declared per image."""
from collections import Counter, namedtuple

from .. import elf


M28 = 0x0fffffff
MASK32 = 0xffffffff
MIN_HITS = 16           # distinct call targets that must land on a routine start under one offset
MIN_RATIO = 3           # how many times more voters the best offset needs than the best offset a block's length away
MAX_BLOCKS = 4          # blocks one unit may hold
VOTERS = 300            # call targets that vote for an offset: the rest only check it
NEAR_OFFSET = 0x100     # offsets this close to the best are the same block seen with its routines misaligned by a few words
NEAR = 64               # words either side of a source constant where the matching link constant must be
# rom, length: byte offset and size in the unit; link: the address it runs at, link28 its low 28 bits (all a jal holds);
# exact: link is the block's real address; how: elf (an embedded file's program header), copy (constants of the copy call)
# or calls (the call targets alone); hits, targets: call targets that land in it, and those that land in no unit;
# entry: byte offset of the file's entry point, skip: (lo, hi) the file's headers in front of it, which are not code;
# at: byte offsets of the instructions (or the file header) that show the block and where it runs
Link = namedtuple('Link', 'rom length link link28 exact how hits targets entry skip at', defaults=(None, None, ()))
PF_X = 1


def constants(words):
    """[(word index of the lui, 32-bit value)] of each lui followed within three words by an addiu or ori of the same
    register on itself."""
    out = []
    for i, w in enumerate(words):
        if w >> 26 != 0xf:
            continue
        rt, hi = (w >> 16) & 31, (w & 0xffff) << 16
        for n in words[i + 1:i + 4]:
            if (n >> 26 in (9, 0xd)) and (n >> 21) & 31 == rt == (n >> 16) & 31:
                lo = n & 0xffff
                out.append((i, (hi + (lo - 0x10000 if lo & 0x8000 else lo)) & MASK32 if n >> 26 == 9 else hi | lo))
                break
    return out


def _in_place(img, rom, va):
    """True when the unit already sits at va there: an ELF payload's own load, which is not linked elsewhere."""
    def wide(x):         # a 32-bit address as the 64-bit one the CPU uses
        return x if x >> 32 or not x >> 31 else x | 0xffffffff00000000
    return (wide(img.base) + rom - wide(va)) & 0xffffffffffffffff == 0


def embedded(img):
    """The Link of each executable loadable segment of each big-endian ELF file inside the unit, from its program headers."""
    out, at = [], 0
    while True:
        at = img.data.find(b'\x7fELF\x02\x02\x01', at)
        if at < 0:
            return out
        start, head = at, elf.headers(img.data[at:at + 0x1000])
        at += 4
        if head is None:
            continue
        entry, loads = head
        for t, flags, off, va, size, _ in loads:
            rom = start + off
            if t == elf.PT_LOAD and flags & PF_X and size and rom + size <= img.size and not _in_place(img, rom, va):
                hdr = (start, rom + entry - va) if off == 0 and 0 < entry - va < size else None
                out.append(Link(rom, size, va, va & M28, True, 'elf', 0, 0, rom + entry - va if hdr else None, hdr, (start,)))


def detect(img):
    """The blocks of the unit linked at another address, [Link], none when no offset explains enough of the calls
    that land in no unit. The unit's siblings are img.siblings, [(base, size)]."""
    from .binary import is_prologue       # binary imports this module
    base28, words = img.base & M28, img.words
    blocks = embedded(img)
    img.links, img.noncode = blocks, [b.skip for b in blocks if b.skip]
    sites = {}
    for i, w in enumerate(words):
        if w >> 26 in (2, 3):
            t = (w & 0x3ffffff) << 2
            if img.offset28(t, 4 * i) is None and not any((t - b) & M28 < n for b, n in img.siblings):
                sites.setdefault(t, []).append(4 * i)
    starts = {4 * i for i, w in enumerate(words) if is_prologue(w)}
    starts |= {img.offset28((w & 0x3ffffff) << 2, 4 * i) for i, w in enumerate(words) if w >> 26 == 3} - {None}
    for i, w in enumerate(words):         # a leaf routine has no prologue: the word after a return's delay slot may start one
        if w == 0x03e00008 and i + 2 < len(words):
            j = i + 2
            while j < len(words) and words[j] == 0:
                j += 1
            starts.add(4 * j)
    consts = constants(words)
    for k, b in enumerate(blocks):        # an embedded file's block: the calls from inside it that land in it, and those that land nowhere
        inside = {(w & 0x3ffffff) << 2 for i, w in enumerate(words) if w >> 26 in (2, 3) and b.rom <= 4 * i < b.rom + b.length
                  and ((w & 0x3ffffff) << 2) - b.link28 & M28 < b.length}
        blocks[k] = b._replace(hits=len(inside), targets=len(inside) + len(sites))
    while len(sites) >= MIN_HITS and len(blocks) < MAX_BLOCKS:
        targets = sorted(sites)
        voters = targets[::max(1, len(targets) // VOTERS)]
        votes = Counter((t - base28 - s) & M28 for t in voters for s in starts)
        if not votes:
            break
        delta = max(sorted(votes), key=votes.get)       # ties go to the lowest offset
        other = max((c for d, c in votes.items() if (d - delta + NEAR_OFFSET) & M28 > 2 * NEAR_OFFSET), default=0)
        fit = [t for t in targets if (t - delta - base28) & M28 in starts]
        if len(fit) < MIN_HITS or votes[delta] < MIN_RATIO * other:
            break
        blocks.append(_extent(img, delta, fit, sites, starts, consts, len(targets)))
        img.links = blocks
        sites = {t: v for t, v in sites.items() if t not in set(fit)}
    return blocks


def _extent(img, delta, fit, sites, starts, consts, total):
    """The Link for the offset delta (link28 minus rom28) that the call targets in fit agree on. The unit's copy
    call builds the source, the end and the link address as constants: when they are there they give all three, else
    the block runs from the routine of its first call or call target to the routine after its last."""
    base28, size = img.base & M28, img.size
    roms = [(t - delta - base28) & M28 for t in fit]
    at = [o for t in fit for o in sites[t]]
    first, last = min(min(roms), min(at)), max(max(roms), max(at))
    ends = sorted(starts | {size})
    lo = max((s for s in starts if s <= first), default=min(roms))
    hi = next((e for e in ends if e > last), size)
    high = img.base & 0xf0000000 if img.base >> 32 == 0 else 0      # a 64-bit address has bits a jal does not give
    link, exact, how = high | (lo + base28 + delta) & M28, False, 'calls'
    by = {}
    for i, v in consts:
        by.setdefault(v & M28, []).append((i, v))
    for i, v in sorted(consts):
        rom = (v - img.base) & M28 if v & 3 == 0 else size
        if rom >= size or rom > min(roms):
            continue
        for j, d in by.get((v + delta) & M28, ()):
            if abs(j - i) <= NEAR and d != v and d & 3 == 0:
                cut = sorted(b for k, b in consts if abs(k - i) <= NEAR and (b - img.base) & M28 >= max(roms) + 4 and (b - img.base) & M28 <= size)
                lo, link, exact, how = rom, d, True, 'copy'
                if cut:
                    hi = (cut[0] - img.base) & M28
                else:
                    hi = max(hi, max(roms) + 4)
                return Link(lo, hi - lo, link, (lo + base28 + delta) & M28, exact, how, len(fit), total, at=(4 * i, 4 * j))
    return Link(lo, hi - lo, link, (lo + base28 + delta) & M28, exact, how, len(fit), total, at=tuple(sorted(at)[:4]))

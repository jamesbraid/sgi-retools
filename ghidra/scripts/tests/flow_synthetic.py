#!/usr/bin/env python3
"""A small image for the flow walk behind ReXrefExport: what needs values carried across blocks.

  flow_synthetic.py write DIR     write DIR/flow.bin, flow-functions.tsv and flow-seeds.tsv
  flow_synthetic.py check DIR     compare DIR/xref-sites.jsonl and xref-functions.jsonl with the expected rows
"""
import json
import os
import sys

from mips_synthetic import BASE, DEVICE, ZERO, A0, A1, T0, T3, Image, hexa, image_bytes

S0 = 16
MAIN, LEAF, POOLED, POOL = BASE + 0x100, BASE + 0x200, BASE + 0x280, BASE + 0x300


def build():
    im = Image()
    im.function(MAIN)
    im.lui(S0, DEVICE >> 16)
    im.sw(ZERO, S0, 0x10, DEVICE + 0x10, rec=False)        # a constant store
    im.addiu(T3, ZERO, 1)
    im.beq(A0, ZERO, im.pc + 12)                           # skips the next instruction
    im.addiu(T3, ZERO, 2)
    im.sw(T3, S0, 0x100, DEVICE + 0x100, rec=False)        # base from the block above, value from two paths
    im.sw(ZERO, A1, 8, None, rec=False)                    # a1 points into a window the seeds name
    im.jal(LEAF)
    im.sw(ZERO, S0, 0x104, DEVICE + 0x104, rec=False)      # s0 survives the call
    im.sw(ZERO, A1, 8, None, rec=False)                    # the call clobbered a1: unresolved
    im.lw(T0, A0, 0)                                       # an unresolved pointer
    im.ret()
    im.function(LEAF)
    im.ret()
    im.function(POOLED)
    im.lui(T0, POOL >> 16)
    im.lw(T0, T0, POOL & 0xffff)                           # a pointer kept in the literal pool
    im.sw(ZERO, T0, 0, DEVICE + 0x200, rec=False)
    im.ret()
    im.at(POOL)
    im.word(DEVICE + 0x200)
    return im


# (address, width, value, grade, how)
WANT = [(DEVICE + 0x10, 4, '0x0', 'established', 'absolute'),
        (DEVICE + 0x100, 4, '0x1|0x2', 'inferred', 'absolute'),
        (None, 4, '0x0', 'inferred', 'mapping regs+0x28'),
        (DEVICE + 0x104, 4, '0x0', 'inferred', 'absolute'),
        (DEVICE + 0x200, 4, '0x0', 'established', 'base+offset')]


def write(out):
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, 'flow.bin'), 'wb') as f:
        f.write(image_bytes(build()))
    with open(os.path.join(out, 'flow-functions.tsv'), 'w') as f:
        f.write('%s\n%s\n%s\nliterals %s\n' % (hexa(MAIN), hexa(LEAF), hexa(POOLED), hexa(POOL)))
    with open(os.path.join(out, 'flow-seeds.tsv'), 'w') as f:
        f.write('argument\tFUN_%x\ta1\tregs\t32\n' % MAIN)


def check(out):
    def rows(name):
        with open(os.path.join(out, name)) as f:
            return [json.loads(l) for l in f]
    got = [(r['address'], r['width'], r['value'], r['grade'], r['how']) for r in rows('xref-sites.jsonl')
           if r['kind'] == 'store']
    want = [('' if a is None else hexa(a), w, v, g, h) for a, w, v, g, h in WANT]
    unplaced = {r['entry']: r['unplaced'] for r in rows('xref-functions.jsonl') if r['unplaced']}
    if got != want or unplaced != {hexa(MAIN): 2}:
        print('FAIL flow\n  got  %s %s\n  want %s' % (got, unplaced, want))
        return 1
    print('PASS flow: %d stores, 2 unplaced' % len(got))
    return 0


if __name__ == '__main__':
    sys.exit({'write': write, 'check': check}[sys.argv[1]](sys.argv[2]) or 0)

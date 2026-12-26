#!/usr/bin/env python3
"""A small image for the flow walk behind ReXrefExport: what needs values carried across blocks.

  flow_synthetic.py write DIR     write DIR/flow.bin, flow-functions.tsv and flow-seeds.tsv
  flow_synthetic.py check DIR     compare DIR/xref-sites.jsonl and xref-functions.jsonl with the expected rows
"""
import json
import os
import sys

from mips_synthetic import BASE, DEVICE, ZERO, A0, A1, T0, T1, T2, T3, Image, hexa, i_type, r_type, image_bytes

A2, S0, GP, SP = 6, 16, 28, 29
MAIN, LEAF, POOLED, POOL = BASE + 0x100, BASE + 0x200, BASE + 0x280, BASE + 0x300
CALLER, SINK = BASE + 0x180, BASE + 0x240
RULES, STREAM, ACCESS, LIKELY = BASE + 0x400, BASE + 0x500, BASE + 0x580, BASE + 0x5c0
ORPHAN, HIGH, STRAY, LOOP = BASE + 0x600, BASE + 0x640, BASE + 0x680, BASE + 0x6c0
TAIL, BACK = BASE + 0x740, BASE + 0x780
LINK, TABLE = BASE + 0x7c0, BASE + 0x800
SLOT = BASE + 0x210
BRANCHER, BRANCHED, HIGHSLOT = BASE + 0x40, BASE + 0x60, BASE + 0x80
SWITCH, ALWAYS = BASE + 0xa0, BASE + 0xd0
DEAD, UNENTERED = BASE + 0x2c0, BASE + 0x250
RESTREAM = BASE + 0x340
STUB = BASE + 0x3b0
PIC, SEND, SENDS = BASE + 0x900, BASE + 0x940, BASE + 0x980
PARTIAL = BASE + 0x9c0
LOST = BASE + 0xa00
LOCAL = BASE + 0xa80
ONE, OTHER, EITHER = BASE + 0xb00, BASE + 0xb20, BASE + 0xb40
SPLINTER = BASE + 0x9ac


def build():
    im = Image()
    im.function(BRANCHER)                                  # branches into another function with the pointer in t0
    im.addu(T0, A1, ZERO)
    im.word(i_type(5, A0, ZERO, (BRANCHED - (im.pc + 4)) >> 2))
    im.nop()
    im.ret()
    im.function(BRANCHED)
    im.sw(ZERO, T0, 4, None, rec=False)
    im.ret()
    im.function(HIGHSLOT)                                  # a relocated lui in the delay slot of a jumped-to branch
    im.lui(S0, DEVICE >> 16)
    im.beq(A0, ZERO, HIGHSLOT + 20)
    im.ret()
    im.word(i_type(4, ZERO, ZERO, 1))                      # b to the sw
    im.lui(T0, 0)
    im.sw(ZERO, S0, 0x324, None, rec=False)
    im.ret()
    im.function(SWITCH)                                    # a jump table Ghidra cannot follow leaves its case in a hole
    im.beq(A0, ZERO, SWITCH + 32)
    im.word(r_type(T0, 0, 0, 0, 8))                        # jr t0
    im.nop()
    im.lui(S0, DEVICE >> 16)                               # the case
    im.sw(ZERO, S0, 0x328, None, rec=False)
    im.ret()
    im.ret()
    im.function(ALWAYS)                                    # bgezl zero never falls through
    im.lui(S0, DEVICE >> 16)
    im.word(i_type(5, A0, ZERO, (ALWAYS + 24 - (im.pc + 4)) >> 2))     # bne a0, past the next three
    im.nop()
    im.addu(S0, A1, ZERO)                                  # the base is lost on this path
    im.word(i_type(1, ZERO, 3, (LEAF - (im.pc + 4)) >> 2))
    im.nop()
    im.sw(ZERO, S0, 0x32c, None, rec=False)
    im.ret()
    im.function(DEAD)                                      # a packet in code only Ghidra's fall-through reaches
    im.word(i_type(1, ZERO, 3, (LEAF - (im.pc + 4)) >> 2))
    im.nop()
    im.lui(T0, 1)
    im.addiu(T0, T0, 0x10)
    im.sw(T0, A0, 0, None, rec=False)
    im.sw(ZERO, A0, 4, None, rec=False)
    im.addiu(A0, A0, 8)
    im.ret()
    im.function(RESTREAM)                                  # a late path makes the header block open its own stream
    im.addiu(T3, ZERO, 1)
    im.lui(T0, 1)
    im.addiu(T0, T0, 0x10)
    im.beq(A0, ZERO, im.pc + 44)                           # to the late path
    im.sw(ZERO, A1, 0, None, rec=False)
    head = im.pc
    im.sw(T0, A1, 0, None, rec=False)
    im.beq(A2, ZERO, im.pc + 8)
    im.addiu(A1, A1, 4)                                    # must follow the header's stream, not the first one
    im.sw(ZERO, A1, 0, None, rec=False)
    im.addiu(A1, A1, 4)
    im.ret()
    im.lw(A1, T3, 0)
    im.word(i_type(4, ZERO, ZERO, (head - (im.pc + 4)) >> 2))
    im.nop()
    im.at(STUB)                                            # no function, and analysis typed the words as data
    im.lui(S0, DEVICE >> 16)
    im.sw(ZERO, S0, 0x340, None, rec=False)
    im.ret()
    im.function(UNENTERED)                                 # blocks the walk cannot enter still follow each other
    im.addiu(T3, ZERO, 1)                                  # not a jump first, or Ghidra makes a thunk
    im.word(i_type(1, ZERO, 3, (LEAF - (im.pc + 4)) >> 2))
    im.nop()
    im.lui(S0, DEVICE >> 16)
    im.beq(A0, ZERO, im.pc + 8)
    im.sw(ZERO, S0, 0x330, None, rec=False)
    im.lw(T0, GP, 4)                                       # gp holds in code nothing is seen to reach
    im.sw(ZERO, T0, 8, None, rec=False)
    im.ret()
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
    im.lw(T0, GP, 4)                                       # the same through gp, which the seeds state
    im.sw(ZERO, T0, 0, DEVICE + 0x204, rec=False)
    im.ret()
    im.function(CALLER)                                    # a1 is a window pointer, as the seeds say
    im.addiu(SP, SP, -16)
    im.sw(A1, SP, 0, None, rec=False)                      # spilled across a call
    im.jal(LEAF)
    im.lw(T0, SP, 0)
    im.sw(ZERO, T0, 4, None, rec=False)
    im.lw(A0, SP, 0)
    im.jal(SINK)
    im.lw(T0, SP, 0)
    im.addiu(T1, ZERO, 0)
    loop = im.pc
    im.sll(T2, T1, 5)                                      # an unrolled loop: the index is soon forgotten
    im.addu(T2, T0, T2)
    im.sw(ZERO, T2, 0x20, None, rec=False)
    im.addiu(T1, T1, 1)
    im.word(i_type(5, T1, T3, (loop - (im.pc + 4)) >> 2))  # bne t1, t3, loop
    im.nop()
    im.ret()
    im.function(SINK)
    im.sw(ZERO, A0, 8, None, rec=False)                    # the argument its only caller passes
    im.ret()
    im.function(RULES)                                     # one pointer per configured rule
    im.lw(T0, A0, 656)                                     # field
    im.sw(ZERO, T0, 0x10, None, rec=False)
    im.lui(T0, POOL >> 16)
    im.lw(T0, T0, (POOL + 8) & 0xffff)                     # global
    im.sw(ZERO, T0, 0x14, None, rec=False)
    im.lw(T0, A0, 0x1b4)                                   # chain: array, index, slot, record, field
    im.lw(T1, GP, 0x40)
    im.sll(T1, T1, 2)
    im.addu(T0, T0, T1)
    im.lw(T0, T0, 0)
    im.lw(T0, T0, 8)
    im.sw(ZERO, T0, 0x18, None, rec=False)
    im.lui(A0, DEVICE >> 16)
    im.addiu(A1, ZERO, 7)
    im.jal(ACCESS)                                         # accessor
    im.ret()
    im.function(STREAM)                                    # a packet of two data words through a stepped pointer
    im.lui(T0, 1)
    im.addiu(T0, T0, 0x10)
    im.sw(T0, A0, 0, None, rec=False)
    im.sw(ZERO, A0, 4, None, rec=False)
    im.sw(ZERO, A0, 8, None, rec=False)
    im.addiu(A0, A0, 12)
    im.addu(T2, A1, A2)                                    # a packet through buffer + index + 16
    im.addiu(T2, T2, 16)
    im.sw(T0, T2, 0, None, rec=False)
    im.sw(ZERO, T2, 4, None, rec=False)
    im.addiu(T2, T2, 8)
    im.ret()
    im.function(ACCESS)
    im.ret()
    im.function(LIKELY)                                    # a store in a branch-likely delay slot
    im.lui(S0, DEVICE >> 16)
    im.word(i_type(0x14, A0, ZERO, 1))                     # beql a0, +1
    im.sw(ZERO, S0, 0x300, None, rec=False)
    im.addiu(T3, S0, 0x310)
    im.word(i_type(0x14, A0, ZERO, 1))                     # beql a0, +1: the slot sets t3 when taken only
    im.addiu(T3, S0, 0x320)
    im.sw(ZERO, T3, 0, None, rec=False)                    # the fall-through, the target being past it
    im.ret()
    im.function(ORPHAN)                                    # no function is named here: only fill finds it
    im.lui(S0, DEVICE >> 16)
    im.sw(ZERO, S0, 0x304, None, rec=False)
    im.ret()
    im.function(HIGH)                                      # the lui's upper half is left to a relocation
    im.lui(T0, 0)
    im.sw(ZERO, T0, 0x308, None, rec=False)
    im.ret()
    im.function(STRAY)                                     # a caller that says nothing about SINK's argument
    im.jal(SINK)
    im.ret()
    im.function(LOOP)                                      # an accessor in a loop: the first register is known
    im.addiu(S0, ZERO, 0)
    im.lui(S0, DEVICE >> 16)
    again = im.pc
    im.addu(A0, S0, ZERO)
    im.addiu(A1, ZERO, 9)
    im.jal(ACCESS)
    im.addiu(S0, S0, 4)
    im.word(i_type(5, S0, ZERO, (again - (im.pc + 4)) >> 2))
    im.nop()
    im.ret()
    im.at(TAIL)                                            # code before the entry of the routine that owns it
    im.nop()
    im.nop()                                               # a seed names a function here
    im.ret()
    im.function(BACK)
    im.addiu(T3, ZERO, 1)                                  # not a jump first, or Ghidra makes a thunk
    im.word(i_type(4, ZERO, ZERO, (TAIL - (im.pc + 4)) >> 2))
    im.nop()
    im.function(LINK)                                      # bgezall zero always calls, so its slot always runs
    im.lui(S0, DEVICE >> 16)
    im.addiu(A1, ZERO, 0xb)
    im.word(i_type(1, ZERO, 0x13, (ACCESS - (im.pc + 4)) >> 2))
    im.addiu(A0, S0, 0x30c)
    im.ret()
    im.function(SLOT)                                      # a branch into another branch's delay slot
    im.lui(S0, DEVICE >> 16)
    head = im.pc + 8
    im.beq(ZERO, ZERO, head + 4)
    im.word(i_type(5, A0, ZERO, 5))                        # bnez a0, out: only the back edge reaches it
    im.sw(ZERO, S0, 0x31c, None, rec=False)
    im.sw(ZERO, S0, 0x320, None, rec=False)
    im.word(i_type(5, A1, ZERO, (head - (im.pc + 4)) >> 2))
    im.nop()
    im.ret()
    im.function(PIC)                                       # an address computed from t9, the way PIC finds gp
    rel = (DEVICE + 0x338 - PIC) & 0xffffffff
    im.lui(T0, (rel + 0x8000) >> 16)
    im.addiu(T0, T0, rel & 0xffff)
    im.addu(T0, T0, 25)
    im.sw(ZERO, T0, 0, None, rec=False)
    im.ret()
    im.function(SEND)
    im.ret()
    im.function(SENDS)                                     # an ioctl number sent, one only built, and two compares
    im.lui(A1, 0x6d67)
    im.word((3 << 26) | ((SEND >> 2) & 0x3ffffff))     # jal with the number finished in its delay slot
    im.ori(A1, A1, 2)
    im.lui(T0, 0x6f64)
    im.ori(T0, T0, 1)
    im.addiu(T1, ZERO, 0x123)
    im.word(i_type(0xb, A0, T1, 0x130))                    # sltiu t1, a0, 0x130
    im.ret()
    im.function(SPLINTER)                                  # a switch case Ghidra split off the dispatcher above
    im.addiu(T1, ZERO, 0x124)
    im.ret()
    im.function(PARTIAL)                                   # a command word: a known opcode under a loaded payload
    im.lui(S0, DEVICE >> 16)
    im.lw(T1, S0, 0x500)
    im.sll(T1, T1, 16)
    im.ori(T1, T1, 0x61)
    im.sw(T1, S0, 0x400, None, rec=False)
    im.ret()
    im.function(LOST)                                      # an unknown index, and two paths, keep the window
    im.addu(T0, A0, 7)
    im.sw(ZERO, T0, 0x20, None, rec=False)
    q = im.pc                                              # one path enters late, and the body is only reached later still
    im.word(i_type(4, A1, ZERO, 7))
    im.addiu(T0, A0, 0x10)
    im.word(i_type(4, ZERO, ZERO, 7))
    im.nop()
    im.addu(T1, T0, 7)
    im.sw(ZERO, T1, 0, None, rec=False)
    im.ret()
    im.word(i_type(4, ZERO, ZERO, -7 & 0xffff))
    im.addiu(T0, A0, 0x30)
    im.word(i_type(4, ZERO, ZERO, -7 & 0xffff))
    im.nop()
    assert im.pc == q + 48
    im.function(LOCAL)                                     # the prologue a local entry point skips
    rel = (DEVICE + 0x300 - LOCAL) & 0xffffffff
    im.lui(GP, (rel + 0x8000) >> 16)
    im.addiu(GP, GP, rel & 0xffff)
    im.addu(GP, GP, 25)
    im.function(LOCAL + 12)
    im.sw(ZERO, GP, 0x34, None, rec=False)
    im.jal(ACCESS)                                         # an accessor given an address nobody knows
    im.nop()
    im.ret()
    im.function(ONE)                                       # two callers pass two places in one window
    im.jal(EITHER)
    im.nop()
    im.ret()
    im.function(OTHER)
    im.jal(EITHER)
    im.nop()
    im.ret()
    im.function(EITHER)
    im.sw(ZERO, A0, 0, None, rec=False)
    im.ret()
    im.at(POOL)
    im.word(DEVICE + 0x200)
    im.word(DEVICE + 0x204)
    im.word(0)
    im.at(TABLE)                                           # data that reads as a store, outside the code section
    im.lui(S0, DEVICE >> 16)
    im.sw(ZERO, S0, 0x314, None, rec=False)
    im.ret()
    return im


# (address, width, value, grade, how)
WANT = [(None, 4, '0x0', 'inferred', 'mapping regs+0x64'),
        (DEVICE + 0x324, 4, '0x0', 'inferred', 'absolute'),
        (DEVICE + 0x328, 4, '0x0', 'established', 'absolute'),
        (DEVICE + 0x32c, 4, '0x0', 'inferred', 'absolute'),
        (DEVICE + 0x10, 4, '0x0', 'established', 'absolute'),
        (DEVICE + 0x100, 4, '0x1|0x2', 'inferred', 'absolute'),
        (None, 4, '0x0', 'inferred', 'mapping regs+0x28'),
        (DEVICE + 0x104, 4, '0x0', 'inferred', 'absolute'),
        (None, 4, '0x0', 'inferred', 'mapping regs+0x44'),     # through the spilled pointer
        (None, 4, '0x0', 'inferred', 'mapping regs+0x60'),     # the loop's first iteration
        (DEVICE + 0x31c, 4, '0x0', 'inferred', 'absolute'),
        (DEVICE + 0x320, 4, '0x0', 'inferred', 'absolute'),
        (None, 4, '0x0', 'inferred', 'mapping regs+0x48'),     # the derived argument
        (DEVICE + 0x330, 4, '0x0', 'inferred', 'absolute'),
        (DEVICE + 0x20c, 4, '0x0', 'inferred', 'base+offset'),
        (DEVICE + 0x200, 4, '0x0', 'established', 'base+offset'),
        (DEVICE + 0x204, 4, '0x0', 'inferred', 'base+offset'),
        (DEVICE + 0x340, 4, '0x0', 'established', 'absolute'),
        (None, 4, '0x0', 'inferred', 'mapping field+0x10'),
        (None, 4, '0x0', 'inferred', 'mapping global+0x14'),
        (None, 4, '0x0', 'inferred', 'mapping chain+0x18'),
        (DEVICE, 4, '0x7', 'inferred', 'absolute'),
        (DEVICE + 0x300, 4, '0x0', 'established', 'absolute'),
        (DEVICE + 0x310, 4, '0x0', 'inferred', 'absolute'),    # the untaken likely branch
        (DEVICE + 0x304, 4, '0x0', 'established', 'absolute'),
        (DEVICE + 0x308, 4, '0x0', 'established', 'absolute'),
        (DEVICE, 4, '0x9', 'inferred', 'loop'),
        (DEVICE + 0x30c, 4, '0xb', 'inferred', 'absolute'),
        (DEVICE + 0x338, 4, '0x0', 'inferred', 'absolute'),
        (DEVICE + 0x400, 4, 'load@0x%x' % (PARTIAL + 4), 'established', 'absolute'),
        (None, 4, '0x0', 'inferred', 'unplaced regs'),
        (None, 4, '0x0', 'inferred', 'unplaced regs'),
        (DEVICE + 0x334, 4, '0x0', 'inferred', 'absolute'),
        (None, 4, '?', 'inferred', 'unplaced unknown'),
        (None, 4, '0x0', 'inferred', 'unplaced regs')]
IOCTLS = [('0x123', 'handled'), ('0x124', 'handled'), ('0x130', 'boundary'), ('0x6d670002', 'sent'), ('0x6f640000', 'constant'),
          ('0x6f640001', 'constant')]
# the stream's stores: value, then position, the pointer's furthest step and the displacement
CURSORS = [('0x10010', '0 8 0'), ('0x0', '4 8 4'), ('0x0', '0 8 0'), ('0x10010', '0 8 0'), ('0x0', '4 8 0'),
           ('0x10010', '0 12 0'), ('0x0', '4 12 4'), ('0x0', '8 12 8'), ('0x10010', '0 8 0'), ('0x0', '4 8 4')]


def write(out):
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, 'flow.bin'), 'wb') as f:
        f.write(image_bytes(build()))
    with open(os.path.join(out, 'flow-functions.tsv'), 'w') as f:
        f.write(''.join(hexa(a) + '\n' for a in (MAIN, CALLER, LEAF, SINK, POOLED, RULES, STREAM, ACCESS, LIKELY, HIGH, STRAY, LOOP, BACK, LINK, SLOT, BRANCHER, BRANCHED, HIGHSLOT, SWITCH, ALWAYS, DEAD, UNENTERED, RESTREAM, PIC, SEND, SENDS, SPLINTER, PARTIAL, LOST, LOCAL, LOCAL + 12, ONE, OTHER, EITHER))
                + 'literals %s\n' % hexa(POOL) + 'data %s\n' % hexa(TABLE)
                + ''.join('word %s\n' % hexa(STUB + i) for i in (0, 4)))
    with open(os.path.join(out, 'flow-seeds.tsv'), 'w') as f:
        f.write('argument\tFUN_%x\ta1\tregs\t32\n' % MAIN)
        f.write('argument\tFUN_%x\ta1\tregs\t64\n' % CALLER)
        f.write('argument\tFUN_%x\ta1\tregs\t96\n' % BRANCHER)
        f.write('argument\tFUN_%x\ta0\tregs\t128\n' % LOST)
        f.write('argument\tFUN_%x\ta0\tregs\t256\n' % ONE)
        f.write('argument\tFUN_%x\ta0\tregs\t264\n' % OTHER)
        f.write('gp\t%d\n' % (POOL | 0xffffffff00000000))
        f.write('field\t(?:FUN_%x)\t656\t4\tfield\t0\n' % RULES)
        f.write('global\t.lit8\t8\t\tglobal\t0\n')
        f.write('chain\t0\t4\t64\t436\t8:chain:0\n')
        f.write('accessor\tFUN_%x\t0\t1\tw\t4\n' % ACCESS)
        f.write('streams\n')
        f.write('passes\n')
        f.write('hi16\t-\t%d\t.lit8\t%d\n' % (HIGH, DEVICE - POOL))
        f.write('hi16\t-\t%d\t.lit8\t%d\n' % (HIGHSLOT + 24, DEVICE - POOL))
        f.write('function\t-\t%d\tnamed_by_seed\n' % LEAF)
        f.write('function\t-\t%d\tnot_mapped\n' % 0xa800000000000000)      # a 64-bit kernel address
        f.write('function\t-\t%d\tinside\n' % (TAIL + 4))
        f.write('fill\t.text\t.lit8\n')
        f.write('words\nblocks\n')
        f.write('function\t-\t%d\tnext_named\n' % PARTIAL)       # where the dispatcher's text ends
        f.write('sender\tFUN_%x\n' % SEND)
        f.write('number\t%d\t%d\n' % (0xffff0000, 0x6f640000))
        f.write('dispatcher\tFUN_%x\t256\t511\n' % SENDS)


def check(out):
    def rows(name):
        with open(os.path.join(out, name)) as f:
            return [json.loads(l) for l in f]
    got = [(r['address'], r['width'], r['value'], r['grade'], r['how']) for r in rows('xref-sites.jsonl')
           if r['kind'] == 'store']
    want = [('' if a is None else hexa(a), w, v, g, h) for a, w, v, g, h in WANT]
    passed = sorted({r['how'] for r in rows('xref-sites.jsonl') if r['kind'] == 'pass'})
    cursors = [(r['value'], r['how']) for r in rows('xref-sites.jsonl') if r['kind'] == 'cursor' and
               r['function'] in (hexa(DEAD), hexa(STREAM), hexa(RESTREAM))]
    unplaced = {r['entry']: r['unplaced'] for r in rows('xref-functions.jsonl') if r['unplaced']}
    ioctls = sorted((r['value'], r['how']) for r in rows('xref-sites.jsonl') if r['kind'] == 'ioctl')
    if ioctls != IOCTLS:
        print('FAIL flow ioctls %s' % ioctls)
        return 1
    sites = rows('xref-sites.jsonl')
    bits = [r['bits'] for r in sites if r.get('bits') and r['function'] == hexa(PARTIAL)]
    words = [r['value'] for r in sites if r['kind'] == 'word' and r['function'] == hexa(MAIN)]
    graphs = [r['value'] for r in sites if r['kind'] == 'cfg' and r['function'] == hexa(PARTIAL)]
    cfg = {r['function'] for r in sites if r['kind'] == 'cfg'}
    bare = [r['site'] for r in sites if r['kind'] in ('store', 'rmw') and ('block' not in r or r['function'] not in cfg)]
    if bare or bits != ['0x61:0xff9e'] or '0x1|0x2' not in words or graphs != ['1;']:
        print('FAIL flow tokens %s %s %s %s' % (bare, bits, words, graphs))
        return 1
    slot = [r['address'] for r in sites if r['site'] == hexa(LIKELY + 8) and r['kind'] == 'store']
    if slot != [hexa(DEVICE + 0x300)]:
        print('FAIL flow delay-slot store not at its own address %s' % slot)
        return 1
    if not any(p.startswith('FUN_%x regs ' % SINK) for p in passed):
        print('FAIL flow passes %s' % passed)
        return 1
    if got != want or cursors != CURSORS or unplaced != {hexa(MAIN): 2, hexa(RULES): 4, hexa(STREAM): 5, hexa(DEAD): 2, hexa(RESTREAM): 3}:
        print('FAIL flow\n  got  %s %s %s\n  want %s %s' % (got, cursors, unplaced, want, CURSORS))
        return 1
    print('PASS flow: %d stores, 16 unplaced' % len(got))
    return 0


if __name__ == '__main__':
    sys.exit({'write': write, 'check': check}[sys.argv[1]](sys.argv[2]) or 0)

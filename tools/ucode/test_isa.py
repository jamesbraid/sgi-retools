#!/usr/bin/env python3
"""Known words for each description in isa/.

Run from the repository root: tools/re-run python3 tools/ucode/test_isa.py
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ucodedis  # noqa: E402


def load(name, variant=None):
    return ucodedis.load(os.path.join(HERE, 'isa', name + '.toml'), variant)


class Words(unittest.TestCase):
    def check(self, isa, cases, address=0x2000):
        for word, text in cases:
            with self.subTest(word=hex(word)):
                i = isa.decode(word, address)
                self.assertEqual(None if i.mnemonic is None else i.text, text)

    def test_vice_msp(self):
        self.check(load('vice', 'msp'), [
            (0x34030007, 'ori v1,zero,0x7'),
            (0x44c30000, 'ctc1 v1,$0'),
            (0x48806800, 'mtc2 zero,$v13[0]'),
            (0x1060000e, 'beq v1,zero,203c'),
            (0x4a000000, 'VMULF $v0,$v0,$v0[0]'),
            (0x4a00002e, None),                              # function 46 is unplaced
            (0xc800207f, 'LQV $v0[0],2032(zero)'),
        ])

    def test_vice_bsp(self):
        self.check(load('vice', 'bsp'), [
            (0x0000, 'NOP'),
            (0x1fff, 'B.true 2000'),
            (0x4200, 'ADDC r0,r0,r0'),
            (0x4a00, None),                                  # only ADD takes the extension bit
            (0xec00, None),                                  # format D opcode 11 is unused
        ])

    def test_odsy_buzz(self):
        isa = load('odsy-buzz')
        self.check(isa, [(1 << 19, 'idle')])
        self.assertEqual(isa.decode(1).text[-5:], '  end')
        self.assertEqual(isa.hex(1 << 19), '0000 0000 0000 0000 0008 0000')

    def test_kona_ged(self):
        self.check(load('kona-ged'), [
            (0x00000000, 'nop'),
            (0x04000000, 'ctl +fetch'),
            (0x68020001, 'xfer5 r54 -> 001'),
            (0x8031406d, 'load0 r49, 0x406d  (state 16, word 06d)'),
        ])

    def test_aic7xxx(self):
        # words assembled by hand from the public aicasm encoding
        isa = load('aic7xxx')
        self.check(isa, [
            (0x00006a5a, 'mvi   SCSISEQ, 0x5a'),
            (0x02016a00, 'and   SXFRCTL0, ALLZEROS, A'),
            (0x01916a21, 'mvi   INTSTAT, 0x21 ret'),
            (0x026d3bff, 'mov   DINDIR, R_3B'),
            (0x0a65650c, 'ror   SINDEX, SINDEX, 4'),
            (0x106a6500, 'jmp   0x06a'),                      # ret bit is part of a branch address
            (0x17496aa3, 'call  0x149, mvi 0xa3'),
            (0x1f6fa3ff, 'jz    SCB_03, 0xff, 0x16f'),
            (0x0c000000, None),                              # opcode 6 is rewritten before download
        ])

# gr4-hq is tested through its caller, tools/gr4/test_hq_ucode_disasm.py.
if __name__ == '__main__':
    unittest.main()

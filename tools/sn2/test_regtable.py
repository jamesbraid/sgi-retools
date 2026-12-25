#!/usr/bin/env python3
"""Test regtable.py against a hand-built table. Run from the repository root."""
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import regtable  # noqa: E402

BASE = 0x1000


class RegTableTest(unittest.TestCase):
    def test_shared_fields_and_overlong_count(self):
        strings = b'\0A\0B\0DATA\0'
        fields = struct.pack('<IBBH', 5, 7, 0, 0xb)
        # both registers use field 0; the descriptor counts one register more than exists
        regs = struct.pack('<IHHQ', 1, 0, 1, 0x10) + struct.pack('<IHHQ', 3, 0, 1, 0x18) + bytes(16)
        f, r, s = 48, 56, 56 + len(regs)
        image = struct.pack('<QQQQI', BASE + r, BASE + f, BASE + s, 0, 3).ljust(48, b'\0') + fields + regs + strings
        table = regtable.read_table(image, 0, BASE)
        self.assertEqual(table['descriptor_count'], 3)
        self.assertEqual([(x['name'], x['number']) for x in table['registers']], [('A', 0x10), ('B', 0x18)])
        self.assertEqual(table['registers'][1]['fields'], [{'name': 'DATA', 'hi': 7, 'lo': 0, 'flags': 0xb}])


if __name__ == '__main__':
    unittest.main()

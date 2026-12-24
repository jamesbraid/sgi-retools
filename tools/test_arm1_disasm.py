import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), 'kona'))
from arm1_disasm import is_pointer, window_note  # noqa: E402

BASE, RO = 0x0c000000, 0x40000


class Pointer(unittest.TestCase):
    def test_addresses_are_data_and_instructions_are_not(self):
        symbols = {0x0404b130: ['RGBA8_8_16']}
        self.assertTrue(is_pointer(0x0c026590, BASE, RO, symbols))
        self.assertTrue(is_pointer(0x0404b130, BASE, RO, symbols))
        self.assertFalse(is_pointer(0xe1a00000, BASE, RO, symbols))     # mov r0, r0
        self.assertFalse(is_pointer(0x0c000002, BASE, RO, symbols))     # unaligned


    def test_window_accesses_are_named(self):
        window = {'base_register': 'r9', 'range': [{'first': 0x800, 'last': 0x9ff, 'name': 'data'}]}
        self.assertEqual(window_note('str r0, [r9, #0x8c0]', window), '  ; data')
        self.assertEqual(window_note('str r0, [r8, #0x8c0]', window), '')


if __name__ == '__main__':
    unittest.main()

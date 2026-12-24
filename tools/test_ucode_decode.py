import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), 'kona'))
from ucode_decode import Arm, Ged  # noqa: E402


class Decoder(unittest.TestCase):
    def test_a_record_is_no_better_than_what_it_points_at(self):
        arm = Arm.__new__(Arm)
        arm.formats = [
            {'name': 'list', 'words': [{'type': 'fields', 'fields': [{'name': 'x', 'bits': [0, 0], 'unknown': True}]}]},
            {'name': 'group', 'words': [{'name': 'list', 'type': 'ptr'}]},
            {'name': 'module', 'words': [{'name': 'group', 'type': 'ptr'}]}]
        arm.format = {0x10: 'module', 0x14: 'group', 0x18: 'list'}
        arm.names = {a: [n] for a, n in arm.format.items()}
        arm.spans = ((0x10, 0x1c),)
        arm.addrs = sorted(arm.names)
        arm.mem = {0x10: 0x14, 0x14: 0x18, 0x18: 1}
        self.assertEqual(arm.decode(0x10)[2], ['group points at a record with gaps'])
        arm.mem[0x18] = 0
        self.assertEqual(arm.decode(0x10)[2], [])

    def test_a_delay_slot_reached_earlier_does_not_hide_the_jump_target(self):
        ged = Ged.__new__(Ged)
        op = {'name': 'op', 'bits': [29, 27]}
        ged.formats = {
            0: {'name': 'control', 'fields': [{'name': 'bad', 'bits': [0, 0], 'unknown': True}]},
            1: {'name': 'transfer', 'fields': [op, {'name': 'target', 'bits': [9, 0]}]}}
        ged.slot_registers = set()
        jump = 0x40000000
        # From 1: 2 jumps to 0, and 0 jumps to 4 with word 1, already run, as its delay slot.
        ged.prog = [jump | 4, 0, jump | 0, 0, 1, jump | 4, 0]
        self.assertEqual(ged.follow(1)[0], ['control bad'])


if __name__ == '__main__':
    unittest.main()

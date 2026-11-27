#!/usr/bin/env python3
"""Tests for the device map loader: the keys, kinds, spaces, overlaps and the pointers into the repo."""
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from defslib import address_map  # noqa: E402
from testkit import HERE, CurrentRepoTest  # noqa: E402

CHECK = os.path.join(HERE, "address-map-check")
MAP = "devices/address-map.toml"


def region(**kw):
    r = {"platform": '"p1"', "name": '"uart"', "base": "0x1000", "length": "0x40", "unit": '"uart"',
         "kind": '"registers"', "grade": '"established"', "from": '"platforms/p1.md#the-map"'}
    r.update(kw)
    return "[[region]]\n" + "".join("%s = %s\n" % (k, v) for k, v in r.items() if v is not None) + "\n"


class AddressMapTest(CurrentRepoTest):
    def setUp(self):
        super().setUp()
        self.write("platforms/p1.md", "# P1\n\n## The map\n\ntext\n")

    def errors(self, *regions):
        self.write(MAP, "".join(regions))
        return address_map.check_repo(self.root)

    def assertOne(self, errs, text):
        self.assertEqual(len(errs), 1, errs)
        self.assertIn(text, errs[0])

    def test_clean_map_passes(self):
        self.assertEqual(self.errors(region(), region(name='"rom"', base="0x0", unit='"none"', kind='"rom"')), [])

    def test_length_may_be_absent(self):
        self.assertEqual(self.errors(region(length=None)), [])

    def test_node_local_space_and_formula(self):
        ok = region(space='"node-local"', base_formula='"nasid << 33"', kind='"bus"')
        self.assertEqual(self.errors(ok), [])
        self.assertOne(self.errors(region(base_formula='"nasid << 33"')), "base_formula needs")

    def test_unknown_key_kind_and_space_fail(self):
        self.assertOne(self.errors(region(size="4")), "unknown key 'size'")
        self.assertOne(self.errors(region(kind='"dram"')), "must be one of registers")
        self.assertOne(self.errors(region(space='"virtual"')), "must be one of physical")

    def test_overlap_fails_but_nesting_does_not(self):
        nested = region(name='"inner"', base="0x1010", length="0x10")
        self.assertEqual(self.errors(region(), nested), [])
        partial = region(name='"other"', base="0x1020", length="0x40")
        self.assertOne(self.errors(region(), partial), "without nesting")
        self.assertOne(self.errors(region(), region(name='"twin"')), "without nesting")

    def test_overlap_is_per_platform_and_space(self):
        self.assertEqual(self.errors(region(), region(platform='"p2"'),
                                     region(name='"local"', space='"node-local"')), [])

    def test_name_repeats_fail(self):
        self.assertOne(self.errors(region(), region(base="0x9000")), "name repeats")

    def test_unit_must_exist(self):
        self.assertOne(self.errors(region(unit='"nosuch"')), "not a register-map unit")

    def test_from_must_point_at_a_file_and_heading(self):
        self.assertOne(self.errors(region(**{"from": '"platforms/none.md"'})), "no file platforms/none.md")
        self.assertOne(self.errors(region(**{"from": '"platforms/p1.md#nowhere"'})), "no heading")
        self.assertEqual(self.errors(region(**{"from": '["platforms/p1.md", "platforms/p1.md#the-map"]'})), [])

    def test_command_line(self):
        self.write(MAP, region(unit='"nosuch"'))
        r = subprocess.run([sys.executable, CHECK, "--root", self.root], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL devices/address-map.toml", r.stdout)
        self.write(MAP, region())
        r = subprocess.run([sys.executable, CHECK, "--root", self.root], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout)


if __name__ == "__main__":
    unittest.main()

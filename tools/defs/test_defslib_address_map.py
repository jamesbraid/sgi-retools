#!/usr/bin/env python3
"""Tests for the device map loader: the keys, kinds, spaces, overlaps and the pointers into the repo."""
import json
import os
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from defslib import address_map  # noqa: E402
from testkit import CURRENT_FIXTURE, HERE, CurrentRepoTest  # noqa: E402

CHECK = os.path.join(HERE, "address-map-check")
MAP = "devices/address-map.toml"
FLAT = json.dumps({"schema": "defs-flat/1", "rows": []})


def region(**kw):
    r = {"platform": '"p1"', "name": '"uart"', "base": "0x1000", "length": "0x40", "unit": '"uart"',
         "kind": '"registers"', "grade": '"established"', "from": '"platforms/p1.md#the-map"'}
    r.update(kw)
    return "[[region]]\n" + "".join("%s = %s\n" % (k, v) for k, v in r.items() if v is not None) + "\n"


class AddressMapTest(CurrentRepoTest):
    def setUp(self):
        super().setUp()
        self.write("platforms/p1.md", "# P1\n\n## The map\n\ntext\n")
        self.write("generated/json/uart.json", FLAT)

    def sibling(self, name="other", pin=True):
        """A second repository (same units as the fixture) away from the default sibling places."""
        path = os.path.join(self.tmp, "away", name)
        shutil.copytree(CURRENT_FIXTURE, path)
        os.makedirs(os.path.join(path, "generated", "json"))
        with open(os.path.join(path, "generated", "json", "uart.json"), "w") as f:
            f.write(FLAT)
        if pin:
            self.write("tools/config/inventory-siblings.json", json.dumps({name: "0" * 40}))
        return path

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

    def test_formula_gives_the_address(self):
        r = {"base": 0x1800000, "base_formula": "0x9200000000000000 | nasid << 33 | 0x8 << 24 | base"}
        self.assertEqual(address_map.region_address(r, nasid=2), 0x9200000400000000 | 0x8000000 | 0x1800000)
        r = {"base": 0x10, "base_formula": "(0x9600_0000_0000_0000 + (nasid << 32)) | widget << 24 | base"}
        self.assertEqual(address_map.region_address(r, nasid=1, widget=9), 0x9600000109000010)
        self.assertEqual(address_map.region_address({"base": 5}), 5)

    def test_bad_formula_fails(self):
        for bad in ("__import__('os')", "base * 2", "base - 1", "node << 2", "base.real", "1 if base else 2", "-base",
                    "1 << 70", "base +", "0xffff_ffff_ffff_ffff + 1"):
            ok = region(space='"node-local"', base_formula='"%s"' % bad)
            self.assertOne(self.errors(ok), "base_formula:")
        self.assertOne(self.errors(region(space='"node-local"', base_formula='"node << 2"')), "variable 'node'")
        self.assertOne(self.errors(region(base_note='"text"')), "base_note needs")
        self.assertEqual(self.errors(region(space='"node-local"', base_note='"read from a register"')), [])

    def test_formulas_separate_overlap_groups(self):
        a = region(space='"node-local"', base_formula='"0x10 | base"')
        b = region(name='"b"', space='"node-local"', base_formula='"0x20 | base"')
        self.assertEqual(self.errors(a, b), [])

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

    def test_unit_needs_its_json(self):
        os.remove(self.path("generated/json/uart.json"))
        self.assertOne(self.errors(region()), "no generated/json/uart.json")
        self.write("generated/json/uart.json", json.dumps({"schema": "other/2"}))
        self.assertOne(self.errors(region()), "is not schema defs-flat/1")
        self.write("generated/json/uart.json", "{")
        self.assertOne(self.errors(region()), "generated/json/uart.json")

    def test_unit_may_be_in_a_sibling(self):
        path = self.sibling()
        self.write(MAP, region(repo='"other"'))
        self.assertEqual(address_map.check_repo(self.root, {"other": path}), [])
        os.remove(os.path.join(path, "generated/json/uart.json"))
        self.assertOne(address_map.check_repo(self.root, {"other": path}), "no generated/json/uart.json")

    def test_sibling_unit_must_exist_there(self):
        path = self.sibling()
        self.write(MAP, region(repo='"other"', unit='"nosuch"'))
        self.assertOne(address_map.check_repo(self.root, {"other": path}), "not a register-map unit of other")

    def test_sibling_must_be_pinned_and_present(self):
        path = self.sibling(pin=False)
        self.write(MAP, region(repo='"other"'))
        self.assertOne(address_map.check_repo(self.root), "not in tools/config/inventory-siblings.json")
        self.write("tools/config/inventory-siblings.json", json.dumps({"other": "0" * 40}))
        self.assertOne(address_map.check_repo(self.root), "sibling other is not present")
        self.assertEqual(address_map.check_repo(self.root, skip_siblings=True), [])
        self.assertEqual(address_map.check_repo(self.root, {"other": path}), [])

    def test_repo_needs_a_unit_and_not_this_repository(self):
        self.sibling()
        self.assertOne(self.errors(region(repo='"other"', unit='"none"', kind='"ram"')), "repo needs a unit")
        self.assertOne(self.errors(region(repo='"repo"')), "is this repository")

    def test_access_widths(self):
        self.assertEqual(self.errors(region(access_widths="[32, 64]")), [])
        self.assertOne(self.errors(region(access_widths="[24]")), "must be one of 8, 16, 32, 64")
        self.assertOne(self.errors(region(access_widths="[]")), "needs 1..n entries")
        self.assertOne(self.errors(region(access_widths="[32, 32]")), "repeats a width")
        self.assertOne(self.errors(region(access_widths="[32]", unit='"none"', kind='"ram"')), "access_widths needs a unit")

    def test_from_must_point_at_a_file_and_heading(self):
        self.assertOne(self.errors(region(**{"from": '"platforms/none.md"'})), "no file platforms/none.md")
        self.assertOne(self.errors(region(**{"from": '"platforms/p1.md#nowhere"'})), "no heading")
        self.assertEqual(self.errors(region(**{"from": '["platforms/p1.md", "platforms/p1.md#the-map"]'})), [])

    def test_command_line_siblings(self):
        path = self.sibling()
        self.write(MAP, region(repo='"other"'))
        cmd = [sys.executable, CHECK, "--root", self.root]
        r = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("sibling other is not present", r.stdout)
        for extra in (["--sibling", "other=" + path], ["--skip-siblings"]):
            r = subprocess.run(cmd + extra, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)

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

#!/usr/bin/env python3
"""Tests for defs-overlap: the differences it reports between two repositories that describe one unit."""
import os
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from testkit import HERE, CurrentRepoTest  # noqa: E402

TOOL = os.path.join(HERE, "defs-overlap")


class OverlapTest(CurrentRepoTest):
    def setUp(self):
        super().setUp()
        self.other = os.path.join(self.tmp, "other")
        shutil.copytree(self.FIXTURE, self.other)
        for root in (self.root, self.other):
            for rel in ("devices/uart/registers.rev2.toml", "devices/uart/registers-extra.toml"):
                os.remove(os.path.join(root, rel))

    def run_tool(self, *args):
        return subprocess.run([sys.executable, TOOL, self.root, self.other, *args], capture_output=True, text=True)

    def edit_other(self, old, new):
        path = os.path.join(self.other, "devices/uart/registers.toml")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        self.assertIn(old, text)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text.replace(old, new, 1))

    def test_identical_repositories_agree(self):
        r = self.run_tool("--check")
        self.assertEqual((r.returncode, r.stdout), (0, ""))
        self.assertIn("0 difference", r.stderr)

    def test_reports_each_kind_with_file_and_line(self):
        self.edit_other('width = 32\nreset = 0\n', 'width = 16\nreset = 0x5\n')
        self.edit_other('divisor = { bits = [31, 16], grade = "established" }', 'divisor = { bits = [31, 16], grade = "inferred" }')
        self.edit_other('enable = {', 'on = {')
        r = self.run_tool("--check")
        self.assertEqual(r.returncode, 1)
        got = sorted(l.split(": ")[1] for l in r.stdout.splitlines())
        self.assertEqual(got, ["field-grade", "field-name", "reset", "width"])
        self.assertTrue(all(l.startswith("repo/devices/uart/registers.toml:") for l in r.stdout.splitlines()), r.stdout)

    def test_unit_name_pairs_report_offset_and_name(self):
        self.edit_other("offset = 0x10\n", "offset = 0x11\n")
        out = self.run_tool().stdout
        self.assertIn("offset: repo.uart.ctl has 0x10, other.uart.ctl has 0x11", out)

    def test_unrelated_units_are_not_compared(self):
        self.edit_other('unit = "uart"', 'unit = "uart2"')
        self.edit_other("[registers.ctl]", "[registers.ctl2]")
        self.assertEqual(self.run_tool().stdout, "")


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Tests for the hwr2perl register table importer."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from defslib import hwr2perl, loader, modelcheck  # noqa: E402
from testkit import HERE  # noqa: E402

FIXTURE = os.path.join(HERE, "testdata", "hwr2perl", "demo_01_mmrs.pm")
IMPORT = os.path.join(HERE, "defs-import")


def run(tool, *args):
    return subprocess.run([sys.executable, tool, *args], capture_output=True, text=True)


class ImportTest(unittest.TestCase):
    def unit(self, **kw):
        return hwr2perl.to_unit(hwr2perl.parse(FIXTURE), "demo", **kw)

    def test_fields_reset_reserved_and_raw_mode(self):
        u, _ = self.unit(prefix="DM")
        r = u["registers"]["control"]
        self.assertEqual((r["offset"], r["width"], r["access"], r["reset"], r["rsvd"]),
                         (0x1000, 64, "unknown", 0x50, 0xffffffffffffff03))
        self.assertEqual(r["fields"]["count"], {"bits": [7, 4], "grade": "established",
                                                "doc": 'Entries "in use" (0-15); see below)'})
        self.assertEqual(r["fields"]["go_1_0"]["bits"], [3, 2])
        self.assertIn("field go_1_0 mode 0x02", r["notes"])
        self.assertIn("bits 0xc (flag 0)", r["notes"])
        self.assertRegex(r["cite"], r"^demo_01_mmrs\.pm sha256 [0-9a-f]{64}$")

    def test_overlap_unstated_reset_and_narrow_width(self):
        u, warnings = self.unit()
        status = u["registers"]["dm_status"]
        self.assertNotIn("reset", status)
        self.assertEqual(list(status["fields"]), ["high"])
        self.assertEqual(len([w for w in warnings if "overlap" in w]), 2)
        self.assertEqual([u["registers"][n]["width"] for n in ("dm_pair_low", "dm_pair_high")], [16, 16])

    def test_output_loads_and_passes_the_model_checks(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        os.makedirs(os.path.join(tmp, "defs"))
        p = run(IMPORT, "--format", "hwr2perl", FIXTURE, "--unit", "demo", "--prefix", "DM", "--base", "0x1000",
                "--output", os.path.join(tmp, "defs", "demo.toml"))
        self.assertEqual(p.returncode, 0, p.stderr)
        repo = loader.load_repo(tmp)
        self.assertEqual(repo.errors, [])
        model = repo.units["demo"].model
        self.assertEqual(model["registers"]["control"]["offset"], 0)
        self.assertEqual(modelcheck.check_unit(model, repo.settings), [])


if __name__ == "__main__":
    unittest.main()

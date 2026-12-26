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
NO_RESET = os.path.join(HERE, "testdata", "hwr2perl", "noreset_01_mmrs.pm")
ARRAY = os.path.join(HERE, "testdata", "hwr2perl", "array_01_mmrs.pm")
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
        self.assertEqual(r["fields"]["count"], {"bits": [7, 4], "grade": "established"})
        self.assertEqual(r["fields"]["go_1_0"]["bits"], [3, 2])
        self.assertIn("field go_1_0 mode 0x02", r["notes"])
        self.assertIn("bits 0xc (flag 0)", r["notes"])
        self.assertRegex(r["cite"], r"demo_01_mmrs\.pm sha256 [0-9a-f]{64}$")

    def test_table_text_is_not_written(self):
        p = run(IMPORT, "--format", "hwr2perl", FIXTURE)
        self.assertEqual(p.returncode, 0, p.stderr)
        for text in ("doc =", "in use", "Fault"):
            self.assertNotIn(text, p.stdout)

    def test_table_with_no_nonzero_reset_writes_none(self):
        u, warnings = hwr2perl.to_unit(hwr2perl.parse(NO_RESET), "demo")
        self.assertNotIn("reset", u["registers"]["dm_control"])
        self.assertNotIn("reset_from", u["registers"]["dm_control"])
        self.assertEqual(len([w for w in warnings if "reset column is unpopulated" in w]), 1)
        self.assertFalse([w for w in self.unit()[1] if "unpopulated" in w])

    def test_existing_output_is_refused(self):
        with tempfile.NamedTemporaryFile("w+", suffix=".toml") as f:
            p = run(IMPORT, "--format", "hwr2perl", FIXTURE, "--output", f.name)
            self.assertEqual((p.returncode, f.read()), (2, ""))
            self.assertIn("File exists", p.stderr)

    def test_cite_is_the_path_from_the_repo_root(self):
        table = hwr2perl.parse(FIXTURE, HERE)
        cite = hwr2perl.to_unit(table, "demo")[0]["registers"]["dm_control"]["cite"]
        self.assertEqual(cite, "testdata/hwr2perl/demo_01_mmrs.pm sha256 " + table.sha256)

    def test_overlap_unstated_reset_and_narrow_width(self):
        u, warnings = self.unit()
        status = u["registers"]["dm_status"]
        self.assertNotIn("reset", status)
        self.assertEqual(sorted(status["fields"]), ["bit", "high", "low"])
        self.assertIn("fields low and bit overlap", status["notes"])
        self.assertEqual(list(u["registers"]["dm_fault"]["fields"]), ["device"])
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
        self.assertEqual(model["prefix"], "DEMO")        # --prefix only strips names
        p = run(IMPORT, "--format", "hwr2perl", FIXTURE, "--unit", "demo", "--macro-prefix", "DEMO_A")
        self.assertIn('prefix = "DEMO_A"', p.stdout, p.stderr)
        self.assertIn("[registers.dm_control]", p.stdout)
        problems = modelcheck.check_unit(model, repo.settings)
        self.assertEqual(problems, ["demo.status.bit: overlaps field low"])

REPO = """unit = "demo"
prefix = "DM"

[registers.control]
offset = 0x0
access = "rw"
width = 64
reset = 0x60
grade = "inferred"
[registers.control.fields]
count = { bits = [8, 4], grade = "inferred" }
go_1_0 = { bits = [3, 2], grade = "inferred" }

[registers.pair]
offset = 0x10
access = "r"
width = 16
count = 2
grade = "inferred"

[registers.extra]
offset = 0x100
access = "r"
width = 64
grade = "inferred"
"""


BASE = """unit = "demo"
prefix = "DM"
from = "guide"

[registers.control]
offset = 0x0
access = "rw"
width = 64
reset = 0x3
reset_from = "guide"
rsvd = 0xf0
grade = "inferred"
doc = "Hand-written."
[registers.control.fields]
start = { bits = [3, 2], grade = "inferred" }
wide = { bits = [9, 6], grade = "inferred" }
old = { bits = [12, 12], grade = "inferred" }
"""


class OverlayTest(unittest.TestCase):
    def test_revision_applies_over_the_base(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        os.makedirs(os.path.join(tmp, "defs"))
        os.makedirs(os.path.join(tmp, "src"))
        base = os.path.join(tmp, "defs", "demo.toml")
        with open(base, "w", encoding="utf-8") as f:
            f.write(BASE)
        table = shutil.copy(FIXTURE, os.path.join(tmp, "src"))
        p = run(IMPORT, "--root", tmp, "--format", "hwr2perl", table, "--overlay", base, "--base", "0x1000",
                "--output", os.path.join(tmp, "defs", "demo.b.toml"))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("table field go_1_0 is start in the base", p.stderr)
        repo = loader.load_repo(tmp)
        self.assertEqual(repo.errors, [])
        model = repo.units["demo_b"].model
        self.assertEqual(modelcheck.check_unit(model, repo.settings), ["demo_b.status.bit: overlaps field low"])
        control = model["registers"]["control"]
        # count overlaps wide, which goes; old does not and stays
        self.assertEqual(sorted(control["fields"]), ["count", "old", "start"])
        self.assertEqual((control["reset"], control["rsvd"], control["doc"]), (0x53, 0, "Hand-written."))
        self.assertRegex(control["fields"]["count"]["cite"], r"^src/demo_01_mmrs\.pm sha256 [0-9a-f]{64}$")
        self.assertNotIn("cite", control["fields"]["start"])
        self.assertEqual(model["registers"]["status"]["from"], "hwr2perl register table demo_01_mmrs.pm")


ARRAY_BASE = """unit = "demo"
prefix = "DM"

[registers.detail]
offset = 0x0
access = "r"
width = 64
count = 2
stride = 0x80
grade = "inferred"
[registers.detail.fields]
value = { bits = [15, 0], grade = "inferred" }
"""


class ArrayTest(unittest.TestCase):
    def test_elements_match_by_address_not_number(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        base = os.path.join(tmp, "registers.toml")
        with open(base, "w", encoding="utf-8") as f:
            f.write(ARRAY_BASE)
        p = run(os.path.join(HERE, "defs-compare"), "--format", "hwr2perl", ARRAY, "--prefix", "DM",
                "--registers", base + "@0x1000")
        for line in ("matched 2", "only in table: 1\n  0x1100 DM_DETAIL_3", "only in repo: 0",
                     "address differs: 0", "name differs: 0"):
            self.assertIn(line, p.stdout, p.stderr)
        p = run(IMPORT, "--format", "hwr2perl", ARRAY, "--overlay", base, "--prefix", "DM", "--base", "0x1000")
        self.assertIn("1 registers added, 0 given new fields, 0 patches, 0 removals, 1 warnings", p.stderr)  # the empty reset column
        self.assertIn("[add.registers.detail_3]", p.stdout)


class CompareTest(unittest.TestCase):
    def test_table_with_no_nonzero_reset_reports_no_reset_difference(self):
        with tempfile.NamedTemporaryFile("w", suffix=".toml") as f:
            f.write(REPO)
            f.flush()
            p = run(os.path.join(HERE, "defs-compare"), "--format", "hwr2perl", NO_RESET, "--registers", f.name + "@0x1000")
        self.assertIn("resets not compared:", p.stdout, p.stderr)
        self.assertIn("reset differs: 0", p.stdout)
        self.assertIn("reset not recorded in repo: 0", p.stdout)

    def test_reports_each_kind_of_difference(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        path = os.path.join(tmp, "registers.toml")
        with open(path, "w", encoding="utf-8") as f:
            f.write(REPO)
        p = run(os.path.join(HERE, "defs-compare"), "--format", "hwr2perl", FIXTURE, "--prefix", "DM",
                "--registers", path + "@0x1000")
        self.assertEqual(p.returncode, 1, p.stderr)
        for line in ("only in table: 2\n  0x1008 DM_STATUS\n  0x1018 DM_FAULT", "only in repo: 1\n  0x1100 demo.extra",
                     "DM_CONTROL field count: table 7:4, repo 8:4", "DM_CONTROL: table 0x50, repo 0x60, compared bits 0xf0",
                     "name differs: 2\n  0x1010 table DM_PAIR_LOW, repo demo.pair_0"):
            self.assertIn(line, p.stdout)
        self.assertIn("address differs: 0", p.stdout)
        with open(os.path.join(tmp, "registers.b.toml"), "w", encoding="utf-8") as f:
            f.write('[patch."registers.extra"]\noffset = 0x8\n')
        p = run(os.path.join(HERE, "defs-compare"), "--format", "hwr2perl", FIXTURE, "--prefix", "DM",
                "--registers", os.path.join(tmp, "registers.b.toml") + "@0x1000")
        self.assertIn("only in table: 1\n  0x1018 DM_FAULT", p.stdout, p.stderr)


if __name__ == "__main__":
    unittest.main()

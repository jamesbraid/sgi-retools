#!/usr/bin/env python3
"""Tests for the register table comparison and the QEMU page reader (with stand-ins for QEMU's own readers)."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import diff  # noqa: E402
import qemu_pages  # noqa: E402


def reg(name, offset, width=32, access="rw", **kw):
    return dict(kind="register", name=name, offset=offset, width=width, access=access, at="x:1", **kw)


def field(name, hi, lo):
    return {"kind": "field", "name": name, "hi": hi, "lo": lo, "at": "x:2"}


def kinds(a, b):
    return sorted((f["kind"], f["offset"]) for f in diff.compare({"rows": a}, {"rows": b}))


class CompareTest(unittest.TestCase):
    def test_each_disagreement(self):
        a = [reg("status", 0, access="r"), reg("ctl", 4, reset=1), reg("only_a", 8), reg("irq", 12)]
        b = [reg("Status", 0, width=64), reg("Control", 4, reset=3), reg("Only b", 16), reg("Interrupt", 12, w1c=True)]
        self.assertEqual(kinds(a, b), [("a-only", 8), ("access", 0), ("b-only", 16), ("reset", 4),
                                       ("side-effect", 12), ("width", 0)])

    def test_unstated_values_agree(self):
        a = [reg("x", 0, access="unknown", reset="unknown")]
        b = [{"kind": "register", "name": "x", "offset": 0, "at": "y:1"}]
        self.assertEqual(kinds(a, b), [])

    def test_halves_arrays_and_blocks(self):
        a = [reg("wide", 0, width=64), reg("bank", 0x10, count=4, stride=4)]
        self.assertEqual(kinds(a, [reg("hi", 0), reg("lo", 4), reg("bank", 0x10, count=4, stride=4)]), [])
        self.assertEqual(kinds(a, [reg("block", 0, end=0x1f)]), [])
        self.assertEqual(kinds(a[:1], [reg("lo", 4)]), [("offset", 4)])

    def test_fields(self):
        a = [reg("ctl", 0), field("ctl.go", 0, 0), field("ctl.stop", 1, 1), field("ctl.len", 15, 8)]
        # a split range is not a disagreement; a range that cuts a field is
        self.assertEqual(kinds(a, [reg("ctl", 0), field("ctl.both", 1, 0), field("ctl.len", 11, 8)]),
                         [("field-layout", 0)])


STUB_MODEL = '''
class Table:
    def __init__(self, line, header, rows):
        self.line, self.header, self.rows = line, header, rows
def tables(page, text):
    lines = [l for l in text.split("\\n") if l.startswith("|")]
    cells = [[c.strip() for c in l.strip("|").split("|")] for l in lines]
    yield Table(1, cells[0], [(i + 2, c) for i, c in enumerate(cells[1:])])
'''
STUB_REGS = '''
class Error(Exception):
    pass
def markers(lines):
    return {}, []
def offsets(text, width, count=None, stride=None, units=None):
    try:
        return [int(t, 16) for t in text.split(",")]
    except ValueError:
        raise Error("cannot read " + text)
def reset_value(cell, variant):
    return ("value", int(cell, 0)) if cell[:1].isdigit() else ("skip", cell)
'''
PAGE = """Device
======
| offset | name | width | reset | access |
| 0x0 | Control | 32 | 1 | R, W1C |
| 0x4, 0x8 | two | 32 | 0 | write, read |
| +0x0c | relative | 32 | 0 | read-only |
| nonsense | bad | 32 | 0 | RW |
"""


class QemuTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name
        self.write("qemu/scripts/ci/sgi-docs-model-check.py", STUB_MODEL)
        self.write("qemu/scripts/ci/sgi-register-tables.py", STUB_REGS)
        self.write("qemu/docs/system/mips/sgi/dev.rst", PAGE)

    def write(self, rel, text):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        return path

    def test_rows(self):
        qemu = qemu_pages.Qemu(os.path.join(self.root, "qemu"))
        (_, options, table), = qemu.tables("dev.rst")
        rows, unread = qemu.rows("dev.rst", table, options, {"relative": [0x100]})
        self.assertEqual([(r["offset"], r["access"]) for r in rows],
                         [(0, "rw"), (4, "w"), (8, "r"), (0x10c, "r")])
        self.assertEqual(len(unread), 1)

    def test_command_pairs_a_page_with_a_unit(self):
        source = "devices/dev/registers.toml"
        self.write("re/" + source, "[registers.ctl]\noffset = 0\n")
        self.write("re/generated/json/dev.json", json.dumps(
            {"schema": "defs-flat/1", "source": source, "rows": [
                {"unit": "dev", "kind": "register", "name": "ctl", "offset": 0, "access": "r", "width": 32,
                 "count": 1, "stride": 4, "space": None, "reset": 1}]}))
        mapping = self.write("map.toml", '[page."dev.rst"]\nunits = ["re:dev"]\n')
        out = os.path.join(self.root, "out.jsonl")
        subprocess.run([sys.executable, os.path.join(HERE, "regdiff"), "qemu", "--qemu",
                        os.path.join(self.root, "qemu"), "--re", "re=" + os.path.join(self.root, "re"),
                        "--map", mapping, "--jsonl", out, "--report", os.path.join(self.root, "out.md")], check=True)
        with open(out) as f:
            found = [json.loads(line) for line in f]
        access = [f for f in found if f["kind"] == "access"]
        self.assertEqual(access[0]["a"]["at"], "re/devices/dev/registers.toml:1")
        self.assertEqual(access[0]["b"]["at"], "docs/system/mips/sgi/dev.rst:2")


if __name__ == "__main__":
    unittest.main()

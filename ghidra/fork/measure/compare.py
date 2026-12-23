#!/usr/bin/env python3
"""Per-program counts for two runs of MeasureDecomp.java, and the functions whose C differs.

usage: compare.py DIR_A DIR_B [--list]
"""
import json
import sys
from pathlib import Path

KEYS = ["functions", "failed", "switch", "unrecovered_jumptable"]


def functions(path):
    out, name, body = {}, None, []
    for line in path.read_text(errors="replace").splitlines():
        if line.startswith("//// FUNC "):
            if name:
                out[name] = "\n".join(body)
            name, body = line[10:], []
        elif name:
            body.append(line)
    if name:
        out[name] = "\n".join(body)
    return out


def main(a, b, show):
    total = 0
    print("%-36s %s  changed" % ("program", "  ".join("%-9s" % k[:9] for k in KEYS)))
    for ja in sorted(Path(a).glob("*.json")):
        jb = Path(b) / ja.name
        ra, rb = json.loads(ja.read_text()), json.loads(jb.read_text())
        fa, fb = functions(ja.with_suffix(".c")), functions(jb.with_suffix(".c"))
        changed = sorted(f for f in fa.keys() | fb.keys() if fa.get(f) != fb.get(f))
        total += len(changed)
        print("%-36s %s  %d" % (ra["program"], "  ".join("%4d>%-4d" % (ra[k], rb[k]) for k in KEYS), len(changed)))
        if show:
            for f in changed:
                print("    " + f)
    print("functions whose C differs:", total)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], "--list" in sys.argv)

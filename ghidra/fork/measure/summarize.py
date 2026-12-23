#!/usr/bin/env python3
"""Total the NAME.json files MeasureDecomp.java wrote, one directory per run.

usage: summarize.py DIR [DIR ...]   (each DIR holds one NAME.json per program)
"""
import json
import sys
from pathlib import Path

KEYS = ["functions", "attempted", "failed", "timed_out", "switch", "jump_tables",
        "computed_jumps", "unrecovered_jumptable"]


def totals(directory):
    rows = [json.loads(p.read_text()) for p in sorted(Path(directory).glob("*.json"))]
    return len(rows), {k: sum(r[k] for r in rows) for k in KEYS}


def main(dirs):
    print("%-28s %5s " % ("run", "files") + " ".join("%9s" % k[:9] for k in KEYS))
    for d in dirs:
        n, t = totals(d)
        print("%-28s %5d " % (Path(d).name, n) + " ".join("%9d" % t[k] for k in KEYS))


if __name__ == "__main__":
    main(sys.argv[1:])

#!/usr/bin/env python3
"""One-shot: turn generated/inventory/audits.tsv into audits.jsonl and remove the TSV. Usage: audits_to_jsonl.py [--repo DIR].
Delete this script once every RE repository has converted."""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import inventory_io  # noqa: E402
from _layout import Layout  # noqa: E402
from _workspace import find_workspace  # noqa: E402

COUNTS = ('sample', 'real', 'shallow', 'wrong')


def convert(text):
    """JSONL text for the rows of a TSV: a header line, then one audit per line; `#` lines are comments."""
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.startswith('#')]
    head = lines[0].split('\t')
    rows = []
    for ln in lines[1:]:
        r = dict(zip(head, ln.split('\t')))
        rows.append({k: int(v) if k in COUNTS and v.isdigit() else v for k, v in r.items()})
    return inventory_io.jsonl_text(rows)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--repo', metavar='DIR', help='the workspace (default: found from the current directory)')
    repo = find_workspace(ap.parse_args().repo)
    src = os.path.join(repo, Layout(repo).inventory_dir, 'audits.tsv')
    dst = os.path.join(repo, Layout(repo).audits_file)
    with open(src, encoding='utf-8') as f:
        text = convert(f.read())
    with open(dst, 'w', encoding='utf-8') as f:
        f.write(text)
    os.remove(src)
    print('wrote %s, removed %s' % (dst, src), file=sys.stderr)


if __name__ == '__main__':
    main()

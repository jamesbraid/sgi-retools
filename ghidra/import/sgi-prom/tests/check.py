#!/usr/bin/env python3
"""Check what SgiPromImport.java laid out against the plan it was given.

Usage: check.py SYMBOLS PLANDIR

SYMBOLS is run-ghidra.sh's symbols.tsv, PLANDIR the planner's prom/ directory (blocks.tsv and labels.tsv). Every
block must exist with its name, start, size and permissions; every label must be a symbol of that name at that
address; every function row a function there; every typed row defined data of its size. Prints the failures and
exits 1 on any, 2 when a file is missing.
"""
import os
import sys

DATA_SIZE = {'u8': 1, 'u16': 2, 'u32': 4, 'u64': 8}


def address(text):
    return int(text.rsplit(':', 1)[-1], 16)


def rows(path):
    with open(path, encoding='utf-8') as f:
        return [line.rstrip('\n').split('\t') for line in f if line.strip()]


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    syms, plan = sys.argv[1:]
    try:
        dump, blocks, labels = rows(syms), rows(os.path.join(plan, 'blocks.tsv')), rows(os.path.join(plan, 'labels.tsv'))
    except OSError as e:
        print('check: %s' % e)
        return 2
    have = {'block': {}, 'label': set(), 'function': {}, 'data': {}}
    for r in dump:
        if r[0] == 'block':
            have['block'][r[1]] = (address(r[2]), int(r[3]), r[4])
        elif r[0] == 'label':
            have['label'].add((address(r[1]), r[2]))
        elif r[0] == 'function':
            have['function'].setdefault(address(r[1]), set()).add(r[2])
        elif r[0] == 'data':
            have['data'][address(r[1])] = (int(r[2]), r[3])
    fails = []
    for name, at, length, perms, file in blocks:
        want = (int(at, 16), int(length), perms + ('-' if file == '-' else ''))
        if have['block'].get(name) != want:
            fails.append('block %s: want %s, have %s' % (name, want, have['block'].get(name)))
    functions = {(address(r[0]), r[3]) for r in labels if r[1] == 'function'}
    for at, name in sorted(functions):
        if at not in have['function']:
            fails.append('no function at %#x for %s' % (at, name))
        elif (at, name) not in have['label']:
            fails.append('function %#x has no label %s' % (at, name))
    for r in labels:
        at, kind, size, name = address(r[0]), r[1], int(r[2]), r[3]
        if kind != 'function' and (at, name) not in have['label']:
            fails.append('no label %s at %#x' % (name, at))
        elif kind in DATA_SIZE and have['data'].get(at, (0,))[0] != DATA_SIZE[kind]:
            fails.append('%s at %#x is not %d byte data: %s' % (name, at, DATA_SIZE[kind], have['data'].get(at)))
        elif kind in ('ptr', 'chars') and have['data'].get(at, (0,))[0] != size:
            fails.append('%s at %#x is not %d byte data: %s' % (name, at, size, have['data'].get(at)))
        elif kind == 'string' and at not in have['data']:
            fails.append('no string at %#x' % at)
    print('\n'.join(fails) if fails else 'check: %d blocks and %d rows as planned' % (len(blocks), len(labels)))
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())

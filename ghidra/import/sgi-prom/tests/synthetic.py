#!/usr/bin/env python3
"""Write a synthetic PROM image, its manifest and its Ghidra plan for tests/check.sh.

Usage: synthetic.py OUTDIR      writes OUTDIR/rom.bin, OUTDIR/prom/ (the plan, with plan.sh and the block files)

The image has the command table, the two ARCS vectors with a block builder and a banner, built from invented bytes.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', '..', '..', '..', 'tools'))
sys.path.insert(0, os.path.join(HERE, '..', '..', '..', '..', 'tools', 'prom', 'tests'))
import facts_fixtures as fx  # noqa: E402
from prom import cli, ghidra_plan  # noqa: E402


def main():
    out = os.path.abspath(sys.argv[1])
    os.makedirs(out, exist_ok=True)
    rom = fx.Rom()
    fv, pv = fx.vector(rom, 35, (8, 19)), fx.vector(rom, 13)
    fx.spb_builder(rom, 0x1000, fv, 0x8c, pv, 0x34, patch=0xbfc01234)
    fx.command_table(rom, ['auto', 'boot', '.dump', 'help', 'hinv', 'init', 'ls', 'printenv', 'setenv', 'version'])
    rom.text('PROM Monitor (BE)')
    image = os.path.join(out, 'rom.bin')
    with open(image, 'wb') as f:
        f.write(bytes(rom.data))
    index = os.path.join(out, 'index.json')
    with open(index, 'w') as f:
        f.write('{"proms": []}')
    cli.main(['facts', '--catalog', index, image, '--out', os.path.join(out, 'unpacked')])
    plan = ghidra_plan.plan(os.path.join(out, 'unpacked', 'rom.bin.prom.json'), image, job=out)
    print('synthetic: %d blocks, %d rows, %s at %#x' % (plan['blocks'], plan['rows'], plan['language'], plan['base']))


if __name__ == '__main__':
    main()

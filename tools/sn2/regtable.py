#!/usr/bin/env python3
"""Print a chip register description table from an SN2 (Altix) PROM image as JSON.

Usage: tools/sn2/regtable.py IMAGE DESCRIPTOR [--base ADDRESS]

DESCRIPTOR is the file offset of the table's descriptor: little-endian 64-bit addresses of the register
records, the field records and the name strings, one more address, then the 32-bit register count.
A register record is name offset (u32), first field (u16), field count (u16), register number (u64).
A field record is name offset (u32), high bit (u8), low bit (u8), flags (u16).
"""
import argparse
import json
import struct
import sys


def read_table(image, descriptor, base):
    regs, fields, strings, _, count = struct.unpack_from('<QQQQI', image, descriptor)
    regs, fields, strings = regs - base, fields - base, strings - base

    def name(off):
        return image[strings + off:image.index(0, strings + off)].decode('ascii')

    registers = []
    for i in range(count):
        noff, first, nfields, number = struct.unpack_from('<IHHQ', image, regs + 16 * i)
        if not nfields:  # a count larger than the table runs into zero padding
            break
        entry = {'name': name(noff), 'number': number, 'fields': []}
        for j in range(first, first + nfields):
            foff, hi, lo, flags = struct.unpack_from('<IBBH', image, fields + 8 * j)
            entry['fields'].append({'name': name(foff), 'hi': hi, 'lo': lo, 'flags': flags})
        registers.append(entry)
    return {'descriptor_count': count, 'registers': registers}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('image')
    ap.add_argument('descriptor', type=lambda s: int(s, 0))
    ap.add_argument('--base', type=lambda s: int(s, 0), default=0xffa00000, help='load address of the image')
    args = ap.parse_args()
    with open(args.image, 'rb') as f:
        table = read_table(f.read(), args.descriptor, args.base)
    found = len(table['registers'])
    if found != table['descriptor_count']:
        print('descriptor counts %d registers, the table holds %d' % (table['descriptor_count'], found),
              file=sys.stderr)
    json.dump(table, sys.stdout, indent=1)
    print()


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""List a BUZZ microcode image record by record, split into provisional fields.

Usage: retools/tools/odsy/buzz_ucode_disasm.py IMAGE [--kernel] > LISTING

IMAGE is ucode/ODSY/buzz_xform.bin or ucode/buzz_ucode_ip30.bin. Both are
big-endian arrays of 16-bit values, six per record. A record is one 96-bit
microcode word, written here most significant halfword first (h0..h5, the
order stored in the file; the loaders send h5 first). ucode/buzz_isa.md
gives the evidence and the label (established, inferred, unknown) for each
field printed here. Field names are descriptive only, not SGI's.

--kernel says the image is the kernel's older copy, whose records from 792
on sit 99 places lower than in buzz_xform.bin (buzz_isa.md, "Two copies"), so
entry labels above 791 are moved down by 99.
"""
import os
import sys
import tomllib

_UCODE = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), 'ucode')
sys.path.insert(0, _UCODE)
import ucodedis  # noqa: E402

# Entry addresses (record indices of buzz_xform.bin) that libGLcore's
# AddProgram (N32 libGLcore.so, ody_program.s) stores into the per-program
# routine list, plus 410, which ody_lighting.s writes to sequencer register
# 0x29 around a host data load. Incomplete: entries built by arithmetic are
# missing.
ENTRIES = [12, 26, 40, 51, 77, 82, 87, 92, 97, 102, 107, 108, 119, 123, 127,
           145, 159, 410, 515, 606, 611, 626, 641, 656, 694, 719, 734, 758,
           768, 779, 891, 902, 911, 920, 931, 964, 975, 986, 997, 1013, 1023,
           1035, 1045, 1057, 1071, 1094, 1136, 1173, 1198, 1200, 1211, 1216]
OVERLAY_BASE = 1848        # first RAM address of the paged window
RAM_WORDS = 2048           # odsyDownloadUcode rejects addresses past 2047
INSERT_AT, INSERT_LEN = 792, 99

_TOML = os.path.join(_UCODE, 'isa', 'odsy-buzz.toml')
ISA = ucodedis.load(_TOML)
with open(_TOML, 'rb') as _f:
    _SPEC = tomllib.load(_f)
# (name, high bit, low bit), for the tools that import this module
FIELDS = [(n, *(f['bits'] if isinstance(f, dict) else f)) for n, f in _SPEC['fields'].items()]
IDLE = _SPEC['insn'][0]['match']['word']


def field(w, hi, lo):
    return (w >> lo) & ((1 << (hi - lo + 1)) - 1)


def records(path):
    with open(path, 'rb') as f:
        data = f.read()
    return ISA.words(data), data[len(data) // 12 * 12:]


def main():
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    kernel = '--kernel' in sys.argv
    if len(args) != 1:
        sys.exit(__doc__)
    recs, rest = records(args[0])
    entries = set()
    for e in ENTRIES:
        if kernel and e >= INSERT_AT:
            if e < INSERT_AT + INSERT_LEN:
                continue        # inside the 99 records the kernel copy lacks
            e -= INSERT_LEN
        entries.add(e)
    ends = {i + 5 for i, w in enumerate(recs) if field(w, 1, 0) in (1, 2)}
    print(f'; {args[0]}: {len(recs)} records of 96 bits'
          + (f', {len(rest)} trailing bytes {rest.hex()}' if rest else ''))
    print('; columns: address, h0..h5, field groups (ucode/buzz_isa.md)')
    for i, w in enumerate(recs):
        if i == RAM_WORDS:
            print(f'; ---- record {i}: past the {RAM_WORDS}-word RAM; '
                  'reaches the board only through the overlay window '
                  f'at {OVERLAY_BASE}')
        if i in entries:
            print(f'entry_{i}:')
        elif i in ends:
            print(f'; ---- {i}: follows an end mark five records back')
        print(ISA.listing.format(address=i, word=ISA.hex(w), text=ISA.decode(w, i).text))


if __name__ == '__main__':
    main()

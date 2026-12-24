#!/usr/bin/env python3
"""Decode the data behind the microcode rows with the formats of software/ucode/formats.toml.

Usage: ucode_decode.py [--check]

Writes software/ucode/decoded.tsv, one line per checklist row a format applies to, which the
inventory reads: a row with no gap is Done once the labels it needs are Done. Writes
software/ucode/arm1_data.txt, the decoded read-write records of arm1.u. --check writes neither
and exits 1 when a committed file differs.
"""
import bisect
import hashlib
import json
import os
import re
import struct
import sys
import tomllib

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
from _layout import sw  # noqa: E402
from arm1_disasm import load  # noqa: E402
from ucode_formats import bits, decode_record, fields_of  # noqa: E402


class Arm:
    def __init__(self, path, formats):
        mem, syms, self.base, ro, self.dbase, rw = load(path)
        self.mem = mem
        self.names = {}
        for v, _, n in syms:
            self.names.setdefault(v, []).append(n)
        self.addrs = sorted(self.names)
        self.spans = ((self.base, self.base + ro), (self.dbase, self.dbase + rw))
        self.formats = formats
        self.format = {}            # address -> format name
        for f in formats:
            if 'match' not in f:
                continue
            for v, names in self.names.items():
                if v not in self.format and any(re.search(f['match'], n) for n in names) and self.fits(f, v):
                    self.format[v] = f['name']
        for f in formats:
            if 'pointee' not in f:
                continue
            owner = next(g for g in formats if g['name'] == f['pointee'])
            k = next(i for i, w in enumerate(owner['words']) if w.get('type') == 'ptr')
            for v, name in list(self.format.items()):
                target = self.mem.get(v + 4 * k)
                if name == owner['name'] and target in self.names:
                    self.format[target] = f['name']

    def size(self, v):
        """Bytes to the next symbol in the same section, 0 outside the image."""
        end = next((hi for lo, hi in self.spans if lo <= v < hi), v)
        i = bisect.bisect_right(self.addrs, v)
        return min(self.addrs[i] if i < len(self.addrs) else end, end) - v

    def words(self, v):
        return [self.mem[a] for a in range(v, v + self.size(v), 4)]

    def fits(self, f, v):
        """A name alone does not pick a format: jtag_chain is not a scan chain."""
        n = 4 * len(f['words'])
        size = self.size(v)
        if not size or size % n or (size > n and not f.get('repeat')):
            return False
        return all(w.get('type') != 'branch' or self.mem[v] >> 24 == 0xea for w in f['words']) and \
            all(w.get('type') != 'const' or self.mem[v] == w['value'] for w in f['words'])

    def resolve(self, a):
        if a not in self.names:
            return None
        names = self.names[a]                       # a linker region mark can share the address
        return next((n for n in names if '$$' not in n), names[0]), self.format.get(a)

    def decode(self, v, above=()):
        """(format, lines, gaps, needs) for the record at v, or None when no format applies. A record
        is no better than the records it points at."""
        f = next((f for f in self.formats if f['name'] == self.format.get(v)), None)
        if f is None:
            return None
        words = self.words(v)
        lines, gaps = decode_record(f, words, self.resolve, pc=v)
        needs = []
        n = len(f['words'])
        for i, word in enumerate(words):
            w = f['words'][i % n]
            if w.get('name') in f.get('slots', ()):
                needs.append(word)
            if w.get('type') in ('ptr', 'ptr0') and word in self.format and word not in above:
                _, _, sub, more = self.decode(word, above + (v,))
                needs += more
                if sub:
                    gaps.append('%s points at a record with gaps' % w['name'])
        gaps = list(dict.fromkeys(gaps))
        return f['name'], lines, gaps, needs


class Ge:
    """The geometry engine's command index table and label names."""

    def __init__(self, ucode):
        self.labels = {}
        for line in open(os.path.join(ucode, 'ge_symbols')):
            p = line.split()
            if len(p) == 2:                        # name, address; the first name stands for aliases
                self.labels.setdefault(int(p[1], 16), p[0])
        b = open(os.path.join(ucode, 'geif.u'), 'rb').read()
        self.table = struct.unpack('>%dH' % (len(b) // 2), b)

    def slot(self, k):
        """The label slot k's handler carries, or None."""
        return self.labels.get(self.table[2 * k + 1]) if 2 * k + 1 < len(self.table) else None

    def entry(self, i):
        """(gaps, needed labels) of table entry i: even entries are the zero upper half of a command
        word, odd ones a handler address."""
        v = self.table[i]
        if not i & 1:
            return ([] if v == 0 else ['upper half of the command word 0x%04x' % v]), []
        name = self.labels.get(v)
        return ([], ['ge.u:%s' % name]) if name else (['address 0x%04x has no label' % v], [])


class Ged:
    def __init__(self, path, spec):
        b = open(path, 'rb').read()
        hdr = struct.unpack('>11I', b[:44])
        code = b[hdr[3]:hdr[3] + hdr[4]]
        _, blen = struct.unpack('>II', code[:8])
        self.prog = list(struct.unpack('>%dI' % (blen // 4), code[8:8 + blen]))
        self.table_b = struct.unpack('>528I', code[16 + blen:16 + blen + 2112])[16:]
        self.formats = {f['type']: f for f in spec['ged']}
        self.slot_registers = set(spec['ged_slot_registers']['registers'])

    def follow(self, pc):
        """(gaps, slots) of the program from pc until it closes on itself. A jump takes effect
        after one delay slot; anything but a closed loop of decoded words is a gap."""
        seen, gaps, slots, target = set(), [], [], None
        while (pc, target) not in seen:
            if pc >= len(self.prog):
                gaps.append('runs off the program')
                break
            seen.add((pc, target))
            w = self.prog[pc]
            f = self.formats.get(w >> 30)
            if f is None:
                gaps.append('word type %d' % (w >> 30))
                break
            gaps += ['%s %s' % (f['name'], g) for g in fields_of(f['fields'], w & 0x3fffffff)[1]]
            v = {x['name']: bits(w, *x['bits']) for x in f['fields']}
            if f['name'] == 'load' and v['op'] == 0 and v['reg'] in self.slot_registers:
                slots.append(v['imm'])
            here, pc = target, pc + 1
            if here is not None:
                pc, target = here, None
            elif f['name'] == 'transfer':
                if v['op']:
                    gaps.append('transfer op %d' % v['op'])
                    break
                target = v['target']
        return list(dict.fromkeys(gaps)), slots


def rows(path):
    with open(path) as fh:
        return [json.loads(line) for line in fh]


def main():
    check = sys.argv[1:] == ['--check']
    with open(sw('ucode/formats.toml'), 'rb') as fh:
        raw = fh.read()
    spec = tomllib.loads(raw.decode())
    ucode = sw('ucode/KONA')
    arm = Arm(os.path.join(ucode, 'arm1.u'), spec['format'])
    ge = Ge(ucode)
    ged = Ged(os.path.join(ucode, 'ged1b.u'), spec)
    byname = {n: v for v, names in arm.names.items() for n in names}

    def labels(slots, gaps):
        out = []
        for k in slots:
            name = ge.slot(k)
            if name is None:
                gaps.append('slot %d has no handler label' % k)
            else:
                out.append('ge.u:%s' % name)
        return list(dict.fromkeys(out))

    out = []
    for r in rows(os.path.join('generated', 'inventory', 'ucode.jsonl')):
        program, address = r['program'], r['address']
        hit = None
        if program == 'geif.u':
            gaps, needs = ge.entry(int(address))
            hit = 'ge-command-index', gaps, needs
        elif program == 'ged1b.u':
            gaps, slots = ged.follow(ged.table_b[int(address)])
            needs = labels(slots, gaps)
            hit = 'ged-word', gaps, needs
        elif program == 'arm1.u':
            name = r['name']
            v = byname.get(name)
            got = None if v is None else arm.decode(v)
            if got:
                gaps = list(got[2])
                hit = got[0], gaps, labels(got[3], gaps)
        if hit:
            out.append((program, r['kind'], address, r['name'], hit[0], '; '.join(hit[1]), ' '.join(hit[2])))

    table = '# formats.toml sha256 %s\n' % hashlib.sha256(raw).hexdigest()
    table += ''.join('%s\n' % '\t'.join(x) for x in
                    [('program', 'kind', 'address', 'name', 'format', 'gaps', 'needs')] + out)
    listing = ['# arm1.u read-write records (IRIX 6.5.30m) decoded by software/ucode/formats.toml.\n']
    for v in sorted(arm.format):
        if v < arm.dbase:
            continue
        fmt, lines, gaps, _ = arm.decode(v)
        listing.append('\n0x%08x %s  %s%s\n' % (v, arm.names[v][0], fmt,
                                                 '  ; not decoded: ' + '; '.join(gaps) if gaps else ''))
        listing += ['    %s\n' % x for x in lines]
    bad = []
    for path, text in ((sw('ucode/decoded.tsv'), table), (sw('ucode/arm1_data.txt'), ''.join(listing))):
        have = open(path).read() if os.path.exists(path) else None
        if have != text:
            bad.append(path)
            if not check:
                with open(path, 'w') as fh:
                    fh.write(text)
    n = sum(1 for x in out if not x[5])
    print('%d rows have a format, %d decode with no gap' % (len(out), n))
    if check and bad:
        sys.exit('differs: %s' % ', '.join(bad))


if __name__ == '__main__':
    main()

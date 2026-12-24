#!/usr/bin/env python3
"""Disassemble fixed-width instruction words from a description of the instruction set.

Usage: ucodedis.py --isa FILE.toml [options] IMAGE...

The description format is in README.md next to this file. As a library:
load(path, variant) returns an Isa, and Isa.decode(word, address) an Insn.
"""
import argparse
import json
import os
import signal
import string
import struct
import sys
import tomllib
from typing import NamedTuple

FIELD_KEYS = {'bits', 'signed', 'scale', 'bias', 'pcrel', 'address', 'names'}
INSN_KEYS = {'layout', 'match', 'name', 'operands'}
ISA_KEYS = {'word_bits', 'used_bits', 'endian', 'step', 'address_bits', 'syntax', 'listing', 'unknown',
            'hex_group', 'header', 'fields', 'layout', 'insn', 'suffix', 'tables'}


class Insn(NamedTuple):
    address: int
    word: int
    mnemonic: str            # None when no instruction matches
    operands: str
    text: str
    fields: dict             # field name -> number, or the table's name for it
    targets: dict            # field name -> address it points at


class _NoName(Exception):
    """A field's value is missing from its table, so the pattern does not apply."""


def _check(what, got, allowed):
    if set(got) - allowed:
        raise ValueError('%s: unknown key %s' % (what, ', '.join(sorted(set(got) - allowed))))


class Field:
    def __init__(self, name, spec):
        if isinstance(spec, list):
            spec = {'bits': spec}
        _check('field %s' % name, spec, FIELD_KEYS)
        bits = spec['bits']
        self.ranges = bits if isinstance(bits[0], list) else [bits]      # most significant first
        self.width = sum(hi - lo + 1 for hi, lo in self.ranges)
        self.spec = spec

    def raw(self, word):
        v = 0
        for hi, lo in self.ranges:
            v = v << (hi - lo + 1) | (word >> lo) & ((1 << (hi - lo + 1)) - 1)
        return v


def _table(spec):
    """A table is a list indexed by value, or a map from value to a name or to attributes."""
    items = enumerate(spec) if isinstance(spec, list) else ((int(k, 0), v) for k, v in spec.items())
    return dict(items)


class Isa:
    def __init__(self, spec, tables):
        _check('description', spec, ISA_KEYS)
        self.word_bits = spec['word_bits']
        self.word_bytes = self.word_bits // 8
        self.used_bits = spec.get('used_bits', self.word_bits)
        self.endian = {'big': 'big', 'little': 'little'}[spec.get('endian', 'big')]
        self.step = spec.get('step', self.word_bytes)
        self.address_mask = (1 << spec.get('address_bits', 32)) - 1
        self.syntax = spec.get('syntax', '{name} {operands}')
        self.listing = spec.get('listing', '{address:04x}: {word}  {text}')
        self.unknown = spec.get('unknown', '.word')
        self.hex_group = spec.get('hex_group', 0)
        self.header = spec.get('header')
        self.suffix = spec.get('suffix')
        self.tables = {n: _table(t) for n, t in tables.items()}
        base = {n: Field(n, f) for n, f in spec.get('fields', {}).items()}
        base['word'] = Field('word', [self.used_bits - 1, 0])
        layouts = {None: base}
        for name, fields in spec.get('layout', {}).items():
            layouts[name] = dict(base, **{n: Field(n, f) for n, f in fields.items()})
        self.insns = [self._insn(i, s, layouts) for i, s in enumerate(spec['insn'])]

    def _insn(self, index, spec, layouts):
        what = 'instruction %d (%s)' % (index, spec.get('name'))
        _check(what, spec, INSN_KEYS)
        fields = layouts[spec.get('layout')]
        operands = spec.get('operands', [])
        if isinstance(operands, str):
            operands = [operands]
        operands = [(None, o) if isinstance(o, str) else tuple(o) for o in operands]
        match = []
        for name, want in spec.get('match', {}).items():
            if isinstance(want, int):
                want = (want,)
            elif isinstance(want, dict):
                want = range(want['min'], want['max'] + 1)
            match.append((name, want))
        used = [n for n, _ in match] + [c for c, _ in operands if c]
        for text in [spec['name']] + [t for _, t in operands]:
            used += [f.split('.')[0] for _, f, _, _ in string.Formatter().parse(text) if f is not None]
        for name in used:
            if name not in fields:
                raise ValueError('%s: no field %r' % (what, name))
            table = fields[name].spec.get('names')
            if table is not None and table not in self.tables:
                raise ValueError('%s: no table %r' % (what, table))
        return fields, match, spec['name'], operands, list(dict.fromkeys(used))

    def _entry(self, field, word):
        try:
            return self.tables[field.spec['names']][field.raw(word)]
        except KeyError:
            raise _NoName from None

    def _value(self, fields, name, word, address):
        f = fields[name]
        v = f.raw(word)
        if f.spec.get('signed') and v >> (f.width - 1):
            v -= 1 << f.width
        scale = f.spec.get('scale', 1)
        if isinstance(scale, str):          # "field.attribute" of another field's table entry
            other, attr = scale.split('.')
            scale = self._entry(fields[other], word)[attr]
        v = v * scale + f.spec.get('bias', 0)
        if 'pcrel' in f.spec:
            v = (address + f.spec['pcrel'] + v) & self.address_mask
        return v

    def _format(self, fields, text, word, address):
        out = []
        for literal, ref, spec, _ in string.Formatter().parse(text):
            out.append(literal)
            if ref is None:
                continue
            name, _, attr = ref.partition('.')
            if attr:
                out.append(format(self._entry(fields[name], word)[attr], spec))
            elif 'names' in fields[name].spec and not spec:
                entry = self._entry(fields[name], word)
                out.append(entry['name'] if isinstance(entry, dict) else entry)
            else:
                out.append(format(self._value(fields, name, word, address), spec))
        return ''.join(out)

    def decode(self, word, address=0):
        word &= (1 << self.used_bits) - 1
        for fields, match, name, operands, used in self.insns:
            if any(fields[n].raw(word) not in want for n, want in match):
                continue
            try:
                mnemonic = self._format(fields, name, word, address)
                args = ''.join(self._format(fields, t, word, address) for c, t in operands
                               if c is None or fields[c].raw(word)).strip()
                values, targets = {}, {}
                for n in used:
                    f = fields[n]
                    if n == 'word':
                        continue
                    if 'names' in f.spec:
                        entry = self._entry(f, word)
                        values[n] = entry.get('name', f.raw(word)) if isinstance(entry, dict) else entry
                    else:
                        values[n] = self._value(fields, n, word, address)
                        if f.spec.get('address') or 'pcrel' in f.spec:
                            targets[n] = values[n]
            except _NoName:
                continue
            text = self.syntax.format(name=mnemonic, operands=args).rstrip()
            return Insn(address, word, mnemonic, args, text, values, targets)
        return Insn(address, word, None, '', self.unknown, {}, {})

    def hex(self, word):
        s = format(word, '0%dx' % ((self.used_bits + 3) // 4))
        g = self.hex_group
        return ' '.join(s[i:i + g] for i in range(0, len(s), g)) if g else s

    def words(self, data):
        """Whole instruction words of data; a trailing partial word is dropped."""
        n = self.word_bytes
        return [int.from_bytes(data[i:i + n], self.endian) for i in range(0, len(data) - n + 1, n)]

    def split_header(self, data):
        """(load address, code bytes) of a file that starts with the described header."""
        h = self.header
        def get(key):
            f = h.get(key)
            if f is None:
                return None
            raw = data[f['at']:f['at'] + f.get('bytes', 4)]
            return int.from_bytes(raw, self.endian) * f.get('scale', 1)
        start = h['bytes'] + (get('skip') or 0)
        count = get('count')
        end = len(data) if count is None else start + count * self.word_bytes
        if end > len(data) or start > len(data):
            raise ValueError('header describes more code than the file holds')
        return get('base') or 0, data[start:end]


def load(path, variant=None, filename=None):
    """The Isa described by path. A description with variants needs one named, or a file name whose
    suffix picks it."""
    with open(path, 'rb') as fh:
        spec = tomllib.load(fh)
    tables = spec.pop('tables', {})
    variants = spec.pop('variant', None)
    if variants:
        if variant is None:
            hits = [n for n, v in variants.items() if filename and filename.endswith(v.get('suffix', '\0'))]
            if len(hits) != 1:
                raise ValueError('%s: name a variant: %s' % (path, ', '.join(variants)))
            variant = hits[0]
        spec = dict(spec, **variants[variant])
    elif variant is not None:
        raise ValueError('%s has no variants' % path)
    return Isa(spec, tables)


def read_pairs(path):
    """{address: text} from lines of a hex address, white space and the text; # starts a comment line."""
    out = {}
    with open(path) as fh:
        for line in fh:
            if line.strip() and not line.startswith('#'):
                address, text = line.rstrip('\n').split(None, 1)
                out[int(address, 16)] = text
    return out


def listing(isa, insns, labels, notes, out):
    for i in insns:
        if i.address in labels:
            out.write('%s:\n' % labels[i.address])
        line = isa.listing.format(address=i.address, word=isa.hex(i.word), text=i.text)
        line += ''.join('  <%s>' % labels[t] for t in i.targets.values() if t in labels)
        if i.address in notes:
            line += '  ; %s' % notes[i.address]
        out.write(line + '\n')


def jsonl(isa, insns, labels, notes, out):
    for i in insns:
        row = {'address': i.address, 'word': isa.hex(i.word).replace(' ', ''), 'mnemonic': i.mnemonic,
               'fields': i.fields, 'text': i.text}
        if i.address in labels:
            row['label'] = labels[i.address]
        named = {f: labels[t] for f, t in i.targets.items() if t in labels}
        if named:
            row['targets'] = named
        if i.address in notes:
            row['note'] = notes[i.address]
        out.write(json.dumps(row) + '\n')


def read_image(isa, path, args):
    """(load address, code bytes) as the options select them."""
    if args.section:
        from elftools.elf.elffile import ELFFile
        with open(path, 'rb') as fh:
            section = ELFFile(fh).get_section_by_name(args.section)
            if section is None:
                raise ValueError('%s: no section %s' % (path, args.section))
            data, base = section.data(), section['sh_addr']
    else:
        with open(path, 'rb') as fh:
            data, base = fh.read(), 0
        if isa.header and not args.raw and not args.offset:
            base, data = isa.split_header(data)
    end = None if args.length is None else args.offset + args.length
    data = data[args.offset:end]
    return (base + args.offset // isa.word_bytes * isa.step if args.base is None else args.base), data


def main(argv=None):
    number = lambda s: int(s, 0)
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--isa', required=True, help='instruction set description (.toml); a bare name is '
                                                 'looked up in isa/ next to this file')
    ap.add_argument('--variant', help='part of a description that holds several')
    ap.add_argument('files', nargs='+')
    ap.add_argument('--section', help='read this section of an ELF file')
    ap.add_argument('--offset', type=number, default=0, help='first byte of the code (skips any header)')
    ap.add_argument('--length', type=number, help='bytes of code')
    ap.add_argument('--base', type=number, help='address of the first word decoded')
    ap.add_argument('--raw', action='store_true', help='ignore the header the description declares')
    ap.add_argument('--jsonl', action='store_true', help='one JSON object per instruction')
    ap.add_argument('--labels', help='file of "ADDRESS NAME" lines, hex addresses')
    ap.add_argument('--auto-labels', action='store_true', help='name every target inside the image L_ADDRESS')
    ap.add_argument('--notes', help='file of "ADDRESS TEXT" lines appended to the instructions')
    ap.add_argument('--check', action='store_true', help='only count the words that do not decode')
    args = ap.parse_args(argv)
    path = args.isa
    if not os.path.exists(path):
        path = os.path.join(os.path.dirname(os.path.realpath(__file__)), 'isa', args.isa + '.toml')
    bad = 0
    try:
        given = read_pairs(args.labels) if args.labels else {}
        notes = read_pairs(args.notes) if args.notes else {}
        for name in args.files:
            isa = load(path, args.variant, name)
            base, data = read_image(isa, name, args)
            if len(data) % isa.word_bytes:
                print('%s: %d trailing bytes ignored' % (name, len(data) % isa.word_bytes), file=sys.stderr)
            insns = [isa.decode(w, base + isa.step * n) for n, w in enumerate(isa.words(data))]
            unknown = sum(i.mnemonic is None for i in insns)
            bad += unknown
            if args.check:
                print('%s: %d words, %d undecoded' % (name, len(insns), unknown))
                continue
            labels = dict(given)
            if args.auto_labels:
                here = {i.address for i in insns}
                for i in insns:
                    for t in i.targets.values():
                        if t in here:
                            labels.setdefault(t, 'L_%04x' % t)
            (jsonl if args.jsonl else listing)(isa, insns, labels, notes, sys.stdout)
    except (OSError, ValueError, KeyError) as e:
        sys.exit('ucodedis: %s' % e)
    return 1 if args.check and bad else 0


if __name__ == '__main__':
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    sys.exit(main())

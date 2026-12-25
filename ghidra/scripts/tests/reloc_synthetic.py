#!/usr/bin/env python3
"""A relocatable MIPS64 object: a call to an external routine marked no-return, then a store through a
device address kept in .lit8, the object's only small data.

  reloc_synthetic.py write DIR     write DIR/reloc.o
  reloc_synthetic.py check DIR     the store through the literal is in DIR/xref-sites.jsonl
"""
import json
import os
import struct
import sys

DEVICE, GP0 = 0x9200000001030100, 0x7800


def build():
    text = struct.pack('>6I', 0x0c000000, 0,                    # jal cmn_err; nop
                       0xdf810000 | (-GP0 & 0xffff),            # ld at,%gprel(.lit8)(gp)
                       0xfc200000, 0x03e00008, 0)               # sd zero,0(at); jr ra; nop
    rel = struct.pack('>QI4B', 0, 3, 0, 0, 0, 4)                # R_MIPS_26 against cmn_err
    rel += struct.pack('>QI4B', 8, 1, 0, 0, 0, 7)               # R_MIPS_GPREL16 against .lit8
    lit8 = struct.pack('>Q', DEVICE)
    options = struct.pack('>2BHI6IQ', 1, 40, 0, 0, 0, 0, 0, 0, 0, 0, GP0)
    strtab = b'\0f\0cmn_err\0'
    symtab = bytes(24) + struct.pack('>I2BH2Q', 0, 3, 0, 3, 0, 0) + struct.pack('>I2BH2Q', 1, 0x12, 0, 1, 0, 24)
    symtab += struct.pack('>I2BH2Q', 3, 0x12, 0, 0, 0, 0)
    # name, type, flags, data, link, info, align, entry size
    sections = [('.text', 1, 6, text, 0, 0, 8, 0), ('.rel.text', 9, 0, rel, 5, 1, 8, 16),
                ('.lit8', 1, 0x10000003, lit8, 0, 0, 8, 8), ('.MIPS.options', 0x7000000d, 0x08000002, options, 0, 0, 8, 1),
                ('.symtab', 2, 0, symtab, 6, 2, 8, 24), ('.strtab', 3, 0, strtab, 0, 0, 1, 0)]
    names = b'\0' + b''.join(s[0].encode() + b'\0' for s in sections) + b'.shstrtab\0'
    sections.append(('.shstrtab', 3, 0, names, 0, 0, 1, 0))
    body, headers = bytearray(), [bytes(64)]
    for name, kind, flags, data, link, info, align, entry in sections:
        body += bytes(-len(body) % 8)
        headers.append(struct.pack('>2I4Q2I2Q', names.index(name.encode() + b'\0'), kind, flags, 0,
                                   64 + len(body), len(data), link, info, align, entry))
        body += data
    body += bytes(-len(body) % 8)
    ident = b'\x7fELF\x02\x02\x01' + bytes(9)
    head = ident + struct.pack('>2HI3QI6H', 1, 8, 1, 0, 0, 64 + len(body), 0x20000000, 64, 0, 0, 64,
                               len(headers), len(headers) - 1)
    return head + body + b''.join(headers)


def write(out):
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, 'reloc.o'), 'wb') as f:
        f.write(build())


def check(out):
    with open(os.path.join(out, 'xref-sites.jsonl')) as f:
        got = [(r['kind'], r['address']) for r in map(json.loads, f) if r['kind'] == 'store']
    if got != [('store', '0x%x' % DEVICE)]:
        print('FAIL reloc %s' % got)
        return 1
    print('PASS reloc: the literal-pool address')
    return 0


if __name__ == '__main__':
    sys.exit({'write': write, 'check': check}[sys.argv[1]](sys.argv[2]) or 0)

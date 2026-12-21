"""Just enough of ELF for a PROM payload: the loadable bytes and, when the file keeps its section headers, the
symbol table."""
import struct

PT_LOAD = 1
SHT_SYMTAB = 2


def parse(data):
    """(loads, symbols): loads is [(vaddr, bytes, flags)], symbols is [(name, value, size, type)]; None if not a
    big-endian ELF."""
    if data[:4] != b'\x7fELF' or len(data) < 64 or data[5] != 2:
        return None
    wide = data[4] == 2
    if wide:
        phoff, shoff = struct.unpack('>QQ', data[32:48])
        phentsize, phnum, shentsize, shnum, _ = struct.unpack('>HHHHH', data[54:64])
    else:
        phoff, shoff = struct.unpack('>II', data[28:36])
        phentsize, phnum, shentsize, shnum, _ = struct.unpack('>HHHHH', data[42:52])
    loads = []
    for i in range(phnum):
        o = phoff + i * phentsize
        if o + phentsize > len(data):
            break
        if wide:
            t, fl, off, va, _, fsz, _, _ = struct.unpack('>IIQQQQQQ', data[o:o + 56])
        else:
            t, off, va, _, fsz, _, fl, _ = struct.unpack('>IIIIIIII', data[o:o + 32])
            va = va if va < 0x80000000 else va | 0xffffffff00000000
        if t == PT_LOAD and fsz:
            loads.append((va, data[off:off + fsz], fl))
    return loads, _symbols(data, wide, shoff, shentsize, shnum)


def _symbols(data, wide, shoff, shentsize, shnum):
    if not shoff or shoff + shentsize * shnum > len(data):
        return []
    secs = []
    for i in range(shnum):
        o = shoff + i * shentsize
        if wide:
            _, t, _, _, off, size, link, _, _, _, entsize = struct.unpack('>IIQQQQIIQQQ', data[o:o + 64])
        else:
            _, t, _, _, off, size, link, _, _, entsize = struct.unpack('>IIIIIIIIII', data[o:o + 40])
        secs.append((t, off, size, link, entsize))
    out = []
    for t, off, size, link, entsize in secs:
        if t != SHT_SYMTAB or not entsize or link >= len(secs):
            continue
        _, soff, ssize, _, _ = secs[link]
        names = data[soff:soff + ssize]
        for k in range(size // entsize):
            o = off + k * entsize
            if wide:
                n, info, _, _, value, sz = struct.unpack('>IBBHQQ', data[o:o + 24])
            else:
                n, value, sz, info, _, _ = struct.unpack('>IIIBBH', data[o:o + 16])
            end = names.find(b'\0', n)
            if n and end > n:
                out.append((names[n:end].decode('latin-1'), value, sz, info & 15))
    return out

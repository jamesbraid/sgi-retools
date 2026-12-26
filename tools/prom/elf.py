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


def headers(data):
    """(entry, [(type, flags, file offset, vaddr, file size, memory size)] of the program headers) of a big-endian ELF file at the
    start of data, or None. A 32-bit address is sign-extended as parse does."""
    if data[:4] != b'\x7fELF' or len(data) < 64 or data[5] != 2 or data[4] not in (1, 2):
        return None
    wide = data[4] == 2
    if wide:
        entry, phoff = struct.unpack('>QQ', data[24:40])
        phentsize, phnum = struct.unpack('>HH', data[54:58])
    else:
        entry, phoff = struct.unpack('>II', data[24:32])
        phentsize, phnum = struct.unpack('>HH', data[42:46])
        entry = entry if entry < 0x80000000 else entry | 0xffffffff00000000
    out = []
    for i in range(phnum):
        o = phoff + i * phentsize
        if o + phentsize > len(data):
            break
        if wide:
            t, fl, off, va, _, fsz, msz, _ = struct.unpack('>IIQQQQQQ', data[o:o + 56])
        else:
            t, off, va, _, fsz, msz, fl, _ = struct.unpack('>IIIIIIII', data[o:o + 32])
            va = va if va < 0x80000000 else va | 0xffffffff00000000
        out.append((t, fl, off, va, fsz, msz))
    return entry, out


def head_end(data):
    """Byte offset where the headers of the big-endian ELF file at the start of data end: its program header table and the
    non-loadable segments (notes, options) that follow it in a run. 0 when data is no such file."""
    got = headers(data)
    if got is None:
        return 0
    wide = data[4] == 2
    phoff, = struct.unpack('>Q', data[32:40]) if wide else struct.unpack('>I', data[28:32])
    size, num = struct.unpack('>HH', data[54:58] if wide else data[42:46])
    end = phoff + size * num
    for t, _, off, _, fsz, _ in sorted((p for p in got[1] if p[0] != PT_LOAD), key=lambda p: p[2]):
        if 0 <= off - end < 16:
            end = max(end, off + fsz)
    return end


def sections(data):
    """[(name, kind, vaddr, file offset or None, size)] of the allocated sections of a big-endian ELF file, kind code,
    readonly, data or zero; [] when the section table is not in data."""
    if headers(data) is None:
        return []
    wide = data[4] == 2
    shoff, = struct.unpack('>Q', data[40:48]) if wide else struct.unpack('>I', data[32:36])
    size, num, strndx = struct.unpack('>HHH', data[58:64] if wide else data[46:52])
    if not shoff or strndx >= num or shoff + size * num > len(data):
        return []
    secs = [struct.unpack('>IIQQQQ', data[o:o + 40]) if wide else struct.unpack('>IIIIII', data[o:o + 24])
            for o in range(shoff, shoff + size * num, size)]
    names = data[secs[strndx][4]:secs[strndx][4] + secs[strndx][5]]
    out = []
    for n, t, flags, addr, off, length in secs:
        if not flags & 2 or not length:      # SHF_ALLOC
            continue
        if not wide and addr >= 0x80000000:
            addr |= 0xffffffff00000000
        kind = 'zero' if t == 8 else 'code' if flags & 4 else 'data' if flags & 1 else 'readonly'
        out.append((names[n:names.find(b'\0', n)].decode('latin-1'), kind, addr, None if t == 8 else off, length))
    return out


def _symbols(data, wide, shoff, shentsize, shnum):
    if not shoff or shoff + shentsize * shnum > len(data):
        return []
    secs = []
    for i in range(shnum):
        o = shoff + i * shentsize
        if wide:
            _, t, _, _, off, size, link, _, _, entsize = struct.unpack('>IIQQQQIIQQ', data[o:o + 64])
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


def functions(data):
    """[(name, words)] of the function symbols of a big-endian ELF file that have a size, with the section bytes they
    name; [] when the file has no section headers. Reads relocatable files and executables alike."""
    if data[:4] != b'\x7fELF' or len(data) < 64 or data[5] != 2:
        return []
    wide = data[4] == 2
    if wide:
        shoff, = struct.unpack('>Q', data[40:48])
        shentsize, shnum = struct.unpack('>HH', data[58:62])
    else:
        shoff, = struct.unpack('>I', data[32:36])
        shentsize, shnum = struct.unpack('>HH', data[46:50])
    kind, = struct.unpack('>H', data[16:18])
    if not shoff or shoff + shentsize * shnum > len(data):
        return []
    secs = []
    for i in range(shnum):
        o = shoff + i * shentsize
        if wide:
            _, t, _, addr, off, size, link, _, _, entsize = struct.unpack('>IIQQQQIIQQ', data[o:o + 64])
        else:
            _, t, _, addr, off, size, link, _, _, entsize = struct.unpack('>IIIIIIIIII', data[o:o + 40])
        secs.append((t, addr, off, size, link, entsize))
    out = []
    for t, _, off, size, link, entsize in secs:
        if t != SHT_SYMTAB or not entsize or link >= len(secs):
            continue
        names = data[secs[link][2]:secs[link][2] + secs[link][3]]
        for k in range(size // entsize):
            o = off + k * entsize
            if wide:
                n, info, _, shndx, value, sz = struct.unpack('>IBBHQQ', data[o:o + 24])
            else:
                n, value, sz, info, _, shndx = struct.unpack('>IIIBBH', data[o:o + 16])
            if info & 15 != 2 or not sz or sz % 4 or not 0 < shndx < len(secs) or secs[shndx][0] != 1 or not n:
                continue
            _, addr, soff, ssize, _, _ = secs[shndx]
            at = value - (0 if kind == 1 else addr)
            if at < 0 or at + sz > ssize:
                continue
            body = data[soff + at:soff + at + sz]
            end = names.find(b'\0', n)
            if len(body) == sz and end > n:
                out.append((names[n:end].decode('latin-1'), struct.unpack('>%dI' % (sz // 4), body)))
    return out

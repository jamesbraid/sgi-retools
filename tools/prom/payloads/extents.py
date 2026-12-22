"""Where a segment's bytes are known not to be code: compressed streams, embedded ELF files and long runs of text."""
import struct
import zlib

MIN_TEXT = 4        # printable words in a row (16 bytes) before a run counts as a string
GZIP = b'\x1f\x8b\x08'


def gzip_streams(data):
    """[(offset, length)] of each gzip stream in data that decompresses to its end."""
    out, at = [], 0
    while True:
        at = data.find(GZIP, at)
        if at < 0:
            return out
        d = zlib.decompressobj(31)
        try:
            d.decompress(data[at:])
        except zlib.error:
            at += 1
            continue
        if d.eof:
            out.append((at, len(data) - at - len(d.unused_data)))
            at += out[-1][1]
        else:
            at += 1


def _elf_end(data, at):
    """Where the big-endian ELF file at data[at] ends, from its program and section headers, or None."""
    wide = data[at + 4] == 2
    head = '>QQ' if wide else '>II'
    phoff, shoff = struct.unpack_from(head, data, at + (32 if wide else 28))
    phentsize, phnum, shentsize, shnum = struct.unpack_from('>HHHH', data, at + (54 if wide else 42))
    end = shoff + shnum * shentsize
    for k in range(phnum):
        p = at + phoff + k * phentsize
        offset, filesz = (struct.unpack_from('>Q', data, p + 8)[0], struct.unpack_from('>Q', data, p + 32)[0]) if wide else \
            (struct.unpack_from('>I', data, p + 4)[0], struct.unpack_from('>I', data, p + 16)[0])
        end = max(end, offset + filesz)
    return end if 0 < end <= len(data) - at else None


def elf_files(data):
    """[(offset, length)] of each big-endian ELF file in data."""
    out, at = [], 0
    while True:
        at = data.find(b'\x7fELF', at)
        if at < 0:
            return out
        at += 1
        if data[at + 3:at + 6] not in (b'\x01\x02\x01', b'\x02\x02\x01'):
            continue
        try:
            end = _elf_end(data, at - 1)
        except struct.error:
            continue
        if end:
            out.append((at - 1, end))


def _solid(w):
    return all(32 <= b < 127 or b in (9, 10, 13) for b in w.to_bytes(4, 'big'))


def _tail(w):
    """True for the last word of a string: printable bytes, then NULs."""
    b = w.to_bytes(4, 'big').rstrip(b'\0')
    return 0 < len(b) < 4 and all(32 <= c < 127 or c in (9, 10, 13) for c in b)


def text_runs(data):
    """[(offset, length)] of each run of MIN_TEXT or more words that are all printable, with the word that ends its last
    string and the zero words that pad it. Code does not make four printable bytes in a row, let alone four words of them."""
    words = struct.unpack('>%dI' % (len(data) // 4), data[:len(data) // 4 * 4])
    out, i, n = [], 0, len(words)
    while i < n:
        j = i
        while j < n and _solid(words[j]):
            j += 1
        if j - i >= MIN_TEXT:
            if j < n and _tail(words[j]):
                j += 1
            while j < n and words[j] == 0:
                j += 1
            out.append((4 * i, 4 * (j - i)))
        i = max(j, i + 1)
    return out


def find(data):
    """[(offset, length, kind)] of the stretches of data that are not code, sorted and not overlapping."""
    found = sorted([(o, n, 'gzip') for o, n in gzip_streams(data)] + [(o, n, 'elf') for o, n in elf_files(data)] +
                   [(o, n, 'text') for o, n in text_runs(data)])
    out = []
    for o, n, kind in found:
        if out and o < out[-1][0] + out[-1][1]:
            end = max(o + n, out[-1][0] + out[-1][1])
            out[-1] = (out[-1][0], end - out[-1][0], out[-1][2])
        else:
            out.append((o, n, kind))
    return out

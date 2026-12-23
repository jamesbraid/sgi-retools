"""Synthetic containers for the tests. Every byte is invented here; no SGI image is read or copied."""
import gzip
import random
import struct


MARK_RODATA, MARK_DATA = 0x726f6461, 0x64617461


def _words(n, seed):
    return [random.Random(seed + i).getrandbits(32) for i in range(n)]


def balanced(words):
    """words plus one word that makes the 32-bit sum zero."""
    return words + [-sum(words) & 0xffffffff]


def shdr(name, version, body, kind=0):
    """An O2 flash segment: a 0x40-byte header (branch, SHDR, length, name, version, balance word) and the body
    words plus a last word that balances them."""
    body = balanced(body)
    head = bytearray(0x40)
    struct.pack_into('>IIII', head, 0, 0x10000011, 0, 0x53484452, 0x40 + 4 * len(body))
    head[0x10:0x13] = bytes([len(name), len(version), kind])
    head[0x14:0x14 + len(name)] = name.encode()
    head[0x34:0x34 + len(version)] = version.encode()
    struct.pack_into('>I', head, 0x3c, -sum(struct.unpack_from('>15I', head)) & 0xffffffff)
    return bytes(head) + struct.pack('>%dI' % len(body), *body)


def firmware_segment(chunks=(0x400, 0x200, 0x100)):
    """A firmware segment with the O2's load map: the first record at +0x40 inside the text chunk, each later record
    where the previous chunk ends with its chunk 8 bytes after it, then a zero-length closing record and the balance.
    The second and third chunks start with the markers MARK_RODATA and MARK_DATA."""
    base = 0x81000000
    rec2 = chunks[0]
    rec3 = rec2 + 8 + chunks[1]
    end = rec3 + 8 + chunks[2]
    words = _words(end // 4 + 2, 100)

    def put(off, *values):
        words[off // 4:off // 4 + len(values)] = values

    put(0x40, base, chunks[0])
    put(rec2, base + chunks[0], chunks[1])
    put(rec2 + 8, MARK_RODATA)
    put(rec3, base + chunks[0] + chunks[1], chunks[2])
    put(rec3 + 8, MARK_DATA)
    put(end, base, 0)
    return shdr('firmware', '1.0', words[0x10:], kind=3)


def o2_flash(firmware=None):
    parts = [shdr('sloader', '1.0', _words(0x3f0, 1)), shdr('env', '1.0', [0] * 0xef),
             shdr('post1', '1.0', _words(0x40, 2)), firmware or firmware_segment(),
             shdr('version', '1.0', _words(8, 3))]
    flash = b''
    for p in parts:
        flash += b'\0' * (-len(flash) % 0x200) + p
    return flash


def estf(body, load=0xffe00000, rev=None, flags=0, last=None):
    """An ESTFBINR package: the header, then the body. rev None gives the 0x20-byte header, 1 or 2 the 0x28-byte,
    3 and up the 0x2c-byte form."""
    last = load + len(body) - 1 if last is None else last
    head = b'ESTFBINR' + struct.pack('>IIIIII', load, last, 0xff000000, 0, load, last)
    if rev is not None:
        head += struct.pack('>II', 0xffffffff, rev) + (struct.pack('>I', flags) if rev >= 3 else b'')
    return head + body


def estf_container(bodies, loads=None):
    """An L1 container: package 0's header carries the package directory, the others a plain 0x2c-byte header."""
    loads = loads or [0xffe00000] * len(bodies)
    sizes = [0x30 + 8 * len(bodies) + len(bodies[0])] + [0x2c + len(b) for b in bodies[1:]]
    pairs = b''.join(struct.pack('>II', sum(sizes[:i]), n) for i, n in enumerate(sizes))
    first = estf(struct.pack('>I', len(bodies)) + pairs + bodies[0], loads[0], rev=4, flags=2, last=loads[0] + len(bodies[0]) - 1)
    return first + b''.join(estf(b, ld, rev=4, flags=1) for b, ld in zip(bodies[1:], loads[1:]))


def l1_body(names, load=0xffe00000):
    """A ColdFire L1 body: stack pointer and reset vector, a banner and a build stamp with its release, and a table of
    108-byte command records (name, second pattern word, handler, help) closed by a zero record."""
    code, text, table = load + 0x400, bytearray(), 0x1000
    out = bytearray(table + 108 * (len(names) + 1))
    out[0:8] = struct.pack('>II', 0x301017fc, code)
    out[0x400:0x404] = b'NV\xff\xe8'
    strings = {}
    for s in ['\nSGI SN1 L1 Controller\n'] + [n for n in names] + ['help for ' + n for n in names]:
        strings[s] = load + 0x500 + len(text)
        text += s.encode() + b'\0'
    out[0x500:0x500 + len(text)] = text
    out[0x800:0x800 + 20] = b'20010322143728\0\0' + b'1.4.1\0'
    for i, n in enumerate(names):
        struct.pack_into('>II', out, table + 108 * i, strings[n], 3 if i % 2 else 0)
        struct.pack_into('>I', out, table + 108 * i + 0x40, code)
        struct.pack_into('>I', out, table + 108 * i + 0x64, strings['help for ' + n])
    return bytes(out), strings


def l2_body(kernel, stamp='20010101120000', version='1.2.3', load=0xfe000000):
    """A PowerPC L2 body: two 256 KiB loader slots, the kernel as a gzip stream, the build stamp and release as strings,
    and the image record the second slot's first word points at (eight words that sum to zero)."""
    gz = gzip.compress(kernel, mtime=0)
    text = stamp.encode() + b'\0\0' + version.encode() + b'\0\0'
    start = 0x40100
    text_at = start + len(gz)
    rec_at = (text_at + len(text) + 3) & ~3
    words = [0x30020, load + 0x40000, rec_at, rec_at, load + text_at, load + text_at + len(stamp) + 2, 0]
    words.append(-sum(words) & 0xffffffff)
    body = bytearray(rec_at + 32)
    body[8:8 + 26] = b'SGI L2 Controller ROM 0.01'
    struct.pack_into('>I', body, 0x40000, load + rec_at)
    body[start:start + len(gz)] = gz
    body[text_at:text_at + len(text)] = text
    struct.pack_into('>8I', body, rec_at, *words)
    return bytes(body)


def installer(flash):
    head = b'PROM' + struct.pack('>III', 0, 0x4400, len(flash)).ljust(0xfc, b'\0')
    return head + flash


def halfword_sum(data):
    data += b'\0' * (len(data) & 1)
    return sum(struct.unpack('>%dH' % (len(data) // 2), data)) & 0xffffffff


def jfk4(payload, load=0x81800000, build=109):
    return b'JFK4' + struct.pack('>IIIII', halfword_sum(payload), load, len(payload), load, build) + payload


def compress_z(data, clear_when_full=False):
    """compress(1) output, block mode, 16-bit maximum. With clear_when_full the table is cleared (code 256) once
    its 65536 entries are used, as compress does when it stops paying; otherwise no clear code is written."""
    out, group, table = bytearray(b'\x1f\x9d\x90'), [], {}
    nbits, free = 9, 257

    def flush(full):
        bits = 0
        for i, c in enumerate(group):
            bits |= c << (i * nbits)
        out.extend(bits.to_bytes(nbits if full else (len(group) * nbits + 7) // 8, 'little'))
        group.clear()

    def emit(code):
        nonlocal nbits
        group.append(code)
        if len(group) == 8:
            flush(True)
        if free > (1 << nbits) - 1 and nbits < 16:      # the next entry needs a wider code: pad the group out
            if group:
                flush(True)
            nbits += 1

    ent = data[0]
    for c in data[1:]:
        if (ent, c) in table:
            ent = table[(ent, c)]
            continue
        emit(ent)
        if free < 65536:
            table[(ent, c)] = free
            free += 1
        elif clear_when_full:
            emit(256)
            if group:
                flush(True)
            table.clear()
            nbits, free = 9, 257
        ent = c
    emit(ent)
    flush(False)
    return bytes(out)


def lzw_payload(data, pad=0, pad_byte=b'\0'):
    """pad extra bytes are compressed after the data without being counted in its header (the stream decodes longer)."""
    return b'_LZW' + struct.pack('>III', len(data), sum(data) & 0xffffffff, 1) + compress_z(data + pad_byte * pad)


def jksw(payloads, loader=b'LOADER-' * 40, **pad):
    """An IO4 segmented container: header, SEG2 table (offsets biased by 0xce0), loader at 0x320, payloads."""
    bias = 0xce0
    segs = [(0xff01, loader, 0xa800000001b00000, 0xa800000001b00110)]
    segs += [(sid, lzw_payload(body, **pad), 0xa800000001800000, 0xa800000001801000) for sid, body in payloads]
    table, blob = b'SEG2' + struct.pack('>I', len(segs)), b''
    off = 0x320
    for sid, stored, load, entry in segs:
        table += struct.pack('>IIQQII', sid, off + bias, entry, load, len(stored), halfword_sum(stored)) + bytes(16)
        blob += stored
        off += len(stored)
    head = b'JKSW' + struct.pack('>IIIII', halfword_sum(loader), 0x81b00000, len(loader), 0x81b00110, 0x137)
    return (head + table).ljust(0x320, b'\0') + blob


def bpe_block(data):
    """One byte-pair block: replace the most frequent pair with an unused byte code, repeat, then write the pair
    table (runs of pair entries; a count byte over 127 skips codes and is followed by one entry), the size and the data."""
    used, data, pair = set(data), bytearray(data), {}
    while True:
        free = [c for c in range(256) if c not in used and c not in pair]
        counts = {}
        for a, b in zip(data, data[1:]):
            counts[a, b] = counts.get((a, b), 0) + 1
        best = max(counts, key=counts.get, default=None)
        if not free or best is None or counts[best] < 3:
            break
        pair[free[0]] = best
        out, i = bytearray(), 0
        while i < len(data):
            if i + 1 < len(data) and (data[i], data[i + 1]) == best:
                out.append(free[0])
                i += 2
            else:
                out.append(data[i])
                i += 1
        data = out

    def entry(c):
        return bytes(pair[c]) if c in pair else bytes([c])
    table, i = bytearray(), 0
    while i < 256:
        if i in pair:
            n = 1
            while i + n < 256 and i + n in pair and n < 128:
                n += 1
            table.append(n - 1)
            for c in range(i, i + n):
                table += entry(c)
            i += n
        else:
            skip = min(next((c for c in range(i, 256) if c in pair), 256) - i, 128)
            table.append(127 + skip)
            i += skip
            if i < 256:
                table += entry(i)
                i += 1
    return bytes(table) + struct.pack('>H', len(data)) + bytes(data)


def bpe(data, block=3000):
    """Byte-pair packed stream: data in blocks of at most block bytes."""
    return b''.join(bpe_block(data[i:i + block]) for i in range(0, len(data), block))


def visws_flash(modules, prefix=b'', entry=0x01100000, slack=0):
    """A Visual Workstation flash: a 0x70-byte header (SHDR, length, firm, count, entry, version, sum word, 16-byte
    section entries {type, source, destination, length}) and the modules. modules is a list of (type, destination,
    bytes, or for type 2 a length); at most five. slack adds that many zero bytes after each packed module. 3 and 4 are packed, 2 is zero-filled, 1 is copied."""
    top, body, table = 0xfff80000, b'', b''
    for kind, dst, data in modules:
        src = 0x70 + len(body)
        if kind == 2:
            table += struct.pack('<IIII', 2, 0, dst, data)
            continue
        stored = bpe(data) if kind in (3, 4) else data
        table += struct.pack('<IIII', kind, top + src, dst, len(data))
        body += stored + b'\0' * (-len(stored) % 4 + (slack if kind in (3, 4) else 0))
    head = b'SHDR' + struct.pack('<I', len(body)) + b'firm' + struct.pack('<III', 0x01010400 | len(modules), 0, entry)
    head += b'1005' + b'\0\0\0\0' + table.ljust(0x50, b'\0')
    flash = head + body
    flash = flash[:0x1c] + struct.pack('<I', -sum(struct.unpack('<%dI' % (len(flash) // 4), flash)) & 0xffffffff) + flash[0x20:]
    return prefix + flash + b'\xff' * (-len(flash) % 0x100)


def promgen64(segments):
    """segments: [(name, bytes, load, gzip?)] in a promgen64 container with the magic at 0x40."""
    head = bytearray(0x1000)
    head[0x40:0x48] = b'JFKSWCSM'
    struct.pack_into('>I', head, 0x7c, len(segments))
    blob, off = b'', 0x1000
    for i, (name, body, load, gz) in enumerate(segments):
        stored = gzip.compress(body, mtime=0) if gz else body
        rec = name.encode().ljust(16, b'\0') + struct.pack('>9Q', 0, off, load, load, len(body),
                                                            len(stored) if gz else 0, sum(body), 0, len(body))
        head[0x80 + 0x80 * i:0x80 + 0x80 * i + len(rec)] = rec
        blob += stored
        off += len(stored)
    return bytes(head) + blob


def elf64(code, vaddr, entry_at=0x100):
    """A big-endian 64-bit ELF file whose one executable PT_LOAD maps the whole file, headers first, at vaddr; code
    follows 0x100 bytes of header and padding."""
    body = bytearray(0x100) + code
    body[:16] = b'\x7fELF\x02\x02\x01' + bytes(9)
    struct.pack_into('>HHIQQQIHHHHHH', body, 16, 2, 8, 1, vaddr + entry_at, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    struct.pack_into('>IIQQQQQQ', body, 64, 1, 5, 0, vaddr, vaddr, len(body), len(body), 0x1000)
    return bytes(body)


def mips_text(n=64, swapped=False):
    """n `jr ra` / nop pairs, big-endian, optionally with each 16-bit pair of bytes swapped."""
    data = bytearray(struct.pack('>II', 0x03e00008, 0) * n)
    if swapped:
        data[0::2], data[1::2] = bytes(data[1::2]), bytes(data[0::2])
    return bytes(data)


# MIPS words for the asset tests; the register numbers are the usual ones (a0 = 4, t9 = 25, sp = 29, ra = 31).
def lui(rt, imm):
    return 0x3c000000 | rt << 16 | imm & 0xffff


def addiu(rt, rs, imm):
    return 0x24000000 | rs << 21 | rt << 16 | imm & 0xffff


def ori(rt, rs, imm):
    return 0x34000000 | rs << 21 | rt << 16 | imm & 0xffff


def lw(rt, off, rs):
    return 0x8c000000 | rs << 21 | rt << 16 | off & 0xffff


def sw(rt, off, rs):
    return 0xac000000 | rs << 21 | rt << 16 | off & 0xffff


def jalr(rs):
    return rs << 21 | 31 << 11 | 9


def bne(rs, rt, off):
    return 0x14000000 | rs << 21 | rt << 16 | off & 0xffff


def sll(rd, rt, sh):
    return rt << 16 | rd << 11 | sh << 6


NOP, JR_RA = 0, 0x03e00008


def mips(*words):
    return struct.pack('>%dI' % len(words), *words)


def sltiu(rt, rs, imm):
    return 0x2c000000 | rs << 21 | rt << 16 | imm & 0xffff


def beq(rs, rt, off):
    return 0x10000000 | rs << 21 | rt << 16 | off & 0xffff


def sh(rt, off, rs):
    return 0xa4000000 | rs << 21 | rt << 16 | off & 0xffff


def andi(rt, rs, imm):
    return 0x30000000 | rs << 21 | rt << 16 | imm & 0xffff


def or_(rd, rs, rt):
    return rs << 21 | rt << 16 | rd << 11 | 0x25


def sra(rd, rt, sh):
    return rt << 16 | rd << 11 | sh << 6 | 3


def addu(rd, rs, rt):
    return rs << 21 | rt << 16 | rd << 11 | 0x21


def slti(rt, rs, imm):
    return 0x28000000 | rs << 21 | rt << 16 | imm & 0xffff


def div(rs, rt):
    return rs << 21 | rt << 16 | 0x1a


def asset_segment(code, rodata=b'', data=b'', base=0x81000000):
    """A firmware segment for the asset readers: the code words as the text chunk, then rodata and data chunks laid
    out as the O2 load map does (each later chunk's bytes start 8 or 0x10 bytes after its address's offset)."""
    from prom.model import Segment
    text = mips(*code)
    ro_addr, ro_off = base + len(text), len(text) + 8
    data_addr = ro_addr + len(rodata)
    body = text + b'\0' * 8 + rodata + b'\0' * 8 + data
    regions = [{'name': 'text', 'address': base, 'offset': 0, 'length': len(text), 'kind': 'code'},
               {'name': 'rodata', 'address': ro_addr, 'offset': ro_off, 'length': len(rodata), 'kind': 'readonly'},
               {'name': 'data', 'address': data_addr, 'offset': ro_off + len(rodata) + 8, 'length': len(data), 'kind': 'data'}]
    return Segment('firmware', body, regions=regions)

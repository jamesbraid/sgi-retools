"""The `ESTFBINR` flash images of the L1 and L2 system controllers (usr/cpu/firmware/{,sysco/}l1.bin and l2.bin).

A header (load and last address, then for newer images a revision, flags and an optional package directory) and a
flat body that runs at the load address. L1 images from IRIX 6.5.16 hold several packages, one per controller
personality. Layout and CPUs: sysco software/firmware/l1/image-layout.md and l2/image-layout.md."""
import re
import struct
import zlib

from ..model import ContainerError, Segment, sum_check

NAME = 'estf'
MAGIC = b'ESTFBINR'
CPU_AT = {0xffe00000: 'coldfire', 0xfe000000: 'powerpc'}       # by load address; the Linux packages load at 0
ORDER = {'coldfire': 'big', 'powerpc': 'big', 'arm': 'little'}
STAMP = rb'(20\d{12})\0{1,2}(\d+\.\d+\.\d+)\0'
LOADER_SLOT = 0x40000       # the L2 flash holds two 256 KiB loaders, then the kernel as a gzip stream


def probe(data):
    return 'magic ESTFBINR' if data[:8] == MAGIC else None


def header(data):
    """(load, last, header length, package count) of the header at the start of data; the count is None unless the
    header carries a package directory."""
    load, last = struct.unpack_from('>II', data, 8)
    if struct.unpack_from('>I', data, 0x20)[0] != 0xffffffff:
        return load, last, 0x20, None
    rev, flags = struct.unpack_from('>II', data, 0x24)
    if rev < 3:
        return load, last, 0x28, None
    if not flags & 2:
        return load, last, 0x2c, None
    count = struct.unpack_from('>I', data, 0x2c)[0]
    return load, last, 0x30 + 8 * count, count


def package(data, member, name):
    """The segments of the package that fills data[member[0]:member[1]]."""
    pkg = data[member[0]:member[1]]
    load, last, hlen, _ = header(pkg)
    body = pkg[hlen:]
    cpu = CPU_AT.get(load)
    if cpu is None and load == 0 and b'\x45\x3d\xcd\x28' in pkg:
        cpu = 'arm'         # a little-endian CramFS: the Linux packages
    s = Segment(name, body, member[0] + hlen, len(body), load=load)
    if cpu:
        s.extra['cpu'] = cpu
    if cpu in ('coldfire', 'powerpc'):
        s.checks.append(sum_check('body-length', last - load + 1, len(body)))
    if cpu == 'coldfire' and len(body) >= 8:
        entry = struct.unpack_from('>I', body, 4)[0]       # word 0 is the stack pointer, word 1 the reset vector
        s.entry = entry if load <= entry < load + len(body) else None
    out = [s]
    if cpu == 'powerpc':
        out += l2_parts(s, member[0] + hlen)
    return out


def cstring(body, address, load):
    o = address - load
    end = body.find(b'\0', o) if 0 <= o < len(body) else -1
    return body[o:end].decode('ascii', 'replace') if end > o else None


def l2_parts(flash, offset):
    """The kernel: the first gzip stream after the two loaders, inflated; it runs from address 0. The image record,
    at the address the second loader's first word gives, carries the build stamp and version and sums to zero."""
    body = flash.data
    rec = struct.unpack_from('>I', body, LOADER_SLOT)[0] - flash.load
    if 0 <= rec <= len(body) - 32 and rec % 4 == 0:
        words = struct.unpack_from('>8I', body, rec)
        flash.checks.append(sum_check('record-word-sum', 0, sum(words) & 0xffffffff))
        stamp, version = (cstring(body, words[i], flash.load) for i in (4, 5))
        if stamp and stamp.isdigit() and version:
            flash.extra['build'], flash.extra['version'] = int(stamp), version
    gz = body.find(b'\x1f\x8b\x08', LOADER_SLOT)
    if gz < 0:
        return []
    z = zlib.decompressobj(31)
    kernel = z.decompress(body[gz:])
    s = Segment('kernel', kernel, offset + gz, len(body) - gz - len(z.unused_data), 'gzip', parent=flash.name, load=0)
    s.extra['cpu'] = 'powerpc'
    return [s]


def unpack(data):
    if len(data) < 0x30:
        raise ContainerError('ESTFBINR file of %#x bytes has no header' % len(data))
    load, _, _, count = header(data)
    if count is not None:
        pairs = [struct.unpack_from('>II', data, 0x30 + 8 * i) for i in range(count)]
        if any(off + ln > len(data) for off, ln in pairs):
            raise ContainerError('ESTFBINR package directory runs past the end of the file')
        return [s for i, (off, ln) in enumerate(pairs) for s in package(data, (off, off + ln), 'pkg%d' % i)], None
    return package(data, (0, len(data)), {0xffe00000: 'l1', 0xfe000000: 'l2'}.get(load, 'image')), None

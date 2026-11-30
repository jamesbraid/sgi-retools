"""x86 PE32 images for the inventory checklist: the functions table, from exports, the entry point, call targets
and relocated code addresses (docs/inventory-status-design.md). Imports are not rows."""
import bisect
import collections
import hashlib

I386 = 0x14c
EXEC = 0x20000000 | 0x20     # MEM_EXECUTE | CNT_CODE
HIGHLOW = 3
CHUNK = 512
# What text and tables decode to within a few bytes and compiled code almost never contains.
JUNK = {'arpl', 'bound', 'pushal', 'popal', 'pushaw', 'popaw', 'insb', 'insw', 'insd', 'outsb', 'outsw', 'outsd',
        'in', 'out', 'aaa', 'aas', 'daa', 'das', 'aam', 'aad', 'salc', 'into', 'les', 'lds', 'enter', 'lcall',
        'ljmp', 'int1'}
# Capstone's spellings: `ret` also covers ret N, `iretd` is the 32-bit iret and `repz ret` is f3 c3.
STOPS = {'ret', 'repz ret', 'retf', 'iretd', 'iret', 'int3', 'ud2', 'hlt'}
ENDS = STOPS | {'jmp'}
EARLY = 16              # a byte-sized add within this many instructions marks text or a table
PUSHES = frozenset(b'PQRSTUVW')     # `push r32` bytes print as letters: three in a row open a prologue, not text
TEXT = frozenset(range(0x20, 0x7f)) | {9, 10, 13}


def pe_of(data):
    """The parsed image when data is a 32-bit x86 PE with a DOS header, else None."""
    if data[:2] != b'MZ':
        return None
    import pefile
    try:
        pe = pefile.PE(data=data, fast_load=True)
        # pefile keeps the sections that fit before a cut table and raises for none of them
        table_end = pe.DOS_HEADER.e_lfanew + 24 + pe.FILE_HEADER.SizeOfOptionalHeader
        if table_end + 40 * pe.FILE_HEADER.NumberOfSections > len(data):
            return None
        # a section whose raw data runs past the end is a cut file, not an image
        if any(s.SizeOfRawData and s.PointerToRawData + s.SizeOfRawData > len(data) for s in pe.sections):
            return None
        pe.parse_data_directories([pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT'],
                                   pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_BASERELOC']])
    except pefile.PEFormatError:
        return None
    if pe.FILE_HEADER.Machine != I386 or pe.OPTIONAL_HEADER.Magic != 0x10b:
        return None
    return pe


def kind_of(pe):
    return 'shared-object' if pe.is_dll() else 'executable'


class Image:
    """The sections of a PE by address: [(lo, hi, name, executable, file offset)] with virtual addresses."""

    def __init__(self, pe, data):
        self.data = data
        self.base = pe.OPTIONAL_HEADER.ImageBase
        self.secs = []
        for s in pe.sections:
            raw, vs = s.SizeOfRawData, s.Misc_VirtualSize
            size = min(vs, raw) if vs else raw
            if size:
                self.secs.append((self.base + s.VirtualAddress, self.base + s.VirtualAddress + size,
                                  s.Name.rstrip(b'\0').decode('latin1'), bool(s.Characteristics & EXEC),
                                  s.PointerToRawData))
        self.secs.sort()
        self.starts = [s[0] for s in self.secs]

    def section(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        if i >= 0 and va < self.secs[i][1]:
            return self.secs[i]
        return None

    def code(self, va):
        s = self.section(va)
        return s if s is not None and s[3] else None

    def read(self, va, n):
        s = self.section(va)
        if s is None or va + n > s[1]:
            return b''
        off = s[4] + va - s[0]
        return self.data[off:off + n]


def is_text(code):
    """Five or more printable bytes that end at a NUL or the end of the bytes, or run to eight. A routine can
    open with five printable bytes (`push imm32` of a pool tag) but not with such a run."""
    if len(code) >= 3 and all(b in PUSHES for b in code[:3]):
        return False
    n = 0
    while n < len(code) and code[n] in TEXT:
        n += 1
    return n >= 5 and (n >= 8 or n == len(code) or code[n] == 0)


def dword(img, va):
    b = img.read(va, 4)
    return int.from_bytes(b, 'little') if len(b) == 4 else None


class Walk:
    """Recursive descent over the code of one image: where it has decoded, the calls it found and the
    jump tables it read."""

    def __init__(self, img):
        from capstone import Cs, CS_ARCH_X86, CS_MODE_32
        self.img = img
        self.md = Cs(CS_ARCH_X86, CS_MODE_32)
        self.md.detail = True
        self.seen = set()
        self.covered = {}       # section start -> bytearray, one byte per decoded code byte
        for s in img.secs:
            if s[3]:
                self.covered[s[0]] = bytearray(s[1] - s[0])
        self.calls = set()      # direct call targets
        self.tables = set()     # addresses of jump table slots
        self.work = []

    def mark(self, va, n):
        s = self.img.code(va)
        if s is not None:       # overlapping sections can put an executable section's byte under another's
            off = va - s[0]
            self.covered[s[0]][off:off + n] = b'\1' * n

    def is_covered(self, va):
        s = self.img.code(va)
        return s is not None and bool(self.covered[s[0]][va - s[0]])

    def run(self, start):
        self.work.append(start)
        while self.work:
            self.line(self.work.pop())

    def line(self, va):
        """Follow straight-line code from va until it ends, joins decoded code or cannot be decoded."""
        from capstone import x86
        while self.img.code(va) is not None and va not in self.seen:
            s = self.img.code(va)
            code = self.img.read(va, min(CHUNK, s[1] - va))
            n = 0
            for ins in self.md.disasm(code, va):
                if ins.address in self.seen:
                    return
                self.seen.add(ins.address)
                self.mark(ins.address, ins.size)
                n = ins.address + ins.size - va
                mn = ins.mnemonic
                op0 = ins.operands[0] if ins.operands else None
                direct = op0 is not None and op0.type == x86.X86_OP_IMM
                if mn == 'call':
                    if direct and self.img.code(op0.imm) is not None:
                        self.calls.add(op0.imm)
                        self.work.append(op0.imm)
                elif mn == 'jmp':
                    if direct:
                        self.work.append(op0.imm)
                    elif op0 is not None and op0.type == x86.X86_OP_MEM:
                        self.table(op0.mem)
                    return
                elif mn in STOPS:
                    return
                elif ins.group(x86.X86_GRP_JUMP) and direct:
                    self.work.append(op0.imm)
            va += n
            if not n:
                return

    def plausible(self, va):
        """True when the bytes at va decode as code up to a return or jump, or for 48 instructions."""
        s = self.img.code(va)
        code = self.img.read(va, min(256, s[1] - va))
        if is_text(code):
            return False
        ptrs = [dword(self.img, va + i) for i in (0, 4)]
        if all(p is not None and self.img.section(p) is not None for p in ptrs):
            return False        # a table of addresses
        n = end = 0
        for ins in self.md.disasm(code, va):
            # no routine begins with a byte-sized add, and zero bytes decode to `add [eax], al`
            if ins.mnemonic in JUNK or (ins.mnemonic == 'add' and ins.op_str.startswith('byte ptr')
                                        and (n < EARLY or ins.op_str == 'byte ptr [eax], al')):
                return False
            n, end = n + 1, ins.address + ins.size - va
            if ins.mnemonic in ENDS or n == 48:
                return True
        return n > 0 and end > len(code) - 16

    def table(self, mem):
        """`jmp [index*4 + table]`: the case targets are code of this routine, not functions."""
        if mem.base or not mem.index or mem.scale != 4 or self.img.section(mem.disp & 0xffffffff) is None:
            return
        slot = mem.disp & 0xffffffff
        while True:
            t = dword(self.img, slot)
            if t is None or self.img.code(t) is None:
                return
            self.tables.add(slot)
            self.work.append(t)
            slot += 4


def relocated_pointers(pe, img):
    """[(location, target)] for each HIGHLOW relocation whose stored address lies in a code section, outside
    the import address table (a `call [slot]` operand is relocated too)."""
    dirs = pe.OPTIONAL_HEADER.DATA_DIRECTORY    # a truncated header lists fewer than 16
    iat = dirs[12] if len(dirs) > 12 else None
    lo, size = (img.base + iat.VirtualAddress, iat.Size) if iat else (0, 0)
    out = []
    for blk in getattr(pe, 'DIRECTORY_ENTRY_BASERELOC', []):
        for e in blk.entries:
            if e.type == HIGHLOW:
                loc = img.base + e.rva
                t = dword(img, loc)
                if t is not None and img.code(t) is not None and not lo <= t < lo + size:
                    out.append((loc, t))
    return out


def find_starts(pe, data):
    """({address: {sources}}, exports {address: [names]}, image) for one PE."""
    img = Image(pe, data)
    starts = collections.defaultdict(set)
    names = collections.defaultdict(list)
    for sym in getattr(getattr(pe, 'DIRECTORY_ENTRY_EXPORT', None), 'symbols', []):
        if sym.forwarder or sym.address is None:
            continue
        va = img.base + sym.address
        if img.code(va) is not None:
            names[va].append(sym.name.decode('latin1') if sym.name else 'ordinal_%d' % sym.ordinal)
            starts[va].add('export')
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    if ep and img.code(img.base + ep) is not None:
        starts[img.base + ep].add('entry')
    walk = Walk(img)
    for va in sorted(starts):
        walk.run(va)
    # A relocated address is a function when code decodes there. One stored in a code section counts only
    # inside decoded code and outside a jump table, where the same relocation is a case label.
    pending = relocated_pointers(pe, img)
    while pending:
        rest = []
        for loc, t in pending:
            inside = img.code(loc) is not None
            if loc in walk.tables or (inside and not walk.is_covered(loc)):
                rest.append((loc, t))
                continue
            if walk.plausible(t):
                starts[t].add('reloc')
                walk.run(t)
        if len(rest) == len(pending):
            break
        pending = rest
    for t in walk.calls:
        starts[t].add('call')
    return starts, names, img


def functions_of(pe, data):
    """({name: [section, address, size, sources, code_sha]}, info): the same shape functions_of in
    inventory.py gives for an ELF. An exported name keeps its address; any other start is `sub_<hex>`."""
    starts, names, img = find_starts(pe, data)
    funcs = {}
    for va in sorted(starts):
        for n in names.get(va) or ['sub_%x' % va]:
            funcs[n] = [img.section(va)[2], va, 0, set(starts[va]), '']
    ordered = sorted(starts)
    for name, e in funcs.items():
        sec = img.section(e[1])
        i = bisect.bisect_right(ordered, e[1])
        nxt = ordered[i] if i < len(ordered) else sec[1]
        e[2] = min(nxt, sec[1]) - e[1]
        e[4] = hashlib.sha256(img.read(e[1], e[2])).hexdigest()[:12]
    at = collections.defaultdict(set)
    for name, e in funcs.items():
        at[e[1]].add(name)
    shared = {n for ns in at.values() if len(ns) > 1 for n in ns}
    used = sorted({s for e in funcs.values() for s in e[3]})
    return funcs, {'address_source': '+'.join(used) or 'none', 'multi_unit': set(), 'shared_address': shared}

"""The ARCS system parameter block and its firmware and private vectors, found from the code that builds them."""
from .. import layouts
from .code import Code, Sweeper
from .space import phys

SIGNATURE = 0x53435241
WINDOW = 0x100
ARCS = layouts.load('arcs')
ROLES = ARCS.enum('firmware_vector').names


def signature_sites(code):
    """Indexes of `lui r, 0x5343` followed within sixteen instructions by an `ori` or `addiu` of 0x5241 on the same register."""
    return [i for i, c in enumerate(code.ins) if c.op == 0xf and c.uimm == 0x5343
            and any(d.op in (0xd, 9) and d.rs == c.rt and d.uimm == 0x5241 for d in code.ins[i + 1:i + 17])]


def sweep(code, lo, hi, seed=None, space=None):
    m = Sweeper(code, space)
    m.mem.update(seed or {})
    m.run(lo, hi)
    return m


def find_builder(codes, space):
    """Where the signature word is stored: the builder routine, the store and the block's run-time base; or None."""
    for code in codes:
        for site in signature_sites(code):
            lo, hi = code.span(site)
            for w in sweep(code, lo, hi, None, space).writes:
                if w.value == SIGNATURE and w.size in (4, 8):
                    return {'code': code, 'builder': code.address(lo), 'store': w.pc, 'base': w.addr, 'wide': w.size == 8}
    return None


def sweep_all(codes, space, seed=None):
    """(writes, calls) over every routine of the code pieces."""
    writes, calls = [], []
    for code in codes:
        for lo in sorted(set(code.starts)):
            m = sweep(code, *code.span(lo), seed, space)
            writes += m.writes
            calls += m.calls
    return writes, calls


def block_fields(st, base, writes):
    """({offset: first store at it}, {field name: value}): the first store to an offset wins, and only a store of the
    field's own width counts, so an unrelated routine writing to the same address does not."""
    first, sizes = {}, {f.offset: f.size for f in st.fields}
    for w in writes:
        if 0 <= w.addr - base < WINDOW and w.size == sizes.get(w.addr - base, w.size):
            first.setdefault(w.addr - base, w)
    fields = {f.name: first[f.offset].value for f in st.fields if f.offset in first and first[f.offset].size == f.size}
    return first, fields


def read_table(space, address, count, width):
    """[word or None] for count pointer-sized words at a run-time address; None when any is unreadable."""
    raw = space.read(address, count * width)
    if raw is None:
        return None
    return [int.from_bytes(raw[i:i + width], 'big') for i in range(0, len(raw), width)]


def plausible_vector(space, words):
    code = [w for w in words if w and space.is_code(w)]
    return len(code) >= 0.6 * len(words) and all(w == 0 or space.is_code(w) for w in words)


def copy_source(space, calls, dest, length, count, width):
    """The table a call copies to dest: a call with dest and length among its arguments and a plausible vector as the
    other pointer. (call, table address, words) or None."""
    for c in calls:
        if not any(a is not None and phys(a) == phys(dest) for a in c.args) or length not in c.args:
            continue
        for a in c.args:
            if a is None or a in (length,) or phys(a) == phys(dest) or phys(a) is None:
                continue
            words = read_table(space, a, count, width)
            if words and plausible_vector(space, words):
                return c, a, words
    return None


def search_table(space, count, width):
    """Fallback: a run of count words that are all code addresses or zero, most of them non-zero; its address."""
    for piece in space.pieces:
        d = piece.data
        for o in range(0, len(d) - count * width, 4):
            words = [int.from_bytes(d[o + i * width:o + (i + 1) * width], 'big') for i in range(count)]
            if sum(1 for w in words if w) >= 0.7 * count and plausible_vector(space, words):
                return piece.address + o, words
    return None


def vector_table(space, name, st_fields, fields, calls, patches, width):
    """The table entry for the firmware or private vector, or None."""
    length, dest = fields.get(name + '_length'), fields.get(name)
    if not length or not dest or length % width:
        return None
    count = length // width
    hit = copy_source(space, calls, dest, length, count, width)
    method, grade, via = 'copy call', 'established', None
    if hit:
        call, source, words = hit
        via = call.pc
    else:
        found = search_table(space, count, width)
        if not found:
            return None
        source, words = found
        method, grade = 'structural search', 'inferred'
    base = phys(dest)
    entries = []
    for i, w in enumerate(words):
        e = {'index': i, 'target': '0x%x' % w if w else None}
        if name == 'firmware_vector' and i < len(ROLES) and ROLES[i]:
            e['role'] = ROLES[i]
        patched = [p for p in patches if phys(p.addr) == base + i * width and p.value]
        if patched:
            e['patched_to'] = '0x%x' % patched[-1].value
            e['patched_at'] = '0x%x' % patched[-1].pc
        entries.append(e)
    out = {'address': space.place(source), 'method': method, 'grade': grade, 'stride': width, 'count': count,
           'run_time_address': '0x%x' % dest, 'entries': entries}
    if via is not None:
        out['copied_at'] = '0x%x' % via
    return out


def find(ctx):
    """Tables for the parameter block and the vectors; empty when the image never builds a block."""
    space, codes = ctx.space, ctx.codes
    b = find_builder(codes, space)
    if b is None:
        return []
    st = ARCS.struct('system_parameter_block64' if b['wide'] else 'system_parameter_block')
    width = st.ptr_size if not b['wide'] else 8
    writes, calls = ctx.sweeps
    first, fields = block_fields(st, b['base'], writes)
    seed = {b['base'] + o: w.value for o, w in first.items()}
    in_vector = []
    tables = [{'name': 'arcs.system_parameter_block', 'address': space.place(b['builder']), 'grade': 'established',
               'method': 'signature constant 0x53435241, stores into the block', 'layout': 'arcs.' + st.name,
               'run_time_address': '0x%x' % (b['base'] & 0xffffffff if b['base'] >> 32 == 0xffffffff else b['base']),
               'fields': {k: '0x%x' % v for k, v in fields.items()},
               'stores': [{'offset': '0x%x' % o, 'size': w.size, 'value': '0x%x' % w.value, 'at': '0x%x' % w.pc}
                          for o, w in sorted(first.items())]}]
    if b['wide']:
        tables[0]['layout_grade'] = 'inferred'      # the 64-bit field order is read from the store offsets
    if fields.get('firmware_vector'):
        patch_writes, _ = sweep_all(codes, space, seed)
        span = (phys(fields['firmware_vector']), fields.get('firmware_vector_length', 0))
        in_vector = [w for w in patch_writes if phys(w.addr) is not None and span[0] <= phys(w.addr) < span[0] + span[1]
                     and w.value > 0xffff]
    for name, patches in (('firmware_vector', in_vector), ('private_vector', [])):
        t = vector_table(space, name, st, fields, calls, patches, width)
        if t:
            t.update(name='arcs.' + name)
            if name == 'firmware_vector':
                t['roles'] = 'arcs.firmware_vector'
            tables.append(t)
    return tables

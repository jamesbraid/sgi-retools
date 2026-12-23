"""The plan for loading an unpacked PROM into Ghidra: the memory blocks of one program, and the labels, data and
functions the facts step found. Written as two TSV files that ghidra/import/sgi-prom/ reads; no Ghidra needed here."""
import hashlib
import json
import os
import re

from . import layouts
from .facts.space import BOOT_ROM, phys
from .schema import SchemaError, validate

NARROW = 'MIPS:BE:64:64-32addr'
WIDE = 'MIPS:BE:64:default'
PERMS = {'code': 'rx', 'vectors': 'rx', 'readonly': 'r', 'data': 'rw', 'zero': 'rw', 'unknown': 'rwx'}
PER_SEGMENT = ('io4-flat', 'io4-segmented')   # each CPU payload is its own program


class PlanError(Exception):
    pass


def _int(text):
    return int(text, 16)


def slug(text):
    return re.sub(r'[^a-z0-9]+', '_', text.lower()).strip('_') or 'x'


def load_manifest(path):
    with open(path, encoding='utf-8') as f:
        doc = json.load(f)
    try:
        validate(doc)
    except SchemaError as e:
        raise PlanError('%s: %s' % (path, e))
    if doc['kind'] != 'prom':
        raise PlanError('%s is a %s file, not a prom file' % (path, doc['kind']))
    return doc


def programs(doc):
    """{name: [segments]}: every top-level segment alone, and 'all' when the container is one program."""
    segs = [s for s in doc['segments'] if s['parent'] is None and s.get('file')]
    out = {s['name']: [s] for s in segs}
    if len(segs) > 1 and doc['identity'].get('container') not in PER_SEGMENT and not _overlap(_blocks(segs)):
        out['all'] = segs
    return out


def default_program(progs):
    if 'all' in progs:
        return 'all'
    if len(progs) == 1:
        return next(iter(progs))
    raise PlanError('choose one of: %s (--program)' % ', '.join(progs))


def _blocks(segs):
    """[(name, address, length, perms, segment, offset)] for the bytes of each segment, region by region."""
    blocks = []
    for s in segs:
        regions = s['regions'] or [{'name': s['name'], 'address': s['load'] or hex(BOOT_ROM), 'offset': '0x0',
                                    'length': s['length'], 'kind': 'unknown'}]
        for r in regions:
            name = r['name'] if len(regions) == 1 else '%s_%s' % (s['name'], r['name'])
            off = None if r['offset'] is None else _int(r['offset'])
            blocks.append((name, _int(r['address']), _int(r['length']), PERMS[r['kind']], s, off))
    return blocks


def _overlap(blocks):
    spans = sorted((b[1], b[1] + b[2]) for b in blocks)
    return any(a[1] > b[0] for a, b in zip(spans, spans[1:]))


def _unique(blocks):
    seen = {}
    for i, b in enumerate(blocks):
        n = seen.get(b[0], 0)
        seen[b[0]] = n + 1
        if n:
            blocks[i] = (slug('%s_%d' % (b[0], n)),) + b[1:]
    return blocks


def _read(root, seg):
    path = os.path.join(root, seg['file'])
    try:
        with open(path, 'rb') as f:
            data = f.read()
    except OSError as e:
        raise PlanError('cannot read segment %s: %s' % (path, e.strerror))
    if hashlib.sha256(data).hexdigest() != seg['sha256']:
        raise PlanError('segment file %s does not match its sha256 in the manifest' % path)
    return data


def _field_rows(st, address, name):
    rows = []
    for f in st.fields:
        at = address + f.offset
        if f.type == 'ptr':
            rows.append((at, 'ptr', f.size, '%s_%s' % (name, f.name), ''))
        elif f.type.startswith('char['):
            rows.append((at, 'chars', f.size, '%s_%s' % (name, f.name), ''))
        elif f.size in (1, 2, 4, 8):
            rows.append((at, 'u%d' % (8 * f.size), f.size, '%s_%s' % (name, f.name), ''))
    return rows


def _handler_rows(tname, entries):
    """Functions the entries point at: command handlers named from their command, menu handlers from their label."""
    rows = []
    prefix, key = {'monitor.commands': ('cmd', 'name'), 'monitor.menu': ('menu', 'label')}.get(tname, (None, None))
    for e in entries:
        target = e.get('handler')
        if prefix and target:
            rows.append((_int(target), 'function', 0, '%s_%s' % (prefix, slug(str(e[key]))), '%s %s' % (prefix, e[key])))
    return rows


def _table_rows(t):
    """The rows one facts table adds: its label and comment, its element data and the functions it names."""
    name = 'prom_' + slug(t['name'])
    at = _int(t['address']['address'])
    shape = '%d entries of %d bytes%s.' % (t['count'], t['stride'], ', layout ' + t['layout'] if t.get('layout') else '') \
        if t.get('count') else ''
    note = ('%s (%s). %s' % (t['method'], t['grade'], shape)).strip()
    entries = t.get('entries') or []
    if t['name'].endswith('_vector'):
        return [(at, 'label', 0, name, note)] + _vector_rows(t, entries, at)
    if 'run_time_address' in t:
        # A routine builds this table in RAM, so the image holds the code that fills it and no table.
        text = 'builds %s at %s in RAM; %s' % (t['name'], t['run_time_address'], note)
        return [(at, 'label', 0, name + '_builder', text)] + (_handler_rows(t['name'], entries) if entries else [])
    rows = [(at, 'label', 0, name, note)]
    if t.get('layout') and entries:
        st = next(x for x in layouts.load(t['layout'].split('.')[0]).structs if x.name == t['layout'].split('.')[1])
        for i in range(len(entries)):
            rows += _field_rows(st, at + i * t['stride'], '%s_%d' % (name, i))
        rows += _handler_rows(t['name'], entries)
    return rows


def _vector_rows(t, entries, at=None):
    width = t['stride']
    private = t['name'].endswith('private_vector')
    rows = []
    for e in entries:
        label = 'prom_%s_%d' % (slug(t['name']), e['index'])
        if at is not None:
            rows.append((at + e['index'] * width, 'ptr', width, label, ''))
        for key, suffix in (('target', ''), ('patched_to', '_patched')):
            if e.get(key):
                role = e.get('role')
                fn = ('arcs_%s%s' % (re.sub(r'\W+', '_', role), suffix) if role else 'arcs_private_%d%s' % (e['index'], suffix))
                rows.append((_int(e[key]), 'function', 0, fn, '%s slot %d%s' % ('private vector' if private else 'firmware vector',
                                                                                   e['index'], ' (patched at run time)' if suffix else '')))
    return rows


def translator(blocks):
    """A function from a run-time address to the address of the same byte in a block, or None. Another cached or
    uncached alias of a block's physical address, and a sign-extended form of its address, map into the block."""
    spans = [(b[1], b[1] + b[2], phys(b[1])) for b in blocks]

    def at(address):
        for lo, hi, key in spans:
            if lo <= address < hi:
                return address
        p = phys(address)
        for lo, hi, key in spans:
            if p is not None and key is not None and key <= p < key + hi - lo:
                return lo + p - key
        return None
    return at


def labels(facts, translate, segments):
    """Rows (address, kind, size, name, comment) for the facts of one image that fall inside the program's blocks,
    and how many fall outside. Only what the program's own segments hold counts: two CPU payloads can share addresses."""
    rows = []
    for t in facts['tables']:
        if t['address']['segment'] in segments and (t.get('count') is not None or 'fields' in t):
            rows += _table_rows(t)
    for i, s in enumerate(x for x in facts['strings'] if x['address']['segment'] in segments):
        rows.append((_int(s['address']['address']), 'string', 0, 'prom_%s_%d' % (s.get('kind', 'string'), i), s['text']))
    kept = [(translate(r[0]),) + r[1:] for r in rows if translate(r[0]) is not None]
    return kept, len(rows) - len(kept)


def _tsv(rows):
    return ''.join('\t'.join(str(c).replace('\t', ' ').replace('\n', ' ') for c in r) + '\n' for r in rows)


def plan(manifest, image, program=None, facts=None, job=None):
    """Plan the load of one program of the PROM `manifest` describes (`image` is the file it was unpacked from).
    Writes job/prom/{blocks,labels}.tsv and the block bytes when job is given; returns the plan."""
    doc = load_manifest(manifest)
    ident = doc['identity']
    with open(image, 'rb') as f:
        if hashlib.sha256(f.read()).hexdigest() != ident['sha256']:
            raise PlanError('%s is not the image %s describes (sha256 differs)' % (image, manifest))
    if ident['byte_order'] != 'big':
        raise PlanError('only big-endian images load: this one is %s' % ident['byte_order'])
    progs = programs(doc)
    program = program or default_program(progs)
    if program not in progs:
        raise PlanError('no program %s; the choices are: %s' % (program, ', '.join(progs)))
    source = doc
    if facts:
        source = load_manifest(facts)
        if source['identity']['sha256'] != ident['sha256']:
            raise PlanError('%s describes a different image' % facts)
    blocks = _unique(_blocks(progs[program]))
    if _overlap(blocks):
        raise PlanError('program %s has overlapping blocks' % program)
    root = os.path.dirname(os.path.abspath(manifest))
    data = {s['name']: _read(root, s) for s in progs[program]}
    wide = any(b[1] >= 1 << 32 or b[1] + b[2] > 1 << 32 for b in blocks)
    spans = [(b[1], b[1] + b[2]) for b in blocks]
    rows, skipped = labels(source, translator(blocks), {x['name'] for x in progs[program]})
    first = next(b for b in blocks if b[5] is not None)
    entry = BOOT_ROM if any(lo <= BOOT_ROM < hi for lo, hi in spans) else next(
        (_int(s['entry']) for s in progs[program] if s['entry']), first[1])
    out = {'program': program, 'language': WIDE if wide else NARROW, 'base': first[1], 'entry': entry,
           'blocks': len(blocks), 'size': sum(b[2] for b in blocks), 'rows': len(rows), 'skipped': skipped,
           'programs': sorted(progs), 'primary': None}
    if job:
        stage = os.path.join(job, 'prom')
        os.makedirs(stage, exist_ok=True)
        table = []
        for i, (name, address, length, perms, seg, off) in enumerate(blocks):
            if off is None:
                table.append((name, '0x%x' % address, length, perms, '-'))
                continue
            rel = '%02d-%s.bin' % (i, slug(name))
            with open(os.path.join(stage, rel), 'wb') as f:
                f.write(data[seg['name']][off:off + length])
            table.append((name, '0x%x' % address, length, perms, rel))
        with open(os.path.join(stage, 'blocks.tsv'), 'w') as f:
            f.write(_tsv(table))
        with open(os.path.join(stage, 'labels.tsv'), 'w') as f:
            f.write(_tsv(('0x%x' % a, k, n, nm, c) for a, k, n, nm, c in sorted(rows, key=lambda r: (r[0], r[1]))))
        out['primary'] = os.path.join(stage, next(r[4] for r in table if r[4] != '-'))
        with open(os.path.join(stage, 'plan.sh'), 'w') as f:
            f.write('LANGUAGE=%s\nBASE=0x%x\nPRIMARY=%s\n' % (out['language'], first[1], os.path.basename(out['primary'])))
    return out

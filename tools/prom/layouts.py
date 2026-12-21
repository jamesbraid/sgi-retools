"""PROM data-structure layouts: load the definition files in layouts/ and write generated/prom/<unit>.{h,rs,json}.
Separate from the register definitions under tools/defs; nothing here imports them."""
import json
import os
import re
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
DEFINITIONS = os.path.join(HERE, 'layouts')
GENERATED = os.path.join(os.path.dirname(os.path.dirname(HERE)), 'generated', 'prom')
SCALARS = {'u8': 1, 'u16': 2, 'u32': 4, 'u64': 8}
MATCHES = ('string', 'string_or_null', 'string_or_small', 'code', 'code_or_null', 'pointer', 'zero', 'int', 'small')


class LayoutError(Exception):
    pass


class Field:
    def __init__(self, name, type_, offset, size, match, doc):
        self.name, self.type, self.offset, self.size, self.match, self.doc = name, type_, offset, size, match, doc


class Struct:
    def __init__(self, name, ptr_size, fields, size, doc, table, anchor, anchor_names, terminated, runtime, min_entries,
                 min_anchors, cpu='mips'):
        self.name, self.ptr_size, self.fields, self.size, self.doc = name, ptr_size, fields, size, doc
        self.table, self.anchor, self.anchor_names, self.terminated = table, anchor, anchor_names, terminated
        self.runtime, self.min_entries, self.min_anchors, self.cpu = runtime, min_entries, min_anchors, cpu

    def field(self, name):
        return next(f for f in self.fields if f.name == name)


class Enum:
    def __init__(self, name, start, names, doc):
        self.name, self.start, self.names, self.doc = name, start, names, doc


class Unit:
    def __init__(self, name, title, structs, enums):
        self.name, self.title, self.structs, self.enums = name, title, structs, enums

    def struct(self, name):
        return next(s for s in self.structs if s.name == name)

    def enum(self, name):
        return next(e for e in self.enums if e.name == name)


def _field(raw, ptr_size, offset, where):
    t = raw['type']
    if t in SCALARS:
        size, align = SCALARS[t], SCALARS[t]
    elif t == 'ptr':
        size = align = ptr_size
    elif (m := re.fullmatch(r'char\[(\d+)\]', t)):
        size, align = int(m.group(1)), 1
    else:
        raise LayoutError('%s.%s: unknown type %r' % (where, raw['name'], t))
    offset = -offset % align + offset if 'offset' not in raw else raw['offset']
    match = raw.get('match')
    if match is not None and match not in MATCHES:
        raise LayoutError('%s.%s: unknown match %r' % (where, raw['name'], match))
    return Field(raw['name'], t, offset, size, match, raw.get('doc', '')), offset + size, align


def parse(doc, unit):
    structs, enums = [], []
    for s in doc.get('struct', []):
        ptr_size = s.get('ptr_size', 4)
        if ptr_size not in (4, 8):
            raise LayoutError('%s: ptr_size must be 4 or 8' % s['name'])
        fields, off, widest = [], 0, 1
        for raw in s['field']:
            f, off, align = _field(raw, ptr_size, off, s['name'])
            widest = max(widest, align)
            fields.append(f)
        if len({f.name for f in fields}) != len(fields):
            raise LayoutError('%s: duplicate field names' % s['name'])
        size = s.get('size', off + -off % widest)
        if size < max(f.offset + f.size for f in fields):
            raise LayoutError('%s: size %d is less than its fields' % (s['name'], size))
        if s.get('anchor') is not None and s['anchor'] not in {f.name for f in fields}:
            raise LayoutError('%s: anchor %r is not a field' % (s['name'], s['anchor']))
        structs.append(Struct(s['name'], ptr_size, fields, size, s.get('doc', ''), s.get('table'), s.get('anchor'),
                              s.get('anchor_names', []), s.get('terminated', False), s.get('runtime', False),
                              s.get('min_entries', 6), s.get('min_anchors', 4), s.get('cpu', 'mips')))
    for e in doc.get('enum', []):
        enums.append(Enum(e['name'], e.get('start', 0), e['names'], e.get('doc', '')))
    return Unit(unit, doc.get('title', unit), structs, enums)


def load(name, directory=DEFINITIONS):
    with open(os.path.join(directory, name + '.toml'), 'rb') as f:
        return parse(tomllib.load(f), name)


def units(directory=DEFINITIONS):
    return [load(n[:-5], directory) for n in sorted(os.listdir(directory)) if n.endswith('.toml')]


def to_json(unit):
    return json.dumps({
        'unit': unit.name, 'title': unit.title,
        'structs': [{'name': s.name, 'ptr_size': s.ptr_size, 'size': s.size, 'doc': s.doc,
                     'fields': [{'name': f.name, 'type': f.type, 'offset': f.offset, 'size': f.size, 'doc': f.doc}
                                for f in s.fields]} for s in unit.structs],
        'enums': [{'name': e.name, 'start': e.start, 'names': e.names, 'doc': e.doc} for e in unit.enums],
    }, indent=2) + '\n'


def _ctype(f, ptr_size):
    if f.type == 'ptr':
        return 'uint%d_t' % (8 * ptr_size), ''
    if f.type.startswith('char['):
        return 'char', '[%d]' % f.size
    return 'uint%d_t' % (8 * f.size), ''


def to_c(unit):
    guard = 'PROM_%s_H' % unit.name.upper()
    out = ['/* Generated by tools/prom/promkit layouts from tools/prom/layouts/%s.toml; do not edit.' % unit.name,
           ' * Every field is big-endian in an image; a pointer is the address the image links it at. */',
           '#ifndef %s' % guard, '#define %s' % guard, '', '#include <stdint.h>', '']
    for s in unit.structs:
        out += ['/* %s */' % s.doc if s.doc else '', 'struct prom_%s {' % s.name]
        out += ['    %s %s%s; /* +0x%x */' % (_ctype(f, s.ptr_size)[0], f.name, _ctype(f, s.ptr_size)[1], f.offset) for f in s.fields]
        out += ['};', '_Static_assert(sizeof(struct prom_%s) == %d, "prom_%s");' % (s.name, s.size, s.name), '']
    for e in unit.enums:
        out += ['/* %s */' % e.doc if e.doc else '']
        out += ['#define PROM_%s_%s %d' % (e.name.upper(), re.sub(r'\W', '_', n).upper(), e.start + i)
                for i, n in enumerate(e.names) if n]
        out.append('')
    out += ['#endif', '']
    return re.sub(r'\n\n\n+', '\n\n', '\n'.join(out))


def to_rust(unit):
    out = ['// Generated by tools/prom/promkit layouts from tools/prom/layouts/%s.toml; do not edit.' % unit.name,
           '// Every field is big-endian in an image; a pointer is the address the image links it at.', '']
    for s in unit.structs:
        words = ''.join(w.capitalize() for w in s.name.split('_'))
        out += ['/// %s' % s.doc if s.doc else '', '#[repr(C)]', '#[derive(Clone, Copy)]', 'pub struct %s {' % words]
        for f in s.fields:
            t = 'u%d' % (8 * (s.ptr_size if f.type == 'ptr' else f.size)) if not f.type.startswith('char[') else '[u8; %d]' % f.size
            out.append('    pub %s: %s, // +0x%x' % (f.name, t, f.offset))
        out += ['}', 'pub const %s_SIZE: usize = %d;' % (s.name.upper(), s.size), '']
    for e in unit.enums:
        out += ['/// %s' % e.doc if e.doc else '']
        out += ['pub const %s_%s: u32 = %d;' % (e.name.upper(), re.sub(r'\W', '_', n).upper(), e.start + i)
                for i, n in enumerate(e.names) if n]
        out.append('')
    return re.sub(r'\n\n\n+', '\n\n', '\n'.join(out)).rstrip('\n') + '\n'


def generate(directory=DEFINITIONS):
    """{file name: text} for every unit."""
    files = {}
    for u in units(directory):
        files[u.name + '.json'], files[u.name + '.h'], files[u.name + '.rs'] = to_json(u), to_c(u), to_rust(u)
    return files


def write(out=GENERATED, directory=DEFINITIONS):
    os.makedirs(out, exist_ok=True)
    for name, text in generate(directory).items():
        with open(os.path.join(out, name), 'w', encoding='utf-8') as f:
            f.write(text)


def stale(out=GENERATED, directory=DEFINITIONS):
    """Names of generated files that are missing or differ from what the definitions produce."""
    bad = []
    for name, text in generate(directory).items():
        try:
            with open(os.path.join(out, name), encoding='utf-8') as f:
                if f.read() != text:
                    bad.append(name)
        except OSError:
            bad.append(name)
    return bad

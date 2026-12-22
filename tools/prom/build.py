"""promkit build: a PROM image to its stage 1 facts with no per-image input. Unpack, find the routines and correct their
boundaries with the checker's own findings, derive prototypes and data regions from the instructions, and with source
trees match names and take their prototypes where the instructions agree. Writes what publish writes: <image>.prom.json,
.code.json, .heldout.json and, when the prototypes use any type beyond C's own, a types header declaring them."""
import hashlib
import os
import re

from . import analyze, catalog, facts
from .model import document
from .publish import PublishError, forbidden_names, line_json, one, scan
from .schema import validate
from .symbols import code_document, protos, protosrc, shipped, source

BANNER = '/* Generated from the image by promkit build. Fix the tool, not this file. */\n'


def used_types(prototypes):
    """Opaque typedef lines for the type names the prototypes use that are not C base types."""
    base = protos.QUALS | {'void', 'a'}
    names = set()
    for text in prototypes:
        head = text.split('(', 1)
        names.update(t for t in re.findall(r'[A-Za-z_]\w*', head[1] if len(head) > 1 else '') if t not in base and not re.fullmatch(r'a\d+', t))
    return ''.join('typedef struct %s %s;\n' % (n, n) for n in sorted(names))


def name_unnamed(doc):
    """Give each routine the matcher left unnamed the name fn_<address>; it says nothing but where the routine is."""
    for f in doc['functions']:
        if 'name' not in f:
            f.update(name='fn_%x' % int(f['address']['address'], 16), method='address', confidence=0, grade='unknown')


def source_prototypes(tree, header, doc, stats):
    """{(segment, address): fact} for the named routines whose source declaration agrees with the instructions."""
    found, skipped = {}, {}
    for s in stats:
        named = [(f['address']['segment'], int(f['address']['address'], 16), f['name']) for f in doc['functions']
                 if f['address']['segment'] == s['segment'] and f['method'] != 'address' and int(f['address']['address'], 16) in s['evidence']]
        ev = {(s['segment'], a): v for a, v in s['evidence'].items()}
        got, skip = protosrc.draft(tree, header, named, ev, s['abi'])
        found.update({k: {'prototype': t, 'basis': 'source'} for k, t in got.items()})
        skipped = {k: skipped.get(k, 0) + v for k, v in skip.items()}
    return found, skipped


def build(data, name, row=None, trees=(), board=None, elfs=()):
    """({file name: text}, report) for one image. trees are source directories, a sibling platform's included. elfs are the
    bytes of shipped ELF files with symbols, whose functions name the routines that have the same body.
    Raises ContainerError, ValueError, SchemaError or PublishError."""
    an = analyze(data)
    files = {i: 'segments/%s.bin' % s.name for i, s in enumerate(an.segments)}
    prom = document(an, name, files, {k: row.get(k) for k in catalog.FIELDS} if row else None, '')
    prom['tables'], prom['strings'] = facts.find(an.segments)
    validate(prom)
    idx = source.build(*trees) if trees else source.Index().finish()
    board = board or (row['board'] if row else None)
    code, stats = code_document(an, name, idx, '', None, board, (), ({}, []), alone=True)
    named = shipped.apply(an, code, elfs) if elfs else 0
    name_unnamed(code)
    header = protos.Header('')
    routines, skipped = source_prototypes(protosrc.Tree(*trees), header, code, stats) if trees else ({}, {})
    held, report = protos.finish(code, stats, (routines, []), header, guess=True)
    bad = ['%s: %s' % (a, m) for a, sev, m in report['findings'] if sev == 'error']
    if bad:
        raise PublishError('%s: prototypes the instructions contradict: %s' % (name, '; '.join(bad[:8])))
    validate(code)
    types = used_types(f['prototype'] for f in code['functions'] if 'prototype' in f)
    out = {name + '.prom.json': line_json(prom), name + '.code.json': line_json(code),
           name + '.heldout.json': '[\n%s\n]\n' % ',\n'.join(one(e) for e in sorted(held, key=lambda e: int(e['address'], 16)))}
    if types:   # a header with no declarations breaks Ghidra's C parser
        out[name + '.types.h'] = BANNER + types
    paths, names = {os.path.abspath(t) for t in trees} | {os.path.expanduser('~'), os.path.abspath('.cache')}, set()
    for t in trees:
        names |= forbidden_names(t)
    for fname, body in out.items():
        scan(body, paths, names if fname.endswith(('.code.json', '.heldout.json', '.types.h')) else (), fname)
    report.update(sha256=hashlib.sha256(data).hexdigest(), skipped=skipped, stats=stats, shipped=named,
                  corrections=sum(s['corrections'] for s in stats))
    return out, report

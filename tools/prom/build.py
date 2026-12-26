"""promkit build: a PROM image to its stage 1 facts with no per-image input. Unpack, find the routines and correct their
boundaries with the checker's own findings, derive prototypes and data regions from the instructions, and with source
trees match names. Prototypes come from the instructions alone; a source declaration that says something else about the
argument slots or the return value is written to <image>.prototype-findings.json for the checker to settle. Writes what
publish writes: <image>.prom.json, .code.json, .heldout.json and, when the prototypes use any type beyond C's own, a
types header declaring them."""
import hashlib
import os
import re

from . import analyze, catalog, facts
from .model import document
from .publish import PublishError, forbidden_names, line_json, one, scan
from .schema import validate, validate_pointers, validate_routines
from .symbols import code_document, datarows, kinds_by_segment, layout, linked_regions, pointers, promote_pointed_tails, protos, protosrc, shipped, source

BANNER = '/* Generated from the image by promkit build. Fix the tool, not this file. */\n'


def used_types(prototypes):
    """Typedef lines for the type names the prototypes use that are not C base types: the undefined words at their
    width, any other opaque."""
    prototypes = list(prototypes)
    base = protos.QUALS | {'void', 'a'}
    names = set()
    for text in prototypes:
        head = text.split('(', 1)
        names.update(t for t in re.findall(r'[A-Za-z_]\w*', head[1] if len(head) > 1 else '') if t not in base and not re.fullmatch(r'a\d+', t))
    return protos.undefined_typedefs(prototypes) + ''.join('typedef struct %s %s;\n' % (n, n) for n in sorted(names))


def prototype_findings(tree, header, doc, stats):
    """([finding], counts): where the source declaration of a named routine disagrees with the prototype derived from
    the instructions (symbols/protosrc.py compare). The derived prototype stays in the code file."""
    found, counts = [], {}
    derived = {(f['address']['segment'], int(f['address']['address'], 16)): f['prototype'] for f in doc['functions'] if 'prototype' in f}
    for s in stats:
        named = [(f['address']['segment'], int(f['address']['address'], 16), f['name']) for f in doc['functions']
                 if f['address']['segment'] == s['segment'] and f['method'] != 'address']
        got, n = protosrc.compare(tree, header, named, derived, s['abi'])
        found += got
        counts = {k: counts.get(k, 0) + n.get(k, 0) for k in n.keys() | counts.keys()}
    return sorted(found, key=lambda e: (e['segment'], int(e['address'], 16))), counts


def build(data, name, row=None, trees=(), board=None, elfs=()):
    """({file name: text}, report) for one image. trees are source directories, a sibling platform's included. elfs are the
    bytes of shipped ELF files with symbols, whose functions name the routines that have the same body.
    Raises ContainerError, ValueError, SchemaError or PublishError."""
    an = analyze(data)
    files = {i: 'segments/%s.bin' % s.name for i, s in enumerate(an.segments)}
    prom = document(an, name, files, {k: row.get(k) for k in catalog.FIELDS} if row else None, '', linked_regions(an))
    prom['tables'], prom['strings'] = facts.find(an.segments)
    validate(prom)
    idx = source.build(*trees) if trees else source.Index().finish()
    board = board or (row['board'] if row else None)
    code, stats = code_document(an, name, idx, '', None, board, (), ({}, []), alone=True)
    layout.apply(prom, kinds_by_segment(stats), {s.name for s in an.segments if s.default_regions})
    validate(prom)
    named = shipped.apply(an, code, elfs) if elfs else 0
    protos.name_unnamed(code)
    header = protos.Header('')
    held, report = protos.finish(code, stats, ({}, []), header, guess=True)
    bad = ['%s: %s' % (a, m) for a, sev, m in report['findings'] if sev == 'error']
    if bad:
        raise PublishError('%s: prototypes the instructions contradict: %s' % (name, '; '.join(bad[:8])))
    validate_routines(code)
    validate(code)
    findings, skipped = prototype_findings(protosrc.Tree(*trees), header, code, stats) if trees else ([], {})
    ptrs, ptr_left = datarows.complete(an, code, stats, prom['tables'], alone=True)
    entered = sum(s['promoted_tails'] for s in stats) + promote_pointed_tails(code, ptrs)
    validate_pointers(ptrs)
    types = used_types(f['prototype'] for f in code['functions'] if 'prototype' in f)
    out = {name + '.prom.json': line_json(prom), name + '.code.json': line_json(code),
           name + '.heldout.json': '[\n%s\n]\n' % ',\n'.join(one(e) for e in sorted(held, key=lambda e: int(e['address'], 16))),
           name + '.prototype-findings.json': '[\n%s\n]\n' % ',\n'.join(one(e) for e in findings),
           name + '.pointers.json': '[\n%s\n]\n' % ',\n'.join(one(e) for e in ptrs)}
    if types:   # a header with no declarations breaks Ghidra's C parser
        out[name + '.types.h'] = BANNER + types
    paths, names = {os.path.abspath(t) for t in trees} | {os.path.expanduser('~'), os.path.abspath('.cache')}, set()
    for t in trees:
        names |= forbidden_names(t)
    for fname, body in out.items():
        scan(body, paths, names if fname.endswith(('.code.json', '.heldout.json', '.prototype-findings.json', '.pointers.json', '.types.h')) else (), fname)
    report.update(sha256=hashlib.sha256(data).hexdigest(), source=skipped, prototype_findings=findings, stats=stats, shipped=named, pointers=ptrs, pointers_left=ptr_left, promoted_tails=entered,
                  corrections=sum(s['corrections'] for s in stats))
    return out, report

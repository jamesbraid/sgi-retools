"""promkit publish: write every catalogued image's decoded output into a repository, byte-for-byte reproducible.

Per image: <family>/generated/<image>.prom.json (segments, tables, strings) and .code.json (routine names from a
source tree), plus one generated-index.json. No segment or asset bytes, no timestamps, no paths, and no source file
name or text are written: the symbols step keeps only routine names, and a final scan refuses to write any output
that carries a path or a source file's name."""
import hashlib
import json
import os
import tomllib
import sys
import urllib.request

from . import analyze, catalog, facts
from .model import ContainerError, document, tool_revision
from .schema import SchemaError, validate, validate_pointers, validate_routines
from .symbols import code_document, corrections, datarows, kinds_by_segment, layout, linked_regions, pointers, promote_pointed_tails, protos, provenance, source

ROOT = os.path.join('software', 'firmware')
INDEX = 'generated-index.json'
CORRECTIONS = 'corrections'     # <family>/corrections/<image>.toml: boundary corrections the map takes (symbols/corrections.py)
# <family>/corrections/<image>.facts.toml and <image>.types.h: names, prototypes and data the code file takes (symbols/protos.py)
SETTINGS = 'promkit.toml'        # <family>/promkit.toml: prototypes = "derived" gives an image with no facts what build gives it
# Catalogue board -> the chips family directory its pages live in. Boards that share a monitor or a carrier
# share a directory (ip12 and ip6 with ip20, ip19 with io4, l1 and l2 as l1-sysco); the reasons are in the commits.
FAMILY = {'io4': 'io4', 'ip19': 'io4', 'ip17': 'ip17', 'ip12': 'ip20', 'ip20': 'ip20', 'ip22': 'ip22', 'ip24': 'ip22', 'ip26': 'ip22',
          'ip28': 'ip22', 'ip27': 'ip27', 'io6': 'ip27', 'ip30': 'ip30', 'ip32': 'ip32', 'ip35': 'ip35',
          'ip5': 'ip5', 'ip6': 'ip20', 'l1': 'l1-sysco', 'l2': 'l1-sysco'}
CACHE = os.path.join('.cache', 'prom', 'images')
FORBIDDEN_MIN = 4       # shortest source file name the scan looks for


class PublishError(Exception):
    pass


def one(v):
    return json.dumps(v, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def line_json(doc):
    """JSON with sorted keys, one array element per line: small, and a change shows as a line diff."""
    parts = []
    for k in sorted(doc):
        v = doc[k]
        if isinstance(v, list) and v:
            parts.append('%s:[\n%s\n]' % (one(k), ',\n'.join(one(e) for e in v)))
        else:
            parts.append('%s:%s' % (one(k), one(v)))
    return '{\n' + ',\n'.join(parts) + '\n}\n'


def hash_dirs(dirs):
    """sha256 -> path of every file directly in each directory."""
    found = {}
    for d in dirs:
        for name in sorted(os.listdir(d)):
            path = os.path.join(d, name)
            if os.path.isfile(path):
                with open(path, 'rb') as f:
                    found.setdefault(hashlib.sha256(f.read()).hexdigest(), path)
    return found


def fetch(row, warn):
    """Bytes of a published image, from the cache or its URL; checked against the row's size and sha256."""
    path = os.path.join(CACHE, os.path.basename(row['name']))
    if os.path.isfile(path):
        with open(path, 'rb') as f:
            data = f.read()
    else:
        warn('fetching %s' % row['url'])
        with urllib.request.urlopen(row['url'], timeout=120) as r:
            data = r.read()
    if hashlib.sha256(data).hexdigest() != row['sha256']:
        raise PublishError('%s: sha256 does not match the PROM index' % row['name'])
    os.makedirs(CACHE, exist_ok=True)
    if not os.path.isfile(path):
        with open(path, 'wb') as f:
            f.write(data)
    return data


def image_bytes(row, local, warn):
    """The image's bytes: a local copy by sha256, else the published file; None when it is neither held nor published."""
    path = local.get(row['sha256'])
    if path:
        with open(path, 'rb') as f:
            return f.read()
    return fetch(row, warn) if row.get('url') else None


def forbidden_names(source_root):
    """Source file names (with extension) and the paths a published file must not carry."""
    names = set()
    for _, _, files in os.walk(source_root):
        names.update(n for n in files if len(n) >= FORBIDDEN_MIN and '.' in n)
    return names


def scan(text, paths, names, label):
    for p in paths:
        if p and len(p) > 1 and p in text:      # a home of / would match everything
            raise PublishError('%s: carries the path %s' % (label, p))
    for n in names:
        if n in text:
            raise PublishError('%s: carries a source file name' % label)


def process(row, data, idx, revision, paths, names, family, fixes=(), given=None, elfs=(), derived=False):
    """(entry, {file name: text}) for one image. Raises ContainerError, ValueError or SchemaError on a bad one."""
    an = analyze(data)
    name = os.path.basename(row['name'])
    files = {i: 'segments/%s.bin' % s.name for i, s in enumerate(an.segments)}
    prom = document(an, name, files, {k: row.get(k) for k in catalog.FIELDS}, '', linked_regions(an))
    prom['tables'], prom['strings'] = facts.find(an.segments)
    validate(prom)
    parsed = (protos.load(given[0], an.sha256), protos.Header(given[1])) if given else None
    alone = derived and not parsed      # map as build does: text and tables are not code, data rows are completed
    code, stats = code_document(an, name, idx, '', None, row['board'], fixes, parsed[0] if parsed else ({}, []) if alone else None, alone)
    layout.apply(prom, kinds_by_segment(stats), {s.name for s in an.segments if s.default_regions})
    validate(prom)
    held = report = None
    if parsed:
        held, report = protos.finish(code, stats, *parsed)
        provenance.demote(code, an, idx, elfs)
    elif alone:
        protos.name_unnamed(code)
        _, report = protos.finish(code, stats, ({}, []), protos.Header(''), guess=True)
    if report:
        bad = ['%s: %s' % (a, m) for a, sev, m in report['findings'] if sev == 'error']
        if bad:
            raise PublishError('%s: prototypes the instructions contradict: %s' % (name, '; '.join(bad[:8])))
    protos.mark_names(code)
    protos.name_unnamed(code)
    validate_routines(code)
    validate(code)
    ptrs, _ = datarows.complete(an, code, stats, prom['tables'], alone) if parsed or alone else pointers.find(an, code)
    promote_pointed_tails(code, ptrs)
    validate_pointers(ptrs)
    out = {name + '.prom.json': line_json(prom), name + '.code.json': line_json(code),
           name + '.pointers.json': '[\n%s\n]\n' % ',\n'.join(one(e) for e in ptrs)}
    used = [f['prototype'] for f in code['functions'] if 'prototype' in f] + [e['prototype'] for e in held or ()]
    if not parsed and protos.undefined_typedefs(used):      # derived maps have no hand-written header
        out[name + '.types.h'] = DERIVED_BANNER + protos.undefined_typedefs(used)
    if parsed:
        if report['overrides']:
            out[name + '.prototype-findings.json'] = '[\n%s\n]\n' % ',\n'.join(one(e) for e in sorted(report['overrides'], key=lambda e: int(e['address'], 16)))
        out[name + '.types.h'] = TYPES_BANNER + given[1].rstrip('\n') + '\n' + protos.undefined_typedefs(used, parsed[1])
        out[name + '.heldout.json'] = '[\n%s\n]\n' % ',\n'.join(one(e) for e in sorted(held, key=lambda e: int(e['address'], 16)))
    for fname, text in out.items():
        scan(text, paths, names if fname.endswith(('.code.json', '.heldout.json', '.pointers.json', '.types.h')) else (), fname)
    entry = {'image': name, 'family': family, 'board': row['board'], 'version': row['version'], 'rev': row['rev'],
             'sha256': an.sha256, 'size': an.size, 'container': '>'.join(an.containers), 'byte_order': an.byte_order,
             'checks_ok': an.ok, 'steps': ['identify', 'unpack', 'facts', 'symbols', 'pointers'] + (['corrections'] if fixes else []) +
             (['prototypes'] if given or alone else []),
             'tool': revision}
    return entry, out


TYPES_BANNER = '/* Generated from the facts of this image by promkit publish. Edit the facts, not this file. */\n'

DERIVED_BANNER = '/* Generated from the image by promkit publish. Fix the tool, not this file. */\n'


def load_facts(fw, family, name):
    """(facts text, types header text) of the image, or None when it has none."""
    try:
        base = os.path.join(fw, family, CORRECTIONS, name)
        with open(base + '.facts.toml', encoding='utf-8') as f, open(base + '.types.h', encoding='utf-8') as h:
            return f.read(), h.read()
    except FileNotFoundError:
        return None


def load_settings(fw, family):
    """The family's settings, {} when it has no file."""
    try:
        with open(os.path.join(fw, family, SETTINGS), 'rb') as f:
            got = tomllib.load(f)
    except FileNotFoundError:
        return {}
    except tomllib.TOMLDecodeError as e:
        raise PublishError('%s/%s: %s' % (family, SETTINGS, e))
    if set(got) - {'prototypes'} or got.get('prototypes', 'derived') != 'derived':
        raise PublishError('%s/%s: the only setting is prototypes = "derived"' % (family, SETTINGS))
    return got


def load_fixes(fw, family, name, sha256):
    """The image's boundary corrections, or [] when it has none."""
    try:
        with open(os.path.join(fw, family, CORRECTIONS, name + '.toml'), encoding='utf-8') as f:
            return corrections.load(f.read(), sha256)
    except FileNotFoundError:
        return []


def read_bytes(path):
    with open(path, 'rb') as f:
        return f.read()


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    try:
        with open(path, encoding='utf-8') as f:
            if f.read() == text:
                return
    except OSError:
        pass
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)


def command(args, rows, warn=lambda m: print('promkit: ' + m, file=sys.stderr)):
    """Publish into args.target. rows is the PROM index's rows (the full dicts, URL included). Returns the status."""
    target = os.path.abspath(args.target)
    fw = os.path.join(target, ROOT)
    if not os.path.isdir(fw):
        raise PublishError('%s has no %s directory' % (args.target, ROOT))
    here = os.path.dirname(os.path.abspath(__file__))
    revision = tool_revision(here)
    local = hash_dirs((args.images or []) + (args.held or []))
    src = os.path.abspath(args.source)
    idx = source.build(src)
    elfs = [read_bytes(p) for p in getattr(args, 'symbols', None) or ()]
    paths = {src, target, os.path.expanduser('~'), os.path.abspath('.cache')}
    names = forbidden_names(src)
    wanted = {b.lower() for b in args.board} if args.board else None
    only = set(args.image or ())
    old = {}
    try:
        with open(os.path.join(fw, INDEX), encoding='utf-8') as f:
            old = {(e['image'], e['sha256']): e for e in json.load(f)['images']}
    except (OSError, ValueError, KeyError):
        pass
    entries, status = dict(old), 0
    for row in sorted(rows, key=lambda r: (r['board'], r['name'])):
        if wanted and row['board'] not in wanted:
            continue
        if only and not only & {os.path.basename(row['name']), row['sha256']}:
            continue
        name = os.path.basename(row['name'])
        key = (name, row['sha256'])
        base = {'image': name, 'family': FAMILY.get(row['board']), 'board': row['board'], 'version': row['version'],
                'rev': row['rev'], 'sha256': row['sha256'], 'size': row['size'], 'steps': [], 'tool': revision}
        family = base['family']
        if family is None or not os.path.isdir(os.path.join(fw, family)):
            entries[key] = dict(base, skipped='no family directory for board %s' % row['board'])
            continue
        try:
            data = image_bytes(row, local, warn)
            if data is None:
                entries[key] = dict(base, skipped='not held: unpublished and not found under --images or --held')
                continue
            entry, out = process(row, data, idx, revision, paths, names, family, load_fixes(fw, family, name, row['sha256']), load_facts(fw, family, name), elfs,
                                 bool(load_settings(fw, family)))
        except (ContainerError, ValueError, SchemaError, PublishError, OSError, protos.FactsError) as e:
            entries[key] = dict(base, failed=str(e))
            warn('%s: %s' % (name, e))
            status = 1
            continue
        for fname, text in out.items():
            write(os.path.join(fw, family, 'generated', fname), text)
        entries[key] = entry
        print('%s/generated/%s' % (family, name))
    index = {'schema': 'sgi-prom-index', 'version': 1,
             'images': sorted(entries.values(), key=lambda e: (e['family'] or '', e['image'], e['sha256']))}
    text = line_json(index)
    scan(text, paths, (), INDEX)
    write(os.path.join(fw, INDEX), text)
    return status

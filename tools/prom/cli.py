"""promkit identify IMAGE..., unpack IMAGE, build IMAGE, measure IMAGE CODE_FILE, facts IMAGE, assets IMAGE, audio IMAGE, render IMAGE, symbols IMAGE --source TREE, bounds IMAGE, abi IMAGE, protos IMAGE, publish --target REPO --source TREE, layouts and validate FILE.... Exit 0 clean, 1 a check failed, 2 a usage or setup problem."""
import argparse
import hashlib
import json
import os
import sys

from . import analyze, catalog, facts, layouts
from .symbols import binary
from .assets import AssetError, extract
from .model import ContainerError, document, tool_revision
from .publish import PublishError
from .schema import SchemaError, validate, validate_pointers


def _read(path):
    with open(path, 'rb') as f:
        return f.read()


def _row(index, an):
    """The index row of the file, else of the file with its transforms undone (a swapped dump)."""
    row = index.get(an.sha256)
    if row is None and an.transforms:
        row = index.get(hashlib.sha256(an.data).hexdigest())
    return row


def identify(args, index):
    status = 0
    for path in args.images:
        data = _read(path)
        an = analyze(data)
        row = _row(index, an)
        doc = {'file': os.path.basename(path), 'sha256': an.sha256, 'catalog': row, 'byte_order': an.byte_order,
               'transforms': [t['name'] for t in an.transforms], 'container': '>'.join(an.containers),
               'segments': len(an.segments), 'checks_ok': an.ok,
               'cpu': sorted({s.extra['cpu'] for s in an.segments if 'cpu' in s.extra}),
               'carved_only': [s.name for s in an.segments if s.extra.get('cpu') == 'arm']}
        if args.json:
            print(json.dumps(doc, sort_keys=True))
        else:
            what = '%s %s%s' % (row['board'], row['version'], ' rev ' + row['rev'] if row['rev'] else '') if row else 'uncatalogued'
            print('%s  %s  %s  %s%s  %s%s%s' % (an.sha256, what, an.byte_order, doc['container'],
                                                 '(%s)' % ','.join(doc['cpu']) if doc['cpu'] else '',
                                                 ','.join(doc['transforms']) + ' ' if doc['transforms'] else '',
                                                 'undecoded: %s ' % ','.join(doc['carved_only']) if doc['carved_only'] else '',
                                                 '' if an.ok else 'CHECK FAILED'))
        status |= 0 if an.ok else 1
    return status


def unpack(args, index, assets=False, tables=False):
    data = _read(args.image)
    an = analyze(data)
    out = args.out or os.path.join('.cache', 'prom', an.sha256[:16])
    files = {i: '%s.%s.bin' % (args.label, s.name) if args.label else 'segments/%s.bin' % s.name
             for i, s in enumerate(an.segments)}
    here = os.path.dirname(os.path.abspath(__file__))
    from .symbols import linked_regions
    doc = document(an, os.path.basename(args.image), files, _row(index, an), tool_revision(here), linked_regions(an))
    if assets:
        doc['assets'] = extract(an, out)
    if tables:
        doc['tables'], doc['strings'] = facts.find(an.segments)
    keep_other_sections(doc, os.path.join(out, os.path.basename(args.image) + '.prom.json'), assets, tables)
    validate(doc)       # a document the schema refuses is a bug here; nothing is written for it
    os.makedirs(out if args.label else os.path.join(out, 'segments'), exist_ok=True)
    for i, s in enumerate(an.segments):
        with open(os.path.join(out, files[i]), 'wb') as f:
            f.write(s.data)
    path = os.path.join(out, os.path.basename(args.image) + '.prom.json')
    with open(path, 'w') as f:
        json.dump(doc, f, indent=2)
        f.write('\n')
    print(path)
    for s in an.segments:
        for c in s.checks:
            if not c.ok:
                print('check failed: %s %s %s' % (s.name, c.rule, c.detail), file=sys.stderr)
    return 0 if an.ok else 1


def assets(args, index):
    return unpack(args, index, assets=True)


def audio(args, index):
    from .assets import audio as audio_mod
    data = _read(args.image)
    an = analyze(data)
    out = args.out or os.path.join('.cache', 'prom', an.sha256[:16])
    manifest_path, _ = audio_mod.extract(
        an, out, catalog_row=_row(index, an),
        adpcm_mode=args.adpcm_mode, pad_ip30=args.pad_ip30,
        target_rate=args.target_rate, stereo_o2=args.stereo_o2,
    )
    print(manifest_path)
    return 0


def fact_tables(args, index):
    return unpack(args, index, tables=True)


def render_screens(args, index):
    from .assets import screen
    data = _read(args.image)
    an = analyze(data)
    out = args.out or os.path.join('.cache', 'prom', an.sha256[:16])
    manifest_path, _ = screen.render(an, out, catalog_row=_row(index, an))
    print(manifest_path)
    return 0 if an.ok else 1


def keep_other_sections(doc, path, assets, tables):
    """A step fills only its own sections: carry over the others from a file already there for the same image."""
    try:
        with open(path, encoding='utf-8') as f:
            old = json.load(f)
    except (OSError, ValueError):
        return
    if not isinstance(old, dict) or old.get('identity', {}).get('sha256') != doc['identity']['sha256']:
        return
    for names, ran in ((('tables', 'strings'), tables), (('assets',), assets)):
        if not ran:
            for n in names:
                doc[n] = old.get(n, doc[n])


def layout_files(args, index):
    if args.check:
        bad = layouts.stale(args.out) if args.out else layouts.stale()
        for name in bad:
            print('%s: out of date; run promkit layouts' % name, file=sys.stderr)
        return 1 if bad else 0
    layouts.write(args.out) if args.out else layouts.write()
    return 0


def symbols(args, index):
    from .symbols import command
    return command(args, _read(args.image), index)


def _units(args, an):
    """[(segment, Image, [(offset, size)], [tail offsets])] for each code unit of the image, from the code file given
    as --map, else from the map "symbols" would make with --corrections applied."""
    from .symbols import binary, corrections, prepare, settle, units
    given = []
    if args.corrections:
        with open(args.corrections, encoding='utf-8') as f:
            given = corrections.load(f.read(), an.sha256)
    mapped = None
    if args.map:
        with open(args.map, encoding='utf-8') as f:
            mapped = json.load(f)
        if mapped.get('image', {}).get('sha256') != an.sha256:
            raise ValueError('%s is a map of another image' % args.map)
    out = []
    ready = [(unit, prepare(unit, int(args.load, 0) if args.load else None)) for unit, _ in units(an)]
    settle([img for _, img in ready if img])
    for unit, img in ready:
        if img is None or args.segment and unit.segment != args.segment:
            continue
        if mapped:
            fns = [f for f in mapped['functions'] if f['address']['segment'] == unit.segment]
            entries = [(int(f['address']['address'], 16) - img.base, int(f['size'], 16)) for f in fns]
            tails = [s for (s, _), f in zip(entries, fns) if f.get('kind') == 'tail']
            names = {s: f['name'] for (s, _), f in zip(entries, fns) if f.get('name')}
        else:
            names = {}
            funcs = binary.analyse(img, binary.find_functions(img, [0] if img.base & 0xfffff == 0 else []))
            funcs = corrections.apply(img, funcs, given, unit.segment)
            entries, tails = [(f.start, f.size) for f in funcs], [f.start for f in funcs if f.tail]
        out.append((unit.segment, img, entries, tails, names))
    return out


def bounds(args, index):
    from .symbols import bounds as check, corrections
    an = analyze(_read(args.image))
    given = corrections.load(_read(args.corrections).decode('utf-8'), an.sha256) if args.corrections else []
    found = []
    for segment, img, entries, tails, _ in _units(args, an):
        findings = check.check(img, entries, tails)
        for f in findings:
            print('%s 0x%x %s' % (f.kind, img.base + f.address, f.why))
        found += corrections.records(findings, img, segment)
    if args.out and found:
        with open(args.out, 'w', encoding='utf-8') as f:
            f.write(corrections.dump(an.sha256, given + found))
    return 1 if found else 0


def abi(args, index):
    """One JSON line per routine: the calling-convention evidence of the instructions (symbols/abi.py)."""
    from .symbols import abi as evidence
    an = analyze(_read(args.image))
    for segment, img, entries, tails, _ in _units(args, an):
        found, used = evidence.analyse(img, entries, args.abi, tails)
        print('%s: %s, %d routines' % (segment, used, len(found)), file=sys.stderr)
        for start, ev in sorted(found.items()):
            print(json.dumps(dict(ev, segment=segment, address='0x%x' % (img.base + 4 * start)), sort_keys=True))
    return 0


def protos(args, index):
    """Check the prototypes of a facts file against the instructions, and with --source draft the ones a source tree
    gives for the routines the map names (symbols/protos.py, symbols/protosrc.py)."""
    from .symbols import abi as evidence, protos as pr, protosrc
    an = analyze(_read(args.image))
    header = pr.Header(_read(args.types).decode('utf-8') if args.types else '')
    routines, data = pr.load(_read(args.facts).decode('utf-8'), an.sha256) if args.facts else ({}, [])
    tree = protosrc.Tree(args.source) if args.source else None
    status, drafted, skipped = 0, [], {}
    counts = {'error': 0, 'warn': 0, 'note': 0, 'checked': 0}
    for segment, img, entries, tails, names in _units(args, an):
        found, abi = evidence.analyse(img, entries, args.abi, tails)
        ev = {(segment, img.base + 4 * k): v for k, v in found.items()}
        for (seg, addr), r in sorted(routines.items()):
            if seg == segment and r.get('prototype'):
                counts['checked'] += 1
                for sev, msg in pr.check(pr.parse(r['prototype'], header), header, ev[(seg, addr)], abi):
                    counts[sev] += 1
                    print('%s 0x%x %s: %s' % (sev, addr, r['prototype'].split('(')[0].split()[-1], msg))
        if tree:
            named = [(segment, img.base + off, name) for off, name in sorted(names.items())]
            got, skip = protosrc.draft(tree, header, named, ev, abi)
            drafted += [(seg, a, t) for (seg, a), t in got.items()]
            skipped = {k: skipped.get(k, 0) + v for k, v in skip.items()}
    if tree and args.draft:
        merged = {k: dict(v) for k, v in routines.items()}
        for seg, a, t in drafted:
            row = merged.setdefault((seg, a), {})
            if not row.get('prototype'):
                row.update(prototype=t, basis='source')
        with open(args.draft, 'w', encoding='utf-8') as f:
            f.write(pr.dump(an.sha256, merged, data))
    print('checked %(checked)d: %(error)d errors, %(warn)d warnings, %(note)d notes' % counts +
          ('; drafted %d from source (%s)' % (len(drafted), ', '.join('%s %d' % kv for kv in sorted(skipped.items()))) if tree else ''),
          file=sys.stderr)
    return 1 if counts['error'] else status


def dossier(args, index):
    """One text block per routine (symbols/dossier.py): the evidence, strings, neighbours and, with --disasm, the
    instructions, for whoever names it. --only takes a file of routine addresses, one per line."""
    from .symbols import abi as evidence, dossier as dos, protos as pr
    an = analyze(_read(args.image))
    facts = pr.load(_read(args.facts).decode('utf-8'), an.sha256)[0] if args.facts else {}
    listed = dos.listing(_read(args.disasm).decode('utf-8', 'replace')) if args.disasm else None
    only = {int(x, 16) for x in _read(args.only).decode().split()} if args.only else None
    blocks = []
    for segment, img, entries, tails, names in _units(args, an):
        found, _ = evidence.analyse(img, entries, args.abi, tails)
        names = dict(names, **{a - img.base: r['name'] for (seg, a), r in facts.items() if seg == segment and r.get('name')})
        funcs = [binary.Func(s, z, (), (), frozenset(), {}, s in tails) for s, z in entries]
        likes = None
        if args.like:
            other = analyze(_read(args.like))
            oimg, oents, _, onames = next((i, e, t, n) for _, i, e, t, n in _units(argparse.Namespace(
                image=args.like, map=args.like_map, segment=None, load=None, corrections=args.like_corrections), other))
            likes = dos.like(img, funcs, oimg, [binary.Func(s, z, (), (), frozenset(), {}) for s, z in oents], onames)
        text = dos.build(img, funcs, found, names, listed, args.lines, likes)
        blocks += [t for s, t in sorted(text.items()) if only is None or img.base + s in only]
    out = '\n\n'.join(blocks) + '\n'
    if args.out:
        with open(args.out, 'w', encoding='utf-8') as f:
            f.write(out)
    else:
        sys.stdout.write(out)
    return 0


def _elfs(args):
    """The bytes of the files --symbols names."""
    return [_read(p) for p in args.symbols or ()]


def build(args, index):
    """Everything about an image that its instructions say, and with --source its names and prototypes: the files publish writes."""
    from . import build as pipeline
    from .publish import write
    data = _read(args.image)
    an = analyze(data)
    name = os.path.basename(args.image)
    row = _row(index, an)
    board = args.board or (row['board'] if row else None)
    if args.source and not board:
        print('promkit: board unknown (not in the PROM index, no --board): every board\'s source is a candidate', file=sys.stderr)
    out, report = pipeline.build(data, name, row, [os.path.abspath(t) for t in args.source or ()], board, _elfs(args))
    where = args.out or os.path.join('.cache', 'prom', an.sha256[:16])
    for fname, text in out.items():
        write(os.path.join(where, fname), text)
        print(os.path.join(where, fname))
    n = report['counts']
    print('%d boundary corrections; %d routines, %d with a derived prototype, %d without; %d source prototypes disagree%s' % (
        report['corrections'], sum(s['functions'] for s in report['stats']), n['binary'], n['none'], len(report['prototype_findings']),
        '; %d named from ELF symbols' % report['shipped'] if args.symbols else ''), file=sys.stderr)
    print('%d pointers in the data, %d sure' % (len(report['pointers']), sum(p['sure'] for p in report['pointers'])), file=sys.stderr)
    if report['promoted_tails']:
        print('%d shared tails entered by a call or a sure pointer are routines' % report['promoted_tails'], file=sys.stderr)
    doubtful = [p for p in report['pointers'] if not p['sure'] and p['target_kind'] == 'routine']
    if doubtful:        # a relink that moves code leaves these unrelocated
        print('%d doubtful pointers aim at a routine start: %s' % (len(doubtful), ', '.join('%d %s' % (n, k) for k, n in sorted(
            {k: sum(1 for p in doubtful if why(p) == k) for k in {why(p) for p in doubtful}}.items()))), file=sys.stderr)
    return 0


def why(pointer):
    """The short reason a pointer is doubtful, for the build's summary."""
    text = pointer['why']
    return 'among the instructions' if text.startswith('among') else 'in a run of two' if 'run of two' in text else 'alone'


def measure(args, index):
    """Build the image as promkit build does, and count how its code file matches another of the same image."""
    from . import build as pipeline, measure as m
    data = _read(args.image)
    an = analyze(data)
    row = _row(index, an)
    other = m.load(args.other)
    if other.get('image', {}).get('sha256') != an.sha256:
        raise ValueError('%s is a code file of another image' % args.other)
    out, _ = pipeline.build(data, os.path.basename(args.image), row, [os.path.abspath(t) for t in args.source or ()], args.board or (row['board'] if row else None),
                            _elfs(args))
    name = os.path.basename(args.image)
    held = lambda text: json.loads(text) if text.strip() else []        # noqa: E731
    other_held = os.path.join(os.path.dirname(args.other), name + '.heldout.json')
    res = m.compare(json.loads(out[name + '.code.json']), other, held(out[name + '.heldout.json']), m.load(other_held) if os.path.isfile(other_held) else [])
    print(json.dumps(res, indent=1, sort_keys=True) if args.json else m.table({name: res}))
    return 0


def check_files(args, index):
    status = 0
    for path in args.files:
        try:
            with open(path, encoding='utf-8') as f:
                doc = json.load(f)
            (validate_pointers if path.endswith('.pointers.json') else validate)(doc)
            print('%s: ok' % path)
        except SchemaError as e:
            print('%s: %s' % (path, e), file=sys.stderr)
            status = 1
    return status


def main(argv=None):
    p = argparse.ArgumentParser(prog='promkit', description='Identify and unpack SGI PROM images.')
    sub = p.add_subparsers(dest='cmd', required=True)
    for name in ('identify', 'unpack', 'facts', 'assets', 'render'):
        s = sub.add_parser(name)
        s.add_argument('--catalog', help='a local copy of the PROM index (default: cached .cache/prom/index.json)')
        s.add_argument('--refresh', action='store_true', help='fetch the PROM index again (unpack and assets otherwise only read a cached or given one)')
        if name == 'identify':
            s.add_argument('images', nargs='+')
            s.add_argument('--json', action='store_true')
        elif name == 'render':
            s.add_argument('image')
            s.add_argument('--out', help='output directory (default .cache/prom/<sha256 prefix>)')
        else:
            s.add_argument('image')
            s.add_argument('--out', help='output directory (default .cache/prom/<sha256 prefix>)')
            s.add_argument('--label', help='name segments LABEL.<segment>.bin in --out, with no segments/ directory')
    s = sub.add_parser('audio', help='extract or synthesize boot, shutdown and error chimes into WAV files')
    s.add_argument('image')
    s.add_argument('--out', help='output directory (default .cache/prom/<sha256 prefix>)')
    s.add_argument('--catalog', help='a local copy of the PROM index (default: cached .cache/prom/index.json)')
    s.add_argument('--refresh', action='store_true', help='fetch the PROM index again')
    s.add_argument('--adpcm-mode', choices=('prom', 'ima'), default='prom', help='ADPCM decoder variant (default: prom)')
    s.add_argument('--pad-ip30', action='store_true', help='zero-pad IP30 ADPCM streams to DMA boundary')
    s.add_argument('--target-rate', type=int, help='resample mono output to target rate in Hz')
    s.add_argument('--stereo-o2', action='store_true', help='write O2 chimes as interleaved stereo WAV')
    s = sub.add_parser('symbols', help='name the routines and tables of an image from a source tree')
    s.add_argument('image')
    s.add_argument('--source', required=True, help='directory of C and assembly source to take names from (the PROM code, not a whole OS tree)')
    s.add_argument('--out', help='output directory (default .cache/prom/<sha256 prefix>)')
    s.add_argument('--load', help='load address of a flat segment that names none (default: voted from the calls)')
    s.add_argument('--board', help='board whose source may name routines, e.g. ip22 (default: the PROM index row of the image)')
    s.add_argument('--corrections', help='boundary corrections to apply to the map (see tools/prom/symbols/corrections.py)')
    s.add_argument('--catalog', help='a local copy of the PROM index (default: cached .cache/prom/index.json)')
    s.add_argument('--refresh', action='store_true', help='fetch the PROM index again')
    s = sub.add_parser('bounds', help='check the routine map of an image against its instructions; exit 1 when entries need correcting')
    s.add_argument('image')
    s.add_argument('--map', help='a code file to check (default: the map promkit symbols would make, with --corrections applied)')
    s.add_argument('--segment', help='only this segment')
    s.add_argument('--load', help='load address of a flat segment that names none (default: voted from the calls)')
    s.add_argument('--corrections', help='a corrections file the default map takes first')
    s.add_argument('--out', help='write the findings, with any given with --corrections, as a corrections file')
    s = sub.add_parser('abi', help='print what the instructions of each routine say about its arguments and return value')
    s.add_argument('image')
    s.add_argument('--map', help='a code file to read the routines from (default: the map promkit symbols would make)')
    s.add_argument('--segment', help='only this segment')
    s.add_argument('--load', help='load address of a flat segment that names none (default: voted from the calls)')
    s.add_argument('--corrections', help='a corrections file the default map takes first')
    s.add_argument('--abi', choices=('o32', 'n32'), help='calling convention (default: found from how the code saves its return address)')
    s = sub.add_parser('protos', help='check the prototypes of a facts file against the instructions; with --source, draft them from a source tree')
    s.add_argument('image')
    s.add_argument('--map', help='a code file to read the routines and their names from (default: the map promkit symbols would make)')
    s.add_argument('--segment', help='only this segment')
    s.add_argument('--load', help='load address of a flat segment that names none (default: voted from the calls)')
    s.add_argument('--corrections', help='a corrections file the default map takes first')
    s.add_argument('--abi', choices=('o32', 'n32'), help='calling convention (default: found from how the code saves its return address)')
    s.add_argument('--facts', help='the facts file whose prototypes to check')
    s.add_argument('--types', help='the types header the prototypes use')
    s.add_argument('--source', help='directory of C source to draft prototypes from (needs --map for the names)')
    s.add_argument('--draft', help='write the facts file with the drafted prototypes added to the routines it has no prototype for')
    s = sub.add_parser('dossier', help='print a text block per routine for a reader that names it: evidence, strings, neighbours, instructions')
    s.add_argument('image')
    s.add_argument('--map', help='a code file to read the routines and their names from (default: the map promkit symbols would make)')
    s.add_argument('--segment', help='only this segment')
    s.add_argument('--load', help='load address of a flat segment that names none (default: voted from the calls)')
    s.add_argument('--corrections', help='a corrections file the default map takes first')
    s.add_argument('--abi', choices=('o32', 'n32'), help='calling convention (default: found from how the code saves its return address)')
    s.add_argument('--facts', help='a facts file whose names replace the map\'s')
    s.add_argument('--disasm', help='objdump -D listing of the image, for the instructions of each routine')
    s.add_argument('--only', help='a file of routine addresses; print only those')
    s.add_argument('--like', help='another image of the family: routines whose instructions match one of its named routines say so')
    s.add_argument('--like-map', help='the code file of that image, for the names')
    s.add_argument('--like-corrections', help='the corrections file of that image')
    s.add_argument('--lines', type=int, default=100, help='most instructions to print per routine')
    s.add_argument('--out', help='write here instead of standard output')
    s = sub.add_parser('publish', help="write every catalogued image's prom.json and code.json into a repository")
    s.add_argument('--target', required=True, help='repository root; output goes under software/firmware/<family>/generated/')
    s.add_argument('--source', required=True, help='directory of C and assembly source to take routine names from')
    s.add_argument('--images', action='append', help='directory of local image copies, matched by sha256 (repeatable)')
    s.add_argument('--held', action='append', help='directory holding unpublished images, matched by sha256 (repeatable)')
    s.add_argument('--symbols', action='append', help='a shipped ELF file with symbols, whose names no facts name may be ours (repeatable)')
    s.add_argument('--board', action='append', help='only this catalogue board (repeatable); other images keep their index entries')
    s.add_argument('--image', action='append', help='only this image, by file name or sha256 (repeatable); other images keep their files and index entries')
    s.add_argument('--catalog', help='a local copy of the PROM index (default: cached .cache/prom/index.json)')
    s.add_argument('--refresh', action='store_true', help='fetch the PROM index again')
    s = sub.add_parser('build', help='an image to its stage 1 facts, from the image alone: boundaries, prototypes, data; with --source, names too')
    s.add_argument('image')
    s.add_argument('--source', action='append', help='a directory of C and assembly source to take names and prototypes from (repeatable; a sibling platform\'s is fine)')
    s.add_argument('--board', help='board whose source may name routines, e.g. ip35 (default: the PROM index row of the image)')
    s.add_argument('--symbols', action='append', help='a shipped ELF file with symbols (a standalone program built from the same libraries) whose functions name the routines with the same body (repeatable)')
    s.add_argument('--out', help='output directory (default .cache/prom/<sha256 prefix>)')
    s.add_argument('--catalog', help='a local copy of the PROM index (default: cached .cache/prom/index.json)')
    s.add_argument('--refresh', action='store_true', help='fetch the PROM index again')
    s = sub.add_parser('measure', help='build the image as build does and count how its code file matches another one of the image: routines, prototypes, names, data')
    s.add_argument('image')
    s.add_argument('other', help='the code file to compare with (a heldout file beside it is counted too)')
    s.add_argument('--source', action='append', help='as for build')
    s.add_argument('--board', help='as for build')
    s.add_argument('--symbols', action='append', help='as for build')
    s.add_argument('--json', action='store_true')
    s.add_argument('--catalog', help='a local copy of the PROM index (default: cached .cache/prom/index.json)')
    s.add_argument('--refresh', action='store_true', help='fetch the PROM index again')
    sub.add_parser('validate', help='check sgi-prom files against the schema').add_argument('files', nargs='+')
    lay = sub.add_parser('layouts', help='write generated/prom/<unit>.{h,rs,json} from tools/prom/layouts/')
    lay.add_argument('--out', help='output directory (default generated/prom)')
    lay.add_argument('--check', action='store_true', help='write nothing; exit 1 when a generated file is out of date')
    args = p.parse_args(argv)
    try:
        if args.cmd == 'publish':
            from . import publish
            return publish.command(args, catalog.rows(args.catalog, args.refresh, lambda m: print('promkit: ' + m, file=sys.stderr)))
        index = None if args.cmd in ('validate', 'layouts', 'bounds', 'abi', 'protos', 'dossier') else catalog.load(
            args.catalog, args.refresh, lambda m: print('promkit: ' + m, file=sys.stderr), fetch=args.cmd == 'identify')
        return {'identify': identify, 'unpack': unpack, 'facts': fact_tables, 'assets': assets, 'audio': audio, 'render': render_screens,
                'symbols': symbols, 'build': build, 'measure': measure, 'bounds': bounds, 'abi': abi, 'protos': protos, 'dossier': dossier, 'validate': check_files, 'layouts': layout_files}[args.cmd](args, index)
    except (OSError, ValueError, ContainerError, SchemaError, AssetError, PublishError) as e:
        print('promkit: %s' % e, file=sys.stderr)
        return 2

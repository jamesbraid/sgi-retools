#!/usr/bin/env python3
"""Every device register access of a set of binaries, from Ghidra's cross-reference tables.

    retools/tools/re-run --regaccess [OBJECT...] [--only GLOB]... [--out FILE] [-- GHIDRA-EXPORT OPTIONS]

With no OBJECT, the ELF files in scope of the workspace's inventory config (needs root/) are walked and
generated/inventory/access.jsonl written, which `inventory.py status` reads. With OBJECT files (any ELF, or a flat
PROM with `-- --flat --load ADDR`, or `-- --sgi-prom MANIFEST`) the rows go to stdout or --out.

One JSON object per access, after a meta row with the counts:
    binary, sha256, function, name, site   where; function is its entry address
    access                                 r, w or rw (one instruction sequence reading, changing and writing)
    width                                  bytes
    address, physical                      as the code forms it; empty for a mapping-relative access
    how       absolute      built from constants in the function
              base+offset   a base loaded from a word of the image, plus a displacement
              indexed       a constant base plus an index that is not known: the address is the base
              loop          the first iteration's address of a loop whose offset is then forgotten
              mapping       a pointer traced to a window: the config's `bases` argument, return and field rules
    grade     established   the block walk alone finds it; inferred: it needs values carried across blocks
    value     on a store: 0xN, 0xN|0xM (the constants paths give), load@SITE, or ? (not constant)
    uses      on a load: what the loaded value is compared or combined with in the same block
    window, offset                         in the inventory config's windows
    registers                              names from devices/address-map.toml and generated/json/<unit>.json,
                                           and from the inventory's spec registers

A constant address counts as a device access when it is in a config window, a register region of the address map,
or an uncached segment (KSEG1, XKPHYS uncached) outside the map's RAM, flash and ROM regions for the binary's
platform. An indexed address counts only when uncached or in a config rule marked `computed`.
Others are memory and are only counted. `unplaced` in the meta row
counts loads and stores whose address the walk could not tell at all; stack accesses are not in it.
"""
import argparse
import collections
import csv
import fnmatch
import hashlib
import io
import json
import os
import sys
import tomllib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import inventory_io  # noqa: E402

UNCACHED = ((0xffffffffa0000000, 0xffffffffc0000000), (0xa0000000, 0xc0000000), (0x9000000000000000, 0x9800000000000000))
WORK = '.cache/regaccess'
SEG_RULE = {'translate': True}


def num(v):
    return v if isinstance(v, int) else int(str(v).replace('_', ''), 0)


def physical_of(address):
    """The physical address of a KSEG0, KSEG1 or XKPHYS constant; others unchanged."""
    a = address & ((1 << 64) - 1)
    if a >> 32 in (0, 0xffffffff) and 0x80000000 <= a & 0xffffffff < 0xc0000000:
        return a & 0x1fffffff
    if a >> 62 == 2:
        return a & 0xffffffffff
    return a


class Names:
    """What a workspace says about addresses: config windows, the address map and the register maps."""

    def __init__(self, root=None, cfg=None):
        self.windows, self.spec, self.regions, self.ram = [], collections.defaultdict(list), [], []
        cfg = cfg or {}
        self.parts = {w['name']: [(num(r['lo']), num(r['hi']), r['name']) for r in w.get('regions', [])]
                      for w in cfg.get('windows', [])}
        self.aliases = [(a['window'], num(a['lo']), num(a['hi']), num(a['bit'])) for a in cfg.get('aliases', [])]
        for w in cfg.get('windows', []):
            if 'physical' in w and not w.get('memory'):
                lo = num(w['physical'])
                self.windows.append((lo, lo + num(w.get('size', 1)), w['name'], 0, True, None, False))
        for b in cfg.get('bases', []):
            if b['type'] == 'constant':
                self.windows.append((num(b['lo']), num(b['hi']), b['window'], num(b.get('offset', 0)),
                                     bool(b.get('translate')), b.get('binaries'), bool(b.get('computed'))))
        self.memory = {w['name'] for w in cfg.get('windows', []) if w.get('memory')}
        if root:
            self.load_map(root)
            path = os.path.join(root, 'generated', 'inventory', 'spec-registers.jsonl')
            if os.path.isfile(path):
                for r in inventory_io.read_jsonl(path):
                    stride = num(r.get('stride') or 0)
                    for i in range(max(1, num(r.get('count') or 1))):
                        self.spec[(r['window'], num(r['offset']) + i * stride)].append(r['name'])

    def load_map(self, root):
        from defslib import address_map
        units = {}
        devices = os.path.join(root, 'devices')
        maps = sorted(f for f in os.listdir(devices) if f.startswith('address-map') and f.endswith('.toml')) \
            if os.path.isdir(devices) else []
        for f in maps:
            with open(os.path.join(devices, f), 'rb') as fh:
                regions = tomllib.load(fh).get('region', [])
            for r in regions:
                if r.get('kind') in ('ram', 'flash', 'rom') and 'length' in r and r.get('space') != 'node-local':
                    self.ram.append((r['base'], r['base'] + r['length'], r['platform']))
                unit = r.get('unit', 'none')
                if unit == 'none':
                    continue
                path = os.path.join(root, 'generated', 'json', unit + '.json')
                if unit not in units:
                    units[unit] = []
                    if os.path.isfile(path):
                        units[unit] = [x for x in inventory_io.read_json(path)['rows']
                                       if x['kind'] == 'register' and x.get('space') is None]
                # a node-local row's offsets are offsets in its formula's window, at node 0
                base = address_map.region_address(r)
                start = address_map.region_address(dict(r, base=0)) if r.get('space') == 'node-local' else base
                end = base + r['length'] if 'length' in r else None
                if end is None:
                    end = start + max((x['offset'] + x['width'] // 8 for x in units[unit]), default=0)
                self.regions.append((base, end, start, unit, r['platform'], units[unit]))

    def config_window(self, address, label, indexed=False):
        # rules scoped to the binary first: one address is the Hub on IP27 and the Bedrock on IP35
        for lo, hi, name, offset, translate, binaries, computed in sorted(self.windows, key=lambda w: w[5] is None):
            # a constant plus an unknown index is often a structure field: only rules that say otherwise take it
            if indexed and not computed:
                continue
            if binaries and not any(fnmatch.fnmatch(label, g) for g in binaries):
                continue
            a = physical_of(address) if translate else address
            if lo <= a < hi:
                return name, a - lo + offset
        return None

    def row_key(self, window, offset):
        """A window and offset as the inventory's mmio rows name them: its aliases folded, then its block."""
        for win, lo, hi, bit in self.aliases:
            if win == window and lo <= offset < hi:
                offset &= ~bit
        for lo, hi, name in self.parts.get(window, []):
            if lo <= offset < hi:
                return name, offset
        return window, offset

    def registers(self, address, width, platform):
        """(device, names): device is true when a register region holds the address."""
        found = []
        for base, end, start, unit, plat, regs in self.regions:
            for a in (address, physical_of(address)):
                if not base <= a < end:
                    continue
                offset = a - start
                names = []
                for x in regs:
                    delta = offset - x['offset']
                    stride = x.get('stride') or x['width'] // 8
                    index = delta // stride if delta >= 0 else -1
                    if 0 <= index < (x.get('count') or 1) and delta - index * stride < x['width'] // 8:
                        names.append('%s.%s%s' % (unit, x['name'], '[%d]' % index if (x.get('count') or 1) > 1 else ''))
                found.append((plat, unit, names))
                break
        mine = [f for f in found if f[0] == platform] or found
        return bool(mine), sorted({n for _, _, names in mine for n in names})

    def classify(self, row, platform):
        """Fill window, offset and registers of a row; False when the address is memory, not a device."""
        if row['how'].startswith('mapping '):
            base, offset = row['how'].split()[1].rsplit('+', 1)
            window, off = self.row_key(base, num(offset))
            row.update(how='mapping', window=window, offset=hex(off), registers=sorted(set(self.spec.get((window, off), []))))
            return base not in self.memory
        address = num(row['address'])
        indexed = row['how'] == 'indexed'
        uncached = any(lo <= address < hi for lo, hi in UNCACHED)
        hit = self.config_window(address, row['binary'], indexed)
        device, names = self.registers(address, row['width'], platform)
        device = device and (uncached or not indexed)
        if hit:
            window, offset = self.row_key(*hit)
            row['window'], row['offset'] = window, hex(offset)
            names = sorted(set(names) | set(self.spec.get((window, offset), [])))
        row['registers'] = names
        # the uncached alias of memory is not a device, such as a PROM's variables
        if not hit and not device and any(lo <= physical_of(address) < hi for lo, hi, plat in self.ram if plat == platform):
            return False
        return bool(hit) or device or uncached


def platform_of(label):
    for part in label.replace('.', '/').split('/'):
        if part[:2].lower() == 'ip' and part[2:4].isdigit():
            return part[:4].lower()
    return None


def tsv(path):
    with open(path, encoding='utf-8', newline='') as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def rows_of(directory, label, sha, names):
    """(device access rows, counts) of one binary's xref tables."""
    counts = collections.Counter()
    functions = {f['entry']: f for f in tsv(os.path.join(directory, 'functions.tsv'))}
    counts['unplaced'] = sum(int(f['unplaced']) for f in functions.values())
    out = []
    for s in tsv(os.path.join(directory, 'sites.tsv')):
        if s['kind'] == 'call':
            continue
        row = {'binary': label, 'sha256': sha[:16], 'function': s['function'],
               'name': functions.get(s['function'], {}).get('name', ''), 'site': s['site'],
               'access': {'load': 'r', 'store': 'w', 'rmw': 'rw'}[s['kind']], 'width': int(s['width']),
               'address': s['address'], 'physical': s['physical'], 'how': s['how'], 'grade': s['grade'],
               'value': s['value'], 'uses': s['uses']}
        if names.classify(row, platform_of(label)):
            out.append(row)
            counts['device'] += 1
            counts['how ' + row['how']] += 1
        else:
            counts['memory'] += 1
    return out, counts


def ghidra_dir(root, path):
    return os.path.join(root, WORK, 'xref', path)


def plan(a, root):
    """Write the list of files to walk: path inside the workspace, label, sha256."""
    entries = []
    if a.objects:
        for p in a.objects:
            p = os.path.relpath(os.path.abspath(p), root)
            entries.append((p, p))
    else:
        import inventory as inv
        cfg = json.load(open(os.path.join(root, 'tools', 'config', 'inventory-config.json'), encoding='utf-8'))
        for img in inv.scope(cfg):
            if img.get('fw') or img['group'].get('scan') is False or img['data'][:4] != b'\x7fELF':
                continue
            if a.only and not any(fnmatch.fnmatch(img['label'], g) for g in a.only):
                continue
            path = os.path.relpath(os.path.join(root, 'root', img['path']), root)
            if img['member']:
                path = os.path.join(WORK, 'members', hashlib.sha256(img['data']).hexdigest()[:16], img['member'])
                os.makedirs(os.path.dirname(os.path.join(root, path)), exist_ok=True)
                with open(os.path.join(root, path), 'wb') as f:
                    f.write(img['data'])
            entries.append((path, img['label']))
    os.makedirs(os.path.join(root, WORK), exist_ok=True)
    with open(os.path.join(root, WORK, 'plan.tsv'), 'w', encoding='utf-8') as f:
        for path, label in entries:
            with open(os.path.join(root, path), 'rb') as obj:
                f.write('%s\t%s\t%s\n' % (path, label, hashlib.sha256(obj.read()).hexdigest()))
    for path, label in entries:
        with open(os.path.join(root, path), 'rb') as obj:
            data = obj.read()
        write_seeds(root, label, hashlib.sha256(data).hexdigest(), linked_gp(data))
    return 0


def linked_gp(data):
    """The gp value of a non-PIC executable, from its register-information record; None for anything else."""
    if data[:4] != b'\x7fELF':
        return None
    from elftools.elf.elffile import ELFFile
    import inventory as inv
    elf = ELFFile(io.BytesIO(data))
    if elf['e_type'] != 'ET_EXEC' or elf.get_section_by_name('.dynamic') is not None:
        return None
    info = inv.ImageInfo(elf)
    info.load_gp()
    return info.gp0 & ((1 << 64) - 1) if info.gp0 else None


def write_seeds(root, label, sha, gp=None):
    """The config's base and literal-pool rules for one binary, in the form ReXrefExport reads."""
    cfg = {}
    path = os.path.join(root, 'tools', 'config', 'inventory-config.json')
    if os.path.isfile(path):
        cfg = inventory_io.read_json(path)
    lines = []
    def applies(rule):
        return not rule.get('binaries') or any(fnmatch.fnmatch(label, g) for g in rule['binaries'])

    if gp is not None:
        lines.append(('gp', str(gp)))
    for r in filter(applies, cfg.get('gp_literals', [])):
        lines.extend(('literal', s) for s in r['sections'])
    for b in filter(applies, cfg.get('bases', [])):
        if b['type'] == 'argument' and 4 <= int(b['reg']) <= 7:
            lines.append(('argument', b['function'], 'a%d' % (int(b['reg']) - 4), b['window'], str(num(b.get('offset', 0)))))
        elif b['type'] == 'return' and b.get('offset', 0) is not None:
            lines.append(('return', b['function'], b['window'], str(num(b.get('offset', 0)))))
        elif b['type'] == 'field':
            for load in b['loads']:
                lines.append(('field', str(num(b['disp'])), '8' if load == 'ld' else '4', b['window']))
    os.makedirs(os.path.join(root, WORK, 'seeds'), exist_ok=True)
    with open(os.path.join(root, WORK, 'seeds', sha + '.tsv'), 'w', encoding='utf-8') as f:
        f.writelines('\t'.join(x) + '\n' for x in lines)


def merge(a, root):
    repo = not a.objects
    cfg_path = os.path.join(root, 'tools', 'config', 'inventory-config.json')
    cfg = inventory_io.read_json(cfg_path) if os.path.isfile(cfg_path) else {}
    names = Names(root, cfg)
    rows, counts, failed = [], collections.Counter(), []
    with open(os.path.join(root, WORK, 'plan.tsv'), encoding='utf-8') as f:
        entries = [line.rstrip('\n').split('\t') for line in f]
    for path, label, sha in entries:
        d = ghidra_dir(root, path[len('root/'):] if path.startswith('root/') else path)
        if not os.path.isfile(os.path.join(d, 'sites.tsv')):
            failed.append(label)
            continue
        got, c = rows_of(d, label, sha, names)
        rows += got
        counts.update(c)
    rows.sort(key=lambda r: (r['binary'], int(r['function'], 16), int(r['site'], 16), r.get('window', ''),
                             r['address'], r.get('offset', ''), r['value']))
    meta = {'access_schema': 1, 'binaries': len(entries) - len(failed), 'failed': failed,
            'counts': dict(sorted(counts.items()))}
    text = inventory_io.jsonl_text([meta] + rows)
    out = a.out or (os.path.join(root, 'generated', 'inventory', 'access.jsonl') if repo else None)
    if out:
        with open(os.path.join(root, out), 'w', encoding='utf-8') as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    print('regaccess: %d binaries, %d failed, %d device accesses, %d to memory, %d unplaced'
          % (meta['binaries'], len(failed), counts['device'], counts['memory'], counts['unplaced']), file=sys.stderr)
    return 1 if failed else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('step', choices=('plan', 'merge'), help='re-run --regaccess runs both, with Ghidra between')
    ap.add_argument('objects', nargs='*')
    ap.add_argument('--only', action='append', default=[], metavar='GLOB', help='binary labels to walk')
    ap.add_argument('--out')
    ap.add_argument('--repo', default=os.environ.get('RETOOLS_WORKSPACE') or os.getcwd())
    a = ap.parse_args(argv)
    return (plan if a.step == 'plan' else merge)(a, os.path.abspath(a.repo))


if __name__ == '__main__':
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'defs'))
    sys.exit(main())

#!/usr/bin/env python3
"""Every device register access of a set of binaries, from Ghidra's cross-reference tables.

    retools/tools/re-run --regaccess [OBJECT...] [--only GLOB]... [--out FILE] [-- GHIDRA-EXPORT OPTIONS]

With no OBJECT, the ELF files in scope of the workspace's inventory config (needs root/) are walked and
generated/inventory/access.jsonl written, which `inventory.py status` reads. With OBJECT files (any ELF, or a flat
PROM with `-- --flat --load ADDR`, or `-- --sgi-prom MANIFEST`) the rows go to stdout or --out.

One JSON object per access, after a meta row with the counts:
    binary, sha256, function, name, site   where; function is its entry address
    access                                 r, w, rw (one instruction sequence reading, changing and writing) or
                                           packet (named by a command header stored into a buffer)
    decoder                                the config's decoder or packet rule that named a further register
    callers                                on a mapping row: the calls that pass this function a pointer into its window
    width                                  bytes
    address, physical                      as the code forms it; empty for a mapping-relative access
    how       absolute      built from constants in the function
              base+offset   a base loaded from a word of the image, plus a displacement
              indexed       a constant base plus an index that is not known: the address is the base
              loop          the first iteration's address of a loop whose offset is then forgotten
              unplaced      a window pointer under an unknown index: a window and no offset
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
Others are memory and are only counted. `unaddressed` in the meta row
counts loads and stores through any pointer whose address the walk could not tell at all, memory included; stack
accesses are not in it. It is not the inventory replay's count of window accesses at an unknown offset.
"""
import argparse
import collections
import csv
import fnmatch
import hashlib
import io
import json
import os
import re
import sys
import types
import tomllib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import inventory_io  # noqa: E402
from _rules import Rules, cond_ok, packet_header, packet_rule  # noqa: E402

UNCACHED = ((0xffffffffa0000000, 0xffffffffc0000000), (0xa0000000, 0xc0000000), (0x9000000000000000, 0x9800000000000000))
WORK = '.cache/regaccess'
SEG_RULE = {'translate': True}


def matches(globs, ids):
    """Whether a rule's `binaries` names this binary, by its label or its path, as the inventory reads it."""
    return not globs or any(fnmatch.fnmatch(x, g) for g in globs for x in ids)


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
        self.decoders = cfg.get('decoders', [])
        self.packets = cfg.get('packets', [])
        self.sizes = {w['name']: num(w['size']) for w in cfg.get('windows', []) if 'size' in w}
        self.cfg = cfg
        self.sent = [(num(a), num(b)) for a, b in cfg.get('ioctls', {}).get('ranges', [])]
        tokens = cfg.get('tokens', {})
        self.sinks = [s for s in tokens.get('sources', []) if s.get('type') == 'stores']
        self.families = tokens.get('families', [])
        self.stored = []   # the stores into windows that hold command tokens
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

    def config_window(self, address, ids, indexed=False):
        # rules scoped to the binary first: one address is the Hub on IP27 and the Bedrock on IP35
        for lo, hi, name, offset, translate, binaries, computed in sorted(self.windows, key=lambda w: w[5] is None):
            # a constant plus an unknown index is often a structure field: only rules that say otherwise take it
            if indexed and not computed:
                continue
            if not matches(binaries, ids):
                continue
            a = physical_of(address) if translate else address
            if lo <= a < hi:
                # a bare base plus an unknown index: the index may be the whole register offset
                return (None, None) if indexed and a == lo else (name, a - lo + offset)
        return None

    def unalias(self, window, offset):
        for win, lo, hi, bit in self.aliases:
            if win == window and lo <= offset < hi:
                offset &= ~bit
        return offset

    def row_key(self, window, offset):
        """A window and offset as the inventory's mmio rows name them: its aliases folded, then its block."""
        offset = self.unalias(window, offset)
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

    def decode(self, row, window, offset):
        """The row under the config's decoders: a strided port's offset is another window's register, and a
        header word stored to a port names one more."""
        for d in self.decoders:
            if d['window'] != window:
                continue
            if d['type'] == 'stride' and num(d['lo']) <= offset < num(d['hi']):
                index, part = divmod(offset - num(d['lo']), num(d['stride']))
                note = d.get('label', 'stride window') + (' +%d' % part if part else '')
                return [(dict(row, decoder=note), d['to_window'], index)]
            if d['type'] == 'port-field' and offset == num(d['offset']) and row['access'] == 'w':
                out, f = [(row, window, offset)], d['field']
                for v in row['value'].split('|'):
                    if not v.startswith('0x'):
                        continue
                    word = int(v, 16) >> 32 if row['width'] == 8 else int(v, 16) & 0xffffffff
                    if all(cond_ok(c, word) for c in d['when']):
                        out.append((dict(row, decoder=d.get('label', 'port field')), d['to_window'],
                                    (word >> f.get('shift', 0)) & num(f['mask'])))
                return out
        return [(row, window, offset)]

    def place(self, row, window, offset):
        """The row once per register it reaches, with window, offset and registers filled."""
        folded = self.unalias(window, offset)
        if window in self.sizes and not 0 <= folded < self.sizes[window]:
            return []
        if folded != offset:
            row = dict(row, alias=True)
        offset = folded
        if row['access'] in ('w', 'rw') and any(s.get('window') == window for s in self.sinks):
            self.stored.append((window, offset, row))
        out = []
        for r, win, off in self.decode(row, window, offset):
            win, off = self.row_key(win, off)
            names = set(r.get('registers', [])) | set(self.spec.get((win, off), []))
            out.append(dict(r, window=win, offset=hex(off), registers=sorted(names)))
        return out

    def classify(self, row, platform, ids=None):
        """The rows of one access; none when the address is memory, not a device."""
        if row['how'].startswith('mapping '):
            base, offset = row['how'].split()[1].rsplit('+', 1)
            row['how'] = 'mapping'
            return [] if base in self.memory else self.place(row, base, num(offset))
        if row['how'].startswith('unplaced '):
            base, row['how'] = row['how'].split()[1], 'unplaced'
            return [] if base in self.memory else [dict(row, window=base, registers=[])]    # no offset to name
        address = num(row['address'])
        indexed = row['how'] == 'indexed'
        uncached = any(lo <= address < hi for lo, hi in UNCACHED)
        hit = self.config_window(address, ids or (row['binary'],), indexed)
        device, names = self.registers(address, row['width'], platform)
        device = device and (uncached or not indexed)
        row['registers'] = names
        if hit:
            if hit[0] is None:
                return [dict(row, registers=[])]
            return self.place(row, *hit)
        # the uncached alias of memory is not a device, such as a PROM's variables
        if not device and any(lo <= physical_of(address) < hi for lo, hi, plat in self.ram if plat == platform):
            return []
        return [row] if device or uncached else []

    def token_rows(self, label, path, sha, functions, words, graphs):
        """The command tokens one binary stores, judged by the inventory's own sink rules."""
        sinks = [s for s in self.sinks if matches(s.get('binaries'), (label, path))]
        if not sinks:
            return []

        class Sink(Rules):
            def __init__(self, names):
                self.m = types.SimpleNamespace(sinks=sinks, family=lambda w: next(
                    (f for f in names.families if all(cond_ok(c, w) for c in f['when'])), None))
                self.img, self.fname, self.mode, self.recording = {'label': label}, '', 'record', True
                self.touch = set()

            def applies(self, rule, img):
                return True

        unit, stored, out = Sink(self), collections.defaultdict(list), []
        for window, offset, row in self.stored:
            stored[row['function']].append((window, offset, row))
        for function in sorted(set(stored) | set(words), key=lambda f: int(f, 16)):
            unit.tokens, unit.first_stores = {}, collections.defaultdict(list)
            for window, offset, row in sorted(stored[function], key=lambda x: int(x[2]['site'], 16)):
                unit.cur_block = int(row.get('block') or 0)
                values = constants(row['value'])
                # where only a path's first store counts, a value paths disagree on must not hide a later token
                if len(values) > 1 and any(x.get('first_store_only') and x.get('window') == window for x in sinks):
                    values = []
                for value in values:
                    unit.sink(window, offset, ('c', value), row['width'], None)
                ones, zeros = (int(x, 16) for x in (row.get('bits') or '0:0').split(':'))
                if ones:    # a word with no known one bit is data, not a command
                    unit.sink(window, offset, ('k', ones, zeros), row['width'], None)
            for s in words.get(function, []):
                for sink in (x for x in sinks if x.get('any_store')):
                    for value in constants(s['value']):
                        unit.token(value, int(s['width']), sink, None)
            if unit.first_stores:
                unit.first_stores_flush(*graphs[function])
            for (kind, register, value), e in sorted(unit.tokens.items(), key=lambda x: (x[0][0], x[0][1] or 0, x[0][2])):
                out.append({'binary': label, 'sha256': sha[:16], 'function': function,
                            'name': functions.get(function, {}).get('name', ''), 'site': function, 'access': 'token',
                            'how': kind, 'offset': '' if register is None else hex(register), 'value': hex(value),
                            'sites': e['sites'], 'decoder': ','.join(sorted(e['src'])),
                            'known_only': e['known_only'], 'address': ''})
        return out

    def packet_rows(self, cursors, label, sha, functions, ids):
        """Register rows from the command-packet headers of the walk's stored-through pointers, judged by the
        inventory's own stream rules."""
        class Stream(Rules):
            def __init__(self):
                self.img, self.sites, self.found = {'label': label}, collections.Counter(), []
                self.pk_cands, self.pk_pos, self.pk_end = [], collections.defaultdict(set), {}
                self.pk_const = collections.defaultdict(dict)

            def record(self, win, off, acc, width, ev, addr, alias, note=''):
                self.found.append((win, off, addr))

        unit, headers = Stream(), {}
        rules = [r for r in (packet_rule(r, self.cfg) for r in self.packets)
                 if matches(r['binaries'], ids)]
        for s in cursors:
            name = functions.get(s['function'], {}).get('name', '')
            key, width = (s['function'], s['address']), int(s['width'])
            pos, end, disp = (((int(x) & 0xffffffff) ^ 0x80000000) - 0x80000000 for x in s['how'].split())
            if width in (4, 8):
                unit.pk_pos[key].update(range(pos, pos + width, 4))
            unit.pk_end[key] = max(unit.pk_end.get(key, end), end)
            if width != 4 or not s['value'].startswith('0x') or '|' in s['value']:
                continue
            word = int(s['value'], 16) & 0xffffffff
            unit.pk_const[key][pos] = word
            for rule in rules:
                if rule['functions'] and not any(re.fullmatch(f, name) for f in rule['functions']) or \
                        any(re.fullmatch(f, name) for f in rule['exclude']) or \
                        rule['max_disp'] is not None and abs(disp) > rule['max_disp']:
                    continue
                header = packet_header(rule, word)
                if header is not None:
                    site = int(s['site'], 16)
                    headers[site] = (s['function'], name, s['site'], hex(word), rule['label'])
                    unit.pk_cands.append((rule, key, pos, header, site, word))
        unit.packets_flush()
        out = []
        for win, off, site in unit.found:
            function, name, at, word, rule_label = headers[site]
            row = {'binary': label, 'sha256': sha[:16], 'function': function, 'name': name, 'site': at,
                   'access': 'packet', 'width': 4, 'address': '', 'physical': '', 'how': 'packet',
                   'grade': 'inferred', 'value': word, 'uses': '', 'decoder': rule_label}
            out += self.place(row, win, off)
        return out


def constants(value):
    return [int(v, 16) for v in value.split('|') if v.startswith('0x')]


def platform_of(label):
    for part in label.replace('.', '/').split('/'):
        if part[:2].lower() == 'ip' and part[2:4].isdigit():
            return part[:4].lower()
    return None


def tsv(path):
    with open(path, encoding='utf-8', newline='') as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def rows_of(directory, label, sha, names, path=None, callers=None, sizes=None):
    """(device access rows, counts) of one binary's xref tables."""
    counts = collections.Counter()
    functions = {f['entry']: f for f in tsv(os.path.join(directory, 'functions.tsv'))}
    counts['unaddressed'] = sum(int(f['unplaced']) for f in functions.values())
    name_fragments(functions, sizes or {})
    out, cursors, ids = [], [], (label, path or label)
    words, graphs, names.stored = collections.defaultdict(list), {}, []
    for s in tsv(os.path.join(directory, 'sites.tsv')):
        if s['kind'] == 'word':
            words[s['function']].append(s)
            continue
        if s['kind'] == 'cfg':
            blocks, edges = s['value'].split(';')
            graphs[s['function']] = (int(blocks), [tuple(map(int, e.split('>'))) for e in edges.split(',') if e])
            continue
        if s['kind'] in ('call', 'cursor', 'pass'):
            if s['kind'] == 'cursor':
                cursors.append(s)
            continue
        if s['kind'] == 'ioctl':
            number = int(s['value'], 16)
            if s['how'] != 'sent' or any(lo <= number <= hi for lo, hi in names.sent):
                out.append({'binary': label, 'sha256': sha[:16], 'function': s['function'],
                            'name': functions.get(s['function'], {}).get('name', ''), 'site': s['site'],
                            'access': 'ioctl', 'how': s['how'], 'value': s['value'], 'address': ''})
                counts['ioctl sites'] += 1
            continue
        row = {'binary': label, 'sha256': sha[:16], 'function': s['function'],
               'name': functions.get(s['function'], {}).get('name', ''), 'site': s['site'],
               'access': {'load': 'r', 'store': 'w', 'rmw': 'rw'}[s['kind']], 'width': int(s['width']),
               'address': s['address'], 'physical': s['physical'], 'how': s['how'], 'grade': s['grade'],
               'value': s['value'], 'uses': s['uses']}
        if callers and row['how'].startswith('mapping '):
            passed = callers.get((label, row['name'], row['how'].split()[1].rsplit('+', 1)[0]))
            if passed:
                row['callers'] = sorted(passed)
        row.update((k, s[k]) for k in ('bits', 'block') if s.get(k))
        found = names.classify(row, platform_of(label), ids)
        out += found
        counts['device' if found else 'memory'] += 1
        if found:
            counts['how ' + found[0]['how']] += 1
    tokens = names.token_rows(label, ids[1], sha, functions, words, graphs)
    out += tokens
    counts['token rows'] += len(tokens)
    for row in out:
        row.pop('block', None)
        row.pop('bits', None)
    if cursors:
        found = names.packet_rows(cursors, label, sha, functions, ids)
        out += found
        counts['packet registers'] += len(found)
    return out, counts


def ghidra_dir(root, path):
    return os.path.join(root, WORK, 'xref', path)


def heap_option(size):
    # Ghidra's default 2G heap runs out on the largest objects, such as a 12 MB OpenGL driver
    return ' --heap 14G' if size > 8 << 20 else ''


def plan(a, root):
    """Write the list of files to walk: path inside the workspace, label, sha256, Ghidra switches."""
    import inventory as inv
    entries = []
    if a.objects:
        for p in a.objects:
            p = os.path.relpath(os.path.abspath(p), root)
            entries.append((p, p, None))
    else:
        cfg = json.load(open(os.path.join(root, 'tools', 'config', 'inventory-config.json'), encoding='utf-8'))
        for img in inv.scope(cfg):
            fw = img.get('fw')
            if img['group'].get('scan') is False or (not fw['arch'].startswith('mips') if fw else
                                                     img['data'][:4] != b'\x7fELF'):
                continue
            if a.only and not any(fnmatch.fnmatch(img['label'], g) for g in a.only):
                continue
            path = os.path.relpath(os.path.join(root, 'root', img['path']), root)
            if img['member']:
                path = os.path.join(WORK, 'members', hashlib.sha256(img['data']).hexdigest()[:16], img['member'])
                os.makedirs(os.path.dirname(os.path.join(root, path)), exist_ok=True)
                with open(os.path.join(root, path), 'wb') as f:
                    f.write(img['data'])
            entries.append((path, img['label'], img))
    os.makedirs(os.path.join(root, WORK), exist_ok=True)
    rules = walk_rules(root)
    with open(os.path.join(root, WORK, 'plan.tsv'), 'w', encoding='utf-8') as f:
        for path, label, img in entries:
            with open(os.path.join(root, path), 'rb') as obj:
                data = obj.read()
            sha, options = hashlib.sha256(data).hexdigest(), walk_options(rules, path)
            fw = img and img.get('fw')
            sizes = {}
            if fw:
                options = ('%s --flat --load %#x' % (options, fw['load'])).strip()
                extra = [('function', '-', str(x)) for x in sorted(inv.firmware_entries(fw['arch'], data, fw['load']))]
            elif data[:4] == b'\x7fELF':
                extra = elf_seeds(data, img, os.path.join(root, path), sizes)
                options = (options + heap_option(len(data))).strip()
            else:
                extra = []
            f.write('%s\t%s\t%s\t%s\n' % (path, label, sha, options))
            write_seeds(root, label, path[len('root/'):] if path.startswith('root/') else path, sha,
                        None if fw else linked_gp(data), extra)
            write_sizes(root, sha, sizes)
    return 0


def write_sizes(root, sha, sizes):
    """One binary's function sizes by name, which the merge needs to name what Ghidra splits off."""
    os.makedirs(os.path.join(root, WORK, 'sizes'), exist_ok=True)
    with open(os.path.join(root, WORK, 'sizes', sha + '.tsv'), 'w', encoding='utf-8') as f:
        f.writelines('%s\t%d\n' % x for x in sorted(sizes.items()) if x[1])


def read_sizes(root, sha):
    path = os.path.join(root, WORK, 'sizes', sha + '.tsv')
    if not os.path.isfile(path):
        return {}
    with open(path, encoding='utf-8') as f:
        return {name: int(size) for name, size in (line.rstrip('\n').split('\t') for line in f)}


def name_fragments(functions, sizes):
    """Name each unnamed function inside the size of the named one before it: Ghidra ends a function at a jr
    it cannot follow and makes the switch cases functions of their own."""
    owner, end = '', 0
    for entry, f in sorted(functions.items(), key=lambda x: int(x[0], 16)):
        at = int(entry, 16)
        if f['name']:
            owner, end = f['name'], at + sizes.get(f['name'], 0)
        elif at < end:
            f['name'] = owner


def elf_seeds(data, img, path, sizes=None):
    """Seed lines that make Ghidra see an ELF as the inventory does: its functions, the rest of its code,
    and the address halves it leaves unrelocated."""
    from elftools.elf.elffile import ELFFile
    import inventory as inv
    elf = ELFFile(io.BytesIO(data))
    out = []
    if elf['e_machine'] != 'EM_MIPS':
        return out
    relocatable = elf['e_type'] == 'ET_REL'
    for sec in elf.iter_sections():
        if not relocatable or sec['sh_type'] != 'SHT_RELA' or not sec.name.startswith('.rela.text'):
            continue
        symbols = elf.get_section(sec['sh_link'])
        for r in sec.iter_relocations():
            if r['r_info_type'] != 5:      # R_MIPS_HI16
                continue
            sym = symbols.get_symbol(r['r_info_sym'])
            name = sym.name or (elf.get_section(sym['st_shndx']).name if isinstance(sym['st_shndx'], int) else '')
            if name:
                out.append(('hi16', sec.name[len('.rela'):], str(r['r_offset']), name, str(r['r_addend'])))
    functions, _ = inv.functions_of(img or {'group': {}, 'data': data}, inv.elf_of(data), path)
    for name, (section, address, size, *_) in sorted(functions.items(), key=lambda kv: (kv[1][0], kv[1][1] or 0, kv[0])):
        sec = elf.get_section_by_name(section) if section else None
        if address is None or sec is None or not sec['sh_flags'] & 4:
            continue
        if sizes is not None:
            sizes[name] = size
        out.append(('function', section, str(address - sec['sh_addr']), name) if relocatable else
                   ('function', '-', str(address), name))
    # a group may name functions without addresses; the symbol tables still give their extents
    for sec in elf.iter_sections():
        if sizes is None or sec['sh_type'] not in ('SHT_SYMTAB', 'SHT_DYNSYM'):
            continue
        for s in sec.iter_symbols():
            if s['st_info']['type'] == 'STT_FUNC' and s['st_size'] and not sizes.get(s.name):
                sizes[s.name] = s['st_size']
    # a linked kernel's one RWE segment makes Ghidra take its data for code, so name the code sections
    out.append(('fill',) + tuple(sec.name for sec in elf.iter_sections() if sec['sh_flags'] & 4))
    return out


def walk_rules(root):
    """Per-binary Ghidra switches: the workspace's inventory config `walk`, or regaccess-walk.json here."""
    path = os.path.join(root, 'tools', 'config', 'inventory-config.json')
    cfg = inventory_io.read_json(path) if os.path.isfile(path) else {}
    if 'walk' in cfg:
        return cfg['walk']
    return inventory_io.read_json(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'regaccess-walk.json'))


def walk_options(rules, path):
    out = []
    for r in rules:
        if any(fnmatch.fnmatch(os.path.basename(path), g) for g in r['binaries']):
            if r.get('returning'):
                out += ['--returning', ','.join(r['returning'])]
            for script in r.get('pre_scripts', []):
                out += ['--pre-script', '/opt/retools/ghidra/scripts/' + script]
    return ' '.join(out)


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


def write_seeds(root, label, path, sha, gp=None, extra=()):
    """The config's base and literal-pool rules for one binary, in the form ReXrefExport reads."""
    cfg = {}
    path = os.path.join(root, 'tools', 'config', 'inventory-config.json')
    if os.path.isfile(path):
        cfg = inventory_io.read_json(path)
    lines = []
    def applies(rule):
        return matches(rule.get('binaries'), (label, path))

    def names_of(rule):
        return '|'.join('(?:%s)' % f for f in rule.get('functions') or ['.*'])

    if gp is not None:
        lines.append(('gp', str(gp)))
    for r in filter(applies, cfg.get('gp_literals', [])):
        lines.extend(('literal', s) for s in r['sections'])
    for i, b in enumerate(filter(applies, cfg.get('bases', []))):
        kind, offset = b['type'], b.get('offset', 0)
        sizes = '|'.join(sorted({'8' if load == 'ld' else '4' for load in b.get('loads', [])}))
        if kind == 'argument' and 4 <= int(b['reg']) <= 7:
            lines.append(('argument', b['function'], 'a%d' % (int(b['reg']) - 4), b['window'], str(num(offset))))
        elif kind == 'return' and offset is not None:
            lines.append(('return', b['function'], b['window'], str(num(offset))))
        elif kind == 'field':
            for size in (sizes or '4|8').split('|'):   # no `loads`: the replay takes either
                lines.append(('field', names_of(b), str(num(b['disp'])), size, b['window'], str(num(offset))))
        elif kind == 'global':
            lines.append(('global', b['symbol'], str(num(b.get('disp', 0))), sizes, b['window'], str(num(offset))))
        elif kind == 'chain':
            fields = ','.join('%d:%s:%d' % (num(f['disp']), f['window'], num(f.get('offset', 0))) for f in b['fields'])
            lines.append(('chain', str(i), sizes or '4', str(num(b['index_disp'])), str(num(b['array_disp'])), fields))
    for a in filter(applies, cfg.get('accessors', [])):
        lines.append(('accessor', a['function'], str(int(a['address_reg']) - 4),
                      str(int(a['value_reg']) - 4) if 'value_reg' in a else '-', a['access'], str(a.get('width', 4))))
    ioctls = cfg.get('ioctls', {})
    lines.extend(('sender', f) for f in ioctls.get('send_functions', []))
    number = ioctls.get('constants')
    if number and applies(number):
        lines.append(('number', str(num(number['mask'])), str(num(number['value']))))
    for d in ioctls.get('dispatchers', []):
        if d['type'] == 'compare' and applies(d):
            lines.append(('dispatcher', d['functions'], str(num(d['range'][0])), str(num(d['range'][1]))))
    stores = [s for s in cfg.get('tokens', {}).get('sources', []) if s.get('type') == 'stores' and applies(s)]
    if any(s.get('any_store') for s in stores):
        lines.append(('words',))
    if any(s.get('first_store_only') for s in stores):
        lines.append(('blocks',))
    if any(map(applies, cfg.get('packets', []))):
        lines.append(('streams',))
    lines.append(('passes',))
    lines.extend(extra)
    os.makedirs(os.path.join(root, WORK, 'seeds'), exist_ok=True)
    with open(os.path.join(root, WORK, 'seeds', sha + '.tsv'), 'w', encoding='utf-8') as f:
        f.writelines('\t'.join(x) + '\n' for x in lines)


def unit_of(label):
    """The file a label's image came from: an archive's members are one unit, as in the inventory's replay."""
    return label.split('(')[0]


def passes_of(root, entries):
    """(definitions, passes) from the walk's tables: per unit, function name to the plan entries defining it, and
    (callee, argument) to the (window, offset, caller label, caller name) of every call that passes a pointer."""
    defined = collections.defaultdict(list)
    passes = collections.defaultdict(list)
    for entry in entries:
        path, label = entry[:2]
        d = ghidra_dir(root, path[len('root/'):] if path.startswith('root/') else path)
        if not os.path.isfile(os.path.join(d, 'sites.tsv')):
            continue
        names = {f['entry']: f['name'] for f in tsv(os.path.join(d, 'functions.tsv'))}
        for name in filter(None, names.values()):
            defined[unit_of(label), name].append(entry)
        for s in tsv(os.path.join(d, 'sites.tsv')):
            if s['kind'] == 'pass':
                callee, window, offset = s['how'].split()
                passes[unit_of(label), callee, int(s['address'], 16)].append(
                    (window, offset, label, names.get(s['function']) or s['function']))
    return defined, passes


def plan_entries(root):
    with open(os.path.join(root, WORK, 'plan.tsv'), encoding='utf-8') as f:
        return [line.rstrip('\n').split('\t') for line in f]


def link(a, root):
    """Seed the arguments that only callers in other objects of a unit fill, and list the objects to walk again."""
    entries = plan_entries(root)
    defined, passes = passes_of(root, entries)
    again = {}
    for (unit, callee, reg), calls in sorted(passes.items()):
        if len({c[0] for c in calls}) != 1 or len({c[1] for c in calls}) != 1:
            continue
        for entry in defined.get((unit, callee), []):
            if all(c[2] == entry[1] for c in calls):
                continue        # the walk of that object already saw them
            line = 'argument\t\\Q%s\\E\ta%d\t%s\t%s\n' % (callee, reg, calls[0][0], calls[0][1])
            path = os.path.join(root, WORK, 'seeds', entry[2] + '.tsv')
            with open(path, encoding='utf-8') as f:
                seeds = f.read()
            if line not in seeds:
                with open(path, 'a', encoding='utf-8') as f:
                    f.write(line)
                again[entry[1]] = entry
    with open(os.path.join(root, WORK, 'rewalk.tsv'), 'w', encoding='utf-8') as f:
        f.writelines('\t'.join(again[k]) + '\n' for k in sorted(again))
    return 0


def merge(a, root):
    repo = not a.objects
    cfg_path = os.path.join(root, 'tools', 'config', 'inventory-config.json')
    cfg = inventory_io.read_json(cfg_path) if os.path.isfile(cfg_path) else {}
    names = Names(root, cfg)
    rows, counts, failed = [], collections.Counter(), []
    entries = plan_entries(root)
    defined, passes = passes_of(root, entries)
    callers = collections.defaultdict(set)
    for (unit, callee, _), calls in passes.items():
        for entry in defined.get((unit, callee), []):
            for window, _, label, name in calls:
                callers[entry[1], callee, window].add('%s:%s' % (label, name))
    for path, label, sha, *_ in entries:
        d = ghidra_dir(root, path[len('root/'):] if path.startswith('root/') else path)
        if not os.path.isfile(os.path.join(d, 'sites.tsv')):
            failed.append(label)
            continue
        got, c = rows_of(d, label, sha, names, path[len('root/'):] if path.startswith('root/') else path, callers,
                         read_sizes(root, sha))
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
    print('regaccess: %d binaries, %d failed, %d device accesses, %d to memory, %d unaddressed'
          % (meta['binaries'], len(failed), counts['device'], counts['memory'], counts['unaddressed']), file=sys.stderr)
    return 1 if failed else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('step', choices=('plan', 'link', 'merge'), help='re-run --regaccess runs them, with Ghidra between')
    ap.add_argument('objects', nargs='*')
    ap.add_argument('--only', action='append', default=[], metavar='GLOB', help='binary labels to walk')
    ap.add_argument('--out')
    ap.add_argument('--repo', default=os.environ.get('RETOOLS_WORKSPACE') or os.getcwd())
    a = ap.parse_args(argv)
    return {'plan': plan, 'link': link, 'merge': merge}[a.step](a, os.path.abspath(a.repo))


if __name__ == '__main__':
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'defs'))
    sys.exit(main())

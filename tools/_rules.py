"""The command-token and command-packet rules of the inventory config, shared by the register-access walk
(regaccess.py) and reach.py's dataflow."""
from inventory_common import num

SPEC_COLUMNS = ['table', 'page', 'window', 'offset', 'name', 'count', 'stride', 'width', 'rw']

def packet_rule(r, cfg):
    """A `packets` entry of the config with its numbers parsed, and the registers it may credit.

    A packet header is one 32-bit word the driver stores into a command buffer; the hardware's command
    processor reads it and writes the data words that follow into registers. The entry gives the header's
    fields, each {shift, mask}: `type` (with `eq`, the value that marks this header form), `count` (the data
    words, `bias` more than the field holds), `index` (the first register, `scale` bytes per index, plus
    `base`) and optionally `same_register` (a flag mask: every data word goes to the one register) and
    `reserved` (bits that must be clear). `max_words` caps the data words. `functions` and
    `exclude_functions` (name patterns) limit the routines whose stores count, and `min_chain` (default 1)
    asks for that many packets in a row, each beginning where the last ended. `max_displacement` caps the
    header store's displacement from its pointer: a cursor that is stepped as it goes is addressed near
    itself, while a field far into a large record is not a stream. `registers: "spec"` limits credit to
    registers the config's spec_registers `rows` sources list for the window."""
    def field(f):
        return {'shift': int(f.get('shift', 0)), 'mask': num(f['mask'])}
    out = {'label': r.get('label', 'packet header'), 'window': r['window'], 'binaries': r.get('binaries'),
           'functions': r.get('functions'), 'exclude': r.get('exclude_functions', []),
           'min_chain': int(r.get('min_chain', 1)),
           'max_disp': num(r['max_displacement']) if 'max_displacement' in r else None,
           'type': dict(field(r['type']), eq=num(r['type']['eq'])),
           'count': dict(field(r['count']), bias=int(r['count'].get('bias', 1))),
           'index': dict(field(r['index']), scale=int(r['index'].get('scale', 4)),
                         base=num(r['index'].get('base', 0))),
           'same': num(r['same_register']['mask']) if r.get('same_register') else 0,
           'reserved': num(r.get('reserved', 0)), 'max_words': int(r.get('max_words', 64)), 'known': None}
    if r.get('registers') == 'spec':
        out['known'] = []
        for src in cfg.get('spec_registers', []):
            if src.get('type') != 'rows':
                continue
            for row in src['rows']:
                d = dict(zip(src.get('columns', SPEC_COLUMNS), row))
                if d['window'] == r['window']:
                    out['known'].append((num(d['offset']), max(1, int(d.get('count') or 1)) *
                                         (int(d.get('stride') or 0) or 4)))
    return out

def packet_header(rule, v):
    """(first register offset, data words, same-register flag) of the header word v under a packet rule, or
    None when v does not fit the form."""
    v &= 0xffffffff
    t, c, i = rule['type'], rule['count'], rule['index']
    if (v >> t['shift']) & t['mask'] != t['eq'] or v & rule['reserved']:
        return None
    words = ((v >> c['shift']) & c['mask']) + c['bias']
    if not 1 <= words <= rule['max_words']:
        return None
    return ((v >> i['shift']) & i['mask']) * i['scale'] + i['base'], words, bool(v & rule['same'])

def cond_ok(c, w):
    v = (w >> c.get('shift', 0)) & num(c.get('mask', '0xffffffff'))
    if 'in' in c:
        return v in [num(x) for x in c['in']]
    if 'range' in c:
        return num(c['range'][0]) <= v <= num(c['range'][1])
    return v == num(c['eq'])


class Rules:
    """What a store into a window or a stream contributes. The class using it gives `m` (sinks, family),
    `img`, `fname`, `applies`, `record` and the token and packet state."""

    def first_stores_flush(self, nblocks, edges):
        """Count each first-store candidate that no store to the same sink window can have preceded on
        some path from the function's entry: a function that sends a different token down each branch
        sends each of them first on its own path."""
        cands = self.first_stores
        if not cands:
            return
        keys = {c[0] for lst in cands.values() for c in lst}
        stored = {k: frozenset(c[0] for c in lst) for k, lst in cands.items()}
        has_pred = {b for _, b in edges}
        before = [frozenset(keys) if k in has_pred else frozenset() for k in range(nblocks)]
        before[0] = frozenset()
        changed = True
        while changed:
            changed = False
            for a, b in edges:
                new = before[b] & (before[a] | stored.get(a, frozenset()))
                if new != before[b]:
                    before[b] = new
                    changed = True
        for k, lst in cands.items():
            seen = set(before[k])
            for key, args in lst:
                if key not in seen:
                    seen.add(key)
                    self.token(*args)

    def sink(self, win, off, value, width, addr):
        for s in self.m.sinks:
            if s.get('window') != win or not self.applies(s, self.img):
                continue
            lo, hi = num(s.get('lo', 0)), num(s.get('hi', 1 << 40))
            if not (lo <= off < hi):
                continue
            if value[0] == 'c':
                v = value[1]
            else:
                # a word with variable payload bits and the token in known bits: `(x << 16) | 0x61`
                m = num(s.get('value_mask', 0xffffffff))
                if not s.get('partial_words') or width != 4 or (value[1] | value[2]) & m != m:
                    continue
                v = value[1]
            reg = off if s.get('register') else None
            if s.get('first_store_only'):
                if self.mode != 'shadow':
                    self.first_stores[self.cur_block].append(((win, lo), (v, width, s, reg)))
                continue
            self.token(v, width, s, reg)

    def token(self, v, width, s, reg):
        if not self.recording or self.mode == 'shadow':
            return
        v &= (1 << 64) - 1
        if width == 8 and s.get('split64', True) and (v >> 32) not in (0, 0xffffffff):
            words = [v >> 32, v & 0xffffffff]
        else:
            words = [v & (0xffffffff if width <= 4 or not s.get('keep64') else (1 << 64) - 1)]
        for w in words:
            if 'value_mask' in s:
                w &= num(s['value_mask'])
            if s.get('families') and self.m.family(w) is None:
                continue
            key = (s.get('kind', 'word'), reg, w)
            e = self.tokens.get(key)
            if e is None:
                e = self.tokens[key] = {'sites': 0, 'bins': set(), 'ex': None, 'src': set(), 'known_only':
                                        bool(s.get('known_only'))}
            e['sites'] += 1
            self.touch.add((self.img['label'], self.fname))
            e['bins'].add(self.img['label'])
            e['src'].add(s.get('label', 'code'))
            ex = '%s:%s' % (self.img['label'], self.fname)
            if e['ex'] is None or ex < e['ex']:
                e['ex'] = ex

    def packets_flush(self):
        """Credit the candidate headers that sit in a stream. Its data words are all stored right after it
        through the same pointer, none of them is itself a constant that reads as a header of a register the
        rule credits (two stores of one constant in a row are as likely a table fill as a packet), and the
        pointer is later stepped past the packet's end. The header's register, and for a run the registers
        after it, become sites with access `packet`."""
        ok = {}
        for rule, key, pos, (reg, words, same), addr, word in self.pk_cands:
            end = pos + 4 * (words + 1)
            if any(p not in self.pk_pos[key] for p in range(pos + 4, end, 4)):
                continue
            if self.pk_end.get(key, -1 << 30) < end:
                continue
            if any(self.packet_reads_as_header(rule, self.pk_const[key].get(p)) for p in range(pos + 4, end, 4)):
                continue
            # two arms of a branch write their headers at one position
            ok[(id(rule), key, pos, addr)] = (rule, words, end, reg, same, addr)
        chain = {k[:3]: v for k, v in ok.items()}
        for (rid, key, pos, _), (rule, words, end, reg, same, addr) in sorted(ok.items(), key=lambda kv: kv[1][5]):
            if rule['min_chain'] > 1 and self.packet_chain(chain, rid, key, pos) < rule['min_chain']:
                continue
            offs = [reg] if same else [reg + i * rule['index']['scale'] for i in range(words)]
            if rule['known'] is not None:
                offs = [o for o in offs if self.packet_known(rule, o)]
            if not offs:
                continue
            self.sites[self.img['label']] += 1
            for o in offs:
                self.record(rule['window'], o, 'packet', 0, rule['label'], addr, False)

    @staticmethod
    def packet_known(rule, off):
        return rule['known'] is None or any(lo <= off < lo + sp for lo, sp in rule['known'])

    def packet_reads_as_header(self, rule, v):
        h = packet_header(rule, v) if v is not None else None
        return h is not None and any(self.packet_known(rule, h[0] + i * rule['index']['scale']) for i in range(1 if h[2] else h[1]))

    @staticmethod
    def packet_chain(ok, rid, key, pos):
        """How many packets run back to back through this one, each ending where the next begins."""
        n = 1
        nxt = ok[(rid, key, pos)][2]
        while (rid, key, nxt) in ok:
            n += 1
            nxt = ok[(rid, key, nxt)][2]
        ends = {v[2]: k[2] for k, v in ok.items() if k[0] == rid and k[1] == key}
        while pos in ends:
            n += 1
            pos = ends[pos]
        return n

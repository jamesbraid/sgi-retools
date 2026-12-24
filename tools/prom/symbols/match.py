"""Name binary functions and tables from a source index. Every name carries the method that gave it and a
confidence between 0 and 1; none is a claim that the source built these bytes."""
from collections import Counter, defaultdict, namedtuple

Name = namedtuple('Name', 'name aliases method confidence rid members')
Datum = namedtuple('Datum', 'name offset size method confidence')

MAX_DF = 150            # a string shared by more routine names than this anchors nothing
STRONG = 0.85       # string confidence from which a caller joining a routine cannot take its name; weak matches are a few common strings
SIZE_RATIO = (0.1, 80)  # source tokens per binary word, wide because #if branches and macros skew it


class Matcher:
    def __init__(self, idx, img, funcs):
        self.idx, self.img, self.funcs = idx, img, funcs
        self.by_start = {f.start: f for f in funcs}
        self.rs = idx.routines
        self.names = {}                       # function start -> Name
        self.data = {}                        # byte offset -> Datum
        self.byname = defaultdict(set)        # source name -> function starts it was given to
        self.rids_by_name = defaultdict(list)
        self.ambiguous = {}
        self.owner = {}                       # routine id -> function start that holds it
        for i, r in enumerate(self.rs):
            self.rids_by_name[r.name].append(i)
        self._prepare()

    # ---- source side ---------------------------------------------------------------------------------------
    def _prepare(self):
        idx = self.idx
        self.sset = []
        for r in self.rs:
            s = set(r.strings)
            for ident in r.idents:
                for vals in idx.str_macros.get(ident, ())[:1]:
                    s.update(vals)
            self.sset.append(frozenset(t for t in s if t))
        owners = defaultdict(set)                 # text -> distinct routine names using it
        for i, s in enumerate(self.sset):
            for t in s:
                owners[t].add(self.rs[i].name)
        self.df = Counter({t: len(o) for t, o in owners.items()})
        self.inv = defaultdict(list)
        for i, s in enumerate(self.sset):
            for t in s:
                if self.df[t] <= MAX_DF:
                    self.inv[t].append(i)
        self.cset = [frozenset(c & 0xffffffff for c in r.consts if abs(c) >= 0x100) for r in self.rs]
        cown = defaultdict(set)
        for i, s in enumerate(self.cset):
            for c in s:
                cown[c].add(self.rs[i].name)
        self.cdf = Counter({c: len(o) for c, o in cown.items()})
        self.cinv = defaultdict(list)
        for i, s in enumerate(self.cset):
            for c in s:
                if self.cdf[c] <= 12:
                    self.cinv[c].append(i)
        self.callers = defaultdict(set)           # callee name -> routine ids that call it
        for i, r in enumerate(self.rs):
            for c in set(r.calls):
                if c in idx.names and c != r.name:
                    self.callers[c].add(i)

    @staticmethod
    def _w(text, df):
        return (0.25 + 0.75 * min(1.0, len(text.strip()) / 12.0)) / df

    # ---- bookkeeping ---------------------------------------------------------------------------------------
    def assign(self, start, rid, method, conf, members=(), force=False):
        """Give a function a routine's name unless something at least as sure already holds it. members, when
        given, are all the routines the function stands for, the first being the name."""
        r = self.rs[rid]
        old = self.names.get(start)
        if old and old.confidence >= conf and not force:
            return False
        held = self.owner.get(rid)
        if held not in self.names:
            held = None
        if held is not None and held != start:
            if self.names[held].confidence >= conf:
                return False                    # one routine is one function: the stronger claim keeps it
            gone = self.names.pop(held)
            self.byname[gone.name].discard(held)
            for x in gone.members:
                if self.owner.get(x) == held:
                    del self.owner[x]
        if old:
            self.byname[old.name].discard(start)
            for x in old.members:
                self.owner.pop(x, None)
        members = tuple(members) if members else (rid,)
        aliases = tuple(dict.fromkeys(self.rs[x].name for x in members[1:] if self.rs[x].name != r.name))
        self.names[start] = Name(r.name, aliases, method, round(conf, 2), rid, members)
        self.byname[r.name].add(start)
        for x in members:
            self.owner.setdefault(x, start)
        self.owner[rid] = start
        return True

    def position(self, f, rid):
        """Where in the function the evidence for a routine first shows."""
        ev = [f.pos[('s', t)] for t in self.sset[rid] if ('s', t) in f.pos]
        ev += [f.pos[('c', t)] for t in f.calls if t in self.names and self.names[t].name in self.rs[rid].calls
               and ('c', t) in f.pos]
        return min(ev, default=1 << 30)

    def assign_group(self, f, rids, method, conf, force=False):
        order = sorted(dict.fromkeys(rids), key=lambda r: self.position(f, r))
        return self.assign(f.start, order[0], method, conf, order, force)

    def sane(self, start, rid):
        """A cheap check that a pair does not contradict itself: strings overlap and the sizes are comparable."""
        f, r = self.by_start[start], self.rs[rid]
        b = {t for _, t in f.strings}
        s = self.sset[rid]
        if b and s and not b & s and r.kind == 'c':
            return False
        if r.kind == 'c' and f.size:
            ratio = r.size / (f.size / 4)
            if not SIZE_RATIO[0] <= ratio <= SIZE_RATIO[1]:
                return False
        rc = len({c for c in r.calls if c in self.rids_by_name and c != r.name})
        fc = len({c for c in f.calls if c != f.start})
        return not (rc >= 2 and fc == 0 or fc >= 3 and rc == 0 and r.size > 20)

    def _fit(self, start, rid):
        f = self.by_start[start]
        b = {t for _, t in f.strings}
        s = self.sset[rid]
        c = {x for x in f.consts}
        return len(b & s) + 0.5 * len(c & self.cset[rid]) - 0.001 * abs(len(s) - len(b))

    def _pick(self, name, start):
        return max(self.rids_by_name[name], key=lambda c: self._fit(start, c))

    # ---- strings -------------------------------------------------------------------------------------------
    def candidates(self, f):
        """[(name, best rid, adjusted score, cover, precision)] by string evidence, best first, one per name.
        The score is discounted when most of the routine's own strings are missing from the function."""
        b = {t for _, t in f.strings}
        score = Counter()
        for t in sorted(b):
            df = self.df.get(t, 0)
            if 0 < df <= MAX_DF:
                w = self._w(t, df)
                for rid in self.inv[t]:
                    score[rid] += w
        best = {}
        for rid, sc in score.items():
            inter = b & self.sset[rid]
            prec = len(inter) / max(len(self.sset[rid]), 1)
            adj = sc * (0.4 + 0.6 * prec)
            key = self.rs[rid].name
            fit = (adj, len(inter) / len(b), len(f.consts & self.cset[rid]))
            if key not in best or fit > best[key][0]:
                best[key] = (fit, rid, prec)
        out = [(k, rid, fit[0], fit[1], prec) for k, (fit, rid, prec) in best.items()]
        out.sort(key=lambda x: (-x[2], -x[3]))
        return out[:8]

    def by_strings(self):
        for f in self.funcs:
            b = {t for _, t in f.strings}
            if not b:
                continue
            ranked = self.candidates(f)
            if not ranked:
                continue
            name, rid, sc, cover, prec = ranked[0]
            if cover < 0.5 or sc < 0.1 or (len(b) == 1 and sc < 0.25) or not self.sane(f.start, rid):
                continue
            rivals = [x for x in ranked[1:] if x[2] >= 0.85 * sc and x[3] >= 0.5 and x[1] not in self._members(b, ranked)]
            if rivals:
                self.ambiguous[f.start] = [x[1] for x in [ranked[0]] + rivals]
                continue
            members = [rid] + [x for x in self._members(b, ranked) if x != rid]
            conf = 0.45 + 0.35 * cover + 0.15 * min(1.0, sc * 2) + 0.05 * prec
            if len(b) == 1:
                conf -= 0.1
            self.assign_group(f, members, 'string-anchor', min(conf, 0.97))

    def _members(self, b, ranked):
        """Routines whose strings all sit in this function and between them split its strings: one binary
        function standing for several source routines (shared tails, inlined wrappers)."""
        out, left = [], set(b)
        for name, rid, sc, cover, prec in ranked:
            s = self.sset[rid]
            if s and s <= b and s & left and prec >= 0.99:
                out.append(rid)
                left -= s
        return out if len(out) > 1 else []

    def resolve_ambiguous(self):
        """Choose among equal string matches by the callees already named."""
        for start, rids in list(self.ambiguous.items()):
            f = self.by_start[start]
            called = {self.names[t].name for t in f.calls if t in self.names}
            scored = sorted(((len(called & set(self.rs[r].calls)) - 0.25 * len(called - set(self.rs[r].calls)), r)
                             for r in rids), reverse=True)
            if scored[0][0] >= 1 and (len(scored) == 1 or scored[0][0] > scored[1][0] + 0.5) and self.sane(start, scored[0][1]):
                if self.assign(start, scored[0][1], 'string-anchor', 0.6):
                    del self.ambiguous[start]

    # ---- tables --------------------------------------------------------------------------------------------
    def _pointers(self):
        """text -> byte offsets of words pointing at it, and function start -> byte offsets of words pointing at
        it, for 4-byte and 8-byte pointers (the low half of an 8-byte one is the word at +4)."""
        if hasattr(self, '_sw'):
            return self._sw, self._fw
        sw, fw = defaultdict(list), defaultdict(list)
        img = self.img
        for i, w in enumerate(img.words):
            if w > 0x10000:
                off = img.offset(w)
                if off is None:
                    continue
                for stride in (4, 8):
                    pos = i * 4 - (stride - 4)
                    if pos < 0 or pos % stride:
                        continue
                    if off in self.by_start:
                        fw[stride, off].append(pos)
                    t = img.string_at(off)
                    if t:
                        sw[stride, t].append(pos)
        self._sw, self._fw = sw, fw
        return sw, fw

    def _verify(self, items, p0, stride):
        """Words of the image at p0 against a table's flattened items. Returns (points, [(item, start)]) or None."""
        img = self.img
        n = len(items)
        last = (p0 + (n - 1) * stride + stride - 4) // 4
        if p0 < 0 or last >= len(img.words):
            return None
        pts, funcs = 0, []
        for k, (kind, v) in enumerate(items):
            w = img.words[(p0 + k * stride + stride - 4) // 4]
            if kind == 'str':
                off = img.offset(w)
                if off is None or img.string_at(off) != v:
                    return None
                pts += 1
            elif kind == 'id' and v in self.rids_by_name:
                off = img.offset(w) if w & 3 == 0 else None
                if off not in self.by_start:
                    return None
                have = self.names.get(off)
                if have and have.name != v and have.confidence >= 0.6:
                    return None
                funcs.append((v, off))
                pts += 1
            elif kind == 'num':
                if (v or 0) == 0 and w != 0:
                    return None
            elif kind == 'id' and v == 'NULL':
                if w != 0:
                    return None
        return pts, funcs

    def _items(self, t):
        """Table items with a cast-like macro dropped when a routine name follows it, other names kept as wildcards."""
        out = []
        for i, (k, v) in enumerate(t.items):
            if k == 'id' and v not in self.rids_by_name and v != 'NULL':
                nxt = t.items[i + 1] if i + 1 < len(t.items) else None
                if nxt and nxt[0] == 'id' and nxt[1] in self.rids_by_name:
                    continue
                k = 'any'
            out.append((k, v))
        return out

    def by_tables(self):
        sw, fw = self._pointers()
        for t in self.idx.tables:
            if t.chararray:
                self._char_array(t)
                continue
            items = self._items(t)
            if len(items) < 3 or not any(k in ('str', 'id') for k, _ in items):
                continue
            good = []
            for stride in (4, 8):
                anchors = set()
                for i, (k, v) in enumerate(items):
                    if k == 'str' and len(sw.get((stride, v), ())) <= 8:
                        anchors.update(p - stride * i for p in sw.get((stride, v), ()))
                    elif k == 'id' and len(self.byname.get(v, ())) == 1:
                        anchors.update(p - stride * i for p in fw.get((stride, next(iter(self.byname[v]))), ()))
                    if len(anchors) > 64:
                        break
                for p in sorted(anchors):
                    r = self._verify(items, p, stride)
                    if r and r[0] >= 3:
                        good.append((p, stride, r))
            if len(good) != 1:
                continue
            p, stride, (pts, funcs) = good[0]
            conf = min(0.55 + 0.04 * pts, 0.92)
            self.data[p] = Datum(t.name, p, stride * len(items), 'data-table', round(conf, 2))
            for ident, start in funcs:
                self.assign(start, self._pick(ident, start), 'data-table', conf - 0.05)

    def _char_array(self, t):
        text = t.items[0][1] if t.items and t.items[0][0] == 'str' else None
        if text is None or len(text) < 8 or self.df.get(text, 0) > 3:
            return
        raw = text.encode('latin-1') + b'\0'
        first = self.img.data.find(raw)
        if first < 0 or self.img.data.find(raw, first + 1) >= 0:
            return
        self.data.setdefault(first, Datum(t.name, first, len(raw), 'string-anchor', 0.7))

    # ---- call graph ----------------------------------------------------------------------------------------
    def _known(self):
        return {name: next(iter(s)) for name, s in self.byname.items() if len(s) == 1}

    def by_calls(self, rounds=8):
        for _ in range(rounds):
            changed = 0
            known = self._known()
            for start, nm in list(self.names.items()):
                r, f = self.rs[nm.rid], self.by_start[start]
                if len(nm.members) > 1:
                    continue
                S = [c for c in r.calls if c in self.rids_by_name and c != r.name]
                T = [c for c in f.calls if c in self.by_start]
                if not S or not T:
                    continue
                for sname, tstart, conf in self._align(S, T, known, nm.confidence):
                    if tstart in self.names and self.names[tstart].confidence >= conf:
                        continue
                    rid = self._pick(sname, tstart)
                    if self.sane(tstart, rid) and self.assign(tstart, rid, 'call-graph', conf):
                        changed += 1
            changed += self.by_callers()
            if not changed:
                break

    @staticmethod
    def _align(S, T, known, base_conf):
        """Pairs (source name, binary start, confidence) for callees left between known anchors."""
        n, m = len(S), len(T)
        if n * m > 250000:
            return []
        eq = lambda i, j: known.get(S[i]) == T[j]
        dp = [[0] * (m + 1) for _ in range(n + 1)]
        for i in range(n - 1, -1, -1):
            for j in range(m - 1, -1, -1):
                dp[i][j] = dp[i + 1][j + 1] + 1 if eq(i, j) else max(dp[i + 1][j], dp[i][j + 1])
        pairs, i, j = [], 0, 0
        while i < n and j < m:
            if eq(i, j) and dp[i][j] == dp[i + 1][j + 1] + 1:
                pairs.append((i, j))
                i, j = i + 1, j + 1
            elif dp[i + 1][j] >= dp[i][j + 1]:
                i += 1
            else:
                j += 1
        out = []
        marks = [(-1, -1)] + pairs + [(n, m)]
        taken = set(known.values())
        for (i0, j0), (i1, j1) in zip(marks, marks[1:]):
            sn = [x for x in dict.fromkeys(S[i0 + 1:i1]) if x not in known]
            tn = [x for x in dict.fromkeys(T[j0 + 1:j1]) if x not in taken]
            interior = i0 >= 0 and i1 < n and j0 >= 0 and j1 < m
            if len(sn) == len(tn) and 0 < len(sn) <= (3 if interior else 1):
                out += [(a, b, max(0.3, min(base_conf, 0.8) - 0.15 * len(sn))) for a, b in zip(sn, tn)]
        return out

    def by_callers(self):
        """Name a function from the named routines it calls; routines that cover the rest become aliases."""
        known = self._known()
        done = 0
        for f in self.funcs:
            cur = self.names.get(f.start)
            if cur and cur.confidence < 0.5:
                cur = None
            seq = [self.names[t].name for t in f.calls if t in self.names and self.names[t].confidence >= 0.3
                   and t != f.start]
            named = set(seq)
            if len(named) < 2:
                continue
            tally = Counter(rid for n in sorted(named) for rid in sorted(self.callers.get(n, ())))
            have = {self.rs[x].name for x in cur.members} if cur else set()
            found, left = [], set(named)
            for rid, c in tally.most_common(60):
                r = self.rs[rid]
                kn = {x for x in r.calls if x in known} - have
                if c < 2 or not kn <= named or r.name in have or r.name in {self.rs[x].name for x in found}:
                    continue
                if found and len(kn & left) < 2:
                    continue
                found.append(rid)
                left -= kn
            if not found or len({self.rs[r].name for r in found}) > 3 or (cur is None and len(named - left) < 0.6 * len(named)):
                continue
            if cur is not None:
                explained = {c for x in cur.members for c in self.rs[x].calls}
                found = [x for x in found if len({c for c in self.rs[x].calls if c in known} - have - explained) >= 2]
                if not found:
                    continue
            if cur is None:
                if not self.sane(f.start, found[0]):
                    continue
                conf = min(0.4 + 0.08 * len(named - left), 0.75)
                members = found
            else:
                conf, members = cur.confidence, list(cur.members) + found
            before = self.names.get(f.start)
            if cur and cur.method == 'string-anchor' and cur.confidence >= STRONG:      # the name stands; the rest are aliases
                ok = self.assign(f.start, cur.rid, cur.method, conf, tuple(dict.fromkeys(members)), True)
            else:
                ok = self.assign_group(f, members, cur.method if cur else 'call-graph', conf, force=cur is not None)
            if ok:
                done += 0 if before and before.members == self.names[f.start].members else 1
        return done

    # ---- constants -----------------------------------------------------------------------------------------
    def by_constants(self):
        for f in self.funcs:
            if f.start in self.names:
                continue
            score = Counter()
            for c in sorted(f.consts):
                for rid in self.cinv.get(c, ()):
                    score[rid] += 1.0 / max(self.cdf[c], 1)
            if not score:
                continue
            top = score.most_common(3)
            rid, sc = top[0]
            hit = f.consts & self.cset[rid]
            if len(hit) < 3 or (len(top) > 1 and self.rs[top[1][0]].name != self.rs[rid].name and top[1][1] > 0.7 * sc):
                continue
            if len(hit) / max(len(self.cset[rid]), 1) < 0.6 or not self.sane(f.start, rid):
                continue
            self.assign(f.start, rid, 'constant', min(0.6, 0.3 + 0.05 * len(hit)))

    def run(self):
        self.by_strings()
        self.by_tables()
        self.by_calls()
        self.resolve_ambiguous()
        self.by_tables()
        self.by_calls()
        self.by_constants()
        self.by_calls()
        return self

    # ---- how the binary departs from the source ---------------------------------------------------------------
    def departures(self, start):
        """Counts and values that differ between a named function and the source routines it stands for."""
        nm, f = self.names[start], self.by_start[start]
        bstr = {t for _, t in f.strings}
        sstr = frozenset().union(*(self.sset[x] for x in nm.members))
        scons = frozenset().union(*(self.cset[x] for x in nm.members))
        called = {self.names[t].name for t in f.calls if t in self.names}
        scalls = {c for x in nm.members for c in self.rs[x].calls if c in self.byname}
        out = {}
        for key, val in (('strings_only_in_binary', len(bstr - sstr)), ('strings_only_in_source', len(sstr - bstr)),
                         ('callees_only_in_binary', len(called - scalls)), ('callees_only_in_source', len(scalls - called))):
            if val:
                out[key] = val
        for key, vals in (('constants_only_in_binary', f.consts - scons), ('constants_only_in_source', scons - f.consts)):
            vals = sorted(v for v in vals if not self._addr_like(v))
            if vals and len(vals) <= 8:
                out[key] = ['0x%x' % v for v in vals]
        return out

    def _addr_like(self, v):
        """A value that is an address (image, RAM or device window) rather than a number the code compares."""
        return self.img.offset(v) is not None or 0x80000000 <= v < 0xc0000000 or v >> 20 == 0x1fc or v >> 24 == 0x1f

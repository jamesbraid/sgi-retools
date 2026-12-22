"""Corrections to a generated routine map, kept in a file per image so a rebuilt map keeps them.

The file is TOML: the image's sha256, then one table per correction, each with a `segment`, an `address` and a
short `why`. The kinds, applied in this order:

  [[add]]     address [, size]  code the sweep missed (only reached through pointers or from another segment) is a
                          routine; it ends where its first return does, or after size bytes
  [[merge]]   address, into   the entry at address is the second half of the entry at into, which ends where it starts
  [[trim]]    address, to     the entry's first words are not code of its own; it starts at to
  [[cut]]     address, to     the entry's last words are data; it ends at to
  [[remove]]  address         the entry is not a routine
  [[split]]   address         cut the entry that holds this address in two
  [[tail]]    address         the entry is code several routines share, not a routine of its own
  [[rename]]  address, name   the entry is called name; names() reads these, so the matcher's guess is replaced

A correction that does not fit the map it meets (no entry there, a different size) is an error, so a change in
the generator shows up as a refusal rather than a silent miss. So is one that contradicts the unit's vector table: the
table's jump targets are routines the CPU enters, and a merge, remove or trim of one, or a split at one, is refused."""
import tomllib

from . import binary, bounds

KINDS = ('add', 'merge', 'trim', 'cut', 'remove', 'split', 'tail', 'rename')
FIELDS = {'add': {'segment', 'address', 'size', 'why'}, 'merge': {'segment', 'address', 'into', 'why'}, 'trim': {'segment', 'address', 'to', 'why'}, 'cut': {'segment', 'address', 'to', 'why'},
          'remove': {'segment', 'address', 'why'}, 'split': {'segment', 'address', 'why'}, 'tail': {'segment', 'address', 'why'},
          'rename': {'segment', 'address', 'name', 'why'}}


class CorrectionError(ValueError):
    pass


def load(text, sha256=None):
    """The corrections of a file's text as [(kind, record)]. sha256, when given, must be the file's."""
    doc = tomllib.loads(text)
    if sha256 is not None and doc.get('sha256') != sha256:
        raise CorrectionError('corrections are for image %s, not %s' % (doc.get('sha256'), sha256))
    out = []
    for kind, rows in doc.items():
        if kind == 'sha256':
            continue
        if kind not in KINDS:
            raise CorrectionError('unknown correction %r' % kind)
        for r in rows:
            bad = set(r) - FIELDS[kind]
            if bad or not {'segment', 'address'} <= set(r) or kind == 'merge' and 'into' not in r or kind in ('trim', 'cut') and 'to' not in r or kind == 'rename' and 'name' not in r:
                raise CorrectionError('[[%s]] %s: fields %s' % (kind, r, 'unknown ' + ', '.join(sorted(bad)) if bad else 'missing'))
            out.append((kind, r))
    return out


def dump(sha256, found):
    """The file text for [(kind, record)], sorted so a regeneration writes the same bytes."""
    lines = ['sha256 = "%s"' % sha256]
    for kind in KINDS:
        for r in sorted((r for k, r in found if k == kind), key=lambda r: (r['segment'], int(r['address'], 16))):
            lines += ['', '[[%s]]' % kind] + ['%s = "%s"' % (f, r[f].replace('"', "'")) for f in ('segment', 'address', 'size', 'into', 'to', 'why') if f in r]
    return '\n'.join(lines) + '\n'


def records(findings, img, segment):
    """Corrections for bounds.check findings (byte offsets in img): a split also marks its new entry a tail."""
    def at(off):
        return '0x%x' % (img.base + off)
    out = []
    for f in findings:
        r = {'segment': segment, 'address': at(f.address), 'why': f.why}
        if f.kind == 'merge':
            r['into'] = at(f.into)
        elif f.kind in ('trim', 'cut'):
            r['to'] = at(f.into)
        out.append((f.kind, r))
        if f.kind == 'split':
            out.append(('tail', dict(r)))
    return out


def names(img, found, segment):
    """{offset: name} of the segment's rename corrections."""
    return {img.offset(int(r['address'], 16)): r['name'] for k, r in found if k == 'rename' and r['segment'] == segment}


def apply(img, funcs, found, segment, own=False):
    """funcs (binary.Func, sorted) with the corrections for segment applied. Names are matched afterwards, so
    they follow the corrected bounds. A correction of a file may not undo the vector table; the checker's own (own)
    may, since it reads the same table."""
    funcs = {f.start: f for f in funcs}

    def entry(r, field='address', want=True):
        off = img.offset(int(r[field], 16))
        if off is None or (off in funcs) != want:
            raise CorrectionError('%s %s: %s' % (segment, r[field], 'no entry starts there' if want else 'is not inside an entry'))
        return off

    def rescan(a, b, tail=False):
        funcs[a] = binary._scan(img, a // 4, b // 4)._replace(tail=tail)

    mine = [(k, r) for k, r in found if r['segment'] == segment]
    for kind in KINDS:
        for _, r in (x for x in mine if x[0] == kind):
            if kind == 'add':
                off = img.offset(int(r['address'], 16))
                home = max((s for s in funcs if s <= (off if off is not None else -1)), default=None)
                if off is None or off % 4 or off in funcs or home is not None and off < home + funcs[home].size:
                    raise CorrectionError('%s %s: is outside the unit, unaligned, or already inside an entry' % (segment, r['address']))
                after = min((s for s in funcs if s > off), default=img.size)
                end = off + int(r['size'], 16) if 'size' in r else 4 * binary._end_of(img, off // 4, after // 4, {s // 4 for s in funcs})
                if end > after:
                    raise CorrectionError('%s %s: runs into the entry at 0x%x' % (segment, r['address'], img.base + after))
                rescan(off, end)
                continue
            if kind == 'rename':
                entry(r)
                continue
            if kind == 'split':
                off = img.offset(int(r['address'], 16))
                if off in img.vector_starts and not own:
                    raise CorrectionError('%s %s: the vector table already makes it a routine' % (segment, r['address']))
                home = max((s for s in funcs if s <= (off if off is not None else -1)), default=None)
                if home is None or off % 4 or not home < off < home + funcs[home].size:
                    raise CorrectionError('%s %s: is not inside an entry' % (segment, r['address']))
                end = home + funcs[home].size
                rescan(home, off, funcs[home].tail)
                rescan(off, end)
                continue
            off = entry(r)
            if off in img.vector_starts and not own and kind in ('merge', 'remove', 'trim'):
                raise CorrectionError('%s %s: the CPU enters it through the vector table, so it stays a routine of its own' % (segment, r['address']))
            f = funcs[off]
            if kind == 'merge':
                into = entry(r, 'into')
                if into + funcs[into].size != off:
                    raise CorrectionError('%s %s: %s does not end where it starts (it ends at 0x%x)' % (segment, r['address'], r['into'], img.base + into + funcs[into].size))
                del funcs[off]
                rescan(into, off + f.size, funcs[into].tail)
            elif kind == 'trim':
                to = img.offset(int(r['to'], 16))
                if to is None or to % 4 or not off < to < off + f.size:
                    raise CorrectionError('%s %s: cannot start at %s' % (segment, r['address'], r['to']))
                del funcs[off]
                rescan(to, off + f.size, f.tail)
            elif kind == 'cut':
                to = img.offset(int(r['to'], 16))
                if to is None or to % 4 or not off < to < off + f.size:
                    raise CorrectionError('%s %s: cannot end at %s' % (segment, r['address'], r['to']))
                rescan(off, to, f.tail)
            elif kind == 'remove':
                del funcs[off]
            else:
                funcs[off] = f._replace(tail=True)
    return [funcs[s] for s in sorted(funcs)]


def converge(img, funcs, segment, limit=40):
    """(funcs, found) with the boundary checker's findings applied, round after round, until it has none left.
    found is every correction applied, as corrections.records makes them. Stops early, with the rest left, when a round
    repeats an earlier one or a finding does not fit the map."""
    found, seen = [], set()
    for _ in range(limit):
        recs = records(bounds.check(img, [(f.start, f.size) for f in funcs], [f.start for f in funcs if f.tail]), img, segment)
        key = frozenset((k, r['address']) for k, r in recs)
        if not recs or key in seen:
            break
        seen.add(key)
        try:
            funcs = apply(img, funcs, recs, segment, own=True)
        except CorrectionError:
            break
        found += recs
    return funcs, found

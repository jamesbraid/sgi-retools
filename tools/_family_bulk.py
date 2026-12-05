"""Bulk family blocks: one entry credits a named group of generic routines, admitted by evidence.
Format, grades and the hardware guard: docs/inventory-status-design.md ("Bulk families")."""
import fnmatch
import re

from _families import KEY_LINE, wild_glob

KEYS = ('admit', 'binaries', 'members', 'read', 'cite', 'role')
ADMIT = ('binary', 'hash')
MIN_READ = 5          # members the entry must have read before its grade is understood
MIN_ROLE_WORDS = 8
READ_ITEM = re.compile(r'^`?(\S+?)`?\s+in\s+`?(\S+?)`?\s+at\s+(0x[0-9a-fA-F]+)$')
NSD = re.compile(r'no\s+shipped\s+software\s+or\s+published\s+source', re.I)
DOC_REF = re.compile(r'\b\d{3}-\d{4}-\d{3}\b|\w+\(\d\w*\)')     # 007-0701-100, strlen(3C)


class Bulk:
    __slots__ = ('where', 'section', 'ref', 'admit', 'binaries', 'members', 'reads', 'cite', 'role', 'hedged')

    def named(self, name):
        return any(fnmatch.fnmatchcase(name, g) for g in self.members)

    def claims(self, labels):
        return any(fnmatch.fnmatchcase(lab, g) for lab in labels for g in self.binaries)

    def grade(self, names):
        """understood: unhedged role, a citation, and distinct members read (by name) for min(5, members)."""
        read = {n for n, _label, _addr in self.reads}
        return 'understood' if (self.cite and not self.hedged and len(read) >= min(MIN_READ, len(names))) else 'located'


def literal_prefix(glob):
    """True when the glob starts with at least three literal characters, two of them not underscores."""
    head = re.match(r'[^*?\[]*', glob).group(0)
    return len(head) >= 3 and len(head.strip('_')) >= 2


def literal_component(glob):
    """True when some path component of the glob has a literal run of at least four letters or digits."""
    return any(len(re.sub(r'[^A-Za-z0-9]', '', run)) >= 4 for part in glob.split('/') for run in re.split(r'[*?\[\]]', part))


def is_bulk(body):
    return any((m := KEY_LINE.match(ln.rstrip())) and m.group(1) == 'admit' and not ln[:1].isspace() for ln in body)


def parse(body, review_why=None, hedge_why=None):
    """(Bulk, []) or (None, [problem, ...]). review_why and hedge_why(role) return a reason or '': a review rule
    refuses the block, a hedge caps the grade at located."""
    problems, got, key = [], {}, None
    for ln in body:
        if not ln.strip():
            continue
        m = None if ln[:1].isspace() else KEY_LINE.match(ln.rstrip())
        if m:
            key = m.group(1)
            if key not in KEYS:
                problems.append('unknown key "%s" (a bulk block takes: %s)' % (key, ', '.join(KEYS)))
            elif key in got:
                problems.append('key "%s" is given twice' % key)
            else:
                got[key] = m.group(2).strip()
        elif key in got and ln[:1].isspace():
            got[key] = (got[key] + ' ' + ln.strip()).strip()
        else:
            problems.append('line "%s" is not "key: value" or an indented continuation' % ln.strip()[:60])
    for key in ('admit', 'members', 'role'):
        if not got.get(key):
            problems.append('no "%s" line' % key)
    if problems:
        return None, problems
    b = Bulk()
    b.admit = [x.strip() for x in got['admit'].split(',') if x.strip()]
    b.binaries = [x.strip() for x in got.get('binaries', '').split(',') if x.strip()]
    b.members = [x.strip() for x in got['members'].split(',') if x.strip()]
    b.cite, b.role = got.get('cite', ''), got['role']
    for a in b.admit:
        if a not in ADMIT:
            problems.append('admit "%s" is not one of: %s' % (a, ', '.join(ADMIT)))
    if len(set(b.admit)) != len(b.admit):
        problems.append('admit names a way twice')
    b.reads = []
    for item in [x.strip() for x in got.get('read', '').split(';') if x.strip()]:
        m = READ_ITEM.match(item)
        if not m:
            problems.append('read "%s" is not NAME in BINARY at 0xADDR' % item[:60])
        elif (m.group(1), m.group(2), int(m.group(3), 16)) in b.reads:
            problems.append('read "%s" is given twice' % item[:60])
        else:
            b.reads.append((m.group(1), m.group(2), int(m.group(3), 16)))
    if 'binary' in b.admit and not b.binaries:
        problems.append('admit names binary, so a "binaries" line must say which binaries the entry claims')
    if b.binaries and 'binary' not in b.admit:
        problems.append('"binaries" claims nothing unless admit names binary')
    if 'hash' in b.admit and not b.reads:
        problems.append('admit names hash, so a "read" line must name the routines whose code was read')
    for what, globs in (('binaries', b.binaries), ('members', b.members)):
        if wild_glob(globs):
            problems.append('"%s" has a glob of wildcards alone, which names every one: say which code the family '
                            'is' % what)
    problems += ['members "%s" needs a literal prefix of three characters, two of them not underscores' % g
                 for g in b.members if not literal_prefix(g)]
    problems += ['binaries "%s" needs a path component with four literal letters or digits' % g
                 for g in b.binaries if not literal_component(g)]
    if b.cite and len(b.cite.split()) < 2 and not DOC_REF.search(b.cite):
        problems.append('cite "%s" names no document: give a title or a document reference' % b.cite[:40])
    if len(b.role.split()) < MIN_ROLE_WORDS:
        problems.append('the role has fewer than %d words: say what the routines are and what they do' % MIN_ROLE_WORDS)
    if NSD.search(b.role):
        problems.append('a bulk entry cannot take no-software-dependency: library and kernel routines are read by '
                        'software, and the grade is for facts nothing reads')
    if review_why is not None and not problems:
        why = review_why(b.role)
        if why:
            problems.append(why)
    b.hedged = hedge_why(b.role) if hedge_why is not None else ''
    return (b, []) if not problems else (None, problems)


def hardware_refs(tables):
    """({(binary label, name)}, {name}) the hardware tables mention; cut-short lists are backed by `_touch`."""
    pairs, names = set(), set()
    for t in ('mmio', 'ioctls', 'tokens', 'ucode', 'spec-registers'):
        for r in tables.get(t, []):
            for col in ('functions', 'handler', 'senders'):
                text = re.sub(r';?\+\d+ more$', '', str(r.get(col) or ''))      # short_list's "+N more" tail
                names.update(n for n in re.split(r'[;,\s]+', text) if n)
            for n in r.get('_names') or ():
                if n:
                    names.add(n)
            lab, sep, fn = str(r.get('example') or '').partition(':')
            if sep and fn:
                pairs.add((lab, fn))
                names.add(fn)
    return pairs, names


def credit(fam, rows, copies, hw):
    """(results, problems) of one bulk entry: {'family', 'row', 'ok', 'grade', 'by', 'why'}, ok False when the
    guard refused the row. `copies` maps a label to its identical copies and `hw` is hardware_refs(tables)."""
    pairs, names = hw
    labels = lambda r: [r['binary']] + list(copies.get(r['binary'], ()))      # noqa: E731

    def guard(r):
        if r.get('_touch'):
            return 'touches a register window, a token or an ioctl'
        if any((lab, r['name']) in pairs for lab in labels(r)) or r['name'] in names:
            return 'is named in a hardware table'
        if r['rejected']:
            return 'name is ambiguous (%s)' % r['rejected']
        return ''

    cands = [r for r in rows if fam.named(r['name'])]
    problems, hashes = [], set()
    by_addr = {(lab, r['name'], int(r['address'], 16)): r for r in cands for lab in labels(r) if not r['_unknown']}
    for name, label, addr in fam.reads:
        r = by_addr.get((label, name, addr))
        if r is None:
            problems.append('%s: read %s in %s at 0x%x is not a function row whose name the members '
                            'globs match' % (fam.where, name, label, addr))
        elif 'binary' in fam.admit and not fam.claims(labels(r)):
            problems.append('%s: read %s is not in a claimed binary' % (fam.where, name))
        elif guard(r):
            problems.append('%s: read %s %s, so no family can cover it' % (fam.where, name, guard(r)))
        elif r['code_sha']:
            hashes.add(r['code_sha'])
    results = []
    for r in cands:
        claimed = 'binary' in fam.admit and fam.claims(labels(r))
        same = 'hash' in fam.admit and bool(r['code_sha']) and r['code_sha'] in hashes
        if not (claimed or same):
            continue
        why = guard(r)
        results.append({'family': fam, 'row': r, 'ok': not why, 'why': why,
                        'by': '+'.join(w for w, f in (('binary', claimed), ('hash', same)) if f)})
    ok = {x['row']['name'] for x in results if x['ok']}
    if not ok:
        problems.append('%s: no function row is admitted by its evidence and passes the hardware guard' % fam.where)
    grade = fam.grade(ok)
    for x in results:
        x['grade'] = grade
    return results, problems


def apply(results, put_status, rank):
    """Give each credited member the entry's grade unless the row has that or better; nsd rows stay."""
    for x in results:
        row = x['row']
        if x['ok'] and rank[row['status']] < rank[x['grade']] and row['status'] != 'no-software-dependency':
            put_status(row, (x['grade'], x['family'].ref, x['family'].section, 'family ' + x['family'].ref))


def rows_json(results):
    """The families.jsonl rows of bulk entries: one per admitted function row, credited or refused."""
    return [{'binary': x['row']['binary'], 'name': x['row']['name'], 'address': x['row']['address'],
             'size': x['row']['size'], 'result': 'ok' if x['ok'] else 'refused',
             'detail': 'admitted by %s as %s' % (x['by'], x['grade']) if x['ok'] else x['why'],
             'doc': x['family'].ref, 'section': x['family'].section, 'grade': x['grade'], 'by': x['by']}
            for x in results]

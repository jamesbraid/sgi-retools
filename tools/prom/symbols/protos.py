"""Prototypes for an image's routines: parse them, check them against the calling-convention evidence of abi.py,
derive one from the evidence alone, and write the code-file fields. The facts file (one TOML per image, keyed by its
sha256) holds [[routine]] and [[data]] rows settled by hand or from source, and [[type]] rows that mark which types of
the header the code file lays out, DMA ones and their host-side containers; "source" prototypes are held out when their address hashes into the held-out tenth. A [[routine]] row whose name is "" withdraws the map's name. A prototype the instructions contradict is an error and publish refuses it."""
import hashlib
import json
import re
import tomllib

from . import abi as evidence
from . import regions

BASE = {'void': 0, 'char': 1, 'short': 1, 'int': 1, 'long': 1, 'float': 1, 'double': 2, '_Bool': 1, 'undefined4': 1, 'undefined8': 2}
# A word of known width and unknown type, spelled as Ghidra does.
UNDEFINED = {'undefined4': 'unsigned int', 'undefined8': 'unsigned long long'}
QUALS = frozenset({'const', 'volatile', 'signed', 'unsigned', 'short', 'long', 'static', 'extern', 'register'}) | set(BASE)
MAX_STACK_ARGS = 6      # more stack argument slots than this is a fragment reading its parent's frame
# host: only the CPU touches it; flash: it lives in the flash part, in the part's byte order
ACCESS = ('device-read', 'device-write', 'device-read-write', 'host', 'flash')
HELD_OUT = 10           # one routine in this many, chosen by a hash of its address
_TOKEN = re.compile(r'\.\.\.|[A-Za-z_]\w*|\d+|[*(),\[\]]')
_STRIP = re.compile(r'/\*.*?\*/|//[^\n]*', re.S)


class FactsError(ValueError):
    pass


def load(text, sha256=None):
    """(routines, data) from a facts file's text; routines is {(segment, address): record}."""
    doc = tomllib.loads(text)
    if sha256 is not None and doc.get('sha256') != sha256:
        raise FactsError('facts are for image %s, not %s' % (doc.get('sha256'), sha256))
    fields = {'routine': {'segment', 'address', 'name', 'prototype', 'basis', 'confidence', 'why'},
              'data': {'segment', 'address', 'size', 'type', 'name', 'why', 'accessed'},
              'type': {'type', 'access', 'grade', 'why'}}
    routines, data = {}, []
    for kind, rows in doc.items():
        if kind == 'sha256':
            continue
        if kind not in fields:
            raise FactsError('unknown table %r' % kind)
        if kind == 'type':
            continue
        for r in rows:
            if set(r) - fields[kind] or not {'segment', 'address'} <= set(r):
                raise FactsError('[[%s]] %s: bad fields' % (kind, r))
            if kind == 'routine':
                key = (r['segment'], int(r['address'], 16))
                if key in routines:
                    raise FactsError('%s %s is listed twice' % key)
                if r.get('basis', 'binary') not in ('source', 'binary'):
                    raise FactsError('%s: basis is source or binary' % r['address'])
                routines[key] = r
            else:
                if not {'size', 'type', 'name'} <= set(r):
                    raise FactsError('[[data]] %s: size, type and name are required' % r['address'])
                data.append(r)
    return routines, data


def load_types(text):
    """The [[type]] rows of a facts file."""
    rows, seen = tomllib.loads(text).get('type', []), set()
    for r in rows:
        if set(r) != {'type', 'access', 'grade', 'why'}:
            raise FactsError('[[type]] %s: type, access, grade and why, no others' % r)
        if r['access'] not in ACCESS or r['grade'] not in ('established', 'inferred', 'unknown'):
            raise FactsError('[[type]] %s: access is one of %s; grade is established, inferred or unknown' % (r['type'], ', '.join(ACCESS)))
        if r['type'] in seen:
            raise FactsError('[[type]] %s is listed twice' % r['type'])
        seen.add(r['type'])
    return rows


def typed(rows, header):
    """The code file's "types": each marked type with its members' offsets and widths as the header lays them out."""
    out = []
    for r in rows:
        tag = (header.flat(tokens(r['type'])) or [None])[-1]
        members = header.leaves(tag)
        if not members:
            raise FactsError('[[type]] %s: the header does not lay it out in base types and pointers' % r['type'])
        fields = [{'name': n, 'offset': '0x%x' % at, 'width': w, 'count': c} for n, at, w, c in members]
        out.append(dict(r, size='0x%x' % header.size(tag), fields=fields))
    return out


def dump(sha256, routines, data=(), types=()):
    """The text of a facts file for {(segment, address): record} and a list of [[data]] records, sorted by address so a
    rewrite changes only the rows that changed."""
    def row(kind, r, fields):
        return '\n[[%s]]\n' % kind + ''.join('%s = %s\n' % (f, json.dumps(r[f]) if isinstance(r[f], (str, bool)) else r[f])
                                              for f in fields if f in r)
    text = 'sha256 = "%s"\n' % sha256
    for (seg, addr), r in sorted(routines.items()):
        text += row('routine', dict(r, segment=seg, address='0x%x' % addr), ('segment', 'address', 'name', 'prototype', 'basis', 'confidence', 'why'))
    for r in sorted(data, key=lambda r: (r['segment'], int(r['address'], 16))):
        text += row('data', r, ('segment', 'address', 'size', 'type', 'name', 'why', 'accessed'))
    for r in types:
        text += row('type', r, ('type', 'access', 'grade', 'why'))
    return text


class Header:
    """The type names a header defines: typedefs (with what simple ones stand for), struct, union and enum tags."""

    def __init__(self, text=''):
        self.typedefs, self.tags, self.bodies = {}, set(), {}
        text = _STRIP.sub(' ', text)
        for line in text.splitlines():
            if line.lstrip().startswith('#') and not re.match(r'\s*#\s*(define\s+\w+\s+\S|ifndef|define\s+\w+\s*$|endif|ifdef|if|else)', line):
                raise FactsError('the header may only #define object-like constants: %r' % line.strip())
        flat = re.sub(r'^\s*#.*$', '', text, flags=re.M)
        depth, start, parts = 0, 0, []
        for i, c in enumerate(flat):
            if c == '{':
                depth += 1
            elif c == '}':
                depth -= 1
            elif c == ';' and depth == 0:
                parts.append(flat[start:i])
                start = i + 1
        for p in parts:
            for kind, tag in re.findall(r'\b(struct|union|enum)\s+([A-Za-z_]\w*)', p):
                self.tags.add((kind, tag))
            m = re.match(r'\s*(?:typedef\s+)?struct\s+(\w+)\s*\{([^{}]*)\}', p)
            if m:
                self.bodies[m.group(1)] = m.group(2)
            if re.match(r'\s*typedef\b', p):
                head = re.sub(r'\{.*\}', '', p, flags=re.S)
                m = re.search(r'\(\s*\*\s*([A-Za-z_]\w*)\s*\)', head) or re.search(r'([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*$', head)
                if not m:
                    raise FactsError('cannot read the typedef %r' % ' '.join(p.split())[:60])
                simple = re.fullmatch(r'\s*typedef\s+([\w\s*]+?)\s*[A-Za-z_]\w*\s*', head)
                self.typedefs[m.group(1)] = re.findall(r'\w+|\*', simple.group(1)) if simple and '(' not in head else None

    def known(self, name):
        return name in self.typedefs

    def flat(self, spec):
        """The specifier tokens with simple typedefs replaced by what they stand for, or None when one hides a struct."""
        out = []
        for t in spec:
            if t in self.typedefs:
                under = self.typedefs[t]
                inner = None if under is None else self.flat(under)
                if inner is None:
                    return None
                out += inner
            else:
                out.append(t)
        return out

    def fields(self, spec):
        """[(offset, width)] of a struct's members and array elements, or None as members() does."""
        members = self.members(spec)
        return None if members is None else [(at + i * w, w) for _, at, w, c in members for i in range(c)]

    def members(self, spec):
        """[(name, offset, width, count)] of a struct's members under 32-bit natural alignment, or None when the header
        does not lay it out in base types and pointers."""
        spec = self.flat(spec)
        if not spec or spec[0] != 'struct' or spec[1] not in self.bodies:
            return None
        out, at = [], 0
        for decl in filter(str.strip, self.bodies[spec[1]].split(';')):
            m = re.fullmatch(r'\s*((?:\w+\s+)*?\w+)([\s*]+)(\w+)\s*(?:\[\s*(\d+)\s*\])?\s*', decl)
            if not m:
                return None
            base = self.flat(m.group(1).split())
            if '*' in m.group(2) or base and '*' in base:
                width = 4
            elif not base or 'struct' in base or 'union' in base:
                return None
            else:
                width = 1 if 'char' in base else 2 if 'short' in base else 8 if base.count('long') == 2 or 'double' in base else 4
            count = int(m.group(4) or 1)
            at = -(-at // width) * width
            out.append((m.group(3), at, width, count))
            at += width * count
        return out

    def layout(self, tag, inside=()):
        """[(name, offset, element size, count, (base tokens, stars))] of struct tag, nested structs included, or None."""
        if tag not in self.bodies or tag in inside:
            return None
        out, at = [], 0
        for decl in filter(str.strip, self.bodies[tag].split(';')):
            m = re.fullmatch(r'\s*((?:\w+\s+)*?\w+)([\s*]+)(\w+)\s*(?:\[\s*(\d+)\s*\])?\s*', decl)
            base = m and self.flat(m.group(1).split())
            if not base:
                return None
            stars = m.group(2).count('*')
            align = None
            if stars or '*' in base:
                width, stars = 4, stars + base.count('*')
                base = [t for t in base if t != '*']
            elif base[0] == 'struct':
                inner = self.layout(base[1], inside + (tag,))
                if not inner:
                    return None
                align = self.alignment(base[1])
                width = self.size(base[1])
            elif 'union' in base:
                return None
            else:
                width = 1 if 'char' in base else 2 if 'short' in base else 8 if base.count('long') == 2 or 'double' in base else 4
            at = -(-at // (align or width)) * (align or width)
            out.append((m.group(3), at, width, int(m.group(4) or 1), (base, stars)))
            at += width * out[-1][3]
        return out

    def leaves(self, tag):
        """[(name, offset, width, count)] of struct tag with its nested structs opened out, as outer.inner, or None."""
        members = self.layout(tag)
        if members is None:
            return None
        out = []
        for name, at, width, count, (base, stars) in members:
            if stars or base[0] != 'struct':
                out.append((name, at, width, count))
                continue
            for i in range(count):
                outer = name if count == 1 else '%s[%d]' % (name, i)
                out += [('%s.%s' % (outer, n), at + i * width + a, w, c) for n, a, w, c in self.leaves(base[1])]
        return out

    def size(self, tag):
        _, at, width, count, _ = self.layout(tag)[-1]
        align = self.alignment(tag)
        return -(-(at + width * count) // align) * align

    def alignment(self, tag):
        return max(self.alignment(base[1]) if not stars and base[0] == 'struct' else width
                   for _, _, width, _, (base, stars) in self.layout(tag))

    def slots(self, spec, abi):
        """Argument slots a value of the specifier tokens takes: 1, or 2 for a doubleword in o32; None when it cannot be
        sized (a struct passed by value)."""
        spec = self.flat(spec)
        if spec is None or 'struct' in spec or 'union' in spec:
            return None
        if '*' in spec or abi == 'n32':
            return 1
        return 2 if spec.count('long') == 2 or 'double' in spec or 'undefined8' in spec else 1


class Param:
    def __init__(self, spec, stars, name, func=False):
        self.spec, self.stars, self.name, self.func = spec, stars, name, func

    @property
    def pointer(self):
        return self.stars > 0 or self.func


class Proto:
    def __init__(self, ret, name, params, variadic):
        self.ret, self.name, self.params, self.variadic = ret, name, params, variadic


def tokens(text):
    out = _TOKEN.findall(text)
    if ''.join(out) != re.sub(r'\s+', '', text):
        raise FactsError('cannot read the declaration %r' % text)
    return out


def parse(text, header):
    """The Proto of one C declaration. Types must be C base types or defined by the header."""
    toks = tokens(text.rstrip(';'))
    pos = [0]

    def peek():
        return toks[pos[0]] if pos[0] < len(toks) else None

    def take():
        pos[0] += 1
        return toks[pos[0] - 1]

    def specifiers():
        spec, seen = [], False
        while peek() is not None:
            t = peek()
            if t in QUALS:
                spec.append(take())
                seen = seen or t not in ('const', 'volatile')
            elif t in ('struct', 'union', 'enum'):
                take()
                tag = take()
                if (t, tag) not in header.tags:
                    raise FactsError('%s %s is not defined by the header' % (t, tag))
                spec += [t, tag]
                seen = True
            elif t in header.typedefs and not seen:
                spec.append(take())
                seen = True
            elif re.match(r'[A-Za-z_]', t) and not seen:
                raise FactsError('type %s is not defined by the header or a C base type' % t)
            else:
                break
        if not spec:
            raise FactsError('no type in %r' % text)
        return spec

    def declarator(allow_abstract):
        stars = 0
        while peek() == '*':
            take()
            stars += 1
            while peek() in ('const', 'volatile'):
                take()
        func = False
        name = None
        if peek() == '(' and toks[pos[0] + 1:pos[0] + 2] == ['*']:
            take()
            take()
            name = take() if re.match(r'[A-Za-z_]', peek() or '') else None
            if take() != ')':
                raise FactsError('bad function pointer in %r' % text)
            take()
            depth = 1
            while depth:
                t = take()
                depth += (t == '(') - (t == ')')
            func = True
        elif peek() is not None and re.match(r'[A-Za-z_]', peek()):
            name = take()
        while peek() == '[':
            while take() != ']':
                pass
            stars += 1
        return stars, name, func

    ret_spec = specifiers()
    stars, name, _ = declarator(False)
    if name is None or take() != '(':
        raise FactsError('%r is not a function declaration' % text)
    params, variadic = [], False
    if peek() == 'void' and toks[pos[0] + 1:pos[0] + 2] == [')']:
        take()
    while peek() != ')':
        if peek() == '...':
            take()
            variadic = True
        else:
            spec = specifiers()
            s, pname, func = declarator(True)
            params.append(Param(spec, s, pname, func))
        if peek() == ',':
            take()
        elif peek() != ')':
            raise FactsError('bad parameter list in %r' % text)
    take()
    if peek() is not None:
        raise FactsError('text after the declaration in %r' % text)
    return Proto(Param(ret_spec, stars, None), name, params, variadic)


def declared(functions, header):
    """{routine address: {argument: [(offset, width)]}} of the parameters whose prototype points at a laid-out struct."""
    out = {}
    for f in functions:
        if 'prototype' in f:
            for k, p in enumerate(parse(f['prototype'], header).params[:4]):
                fields = header.fields(p.spec) if p.stars == 1 else None
                if fields:
                    out.setdefault(int(f['address']['address'], 16), {})[k] = fields
    return out


def layout(proto, header, abi):
    """(register slots, stack slots) the parameters take, or None when one cannot be sized."""
    spec = evidence.ABIS[abi]
    nregs = len(spec['regs'])
    at = 0
    for p in proto.params:
        n = 1 if p.pointer else header.slots(p.spec, abi)
        if n is None:
            return None
        if n == 2 and abi == 'o32' and at % 2:
            at += 1
        at += n
    return min(at, nregs), max(0, at - nregs)


def check(proto, header, ev, abi):
    """[(severity, message)] for a prototype against a routine's evidence. error means the instructions contradict
    it; warn and note are the evidence being weaker than a prototype can say."""
    out = []
    if proto.variadic and not proto.params:
        out.append(('error', 'is variadic with no named parameter, which C before C23 and Ghidra refuse'))
    got = layout(proto, header, abi)
    if got is None:
        return [('error', 'a parameter has a type the check cannot size')]
    regs, stack = got
    open_ended = ev['unresolved'] or ev['indirect_calls'] or ev['other_regs']
    if not proto.variadic:
        if ev['args_used'] > regs:
            out.append(('error', 'reads argument register %d but the prototype passes %d' % (ev['args_used'], regs)))
        if ev['stack_args'] > stack:
            out.append(('error', 'reads %d stack argument slots but the prototype passes %d' % (ev['stack_args'], stack)))
    if regs > max(ev['args'], ev['args_used']) and not open_ended and not proto.variadic:
        out.append(('note', 'trailing argument registers are never read'))
    if ev['varargs'] and not proto.variadic:
        out.append(('warn', 'stores its argument registers for a variable argument list but is not variadic'))
    void = not proto.ret.pointer and proto.ret.spec == ['void']
    if void and ev['returns'] == 'value':
        out.append(('error', 'returns a value (%s) but is declared void' % ev['basis']))
    elif not void and ev['returns'] == 'void':
        out.append(('warn' if ev['v0'] == 'none' else 'note', 'returns no value (%s) but is declared with one' % ev['basis']))
    return out


def _word(narrow):
    return 'undefined4' if narrow else 'undefined8'


def narrow_longs(header):
    """The ARCS long types the header text declares 32 bits wide: wrong in a 64-bit image, where they hold a pointer."""
    return re.findall(r'^\s*typedef\s+(?:(?:un)?signed\s+)?int\s+\*?\s*(P?U?LONG)\s*;', header, re.M)


def undefined_typedefs(prototypes, header=None):
    """Typedef lines for the undefined words the prototypes use and header does not already define."""
    text = '\n'.join(prototypes)
    return ''.join('typedef %s %s;\n' % (under, name) for name, under in sorted(UNDEFINED.items())
                   if re.search(r'\b%s\b' % name, text) and not (header and header.known(name)))


def derive(name, ev, abi, guess=False):
    """A prototype from the evidence alone, or (None, why). The instructions give a count and a width, not a type:
    a word is undefined4 or undefined8 (abi.py arg_int, ret_int), a memory base void *. guess types an unsure
    return as a value: one nothing reads costs a decompiler nothing, a dropped one costs it the result."""
    if ev['other_regs']:
        return None, 'reads registers that are not argument registers'
    if ev['returns'] == 'unsure' and not guess:
        return None, 'cannot tell whether it returns a value'
    if ev['unresolved']:
        return None, 'jumps through a register, so its arguments pass on unseen'
    if ev['stack_args'] > MAX_STACK_ARGS:
        return None, 'reads a frame it never took, so it is a piece of another routine'
    n = ev['args_used'] + ev['stack_args'] if ev['args_used'] == len(evidence.ABIS[abi]['regs']) else ev['args_used']
    n = max(n, 1) if ev['varargs'] else n      # a variadic declaration needs a named first parameter
    ints = ev.get('arg_int')        # a 64-bit unit: an argument is int only where the instructions show a 32-bit value
    elems = ev.get('arg_elem', {})
    params = ['%s *a%d' % (elems.get(k) or 'void', k) if k in ev.get('arg_ptr', ()) else
              '%s a%d' % (_word(ints is None or k < len(ints) and ints[k]), k) for k in range(n)] + (['...'] if ev['varargs'] else [])
    ret = 'void' if ev['returns'] == 'void' else _word(ev.get('ret_int', True))
    return '%s %s(%s)' % (ret, name, ', '.join(params) or 'void'), None


def held_out(segment, address):
    """True for the routines whose prototype is withheld from the code file and listed for scoring instead."""
    return int(hashlib.sha256(('%s:%s' % (segment, address)).encode()).hexdigest()[:8], 16) % HELD_OUT == 0


def annotate(functions, stats, facts, header, guess=False):
    """Add names and prototypes to the code file's function entries in place, check each one, and return
    (heldout list, report) where report is {'checked': n, 'findings': [(address, severity, message)], ...}. A facts prototype that
    says void for a routine whose result a caller reads is overridden: its return type becomes the derived one, and
    report['overrides'] lists {segment, address, name, derived, source}."""
    routines = facts[0]
    held, findings, overrides, count = [], [], [], {'source': 0, 'binary': 0, 'held': 0, 'none': 0, 'renamed': 0}
    ev = {}
    for s in stats:
        for addr, e in s['evidence'].items():
            ev[(s['segment'], addr)] = (e, s['abi'])
    for f in functions:
        seg, addr = f['address']['segment'], f['address']['address']
        key = (seg, int(addr, 16))
        e, abi = ev[(seg, int(addr, 16))]
        fact = routines.get(key, {})
        if fact.get('name') == '':      # withdrawn: the row is left as one nothing named
            for k in ('name', 'aliases', 'departures'):
                f.pop(k, None)
            f.update(method='address', confidence=0, grade='unknown')
        elif fact.get('name'):         # applied even when the matcher guessed the same name, so the row's confidence holds
            count['renamed'] += fact['name'] != f.get('name')
            conf = fact.get('confidence', 100)
            f.update(name=fact['name'], method='facts', confidence=conf, grade='inferred' if conf >= 50 else 'unknown')
            f.pop('aliases', None)
            f.pop('departures', None)
        text, basis = fact.get('prototype'), fact.get('basis', 'binary')
        if e.get('fragment'):
            count['none'] += 1
            findings.append((addr, 'left', 'a fragment of another routine, not an entry'))
            continue
        if text:
            proto = parse(text, header)
            if f.get('name') and proto.name != f['name']:
                raise FactsError('%s: the prototype names %s but the routine is %s' % (addr, proto.name, f['name']))
            if e['returns'] == 'value' and (e['callers_read_v0'] or e['callers_read_v1']) and not proto.ret.pointer and proto.ret.spec == ['void']:
                ret = _word(e.get('ret_int', True))     # the instructions beat a facts line that says void
                overrides.append({'segment': seg, 'address': addr, 'name': proto.name, 'derived': re.sub(r'\bvoid\b', ret, text, count=1), 'source': text})
                findings.append((addr, 'override', 'is declared void but a caller reads its result; the return type is %s' % ret))
                text, basis = overrides[-1]['derived'], 'binary'
                proto = parse(text, header)
            for sev, msg in check(proto, header, e, abi):
                findings.append((addr, sev, msg))
        else:
            text, why = derive(f.get('name') or 'unnamed_%x' % key[1], e, abi, guess)
            basis = 'binary'
            if text is None:
                count['none'] += 1
                findings.append((addr, 'left', why))
                continue
        count[basis] += 1
        if basis == 'source' and held_out(seg, addr):
            held.append({'address': addr, 'name': f.get('name') or proto.name, 'prototype': text})
            count['held'] += 1
        else:
            f.update(prototype=text, prototype_basis=basis)
    return held, {'counts': count, 'findings': findings, 'overrides': overrides}


def data_list(stats, facts, header):
    """The code file's data list: hand-typed regions from the facts first, then the regions the routines' constant
    addresses led to, minus any that overlap a hand-typed one. Each gets the writable flag the instructions give it."""
    hand = {}
    for r in facts[1]:
        base = r['type'].split('[')[0]
        parse('void f(%s x)' % base, header)
        hand[(r['segment'], int(r['address'], 16))] = (int(r['size'], 16) if isinstance(r['size'], str) else r['size'], r)
    out = []
    taken = sorted((seg, a, a + n) for (seg, a), (n, _) in hand.items())
    for s in stats:
        for r in s['regions']:
            if not any(seg == s['segment'] and lo < r['address'] + r['size'] and r['address'] < hi for seg, lo, hi in taken):
                out.append((s['segment'], r['address'], r['size'], r['type'], r['name'], 'working-label' if r.get('label') else 'placeholder'))
    out += [(seg, a, n, r['type'], r['name'], 'own') for (seg, a), (n, r) in hand.items()]
    refs = {}
    for s in stats:
        refs.setdefault(s['segment'], regions.Refs()).pool(s['refs'])
    rows = []
    for seg, a, n, t, name, kind in sorted(out):
        row = {'address': {'segment': seg, 'address': '0x%x' % a}, 'size': '0x%x' % n, 'type': t, 'name': name, 'name_kind': kind}
        flag = refs[seg].writable(a, n, t.startswith('char[')) if seg in refs else None
        if (seg, a) in hand and hand[seg, a][1].get('why'):
            row['why'] = hand[seg, a][1]['why']
        if (seg, a) in hand and hand[seg, a][1].get('accessed'):
            row['accessed'] = True
        rows.append(row if flag is None else dict(row, writable=flag))
    return rows


# What a routine name is, by how it was made. Only a name from the facts is ours; the others are working labels
# (from the source or a shipped symbol table, keyed by address, never to be shipped) or placeholders.
NAME_KIND = {'facts': 'own', 'address': 'placeholder'}


def mark_names(doc):
    """Set name_kind on every function and object row of a code document that names a routine or object."""
    for f in doc['functions'] + doc.get('objects', []):
        f['name_kind'] = NAME_KIND.get(f.get('method'), 'working-label') if f.get('name') else 'placeholder'


def name_unnamed(doc):
    """Give each routine row that nothing named the name fn_<address>; it says nothing but where the routine is."""
    for f in doc['functions']:
        if 'name' not in f:
            f.update(name='fn_%x' % int(f['address']['address'], 16), method='address', confidence=0, grade='unknown', name_kind='placeholder')


def finish(doc, stats, facts, header, guess=False):
    """Apply the facts to a code document in place: names, prototypes, data. Returns (heldout list, report)."""
    held, report = annotate(doc['functions'], stats, facts, header, guess)
    doc['data'] = data_list(stats, facts, header)
    mark_names(doc)
    return held, report

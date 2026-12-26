"""Prototypes for an image's routines: parse them, check them against the calling-convention evidence of abi.py,
derive one from the evidence alone, and write the code-file fields. The facts file (one TOML per image, keyed by its
sha256) holds [[routine]] and [[data]] rows settled by hand or from source; "source" prototypes are held out when
their address hashes into the held-out tenth. A prototype the instructions contradict is an error and publish refuses it."""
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
              'data': {'segment', 'address', 'size', 'type', 'name', 'why'}}
    routines, data = {}, []
    for kind, rows in doc.items():
        if kind == 'sha256':
            continue
        if kind not in fields:
            raise FactsError('unknown table %r' % kind)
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


def dump(sha256, routines, data=()):
    """The text of a facts file for {(segment, address): record} and a list of [[data]] records, sorted by address so a
    rewrite changes only the rows that changed."""
    def row(kind, r, fields):
        return '\n[[%s]]\n' % kind + ''.join('%s = %s\n' % (f, json.dumps(r[f]) if isinstance(r[f], str) else r[f])
                                              for f in fields if f in r)
    text = 'sha256 = "%s"\n' % sha256
    for (seg, addr), r in sorted(routines.items()):
        text += row('routine', dict(r, segment=seg, address='0x%x' % addr), ('segment', 'address', 'name', 'prototype', 'basis', 'confidence', 'why'))
    for r in sorted(data, key=lambda r: (r['segment'], int(r['address'], 16))):
        text += row('data', r, ('segment', 'address', 'size', 'type', 'name', 'why'))
    return text


class Header:
    """The type names a header defines: typedefs (with what simple ones stand for), struct, union and enum tags."""

    def __init__(self, text=''):
        self.typedefs, self.tags = {}, set()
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
    params = ['void *a%d' % k if k in ev.get('arg_ptr', ()) else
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
        if fact.get('name') and fact['name'] != f.get('name'):
            conf = fact.get('confidence', 100)
            f.update(name=fact['name'], method='facts', confidence=conf, grade='inferred' if conf >= 50 else 'unknown')
            f.pop('aliases', None)
            f.pop('departures', None)
            count['renamed'] += 1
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

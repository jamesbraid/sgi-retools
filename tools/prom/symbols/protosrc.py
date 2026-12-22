"""Draft prototypes from a C source tree: the declaration of each named routine, restated in plain C types, kept only
where it agrees with the instructions (see protos.check). Parameter names, struct tags and everything else the
source says are dropped: a type the header does not define becomes `void *` behind a pointer, and a routine that
takes one by value is left to the binary."""
import os
import re
from collections import defaultdict

from . import protos
from .source import _strip

_DEF = [
    # return type on the line above the name, or on the same line; both at the start of a line
    re.compile(r'^(?P<ret>[ \t]*(?:[A-Za-z_][\w \t*]*)?)\n^(?P<name>[A-Za-z_]\w*)[ \t]*\((?P<params>[^()]*(?:\([^()]*\)[^()]*)*)\)(?P<kr>[^{};()]*(?:;[^{}();]*)*)\{', re.M),
    re.compile(r'^(?P<ret>[A-Za-z_][\w\t *]*?[ \t*])(?P<name>[A-Za-z_]\w*)[ \t]*\((?P<params>[^()]*(?:\([^()]*\)[^()]*)*)\)(?P<kr>[^{};()]*(?:;[^{}();]*)*)\{', re.M),
]
_NOT_TYPES = frozenset({'if', 'while', 'for', 'switch', 'return', 'sizeof', 'else', 'do', 'case'})
_TYPEDEF = re.compile(r'\btypedef\s+([\w\s*]+?)\s*\b([A-Za-z_]\w*)\s*;')
_DROP = frozenset({'static', 'extern', 'inline', 'register', 'auto', 'volatile', '__inline'})
C_BASE = {'char', 'short', 'int', 'long', 'float', 'double', 'void', 'signed', 'unsigned'}
PRIORITY = ('lib/libsc', 'lib/libsk', 'IP32prom', 'IPXXprom')       # directories whose definition wins a tie


def definitions(text):
    """[(name, return type text, parameter text, K&R declaration text)] of the functions defined in C text."""
    text = re.sub(r'^[ \t]*#.*(\\\n.*)*$', '', _strip(text), flags=re.M)
    out = []
    for pat in _DEF:
        for m in pat.finditer(text):
            params, kr = m.group('params').strip(), m.group('kr').strip()
            bare = all(re.fullmatch(r'[A-Za-z_]\w*', p.strip()) for p in params.split(',')) if params else True
            if m.group('name') not in _NOT_TYPES and not re.search(r'[=(;{}]', m.group('ret')) and (not kr or bare and kr.endswith(';') and 'typedef' not in kr):
                out.append((m.group('name'), m.group('ret').strip(), params, kr))
    return out


class Tree:
    """The definitions and scalar typedefs of a source tree."""

    def __init__(self, *roots):
        self.defs = defaultdict(list)       # name -> [(relative path, ret, params, kr)]
        self.typedefs = {}
        for root in roots:
            for base, _, files in os.walk(root):
                for f in sorted(files):
                    if not f.endswith(('.c', '.h')):
                        continue
                    path = os.path.join(base, f)
                    with open(path, encoding='latin-1') as fh:
                        text = fh.read()
                    if f.endswith('.c'):
                        for name, ret, params, kr in definitions(text):
                            self.defs[name].append((os.path.relpath(path, root), ret, params, kr))
                    for under, name in _TYPEDEF.findall(_strip(text)):
                        if '{' not in under and name not in self.typedefs:
                            self.typedefs[name] = re.findall(r'\w+|\*', under)

    def resolve(self, toks, header, depth=0):
        """The tokens with typedef names replaced by what they stand for; None where a name is not a scalar."""
        out = []
        for t in toks:
            if t in C_BASE or t in ('*', 'const', 'struct', 'enum', 'union') or header.known(t):
                out.append(t)
            elif t in self.typedefs and depth < 6:
                inner = self.resolve(self.typedefs[t], header, depth + 1)
                if inner is None:
                    return None
                out += inner
            else:
                out.append(t)
        return out


def _split(text):
    """Top-level comma separated pieces."""
    out, depth, cur = [], 0, ''
    for c in text:
        depth += (c == '(') - (c == ')')
        if c == ',' and not depth:
            out.append(cur)
            cur = ''
        else:
            cur += c
    return out + [cur] if cur.strip() else out


def _plain(tree, header, text, abi):
    """One declaration (return type, or a parameter with its name) as plain C text, or None."""
    toks = [t for t in re.findall(r'\.\.\.|\w+|\*|\[|\]|\(|\)', text) if t not in _DROP]
    func = '(' in toks
    stars = toks.count('*') + toks.count('[')
    words = [t for t in toks if t not in ('*', '[', ']', '(', ')') and not t.isdigit()]
    if func:
        return 'void *'
    if '...' in words:
        return '...'
    # the last word is the parameter's name unless nothing but qualifiers and one type word precede it
    spec = words
    if len(words) > 1 and words[-1] not in C_BASE and (words[-2] in C_BASE or words[-2] not in ('const', 'struct', 'enum', 'union') and True):
        spec = words[:-1]
    flat = tree.resolve(spec, header)
    if flat is None:
        return None
    return _render(flat, stars, header)


def _render(flat, stars, header):
    qual = 'const ' if 'const' in flat else ''
    core = [t for t in flat if t not in ('const', '*')]
    stars += flat.count('*')
    if core and core[0] in ('struct', 'union'):
        return ('void *' if stars else None)
    if core and core[0] == 'enum':
        core = ['int']
    if not core or any(t not in C_BASE for t in core):
        if len(core) == 1 and header.known(core[0]):
            return core[0] + ' ' + '*' * stars if stars else core[0]
        return 'void *' if stars else None
    base = ' '.join(core)
    if stars:
        return qual + base + ' ' + '*' * stars
    return base


def plain_prototype(tree, header, name, ret, params, kr, abi):
    """The candidate's declaration in plain C types, or None when it cannot be restated."""
    r = _plain(tree, header, ret, abi)
    if r is None:
        return None
    plist = [p for p in _split(params) if p.strip()]
    kr_types = {}
    if plist and all(re.fullmatch(r'\s*[A-Za-z_]\w*\s*', p) for p in plist) and kr:
        for decl in kr.split(';'):
            toks = re.findall(r'\w+|\*', decl)
            if not toks:
                continue
            spec = [t for t in toks if t in C_BASE or t in tree.typedefs or t in ('struct', 'enum', 'union')]
            for d in re.split(r',', decl):
                ident = re.findall(r'[A-Za-z_]\w*', d)
                if ident:
                    kr_types[ident[-1]] = ' '.join(spec) + ' ' + '*' * d.count('*')
        plist = [kr_types.get(p.strip(), 'int') + ' ' + p.strip() for p in plist]
    out = []
    for p in plist:
        if p.strip() == 'void' and len(plist) == 1:
            break
        t = _plain(tree, header, p, abi)
        if t is None:
            return None
        out.append(t if t == '...' else t)
    params_text = ', '.join('%s a%d' % (t, i) if t != '...' else t for i, t in enumerate(out))
    return '%s %s(%s)' % (r, name, params_text or 'void')


def draft(tree, header, named, ev, abi):
    """{(segment, address): prototype} for the named routines [(segment, address, name)] whose source declaration
    restates in plain types and passes protos.check without an error against the evidence in ev
    ({(segment, address): evidence})."""
    out, skipped = {}, defaultdict(int)
    for seg, addr, name in named:
        found = []
        for path, ret, params, kr in tree.defs.get(name, []):
            text = plain_prototype(tree, header, name, ret, params, kr, abi)
            if text is None:
                skipped['unsized'] += 1
                continue
            try:
                proto = protos.parse(text, header)
            except protos.FactsError:
                skipped['unparsed'] += 1
                continue
            bad = [m for sev, m in protos.check(proto, header, ev[(seg, addr)], abi) if sev == 'error']
            if bad:
                skipped['contradicted'] += 1
                continue
            rank = next((i for i, d in enumerate(PRIORITY) if path.startswith(d)), len(PRIORITY))
            found.append((rank, text))
        if found:
            texts = sorted({t for _, t in found})
            if len(texts) == 1 or len({protos.layout(protos.parse(t, header), header, abi) for t in texts}) == 1:
                out[(seg, addr)] = min(found)[1]
            else:
                skipped['disagree'] += 1
        else:
            skipped['no candidate'] += 1
    return out, dict(skipped)


def _shape(proto, header, abi):
    """(argument slots, returns void, variadic): what a prototype says that the instructions can settle."""
    got = protos.layout(proto, header, abi)
    return (None if got is None else sum(got), not proto.ret.pointer and proto.ret.spec == ['void'], proto.variadic)


def compare(tree, header, named, derived, abi):
    """([finding], counts) for the named routines [(segment, address, name)] whose source declaration says something
    other than the derived prototype ({(segment, address): text}) about the argument slots, the return value or
    variadic-ness. A finding is {segment, address, name, derived, source}; the source never replaces the derived text."""
    out, counts = [], defaultdict(int)
    for seg, addr, name in named:
        mine = derived.get((seg, addr))
        if mine is None:
            counts['not derived'] += 1
            continue
        want = _shape(protos.parse(mine, header), header, abi)
        cands = []
        for path, ret, params, kr in tree.defs.get(name, []):
            text = plain_prototype(tree, header, name, ret, params, kr, abi)
            try:
                proto = protos.parse(text, header) if text else None
            except protos.FactsError:
                proto = None
            if proto is None:
                counts['unreadable'] += 1
                continue
            cands.append((next((i for i, d in enumerate(PRIORITY) if path.startswith(d)), len(PRIORITY)), text, _shape(proto, header, abi)))
        if not cands:
            counts['no candidate'] += 1
            continue
        bad = sorted((rank, text) for rank, text, shape in cands if shape != want)
        if bad:
            counts['disagree'] += 1
            out.append({'segment': seg, 'address': '0x%x' % addr, 'name': name, 'derived': mine, 'source': bad[0][1]})
        else:
            counts['agree'] += 1
    return out, dict(counts)

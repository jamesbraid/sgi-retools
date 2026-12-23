"""Index the functions and initialised tables of a C and assembly source tree by strings, callee names, constants and
pointer tables. The index keeps no file name or path."""
import ast
import copy
import os
import re
from collections import namedtuple

Routine = namedtuple('Routine', 'name kind strings calls consts idents size board', defaults=(None,))
Table = namedtuple('Table', 'name items chararray board', defaults=(None,))
SHARED_DIRS = ('lib', 'IPXXprom')
_BOARD_NAME = re.compile(r'(ip|io)\d+|everest|sn0', re.I)

KEYWORDS = frozenset('''if else while for do switch case default return sizeof goto break continue struct union enum
typedef static extern register volatile const int char short long unsigned signed void float double
defined __attribute__ asm __asm__ __inline'''.split())
_SKIP = re.compile(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|/\*.*?\*/|//[^\n]*', re.S)
_TOK = re.compile(r'''
    (?P<pp>^[ \t]*\#(?:[^\n\\]|\\.|\\\n)*)
   |(?P<str>"(?:[^"\\\n]|\\.)*")
   |(?P<chr>'(?:[^'\\\n]|\\.)*')
   |(?P<num>0[xX][0-9a-fA-F]+[uUlL]*|\d+[uUlL]*)
   |(?P<id>[A-Za-z_]\w*)
   |(?P<p>\S)''', re.X | re.M | re.S)
_ESC = {'n': '\n', 't': '\t', 'r': '\r', 'a': '\a', 'b': '\b', 'f': '\f', 'v': '\v', '\\': '\\', "'": "'", '"': '"', '?': '?'}
_ESCRE = re.compile(r'\\(x[0-9a-fA-F]+|[0-7]{1,3}|.)', re.S)
_ASM_FN = re.compile(r'^\s*(?:LEAF|NESTED|ALEAF|XLEAF|ENTRY|STATIC_LEAF|SLEAF|XNESTED)\s*\(\s*([A-Za-z_]\w*)', re.M)
_REGS = frozenset('zero at v0 v1 a0 a1 a2 a3 a4 a5 a6 a7 t0 t1 t2 t3 t4 t5 t6 t7 t8 t9 s0 s1 s2 s3 s4 s5 s6 s7 s8 k0 k1 gp sp fp ra'.split())
_ASM_CALL = re.compile(r'^\s*(?:jal|j|bal|jalr)\s+(?:\$?\w+\s*,\s*)?([A-Za-z_]\w*)', re.M)
_IDENT = re.compile(r'[A-Za-z_]\w*')
_ASM_STR = re.compile(r'\.ascii[z]?\s+"((?:[^"\\\n]|\\.)*)"')


def unescape(body):
    """The bytes of a C string literal's body, as latin-1 text."""
    def one(m):
        e = m.group(1)
        if e[0] == 'x':
            return chr(int(e[1:], 16) & 0xff)
        if e[0] in '01234567':
            return chr(int(e, 8) & 0xff)
        return _ESC.get(e, e)
    return _ESCRE.sub(one, body)


def _strip(text):
    return _SKIP.sub(lambda m: m.group(0) if m.group(0)[0] in '"\'' else ' ', text)


def tokens(text):
    """[(kind, text)] of comment-free source, with preprocessor lines as 'pp' and adjacent literals kept apart."""
    out = []
    for m in _TOK.finditer(_strip(text)):
        out.append((m.lastgroup, m.group()))
    return out


def _num(s):
    s = s.rstrip('uUlL')
    try:
        return int(s, 0) if not (len(s) > 1 and s[0] == '0' and s[1] not in 'xX') else int(s, 8)
    except ValueError:
        return None


def _safe_eval(expr):
    """Value of a small integer expression (literals, shifts, bit ops, + - *), else None."""
    expr = re.sub(r'\b(0[xX][0-9a-fA-F]+|\d+)[uUlL]+\b', r'\1', expr.strip())
    if not expr or re.search(r'[^0-9a-fA-FxX+\-*|&^~<>() ]', expr):
        return None
    try:
        tree = ast.parse(expr, mode='eval')
    except SyntaxError:
        return None
    for n in ast.walk(tree):
        if not isinstance(n, (ast.Expression, ast.BinOp, ast.UnaryOp, ast.Constant, ast.Add, ast.Sub, ast.Mult, ast.LShift,
                              ast.RShift, ast.BitOr, ast.BitAnd, ast.BitXor, ast.Invert, ast.USub, ast.UAdd)):
            return None
        if isinstance(n, ast.Constant) and not isinstance(n.value, int):
            return None
    try:
        return eval(compile(tree, '<macro>', 'eval'), {'__builtins__': {}}, {})
    except (ValueError, ZeroDivisionError, OverflowError):
        return None


def local_numbers(text):
    """name -> value of the object-like numeric #define lines of one file's raw text."""
    out = {}
    for name, body in re.findall(r'^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)[ \t]+([^\n]*)', text, re.M):
        body = re.sub(r'/\*.*?\*/', ' ', body).strip()
        v = _safe_eval(body)
        if v is not None:
            out[name] = v
    return out


def _strings(toks):
    """Decoded string literals of a token list, adjacent literals joined."""
    out, cur = [], None
    for k, t in toks:
        if k == 'str':
            cur = (cur or '') + unescape(t[1:-1])
        else:
            if cur is not None:
                out.append(cur)
            cur = None
    if cur is not None:
        out.append(cur)
    return out


def macros(toks):
    """name -> ('str', [strings]) or ('num', value) for the object-like #define lines of one file."""
    out = {}
    for k, t in toks:
        if k != 'pp':
            continue
        m = re.match(r'\s*#\s*define\s+([A-Za-z_]\w*)(\(?)(.*)', t.replace('\\\n', ' '), re.S)
        if not m or m.group(2):
            continue
        body = m.group(3).strip()
        btoks = [(kk, tt) for kk, tt in tokens(body)]
        if btoks and all(kk == 'str' for kk, _ in btoks):
            out[m.group(1)] = ('str', _strings(btoks))
        else:
            v = _safe_eval(body)
            if v is not None:
                out[m.group(1)] = ('num', v)
    return out


def _header(stmt):
    """Name of the function a declarator list defines, else None."""
    depth = 0
    for i, (k, t) in enumerate(stmt):
        if t == '(':
            if depth == 0 and i and stmt[i - 1][0] == 'id' and stmt[i - 1][1] not in KEYWORDS:
                return stmt[i - 1][1]
            depth += 1
        elif t == ')':
            depth -= 1
        elif t == '=' and depth == 0:
            return None
    return None


def _kr_pending(stmt):
    """True when a statement that ended in ';' is the parameter declarations of an old-style definition."""
    if not stmt or stmt[-1][1] == ')' or stmt[0][1] in ('typedef', 'extern'):
        return False
    depth, seen = 0, False
    for i, (k, t) in enumerate(stmt):
        if t == '=' and depth == 0:
            return False
        if t == '(':
            depth += 1
        elif t == ')':
            depth -= 1
            if depth == 0 and i and _header(stmt[:i + 1]):
                seen = i + 1 < len(stmt)
                break
    return seen


class Index:
    """The routines and tables of a source tree, plus the macros that give strings and numbers."""

    def __init__(self):
        self.routines = []
        self.tables = []
        self.str_macros = {}
        self.num_macros = {}
        self.names = set()
        self.words = set()      # every identifier of the tree's code, comments and strings left out
        self.local = {}
        self.board = None       # board key of the files being added; None for shared code

    def add_c(self, text):
        self.words.update(_IDENT.findall(_strip(text)))
        self.local = local_numbers(text)
        toks = tokens(text)
        for name, v in macros(toks).items():
            (self.str_macros if v[0] == 'str' else self.num_macros).setdefault(name, []).append(v[1])
        toks = [x for x in toks if x[0] != 'pp']
        depth, start, i, n = 0, 0, 0, len(toks)
        while i < n:
            k, t = toks[i]
            if t == '{' and depth == 0:
                stmt = toks[start:i]
                j = self._close(toks, i)
                name = _header(stmt)
                if name:
                    self._function(name, stmt, toks[i + 1:j])
                    start = i = j + 1
                    continue
                end = j + 1                 # an initialiser or a type body runs to its ';'
                while end < n and toks[end][1] != ';':
                    end += 1
                self._table(stmt, toks[i:j + 1])
                start = i = end + 1
                continue
            if t == '{':
                depth += 1
            elif t == '}':
                depth -= 1
            elif t == ';' and depth == 0:
                stmt = toks[start:i]
                if _kr_pending(stmt):
                    i += 1
                    continue
                self._decl(stmt)
                start = i + 1
            i += 1

    @staticmethod
    def _close(toks, i):
        depth = 0
        while i < len(toks):
            t = toks[i][1]
            if t == '{':
                depth += 1
            elif t == '}':
                depth -= 1
                if depth == 0:
                    return i
            i += 1
        return len(toks) - 1

    def _decl(self, stmt):
        if not stmt or stmt[0][1] in ('typedef', 'extern') or _header(stmt):
            return
        if '=' in [x[1] for x in stmt]:
            self._table(stmt, [])

    def _table(self, stmt, init):
        """A global with an initialiser, flattened to its strings, numbers and names, in order."""
        words = [t for _, t in stmt]
        if '=' not in words:
            return
        eq = words.index('=')
        before = [t for k, t in stmt[:eq] if k == 'id' and t not in KEYWORDS]
        if not before:
            return
        body = list(stmt[eq + 1:]) + list(init)
        items, amp, prev = [], False, None
        for k, t in body:
            if k == 'str':
                if prev == 'str':
                    items[-1] = ('str', items[-1][1] + unescape(t[1:-1]))
                else:
                    items.append(('str', unescape(t[1:-1])))
            elif k == 'num':
                items.append(('num', _num(t)))
            elif k == 'id' and t not in KEYWORDS:
                items.append(('addr' if amp else 'id', t))
            amp = t == '&'
            prev = k
        chararray = '[' in words[:eq] and all(k == 'str' for k, _ in body)
        self.tables.append(Table(before[-1], tuple(items), chararray, self.board))

    def _function(self, name, stmt, body):
        strs = _strings(body)
        calls, idents, consts = [], set(), []
        for a, (k, t) in enumerate(body):
            if k == 'id':
                if t not in KEYWORDS:
                    idents.add(t)
                    if a + 1 < len(body) and body[a + 1][1] == '(':
                        calls.append(t)
            elif k == 'num':
                v = _num(t)
                if v is not None:
                    consts.append(v)
        consts += [self.local[i] for i in sorted(idents) if i in self.local]
        self.routines.append(Routine(name, 'c', tuple(strs), tuple(calls), tuple(consts), frozenset(idents), len(body), self.board))

    def add_asm(self, text):
        """Global entry points of an assembly file with the strings and call targets of each one's body."""
        local = local_numbers(text)
        text = re.sub(r'/\*.*?\*/', ' ', text, flags=re.S)
        text = '\n'.join(l.split('#', 1)[0] if not l.lstrip().startswith('#') else '' for l in text.split('\n'))
        self.words.update(_IDENT.findall(text))
        marks = [(m.start(), m.group(1)) for m in _ASM_FN.finditer(text)]
        for i, (pos, name) in enumerate(marks):
            end = marks[i + 1][0] if i + 1 < len(marks) else len(text)
            seg = text[pos:end]
            words = frozenset(re.findall(r'\b[A-Z_][A-Z0-9_]+\b', seg))
            nums = tuple(v for v in (_num(x) for x in re.findall(r'\b(?:0[xX][0-9a-fA-F]+|\d{3,})\b', seg)) if v is not None)
            nums += tuple(local[w] for w in sorted(words) if w in local)
            self.routines.append(Routine(name, 'asm', tuple(unescape(s) for s in _ASM_STR.findall(seg)),
                                         tuple(c for c in _ASM_CALL.findall(seg) if c not in _REGS), nums, words,
                                         seg.count('\n'), self.board))

    def finish(self):
        self.names = {r.name for r in self.routines}
        unique = {n: v[0] for n, v in self.num_macros.items() if len(set(v)) == 1}
        out = []
        for r in self.routines:
            extra = tuple(unique[i] for i in sorted(r.idents) if i in unique)
            out.append(r._replace(consts=r.consts + extra) if extra else r)
        self.routines = out
        return self

    def view(self, boards):
        """A copy that keeps shared code and the routines and tables of the given board keys only."""
        v = copy.copy(self)
        v.routines = [r for r in self.routines if r.board is None or r.board in boards]
        v.tables = [t for t in self.tables if t.board is None or t.board in boards]
        v.names = {r.name for r in v.routines}
        return v


def board_key(parts):
    """The board or platform key ('ip22', 'everest') of the first path part (directories, then the file name)
    that starts with one; None for code in a library or the common PROM directory; 'program' for any other
    stand-alone program, which no PROM links."""
    for part in parts:
        m = _BOARD_NAME.match(part)
        if m:
            return m.group(0).lower()
    return None if parts[0] in SHARED_DIRS or len(parts) == 1 else 'program'


def build(*roots):
    """Index every .c and .s file under each root, tagging each with the board or platform its path names."""
    idx = Index()
    for root in roots:
        for d, dirs, files in os.walk(root):
            dirs.sort()
            rel = [] if d == root else os.path.relpath(d, root).split(os.sep)
            for f in sorted(files):
                ext = os.path.splitext(f)[1]
                if ext not in ('.c', '.s'):
                    continue
                idx.board = board_key(rel + [f])
                with open(os.path.join(d, f), encoding='latin-1') as fh:
                    (idx.add_c if ext == '.c' else idx.add_asm)(fh.read())
    return idx.finish()

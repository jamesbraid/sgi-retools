"""Helpers both halves of the inventory use: the checklist key, the config paths only the status step reads,
and the small file helpers. Hashed into the key, because the checklist runs this code."""

import ast
import fnmatch
import glob
import hashlib
import os
import shutil
import subprocess
import sys

# Child tools and every sort must not depend on the caller's locale: text is read and written as UTF-8
# explicitly, and the tools run under the C locale.
os.environ['LC_ALL'] = os.environ['LANG'] = 'C'
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import inventory_io  # noqa: E402
from _layout import Layout  # noqa: E402


TABLES = ('binaries', 'functions', 'mmio', 'tokens', 'ioctls', 'ucode', 'spec-registers')


def num(s):
    if isinstance(s, int):
        return s
    s = str(s).strip()
    neg = s.startswith('-')
    s = s.lstrip('-')
    v = int(s, 16) if s.lower().startswith('0x') else int(s)
    return -v if neg else v


def globs_match(path, pats):
    return any(fnmatch.fnmatch(path, p) for p in pats)


def access_path(base):
    return os.path.join(base, Layout(base).inventory_dir, 'access.jsonl')


# what the register-access walk reads of the config, so a change to it makes access.jsonl stale
WALK_CONFIG = ('windows', 'bases', 'accessors', 'aliases', 'decoders', 'packets', 'gp_literals', 'walk', 'tokens',
               'ioctls')


def walk_digest(cfg):
    part = without_paths({k: v for k, v in cfg.items() if k in WALK_CONFIG}, STATUS_ONLY_CONFIG)
    tokens, ioctls = part.get('tokens', {}), part.get('ioctls', {})
    if tokens:
        part['tokens'] = {'sources': [s for s in tokens.get('sources', []) if s.get('type') == 'stores'],
                          'families': tokens.get('families', [])}
    if ioctls:
        part['ioctls'] = dict(ioctls, dispatchers=[d for d in ioctls.get('dispatchers', [])
                                                   if d['type'] == 'compare'])
    return inventory_io.sha256_text(inventory_io.dumps(part))


def toolchain_objdump():
    import toolchain
    return toolchain.objdump()


# ===================================================================== inputs

def root_manifest(base):
    return Layout(base).root_manifest


def sibling_pins(base):
    return Layout(base).sibling_pins


def config_strings(x, key=''):
    """(key, string) for every string of the config outside `binaries`, whose paths scope() resolves."""
    if isinstance(x, str):
        yield key, x
    elif isinstance(x, dict):
        for k, v in x.items():
            if k not in ('binaries', 'scope'):
                yield from config_strings(v, k)
    elif isinstance(x, list):
        for v in x:
            yield from config_strings(v, key)


def doc_files(cfg, base):
    """Paths under `base` of every file the documents index reads, the config and the hand-kept inputs
    (the hand-written audits, the coverage page, the pinned manifests), and the repository files the config
    names."""
    d = cfg['docs']
    lay = Layout(base)
    out = {lay.inventory_config, lay.root_manifest, lay.sibling_pins, lay.coverage_file, lay.audits_file}
    for k in ('prose', 'headers', 'tables', 'index', 'dumps'):
        for pat in d.get(k, []):
            out.update(os.path.relpath(p, base) for p in glob.glob(os.path.join(base, pat), recursive=True))
    for key, s in config_strings(cfg):
        if key in ('file', 'path') and '{tmp}' not in s:
            out.add(s)
    return sorted(p for p in out if os.path.isfile(os.path.join(base, p)))


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def read_tsv(path):
    """A table another tool wrote that the config names as a source (not an inventory table)."""
    rows, head = [], None
    for ln in open(path, encoding='utf-8', errors='replace'):
        if ln.startswith('#') or not ln.strip():
            continue
        c = ln.rstrip('\n').split('\t')
        if head is None:
            head = c
            continue
        rows.append(dict(zip(head, c)))
    return rows


# ===================================================================== commands
#
# `checklist` reads the binaries (needs root/); `status` grades the committed rows against the pages.

CHECKLIST_META = 'checklist.json'
FAMILY_CHECK = 'families-check.jsonl'

# Config paths only the status step reads ('*' is any list item). A path here must not be read by the checklist.
STATUS_ONLY_CONFIG = (('docs',), ('siblings',), ('family',), ('review_required',), ('ioctls', 'docs'),
                      ('ioctls', 'min_decimal'), ('tokens', 'docs'), ('tokens', 'context'), ('tokens', 'value_match'),
                      ('tokens', 'name_prefixes'), ('tokens', 'window'), ('windows', '*', 'docs'),
                      ('windows', '*', 'regions', '*', 'docs'), ('bases', '*', 'why'))
# Not hashed: the status renderer, and the file formats (a format change bumps inventory_io.KEY_SCHEMA).
TOOL_EXCLUDE = ('inventory_grade.py', 'inventory_io.py')


def tool_version(argv):
    """The first line of a tool's `--version`, or None where it is not installed."""
    try:
        r = subprocess.run(argv, capture_output=True, text=True, encoding='utf-8', errors='replace')
        return r.stdout.splitlines()[0].strip() if r.returncode == 0 and r.stdout else None
    except OSError:
        return None


def toolchain_version():
    """What the binaries are read with: objdump, dwarfdump, pyelftools, pefile and capstone versions. None where
    objdump is not installed, so a machine without the toolchain compares nothing."""
    try:
        objdump = tool_version([toolchain_objdump(), '--version'])
    except SystemExit:
        objdump = None
    if objdump is None:
        return None
    dd = shutil.which(os.environ.get('DWARFDUMP', 'dwarfdump'))
    try:
        import elftools
        pyelf = elftools.__version__
    except ImportError:
        pyelf = None
    try:
        import capstone
        import pefile
        x86 = 'pefile %s; capstone %s' % (pefile.__version__, capstone.__version__)
    except ImportError:
        x86 = None
    return '%s; dwarfdump %s; pyelftools %s; %s' % (objdump, tool_version([dd, '--version']) if dd else None, pyelf, x86)


def module_file(name):
    base = os.path.dirname(os.path.abspath(__file__))
    for d in [''] + sorted(os.listdir(base)):
        p = os.path.join(base, d, name + '.py')
        if os.path.isfile(p):
            return p
    return None


def imported_files(path, tools):
    """The files under `tools` that `path` imports, from its syntax tree (so an import inside a function counts),
    looked for beside the file and in tools/."""
    with open(path, encoding='utf-8') as f:
        tree = ast.parse(f.read())
    names = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            names += [(a.name, 0) for a in n.names]
        elif isinstance(n, ast.ImportFrom):
            names += [(n.module or '', n.level)] + [((n.module + '.' if n.module else '') + a.name, n.level)
                                                     for a in n.names]
    here, found = os.path.dirname(path), set()
    for name, level in names:
        bases = [os.path.normpath(os.path.join(here, *(['..'] * (level - 1))))] if level else [here, tools]
        for base in bases:
            parts = name.split('.') if name else []
            for k in range(1, len(parts) + 1):
                stem = os.path.join(base, *parts[:k])
                for cand in (stem + '.py', os.path.join(stem, '__init__.py')):
                    if os.path.isfile(cand):
                        found.add(os.path.realpath(cand))
    return found


def tool_files(repo, cfg, tools=None):
    """[(label, path)] of the code and data a checklist is a function of: inventory.py, what it imports, the
    config's prepare scripts and microcode modules. Not the grading or file formats."""
    tools = os.path.realpath(tools or os.path.dirname(os.path.abspath(__file__)))
    repo = os.path.realpath(repo)
    todo = [(None, os.path.join(tools, 'inventory.py'))]
    for cmd in cfg.get('prepare', []):
        todo += [('prepare:' + arg, os.path.join(repo, arg)) for arg in cmd
                 if arg.endswith('.py') and os.path.isfile(os.path.join(repo, arg))]
    todo += [(None, module_file(src['module'])) for src in cfg.get('ucode', [])
             if src.get('module') and module_file(src['module'])]
    got, seen = {}, set()
    while todo:
        label, path = todo.pop()
        path = os.path.realpath(path)
        if label is None:
            label = os.path.relpath(path, tools if path.startswith(tools + os.sep) else repo)
        if (label, path) in seen or os.path.basename(path) in TOOL_EXCLUDE:
            continue
        seen.add((label, path))
        got[label] = path
        todo += [(None, p) for p in imported_files(path, tools)]
    return sorted(got.items())


def tool_digest(repo, cfg, tools=None):
    h = hashlib.sha256()
    for label, p in tool_files(repo, cfg, tools):
        h.update(label.encode() + b'\0')
        with open(p, 'rb') as f:
            h.update(f.read())
        h.update(b'\0')
    return h.hexdigest()


def repo_inputs(repo, cfg):
    """Repository files the config names outside root/ (a header or table a token, microcode or specification
    source reads). They are checklist inputs, so a change to one changes the key."""
    out = set()
    for key, s in config_strings(cfg):
        if key in ('file', 'path') and '{tmp}' not in s and not s.startswith(('root/', '{root}/')):
            for p in glob.glob(os.path.join(repo, s), recursive=True):
                if os.path.isfile(p):
                    out.add(os.path.relpath(p, repo))
    return sorted(out)


def without_paths(x, paths):
    """x without the entries at `paths` (tuples of keys; '*' stands for every item of a list)."""
    if isinstance(x, dict):
        return {k: without_paths(v, [p[1:] for p in paths if p[0] == k]) for k, v in x.items()
                if not any(p == (k,) for p in paths)}
    if isinstance(x, list):
        return [without_paths(v, [p[1:] for p in paths if p[0] == '*']) for v in x]
    return x


def key_parts(repo, cfg, fams, toolchain=True):
    lay = Layout(repo)
    mpath = os.path.join(repo, lay.root_manifest)
    apath = access_path(repo)
    return {'schema': inventory_io.KEY_SCHEMA,
            'manifest': file_sha256(mpath) if os.path.isfile(mpath) else '',
            'config': inventory_io.sha256_text(inventory_io.dumps(without_paths(cfg, STATUS_ONLY_CONFIG))),
            'inputs': inventory_io.sha256_text(inventory_io.dumps([[r, file_sha256(os.path.join(repo, r))]
                                                                  for r in repo_inputs(repo, cfg)])),
            'access': file_sha256(apath) if os.path.isfile(apath) else '',
            'families': inventory_io.sha256_text(inventory_io.dumps(sorted(k for _f, k in fams))),
            'tool': tool_digest(repo, cfg),
            'toolchain': toolchain_version() if toolchain else None}


def read_checklist_meta(out):
    p = os.path.join(out, CHECKLIST_META)
    return inventory_io.read_json(p) if os.path.isfile(p) else None


def write_text(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)


def spec_span(r):
    return max(1, int(r['count'] or 1)) * (int(r['stride'] or 0) or (8 if str(r['width']) == '64' else 4))

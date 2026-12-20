"""Shared parts of the Markdown lint tools: the page list, prose without code fences or generated regions, and counted allowances.

An allow file holds PATH<TAB>RULE<TAB>COUNT<TAB>REASON, one per line, '#' for comments. It tolerates
COUNT findings of RULE in PATH; a file with more is reported in full, so the new one can be found.
"""
import argparse
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from _workspace import find_workspace  # noqa: E402

SKIP = ('root/', 'retools/', 'references/code/', '.cache/')
GENERATED = re.compile(r'<!--\s*generated\b|^\s*generated\b', re.I)
REGION_BEGIN = re.compile(r'<!--\s*([\w.-]+):begin\b')


def pages(root):
    """Relative paths of the hand-written Markdown pages: tracked or new unignored, not generated."""
    out = subprocess.run(['git', '-C', root, 'ls-files', '--cached', '--others', '--exclude-standard', '*.md'],
                         capture_output=True, text=True, check=True).stdout.split('\n')
    for rel in sorted(set(filter(None, out))):
        path = os.path.join(root, rel)
        if rel.startswith(SKIP) or not os.path.isfile(path):
            continue
        with open(path, encoding='utf-8', errors='replace') as f:
            if GENERATED.search(f.readline()):
                continue
        yield rel


def prose(root, rel):
    """(line number, line) for the lines of a page outside fenced code and outside tool-written regions
    (the text between <!-- NAME:begin ... --> and <!-- NAME:end -->, which a generator rewrites)."""
    fence, region = False, None
    with open(os.path.join(root, rel), encoding='utf-8', errors='replace') as f:
        for n, line in enumerate(f, 1):
            line = line.rstrip('\n')
            if region:
                if re.search(r'<!--\s*%s:end\b' % re.escape(region), line):
                    region = None
                continue
            m = None if fence else REGION_BEGIN.search(line)
            if m:
                region = m.group(1)
            elif line.lstrip().startswith(('```', '~~~')):
                fence = not fence
            elif not fence:
                yield n, line


def cells(line):
    return [c.strip() for c in re.split(r'(?<!\\)\|', line.strip().strip('|'))]


def load_allow(path):
    """{(path, rule): (count, reason)}; a malformed line is an error."""
    allow = {}
    if not os.path.isfile(path):
        return allow
    with open(path, encoding='utf-8') as f:
        for n, line in enumerate(f, 1):
            if not line.strip() or line.startswith('#'):
                continue
            parts = line.rstrip('\n').split('\t')
            if len(parts) != 4 or not parts[2].isdigit() or not parts[3].strip():
                sys.exit('%s:%d: want PATH<TAB>RULE<TAB>COUNT<TAB>REASON' % (path, n))
            allow[(parts[0], parts[1])] = (int(parts[2]), parts[3])
    return allow


def write_allow(path, findings, old, header):
    """Rewrite the allow file to tolerate exactly the findings now present, keeping each known reason."""
    counts = {}
    for rel, _, rule, _ in findings:
        counts[(rel, rule)] = counts.get((rel, rule), 0) + 1
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(header.rstrip('\n') + '\n')
        for (rel, rule), n in sorted(counts.items()):
            f.write('%s\t%s\t%d\t%s\n' % (rel, rule, n, old.get((rel, rule), (0, 'existing when the check was added'))[1]))


def finish(args, tool, findings, allow_header):
    """Print the findings the allow file does not cover and return the exit status."""
    allow_path = args.allow or os.path.join(args.root, 'tools', 'config', tool + '-allow.txt')
    allow = load_allow(allow_path)
    if args.write_allow:
        write_allow(allow_path, findings, allow, allow_header)
        print('%s: wrote %d allowance(s)' % (os.path.relpath(allow_path, args.root), len({(f[0], f[2]) for f in findings})))
        return 0
    groups = {}
    for f in findings:
        groups.setdefault((f[0], f[2]), []).append(f)
    bad, shown = 0, []
    for key, got in groups.items():
        if len(got) > allow.get(key, (0, ''))[0]:
            shown += got
            bad += len(got) - allow.get(key, (0, ''))[0]
    for rel, n, rule, text in sorted(shown):
        print('%s:%d: %s: %s' % (rel, n, rule, text))
    for key, (ok, _) in sorted(allow.items()):
        if len(groups.get(key, ())) < ok:
            print('note: %s %s: allows %d, found %d; run with --write-allow to lower it' % (key[0], key[1], ok, len(groups.get(key, ()))), file=sys.stderr)
    return 1 if bad else 0


def parser(doc):
    ap = argparse.ArgumentParser(description=doc.split('\n\n')[0])
    ap.add_argument('--repo', help='workspace root (default: the git work tree around the current directory)')
    ap.add_argument('--allow', help='allow file (default: tools/config/<tool>-allow.txt)')
    ap.add_argument('--write-allow', action='store_true', help='rewrite the allow file to cover the findings now present')
    return ap


def parse(ap):
    args = ap.parse_args()
    args.root = find_workspace(args.repo)
    return args

#!/usr/bin/env python3
"""Measure what the workspace has covered, from the binaries and the pages.

Usage: retools/tools/inventory.py checklist [--check] [--jobs N] [--force] [--update-root-manifest]
       retools/tools/inventory.py status [--check] [--sibling NAME=PATH] [--skip-siblings] [--update-pins]
       (both take [--repo DIR] [--config tools/config/inventory-config.json] [--out generated/inventory])

The inventory has two halves. `checklist` reads the binaries in root/ (inside
the toolchain environment of AGENTS.md: MIPS objdump, dwarfdump, pyelftools)
and writes the rows found in them, one JSON object per line: binaries,
functions, mmio, tokens, ioctls, ucode and spec-registers. It is keyed by the
root manifest, the config and this tool's code, and does nothing when the
committed key matches; `checklist --check` says whether it is current and
needs no root/. `status` grades those rows against the repository's
pages and headers; it needs neither root/ nor the toolchain, only python3. It
writes status/<table>.jsonl, summary.json, roles.json and families.jsonl, and
rewrites the generated blocks of COVERAGE.md and README.md. `--check` compares
instead of writing.

The script is the same in every workspace. Everything that belongs to one
graphics family -- which files are in scope and what role each plays, the
register windows and how code reaches them (a direct store through a window
pointer, or a command-packet header stored into a buffer: `packets`), where
command tokens come from, which kernel tables dispatch ioctls, the microcode images, any register
tables from a specification and the small-data sections (`gp_literals`) in which
a linked kernel with no GOT keeps its address constants -- is in
tools/config/inventory-config.json.

The grading half is in inventory_grade.py, which is loaded only for `status` and is not part of the checklist key.

generated/inventory/README.md defines every column and state. The output is
deterministic: the same inputs give byte-identical files.
"""
import argparse
import bisect
import collections
import fnmatch
import functools
import glob
import hashlib
import io
import json
import multiprocessing
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile

# Child tools and every sort must not depend on the caller's locale: text is read and written as UTF-8
# explicitly, and the tools run under the C locale.
os.environ['LC_ALL'] = os.environ['LANG'] = 'C'
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import mips_xlate  # noqa: E402
import _families  # noqa: E402
import inventory_io  # noqa: E402
import inventory_pe  # noqa: E402
from firmware_layout import firmware_segments  # noqa: E402,F401
from _workspace import find_workspace, repo_arg  # noqa: E402
from _layout import Layout  # noqa: E402
from _families import scan_families  # noqa: E402
from inventory_common import (  # noqa: E402
    CHECKLIST_META, FAMILY_CHECK, TABLES, config_strings, doc_files, file_sha256, globs_match,
    key_parts, num, read_checklist_meta, read_tsv, root_manifest, sibling_pins, spec_span,
    toolchain_objdump, write_text
)

# The workspace is the repository whose root/ and generated/ this reads, found from the current directory
# (or --repo, $RETOOLS_WORKSPACE), not from this file: it lives in the retools submodule.
REPO = find_workspace(repo_arg(sys.argv[1:]))


def s64(v):
    v &= (1 << 64) - 1
    return v - (1 << 64) if v >> 63 else v


def s32(v):
    v &= 0xffffffff
    return v - (1 << 32) if v >> 31 else v


SHOWN = 20


def root_check(cfg, docs, update, problems):
    """Check every file the run reads from root/ against ROOT_MANIFEST (`sha256  path` lines, sorted): the
    files of the configured binaries, the root files the config names, and any indexed document that is a
    link into root/. Returns (manifest hash, new manifest text when updating, file count); with `update`
    the manifest is the files as they are, and build() writes it only if nothing else is wrong. The manifest, not the checkout, then says what
    the tables were made from, so a symlinked root/, a copy of it and a shared checkout agree, and a file
    that is missing or differs fails the run."""
    root = os.path.join(REPO, 'root')
    real_root = os.path.realpath(root)
    need = {rel: real for rel, real, g in scope_files(cfg)}
    for key, s in config_strings(cfg):
        s = s.replace('{root}/', 'root/')
        if s.startswith('root/') and '{tmp}' not in s:
            hits = [h for h in glob.glob(os.path.join(root, s[5:]), recursive=True) if os.path.isfile(h)]
            if not hits:
                problems.append('root/%s is named by the config and is missing (or a dangling link)' % s[5:])
            for h in hits:
                need[os.path.relpath(h, root)] = h
    for rel in docs:
        real = os.path.realpath(os.path.join(REPO, rel))
        if real.startswith(real_root + os.sep) and os.path.isfile(real):
            need[os.path.relpath(real, real_root)] = real
    have = {rel: file_sha256(real) for rel, real in sorted(need.items())}
    mpath = os.path.join(REPO, root_manifest(REPO))
    if update:
        return None, ''.join('%s  %s\n' % (h, rel) for rel, h in sorted(have.items())), len(have)
    if not os.path.isfile(mpath):
        problems.append('%s is missing (write it from a complete root/ with --update-root-manifest)' % root_manifest(REPO))
        return '', None, 0
    want = {}
    for ln in open(mpath, encoding='utf-8').read().split('\n'):
        if ln:
            h, rel = ln.split('  ', 1)
            want[rel] = h
    def shown(label, items):
        if items:
            more = ' (and %d more)' % (len(items) - SHOWN) if len(items) > SHOWN else ''
            problems.append('root/ %s: %s%s' % (label, ', '.join(items[:SHOWN]), more))
    shown('lacks files the manifest lists', sorted(set(want) - set(have)))
    shown('has files in scope that the manifest does not list', sorted(set(have) - set(want)))
    shown('has files whose sha256 differs from the manifest', sorted(r for r in have if r in want and have[r] != want[r]))
    return hashlib.sha256(open(mpath, 'rb').read()).hexdigest(), None, len(want)



# ===================================================================== scope

def unpack_ar(data):
    if data[:8] != b'!<arch>\n':
        return []
    names, pos, mem = b'', 8, []
    while pos + 60 <= len(data):
        hdr = data[pos:pos + 60]
        name = hdr[:16].decode('latin1').strip()
        size = int(hdr[48:58])
        body = data[pos + 60:pos + 60 + size]
        pos += 60 + size + (size & 1)
        if name == '//':
            names = body
            continue
        if name in ('/', '/SYM64/', '__.SYMDEF', '__.SYMDEF SORTED'):
            continue
        if name.startswith('/') and name[1:].isdigit():
            end = names.index(b'\n', int(name[1:]))
            name = names[int(name[1:]):end].decode('latin1')
        elif name.startswith('#1/'):
            k = int(name[3:])
            name, body = body[:k].decode('latin1').rstrip('\0'), body[k:]
        mem.append((name.rstrip('/'), body))
    return mem


def scope_files(cfg):
    """[(path under root/, real path, group)] for every file the config puts in scope, sorted by path."""
    root = os.path.join(REPO, 'root')
    excl = cfg.get('exclude', [])
    files = []
    claimed = set()
    for g in cfg['binaries']:
        for pat in g['paths']:
            hits = sorted(glob.glob(os.path.join(root, pat), recursive=True))
            for p in hits:
                cands = []
                if os.path.isdir(p):
                    for dp, dn, fn in os.walk(p):
                        dn.sort()
                        for f in sorted(fn):
                            cands.append(os.path.join(dp, f))
                else:
                    cands.append(p)
                for c in cands:
                    rel = os.path.relpath(c, root)
                    if rel in claimed or globs_match(rel, excl) or not os.path.isfile(c):
                        continue
                    claimed.add(rel)
                    files.append((rel, c, g))
    files.sort(key=lambda x: x[0])
    return files


class ScopeRules:
    """Mark each function row out of scope when a rule of the config's `scope` list names it.

    A rule is {"binaries": [globs], "names": [exact names], "patterns": [regexes], "reason": "one line"}, and
    `binaries` matches a binary's label, its path or the label of a byte-identical copy. Only the rule decides:
    nothing is inferred from the documents. Every rule needs a reason and at least one name or pattern, and
    every name and pattern has to match a function of its binaries, so a stale rule fails the run. A rule that
    would exclude a function that reaches a register window, a token or an ioctl (the access sites the script
    resolved, an access it could not resolve, an ioctl handler) fails the run too: such a function stays in
    scope. `mark` takes the rows in batches and gives each `scope` = `in` or `out:<rule number>`; `finish`
    returns (rule report, problems)."""

    def __init__(self, cfg, imgs):
        self.names_of = {}
        for img in imgs:
            for lab in [img['label']] + img['copies']:
                self.names_of[lab] = img
        self.rules = [(rule, set(rule.get('names', [])), rule.get('patterns', []),
                       {'names': set(), 'patterns': set(), 'rows': 0, 'touched': []})
                      for rule in cfg.get('scope', [])]

    def mark(self, rows, touch):
        for r in rows:
            r['scope'] = 'in'
            img = None
            for n, (rule, names, pats, seen) in enumerate(self.rules, 1):
                if not rule.get('binaries'):
                    continue
                img = img or self.names_of[r['binary']]
                if not any(globs_match(x, rule['binaries']) for x in [r['binary'], img['path']] + img['copies']):
                    continue
                matched = [p for p in pats if re.fullmatch(p, r['name'])]
                if r['name'] not in names and not matched:
                    continue
                seen['names'].add(r['name'])
                seen['patterns'].update(matched)
                seen['rows'] += 1
                if (r['binary'], r['name']) in touch:
                    seen['touched'].append((r['name'], r['binary']))
                r['scope'] = 'out:%d' % n
                r['_out'] = True
                break

    def finish(self):
        problems, report = [], []
        for n, (rule, names, pats, seen) in enumerate(self.rules, 1):
            where = 'scope rule %d' % n
            if not str(rule.get('reason', '')).strip():
                problems.append('%s has no reason' % where)
            if not names and not pats:
                problems.append('%s lists no names and no patterns' % where)
            if not rule.get('binaries'):
                problems.append('%s names no binaries' % where)
                continue
            for nm in sorted(names - seen['names']):
                problems.append('%s: name %s matches no function of its binaries' % (where, nm))
            for p in pats:
                if p not in seen['patterns']:
                    problems.append('%s: pattern %s matches no function of its binaries' % (where, p))
            for name, binary in seen['touched']:
                problems.append('%s excludes %s in %s, which reaches a register window, a token or an ioctl' %
                                (where, name, binary))
            report.append({'rule': n, 'binaries': ', '.join(rule['binaries']), 'rows': seen['rows'],
                           'reason': str(rule.get('reason', '')).strip()})
        return report, problems


def apply_scope(cfg, imgs, rows, touch):
    """ScopeRules over all rows at once: (rule report, problems)."""
    rules = ScopeRules(cfg, imgs)
    rules.mark(rows, touch)
    return rules.finish()


def file_images(rel, real, g):
    """[(label, member, data, firmware info)] of one file in scope."""
    with open(real, 'rb') as f:
        data = f.read()
    if g.get('layout'):
        # a segment with no load address is a linked ELF file, read through its headers
        return [('%s(%s)' % (rel, member), member, body, None if load is None else {'arch': g['arch'], 'load': load})
                for member, body, load in firmware_segments(g, rel, data)]
    if data[:8] == b'!<arch>\n':
        want = g.get('members')
        return [('%s(%s)' % (rel, name), name, body, None) for name, body in unpack_ar(data)
                if not want or any(fnmatch.fnmatch(name, w) for w in want)]
    return [(rel, '', data, None)]


def scope(cfg, keep_data=True):
    """The distinct images of every file in scope, each with the labels of its byte-identical copies.
    Without `keep_data` an image holds no bytes: image_bytes reads them again."""
    out = []
    by_sha = {}
    for rel, real, g in scope_files(cfg):
        for index, (label, member, data, fw) in enumerate(file_images(rel, real, g)):
            # the same bytes at another load address are different code
            h = hashlib.sha256(data).hexdigest()
            k = (h, fw['load'] if fw else None)
            if k in by_sha:
                by_sha[k]['copies'].append(label)
                continue
            e = {'label': label, 'path': rel, 'member': member, 'group': g, 'sha': h, 'copies': [],
                 'size': len(data), 'fw': fw, 'real': real, 'index': index}
            if keep_data:
                e['data'] = data
            by_sha[k] = e
            out.append(e)
    return out


def image_bytes(img, last):
    """The bytes of an image; `last` is a dict that keeps the one file read most recently."""
    if 'data' in img:
        return img['data']
    if last.get('path') != img['path']:
        last.update(path=img['path'], images=file_images(img['path'], img['real'], img['group']))
    return last['images'][img['index']][2]



# ===================================================================== ELF symbols

def elf_of(data):
    from elftools.elf.elffile import ELFFile

    class Elf(ELFFile):
        """Survives a section table that is cut off or has no readable name table (the unpacked IO6 PROM
        ELF): no sections, or unnamed ones with the symbol tables found by type."""

        def num_sections(self):
            # e_shnum 0 makes pyelftools read header 0, which must be inside the file too
            if self['e_shoff'] + max(self['e_shnum'], 1) * self['e_shentsize'] > self.stream_len:
                return 0
            n = super().num_sections()
            return n if self['e_shoff'] + n * self['e_shentsize'] <= self.stream_len else 0

        @property
        def has_section_names(self):
            return self._section_header_stringtable is not None

        def _get_section_name(self, header):
            return '' if self._section_header_stringtable is None else super()._get_section_name(header)

        def get_section_by_name(self, name):
            sec = super().get_section_by_name(name)
            kind = {'.symtab': 'SHT_SYMTAB', '.dynsym': 'SHT_DYNSYM'}.get(name)
            if sec is None and kind and self._section_header_stringtable is None:
                sec = next((s for s in self.iter_sections() if s['sh_type'] == kind), None)
            return sec
    return Elf(io.BytesIO(data))


def abi_of(elf):
    if elf['e_machine'] == 'EM_ARM':
        return 'arm'
    if elf.elfclass == 64:
        return 'n64'
    return 'n32' if elf.header['e_flags'] & 0x20 else 'o32'


def kind_of(data, elf):
    if elf is None:
        return 'data'
    t = elf.header['e_type']
    return {'ET_REL': 'object', 'ET_EXEC': 'executable', 'ET_DYN': 'shared-object'}.get(t, 'elf')


def mdebug_procs(elf, data):
    sec = elf.get_section_by_name('.mdebug')
    if sec is None:
        return []
    e = '<' if elf.little_endian else '>'
    d = sec.data()
    if len(d) < 96:
        return []
    h = struct.unpack(e + '2H23I', d[:96])
    cbpd, cbsym, cbss, ifd, cbfd = h[8], h[10], h[16], h[19], h[20]
    out = []
    try:
        for i in range(ifd):
            o = cbfd + 72 * i
            fd = struct.unpack(e + '10I2H', data[o:o + 44])
            issbase, isymbase, ipdfirst, cpd = fd[2], fd[4], fd[10], fd[11]
            for p in range(ipdfirst, ipdfirst + cpd):
                po = cbpd + 52 * p
                adr, isym = struct.unpack(e + 'Ii', data[po:po + 8])
                so = cbsym + 12 * (isymbase + isym)
                iss, value = struct.unpack(e + 'iI', data[so:so + 8])
                a = cbss + issbase + iss
                b = data.index(b'\0', a)
                name = data[a:b].decode('latin1')
                if name:
                    out.append((name, value))
    except (struct.error, ValueError):
        pass
    return out


def debug_funcnames(elf):
    sec = elf.get_section_by_name('.debug_funcnames')
    if sec is None:
        return []
    data = sec.data()
    names, pos = [], 0
    while pos + 14 <= len(data):
        ln, = struct.unpack('>I', data[pos:pos + 4])
        if ln == 0 or ln > len(data):
            break
        end = pos + 4 + ln
        p = pos + 14
        while p + 4 < end:
            off, = struct.unpack('>I', data[p:p + 4])
            if off == 0:
                break
            q = data.index(b'\0', p + 4)
            names.append(data[p + 4:q].decode('latin1'))
            p = q + 1
        pos = end
    return names


def dwarf_subprograms(path):
    dd = shutil.which(os.environ.get('DWARFDUMP', 'dwarfdump'))
    if not dd:
        return []
    with subprocess.Popen([dd, '-i', path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                          encoding='utf-8', errors='replace') as p:
        return parse_dwarf(line for chunk in p.stdout for line in chunk.splitlines())


def parse_dwarf(lines):
    out, cur = [], None
    for line in lines:
        if 'DW_TAG_' in line:
            if cur and cur.get('name') and 'lo' in cur:
                out.append((cur['name'], cur['lo'], cur.get('hi', 0)))
            cur = {} if 'DW_TAG_subprogram' in line else None
            continue
        if cur is None:
            continue
        m = re.match(r'\s+DW_AT_(name|low_pc|high_pc)\s+(\S+)', line)
        if m:
            k, v = m.groups()
            if k == 'name':
                cur['name'] = line.split(None, 1)[1].strip()
            elif k == 'low_pc':
                cur['lo'] = int(v, 16)
            else:
                cur['hi'] = int(v, 16) if v.startswith('0x') else 0
    if cur and cur.get('name') and 'lo' in cur:
        out.append((cur['name'], cur['lo'], cur.get('hi', 0)))
    return out


def functions_of(img, elf, path):
    """({name: [elf_section, address, size, sources, code_sha]}, info) for one image. code_sha is the
    first 12 hex digits of the hash of the function's bytes, empty when they are not known.

    A function's address comes from one source, chosen for the binary: the ELF symbol tables (.symtab,
    .dynsym) first, then the .mdebug procedure table for names the symbol tables lack, and DWARF only for
    names neither has, and only when DWARF can be trusted. DWARF is not trusted in a binary where any
    name has DWARF addresses that share none with the addresses the symbol tables give it (the library was
    relinked after the debug information was written): its addresses are then dropped and its names kept
    without one, except for a function that fills a section of its own (`_init` in .init), whose address
    is that section's start.
    info holds `address_source` (which sources gave this binary's addresses), `multi_unit` (names with
    several definitions at different addresses, one per compilation unit) and `shared_address` (names
    that share an address with another name)."""
    g = img['group']
    if g.get('string_names'):
        names = sorted({m.decode('latin1') for m in re.findall(g['string_names'].encode(), img['data'])})
        return {n: ['', 0, 0, {'strings'}, ''] for n in names}, {'address_source': 'strings', 'multi_unit': set(),
                                                                 'shared_address': set()}
    if elf is None:
        return {}, {'address_source': '', 'multi_unit': set(), 'shared_address': set()}
    funcs = {}
    execsec = {i for i, s in enumerate(elf.iter_sections()) if s['sh_flags'] & 4}

    def secname(idx):
        if isinstance(idx, int) and idx < elf.num_sections():
            return elf.get_section(idx).name
        return ''

    # every definition each source gives: source -> name -> [(address, size, elf_section)]
    defs = collections.defaultdict(lambda: collections.defaultdict(list))
    for sn, src in (('.symtab', 'symtab'), ('.dynsym', 'dynsym')):
        sec = elf.get_section_by_name(sn)
        if sec is None or not hasattr(sec, 'iter_symbols'):
            continue
        for s in sec.iter_symbols():
            t = s['st_info']['type']
            if not s.name or s['st_shndx'] in ('SHN_UNDEF', 'SHN_ABS', 'SHN_COMMON'):
                continue
            if t == 'STT_FUNC' or (t == 'STT_NOTYPE' and s['st_shndx'] in execsec and
                                   s['st_info']['bind'] == 'STB_GLOBAL'):
                defs[src][s.name].append((s['st_value'], s['st_size'], secname(s['st_shndx'])))
    for name, addr in mdebug_procs(elf, img['data']):
        defs['mdebug'][name].append((addr, 0, '.text'))
    for name in debug_funcnames(elf):
        defs['funcnames'][name].append((None, 0, ''))
    linked = elf['e_type'] != 'ET_REL'
    # executable sections by address, for naming the section a linked image's DWARF address falls in
    xsecs = sorted((s['sh_addr'], s['sh_addr'] + s['sh_size'], s.name) for i, s in enumerate(elf.iter_sections())
                   if i in execsec and s['sh_size'])

    def section_at(addr):
        return next((n for a, e, n in xsecs if a <= addr < e), '.text') if linked else '.text'

    if elf.get_section_by_name('.debug_info') is not None:
        for name, lo, hi in dwarf_subprograms(path):
            if not lo and linked:
                continue
            defs['dwarf'][name].append((lo, (hi - lo) if hi > lo else 0, section_at(lo)))
    symbols = collections.defaultdict(list)
    for src in ('symtab', 'dynsym'):
        for name, ds in defs[src].items():
            symbols[name] += ds
    sym_addrs = {n: {a for a, _, _ in ds if a is not None} for n, ds in symbols.items()}

    def stale_dwarf():
        # A name DWARF gives at several addresses (a static function of the same name in more than one
        # compilation unit) while the symbol tables give one of them is not stale: only a name whose DWARF
        # addresses and symbol addresses share none shows that the code moved after the debug information
        # was written.
        return any(da and sym_addrs.get(n) and not da & sym_addrs[n]
                   for n, da in ((n, {a for a, _, _ in ds if a is not None}) for n, ds in defs['dwarf'].items()))

    def anchored(d):
        # Where the code was moved after the debug information was written (a relink that reordered
        # .text), a DWARF address still holds for a function that fills a section of its own, such as
        # `_init` in .init or the lazy-binding stubs in .MIPS.stubs: those sections were not reordered, and
        # the address is the section's start.
        lo, size, sec = d
        s = elf.get_section_by_name(sec) if linked and sec != '.text' else None
        return s is not None and lo == s['sh_addr'] and lo + size <= s['sh_addr'] + s['sh_size'] + 16
    stale = stale_dwarf()
    # A library the linker reordered carries `.MIPS.Xlate`, which maps the addresses DWARF still holds to the
    # image's. The table is trusted only when, applied to every DWARF address, it leaves no name with DWARF
    # and symbol addresses that share none. An address it does not cover whole (the function does not lie
    # in one of its ranges) is left without one, and the row is address-unknown.
    translated = False
    xl = mips_xlate.of_elf(elf) if stale and linked else None
    if xl is not None:
        before = {n: list(ds) for n, ds in defs['dwarf'].items()}
        for n, ds in before.items():
            moved = []
            for d in ds:
                t = xl.translate(d[0], d[1]) if d[0] else None
                moved.append(d if anchored(d) else (t, d[1], section_at(t)) if t is not None else (None, 0, ''))
            defs['dwarf'][n] = moved
        if stale_dwarf():
            defs['dwarf'].clear()
            defs['dwarf'].update(before)
        else:
            stale, translated = False, True
    names = set()
    for src in defs:
        names |= set(defs[src])

    used, multi = set(), set()
    for name in names:
        tiers = [('symtab' if name in defs['symtab'] else 'dynsym', symbols.get(name, [])),
                 ('mdebug', defs['mdebug'].get(name, [])),
                 ('dwarf', [d for d in defs['dwarf'].get(name, []) if not stale or anchored(d)])]
        src, ds = next(((sr, [d for d in dd if d[0] is not None]) for sr, dd in tiers if any(d[0] is not None for d in dd)), ('', []))
        srcs = {sr for sr in defs if name in defs[sr] and not (stale and sr == 'dwarf' and ds and src != 'dwarf')}
        if ds:
            used.add(src)
            # the lowest definition, as the one row of the name; several at different addresses means
            # the name is defined in more than one compilation unit
            addr, size, sec = min(ds, key=lambda d: (d[0], d[1]))
            size = size or next((d[1] for d in sorted(ds) if d[0] == addr and d[1]), 0)
            if len({d[0] for d in ds}) > 1:
                multi.add(name)
        else:
            addr, size, sec = None, 0, ''
        funcs[name] = [sec, addr, size, srcs]
    at = collections.defaultdict(set)
    for name, e in funcs.items():
        if e[1] is not None:
            at[(e[0], e[1])].add(name)
    shared = {n for ns in at.values() if len(ns) > 1 for n in ns}
    label = '+'.join(x for x in ('symtab', 'dynsym', 'mdebug', 'dwarf') if x in used) or 'none'
    if translated:
        label += ' (dwarf addresses translated through .MIPS.Xlate)'
    elif stale:
        label += ' (dwarf addresses stale, dropped%s)' % (' except sections of their own' if 'dwarf' in used else '')
    # a missing size runs to the next function of the same section; with no name table every section is ''
    named = getattr(elf, 'has_section_names', True)
    by = collections.defaultdict(list)
    for name, e in funcs.items():
        if e[1] is not None:
            by[e[0]].append(e[1])
    ends = {}
    for sec in by:
        by[sec] = sorted(set(by[sec]))
        s = elf.get_section_by_name(sec) if sec else None
        ends[sec] = (s['sh_addr'] + s['sh_size']) if s is not None else None
    for name, e in funcs.items():
        if not e[2] and e[1] is not None and (e[0] or named):
            a = by[e[0]]
            i = bisect.bisect_right(a, e[1])
            nxt = a[i] if i < len(a) else ends.get(e[0])
            if nxt and nxt > e[1]:
                e[2] = nxt - e[1]
    secdata = {}
    segs = None
    for name, e in funcs.items():
        sha = ''
        sec = elf.get_section_by_name(e[0]) if e[0] else None
        if sec is not None and e[2] and sec['sh_type'] != 'SHT_NOBITS':
            if e[0] not in secdata:
                secdata[e[0]] = sec.data()
            off = e[1] - sec['sh_addr']
            if 0 <= off and off + e[2] <= len(secdata[e[0]]):
                sha = hashlib.sha256(secdata[e[0]][off:off + e[2]]).hexdigest()[:12]
        elif sec is None and e[1] is not None and e[2]:
            # no section headers: find the loadable segment that holds the address
            if segs is None:
                segs = [(sg['p_vaddr'], sg['p_filesz'], sg.data()) for sg in elf.iter_segments()
                        if sg['p_type'] == 'PT_LOAD']
            for va, fsz, data in segs:
                if va <= e[1] and e[1] + e[2] <= va + fsz:
                    sha = hashlib.sha256(data[e[1] - va:e[1] - va + e[2]]).hexdigest()[:12]
                    break
        e.append(sha)
    return funcs, {'address_source': label, 'multi_unit': multi, 'shared_address': shared}



# ===================================================================== disassembly

INSN = re.compile(r'^\s*([0-9a-f]+):\t(\S+)\t?(.*)$')
FUNC = re.compile(r'^([0-9a-f]+) <(.+)>:$')
RELOC = re.compile(r'^\s*([0-9a-f]+): (R_MIPS\w*)\s+(\S+)\s*$')
REG = re.compile(r'^\$(\d+)$')
MEMOP = re.compile(r'^(-?(?:0x)?[0-9a-fA-F]+)\(\$(\d+)\)$')
LOADS = {'lb': 1, 'lbu': 1, 'lh': 2, 'lhu': 2, 'lw': 4, 'lwu': 4, 'ld': 8, 'll': 4, 'lld': 8,
         'lwl': 4, 'lwr': 4, 'ldl': 8, 'ldr': 8, 'lwc1': 4, 'ldc1': 8, 'lwc2': 4, 'ldc2': 8,
         'lwxc1': 4, 'ldxc1': 8}
STORES = {'sb': 1, 'sh': 2, 'sw': 4, 'sd': 8, 'sc': 4, 'scd': 8, 'swl': 4, 'swr': 4, 'sdl': 8, 'sdr': 8,
          'swc1': 4, 'sdc1': 8, 'swc2': 4, 'sdc2': 8, 'swxc1': 4, 'sdxc1': 8}
FPMEM = {'lwc1', 'ldc1', 'lwc2', 'ldc2', 'lwxc1', 'ldxc1'}
CALLS = {'jal', 'jalr', 'bal', 'bgezal', 'bltzal', 'bgezall', 'bltzall', 'jalx'}
LIKELY = {'beql', 'bnel', 'blezl', 'bgtzl', 'bltzl', 'bgezl', 'bc1tl', 'bc1fl', 'bc0tl', 'bc0fl',
          'bc2tl', 'bc2fl', 'bgezall', 'bltzall'}
NO_DEST = set('''mult multu dmult dmultu div divu ddiv ddivu madd maddu msub msubu mtc0 dmtc0 mtc1 dmtc1 ctc1
mtc2 dmtc2 ctc2 mthi mtlo nop sync break syscall cache teq tne tlt tltu tge tgeu teqi tnei tlti tltiu tgei
tgeiu tlbwi tlbwr tlbp tlbr eret pref prefx ssnop deret wait c.f c.un c.eq c.ueq c.olt c.ult c.ole c.ule
c.sf c.ngle c.seq c.ngl c.lt c.nge c.le c.ngt'''.split())
PTR_STEPS = {'addiu', 'daddiu', 'addu', 'daddu', 'or'}
CALLER_SAVED = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 24, 25, 31]
ARG_REGS = (4, 5, 6, 7, 8, 9, 10, 11)


def is_branch(mn):
    return mn in ('j', 'jr', 'jal', 'jalr', 'jalx', 'jr.hb', 'jalr.hb') or \
        (mn.startswith('b') and mn not in ('break',))


def run_objdump(path):
    """[(name, [(addr, mnemonic, [operands], reloc)])] in address order."""
    cmd = [toolchain_objdump(), '-d', '-r', '-w', '-M', 'no-aliases,gpr-names=numeric', '--no-show-raw-insn', path]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                          encoding='utf-8', errors='replace') as p:
        return parse_objdump(p.stdout)


def parse_objdump(lines):
    funcs, cur = [], None
    last = None
    for ln in lines:
        ln = ln.rstrip('\n')
        m = FUNC.match(ln)
        if m:
            cur = [m.group(2), []]
            funcs.append(cur)
            last = None
            continue
        m = RELOC.match(ln)
        if m:
            if last is not None and last[3] is None and m.group(2) != 'R_MIPS_NONE' and \
                    int(m.group(1), 16) == last[0]:
                last[3] = parse_reloc(m.group(2), m.group(3))
            continue
        m = INSN.match(ln)
        if not m:
            continue
        rest = m.group(3).split('\t')
        opstr = rest[0]
        sym = None
        mm = re.search(r'<([^>+]+)(?:\+0x[0-9a-f]+)?>', opstr)
        if mm:
            sym = mm.group(1)
        opstr = re.sub(r'\s*<[^>]*>', '', opstr).split('#')[0].strip()
        rel = None
        if len(rest) >= 3:
            r = re.match(r'\s*[0-9a-f]+: (R_MIPS\w*)$', rest[1])
            if r and r.group(1) != 'R_MIPS_NONE':
                rel = parse_reloc(r.group(1), rest[2].strip())
        ops = [sys.intern(o.strip()) for o in opstr.split(',')] if opstr else []
        last = [int(m.group(1), 16), sys.intern(m.group(2)), ops, rel, sym and sys.intern(sym)]
        if cur is None:
            cur = ['', []]
            funcs.append(cur)
        cur[1].append(last)
    return funcs


def split_runs(runs, table):
    """objdump's runs cut at the function boundaries of the image's function table ({name: [section,
    address, size, ...]}, from functions_of). objdump labels only the symbols it reads, so in a stripped
    image a static routine's code runs on under the last exported label before it, and its register
    accesses would be credited to that routine. A run is cut where a known function starts and where the
    labelled function's size ends; code past the end that no table names becomes a run of its own, named
    by its address (`routine@0x...`). A boundary that a branch of the run reaches is not cut: the code past
    it is a tail the routine shares and enters with its registers live, as compilers emit for a common
    slow path, so its accesses keep the routine's state."""
    starts, ends = {}, {}
    for name, e in sorted(table.items()):
        if e[1] is not None:
            starts.setdefault(e[1], name)
            if e[2]:
                ends[name] = e[1] + e[2]
    out = []
    for name, insns in runs:
        cur = [name, []]
        end = ends.get(name) if insns and table.get(name, [None, None])[1] == insns[0][0] else None
        reached = {branch_target(i) for i in insns if is_branch(i[1]) and i[1] not in CALLS}
        for ins in insns:
            a = ins[0]
            if cur[1] and a in reached and (a in starts or (end is not None and a >= end)):
                end = ends.get(starts[a]) if a in starts else None
            elif cur[1] and a in starts and starts[a] != cur[0]:
                out.append(cur)
                cur = [starts[a], []]
                end = ends.get(cur[0])
            elif cur[1] and end is not None and a >= end:
                out.append(cur)
                cur = ['routine@0x%x' % a, []]
                end = None
            cur[1].append(ins)
        out.append(cur)
    return out


def parse_reloc(rtype, target):
    m = re.match(r'^(.*?)(?:([+-])0x([0-9a-f]+))?$', target)
    name = m.group(1)
    add = int(m.group(3), 16) * (-1 if m.group(2) == '-' else 1) if m.group(3) else 0
    return (rtype, name, add)


class ImageInfo:
    """What the replay needs from the ELF image: GOT, stubs, constant memory, gp0."""

    def __init__(self, elf, gp_sections=None):
        self.elf = elf
        self.rel = elf.header['e_type'] == 'ET_REL'
        self.got_names = {}
        self.got_local = {}
        self.stubs = {}
        self.ro = []        # (lo, hi, data) read-only sections by address (linked images)
        self.secdata = {}   # name -> data (relocatable images)
        self.gp0 = 0
        # (lo, hi, data) of the small-data sections of a linked image with no GOT: the compiler's literal
        # pool, read through gp. Only the sections the config's gp_literals rule names.
        self.gp_lit = []
        self.gp_sections = gp_sections or ()
        self.gsz = 8 if elf.elfclass == 64 else 4
        try:
            self.load()
        except Exception:
            pass

    def load(self):
        e = self.elf
        for s in e.iter_sections():
            name = s.name
            ro = (s['sh_flags'] & 2) and not (s['sh_flags'] & 1) and s['sh_type'] == 'SHT_PROGBITS' \
                and not (s['sh_flags'] & 4)
            if ro:
                if self.rel:
                    self.secdata[name] = s.data()
                elif s['sh_addr']:
                    self.ro.append((s['sh_addr'], s['sh_addr'] + s['sh_size'], s.data()))
        self.ro.sort()
        if self.rel or self.gp_sections:
            self.load_gp()
        if self.gp_sections and not self.rel:
            for s in e.iter_sections():
                if s.name in self.gp_sections and s['sh_type'] == 'SHT_PROGBITS' and s['sh_addr']:
                    self.gp_lit.append((s['sh_addr'], s['sh_addr'] + s['sh_size'], s.data()))
            self.gp_lit.sort()
        if self.rel:
            return
        dyn = e.get_section_by_name('.dynamic')
        dsym = e.get_section_by_name('.dynsym')
        if dyn is None or dsym is None:
            return
        tags = {}
        for t in dyn.iter_tags():
            tags[t.entry.d_tag] = t.entry.d_val
        names = [s.name for s in dsym.iter_symbols()]
        if 'DT_PLTGOT' in tags and 'DT_MIPS_LOCAL_GOTNO' in tags and 'DT_MIPS_GOTSYM' in tags:
            gotaddr, local, gotsym = tags['DT_PLTGOT'], tags['DT_MIPS_LOCAL_GOTNO'], tags['DT_MIPS_GOTSYM']
            gotdata = None
            for s in e.iter_sections():
                if s['sh_addr'] == gotaddr and s['sh_type'] == 'SHT_PROGBITS':
                    gotdata = s.data()
            fmt = '>Q' if self.gsz == 8 else '>I'
            n = (len(gotdata) // self.gsz) if gotdata else 0
            for i in range(n):
                off = i * self.gsz - 0x7ff0
                if i >= local:
                    k = gotsym + i - local
                    if k < len(names):
                        self.got_names[off] = names[k]
                else:
                    self.got_local[off] = struct.unpack(fmt, gotdata[i * self.gsz:(i + 1) * self.gsz])[0]
        sec = e.get_section_by_name('.MIPS.stubs')
        if sec is not None:
            d = sec.data()
            base = sec['sh_addr']
            for off in range(0, len(d) - 3, 4):
                w, = struct.unpack('>I', d[off:off + 4])
                if (w >> 16) in (0x2418, 0x6418) and (w & 0xffff) < len(names):
                    self.stubs[base + off - 12] = names[w & 0xffff]

    def load_gp(self):
        """gp0 from the register-information record: .reginfo, or the .MIPS.options entry of kind 1."""
        e = self.elf
        ri = e.get_section_by_name('.reginfo')
        if ri is not None and len(ri.data()) >= 24:
            self.gp0 = struct.unpack('>i', ri.data()[20:24])[0]
        op = e.get_section_by_name('.MIPS.options')
        if op is not None:
            d = op.data()
            p = 0
            while p + 8 <= len(d):
                kind, size = d[p], d[p + 1]
                if size == 0:
                    break
                if kind == 1:
                    if e.elfclass == 64 and size >= 40:
                        self.gp0 = struct.unpack('>q', d[p + 32:p + 40])[0]
                    elif size >= 32:
                        self.gp0 = struct.unpack('>i', d[p + 28:p + 32])[0]
                p += size

    def read_gp(self, disp, width):
        """The constant a linked image keeps at gp + disp in a configured small-data section, or None."""
        addr = (self.gp0 + disp) & ((1 << 64) - 1)
        i = bisect.bisect_right(self.gp_lit, (addr, float('inf'), b'')) - 1
        if i >= 0:
            lo, hi, d = self.gp_lit[i]
            if lo <= addr and addr + width <= hi:
                return int.from_bytes(d[addr - lo:addr - lo + width], 'big', signed=True)
        return None

    def read(self, addr, width):
        i = bisect.bisect_right(self.ro, (addr, float('inf'), b'')) - 1
        if i >= 0:
            lo, hi, d = self.ro[i]
            if lo <= addr and addr + width <= hi:
                return int.from_bytes(d[addr - lo:addr - lo + width], 'big', signed=True)
        return None

    def read_sec(self, name, off, width):
        d = self.secdata.get(name)
        if d is not None and 0 <= off and off + width <= len(d):
            return int.from_bytes(d[off:off + width], 'big', signed=True)
        return None



# ===================================================================== replay

class Model:
    """The family's windows, base-pointer sources, sinks and decoders, from the config."""

    def __init__(self, cfg):
        self.windows = {}
        for w in cfg.get('windows', []):
            w = dict(w)
            w['size'] = num(w.get('size', 1 << 40))
            w['regions'] = [dict(r, lo=num(r['lo']), hi=num(r['hi'])) for r in w.get('regions', [])]
            self.windows[w['name']] = w
        self.bases = cfg.get('bases', [])
        self.accessors = cfg.get('accessors', [])
        self.aliases = [dict(a, lo=num(a['lo']), hi=num(a['hi']), bit=num(a['bit']))
                        for a in cfg.get('aliases', [])]
        self.decoders = cfg.get('decoders', [])
        self.packets = [packet_rule(r, cfg) for r in cfg.get('packets', [])]
        tk = cfg.get('tokens', {})
        self.sinks = [s for s in tk.get('sources', []) if s['type'] == 'stores']
        self.families = tk.get('families', [])
        io_ = cfg.get('ioctls', {})
        self.ioctl_send = io_.get('send_functions', [])
        self.ioctl_ranges = [(num(a), num(b)) for a, b in io_.get('ranges', [])]
        self.ioctl_const = io_.get('constants')
        self.ioctl_compare = [d for d in io_.get('dispatchers', []) if d['type'] == 'compare']

    def region(self, win, off):
        w = self.windows[win]
        for r in w['regions']:
            if r['lo'] <= off < r['hi']:
                return r['name']
        return win

    def family(self, w):
        for f in self.families:
            if all(cond_ok(c, w) for c in f['when']):
                return f
        return None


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


def translate(cfgb, v):
    """Physical address of a kernel-segment or XKPHYS constant, if the rule asks for it."""
    v &= (1 << 64) - 1
    if not cfgb.get('translate'):
        return v
    hi32 = v >> 32
    if hi32 == 0xffffffff and (v & 0xe0000000) in (0x80000000, 0xa0000000):
        return v & 0x1fffffff
    if v >> 62 == 2:
        return v & 0xffffffffff
    if hi32 == 0 and (v & 0xe0000000) in (0x80000000, 0xa0000000):
        return v & 0x1fffffff
    return v


class Unit:
    """Replay of every function of one file in scope (an archive's members together)."""

    def __init__(self, model, cfg, images):
        self.m = model
        self.cfg = cfg
        self.images = images
        self.out_mmio = {}
        self.unresolved = collections.Counter()
        self.sites = collections.Counter()
        self.tokens = {}
        self.ioctl = {}
        self.touch = set()
        self.recording = False
        self.mode = 'record'
        self.shadow = {}
        self.pk_cands, self.pk_pos, self.pk_end = [], collections.defaultdict(set), {}
        self.pk_const = collections.defaultdict(dict)

    # ------------------------------------------------------------ helpers

    def applies(self, rule, img, func=None):
        bins = rule.get('binaries')
        if bins and not (globs_match(img['label'], bins) or globs_match(img['path'], bins)):
            return False
        fns = rule.get('functions')
        if fns and func is not None and not any(re.fullmatch(f, func) for f in fns):
            return False
        return True

    def run(self):
        # parse every image once
        self.code = []
        for img in self.images:
            # the replay reads MIPS: an ELF of another machine has function rows and no register accesses
            if img['elf'] is None or img['elf']['e_machine'] != 'EM_MIPS' or img['group'].get('scan') is False:
                continue
            lits = [sec for r in self.cfg.get('gp_literals', []) if self.applies(r, img) for sec in r['sections']]
            info = ImageInfo(img['elf'], lits)
            funcs = split_runs(run_objdump(img['tmp']), img.get('functab', {}))
            self.code.append((img, info, funcs))
        # the routine each run starts, by address: a call into a routine objdump did not label names the
        # routine, not the label before it
        self.entry_names = {id(img): {insns[0][0]: name for name, insns in funcs if name and insns}
                            for img, info, funcs in self.code}
        defined = collections.defaultdict(list)
        for k, (img, info, funcs) in enumerate(self.code):
            for j, (name, insns) in enumerate(funcs):
                if name:
                    defined[name].append((k, j))
        self.defined = defined
        seeds_arg, seeds_ret = {}, {}
        for p in range(4):
            self.calls = collections.defaultdict(list)
            self.rets = collections.defaultdict(list)
            self.reset()
            for k, (img, info, funcs) in enumerate(self.code):
                for j, (name, insns) in enumerate(funcs):
                    self.replay(img, info, name, insns, seeds_arg.get((k, j), {}), seeds_ret)
            na, nr = self.derive_seeds()
            if na == seeds_arg and nr == seeds_ret:
                break
            seeds_arg, seeds_ret = na, nr
        return self

    def firmware(self, img, path):
        """Register accesses of a flat firmware image. Each candidate routine entry (firmware_entries) is
        followed to the routine's reachable instructions. A load or store whose address is a constant inside
        a configured window is a site of that window. So is one whose base is a constant inside a window
        and whose index is not known (`d(An,Dn)`, PowerPC rA + rB): its offset is the base's, and the access
        is marked `indexed`. A routine that reaches a window not marked `memory` is returned as a function
        row, so the functions table lists the routines that touch registers, not every routine that touches
        RAM or flash. Stack traffic and addresses that depend on a value loaded from memory are not sites.
        An ENTRY_ONLY architecture has no replay: every routine found is a row."""
        fw = img['fw']
        arch, base, body = fw['arch'], fw['load'], img['data']
        entries = firmware_entries(arch, body, base)
        addrs = sorted(entries)
        if arch in ENTRY_ONLY:
            return {'sub_%x' % a: ['', a, e - a, {entries[a]}, hashlib.sha256(body[a - base:e - base]).hexdigest()[:12]]
                    for a, e in zip(addrs, addrs[1:] + [base + len(body)])}
        import hostfacts
        himg = hostfacts.FirmwareImage(path, arch, base)
        self.img = img
        funcs, failed = {}, 0
        self.recording = True
        for i, a in enumerate(addrs):
            end = addrs[i + 1] if i + 1 < len(addrs) else base + len(body)
            try:
                sheet = hostfacts.FirmwareRoutine(himg, '', a, end - a, 'given').facts(False)
            except Exception:
                failed += 1
                continue
            self.fname = name = 'sub_%x' % a
            hardware = False
            for acc in sheet['accesses']:
                if acc.get('implicit'):
                    continue
                if 'absolute' in acc:
                    at, how, note = window_at(self.m, int(acc['absolute'], 16)), 'constant address', ''
                elif acc.get('indexed'):
                    # a known base register plus an index that is not known: the site is the base's offset
                    # and the row says an index follows. In a memory window that is a table lookup, not a
                    # register, so only a window that is not memory takes one.
                    at, how, note = window_at(self.m, int(acc['index_base'], 16)), 'constant base, unknown index', 'indexed'
                    if at is not None and self.m.windows[at[0]].get('memory'):
                        at = None
                else:
                    continue
                if at is None:
                    continue
                self.sites[img['label']] += 1
                self.record(at[0], at[1], 'r' if acc['kind'] == 'load' else 'w', acc['width'], how, a, False, note)
                hardware = hardware or not self.m.windows[at[0]].get('memory')
            if hardware:
                code = hashlib.sha256(body[a - base:end - base]).hexdigest()[:12]
                funcs[name] = ['', a, end - a, {entries[a]}, code]
        if failed:
            print('%s: %d of %d candidate routines could not be read' % (img['label'], failed, len(addrs)),
                  file=sys.stderr)
        return funcs

    def reset(self):
        self.out_mmio, self.tokens, self.ioctl, self.touch = {}, {}, {}, set()
        self.unresolved, self.sites = collections.Counter(), collections.Counter()

    def derive_seeds(self):
        na = {}
        for callee, sites in sorted(self.calls.items()):
            targets = self.defined.get(callee)
            if not targets:
                continue
            seed = {}
            for r in ARG_REGS:
                vals = [s.get(r) for s in sites]
                if vals and all(v and v[0] == 'w' for v in vals) and len({v[1] for v in vals}) == 1:
                    offs = {v[2] for v in vals}
                    seed[r] = ('w', vals[0][1], offs.pop() if len(offs) == 1 else None, 'caller argument')
            if seed:
                for t in targets:
                    na[t] = seed
        nr = {}
        for name, vals in sorted(self.rets.items()):
            if vals and all(v and v[0] == 'w' for v in vals) and len({v[1] for v in vals}) == 1:
                offs = {v[2] for v in vals}
                nr[name] = ('w', vals[0][1], offs.pop() if len(offs) == 1 else None, 'callee return')
        return na, nr

    # ------------------------------------------------------------ the replay

    def replay(self, img, info, fname, insns, seed, seeds_ret):
        """Data flow over the function's basic blocks to a fixed point, then one recording pass.
        A register or stack slot keeps a value at a join only when every path into it agrees."""
        m = self.m
        entry = {}
        for b in m.bases:
            if b['type'] == 'argument' and self.applies(b, img) and re.fullmatch(b['function'], fname or ''):
                entry[int(b['reg'])] = ('w', b['window'], num(b.get('offset', 0)), b.get('label', 'argument'))
        entry.update(seed)
        self.img, self.info, self.fname = img, info, fname
        self.compare_rules = [d for d in m.ioctl_compare
                              if self.applies(d, img) and re.search(d['functions'], fname or '')]
        n = len(insns)
        if not n:
            return
        self.pk_cands, self.pk_pos, self.pk_end = [], collections.defaultdict(set), {}
        self.pk_const = collections.defaultdict(dict)
        index = {ins[0]: i for i, ins in enumerate(insns)}
        leaders = {0}
        for i, ins in enumerate(insns):
            mn = ins[1]
            if is_branch(mn) and mn not in CALLS:
                leaders.add(i + 2)
                t = branch_target(ins)
                if t is not None and t in index:
                    leaders.add(index[t])
        starts = sorted(x for x in leaders if x < n)
        blocks = []
        for k, st in enumerate(starts):
            blocks.append((st, starts[k + 1] if k + 1 < len(starts) else n))
        bindex = {st: k for k, (st, en) in enumerate(blocks)}
        preds = collections.defaultdict(int)
        edges = []
        for k, (st, en) in enumerate(blocks):
            for succ, _ in self.block_succ(insns, index, bindex, st, en, None):
                preds[succ] += 1
                edges.append((k, succ))
        IN = [None] * len(blocks)
        IN[0] = dict(entry)
        FIRST = [None] * len(blocks)
        FIRST[0] = dict(entry)
        for k in range(1, len(blocks)):
            st, en = blocks[k]
            if not preds[k] and not (en - st == 1 and not is_branch(insns[st][1])):
                # unreached, so a switch target or dead code. A lone instruction nothing reaches is
                # a nop pad or a copy of a branch's delay slot placed before its target; it would
                # feed an empty state into the block after it and lose every window base there
                IN[k] = {}
        self.recording = False
        work = sorted(k for k in range(len(blocks)) if IN[k] is not None)
        queued = set(work)
        rounds = 0
        while work and rounds < 50 * len(blocks):
            rounds += 1
            k = work.pop(0)
            queued.discard(k)
            st, en = blocks[k]
            for succ, state in self.block_succ(insns, index, bindex, st, en, dict(IN[k]), seeds_ret):
                old = IN[succ]
                if old is None:
                    new = dict(state)
                    FIRST[succ] = dict(state)
                else:
                    new = {}
                    for q, v in old.items():
                        mv = meet(v, state.get(q))
                        if mv is not None:
                            new[q] = mv
                if new != old:
                    IN[succ] = new
                    if succ not in queued:
                        queued.add(succ)
                        bisect.insort(work, succ)
        # The first pass into a loop gives the offsets of its first iteration: an access the
        # converged state cannot place uses them, and still counts as unresolved.
        self.recording = True
        self.mode = 'shadow'
        self.shadow = collections.defaultdict(list)
        for k, (st, en) in enumerate(blocks):
            if FIRST[k] is not None and FIRST[k] != IN[k]:
                for _ in self.block_succ(insns, index, bindex, st, en, dict(FIRST[k]), seeds_ret):
                    pass
        self.mode = 'record'
        self.first_stores = collections.defaultdict(list)
        for k, (st, en) in enumerate(blocks):
            self.cur_block = k
            for _ in self.block_succ(insns, index, bindex, st, en, dict(IN[k] or {}), seeds_ret):
                pass
        self.first_stores_flush(len(blocks), edges)
        self.packets_flush()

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

    def block_succ(self, insns, index, bindex, st, en, regs, seeds_ret=None):
        """Run one block; yield (successor block, state on that edge). With regs None, only
        the successors."""
        i = st
        while i < en:
            addr, mn, ops, rel, sym = insns[i]
            if regs is not None and self.recording and self.mode == 'record' and self.compare_rules:
                self.compare(mn, ops, addr, self.compare_rules)
            if not is_branch(mn):
                if regs is not None:
                    self.step(regs, addr, mn, ops, rel, seeds_ret)
                i += 1
                continue
            likely = mn in LIKELY
            pre = dict(regs) if (likely and regs is not None) else None
            callee = self.callee(mn, ops, rel, sym, regs) if (mn in CALLS and regs is not None) else None
            if i + 1 < len(insns) and regs is not None:
                s = insns[i + 1]
                if self.recording and self.mode == 'record' and self.compare_rules:
                    self.compare(s[1], s[2], s[0], self.compare_rules)
                self.step(regs, s[0], s[1], s[2], s[3], seeds_ret)
            nxt = bindex.get(i + 2)
            if mn in CALLS:
                if regs is not None:
                    self.after_call(regs, callee, addr, seeds_ret)
                i += 2
                continue
            if mn in ('jr', 'jr.hb'):
                if regs is not None and self.recording and self.mode == 'record' and ops and ops[0] == '$31':
                    self.rets[self.fname].append(regs.get(2))
                return
            t = branch_target(insns[i])
            tb = bindex.get(index.get(t)) if t is not None else None
            uncond = mn == 'j' or (mn == 'beq' and ops[:2] == ['$0', '$0']) or (mn in ('bgez', 'bgezl') and ops[:1] == ['$0'])
            if tb is not None:
                yield tb, regs
            if not uncond and nxt is not None:
                yield nxt, (pre if likely else regs)
            return
        nxt = bindex.get(en)
        if nxt is not None:
            yield nxt, regs

    def callee(self, mn, ops, rel, sym, regs):
        if rel and rel[0] in ('R_MIPS_26', 'R_MIPS_CALL16', 'R_MIPS_JALR', 'R_MIPS_PC16'):
            return rel[1]
        if mn in ('jalr', 'jalr.hb'):
            r = REG.match(ops[-1]) if ops else None
            v = regs.get(int(r.group(1))) if r else None
            if v and v[0] == 's':
                return v[1]
            return None
        if ops:
            try:
                t = int(ops[-1], 16)
            except ValueError:
                return sym
            if t in self.info.stubs:
                return self.info.stubs[t]
            if t in self.entry_names.get(id(self.img), {}):
                return self.entry_names[id(self.img)][t]
        if sym and not sym.startswith('.'):
            return sym
        return None

    def after_call(self, regs, callee, addr, seeds_ret):
        m = self.m
        if callee:
            if self.recording and self.mode == 'record':
                self.calls[callee].append({r: regs.get(r) for r in ARG_REGS})
            for a in m.accessors:
                if a['function'] == callee and self.applies(a, self.img):
                    v = regs.get(int(a['address_reg']))
                    val = regs.get(int(a['value_reg'])) if 'value_reg' in a else None
                    self.access(v, 0, a['access'], int(a.get('width', 4)), addr, val,
                                'accessor ' + callee, force=True)
            if callee in m.ioctl_send:
                v = regs.get(5)
                if v and v[0] == 'c':
                    c = v[1] & 0xffffffff
                    if any(lo <= c <= hi for lo, hi in m.ioctl_ranges):
                        self.note_ioctl(c, 'sent', addr)
        for r in CALLER_SAVED:
            regs.pop(r, None)
            regs.pop(('pp', r), None)
        if callee and callee in seeds_ret:
            regs[2] = seeds_ret[callee]
        for b in m.bases:
            if b['type'] == 'return' and callee and re.fullmatch(b['function'], callee) and \
                    self.applies(b, self.img):
                # a null offset says the routine returns a pointer into the window at an offset the caller
                # chose (a mapping routine's address argument): later accesses count as unresolved
                off = b.get('offset', 0)
                regs[2] = ('w', b['window'], None if off is None else num(off), b.get('label', 'return of ' + callee))

    def compare(self, mn, ops, addr, rules):
        if len(ops) != 3:
            return
        role = None
        if mn in ('addiu', 'daddiu', 'ori') and ops[1] == '$0':
            role = 'handled'
        elif mn in ('sltiu', 'slti'):
            role = 'boundary'
        if role is None:
            return
        try:
            v = num(ops[2]) & 0xffff
        except ValueError:
            return
        for d in rules:
            lo, hi = num(d['range'][0]), num(d['range'][1])
            if lo <= v <= hi:
                self.note_ioctl(v, role, addr)

    def note_ioctl(self, v, role, addr):
        if not self.recording or self.mode == 'shadow':
            return
        e = self.ioctl.setdefault(v, {'roles': set(), 'funcs': set(), 'bins': set(), 'ex': None})
        e['roles'].add(role)
        self.touch.add((self.img['label'], self.fname))
        e['funcs'].add(self.fname)
        e['bins'].add(self.img['label'])
        ex = '%s:%s' % (self.img['label'], self.fname)
        if e['ex'] is None or ex < e['ex']:
            e['ex'] = ex

    def const(self, v, addr):
        if not self.recording or self.mode == 'shadow':
            return
        c = self.m.ioctl_const
        if c and self.applies(c, self.img):
            w = v & 0xffffffff
            if w & num(c['mask']) == num(c['value']):
                self.note_ioctl(w, 'constant', addr)

    def classify(self, v, computed=False):
        """(window, offset, rule) of a constant address, or None. A computed address (a constant
        plus an unknown) counts only for rules that say the constant can only be an address."""
        for b in self.m.bases:
            if b['type'] != 'constant' or not self.applies(b, self.img):
                continue
            if computed and not b.get('computed'):
                continue
            p = translate(b, v)
            lo, hi = num(b['lo']), num(b['hi'])
            if lo <= p < hi:
                return b['window'], p - lo + num(b.get('offset', 0)), b.get('label', 'constant address')
        return None

    def access(self, base, disp, acc, width, addr, value, how=None, force=False):
        """Record a load or store whose address is base + disp."""
        if not self.recording:
            return
        if base is None:
            if force:
                self.unres('unknown window')
            return
        if base[0] == 'w':
            win, off, ev = base[1], base[2], how or base[3]
            if off is None:
                if self.mode == 'shadow':
                    return
                self.unres(win)
                for args in self.shadow.get(addr, ()):
                    self.place(*args)
                return
            off += disp
        elif base[0] == 'c':
            c = self.classify(base[1] + disp)
            if c is None:
                if force:
                    self.unres('unknown window')
                return
            win, off, ev = c
            if how:
                ev = how
        elif base[0] == 'cu':
            c = self.classify(base[1] + disp, computed=True)
            if c is not None:
                self.unres(c[0])
            elif force:
                self.unres('unknown window')
            return
        else:
            if force:
                self.unres('unknown window')
            return
        if self.mode == 'shadow':
            self.shadow[addr].append((win, off, acc, width, addr, value, ev))
            return
        self.place(win, off, acc, width, addr, value, ev)

    def unres(self, win):
        if self.mode != 'shadow':
            self.unresolved[(self.img['label'], win)] += 1
            self.touch.add((self.img['label'], self.fname))

    def place(self, win, off, acc, width, addr, value, ev):
        w = self.m.windows.get(win)
        if w is None or not (0 <= off < w['size']):
            return
        alias = False
        for a in self.m.aliases:
            if a['window'] == win and a['lo'] <= off < a['hi'] and off & a['bit']:
                off &= ~a['bit']
                alias = True
        self.sites[self.img['label']] += 1
        if value is not None and acc == 'w' and value[0] in ('c', 'k'):
            self.sink(win, off, value, width, addr)
        for d in self.m.decoders:
            if d['window'] != win:
                continue
            if d['type'] == 'stride' and num(d['lo']) <= off < num(d['hi']):
                idx = (off - num(d['lo'])) // int(d['stride'])
                part = (off - num(d['lo'])) % int(d['stride'])
                self.record(d['to_window'], idx, acc, width, ev, addr, alias,
                            d.get('label', 'stride window') + (' +%d' % part if part else ''))
                return
            if d['type'] == 'port-field' and off == num(d['offset']) and acc == 'w' and value and value[0] == 'c':
                v = value[1] & ((1 << 64) - 1)
                word = v >> 32 if width == 8 else v & 0xffffffff
                if all(cond_ok(c, word) for c in d['when']):
                    f = d['field']
                    self.record(d['to_window'], (word >> f.get('shift', 0)) & num(f['mask']), acc, width,
                                ev, addr, False, d.get('label', 'port field'))
        self.record(win, off, acc, width, ev, addr, alias)

    def record(self, win, off, acc, width, ev, addr, alias, note=''):
        key = (self.m.region(win, off) if win in self.m.windows else win, off)
        e = self.out_mmio.get(key)
        if e is None:
            e = self.out_mmio[key] = {'acc': set(), 'sites': 0, 'funcs': set(), 'bins': set(), 'ev': set(),
                                      'ex': None}
        e['acc'].add('%s%s%s%s' % (acc, width or '', ' alias' if alias else '', ' ' + note if note else ''))
        e['sites'] += 1
        self.touch.add((self.img['label'], self.fname))
        e['funcs'].add(self.fname)
        e['bins'].add(self.img['label'])
        e['ev'].add(ev)
        ex = '%s:%s' % (self.img['label'], self.fname)
        if e['ex'] is None or ex < e['ex']:
            e['ex'] = ex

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

    # ------------------------------------------------------------ command-stream packets

    def packet_step(self, regs, mn, ops, val):
        """A store pointer moved by a constant: `addiu d,p,N`, `daddu d,p,r` with r a known constant, or a
        copy. The result is (d, new epoch position) when p is a tracked store pointer, so d continues p's
        epoch, and the epoch records how far the stream has advanced."""
        mp, md = REG.match(ops[1]), REG.match(ops[0])
        if not md:
            return None
        pp = regs.get(('pp', int(mp.group(1)))) if mp else None
        step = None
        if mn in ('addiu', 'daddiu'):
            try:
                step = num(ops[2])
            except ValueError:
                return None
        else:
            other = val(ops[2])
            if pp is None and REG.match(ops[2]):
                # the pointer is the second operand: `daddu d,r,p`
                q = regs.get(('pp', int(REG.match(ops[2]).group(1))))
                other, pp = val(ops[1]), q
            if mn == 'or' and ops[2] != '$0' and ops[1] != '$0':
                return None
            if other and other[0] == 'c':
                step = other[1]
        if pp is None or step is None:
            return None
        new = (pp[0], pp[1] + step)
        if self.recording and self.mode == 'record':
            self.pk_end[pp[0]] = max(self.pk_end.get(pp[0], new[1]), new[1])
        return int(md.group(1)), new

    def packet_store(self, regs, bk, disp, mn, width, value, addr):
        """A store through a pointer that is no window, global or frame address. The pointer's epoch is the
        run of code over which it keeps one value, moved only by constant steps; positions in the epoch are
        the step total plus the displacement, so a packet's header and data words get consecutive positions
        however the compiler spread the steps between them. A constant that fits a header form is kept as a
        candidate; packets_flush credits it when the stores and steps around it look like a stream."""
        pp = regs.get(('pp', bk))
        if pp is None:
            pp = regs[('pp', bk)] = (addr, 0)
        if not (self.recording and self.mode == 'record'):
            return
        pos = pp[1] + disp
        key = pp[0]
        if width in (4, 8):
            self.pk_pos[key].update(range(pos, pos + width, 4))
        if mn != 'sw' or not value or value[0] != 'c':
            return
        self.pk_const[key][pos] = value[1] & 0xffffffff
        for rule in self.m.packets:
            if not self.applies(rule, self.img, self.fname) or \
                    any(re.fullmatch(x, self.fname or '') for x in rule['exclude']) or \
                    (rule['max_disp'] is not None and abs(disp) > rule['max_disp']):
                continue
            h = packet_header(rule, value[1])
            if h is not None:
                self.pk_cands.append((rule, key, pos, h, addr, value[1] & 0xffffffff))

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

    # ------------------------------------------------------------ one instruction

    def step(self, regs, addr, mn, ops, rel, seeds_ret):
        n = len(ops)

        def val(tok):
            mm = REG.match(tok)
            if not mm:
                return None
            k = int(mm.group(1))
            return ('c', 0) if k == 0 else regs.get(k)

        moved = self.m.packets and mn in PTR_STEPS and n == 3 and self.packet_step(regs, mn, ops, val)

        def setr(tok, v):
            mm = REG.match(tok)
            if mm and int(mm.group(1)) != 0:
                k = int(mm.group(1))
                regs.pop(('pp', k), None)
                if v is None:
                    regs.pop(k, None)
                else:
                    regs[k] = v
                    if v[0] == 'c':
                        self.const(v[1], addr)

        if mn in LOADS or mn in STORES:
            mm = MEMOP.match(ops[-1]) if n >= 2 else None
            if not mm:
                if mn in LOADS and n and mn not in FPMEM:
                    setr(ops[0], None)
                return
            disp = num(mm.group(1))
            bk = int(mm.group(2))
            bv = ('c', 0) if bk == 0 else regs.get(bk)
            if bv and bv[0] == 'sp':
                # a frame pointer set to sp plus a constant: its slots are sp slots
                bk, disp, bv = 29, disp + bv[1], None
            width = LOADS.get(mn) or STORES[mn]
            if mn in STORES:
                value = val(ops[0]) if mn not in ('swc1', 'sdc1', 'swc2', 'sdc2') else None
                if bk == 29:
                    if value is not None:
                        regs[('m', disp)] = value
                    else:
                        regs.pop(('m', disp), None)
                    return
                if bv is None and bk != 28 and self.m.packets:
                    self.packet_store(regs, bk, disp, mn, width, value, addr)

                self.access(bv, disp, 'w', width, addr, value)
                if value and value[0] == 'c' and bk != 29:
                    for s in self.m.sinks:
                        if s.get('any_store') and self.applies(s, self.img):
                            self.token(value[1], width, s, None)
                return
            # loads
            self.access(bv, disp, 'r', width, addr, None)
            if mn in FPMEM:
                return
            setr(ops[0], self.load_value(regs, bk, bv, disp, rel, width, mn))
            return
        if mn in NO_DEST or mn.startswith('c.') or not ops:
            return
        d = ops[0]
        v = None
        if mn == 'lui' and n == 2:
            if rel:
                v = ('s', rel[1], rel[2] + (num(ops[1]) << 16 if not rel[2] else 0))
            else:
                v = ('c', s32(num(ops[1]) << 16))
        elif mn in ('addiu', 'daddiu', 'addi', 'daddi') and n == 3:
            s = val(ops[1])
            imm = num(ops[2])
            if ops[1] == '$29' and not rel:
                v = ('sp', imm)
            elif rel and rel[0] in ('R_MIPS_LO16', 'R_MIPS_GOT_OFST', 'R_MIPS_GPREL16', 'R_MIPS_GOT_LO16'):
                if s and s[0] == 's' and s[1] == rel[1]:
                    v = ('s', rel[1], s[2] + imm + rel[2])
                else:
                    v = ('s', rel[1], imm + rel[2])
            elif s and s[0] == 'c':
                v = ('c', s32(s[1] + imm) if mn in ('addiu', 'addi') else s64(s[1] + imm))
            elif s and s[0] == 'sp':
                v = ('sp', s[1] + imm)
            elif s and s[0] == 'w':
                v = ('w', s[1], None if s[2] is None else s[2] + imm, s[3])
            elif s and s[0] in ('s', 'cu'):
                v = (s[0], s[1], s[2] + imm) if s[0] == 's' else ('cu', s[1] + imm)
        elif mn in ('li', 'dli') and n == 2:
            v = ('c', num(ops[1]))
        elif mn in ('ori', 'xori', 'andi') and n == 3:
            s = val(ops[1])
            imm = num(ops[2])
            if rel and mn == 'ori':
                v = ('s', rel[1], (s[2] if s and s[0] == 's' else 0) + imm + rel[2])
            elif s and s[0] == 'c':
                v = ('c', s[1] | imm if mn == 'ori' else (s[1] ^ imm if mn == 'xori' else s[1] & imm))
            elif s and s[0] == 'w' and mn == 'ori' and s[2] is not None:
                v = ('w', s[1], s[2] | imm, s[3])
            elif s and s[0] == 's' and mn == 'ori':
                v = ('s', s[1], s[2] + imm)
        elif mn in ('addu', 'daddu', 'add', 'dadd', 'or', 'xor', 'subu', 'dsubu', 'sub', 'dsub') and n == 3:
            a, c = val(ops[1]), val(ops[2])
            sub = mn in ('subu', 'dsubu', 'sub', 'dsub')
            if mn in ('or', 'addu', 'daddu') and ops[2] == '$0':
                v = a
            elif mn in ('or', 'addu', 'daddu') and ops[1] == '$0':
                v = c
            elif a and c and {a[0], c[0]} == {'cp', 'ci'} and a[1] == c[1] and mn in ('addu', 'daddu'):
                v = ('cq', a[1])
            elif a and c and a[0] == 'c' and c[0] == 'c':
                if mn == 'or':
                    r = a[1] | c[1]
                elif mn == 'xor':
                    r = a[1] ^ c[1]
                elif sub:
                    r = a[1] - c[1]
                else:
                    r = a[1] + c[1]
                v = ('c', s32(r) if mn in ('addu', 'add', 'subu', 'sub') else s64(r))
            elif mn != 'xor':
                if not sub and c and c[0] == 'w' and not (a and a[0] == 'w'):
                    a, c = c, a
                elif not sub and c and c[0] in ('s', 'cu') and a and a[0] == 'c':
                    a, c = c, a
                if a and a[0] == 'w':
                    if c and c[0] == 'c' and a[2] is not None:
                        v = ('w', a[1], a[2] - c[1] if sub else (a[2] | c[1] if mn == 'or' else a[2] + c[1]), a[3])
                    elif not (c and c[0] == 'w'):
                        v = ('w', a[1], None, a[3])
                elif a and a[0] == 's' and c and c[0] == 'c' and not sub:
                    v = ('s', a[1], a[2] + c[1])
                elif a and a[0] in ('c', 'cu') and not sub and not (c and c[0] in ('w', 's')):
                    v = ('cu', a[1])
        elif mn in ('sll', 'dsll', 'dsll32', 'srl', 'dsrl', 'dsrl32', 'sra', 'dsra', 'dsra32') and n == 3:
            s = val(ops[1])
            sa = num(ops[2]) + (32 if mn.endswith('32') else 0)
            if s and s[0] == 'c':
                u = s[1] & ((1 << 64) - 1)
                if mn == 'sll':
                    v = ('c', s32(u << sa))
                elif mn.startswith('dsll'):
                    v = ('c', s64(u << sa))
                elif mn == 'srl':
                    v = ('c', s32((u & 0xffffffff) >> sa))
                elif mn.startswith('dsrl'):
                    v = ('c', s64(u >> sa))
                elif mn == 'sra':
                    v = ('c', s32(s32(u) >> sa))
                else:
                    v = ('c', s64(s64(u) >> sa))
            elif s and s[0] == 's' and mn.startswith('dsll'):
                v = s
            elif s and s[0] == 'ci' and mn in ('sll', 'dsll'):
                v = s
        elif mn in ('movn', 'movz'):
            v = None
        if v is None and n == 3 and mn in PARTIAL_OPS:
            v = partial_word(mn, ops, val)
        setr(d, v)
        if moved:
            regs[('pp', moved[0])] = moved[1]

    def load_value(self, regs, bk, bv, disp, rel, width, mn):
        info, img = self.info, self.img
        if bk == 29:
            return regs.get(('m', disp))
        # configured record chains
        for b in self.m.bases:
            if b['type'] != 'chain' or not self.applies(b, img, self.fname):
                continue
            if mn not in b.get('loads', ('lw', 'ld', 'lwu')):
                continue
            cid = b.get('label', 'chain')
            if bk not in (0, 29) and disp == num(b['index_disp']):
                return ('ci', cid)
            if disp == num(b['array_disp']) and bk not in (0, 29) and not (bv and bv[0] in ('c', 's')):
                return ('cp', cid)
            if bv and bv[0] == 'cq' and bv[1] == cid and disp == 0:
                return ('cr', cid)
            if bv and bv[0] == 'cr' and bv[1] == cid:
                for f in b['fields']:
                    if num(f['disp']) == disp:
                        return ('w', f['window'], num(f.get('offset', 0)), f.get('label', cid + ' +%d' % disp))
        # configured pointer fields and globals
        for b in self.m.bases:
            t = b['type']
            if t not in ('field', 'global') or not self.applies(b, img, self.fname):
                continue
            if b.get('loads') and mn not in b['loads']:
                continue
            if t == 'field':
                if num(b['disp']) == disp and bk not in (0, 28, 29) and not (bv and bv[0] in ('c', 's')):
                    return ('w', b['window'], num(b.get('offset', 0)), b.get('label', 'field +%d' % disp))
            else:
                g = None
                if bv and bv[0] == 's':
                    g = (bv[1], bv[2] + disp)
                elif rel and rel[0] in ('R_MIPS_GPREL16', 'R_MIPS_LO16', 'R_MIPS_LITERAL'):
                    g = (rel[1], rel[2] + (disp if bk != 28 else 0))
                if g and g[0] == b['symbol'] and g[1] == num(b.get('disp', 0)):
                    return ('w', b['window'], num(b.get('offset', 0)), b.get('label', 'global ' + b['symbol']))
        # GOT and literal pools
        if rel:
            rt, sym, add = rel
            if rt in ('R_MIPS_CALL16', 'R_MIPS_GOT16', 'R_MIPS_GOT_DISP', 'R_MIPS_GOT_PAGE', 'R_MIPS_CALL_LO16',
                      'R_MIPS_GOT_LO16'):
                return ('s', sym, add if rt != 'R_MIPS_GOT16' else add)
            if rt in ('R_MIPS_GPREL16', 'R_MIPS_LITERAL') and sym.startswith('.'):
                w = 8 if mn == 'ld' else 4
                c = info.read_sec(sym, disp + info.gp0 + add, w) if mn in ('ld', 'lw', 'lwu') else None
                return ('c', c) if c is not None else None
            if rt == 'R_MIPS_LO16' and bv and bv[0] == 's' and sym.startswith('.'):
                c = info.read_sec(sym, bv[2] + disp, 8 if mn == 'ld' else 4) if mn in ('ld', 'lw') else None
                return ('c', c) if c is not None else None
            return None
        if bk == 28 and not info.rel:
            nm = info.got_names.get(disp)
            if nm:
                return ('s', nm, 0)
            loc = info.got_local.get(disp)
            if loc is not None:
                return ('c', loc)
            if info.gp_lit and mn in ('ld', 'lw', 'lwu'):
                c = info.read_gp(disp, 8 if mn == 'ld' else 4)
                if c is not None:
                    return ('c', c)
            return None
        if bv and bv[0] == 'c' and not info.rel and mn in ('ld', 'lw', 'lwu'):
            c = info.read(bv[1] + disp, 8 if mn == 'ld' else 4)
            if c is not None:
                return ('c', c)
        return None


PARTIAL_OPS = ('sll', 'srl', 'andi', 'ori', 'and', 'or')


def known_bits(v):
    """(bits known to be 1, bits known to be 0) in the low 32 bits of a register value."""
    if v and v[0] == 'c':
        u = v[1] & 0xffffffff
        return u, ~u & 0xffffffff
    if v and v[0] == 'k':
        return v[1], v[2]
    return 0, 0


def partial_word(mn, ops, val):
    """The result of a shift, mask or `or` whose operands are not all constants, as ('k', ones, zeros): the
    bits it has in common with every value the operands could hold. None when no bit is known."""
    full = 0xffffffff
    o1, z1 = known_bits(val(ops[1]))
    if mn in ('sll', 'srl'):
        sa = num(ops[2]) & 31
        if mn == 'sll':
            ones, zeros = (o1 << sa) & full, ((z1 << sa) & full) | ((1 << sa) - 1)
        else:
            ones, zeros = o1 >> sa, (z1 >> sa) | (full & ~(full >> sa))
    elif mn in ('andi', 'ori'):
        imm = num(ops[2]) & 0xffff
        if mn == 'andi':
            ones, zeros = o1 & imm, z1 | (full & ~imm)
        else:
            ones, zeros = o1 | imm, z1 & ~imm
    else:
        o2, z2 = known_bits(val(ops[2]))
        ones, zeros = (o1 & o2, z1 | z2) if mn == 'and' else (o1 | o2, z1 & z2)
    # Only a 32-bit shift gives a whole register (its result is the sign extension of the low word); the other
    # operations leave bits 63:32 unknown even when the low word is known.
    if ones | zeros == full and mn in ('sll', 'srl'):
        return ('c', s32(ones))
    return ('k', ones, zeros) if ones | zeros else None


def meet(a, b):
    """The value two paths agree on: equal values, or a window base with an untraced offset."""
    if a == b:
        return a
    if a and b and a[0] == 'w' and b[0] == 'w' and a[1] == b[1]:
        return ('w', a[1], None, a[3])
    return None


def branch_target(ins):
    try:
        return int(ins[2][-1], 16)
    except (ValueError, IndexError):
        return None


def dest_keys(ins):
    addr, mn, ops, rel, sym = ins
    if mn in CALLS:
        return set(CALLER_SAVED) | {2, 3}
    if mn in STORES:
        mm = MEMOP.match(ops[-1]) if len(ops) >= 2 else None
        if mm and mm.group(2) == '29':
            return {('m', num(mm.group(1)))}
        return set()
    if is_branch(mn) or mn in NO_DEST or not ops:
        return set()
    r = REG.match(ops[0])
    return {int(r.group(1))} if r else set()



# ===================================================================== ioctl tables

def jump_table(img, elf, funcs, d):
    """Slots of a switch table the named dispatcher indexes: [(number, handler)]."""
    sym = None
    sec = elf.get_section_by_name('.symtab')
    if sec is None:
        return []
    for s in sec.iter_symbols():
        if s.name == d['function'] and s['st_info']['type'] == 'STT_FUNC':
            sym = s
    if sym is None:
        return []
    lo, hi = sym['st_value'], sym['st_value'] + sym['st_size']
    rod = elf.get_section_by_name(d.get('section', '.rodata'))
    rel = elf.get_section_by_name('.rel' + d.get('section', '.rodata'))
    if rod is None or rel is None:
        return []
    data = rod.data()
    wsz = 8 if elf.elfclass == 64 else 4
    entries = []
    for r in rel.iter_relocations():
        off = r['r_offset']
        entries.append((off, int.from_bytes(data[off:off + wsz], 'big')))
    entries.sort()
    best, run = [], []
    for off, val in entries:
        if lo <= val < hi and (not run or off == run[-1][0] + wsz):
            run.append((off, val))
        else:
            if len(run) > len(best):
                best = run
            run = [(off, val)] if lo <= val < hi else []
    if len(run) > len(best):
        best = run
    if not best:
        return []
    insns = [x for name, ins in funcs if name == d['function'] for x in ins]
    base = num(d.get('base', 0))
    if d.get('base') is None:
        for a, mn, ops, rl, sy in insns:
            if mn in ('addiu', 'daddiu') and len(ops) == 3:
                try:
                    k = num(ops[2])
                except ValueError:
                    continue
                if k <= -int(d.get('min_base', 1000)):
                    base = -k
                    break
    targets = [v for _, v in best]
    default = collections.Counter(targets).most_common(1)[0][0]
    order = sorted(set(targets))
    idx = {ins[0]: i for i, ins in enumerate(insns)}
    out = []
    for slot, tgt in enumerate(targets):
        if tgt == default:
            continue
        handler = ''
        i = idx.get(tgt)
        j = bisect.bisect_right(order, tgt)
        stop = order[j] if j < len(order) else 1 << 62
        while i is not None and i < len(insns) and insns[i][0] < stop:
            a, mn, ops, rl, sy = insns[i]
            if mn in CALLS:
                handler = rl[1] if rl else (sy or '')
                break
            i += 1
        out.append((base + slot, handler))
    return out


def pointer_table(img, elf, d):
    """Entries of a table of handler pointers in a data section: [(number, handler)]."""
    sec = elf.get_section_by_name(d['section'])
    rel = elf.get_section_by_name('.rel' + d['section']) or elf.get_section_by_name('.rela' + d['section'])
    sym = elf.get_section_by_name('.symtab')
    if not (sec and rel and sym):
        return []
    data = sec.data()
    fmap = {s['st_value']: s.name for s in sym.iter_symbols() if s['st_info']['type'] == 'STT_FUNC' and s.name}
    relocs = []
    wid = 8 if elf.elfclass == 64 else 4
    for r in rel.iter_relocations():
        s = sym.get_symbol(r['r_info_sym'])
        off = r['r_offset']
        if s.name and not s.name.startswith('.'):
            nm = s.name
        else:
            nm = fmap.get(int.from_bytes(data[off:off + wid], 'big'), '')
            if not nm:
                continue
        relocs.append((off, nm))
    prefix = d.get('prefix', '')
    if d['start'] == 'auto':
        c = [o for o, n in relocs if n.startswith(prefix)]
        if not c:
            return []
        start = min(c)
    else:
        start = num(d['start'])
    stride, base = int(d['stride']), num(d['base'])
    out = []
    for off, nm in sorted(relocs):
        if off < start or (off - start) % stride or (off - start) // stride >= int(d['count']):
            continue
        if prefix and not nm.startswith(prefix):
            continue
        out.append((base + (off - start) // stride, nm))
    return out



# ===================================================================== firmware images

# architectures with a routine finder and no register scan: every routine found is a function row
ENTRY_ONLY = ('mips', 'ia64')


def firmware_entries(arch, body, base):
    """Candidate routine entries of a flat image: {address: how found}. A routine is found by its frame
    setup or by a direct call to it, so a routine with neither is part of the one before it, and some
    entries are data."""
    cands = {}
    if arch in ('m68k', 'coldfire'):
        for off in range(0, len(body) - 1, 2):
            if body[off:off + 2] == b'\x4e\x56':
                cands.setdefault(base + off, 'prologue')
        for m in re.finditer(b'\x4e\xb9', body):
            o = m.start()
            if o % 2 == 0 and o + 6 <= len(body):
                t = struct.unpack('>I', body[o + 2:o + 6])[0]
                if base <= t < base + len(body) and t % 2 == 0:
                    cands.setdefault(t, 'call-target')
    elif arch == 'ppc32':
        for off in range(0, len(body) - 3, 4):
            w = struct.unpack('>I', body[off:off + 4])[0]
            if w >> 16 == 0x9421 and w & 0x8000:               # stwu r1,-N(r1)
                cands.setdefault(base + off, 'prologue')
            elif w & 0xfc000003 == 0x48000001:                  # bl
                d = w & 0x03fffffc
                t = (base + off + (d - (1 << 26) if d & (1 << 25) else d)) & 0xffffffff
                if base <= t < base + len(body):
                    cands.setdefault(t, 'call-target')
    elif arch == 'mips':
        mips_entries(body, base, cands)
    elif arch == 'ia64':
        ia64_entries(body, base, cands)
    else:
        sys.exit('inventory: no routine finder for firmware architecture %r' % arch)
    return cands


MIPS_MERGE_WORDS = 8     # a prologue this close after a call target, with no jump between, is that routine's own


def mips_jumps(w):
    """True for a MIPS instruction that jumps, branches or returns from an exception."""
    op = w >> 26
    return (op in (1, 2, 3, 4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17) or (op == 0 and w & 0x3f in (8, 9))
            or (op in (0x10, 0x11, 0x12) and w >> 21 & 0x1f == 8) or w == 0x42000018)


def mips_entries(body, base, cands):
    """Big-endian MIPS: a stack adjust is a prologue, the target of a jal, bal or bgezall $0 inside the image a call
    target. A jal keeps the upper bits of its own address, so a 64-bit load address works. A link on another register
    or on a condition that cannot hold (bltzal) is data here: 50 such words in the IP30 PROM are decimal constants."""
    mask = (1 << 64) - 1
    words = struct.unpack('>%dI' % (len(body) // 4), body[:len(body) // 4 * 4])
    calls = {}
    for i, w in enumerate(words):
        a = base + 4 * i
        if w >> 16 in (0x27bd, 0x67bd) and w & 0x8000:          # addiu/daddiu sp,sp,-N
            cands.setdefault(a, 'prologue')
        elif w >> 26 == 3:                                       # jal
            calls.setdefault(((a + 4) & ~0xfffffff | (w & 0x3ffffff) << 2) & mask, 'call-target')
        elif w >> 26 == 1 and w >> 16 & 0x1f in (0x11, 0x13) and not w >> 21 & 0x1f:   # bal, bgezall $0
            calls.setdefault((a + 4 + (((w & 0xffff) ^ 0x8000) - 0x8000 << 2)) & mask, 'call-target')
    for t, how in calls.items():
        if base <= t < base + len(body):
            cands.setdefault(t, how)
    for p in [a for a, how in cands.items() if how == 'prologue' and a not in calls]:
        for a in range(p - 4, max(base, p - 4 * MIPS_MERGE_WORDS) - 1, -4):
            if mips_jumps(words[(a - base) >> 2]):
                break
            if cands.get(a) == 'call-target':
                del cands[p]
                break


# template -> unit of each slot (X is the second half of an MLX bundle); reserved templates are absent
IA64_TEMPLATES = {0x00: 'MII', 0x01: 'MII', 0x02: 'MII', 0x03: 'MII', 0x04: 'MLX', 0x05: 'MLX',
                  0x08: 'MMI', 0x09: 'MMI', 0x0a: 'MMI', 0x0b: 'MMI', 0x0c: 'MFI', 0x0d: 'MFI',
                  0x0e: 'MMF', 0x0f: 'MMF', 0x10: 'MIB', 0x11: 'MIB', 0x12: 'MBB', 0x13: 'MBB',
                  0x16: 'BBB', 0x17: 'BBB', 0x18: 'MMB', 0x19: 'MMB', 0x1c: 'MFB', 0x1d: 'MFB'}
IA64_SLOT = (1 << 41) - 1


def ia64_entries(body, base, cands):
    """IA-64, little-endian bundles: a bundle with an `alloc` is a prologue, the target of an IP-relative br.call
    or brl.call a call target. A call through a branch register is not followed."""
    calls = {}
    for off in range(0, len(body) - 15, 16):
        lo, hi = struct.unpack_from('<QQ', body, off)
        units = IA64_TEMPLATES.get(lo & 0x1f)
        if units is None:
            continue
        a = base + off
        slots = (lo >> 5 & IA64_SLOT, (lo >> 46 | hi << 18) & IA64_SLOT, hi >> 23)
        for k, (u, s) in enumerate(zip(units, slots)):
            op = s >> 37 & 0xf
            if u == 'M' and op == 1 and s >> 33 & 7 == 6:       # alloc
                cands.setdefault(a, 'prologue')
            elif u == 'B' and op == 5:                           # br.call b1 = imm21 << 4
                v = s >> 13 & 0xfffff | (s >> 36 & 1) << 20
                calls.setdefault(a + (((v ^ 0x100000) - 0x100000) << 4), 'call-target')
            elif u == 'X' and op == 0xd:                         # brl.call: imm39 is in the L slot before it
                v = s >> 13 & 0xfffff | (s >> 36 & 1) << 59 | (slots[k - 1] >> 2 & (1 << 39) - 1) << 20
                calls.setdefault((a + (v << 4)) & (1 << 64) - 1, 'call-target')
    for t, how in calls.items():
        if base <= t < base + len(body):
            cands.setdefault(t, how)


def window_at(model, addr):
    """The configured window with a physical address that holds addr, the smallest when they nest, and
    the offset in it. A window without a size runs to the top of the 32-bit space."""
    best = None
    for w in model.windows.values():
        if w.get('physical') is None:
            continue
        lo = num(w['physical'])
        size = min(w['size'], (1 << 32) - lo)
        if lo <= addr < lo + size and (best is None or size < best[0]):
            best = (size, w['name'], addr - lo)
    return best[1:] if best else None



# ===================================================================== worker

def analyse_unit(args):
    """Symbols, register accesses, tokens and ioctls of one file in scope."""
    cfg, imgs, tmpdir, repo = args
    global REPO
    REPO = repo     # a spawned worker re-imports this file and would otherwise find the workspace again
    model = Model(cfg)
    res = {'funcs': {}, 'finfo': {}, 'abi': {}, 'kind': {}, 'tables': []}
    work = tempfile.mkdtemp(dir=tmpdir)
    try:
        last = {}
        for img in imgs:
            img['data'] = image_bytes(img, last)
        last.clear()
        for img in imgs:
            elf = pe = pe_funcs = None
            if img.get('fw'):
                pass        # raw bytes at a load address, whatever they start with (the IO6 PROM is an ELF file)
            elif img['data'][:4] == b'\x7fELF':
                try:
                    elf = elf_of(img['data'])
                except Exception as ex:
                    print('skip %s: %s' % (img['label'], ex), file=sys.stderr)
            elif not img['group'].get('string_names'):
                try:
                    pe = inventory_pe.pe_of(img['data'])
                    if pe is None and img['data'][:2] == b'MZ':
                        print('skip %s: not a usable x86 PE' % img['label'], file=sys.stderr)
                    pe_funcs = inventory_pe.functions_of(pe, img['data']) if pe else None
                except Exception as ex:      # a damaged header or a missing library: the file stays data
                    print('skip %s: %s' % (img['label'], ex), file=sys.stderr)
                    pe = None
            img['elf'] = elf
            path = os.path.join(work, '%d.elf' % len(res['abi']))
            with open(path, 'wb') as f:
                f.write(img['data'])
            img['tmp'] = path
            res['abi'][img['label']] = img['fw']['arch'] if img.get('fw') else abi_of(elf) if elf else 'i386' if pe else '-'
            res['kind'][img['label']] = ('firmware' if img.get('fw') else inventory_pe.kind_of(pe) if pe
                                         else kind_of(img['data'], elf))
            res['funcs'][img['label']], res['finfo'][img['label']] = pe_funcs or functions_of(img, elf, path)
            img['functab'] = res['funcs'][img['label']]
        u = Unit(model, cfg, imgs).run()
        for img in imgs:
            if img.get('fw'):
                res['funcs'][img['label']] = u.firmware(img, img['tmp'])
                res['finfo'][img['label']]['address_source'] = 'firmware entries'
        # kernel dispatch tables
        for d in cfg.get('ioctls', {}).get('dispatchers', []):
            for img in imgs:
                if img['elf'] is None or not u.applies(d, img):
                    continue
                if d.get('member') and img['member'] != d['member']:
                    continue
                rows = []
                if d['type'] == 'jump-table':
                    funcs = next((f for (i2, info, f) in u.code if i2 is img), [])
                    rows = jump_table(img, img['elf'], funcs, d)
                elif d['type'] == 'pointer-table':
                    rows = pointer_table(img, img['elf'], d)
                for number, handler in rows:
                    res['tables'].append((d['name'], number, handler, img['label'], d.get('strip', '')))
                    if handler:
                        u.touch.add((img['label'], handler))
        res['mmio'] = u.out_mmio
        res['unresolved'] = dict(u.unresolved)
        res['sites'] = dict(u.sites)
        res['tokens'] = u.tokens
        res['ioctl'] = u.ioctl
        res['touch'] = u.touch
    finally:
        shutil.rmtree(work, ignore_errors=True)
    for img in imgs:
        img.pop('elf', None)
        img.pop('data', None)
    return res



# ===================================================================== external tables

def fmt(s, tmp):
    return s.replace('{tmp}', tmp).replace('{root}', os.path.join(REPO, 'root'))


def table_rows(src, tmp):
    path = os.path.join(REPO, fmt(src['file'], tmp))
    if not os.path.exists(path):
        return []
    if src.get('header', True):
        rows = read_tsv(path)
    else:
        rows = []
        for ln in open(path, encoding='utf-8', errors='replace'):
            if ln.startswith('#') or not ln.strip():
                continue
            c = ln.rstrip('\n').split('\t')
            rows.append({str(i): x for i, x in enumerate(c)})
    out = []
    for r in rows:
        if any(r.get(k) != v for k, v in src.get('where', {}).items()):
            continue
        if any(r.get(k) in v for k, v in src.get('where_not', {}).items()):
            continue
        out.append(r)
    return out



# ===================================================================== inventories

def short_list(items, k=6):
    items = sorted(items)
    s = ';'.join(items[:k])
    return s + (';+%d more' % (len(items) - k) if len(items) > k else '')


def json_safe(x):
    if isinstance(x, (set, frozenset)):
        return sorted(x)
    if isinstance(x, tuple):
        return [json_safe(v) for v in x]
    return x


def checklist_row(r):
    """A row as committed: its columns and the `_` inputs the status step needs, without any status."""
    return {k: json_safe(v) for k, v in r.items() if k not in ('status', 'doc', 'section', '_out')}


def merge_unit(r, acc):
    """Fold one worker's result into the running totals."""
    acc['touch'] |= r['touch']
    # one tuple per function: the parent holds every row of the corpus until it writes them
    for label, table in r['funcs'].items():
        acc['funcs'][label] = {name: (sec, addr, size, sys.intern('+'.join(sorted(srcs))), sha)
                               for name, (sec, addr, size, srcs, sha) in table.items()}
    acc['finfo'].update(r['finfo'])
    acc['abi'].update(r['abi'])
    acc['kinds'].update(r['kind'])
    mmio = acc['mmio']
    for k, e in r['mmio'].items():
        t = mmio.setdefault(k, {'acc': set(), 'sites': 0, 'funcs': set(), 'bins': set(), 'ev': set(), 'ex': None})
        t['acc'] |= e['acc']
        t['sites'] += e['sites']
        t['funcs'] |= e['funcs']
        t['bins'] |= e['bins']
        t['ev'] |= e['ev']
        t['ex'] = min(x for x in (t['ex'], e['ex']) if x is not None)
    acc['unresolved'].update(r['unresolved'])
    acc['sites'].update(r['sites'])
    for k, e in r['tokens'].items():
        t = acc['tokens'].setdefault(k, {'sites': 0, 'bins': set(), 'ex': None, 'src': set(),
                                         'known_only': e['known_only']})
        t['sites'] += e['sites']
        t['bins'] |= e['bins']
        t['src'] |= e['src']
        t['ex'] = min(x for x in (t['ex'], e['ex']) if x is not None)
    for k, e in r['ioctl'].items():
        t = acc['ioctl'].setdefault(k, {'roles': set(), 'funcs': set(), 'bins': set(), 'ex': None})
        t['roles'] |= e['roles']
        t['funcs'] |= e['funcs']
        t['bins'] |= e['bins']
        t['ex'] = min(x for x in (t['ex'], e['ex']) if x is not None)
    acc['tables'] += r['tables']


# Input bytes of the units handed to workers and not yet merged; a unit larger than this goes alone. A worker
# holds about 35 bytes per input byte, so this is what bounds the run's memory, not the size of the corpus.
BYTES_IN_FLIGHT = 48 << 20


def bounded_map(pool, fn, jobs, sizes, budget):
    """fn over jobs in the pool, results in job order, with the sizes in flight held to `budget`."""
    pending, held = collections.deque(), 0
    for job, size in zip(jobs, sizes):
        while pending and held + size > budget:
            result, done = pending.popleft()
            held -= done
            yield result.get()
        pending.append((pool.apply_async(fn, (job,)), size))
        held += size
    while pending:
        yield pending.popleft()[0].get()


def run_units(cfg, jobs_n, tmp, imgs):
    """Analyse each unit and merge the results as they arrive. Workers are spawned, not forked: a forked worker
    copies the parent's memory as it touches it, which put every worker at the parent's size."""
    units = collections.OrderedDict()
    for img in imgs:
        units.setdefault(img['path'], []).append(img)
    jobs = [(cfg, [dict(i) for i in u], tmp, REPO) for u in units.values()]
    jobs.sort(key=lambda j: -sum(i['size'] for i in j[1]))
    acc = {'touch': set(), 'funcs': {}, 'finfo': {}, 'abi': {}, 'kinds': {}, 'mmio': {},
           'unresolved': collections.Counter(), 'sites': collections.Counter(), 'tokens': {}, 'ioctl': {},
           'tables': []}
    if jobs_n > 1:
        with multiprocessing.get_context('spawn').Pool(jobs_n, maxtasksperchild=4) as pool:
            sizes = [sum(i['size'] for i in j[1]) for j in jobs]
            for r in bounded_map(pool, analyse_unit, jobs, sizes, BYTES_IN_FLIGHT):
                merge_unit(r, acc)
    else:
        for j in jobs:
            merge_unit(analyse_unit(j), acc)
    return acc


def spec_rows(cfg, tmp):
    spec = []
    for src in cfg.get('spec_registers', []):
        if src['type'] == 'rows':
            for r in src['rows']:
                row = dict(zip(src.get('columns', ['table', 'page', 'window', 'offset', 'name', 'count', 'stride',
                                                   'width', 'rw']), r))
                row['spec'] = src['spec']
                row['offset'] = num(row['offset'])
                spec.append(row)
        elif src['type'] == 'table':
            for r in table_rows(src, tmp):
                c = src['columns']
                off = num(r[c['offset']])
                spec.append({'spec': src['spec'], 'table': src.get('table', ''), 'page': '',
                             'window': src['window'], 'offset': off + num(src.get('offset_bias', 0)),
                             'name': r[c['name']].strip(), 'count': 1, 'stride': 0,
                             'width': src.get('width', ''), 'rw': ''})
    spec.sort(key=lambda r: (r['spec'], r['window'], r['offset'], r['name']))
    return spec


def build_checklist(cfg, a, tmp, emit=None, keep=lambda row, copies: True):
    """(tables, meta pieces, images, functions): every row the binaries and the config give, with no status.
    `emit` is called with each function row in table order; the `functions` table holds the rows
    `keep(row, copies of its binary)` accepts."""
    imgs = scope(cfg, keep_data=False)
    print('%d distinct images in scope (%d byte-identical copies folded)' %
          (len(imgs), sum(len(i['copies']) for i in imgs)), file=sys.stderr)
    meta = {i['label']: i for i in imgs}
    acc = run_units(cfg, a.jobs, tmp, imgs)
    funcs, finfo, abi, kinds = acc['funcs'], acc['finfo'], acc['abi'], acc['kinds']
    mmio, unresolved, sites, tokens_code, ioctl_code, tables = (acc['mmio'], acc['unresolved'], acc['sites'],
                                                                 acc['tokens'], acc['ioctl'], acc['tables'])
    touch = acc['touch']
    out = {}
    # ---------------------------------------------------------------- spec registers
    spec = spec_rows(cfg, tmp)
    spec_by_win = collections.defaultdict(list)
    for r in spec:
        r['span'] = spec_span(r)
        spec_by_win[r['window']].append(r)

    def spec_names(win, off):
        return [r for r in spec_by_win.get(win, []) if r['offset'] <= off < r['offset'] + r['span']]

    rows = []
    for (win, off), e in sorted(mmio.items()):
        names = [r['name'] for r in spec_names(win, off)]
        rows.append({'window': win, 'offset': '0x%x' % off, 'name': ';'.join(sorted(set(names))),
                     'access': ','.join(sorted(e['acc'])), 'sites': e['sites'], 'binaries': len(e['bins']),
                     'functions': short_list(e['funcs']), 'evidence': ';'.join(sorted(e['ev'])), 'example': e['ex']})
    out['mmio'] = rows
    reached = collections.defaultdict(list)
    for (win, off) in mmio:
        reached[win].append(off)
    rows = []
    for r in spec:
        n = sum(1 for o in reached.get(r['window'], []) if r['offset'] <= o < r['offset'] + r['span'])
        row = {k: r[k] for k in ('spec', 'table', 'page', 'window', 'name', 'count', 'stride', 'width', 'rw')}
        row['offset'] = '0x%x' % r['offset']
        row['reached_in_code'] = n
        rows.append(row)
    out['spec-registers'] = rows

    # ---------------------------------------------------------------- tokens
    tk = cfg.get('tokens', {})
    toks = collections.OrderedDict()

    def tok(kind, reg, value):
        k = (kind, reg, value)
        if k not in toks:
            toks[k] = {'names': [], 'detail': [], 'src': set(), 'sites': 0, 'bins': set(), 'ex': None}
        return toks[k]

    for src in tk.get('sources', []):
        if src['type'] == 'table':
            c = src['columns']
            for r in table_rows(src, tmp):
                v = r.get(c['value'], '')
                if not re.fullmatch(r'0x[0-9a-fA-F]+|\d+', v.strip()):
                    continue
                e = tok(src.get('kind', 'token'), None, num(v))
                if c.get('name') and r.get(c['name']):
                    e['names'].append(r[c['name']].strip())
                for col, lab in sorted(c.get('detail', {}).items()):
                    if r.get(col):
                        e['detail'].append('%s=%s' % (lab, r[col]))
                e['src'].add(src['label'])
        elif src['type'] == 'header':
            for f in sorted(glob.glob(os.path.join(REPO, src['file']))):
                for ln in open(f, encoding='utf-8', errors='replace'):
                    m = re.match(src['pattern'], ln)
                    if m:
                        e = tok(src.get('kind', 'token'), None, num(m.group(2)))
                        e['names'].append(m.group(1))
                        e['src'].add(src['label'])
    known_values = {k[2] for k in toks}
    for (kind, reg, w), e in sorted(tokens_code.items(), key=lambda x: (x[0][0], -1 if x[0][1] is None else x[0][1], x[0][2])):
        if e['known_only']:
            if w not in known_values:
                continue
            kk = next(k for k in toks if k[2] == w)
            t = toks[kk]
        else:
            t = tok(kind, reg, w)
        t['src'] |= e['src']
        t['sites'] += e['sites']
        t['bins'] |= e['bins']
        t['ex'] = min(x for x in (t['ex'], e['ex']) if x is not None)
    model = Model(cfg)
    for g in tk.get('groups', []):
        members = collections.defaultdict(list)
        for (kind, reg, w), e in list(toks.items()):
            f = model.family(w) if kind == 'word' else None
            if f is not None and f['name'] == g['family']:
                members[(w >> g.get('shift', 0)) & num(g['mask'])].append(e)
        for gid in sorted(members):
            t = tok(g['kind'], None, gid)
            t['detail'] = ['words=%d' % len(members[gid])]
            for e in members[gid]:
                t['src'] |= e['src']
                t['sites'] += e['sites']
                t['bins'] |= e['bins']
                if e['ex']:
                    t['ex'] = min(x for x in (t['ex'], e['ex']) if x is not None)
    model = Model(cfg)
    rows = []
    vw = tk.get('value_width', 8)
    for (kind, reg, w), e in sorted(toks.items(), key=lambda x: (x[0][0], -1 if x[0][1] is None else x[0][1], x[0][2])):
        names = sorted(set(e['names']))
        detail = list(e['detail'])
        if kind == 'word':
            f = model.family(w)
            if f:
                detail = [f['name']] + ['%s=0x%x' % (fl['name'], (w >> fl.get('shift', 0)) & num(fl['mask']))
                                        for fl in f.get('fields', [])] + detail
        rows.append({'kind': kind, 'value': ('0x%0' + str(tk.get('widths', {}).get(kind, vw)) + 'x') % w,
                     'name': ';'.join(names), 'register': '' if reg is None else '0x%x' % reg,
                     'detail': ' '.join(detail), 'sources': ','.join(sorted(e['src'])), 'sites': e['sites'],
                     'binaries': len(e['bins']), 'example': e['ex'] or '', '_names': names, '_w': w, '_reg': reg})
    out['tokens'] = rows

    # ---------------------------------------------------------------- ioctls
    ic = cfg.get('ioctls', {})
    ioc = {}
    for name, number, handler, label, strip in tables:
        e = ioc.setdefault(number, {'tables': set(), 'handlers': set(), 'ev': set(), 'senders': set(),
                                    'bins': set(), 'ex': None, 'strip': set()})
        e['tables'].add(name)
        if handler:
            e['handlers'].add(handler)
        e['ev'].add('table')
        e['bins'].add(label)
        if strip:
            e['strip'].add(strip)
    for number, c in ioctl_code.items():
        e = ioc.setdefault(number, {'tables': set(), 'handlers': set(), 'ev': set(), 'senders': set(),
                                    'bins': set(), 'ex': None, 'strip': set()})
        e['ev'] |= c['roles']
        if c['roles'] & {'sent', 'constant'}:
            e['senders'] |= c['funcs']
        else:
            e['handlers'] |= c['funcs']
        e['bins'] |= c['bins']
        e['ex'] = min(x for x in (e['ex'], c['ex']) if x is not None)
    rows = []
    for number in sorted(ioc):
        e = ioc[number]
        tname = ';'.join(sorted(e['tables']))
        if not tname:
            for c in ic.get('classes', []):
                if num(c['lo']) <= number <= num(c['hi']):
                    tname = c['name']
                    break
        names = sorted(e['handlers'])
        for h in list(names):
            for s in e['strip']:
                if h.startswith(s):
                    names.append(h[len(s):])
        rows.append({'number': number, 'hex': '0x%x' % number, 'table': tname, 'handler': short_list(e['handlers'], 4),
                     'evidence': ','.join(sorted(e['ev'])), 'senders': short_list(e['senders'], 4),
                     'binaries': len(e['bins']), 'example': e['ex'] or '', '_names': names})
    out['ioctls'] = rows

    # ---------------------------------------------------------------- ucode
    rows = []
    labels = {}
    truncated = []
    for src in cfg.get('ucode', []):
        t = src['type']
        if t == 'table':
            c = src['columns']
            for r in table_rows(src, tmp):
                name = r.get(c['name'], '').strip() if c.get('name') else ''
                kind = src.get('kind', 'symbol')
                for pat, k in src.get('kind_by_name', {}).items():
                    if re.search(pat, name):
                        kind = k
                detail = ' '.join('%s=%s' % (d, r[d]) for d in c.get('detail', []) if r.get(d))
                row = {'program': src['program'], 'kind': kind, 'address': r.get(c['address'], ''),
                       'name': name, 'detail': detail, '_names': [name]}
                if src.get('pointer'):
                    row['_pointer'] = (src['program'], r.get(c['address'], ''), name, False)
                    row['_names'] = []
                rows.append(row)
        elif t == 'symbols':
            p = os.path.join(REPO, fmt(src['file'], tmp))
            if not os.path.exists(p):
                continue
            for ln in open(p, encoding='utf-8', errors='replace'):
                parts = ln.split()
                if len(parts) == 2 and re.fullmatch(r'(0x)?[0-9a-fA-F]+', parts[1]):
                    labels.setdefault((src['program'], int(parts[1], 16)), []).append(parts[0])
                    rows.append({'program': src['program'], 'kind': src.get('kind', 'label'), 'address': parts[1],
                                 'name': parts[0], 'detail': '', '_names': [parts[0]]})
        elif t == 'u16-table':
            p = os.path.join(REPO, fmt(src['file'], tmp))
            if not os.path.exists(p):
                continue
            d = open(p, 'rb').read()
            take = min(len(d) // 2, int(src.get('limit', 1 << 30)))
            if take < len(d) // 2:
                truncated.append('%s: %d of %d entries' % (src['program'], take, len(d) // 2))
            for k in range(take):
                v = struct.unpack('>H', d[2 * k:2 * k + 2])[0]
                name = labels.get((src['labels'], v), [''])[0]
                rows.append({'program': src['program'], 'kind': src.get('kind', 'dispatch slot'), 'address': str(k),
                             'name': name, 'detail': 'handler 0x%x' % v, '_names': [],
                             '_pointer': (src['program'], str(k), name, v == 0)})
        elif t == 'records':
            rows += record_routines(src)
    out['ucode'] = rows

    # ---------------------------------------------------------------- functions and binaries
    rows, brows = [], []
    rules = ScopeRules(cfg, imgs)
    for img in imgs:
        lab = img['label']
        g = img['group']
        fl = funcs.get(lab, {})
        fi = finfo.get(lab, {})
        mine = []
        for name in sorted(fl, key=lambda n: (fl[n][1] or 0, n)):
            sec, addr, size, source, csha = fl[name]
            unknown = addr is None      # code the symbol tables and debug information give no address for
            addr = 0 if addr is None else addr
            multi, shared = name in fi.get('multi_unit', ()), name in fi.get('shared_address', ())
            mine.append({'binary': lab, 'role': g['role'], 'abi': abi.get(lab, '-'), 'elf_section': sec,
                         'address': '0x%x' % addr, 'size': size or '', 'name': name, 'source': source,
                         'code_sha': csha, '_multi': multi, '_shared': shared, '_unknown': unknown,
                         **({'_touch': True} if (lab, name) in touch else {}),
                         'rejected': '+'.join(w for w, f in (('multi-unit', multi), ('shared-address', shared),
                                                             ('address-unknown', unknown)) if f)})
        rules.mark(mine, touch)
        for row in mine:
            if emit:
                emit(row)
            if keep(row, img['copies']):
                rows.append(row)
        unr = sum(v for (b, w), v in unresolved.items() if b == lab)
        brows.append({'binary': lab, 'group': g['group'], 'role': g['role'], 'kind': kinds.get(lab, 'data'),
                      'abi': abi.get(lab, '-'), 'bytes': meta[lab].get('size', ''), 'sha256': img['sha'][:16],
                      'copies': ';'.join(img['copies']), 'functions': len(fl),
                      'address_source': fi.get('address_source', ''), 'access_sites': sites.get(lab, 0),
                      'unresolved_sites': unr, '_path': img['path'], '_member': img['member'],
                      '_copies': list(img['copies']), **({'_load': '0x%x' % img['fw']['load']} if img['fw'] else {})})
    scope_report, scope_problems = rules.finish()
    if scope_problems:
        sys.exit('inventory: refusing to write tables, the scope rules are wrong:\n  ' + '\n  '.join(scope_problems))
    out['functions'] = rows
    out['binaries'] = brows
    total_unres = sum(unresolved.values())
    by_win = collections.Counter()
    for (b, w), v in unresolved.items():
        by_win[w] += v
    info = {'images': len(imgs), 'elf_images': sum(1 for i in imgs if kinds.get(i['label'], 'data') != 'data'),
            'resolved_sites': sum(e['sites'] for e in mmio.values()), 'unresolved_sites': total_unres,
            'unresolved_by_window': dict(sorted(by_win.items())), 'scope_report': scope_report,
            'truncated': truncated}
    return out, info, imgs, funcs


def verify_families(fams, imgs, func_rows):
    """The byte check of each family block against the function rows, as stored: [(key, row results)] and
    {key: candidate count}."""
    stored, counts = [], {}
    data_of = functools.partial(image_bytes, last={})
    by_key = {}
    for fam, key in fams:
        by_key.setdefault(key, fam)
    for key, fam in sorted(by_key.items()):
        results = _families.verify([fam], imgs, func_rows, elf_of, data_of)
        counts[key] = len(results)
        for r in results:
            stored.append({'key': key, 'binary': r['row']['binary'], 'name': r['row']['name'], 'ok': r['ok'],
                           'values': [list(kv) for kv in r['values'].items()], 'why': r['why']})
    return stored, counts


class RowFile:
    """A row table written as its rows arrive, under a temporary name until `commit`."""

    def __init__(self, path):
        self.path, self.rows, self.sha = path, 0, hashlib.sha256()
        self.f = open(path + '.new', 'w', encoding='utf-8', newline='\n')

    def add(self, row):
        line = inventory_io.dumps(checklist_row(row)) + '\n'
        self.f.write(line)
        self.sha.update(line.encode('utf-8'))
        self.rows += 1

    def commit(self):
        self.f.close()
        os.replace(self.path + '.new', self.path)
        return self.sha.hexdigest()

    def discard(self):
        self.f.close()
        os.remove(self.path + '.new')


def cmd_checklist(a):
    cfg = json.load(open(a.config, encoding='utf-8'))
    if a.check:
        return check_checklist(a, cfg)
    os.makedirs(a.out, exist_ok=True)
    problems = []
    files = doc_files(cfg, REPO)
    if a.update_root_manifest:
        _h, text, _n = root_check(cfg, files, True, problems)
        if problems:
            sys.exit('inventory: cannot write the root manifest:\n  ' + '\n  '.join(problems))
        write_text(os.path.join(REPO, root_manifest(REPO)), text)
    fams = scan_families(REPO, cfg)
    parts = key_parts(REPO, cfg, fams)
    key = inventory_io.combine_key(parts)
    old = read_checklist_meta(a.out)
    if old and old.get('key') == key and not a.force and all(
            os.path.isfile(os.path.join(a.out, t + '.jsonl')) for t in TABLES):
        print('checklist is current (key %s): nothing to do' % key[:12], file=sys.stderr)
        return
    _h, _t, nroot = root_check(cfg, files, False, problems)
    if problems:
        sys.exit('inventory: refusing to write the checklist from inputs that are not what they should be:\n  ' +
                 '\n  '.join(problems))
    def covered(row, copies):
        return any(fam.length() == row['size'] and fam.covers([row['binary']] + copies, row['name'])
                   for fam, _key in fams)
    tmp = tempfile.mkdtemp(prefix='inventory-')
    functions = RowFile(os.path.join(a.out, 'functions.jsonl'))
    try:
        for cmd in cfg.get('prepare', []):
            r = subprocess.run([sys.executable if c == 'python3' else fmt(c, tmp) for c in cmd],
                               capture_output=True, text=True, encoding='utf-8', errors='replace', cwd=REPO,
                               env=dict(os.environ, PYTHONHASHSEED='0'))
            if r.returncode:
                sys.exit('inventory: prepare %s failed: %s' % (' '.join(cmd), r.stderr.strip()[-500:]))
        out, info, imgs, funcs = build_checklist(cfg, a, tmp, functions.add, covered)
    except BaseException:
        functions.discard()
        raise
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    check, counts = verify_families(fams, imgs, out['functions'])
    texts = {t + '.jsonl': inventory_io.jsonl_text(checklist_row(r) for r in out[t])
             for t in TABLES if t != 'functions'}
    texts[FAMILY_CHECK] = inventory_io.jsonl_text(check)
    nrows = {t: functions.rows if t == 'functions' else len(out[t]) for t in TABLES}
    meta = dict(info, schema=inventory_io.KEY_SCHEMA, key=key, parts=parts, root_files=nroot,
                families=counts, rows=nrows,
                sha256=dict({n: inventory_io.sha256_text(x) for n, x in texts.items()},
                            **{'functions.jsonl': functions.commit()}))
    for n, text in texts.items():
        write_text(os.path.join(a.out, n), text)
    write_text(os.path.join(a.out, CHECKLIST_META), inventory_io.json_text(meta))
    print('checklist written (key %s): %s' % (key[:12], ', '.join('%s %d' % (t, nrows[t]) for t in TABLES)),
          file=sys.stderr)


def check_checklist(a, cfg):
    """Exit status 1 when a rebuild is due. Needs no root/; a part it cannot compute here (the toolchain
    versions without objdump) is not compared."""
    parts = key_parts(REPO, cfg, scan_families(REPO, cfg))
    old = read_checklist_meta(a.out)
    stale = inventory_io.stale_parts((old or {}).get('parts', {}), parts) if old else sorted(parts)
    if stale:
        print('checklist is stale: %s differ from the committed key%s' % (', '.join(stale), '' if old else ' (none committed)'))
        return 1
    print('checklist is current%s' % ('' if parts['toolchain'] is not None else ' (toolchain not compared: no objdump here)'))
    return 0


def import_device_module(name):
    """The module a config names. Device tools live in tools/<device>/ (tools/odsy/buzz_ucode_disasm.py),
    which is not on the path, so a name that tools/ does not provide is searched for in those directories."""
    import importlib.util
    if importlib.util.find_spec(name) is None:
        base = os.path.dirname(os.path.abspath(__file__))
        for d in sorted(os.listdir(base)):
            if os.path.isfile(os.path.join(base, d, name + '.py')):
                sys.path.insert(0, os.path.join(base, d))
                break
    return importlib.import_module(name)


def record_routines(src):
    """Routines of a fixed-record microcode image: one starts at record 0, a fixed distance after
    each end-mark record and at every host entry point."""
    mod = import_device_module(src['module']) if src.get('module') else None

    def attr(k, default=None):
        v = src.get(k)
        if isinstance(v, str) and v.startswith('module.'):
            return getattr(mod, v[7:])
        return default if v is None else v
    entries = set(attr('entries', []))
    ram = attr('ram_records')
    rows = []
    seen = set()
    for img in src['images']:
        p = os.path.join(REPO, img['path'])
        if not os.path.exists(p):
            continue
        data = open(p, 'rb').read()
        h = hashlib.sha256(data).hexdigest()
        if h in seen:
            continue
        seen.add(h)
        size = int(src['record_bytes'])
        n = len(data) // size
        recs = [int.from_bytes(data[i * size:(i + 1) * size], 'big') for i in range(n)]
        ends = [i for i, w in enumerate(recs) if (w & num(src['end_mask'])) in [num(x) for x in src['end_values']]]
        ent = set()
        ins_at, ins_len = attr('insert_at'), attr('insert_len')
        for e in entries:
            if img.get('kernel_copy') and ins_at is not None and e >= ins_at:
                if e < ins_at + ins_len:
                    continue
                e -= ins_len
            ent.add(e)
        after = int(src['start_after_end'])
        starts = {0} | {i + after for i in ends if i + after < n} | {e for e in ent if e < n}
        prog = os.path.basename(p)
        for s in sorted(starts):
            k = bisect.bisect_left(ends, s)
            end = ends[k] if k < len(ends) else -1
            kind = 'host entry' if s in ent else ('image start' if s == 0 else 'follows end mark')
            detail = 'end_mark=%d records=%d' % (end, (end - s + 1) if end >= 0 else 0)
            if ram is not None:
                detail += ' beyond_ram=%s' % ('yes' if s >= ram else 'no')
            rows.append({'program': prog, 'kind': kind, 'address': str(s), 'name': '', 'detail': detail,
                         '_names': [], '_record': s})
    return rows


def main():
    lay = Layout(REPO)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument('--repo', metavar='DIR',
                        help='the workspace to read and write (default: $RETOOLS_WORKSPACE, else the git '
                             'work tree around the current directory, else the current directory)')
    common.add_argument('--config', default=os.path.join(REPO, lay.inventory_config),
                        help='default: tools/config/inventory-config.json')
    common.add_argument('--out', default=os.path.join(REPO, lay.inventory_dir), help='default: generated/inventory')
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    sub = ap.add_subparsers(dest='cmd', required=True)
    c = sub.add_parser('checklist', parents=[common], help='read the binaries and write the checklist rows '
                       '(skipped when the key matches; needs root/ and the toolchain)')
    c.add_argument('--check', action='store_true', help='write nothing; exit 1 if a rebuild is due (needs no root/)')
    c.add_argument('--force', action='store_true', help='rebuild even when the key matches')
    c.add_argument('--update-root-manifest', action='store_true',
                   help='rewrite %s from the files under root/ first' % root_manifest(REPO))
    c.add_argument('--jobs', type=int, default=min(16, os.cpu_count() or 1))
    s = sub.add_parser('status', parents=[common], help='match the pages against the checklist and write the '
                       'status (needs neither root/ nor the toolchain)')
    s.add_argument('--check', action='store_true', help='write nothing; exit 1 if a committed output differs')
    s.add_argument('--no-coverage', action='store_true', help='leave COVERAGE.md and README.md alone')
    s.add_argument('--sibling', action='append', default=[], metavar='NAME=PATH',
                   help='read the sibling workspace NAME from the checkout at PATH (default: the config\'s path, '
                        'then .cache/siblings/NAME)')
    s.add_argument('--skip-siblings', action='store_true',
                   help='run without the cross-workspace role check; the outputs say it was skipped')
    s.add_argument('--update-pins', action='store_true',
                   help='record the HEAD of each sibling checkout in %s' % sibling_pins(REPO))
    s.add_argument('--rank-families', action='store_true',
                   help='write nothing: list the biggest groups of open routines by name stem and by binary, '
                        'from the committed checklist and status, to see where a family entry pays')
    s.add_argument('--top', type=int, default=20, help='with --rank-families, groups per list (default 20)')
    s.add_argument('--json', action='store_true', help='with --rank-families, print JSON')
    a = ap.parse_args()
    if getattr(a, 'sibling', None) is not None:
        a.sibling = dict(x.split('=', 1) for x in a.sibling)
    os.chdir(REPO)
    if a.cmd == 'checklist':
        code = cmd_checklist(a)
    else:
        import inventory_grade
        code = inventory_grade.cmd_status(REPO, a)
    sys.exit(code or 0)


if __name__ == '__main__':
    main()

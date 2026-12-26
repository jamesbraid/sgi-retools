#!/usr/bin/env python3
"""Tests of the checklist/status split of inventory.py: the key, the status step on a committed checklist with no
root/ and no toolchain, --check, the sibling roles, the state names and the file formats.

Run from the repository root: python3 tools/test_inventory_status.py
"""
import argparse
import ast
import contextlib
import importlib.util
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
spec = importlib.util.spec_from_file_location('inventory', os.path.join(HERE, 'inventory.py'))
inv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inv)
import inventory_common as common  # noqa: E402
import inventory_grade as grade  # noqa: E402
io_ = inv.inventory_io

ROLE = ('- `crmCksum` (calls `crmSum`, in `crm.o`): **established.** Computes the block checksum: it adds the 128 '
        'bytes at its argument, keeps the sum modulo 256 and returns it, so a valid block gives 0.')
OTHER = '- `crmOther` is mentioned here and nothing more.'
CONFIG = {'family': 'crime', 'siblings': {'sib': '../sib'},
          'docs': {'prose': ['software/*/*.md'], 'headers': [], 'tables': [], 'index': ['README.md', 'COVERAGE.md'],
                   'dumps': [], 'skip': ['generated/inventory/*']},
          'windows': [], 'binaries': [{'group': 'g', 'role': 'board-library', 'paths': ['usr/lib/crm.o']}]}


def frow(name, addr, sha=None):
    return {'binary': 'usr/lib/crm.o', 'role': 'board-library', 'abi': 'n32', 'elf_section': '.text',
            'address': '0x%x' % addr, 'size': 64, 'name': name, 'source': 'symtab',
            'code_sha': sha if sha is not None else 'ab' + name[-2:],
            'rejected': '', 'scope': 'in', '_multi': False, '_shared': False, '_unknown': False}


BROW = {'binary': 'usr/lib/crm.o', 'group': 'g', 'role': 'board-library', 'kind': 'object', 'abi': 'n32', 'bytes': 9,
        'sha256': '00', 'copies': '', 'functions': 2, 'address_source': 'symtab', 'access_sites': 0,
        'unresolved_sites': 0, '_path': 'usr/lib/crm.o', '_member': '', '_copies': []}


def git(*args, cwd):
    subprocess.run(['git', '-c', 'user.name=t', '-c', 'user.email=t@example.com', '-C', cwd] + list(args),
                   check=True, capture_output=True)


class Workspace(unittest.TestCase):
    """A small workspace with a committed checklist and one page, and no root/."""

    def setUp(self):
        self.repo = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.repo)
        saved, inv.REPO = inv.REPO, self.repo
        self.addCleanup(setattr, inv, 'REPO', saved)
        self.cfg = json.loads(json.dumps(CONFIG))
        self.write('tools/config/inventory-config.json', json.dumps(self.cfg))
        self.write('tools/config/inventory-root.sha256', '')
        self.write('README.md', '# Crime\n\nIntro.\n')
        self.write('COVERAGE.md', '# Coverage\n\n## Areas\n\nnone\n')
        self.write('software/k/page.md', '# Crime\n\n' + ROLE + '\n' + OTHER + '\n')
        self.out = os.path.join(self.repo, 'generated/inventory')
        self.write_checklist()

    def write(self, rel, text):
        path = os.path.join(self.repo, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8') as f:
            f.write(text)

    def write_checklist(self, parts=None, functions=None, binaries=None):
        tables = {t: [] for t in inv.TABLES}
        tables['functions'] = functions or [frow('crmCksum', 0x1000), frow('crmOther', 0x2000), frow('crmNever', 0x3000)]
        tables['binaries'] = binaries or [dict(BROW)]
        parts = parts or inv.key_parts(self.repo, self.cfg, inv.scan_families(self.repo, self.cfg))
        meta = {'schema': io_.KEY_SCHEMA, 'key': io_.combine_key(parts), 'parts': parts, 'images': 1, 'elf_images': 1,
                'resolved_sites': 0, 'unresolved_sites': 0, 'unresolved_by_window': {}, 'scope_report': [],
                'truncated': [], 'root_files': 0, 'families': {}, 'rows': {t: len(r) for t, r in tables.items()}}
        texts = {t + '.jsonl': io_.jsonl_text(inv.checklist_row(r) for r in rows) for t, rows in tables.items()}
        texts['families-check.jsonl'] = ''
        meta['sha256'] = {n: io_.sha256_text(x) for n, x in texts.items()}
        for n, text in texts.items():
            self.write('generated/inventory/' + n, text)
        self.write('generated/inventory/checklist.json', io_.json_text(meta))

    def args(self, **kw):
        a = dict(config=os.path.join(self.repo, 'tools/config/inventory-config.json'), out=self.out, check=False,
                 no_coverage=False, sibling={}, skip_siblings=True, update_pins=False)
        a.update(kw)
        return argparse.Namespace(**a)

    def status(self, **kw):
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()) as out:
            code = grade.cmd_status(self.repo, self.args(**kw))
        return code, out.getvalue()

    def read(self, rel):
        with open(os.path.join(self.repo, rel), encoding='utf-8') as f:
            return f.read()

    def summary(self):
        return {r['table']: r for r in json.loads(self.read('generated/inventory/summary.json'))['tables']}


class States(unittest.TestCase):
    def test_five_grades_fold_into_three_states(self):
        self.assertEqual({g: io_.STATE[g] for g in io_.GRADES},
                         {'undocumented': 'To do', 'named-only': 'To do', 'located': 'Partial',
                          'understood': 'Done', 'no-software-dependency': 'Done'})

    def test_established_and_inferred_label_an_entry(self):
        body = ' sets the 0x40 enable bit at offset 0x18 and clears bit 3 of the status word in r5.'
        for label in ('Established.', 'Inferred:'):
            self.assertTrue(grade.LABEL.search(label + body), label)
        for label in ('Unknown.', 'Observed.', 'Software expectation:'):
            self.assertFalse(grade.LABEL.search(label + body), label)

    def test_summary_row_counts_the_states(self):
        rows = [{'status': s} for s in ('understood', 'no-software-dependency', 'located', 'named-only',
                                        'undocumented', 'undocumented')]
        r = grade.summary_row('t', rows, '')
        self.assertEqual((r['done'], r['partial'], r['to_do']), (2, 1, 3))
        self.assertEqual((r['pct_done'], r['pct_partial_or_done']), ('33.3', '50.0'))


class DistinctRoutines(Workspace):
    def test_copies_with_one_name_and_code_hash_are_one_routine(self):
        # a second copy of crmCksum at another address, and a stub of the same bytes under another name
        rows = [frow('crmCksum', 0x1000, 'aa'), frow('crmCksum', 0x2000, 'aa'), frow('crmCksumStub', 0x3000, 'aa'),
                frow('crmOther', 0x4000, 'bb')]
        self.write_checklist(functions=rows)
        self.assertEqual(self.status()[0], 0)
        f = self.summary()['functions']
        self.assertEqual((f['rows'], f['copies']), (3, 4))
        self.assertEqual((f['done'], f['copies_done']), (1, 2))

    def test_routines_keep_other_names_other_code_and_unnamed_or_unhashed_rows_apart(self):
        rows = [{'name': n, 'code_sha': c, 'status': s} for n, c, s in (
            ('f', 'aa', 'undocumented'), ('f', 'aa', 'located'), ('g', 'aa', 'located'), ('f', 'bb', 'located'),
            ('f', '', 'located'), ('f', '', 'undocumented'), ('', 'cc', 'located'), ('', 'cc', 'undocumented'))]
        got = grade.routines(rows)
        self.assertEqual(sorted((r['name'], r['code_sha'], r['status']) for r in got),
                         [('', 'cc', 'located'), ('', 'cc', 'undocumented'), ('f', '', 'located'),
                          ('f', '', 'undocumented'), ('f', 'aa', 'located'), ('f', 'bb', 'located'),
                          ('g', 'aa', 'located')])

    def test_a_table_with_no_code_hash_counts_rows(self):
        r = grade.summary_row('t', [{'status': 'understood'}, {'status': 'understood'}], '')
        self.assertEqual((r['rows'], r['done']), (2, 2))
        self.assertNotIn('copies', r)


class UnnamedRoutines(Workspace):
    """The routines of a flat image have no symbol: a page credits one by the address it writes, or by the
    image offset with the image's load address known."""
    LOAD = 0x9fc00000
    TABLE = '| Address | What | Rating |\n|---|---|---|\n'
    ROLE = 'Reads the keyboard control word at register offset 0x9c, sets bit 0x4 in it and returns the old value.'

    def frow(self, image, addr, name=None):
        r = frow(name or 'sub_%x' % addr, addr)
        r.update(binary=image, elf_section='', code_sha='cd%x' % addr)
        return r

    def brow(self, image, load):
        path, _, member = image.partition('(')
        return dict(BROW, binary=image, _path=path, _member=member.rstrip(')'), kind='firmware', abi='mips',
                    _load=hex(load))

    def setup(self, text, images=('fw/a.bin()',), addrs=(0x9fc00040, 0x9fc00080)):
        funcs = [self.frow(i, a) for i in images for a in addrs]
        self.write_checklist(functions=funcs, binaries=[self.brow(i, self.LOAD) for i in images])
        self.write('software/k/page.md', '# Prom\n\n' + text + '\n')
        self.status()
        return {(r['binary'], int(r['address'], 16)): r['status'] for r in
                io_.read_table(os.path.join(self.out, 'functions.jsonl'))}

    def test_a_row_citing_the_address_credits_that_routine_only(self):
        got = self.setup(self.TABLE + '| `0x9fc00040` | %s | established |' % self.ROLE)
        self.assertEqual(got, {('fw/a.bin()', 0x9fc00040): 'understood', ('fw/a.bin()', 0x9fc00080): 'undocumented'})

    def test_name_at_address_credits_the_routine_at_that_address(self):
        got = self.setup('- `kbd_test@0x9fc00040`: **established.** ' + self.ROLE)
        self.assertEqual(got[('fw/a.bin()', 0x9fc00040)], 'understood')

    def test_an_image_offset_with_the_load_address_known_credits_the_routine(self):
        got = self.setup('- At image offset 0x40: **established.** ' + self.ROLE)
        self.assertEqual(got[('fw/a.bin()', 0x9fc00040)], 'understood')

    def test_an_address_after_calls_is_not_a_subject(self):
        got = self.setup('- `kbd_test` calls 0x9fc00040: **established.** ' + self.ROLE)
        self.assertEqual(got[('fw/a.bin()', 0x9fc00040)], 'undocumented')

    def test_an_entry_about_the_image_file_is_not_about_a_routine(self):
        got = self.setup('- `fw/a.bin` is read as a flat image at 0x9fc00040: **established.** ' + self.ROLE)
        self.assertEqual(got[('fw/a.bin()', 0x9fc00040)], 'undocumented')

    def test_an_address_deep_in_a_sentence_is_not_a_subject(self):
        got = self.setup('A review of this page against the sixth image, read in Ghidra as a flat image at 0x9fc00040: '
                         '**established.** ' + self.ROLE)
        self.assertEqual(got[('fw/a.bin()', 0x9fc00040)], 'undocumented')

    def test_an_arrow_marks_a_callee(self):
        got = self.setup('- `kbd_test` -> 0x9fc00040: **established.** ' + self.ROLE)
        self.assertEqual(got[('fw/a.bin()', 0x9fc00040)], 'undocumented')

    def test_a_range_credits_its_start_only(self):
        got = self.setup(self.TABLE + '| `0x9fc00040-0x9fc00080` | %s | established |' % self.ROLE)
        self.assertEqual((got[('fw/a.bin()', 0x9fc00040)], got[('fw/a.bin()', 0x9fc00080)]),
                         ('understood', 'undocumented'))

    def test_a_bold_subject_is_a_subject(self):
        got = self.setup('- **0x9fc00040**: **established.** ' + self.ROLE)
        self.assertEqual(got[('fw/a.bin()', 0x9fc00040)], 'understood')
        got = self.setup(self.TABLE + '| **0x9fc00040** | %s | established |' % self.ROLE)
        self.assertEqual(got[('fw/a.bin()', 0x9fc00040)], 'understood')

    def test_a_member_name_in_prose_does_not_cite_every_image_with_that_member(self):
        images = ('x/a.bin(kernel)', 'y/a.bin(kernel)')
        got = self.setup('- `sub_a` in `x/a.bin(kernel)` at 0x9fc00040: **established.** A kernel routine. ' + self.ROLE,
                         images=images)
        self.assertEqual((got[(images[0], 0x9fc00040)], got[(images[1], 0x9fc00040)]), ('understood', 'undocumented'))

    def test_an_entry_citing_a_file_with_several_members_credits_only_that_file(self):
        images = ('x/a.bin(l1#0)', 'x/a.bin(l1#1)', 'y/a.bin(l1#0)')
        got = self.setup('- `sub_a` in `x/a.bin` at 0x9fc00040: **established.** ' + self.ROLE, images=images,
                         addrs=(0x9fc00040,))
        self.assertEqual([got[(i, 0x9fc00040)] for i in images], ['understood', 'understood', 'undocumented'])

    def test_a_path_without_its_version_credits_no_version(self):
        images = ('v1/usr/a.bin(kernel)', 'v2/usr/a.bin(kernel)')
        got = self.setup('- `sub_a` in `usr/a.bin(kernel)` at 0x9fc00040: **established.** ' + self.ROLE, images=images,
                         addrs=(0x9fc00040,))
        self.assertEqual([got[(i, 0x9fc00040)] for i in images], ['undocumented', 'undocumented'])

    def test_an_address_two_images_share_credits_the_image_the_entry_cites(self):
        images = ('fw/a.bin()', 'fw/b.bin()')
        got = self.setup('- `sub_a` in `fw/b.bin` at 0x9fc00040: **established.** ' + self.ROLE, images=images)
        self.assertEqual((got[('fw/a.bin()', 0x9fc00040)], got[('fw/b.bin()', 0x9fc00040)]),
                         ('undocumented', 'understood'))
        got = self.setup('| `0x9fc00040` | %s |' % self.ROLE, images=images)
        self.assertEqual(got[('fw/a.bin()', 0x9fc00040)], 'undocumented')


class StatusStep(Workspace):
    def test_status_runs_without_root_and_grades_the_rows(self):
        self.assertFalse(os.path.exists(os.path.join(self.repo, 'root')))
        self.assertEqual(self.status()[0], 0)
        f = self.summary()['functions']
        # crmOther and crmNever share their code under different names: three routines
        self.assertEqual((f['rows'], f['done'], f['partial'], f['to_do']), (3, 1, 0, 2))
        self.assertEqual((f['copies'], f['copies_done'], f['pct_done'], f['pct_done_copies']), (3, 1, '33.3', '33.3'))
        self.assertEqual(f['grades']['named-only'], 1)
        got = io_.read_jsonl(os.path.join(self.out, 'status', 'functions.jsonl'))
        self.assertEqual([(r['row'], r['state'], r['grade']) for r in got],
                         [(0, 'Done', 'understood'), (1, 'To do', 'named-only')])

    def test_blocks_are_written_into_coverage_and_readme(self):
        self.status()
        self.assertIn('| [functions](generated/inventory/functions.jsonl) | 3 |', self.read('COVERAGE.md'))
        self.assertIn('<!-- re-status:begin -->', self.read('README.md'))
        self.assertIn('| functions | 3 | 2 | 0 | 1 | 33.3 | 3 (1) |', self.read('README.md'))
        self.assertTrue(self.read('README.md').startswith('# Crime\n'))

    def test_check_passes_on_current_output_and_fails_after_a_page_change(self):
        self.status()
        self.assertEqual(self.status(check=True)[0], 0)
        self.write('software/k/page.md', '# Crime\n\n' + OTHER + '\n')
        code, out = self.status(check=True)
        self.assertEqual(code, 1)
        self.assertIn('generated/inventory/status/functions.jsonl', out)
        self.assertEqual(self.summary()['functions']['done'], 1, '--check must not write')

    def test_a_stale_checklist_is_refused(self):
        self.cfg['windows'] = [{'name': 'RE', 'lo': '0x0', 'hi': '0x10'}]
        self.write('tools/config/inventory-config.json', json.dumps(self.cfg))
        with self.assertRaises(SystemExit) as ex:
            self.status()
        self.assertIn('config changed', str(ex.exception))

    def test_a_page_change_does_not_stale_the_checklist(self):
        self.write('software/k/page.md', 'anything\n')
        self.assertEqual(self.status()[0], 0)

    def test_a_missing_checklist_is_a_problem_not_a_crash(self):
        os.remove(os.path.join(self.out, 'checklist.json'))
        with self.assertRaises(SystemExit) as ex:
            self.status()
        self.assertIn('checklist.json is missing', str(ex.exception))

    def test_a_table_that_is_not_the_one_recorded_is_refused(self):
        self.write('generated/inventory/mmio.jsonl', '{"window":"x"}\n')
        with self.assertRaises(SystemExit) as ex:
            self.status()
        self.assertIn('mmio.jsonl is not the file checklist.json recorded', str(ex.exception))

    def test_a_missing_families_check_is_refused(self):
        os.remove(os.path.join(self.out, 'families-check.jsonl'))
        with self.assertRaises(SystemExit) as ex:
            self.status()
        self.assertIn('families-check.jsonl is missing', str(ex.exception))

    def test_the_ci_template_sees_files_the_rebuild_added(self):
        with open(os.path.join(HERE, 'templates/re-inventory.yml'), encoding='utf-8') as f:
            text = f.read()
        self.assertNotIn('git diff --exit-code', text)
        self.assertIn('git status --porcelain -- generated/inventory', text)

    def test_checklist_check_names_what_changed_and_needs_no_root(self):
        self.assertFalse(os.path.exists(os.path.join(self.repo, 'root')))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(inv.cmd_checklist(self.args(check=True)), 0)
            self.cfg['windows'] = [{'name': 'RE', 'lo': '0x0', 'hi': '0x10'}]
            self.write('tools/config/inventory-config.json', json.dumps(self.cfg))
            self.assertEqual(inv.cmd_checklist(self.args(check=True)), 1)
        self.assertIn('config', out.getvalue())

    def test_checklist_check_with_no_committed_checklist_is_stale(self):
        os.remove(os.path.join(self.out, 'checklist.json'))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(inv.cmd_checklist(self.args(check=True)), 1)
        self.assertIn('none committed', out.getvalue())


class KeyParts(Workspace):
    def parts(self):
        return inv.key_parts(self.repo, self.cfg, inv.scan_families(self.repo, self.cfg), toolchain=False)

    def test_status_only_config_and_pages_are_not_in_the_key(self):
        before = self.parts()
        self.cfg['docs']['prose'].append('extra/*.md')
        self.cfg['siblings']['more'] = '../more'
        self.write('software/k/page.md', 'changed\n')
        self.assertEqual(self.parts(), before)

    def test_nested_status_only_settings_are_not_in_the_key(self):
        self.cfg.update({'family': 'crime', 'review_required': ['a/*'], 'tokens': {'docs': ['a'], 'context': {}},
                         'ioctls': {'docs': ['a'], 'min_decimal': 1, 'dispatchers': []},
                         'windows': [{'name': 'W', 'docs': ['a'], 'regions': [{'name': 'R', 'docs': ['a']}]}],
                         'bases': [{'type': 'constant', 'why': 'a'}]})
        before = self.parts()
        self.cfg['family'] = 'x'
        self.cfg['review_required'].append('b')
        self.cfg['tokens'].update(docs=['b'], context={'k': ['w']}, value_match=['k'], name_prefixes=['p_'])
        self.cfg['ioctls'].update(docs=['b'], min_decimal=9)
        self.cfg['windows'][0]['docs'].append('b')
        self.cfg['windows'][0]['regions'][0]['docs'].append('b')
        self.cfg['bases'][0]['why'] = 'b'
        self.assertEqual(self.parts(), before)
        self.cfg['windows'][0]['name'] = 'W2'
        self.assertEqual(io_.stale_parts(before, self.parts()), ['config'])

    def test_manifest_and_checklist_config_change_the_key(self):
        before = self.parts()
        self.write('tools/config/inventory-root.sha256', '%s  usr/lib/crm.o\n' % ('0' * 64))
        self.assertEqual(io_.stale_parts(before, self.parts()), ['manifest'])
        self.cfg['binaries'][0]['role'] = 'shared-library'
        self.assertIn('config', io_.stale_parts(before, self.parts()))

    def test_a_file_the_config_names_is_a_checklist_input(self):
        self.cfg['tokens'] = {'sources': [{'type': 'header', 'file': 'devices/x/X.h', 'pattern': 'x', 'label': 'h'}]}
        self.write('devices/x/X.h', '#define A 1\n')
        before = self.parts()
        self.write('devices/x/X.h', '#define A 2\n')
        self.assertEqual(io_.stale_parts(before, self.parts()), ['inputs'])

    def test_a_part_the_machine_cannot_compute_is_not_compared(self):
        self.assertEqual(io_.stale_parts({'toolchain': 'GNU objdump 2.44', 'tool': 'a'},
                                         {'toolchain': None, 'tool': 'a'}), [])
        self.assertEqual(io_.stale_parts({'toolchain': 'GNU objdump 2.44'}, {'toolchain': 'GNU objdump 2.40'}),
                         ['toolchain'])

    def test_a_family_check_is_keyed_by_its_pattern_not_its_role(self):
        body = ['binaries: usr/lib/crm.o', 'members: crm*', 'match: 8c 19 .. ..  03 20 00 08  00 00 00 00',
                'field: slot = u16be@2', 'shape: A wrapper.', 'varies: The slot.', 'role: Inferred. Jumps.']
        a, _ = inv._families.parse(body)
        b, _ = inv._families.parse([ln.replace('Inferred. Jumps.', 'Inferred. Reworded entirely.') for ln in body])
        c, _ = inv._families.parse([ln.replace('8c 19', '8c 1a') for ln in body])
        self.assertEqual(inv._families.family_key(a), inv._families.family_key(b))
        self.assertNotEqual(inv._families.family_key(a), inv._families.family_key(c))


class Siblings(Workspace):
    def sibling(self, roles, family='odsy'):
        """A git checkout whose one commit holds roles.json; returns (path, commit)."""
        path = os.path.join(self.repo, '.cache', 'siblings', 'sib')
        os.makedirs(os.path.join(path, 'generated/inventory'))
        with open(os.path.join(path, 'generated/inventory/roles.json'), 'w') as f:
            f.write(io_.roles_text(family, roles))
        git('init', '-q', cwd=path)
        git('add', '.', cwd=path)
        git('commit', '-q', '-m', 'roles', cwd=path)
        head = subprocess.run(['git', '-C', path, 'rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()
        return path, head

    def test_a_copied_role_is_capped_by_the_siblings_roles_json(self):
        path, _head = self.sibling({'crmCksum': [grade.role_signature(ROLE)]})
        self.assertEqual(self.status(skip_siblings=False, update_pins=True)[0], 0)
        f = self.summary()['functions']
        self.assertEqual((f['done'], f['partial'], f['reused']), (0, 1, 1))
        self.assertEqual(json.loads(self.read('tools/config/inventory-siblings.json'))['sib'], _head)
        self.assertIn('sib ' + _head[:12], self.read('README.md'))

    def test_the_sibling_is_read_at_its_pinned_commit(self):
        path, head = self.sibling({'crmCksum': [grade.role_signature(ROLE)]})
        self.write('tools/config/inventory-siblings.json', json.dumps({'sib': head}))
        with open(os.path.join(path, 'generated/inventory/roles.json'), 'w') as f:
            f.write(io_.roles_text('odsy', {}))
        self.assertEqual(self.status(skip_siblings=False)[0], 0)
        self.assertEqual(self.summary()['functions']['reused'], 1, 'the working tree must not count')

    def test_a_sibling_of_the_same_family_is_refused(self):
        self.sibling({}, family='crime')
        with self.assertRaises(SystemExit) as ex:
            self.status(skip_siblings=False, update_pins=True)
        self.assertIn('own family', str(ex.exception))

    def test_a_same_family_pin_without_roles_json_is_skipped_not_refused(self):
        path, _head = self.sibling({}, family='crime')
        self.drop_roles(path)
        self.assertEqual(self.status(skip_siblings=False, update_pins=True)[0], 0)
        self.assertIn('skipped sib: no roles.json at', self.read('README.md'))

    def drop_roles(self, path):
        os.remove(os.path.join(path, 'generated/inventory/roles.json'))
        with open(os.path.join(path, 'other.txt'), 'w') as f:
            f.write('x')
        git('add', '-A', cwd=path)
        git('commit', '-q', '-m', 'drop roles', cwd=path)

    def test_a_pin_without_roles_json_is_skipped_by_name(self):
        path, _head = self.sibling({})
        self.drop_roles(path)
        self.assertEqual(self.status(skip_siblings=False, update_pins=True)[0], 0)
        pin = json.loads(self.read('tools/config/inventory-siblings.json'))['sib']
        self.assertIn('cross-workspace check: skipped sib: no roles.json at ' + pin[:12], self.read('README.md'))
        self.assertIn('Skipped: sibling sib (no roles.json at %s)' % pin[:12], self.read('COVERAGE.md'))
        self.assertEqual(json.loads(self.read('generated/inventory/summary.json'))['inputs']['siblings'],
                         {'sib': 'skipped'})
        self.assertEqual(self.status(skip_siblings=False, check=True)[0], 0)

    def test_moving_the_pin_to_a_commit_with_roles_json_turns_the_check_on(self):
        path, _head = self.sibling({})
        self.drop_roles(path)
        self.assertEqual(self.status(skip_siblings=False, update_pins=True)[0], 0)
        self.assertEqual(self.summary()['functions']['reused'], 0)
        with open(os.path.join(path, 'generated/inventory/roles.json'), 'w') as f:
            f.write(io_.roles_text('odsy', {'crmCksum': [grade.role_signature(ROLE)]}))
        git('add', '-A', cwd=path)
        git('commit', '-q', '-m', 'roles', cwd=path)
        head = subprocess.run(['git', '-C', path, 'rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()
        self.assertEqual(self.status(skip_siblings=False)[0], 0)
        self.assertEqual(self.summary()['functions']['reused'], 0, 'the old pin stays skipped until it moves')
        self.assertEqual(self.status(skip_siblings=False, update_pins=True)[0], 0)
        self.assertEqual(json.loads(self.read('tools/config/inventory-siblings.json'))['sib'], head)
        self.assertEqual(self.summary()['functions']['reused'], 1)
        self.assertIn('sib ' + head[:12], self.read('README.md'))

    def test_a_git_failure_listing_the_pin_is_an_error(self):
        self.sibling({})
        real = grade.git

        def failing(path, *args):
            if args[:1] == ('ls-tree',):
                return subprocess.CompletedProcess(args, 128, '', 'fatal: simulated failure')
            return real(path, *args)

        with mock.patch.object(grade, 'git', failing), self.assertRaises(SystemExit) as ex:
            self.status(skip_siblings=False, update_pins=True)
        self.assertIn('cannot list generated/inventory/roles.json at commit', str(ex.exception))

    def test_skip_siblings_names_each_skipped_sibling_in_the_readme(self):
        self.assertEqual(self.status()[0], 0)
        self.assertIn('cross-workspace check: skipped sib: skipped by --skip-siblings.', self.read('README.md'))

    def test_a_malformed_roles_json_is_a_problem_not_a_crash(self):
        for text in ('not json', '[]', '{"family":"odsy"}', '{"family":"odsy","roles":{"f":"text"}}',
                     '{"family":"odsy","roles":{"f":[1]}}', '{"family":"odsy","roles":[]}'):
            path, head = self.sibling({})
            with open(os.path.join(path, 'generated/inventory/roles.json'), 'w') as f:
                f.write(text)
            git('commit', '-q', '-am', 'bad', cwd=path)
            with self.assertRaises(SystemExit, msg=text) as ex:
                self.status(skip_siblings=False, update_pins=True)
            self.assertIn('is not a roles file', str(ex.exception), text)
            shutil.rmtree(path)

    def test_a_pin_the_checkout_lacks_says_so_instead_of_no_roles_json(self):
        path, _head = self.sibling({})
        self.write('tools/config/inventory-siblings.json', json.dumps({'sib': 'f' * 40}))
        with self.assertRaises(SystemExit) as ex:
            self.status(skip_siblings=False)
        self.assertIn('is not in the checkout', str(ex.exception))
        self.assertNotIn('has no', str(ex.exception))

    def test_roles_json_lists_each_functions_role_on_its_own_line(self):
        self.status()
        lines = self.read('generated/inventory/roles.json').splitlines()
        self.assertTrue(any(ln.startswith('"crmCksum":[') for ln in lines))
        self.assertEqual(json.loads('\n'.join(lines))['family'], 'crime')


class Formats(unittest.TestCase):
    def test_jsonl_is_one_canonical_line_per_row(self):
        text = io_.jsonl_text([{'b': 1, 'a': 'é'}, {'a': 2}])
        self.assertEqual(text, '{"a":"é","b":1}\n{"a":2}\n')

    def test_the_unhashed_file_formats_are_pinned(self):
        # inventory_io is not in the key's tool part: a change to these bytes must bump KEY_SCHEMA instead
        self.assertEqual(io_.dumps({'b': [1, 'é'], 'a': None}), '{"a":null,"b":[1,"é"]}')
        self.assertEqual(io_.json_text({'b': 1, 'a': [2]}), '{\n  "a": [\n    2\n  ],\n  "b": 1\n}\n')
        self.assertEqual(io_.combine_key({'a': 1}), io_.sha256_text('{"a":1}'))

    def test_replace_block_replaces_between_markers_and_inserts_when_absent(self):
        b = '<!-- re-status:begin -->\nx\n<!-- re-status:end -->'
        self.assertEqual(io_.replace_block('# T\n\npara\n\n' + b + '\n\nrest\n', 'NEW', io_.README_BEGIN, io_.README_END),
                         '# T\n\npara\n\nNEW\n\nrest\n')
        self.assertEqual(io_.replace_block('# T\n\npara\n\nrest\n', 'NEW', io_.README_BEGIN, io_.README_END),
                         '# T\n\npara\n\nNEW\n\nrest\n')

    def test_a_readme_block_is_not_read_as_a_page(self):
        lines = ['# T', io_.README_BEGIN, '`crmCksum` listed here', io_.README_END, 'tail']
        self.assertEqual(grade.strip_generated(lines), ['# T', '', '', '', 'tail'])


class Workers(unittest.TestCase):
    def test_workers_are_spawned_not_forked(self):
        used = []

        class Pool:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def imap(self, fn, jobs, chunk):
                return (fn(j) for j in jobs)

        class Ctx:
            def Pool(self, n, **kw):
                return Pool()

        real = inv.multiprocessing.get_context
        inv.multiprocessing.get_context = lambda m: used.append(m) or Ctx()
        try:
            inv.run_units({}, 2, tempfile.gettempdir(), [])
        finally:
            inv.multiprocessing.get_context = real
        self.assertEqual(used, ['spawn'])


def have_objdump():
    try:
        inv.toolchain_objdump()
        return True
    except SystemExit:
        return False


def tiny_elf(funcs, base=0x400000):
    """A big-endian o32 executable with .text holding each (name, [instruction words]) and a symbol table."""
    text, strtab, syms = b'', b'\0', [bytes(16)]
    for name, words in funcs:
        syms.append(struct.pack('>IIIBBH', len(strtab), base + len(text), 4 * len(words), 0x12, 0, 1))
        strtab += name.encode() + b'\0'
        text += b''.join(struct.pack('>I', w) for w in words)
    symtab, shstr = b''.join(syms), b'\0.text\0.symtab\0.strtab\0.shstrtab\0'
    offs, off = [], 52
    for part in (text, symtab, strtab, shstr):
        offs.append(off)
        off += len(part)
    pad = -off % 4
    sh = [bytes(40), struct.pack('>10I', 1, 1, 6, base, offs[0], len(text), 0, 0, 4, 0),
          struct.pack('>10I', 7, 2, 0, 0, offs[1], len(symtab), 3, 1, 4, 16),
          struct.pack('>10I', 15, 3, 0, 0, offs[2], len(strtab), 0, 0, 1, 0),
          struct.pack('>10I', 23, 3, 0, 0, offs[3], len(shstr), 0, 0, 1, 0)]
    ehdr = b'\x7fELF' + bytes([1, 2, 1, 0]) + bytes(8) + struct.pack('>HHIIIIIHHHHHH', 2, 8, 1, base, 0, off + pad,
                                                                       0x1000, 52, 0, 0, 40, 5, 4)
    return ehdr + text + symtab + strtab + shstr + bytes(pad) + b''.join(sh)


@unittest.skipUnless(have_objdump(), 'no MIPS objdump here (run it in the toolchain image)')
class RealWorkers(unittest.TestCase):
    def test_a_spawned_worker_gives_what_one_process_gives(self):
        import inventory     # the module itself, so a spawned worker can unpickle analyse_unit from it
        poke = [0x3c081400, 0xad040020, 0x03e00008, 0]      # lui t0,0x1400; sw a0,0x20(t0); jr ra; nop
        repo = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, repo)
        os.makedirs(os.path.join(repo, 'root/usr/lib'))
        for lib in ('crm.so', 'crm2.so'):
            with open(os.path.join(repo, 'root/usr/lib', lib), 'wb') as f:
                f.write(tiny_elf([('crm_' + lib[:-3], poke), ('crmIdle', [0x03e00008, 0])]))
        cfg = {'windows': [{'name': 'CRIME', 'size': '0x1000000', 'physical': '0x14000000'}],
               'bases': [{'type': 'constant', 'lo': '0x14000000', 'hi': '0x15000000', 'window': 'CRIME',
                          'translate': True, 'label': 'c'}],
               'binaries': [{'group': 'g', 'role': 'board-library', 'paths': ['usr/lib/*.so']}]}
        saved, inventory.REPO = inventory.REPO, repo
        self.addCleanup(setattr, inventory, 'REPO', saved)
        got = {}
        for jobs in (1, 2):
            tmp = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, tmp)
            got[jobs] = inventory.run_units(cfg, jobs, tmp, inventory.scope(cfg))
        self.assertEqual(sorted(got[1]['funcs']), ['usr/lib/crm.so', 'usr/lib/crm2.so'])
        self.assertEqual(sorted(got[1]['mmio']), [('CRIME', 0x20)])
        self.assertEqual(got[1]['mmio'][('CRIME', 0x20)]['sites'], 2)
        self.assertEqual(got[2], got[1])


class ToolDigest(unittest.TestCase):
    """The tool part of the key covers the code the checklist runs, found from the imports."""

    def setUp(self):
        self.tools = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tools)
        self.files = {'inventory.py': 'import a\nimport inventory_io\n\ndef f():\n    import pkg.mod\n'
                                      '    from other import thing\n    import inventory_grade\n',
                      'a.py': 'x = 1\n', 'pkg/__init__.py': '', 'pkg/mod.py': 'from . import sibling\n',
                      'pkg/sibling.py': 'y = 1\n', 'other.py': 'thing = 1\n', 'unrelated.py': 'z = 1\n',
                      'inventory_io.py': 'w = 1\n', 'inventory_grade.py': 'v = 1\n'}
        for rel, text in self.files.items():
            self.put(rel, text)
        self.repo = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.repo)
        os.makedirs(os.path.join(self.repo, 'scripts'))
        with open(os.path.join(self.repo, 'scripts/prep.py'), 'w') as f:
            f.write('import a\nVALUE = 1\n')
        self.cfg = {'prepare': [['python3', 'scripts/prep.py', '{tmp}']]}

    def put(self, rel, text):
        path = os.path.join(self.tools, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w') as f:
            f.write(text)

    def digest(self, cfg=None):
        return common.tool_digest(self.repo, self.cfg if cfg is None else cfg, self.tools)

    def test_every_imported_file_moves_the_digest_and_status_code_does_not(self):
        base = self.digest()
        for rel in ('inventory.py', 'a.py', 'pkg/__init__.py', 'pkg/mod.py', 'pkg/sibling.py', 'other.py'):
            self.put(rel, self.files[rel] + '# touched\n')
            self.assertNotEqual(self.digest(), base, rel)
            self.put(rel, self.files[rel])
        for rel in ('inventory_io.py', 'inventory_grade.py', 'unrelated.py'):
            self.put(rel, self.files[rel] + '# touched\n')
            self.assertEqual(self.digest(), base, rel)
            self.put(rel, self.files[rel])

    def test_a_prepare_script_and_its_imports_move_the_digest(self):
        base = self.digest()
        with open(os.path.join(self.repo, 'scripts/prep.py'), 'a') as f:
            f.write('VALUE = 2\n')
        self.assertNotEqual(self.digest(), base)
        self.assertNotEqual(self.digest({}), self.digest(), 'a config with no prepare script has no script part')

    def test_a_microcode_module_the_config_names_moves_the_digest(self):
        labels = [lab for lab, _p in common.tool_files(self.repo, {'ucode': [{'module': 'buzz_ucode_disasm'}]})]
        self.assertIn('odsy/buzz_ucode_disasm.py', labels)

    def test_the_real_closure_has_what_the_review_found_missing(self):
        labels = {lab for lab, _p in common.tool_files(self.repo, {})}
        for want in ('inventory.py', '_layout.py', '_workspace.py', 'facts.py', 'hostfacts.py', 'firmware_layout.py',
                     'sysco/sysco_tables.py', 'prom/__init__.py', 'toolchain.py'):
            self.assertIn(want, labels)
        self.assertFalse({'inventory_io.py', 'inventory_grade.py'} & labels)

    def test_unpacking_an_image_does_not_key_on_the_symbol_naming(self):
        labels = {lab for lab, _p in common.tool_files(self.repo, {})}
        self.assertIn('prom/elf.py', labels)
        self.assertEqual([x for x in sorted(labels) if x.startswith('prom/symbols/')], [])

    def test_the_toolchain_names_objdump_dwarfdump_and_pyelftools(self):
        real = common.tool_version
        common.tool_version = lambda argv: 'v1 ' + os.path.basename(argv[0])
        self.addCleanup(setattr, common, 'tool_version', real)
        got = common.toolchain_version()
        if got is not None:      # a host with no MIPS objdump compares nothing
            self.assertRegex(got, r'^v1 .*objdump; dwarfdump (v1 .*|None); pyelftools ')


class StatusOnlyConfig(unittest.TestCase):
    """Which config paths the checklist and the grading code read, found from their syntax trees. Reads through an
    attribute (self.bases) are not followed, so this checks the direct reads only."""

    @staticmethod
    def defs(tree):
        return {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}

    def reachable(self, defs, roots):
        seen, todo = set(), list(roots)
        while todo:
            name = todo.pop()
            if name in seen or name not in defs:
                continue
            seen.add(name)
            todo += [n.id for n in ast.walk(defs[name]) if isinstance(n, ast.Name)]
        return seen

    def reads(self, defs, names):
        found = set()
        for name in names:
            for fn in [n for n in ast.walk(defs[name]) if isinstance(n, ast.FunctionDef)]:
                env = {a.arg: () for a in fn.args.args if a.arg == 'cfg'}
                found |= self.walk(fn, env)
        return found

    def path(self, node, env, found):
        if isinstance(node, ast.Name):
            return env.get(node.id)
        if isinstance(node, ast.Attribute):
            return () if node.attr == 'cfg' else None
        if isinstance(node, ast.BoolOp):
            return next((p for p in (self.path(v, env, found) for v in node.values) if p is not None), None)
        if isinstance(node, ast.IfExp):
            return self.path(node.body, env, found)
        base = key = None
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'dict' and node.args:
            return self.path(node.args[0], env, found)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'get' \
                and node.args:
            base, key = self.path(node.func.value, env, found), node.args[0]
        elif isinstance(node, ast.Subscript):
            base, key = self.path(node.value, env, found), node.slice
        if base is None:
            return None
        got = base + ((key.value,) if isinstance(key, ast.Constant) and isinstance(key.value, str) else ('*',))
        found.add(got)
        return got

    def walk(self, fn, env):
        found = set()
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                env[n.targets[0].id] = self.path(n.value, env, found)
            elif isinstance(n, (ast.For, ast.comprehension)) and isinstance(n.target, ast.Name):
                p = self.path(n.iter, env, found)
                env[n.target.id] = None if p is None else p + ('*',)
            elif isinstance(n, (ast.Call, ast.Subscript)):
                self.path(n, env, found)
        return found

    def covered(self, path, listed):
        return any(len(p) <= len(path) and all(a in (b, '*') or b == '*' for a, b in zip(p, path))
                   for p in listed)

    def sides(self):
        defs = {}
        for name in ('inventory.py', 'inventory_common.py', 'inventory_grade.py', '_families.py', '_workspace.py'):
            with open(os.path.join(HERE, name), encoding='utf-8') as f:
                defs.update(self.defs(ast.parse(f.read())))
        checklist = self.reachable(defs, ['cmd_checklist', 'analyse_unit'])
        grading = self.reachable(defs, ['cmd_status'])
        return self.reads(defs, checklist), self.reads(defs, grading)

    def test_the_checklist_reads_no_status_only_path(self):
        checklist, _grading = self.sides()
        # the page lists are read for the families and the root manifest, which are key parts of their own
        bad = [p for p in checklist if self.covered(p, common.STATUS_ONLY_CONFIG) and p[0] != 'docs']
        self.assertEqual(bad, [])

    def test_every_path_only_the_grading_reads_is_listed(self):
        checklist, grading = self.sides()
        # the checklist reads these through Model.windows, which the walker does not follow
        through_model = {('windows', '*', 'physical'), ('windows', '*', 'regions', '*', 'name')}
        missing = sorted(p for p in grading - checklist - through_model if not self.covered(p, common.STATUS_ONLY_CONFIG))
        self.assertEqual(missing, [])

    def test_the_walker_finds_a_nested_read(self):
        defs = self.defs(ast.parse("def f(cfg):\n    tk = cfg.get('tokens', {})\n    for w in cfg['windows']:\n"
                                   "        w.get('docs')\n    return tk.get('docs') or []\n"))
        self.assertEqual(self.reads(defs, ['f']), {('tokens',), ('tokens', 'docs'), ('windows',),
                                                   ('windows', '*', 'docs')})


class PageCache(Workspace):
    """The per-page parse records under .cache/inventory-pages."""

    def setUp(self):
        super().setUp()
        self.write('software/k/two.md', '# Two\n\n- `crmNever` is mentioned here and nothing more.\n')
        self.cache = os.path.join(self.repo, '.cache/inventory-pages')

    def outputs(self):
        got = {}
        for top in ('generated/inventory', 'COVERAGE.md', 'README.md'):
            base = os.path.join(self.repo, top)
            paths = [base] if os.path.isfile(base) else [os.path.join(d, f) for d, _s, fs in os.walk(base) for f in fs]
            for p in paths:
                if 'jsonl' in p and os.sep + 'status' + os.sep not in p and 'families' not in p:
                    continue        # the checklist inputs
                with open(p, encoding='utf-8') as f:
                    got[os.path.relpath(p, self.repo)] = f.read()
        return got

    def parsed(self, **kw):
        """The pages the status step parsed, not replayed from the cache."""
        real, seen = grade.DocIndex.read_md, []
        with mock.patch.object(grade.DocIndex, 'read_md', lambda me, rel, index: seen.append(rel) or real(me, rel, index)):
            self.status(**kw)
        return sorted(seen)

    def test_warm_output_equals_cold_output(self):
        self.assertEqual(len(self.parsed()), 4)
        self.status()           # COVERAGE.md holds the block the first run wrote, so it is a new page
        cold = self.outputs()
        self.assertEqual(len(os.listdir(self.cache)), 4)
        self.assertEqual(self.parsed(), [])
        self.assertEqual(self.outputs(), cold)
        shutil.rmtree(self.cache)
        self.status()
        self.assertEqual(self.outputs(), cold)

    def test_editing_one_page_parses_only_that_page(self):
        self.status()
        self.status()
        self.write('software/k/two.md', '# Two\n\n- `crmNever` is mentioned here, still nothing more.\n')
        self.assertEqual(self.parsed(), ['software/k/two.md'])
        self.assertEqual(len(os.listdir(self.cache)), 4, 'the new record replaces the old one')

    def test_editing_the_grader_invalidates_every_record(self):
        self.status()
        self.status()
        with mock.patch.object(grade, '_GRADER_VERSION', 'another grader'):
            self.assertEqual(len(self.parsed()), 4)
        self.assertEqual(len(self.parsed()), 4, 'the records of the other grader are not read back')

    def test_the_key_names_the_page_its_path_and_how_it_is_read(self):
        k = grade.page_key('md', 'a.md', False, False, b'x')
        for other in (('md', 'b.md', False, False, b'x'), ('md', 'a.md', True, False, b'x'),
                      ('md', 'a.md', False, True, b'x'), ('md', 'a.md', False, False, b'y'),
                      ('h', 'a.md', False, False, b'x')):
            self.assertNotEqual(grade.page_key(*other), k, other)

    def test_a_cache_that_cannot_be_written_or_read_changes_nothing(self):
        self.status()
        want = self.outputs()
        shutil.rmtree(self.cache)
        os.makedirs(os.path.dirname(self.cache), exist_ok=True)
        with open(self.cache, 'w') as f:        # a file where the directory should be
            f.write('x')
        self.status()
        self.assertEqual(self.outputs(), want)
        os.remove(self.cache)
        os.makedirs(self.cache)
        for n in ('0' * 64 + '.pkl',):
            with open(os.path.join(self.cache, n), 'wb') as f:
                f.write(b'not a pickle')
        self.assertEqual(len(self.parsed()), 4)
        self.assertEqual(self.outputs(), want)
        with open(os.path.join(self.cache, os.listdir(self.cache)[0]), 'wb') as f:
            f.write(b'\x80truncated')
        self.status()
        self.assertEqual(self.outputs(), want)


class RoleHedgeGuard(unittest.TestCase):
    def test_the_per_name_pattern_is_built_only_when_the_text_says_what(self):
        subj = frozenset({('id', 'crmFoo')})
        with mock.patch.object(grade.re, 'search', wraps=grade.re.search) as search:
            self.assertIsNone(grade.role_hedge('It copies the block.', subj))
            self.assertEqual(search.call_count, 0)
            m = grade.role_hedge('What `crmFoo` does is not shown.', subj)
            self.assertIsNotNone(m)
            self.assertEqual(search.call_count, 1)



class ReadTable(Workspace):
    def test_a_tool_gets_string_rows_with_their_status_columns(self):
        self.status()
        rows = io_.read_table(os.path.join(self.out, 'functions.jsonl'))
        self.assertEqual([(r['name'], r['status'], r['size']) for r in rows],
                         [('crmCksum', 'understood', '64'), ('crmOther', 'named-only', '64'),
                          ('crmNever', 'undocumented', '64')])
        self.assertFalse([k for r in rows for k in r if k.startswith('_')])


class Audits(Workspace):
    AUDIT = {'table': 'functions', 'date': '2026-01-01', 'sample': 10, 'real': 9, 'shallow': 1, 'wrong': 0}

    def test_the_latest_audit_of_a_table_reaches_the_summary(self):
        self.write('generated/inventory/audits.jsonl', io_.jsonl_text([
            dict(self.AUDIT, date='2025-12-01', real=5), self.AUDIT]))
        self.status()
        f = self.summary()['functions']
        self.assertEqual((f['audited_real_pct'], f['audited_sample'], f['audited_date']), ('90.0', 10, '2026-01-01'))

    def test_the_one_shot_converter_turns_the_tsv_into_the_jsonl(self):
        import audits_to_jsonl
        text = ('# comment line\ntable\tdate\tsample\treal\tshallow\twrong\tnote\n'
                'functions\t2026-01-01\t10\t9\t1\t0\tsample at abc\n')
        self.assertEqual(io_.jsonl_text(json.loads(ln) for ln in audits_to_jsonl.convert(text).splitlines()),
                         io_.jsonl_text([dict(self.AUDIT, note='sample at abc')]))


if __name__ == '__main__':
    unittest.main()

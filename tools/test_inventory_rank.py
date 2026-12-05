#!/usr/bin/env python3
"""Tests of `inventory.py status --rank-families` (inventory_rank.py) on synthetic rows.

Needs no root/ and no pyelftools. Run from the repository root: python3 tools/test_inventory_rank.py
"""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import inventory_rank as rank  # noqa: E402
import test_inventory_status as tis  # noqa: E402

LIB = '6.5/lib/libc.so.1'
OTHER = '6.5/usr/cpu/IP27boot/os.a(str.o)'


class InWorkspace(tis.Workspace):
    def refused(self, text):
        with self.assertRaises(SystemExit) as ex:
            self.status(rank_families=True, top=5, json=False)
        self.assertIn(text, str(ex.exception))

    def edit_json(self, rel, change):
        path = os.path.join(self.repo, rel)
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
        change(data)
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(data, f)

    def test_a_checklist_below_schema_2_is_refused(self):
        self.assertEqual(self.status()[0], 0)
        self.edit_json('generated/inventory/checklist.json', lambda m: m.update(schema=1))
        self.refused('predates the `_touch` flag')

    def test_a_status_never_run_or_from_another_checklist_is_refused(self):
        self.refused('was not made from this checklist')
        self.assertEqual(self.status()[0], 0)
        self.edit_json('generated/inventory/summary.json', lambda m: m.update(checklist_key='0' * 64))
        self.refused('was not made from this checklist')

    def test_a_table_that_is_not_the_recorded_one_is_refused(self):
        self.assertEqual(self.status()[0], 0)
        with open(os.path.join(self.out, 'functions.jsonl'), 'a', encoding='utf-8') as f:
            f.write('{}\n')
        self.refused('is not the file checklist.json recorded')

    def test_a_status_row_past_the_table_is_refused(self):
        self.assertEqual(self.status()[0], 0)
        os.makedirs(os.path.join(self.out, 'status'), exist_ok=True)
        with open(os.path.join(self.out, 'status', 'functions.jsonl'), 'w', encoding='utf-8') as f:
            f.write('{"row":99,"grade":"understood","doc":"","section":"","state":"Done"}\n')
        self.refused('names row 99')

    def test_rank_families_prints_and_writes_nothing(self):
        self.assertEqual(self.status()[0], 0)
        before = {p: self.read(p) for p in ('generated/inventory/summary.json', 'COVERAGE.md')}
        code, out = self.status(rank_families=True, top=5, json=False)
        self.assertEqual(code, 0)
        self.assertIn('3 distinct routines in scope, 2 open', out)
        self.assertEqual(before, {p: self.read(p) for p in before})


class Rank(unittest.TestCase):
    def test_stems(self):
        self.assertEqual([rank.stem(n) for n in ('xfs_trans_alloc', '_xfs_force', '__tcp_input', 'glVertex3f',
                                                  'strcpy', 'x86emuOp_aaa', 'sub_1000', 'ioctl')],
                         ['xfs', 'xfs', 'tcp', 'gl', 'str', 'x86emuOp', 'sub', 'ioc'])

    def test_binary_keys_drop_the_release_and_the_directory(self):
        self.assertEqual([rank.binary_key(b) for b in (LIB, OTHER, '6.5/unix.IP27')],
                         ['libc.so.1', 'os.a(str.o)', 'unix.IP27'])

    def rows(self):
        def r(name, binary, sha, grade='undocumented', **kw):
            d = {'name': name, 'binary': binary, 'code_sha': sha, 'grade': grade, 'scope': 'in', '_unknown': False}
            d.update(kw)
            return d
        return [r('xfs_a', '6.5/unix.IP27', '1'), r('xfs_a', '6.5/unix.IP30', '1'),      # one routine, two copies
                r('xfs_b', '6.5/unix.IP27', '2', 'understood'), r('xfs_c', '6.5/unix.IP27', '3', '_touch', _touch=True),
                r('xfs_d', '6.5/unix.IP27', '4', 'located'), r('xfs_e', '6.5/unix.IP27', '5', scope='out:3'),
                r('xfs_f', '6.5/unix.IP27', '6', _unknown=True), r('xfs_g', '6.5/unix.IP27', '7'),
                r('str_a', '6.5/lib/libc.so.1', '8'), r('str_b', '6.5/lib/libc.so.1', '9'),
                r('str_c', '6.5/lib/libc.so.1', 'a')]

    def test_open_routines_count_once_and_skip_done_hardware_and_out_of_scope_rows(self):
        rows = [dict(x, grade='undocumented') if x['grade'] == '_touch' else x for x in self.rows()]
        rep = rank.rank(rows, {'mmio': [{'functions': 'xfs_g', 'example': ''}]})
        by = {r['label']: r for r in rep['by_stem']}
        self.assertEqual((by['xfs']['open'], by['xfs']['done'], by['xfs']['hardware'], by['xfs']['total']),
                         (2, 1, 2, 5))                    # xfs_a, xfs_d open; xfs_b done; xfs_c, xfs_g hardware
        self.assertEqual([r['label'] for r in rep['by_stem']], ['str', 'xfs'])
        self.assertEqual(rep['routines'], 8)

    def test_a_routine_the_guard_would_refuse_is_not_open(self):
        rows = [dict(x, grade='undocumented') if x['grade'] == '_touch' else x for x in self.rows()]
        rows += [{'name': 'xfs_amb', 'binary': '6.5/unix.IP27', 'code_sha': 'a1', 'grade': 'undocumented',
                  'scope': 'in', '_unknown': False, 'rejected': 'multi-unit'},
                 {'name': 'xfs_mix', 'binary': '6.5/unix.IP27', 'code_sha': 'a2', 'grade': 'undocumented',
                  'scope': 'in', '_unknown': False, 'rejected': 'shared-address'},
                 {'name': 'xfs_mix', 'binary': '6.5/unix.IP30', 'code_sha': 'a2', 'grade': 'undocumented',
                  'scope': 'in', '_unknown': False, 'rejected': ''}]
        rep = rank.rank(rows, {})
        xfs = next(r for r in rep['by_stem'] if r['label'] == 'xfs')
        self.assertEqual((xfs['open'], xfs['ambiguous'], xfs['hardware']), (4, 1, 1))     # xfs_mix has one clean copy
        self.assertIn(' ambiguous ', rank.text(rep))

    def test_the_binary_list_groups_a_routine_under_each_binary_that_holds_it(self):
        rep = rank.rank([dict(x, grade='undocumented') if x['grade'] == '_touch' else x for x in self.rows()], {})
        by = {r['label']: r['open'] for r in rep['by_binary']}
        self.assertEqual(by, {'unix.IP27': 3, 'unix.IP30': 1, 'libc.so.1': 3})
        xfs = next(r for r in rep['by_stem'] if r['label'] == 'xfs')
        self.assertEqual(xfs['binaries'], [['unix.IP27', 3], ['unix.IP30', 1]])


if __name__ == '__main__':
    unittest.main()

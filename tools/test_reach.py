#!/usr/bin/env python3
"""Tests of reach.py on a small assembled object, and of how `inventory.py status` reads reach.jsonl.

Run: tools/re-run python3 retools/tools/test_reach.py   (REACH_REQUIRED=1 turns a missing toolchain into a failure)
"""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
try:
    import inventory_grade as grade
    import inventory_io
    import reach
except ImportError:      # the toolchain image has pyelftools; a bare host may not
    reach = None

AS = shutil.which('mips64-linux-gnuabi64-as')

# name -> (body, expected verdict)
ROUTINES = {
    'store_mmio': ('lui $8,0xbf48\n sw $4,0($8)\n jr $31\n nop', 'direct'),
    'calls_store': ('addiu $29,$29,-32\n sw $31,28($29)\n jal store_mmio\n nop\n lw $31,28($29)\n jr $31\n'
                    ' addiu $29,$29,32', 'reaches'),
    'libc_only': ('addiu $29,$29,-32\n sw $31,28($29)\n lui $4,%hi(buf)\n jal strlen\n addiu $4,$4,%lo(buf)\n'
                  ' lw $31,28($29)\n jr $31\n addiu $29,$29,32', 'not-hardware'),
    'indirect_call': ('addiu $29,$29,-32\n sw $31,28($29)\n jalr $4\n nop\n lw $31,28($29)\n jr $31\n'
                      ' addiu $29,$29,32', 'indirect'),
    'leaves_file': ('j printf\n nop', 'external'),
    'store_arg': ('jr $31\n sw $0,4($4)', 'pointer'),
    'store_arg_global': ('lui $4,%hi(buf)\n j store_arg\n addiu $4,$4,%lo(buf)', 'not-hardware'),
    'store_arg_loaded': ('lui $8,%hi(buf)\n j store_arg\n lw $4,%lo(buf)($8)', 'pointer'),
    'ioctl_send': ('j ioctl\n li $5,10003', 'direct'),
}


@unittest.skipUnless((reach and AS) or os.environ.get('REACH_REQUIRED'), 'no MIPS toolchain here')
class Verdicts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        src = os.path.join(cls.tmp, 'f.s')
        with open(src, 'w') as f:
            f.write('.set noreorder\n.set noat\n.text\n')
            for name, (body, _) in ROUTINES.items():
                f.write('.globl %s\n.ent %s\n%s:\n %s\n.end %s\n.size %s,.-%s\n' % ((name,) * 3 + (body,) + (name,) * 3))
            f.write('.bss\nbuf: .space 64\n')
        obj = os.path.join(cls.tmp, 'f.o')
        subprocess.run([AS, '-32', '-mno-pdr', '-o', obj, src], check=True)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            reach.main([obj])
        cls.rows = {r['name']: r for r in map(json.loads, out.getvalue().splitlines())}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def test_verdicts(self):
        self.assertEqual({n: r['verdict'] for n, r in self.rows.items()}, {n: v for n, (_, v) in ROUTINES.items()})

    def test_a_reaching_routine_names_its_path(self):
        self.assertEqual((self.rows['calls_store']['depth'], self.rows['calls_store']['via']), (1, ['store_mmio']))


@unittest.skipUnless(reach, 'no pyelftools here')
class Grading(unittest.TestCase):
    def test_only_unsettled_rows_are_graded_and_a_stale_file_is_refused(self):
        rows = [{'binary': 'b', 'name': n, 'status': s} for n, s in
                (('open', 'undocumented'), ('partial', 'located'), ('done', 'understood'), ('other', 'undocumented'))]
        meta = {'checklist_key': 'k', 'tool': inventory_io.tool_digest()}
        verdicts = [{'binary': 'b', 'name': r['name'], 'sha256': 's',
                     'verdict': 'pointer' if r['name'] == 'other' else 'not-hardware'} for r in rows]
        with tempfile.NamedTemporaryFile('w', suffix='.jsonl') as f:
            f.write(inventory_io.jsonl_text([meta] + verdicts))
            f.flush()
            problems = []
            grade.apply_reach(f.name, rows, [{'binary': 'b', 'sha256': 's'}], 'other key', problems)
            self.assertEqual((len(problems), rows[0]['status']), (1, 'undocumented'))
            grade.apply_reach(f.name, rows, [{'binary': 'b', 'sha256': 's'}], 'k', [])
        self.assertEqual([r['status'] for r in rows], ['not-hardware', 'not-hardware', 'understood', 'undocumented'])


if __name__ == '__main__':
    unittest.main()

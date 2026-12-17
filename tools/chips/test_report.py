#!/usr/bin/env python3
"""Tests for report.py.

Run: python3 tools/chips/test_report.py
The disagreement section must say what join.py compared (presence and access direction), so an empty one
is not read as agreement on reset values, widths or fields.
"""
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
COLS = ['variant', 'offset', 'idx', 'name', 'access_seen', 'widths', 'functions', 'sites', 'model', 'model_detail',
        'datasheet', 'datasheet_ref', 'spec', 'spec_ref', 'tasks', 'example', 'space']


class Disagreements(unittest.TestCase):
    def report(self, **row):
        base = dict(variant='v', offset='0x20', idx='0', name='r', access_seen='r', widths='8', functions='1', sites='1',
                    model='handled-specified', model_detail='', datasheet='listed', datasheet_ref='', spec='present',
                    spec_ref='', tasks='', example='', space='')
        base.update(row)
        with tempfile.TemporaryDirectory() as tmp:
            w = os.path.join(tmp, 'w')
            os.mkdir(w)
            with open(os.path.join(w, 'x-census.tsv'), 'w') as f:
                f.write('\t'.join(COLS) + '\n' + '\t'.join(base[c] for c in COLS) + '\n')
            for p, text in (('w/sites.tsv', 'basis\n'), ('w/scope.tsv', 'image\tsites\n'), ('w/x-census.summary.json', '{"unreached": {}}'),
                            ('w/scan-stats.json', '{}'), ('x.json', '{"asic": "x", "images": []}')):
                with open(os.path.join(tmp, p), 'w') as f:
                    f.write(text)
            out = os.path.join(tmp, 'out.md')
            subprocess.run([sys.executable, os.path.join(HERE, 'report.py'), os.path.join(tmp, 'x.json'), '--dir', w,
                            '--repo', tmp, '--out', out], check=True, capture_output=True, cwd=tmp)
            with open(out) as f:
                return f.read()

    def test_an_empty_section_names_what_was_compared(self):
        text = self.report()
        self.assertIn('None found in register presence or access direction.', text)
        self.assertIn('Reset values, widths and field definitions are not compared.', text)

    def test_an_access_conflict_is_listed(self):
        text = self.report(spec='conflict-access', tasks='datasheet and spec disagree on access')
        self.assertNotIn('None found in register presence', text)
        self.assertIn('datasheet and spec disagree on access', text)


if __name__ == '__main__':
    unittest.main()

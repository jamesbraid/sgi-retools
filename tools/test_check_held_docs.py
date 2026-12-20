#!/usr/bin/env python3
"""Tests for check-held-docs against a small catalogue built here."""
import os
import subprocess
import sys
import tempfile
import unittest

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'check-held-docs')

DOCS = ('# comment\n'
        'have\tsgi-tech/007-3968-003-hd-io.pdf\thttp://x/a.pdf\t-\t[sgi-original] SGI 007-3968-003 "HD I/O Board Owner\u2019s Guide August 2000" (guide)\n'
        'have\tcpu/itanium-245317.pdf\thttp://x/b.pdf\t-\tIntel Itanium SDM vol 1\n'
        'have\tcpu/nec-U10278EJ4V0UM.pdf\thttp://x/c.pdf\t-\tNEC uPD manual\n'
        'want\tcpu/245999.pdf\thttp://x/d.pdf\t-\tnot yet fetched 245999\n')
TECHPUBS = 'part\trevision\tlang\ttitle\tpages\tbytes\tpath\n007-3311\t011\t\tIRIX Admin: Peripheral Devices\t90\t1\tp.pdf\n'
REFS = '| thing | 108-0241-001 held locally |\n| other | 108-0999-001 not held |\n'

PAGE = '''# Page

The HD I/O guide 007-3968-003 is not held.

Part 007-3968 is not held here.

The 007-3968-004 guide is not held, and the 007-3311-011 guide is.

Intel document 245317 is not in the Library.

NEC U10278EJ4V0UM is not held.

The HD I/O Board Owner's Guide August 2000 is not held.

Held: 245999 is not held, and 108-0999-001 is not held.

The 108-0241-001 manual is not held.

The 007-3968-003 manual says so (see 007-3311). A different manual is not held.

The 007-3311-011 guide is cited; the VL header is not held.
'''


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w') as f:
        f.write(text)


class HeldDocsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cat = os.path.join(self.tmp.name, 'cat')
        self.repo = os.path.join(self.tmp.name, 'repo')
        write(os.path.join(self.cat, 'docs/library/docs.tsv'), DOCS)
        write(os.path.join(self.cat, 'docs/library/techpubs.tsv'), TECHPUBS)
        write(os.path.join(self.cat, 'docs/references.md'), REFS)
        write(os.path.join(self.repo, 'page.md'), PAGE)
        subprocess.run(['git', 'init', '-q', self.repo], check=True)

    def tearDown(self):
        self.tmp.cleanup()

    def run_tool(self, *args):
        return subprocess.run([sys.executable, TOOL, '--repo', self.repo, '--catalogue', self.cat, *args],
                              capture_output=True, text=True)

    def test_reports_only_claims_about_held_documents(self):
        r = self.run_tool()
        self.assertEqual(r.returncode, 1)
        lines = sorted(int(l.split(':')[1]) for l in r.stdout.splitlines())
        self.assertEqual(lines, [3, 5, 9, 11, 13, 17])
        self.assertIn('108-0241-001', r.stdout)
        self.assertNotIn('108-0999-001', r.stdout)
        self.assertNotIn('245999', r.stdout)

    def test_counts_citations_without_a_revision(self):
        r = self.run_tool('--notes')
        self.assertIn('page.md:19: no-revision: 007-3311', r.stdout)
        self.assertIn('no revision', r.stderr)

    def test_allow_file_and_unreadable_catalogue(self):
        self.assertEqual(self.run_tool('--write-allow').returncode, 0)
        self.assertEqual(self.run_tool().returncode, 0)
        r = subprocess.run([sys.executable, TOOL, '--repo', self.repo, '--catalogue', os.path.join(self.tmp.name, 'none')],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)


if __name__ == '__main__':
    unittest.main()

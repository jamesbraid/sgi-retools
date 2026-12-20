#!/usr/bin/env python3
"""Tests for lint-fix: each rewrite, what it leaves alone and the links it repairs."""
import os
import subprocess
import sys
import tempfile
import unittest

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'lint-fix')
SIX = 'established, observed, software expectation, inferred, approximation, unknown'

PAGE = '''# Bridge

Labels follow AGENTS.md: **established**, **inferred**, **unknown**.

## Registers

## Source checks

Offsets compared with the header.

## From the header (read 2026-11-25)

| Register | Grade |
|---|---|
| a | name established; use inferred |
| b | E |
| c | established |
'''


class LintFixTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        subprocess.run(['git', 'init', '-q', self.root], check=True)
        self.write('AGENTS.md', 'Ratings: %s.\n' % SIX)
        self.write('a/bridge.md', PAGE)
        self.write('b/other.md', 'See [checks](../a/bridge.md#source-checks), [dated](../a/bridge.md#from-the-header-read-2026-11-25) '
                   'and [here](../a/bridge.md#registers).\n')

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w') as f:
            f.write(text)

    def read(self, rel):
        with open(os.path.join(self.root, rel)) as f:
            return f.read()

    def fix(self, *args):
        return subprocess.run([sys.executable, TOOL, '--repo', self.root, *args], capture_output=True, text=True, check=True)

    def test_headings_are_renamed_and_links_follow(self):
        self.fix('headings')
        page = self.read('a/bridge.md')
        self.assertIn('\n## Sources\n', page)
        self.assertIn('\n## From the header\n', page)
        self.assertEqual(self.read('b/other.md'), 'See [checks](../a/bridge.md#sources), [dated](../a/bridge.md#from-the-header) '
                         'and [here](../a/bridge.md#registers).\n')

    def test_source_check_that_records_a_review_keeps_its_name(self):
        self.write('a/bridge.md', '## Source check\n\nChecked 2026-11-21, not by the author. Re-read from the image.\n')
        self.fix('headings')
        self.assertTrue(self.read('a/bridge.md').startswith('## Source check\n'))

    def test_heading_that_would_repeat_another_is_kept(self):
        self.write('a/bridge.md', '## Sources\n\n## Source check\n')
        self.fix('headings')
        self.assertEqual(self.read('a/bridge.md'), '## Sources\n\n## Source check\n')

    def test_rating_list_follows_the_repository_scale(self):
        self.fix('rating-lists')
        self.assertIn('Labels follow AGENTS.md: ' + ', '.join('**%s**' % w for w in SIX.split(', ')) + '.', self.read('a/bridge.md'))
        self.write('AGENTS.md', 'Facts carry one of three ratings: established, inferred, unknown (%s).\n' % SIX)
        self.write('a/bridge.md', 'Labels: established, inferred or unknown.\n')
        self.fix('rating-lists')
        self.assertEqual(self.read('a/bridge.md'), 'Labels: established, inferred or unknown.\n')

    def test_cell_words_and_letters(self):
        self.fix('cell-words', 'letters', '--letters', 'E=established,I=inferred')
        self.assertIn('| a | established (name); inferred (use) |', self.read('a/bridge.md'))
        self.assertIn('| b | established |', self.read('a/bridge.md'))

    def test_letters_defined_on_the_page_are_left_alone(self):
        self.write('a/bridge.md', '**E** software expectation.\n\n| a | Grade |\n|---|---|\n| x | E |\n')
        self.fix('letters', '--letters', 'E=established')
        self.assertIn('| x | E |', self.read('a/bridge.md'))

    def test_dry_run_changes_nothing(self):
        r = self.fix('--dry-run', 'headings', 'cell-words')
        self.assertIn('would change', r.stdout)
        self.assertEqual(self.read('a/bridge.md'), PAGE)


if __name__ == '__main__':
    unittest.main()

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
        self.write('AGENTS.md', 'Labels: established, inferred, unknown.\n')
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

    def test_labels_move_the_finer_ones_onto_the_three(self):
        self.write('a/bridge.md', 'Ratings follow [AGENTS.md](../AGENTS.md): %s. Next.\n\n'
                   'Grades: **established** (read), **observed** (a capture), **software expectation** (code),\n'
                   '**inferred**, **approximation**, **unknown** (route).\n\n'
                   '| Register | Grade |\n|---|---|\n| a | software expectation (access), inferred (meaning) |\n'
                   '| b | **Observed** |\n| c | approximation; observed on hardware |\n\n'
                   'Offsets were observed on hardware, an approximation of X (observed), is a software expectation.\n'
                   'Rating: observed. Established; observed, inferred.\n' % SIX)
        self.fix('labels')
        self.assertEqual(self.read('a/bridge.md'),
                         'Labels follow [AGENTS.md](../AGENTS.md): established, inferred, unknown. Next.\n\n'
                         'Grades: **established** (read), **inferred**, **unknown** (route).\n\n'
                         '| Register | Grade |\n|---|---|\n| a | established (access), inferred (meaning) |\n'
                         '| b | **Established** |\n| c | approximation; observed on hardware |\n\n'
                         'Offsets were observed on hardware, an approximation of X (established), is inferred from software.\n'
                         'Rating: established. Established; inferred.\n')

    def test_labels_read_a_model_run_in_a_grade_cell_as_inferred_and_leave_a_qemu_column(self):
        self.write('a/bridge.md', '| Row | Grade | QEMU rating |\n|---|---|---|\n| a | observed on the model: no reply | observed |\n'
                   '| b | observed in a capture | software expectation |\n')
        self.fix('labels')
        self.assertEqual(self.read('a/bridge.md'), '| Row | Grade | QEMU rating |\n|---|---|---|\n'
                         '| a | inferred (observed on the model: no reply) | observed |\n| b | established in a capture | software expectation |\n')

    def test_labels_agree_the_article_and_drop_a_legend_pointer_once(self):
        self.write('a/bridge.md', 'This is a software expectation. Grades are **established**, **inferred** and '
                   '**software expectation** (see [AGENTS.md](../AGENTS.md)): next.\n')
        self.fix('labels')
        self.assertEqual(self.read('a/bridge.md'), 'This is inferred from software. Grades are **established** and **inferred** '
                         '(see [AGENTS.md](../AGENTS.md)): next.\n')

    def test_labels_keep_a_model_run_and_the_code_and_the_generated_page(self):
        text = '```\nGrades: observed\n```\n\n(observed on a model run)\n'
        self.write('a/bridge.md', text)
        self.write('a/gen.md', '<!-- generated by x -->\n\n**observed**\n')
        self.fix('labels')
        self.assertEqual(self.read('a/bridge.md'), text)
        self.assertEqual(self.read('a/gen.md'), '<!-- generated by x -->\n\n**observed**\n')

    def test_labels_follow_a_heading_they_rename_in_links(self):
        self.write('a/bridge.md', '## The window (software expectation)\n\nSee [it](#the-window-software-expectation).\n')
        self.write('b/other.md', 'See [it](../a/bridge.md#the-window-software-expectation).\n')
        self.fix('labels')
        self.assertEqual(self.read('a/bridge.md'), '## The window (inferred from software)\n\nSee [it](#the-window-inferred-from-software).\n')
        self.assertEqual(self.read('b/other.md'), 'See [it](../a/bridge.md#the-window-inferred-from-software).\n')

    def test_labels_drop_the_article_of_a_bold_name_and_hedge_toward_inferred(self):
        self.write('a/bridge.md', 'Labels follow [AGENTS.md](../AGENTS.md): %s.\n\nIt is an **observed**: a capture. For the chip it is at best an **software expectation**.\n' % SIX)
        self.fix('labels')
        self.assertEqual(self.read('a/bridge.md'), 'Labels follow [AGENTS.md](../AGENTS.md): established, inferred, unknown.\n\n'
                         'It is **established**: a capture. For the chip it is at best **inferred from software**.\n')

    def test_software_expectation_pairs_and_prose_never_double_a_label(self):
        self.write('a/bridge.md', 'Bridge is established as software expectation. Rated Established (software expectation). '
                   'It is a software expectation. Read inferred (from software expectation, OpenBSD\'s).\n')
        self.fix('labels')
        self.assertEqual(self.read('a/bridge.md'), 'Bridge is established from software. Rated Established from software. '
                         'It is inferred from software. Read inferred (from software expectation, OpenBSD\'s).\n')

    def test_observed_beside_the_same_label_and_approximation_in_prose_are_kept(self):
        self.write('a/bridge.md', 'Rated established (observed). That is an approximation.\nGrade: observed.\n')
        self.fix('labels')
        self.assertEqual(self.read('a/bridge.md'), 'Rated established (observed). That is an approximation.\nGrade: established.\n')

    def test_labels_keep_a_model_approximation_note_in_a_list(self):
        text = ('The reset is unknown, model approximation, and established.\n'
                'Inferred; model-approximation, unknown.\n')
        self.write('a/bridge.md', text)
        self.fix('labels')
        self.assertEqual(self.read('a/bridge.md'), text)

    def test_labels_recount_the_scale_unless_the_line_speaks_of_qemu(self):
        self.write('a/bridge.md', 'Each fact carries one of six ratings.\n\nThe six ratings of the QEMU manual page.\n')
        self.fix('labels')
        self.assertEqual(self.read('a/bridge.md'), 'Each fact carries one of three labels.\n\nThe six ratings of the QEMU manual page.\n')

    def test_labels_in_a_register_map(self):
        self.write('d/registers.toml', 'a = { value = 1, grade = "software expectation", doc = "Read (observed, a capture)." }\n'
                   'reset_grade = "approximation"\ngrade = "established"\n')
        self.fix('labels')
        self.assertEqual(self.read('d/registers.toml'), 'a = { value = 1, grade = "established", doc = "Read (established, a capture)." }\n'
                         'reset_grade = "inferred"\ngrade = "established"\n')

    def test_labels_refuses_a_repository_with_its_own_labels(self):
        self.write('tools/config/labels.json', '{"labels": ["established", "observed", "inferred", "unknown"]}')
        r = subprocess.run([sys.executable, TOOL, '--repo', self.root, 'labels'], capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('sets its own', r.stderr)

    def test_cell_words_and_letters(self):
        self.fix('cell-words', 'letters', '--letters', 'E=established,I=inferred')
        self.assertIn('| a | established (name); inferred (use) |', self.read('a/bridge.md'))
        self.assertIn('| b | established |', self.read('a/bridge.md'))

    def test_letters_defined_on_the_page_are_left_alone(self):
        self.write('a/bridge.md', '**E** established.\n\n| a | Grade |\n|---|---|\n| x | E |\n')
        self.fix('letters', '--letters', 'E=established')
        self.assertIn('| x | E |', self.read('a/bridge.md'))

    def test_dry_run_changes_nothing(self):
        r = self.fix('--dry-run', 'headings', 'cell-words')
        self.assertIn('would change', r.stdout)
        self.assertEqual(self.read('a/bridge.md'), PAGE)


if __name__ == '__main__':
    unittest.main()

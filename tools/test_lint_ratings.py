#!/usr/bin/env python3
"""Tests for lint-ratings: table cells, markers, partial lists and legends, and the allow file."""
import os
import subprocess
import sys
import tempfile
import unittest

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'lint-ratings')

PAGE = '''# Hub

Grades: established, inferred, unknown.

All six: established, observed, software expectation, inferred, approximation or unknown.

| Register | Grade | Source |
|---|---|---|
| a | established | x |
| b | **software expectation** (read) | x |
| c | E | x |
| d | likely | x |
| e | - | x |

| Register | Source grade |
|---|---|
| a | PUBLIC |

Rating: inferred. Rating: confirmed by a capture.

established or inferred is fine.

```
Grades: established, inferred, unknown.
```
'''


LEGEND_PAGE = '''# Chip

Grades: **E** established (read in full), **SE** software
expectation (what the shipped code does), I inferred, U unknown;
the six: established, observed, software expectation, inferred, approximation, unknown.

| Register | Grade | Source grade |
|---|---|---|
| a | E | PUBLIC |
| b | SE (call), I (name) | RESTRICTED |
| c | X | SHIPPED |

| Register | Grade and source | Notes |
|---|---|---|
| a | PUBLIC | likely |

| Grade here | Meaning | QEMU rating |
|---|---|---|
| **Q** | a thing | approximation |

| Register | Rating |
|---|---|
| a | Q (stand-in) |

<!-- cov:begin -->
| Register | Grade |
|---|---|
| a | partial |
<!-- cov:end -->
'''


def run(root, *args):
    return subprocess.run([sys.executable, TOOL, '--repo', root, *args], capture_output=True, text=True)


class LintRatingsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        subprocess.run(['git', 'init', '-q', self.root], check=True)
        with open(os.path.join(self.root, 'hub.md'), 'w') as f:
            f.write(PAGE)

    def tearDown(self):
        self.tmp.cleanup()

    def test_flags_off_scale_and_partial_lists_only(self):
        r = run(self.root)
        self.assertEqual(r.returncode, 1)
        self.assertEqual([l.split(': ')[:2] for l in r.stdout.splitlines()],
                         [['hub.md:3', 'partial-list'], ['hub.md:11', 'table-cell'], ['hub.md:12', 'table-cell'],
                          ['hub.md:19', 'marker-label']])

    def page(self, text):
        with open(os.path.join(self.root, 'hub.md'), 'w') as f:
            f.write(text)
        return [l.split(': ')[:2] for l in run(self.root).stdout.splitlines()]

    def test_legend_on_the_page_accepts_its_abbreviations_only(self):
        self.assertEqual(self.page(LEGEND_PAGE), [['hub.md:11', 'table-cell']])

    def test_legend_outside_the_six_or_two_meanings_is_still_a_finding(self):
        table = '\n| a | Grade |\n|---|---|\n| x | E |\n'
        self.assertEqual(self.page('E = confirmed by a capture.\n' + table), [['hub.md:5', 'table-cell']])
        self.assertEqual(self.page('**E** established, **E** inferred.\n' + table), [['hub.md:5', 'table-cell']])
        self.assertEqual(self.page('No legend here.\n' + table), [['hub.md:5', 'table-cell']])

    def test_marker_that_defines_a_legend_abbreviation_is_not_a_finding(self):
        self.assertEqual(self.page('Grades: E established (read), I inferred, U unknown; all six: established, observed, software expectation, inferred, approximation, unknown.\n\nGrade: R for rest.\n'),
                         [['hub.md:3', 'marker-label']])

    def test_allow_file_covers_old_findings_but_not_new_ones(self):
        self.assertEqual(run(self.root, '--write-allow').returncode, 0)
        self.assertEqual(run(self.root).returncode, 0)
        with open(os.path.join(self.root, 'hub.md'), 'a') as f:
            f.write('\nGrades: observed, inferred, unknown.\n')
        r = run(self.root)
        self.assertEqual(r.returncode, 1)
        self.assertIn('partial-list', r.stdout)

    def test_legend_naming_some_of_the_six_is_a_finding_however_it_wraps(self):
        wrapped = ('# Page\n\nSource: a binary. Grades: **established** (read in full from the shipped\n'
                   'binary), **inferred** (reasoned,\nreasoning given), **unknown** (the route that would settle\n'
                   'it). Nothing else here.\n')
        self.assertEqual(self.page(wrapped), [['hub.md:3', 'partial-legend']])
        self.assertEqual(self.page('Labels follow AGENTS.md: E established, I\ninferred.\n'), [['hub.md:1', 'partial-legend']])
        self.assertEqual(self.page('Every fact carries a grade: established\n(read), software expectation or inferred.\n'),
                         [['hub.md:1', 'partial-legend']])

    def test_legend_naming_all_six_or_pointing_at_agents_passes(self):
        six = ('Ratings follow AGENTS.md: **established** (read in full), **observed** (a capture),\n'
               '**software expectation** (what shipped code does), **inferred**, **approximation**,\n'
               '**unknown** (route given). Next sentence.\n')
        self.assertEqual(self.page(six), [])
        self.assertEqual(self.page('Ratings follow [AGENTS.md](../AGENTS.md).\n\nGrades:\n'), [])

    def test_per_claim_grades_annotation_is_not_a_legend(self):
        claims = ('The table is at 0x40. Grades: established for the address, inferred for the name.\n\n'
                  'Grade: established (manual); inferred (the name); unknown (reset).\n\n'
                  'Grades: encoding established; behaviour unknown.\n\n'
                  'Ratings: established where both sides were read, inferred where only strings back it.\n')
        self.assertEqual(self.page(claims), [])


if __name__ == '__main__':
    unittest.main()

#!/usr/bin/env python3
"""Tests for lint-ratings: table cells, markers, finer labels, partial lists and legends, the label set and the allow file."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'lint-ratings')

PAGE = '''# Hub

Grades: established, inferred, unknown.

| Register | Grade | Source |
|---|---|---|
| a | established | x |
| b | **inferred** (read) | x |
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

Grades: **E** established (read in full), **I** inferred (reasoned,
with the reasoning), U unknown.

| Register | Grade | Source grade |
|---|---|---|
| a | E | PUBLIC |
| b | E (call), I (name) | RESTRICTED |
| c | X | SHIPPED |

| Register | Grade and source | Notes |
|---|---|---|
| a | PUBLIC | likely |

| Grade here | Meaning | QEMU rating |
|---|---|---|
| **Q** | a thing | inferred |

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
                         [['hub.md:9', 'table-cell'], ['hub.md:10', 'table-cell'], ['hub.md:17', 'marker-label']])

    def page(self, text):
        with open(os.path.join(self.root, 'hub.md'), 'w') as f:
            f.write(text)
        return [l.split(': ')[:2] for l in run(self.root).stdout.splitlines()]

    def test_legend_on_the_page_accepts_its_abbreviations_only(self):
        self.assertEqual(self.page(LEGEND_PAGE), [['hub.md:10', 'table-cell']])

    def test_legend_outside_the_six_or_two_meanings_is_still_a_finding(self):
        table = '\n| a | Grade |\n|---|---|\n| x | E |\n'
        self.assertEqual(self.page('E = confirmed by a capture.\n' + table), [['hub.md:5', 'table-cell']])
        self.assertEqual(self.page('**E** established, **E** inferred.\n' + table), [['hub.md:5', 'table-cell']])
        self.assertEqual(self.page('No legend here.\n' + table), [['hub.md:5', 'table-cell']])

    def test_marker_that_defines_a_legend_abbreviation_is_not_a_finding(self):
        self.assertEqual(self.page('Grades: E established (read), U unknown.\n\nGrade: I for rest.\n'),
                         [['hub.md:3', 'marker-label']])
        self.assertEqual(self.page('Grades: E established (read), I inferred, U unknown.\n\nGrade: I for rest.\n'), [])

    def test_allow_file_covers_old_findings_but_not_new_ones(self):
        self.assertEqual(run(self.root, '--write-allow').returncode, 0)
        self.assertEqual(run(self.root).returncode, 0)
        with open(os.path.join(self.root, 'hub.md'), 'a') as f:
            f.write('\nGrade: likely.\n')
        r = run(self.root)
        self.assertEqual(r.returncode, 1)
        self.assertIn('marker-label', r.stdout)

    def test_finer_labels_are_findings_where_they_label_and_not_in_running_prose(self):
        labels = ('Grades: **observed**, **software expectation**.\n\n| Register | Grade |\n|---|---|\n| a | approximation |\n\n'
                  'Rating: observed. Offsets were observed on hardware; an approximation of X. (software expectation)\n\n'
                  'established, observed, software expectation, inferred, approximation, unknown.\n')
        self.assertEqual(self.page(labels), [['hub.md:1', 'finer-label'], ['hub.md:5', 'finer-label'], ['hub.md:5', 'table-cell'],
                                             ['hub.md:7', 'finer-label'], ['hub.md:7', 'finer-label'], ['hub.md:9', 'finer-label']])

    def test_three_labels_need_no_legend_check_but_a_larger_set_does(self):
        self.assertEqual(self.page('Labels: established, inferred.\n'), [])
        self.set_labels({'labels': ['established', 'secondary', 'inferred', 'unknown'],
                         'grades': ['established', 'inferred', 'unknown']})
        self.assertEqual(self.page('Labels: established, inferred.\n'), [['hub.md:1', 'partial-legend']])
        self.assertEqual(self.page('Every item has a grade (established, inferred or unknown), as does a page.\n'), [])
        self.assertEqual(self.page('Facts are established, secondary or inferred.\n'), [['hub.md:1', 'partial-list']])
        self.assertEqual(self.page('Labels: established, secondary, inferred, unknown.\n'), [])

    def test_configured_set_names_what_a_cell_may_start_with(self):
        table = '| a | Grade |\n|---|---|\n| x | %s |\n'
        self.assertEqual(self.page(table % 'secondary (a mirror)'), [['hub.md:3', 'table-cell']])
        self.set_labels({'labels': ['established', 'secondary', 'inferred', 'unknown']})
        self.assertEqual(self.page(table % 'Secondary (a mirror)'), [])
        self.assertEqual(self.page(table % 'observed'), [['hub.md:3', 'table-cell']])

    def test_a_repository_that_sets_its_own_labels_may_use_the_finer_ones(self):
        self.set_labels({'labels': ['established', 'observed', 'software expectation', 'inferred', 'unknown']})
        self.assertEqual(self.page('Rating: observed. (software expectation) **observed**\n'), [])

    def test_bad_labels_file_stops_the_tool(self):
        self.set_labels({'labels': ['Established']})
        self.assertNotEqual(run(self.root).returncode, 0)

    def test_per_claim_grades_annotation_is_not_a_legend(self):
        claims = ('The table is at 0x40. Grades: established for the address, inferred for the name.\n\n'
                  'Grade: established (manual); inferred (the name); unknown (reset).\n\n'
                  'Grades: encoding established; behaviour unknown.\n\n'
                  'Ratings: established where both sides were read, inferred where only strings back it.\n')
        self.set_labels({'labels': ['established', 'secondary', 'inferred', 'unknown']})
        self.assertEqual(self.page(claims), [])

    def set_labels(self, cfg):
        os.makedirs(os.path.join(self.root, 'tools', 'config'), exist_ok=True)
        with open(os.path.join(self.root, 'tools', 'config', 'labels.json'), 'w') as f:
            json.dump(cfg, f)


if __name__ == '__main__':
    unittest.main()

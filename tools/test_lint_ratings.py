#!/usr/bin/env python3
"""Tests for lint-ratings: table cells, markers, partial lists and the allow file."""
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

    def test_allow_file_covers_old_findings_but_not_new_ones(self):
        self.assertEqual(run(self.root, '--write-allow').returncode, 0)
        self.assertEqual(run(self.root).returncode, 0)
        with open(os.path.join(self.root, 'hub.md'), 'a') as f:
            f.write('\nGrades: observed, inferred, unknown.\n')
        r = run(self.root)
        self.assertEqual(r.returncode, 1)
        self.assertIn('partial-list', r.stdout)


if __name__ == '__main__':
    unittest.main()

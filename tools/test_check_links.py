#!/usr/bin/env python3
"""Tests for check-links."""
import os
import subprocess
import sys
import tempfile
import unittest

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'check-links')


class AnchorTest(unittest.TestCase):
    def test_reports_a_dead_anchor_and_passes_live_ones(self):
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, 'dev'))
            pages = {
                'dev/README.md': '# Dev\n\n## Reset **E**\n\n## Notes\n\n## Notes\n',
                'a.md': '[ok](dev/README.md#reset-e) [dir](dev#notes-1) [self](#top) [gone](dev/README.md#old)\n\n# Top\n',
            }
            for rel, text in pages.items():
                with open(os.path.join(root, rel), 'w') as f:
                    f.write(text)
            subprocess.run(['git', 'init', '-q', root], check=True)
            subprocess.run(['git', '-C', root, 'add', '.'], check=True)
            r = subprocess.run([sys.executable, TOOL, '--repo', root], capture_output=True, text=True)
            self.assertEqual(r.stdout.splitlines(), ['a.md: dev/README.md#old'])
            self.assertEqual(r.returncode, 1)

    def test_checks_a_page_not_yet_added(self):
        with tempfile.TemporaryDirectory() as root:
            subprocess.run(['git', 'init', '-q', root], check=True)
            with open(os.path.join(root, 'new.md'), 'w') as f:
                f.write('[gone](missing.md)\n')
            r = subprocess.run([sys.executable, TOOL, '--repo', root], capture_output=True, text=True)
            self.assertEqual(r.stdout.splitlines(), ['new.md: missing.md'])


if __name__ == '__main__':
    unittest.main()

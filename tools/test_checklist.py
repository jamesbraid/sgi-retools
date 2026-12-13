#!/usr/bin/env python3
"""Tests for the device behaviour checklist checker."""
import contextlib
import io
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import checklist as cl

ROW = '| %s | %s |\n'


def table(answers, extra=''):
    """A checklist section; answers maps section name to the answer cell."""
    return '## Behaviour checklist\n\n| Section | Answer |\n|---|---|\n' + ''.join(
        ROW % (k, v) for k, v in answers.items()) + extra


def full(answer='[Registers](#registers)'):
    return {s: answer for s in cl.SECTIONS}


class ChecklistTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def page(self, unit, text):
        d = os.path.join(self.tmp.name, 'devices', unit)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, 'README.md'), 'w') as f:
            f.write(text)
        return d

    def run_tool(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cl.main(['--repo', self.tmp.name, *args])
        return rc, out.getvalue(), err.getvalue()

    def test_states(self):
        a = full()
        a['reset values'] = 'Not applicable: no reset state'
        a['interrupts'] = 'Unknown: nothing reads it; would be settled by a PROM trace'
        a['byte order'] = 'Unknown: no idea'                  # no settling route
        a['timing and ordering'] = '[gone](missing.md)'       # dead link
        del a['revision differences']
        self.page('x', '# X\n\n## Registers\n\n' + table(a))
        counts, complete, missing = cl.scan(self.tmp.name)['x']
        self.assertEqual(counts, {'filled': 5, 'not applicable': 1, 'unknown': 1, 'absent': 3})
        self.assertFalse(complete)
        self.assertEqual(missing, ['byte order', 'timing and ordering', 'revision differences'])

    def test_links_to_sibling_page_and_anchor(self):
        d = self.page('x', '# X\n\n' + table(full('[dma](dma.md#the-ring)')))
        with open(os.path.join(d, 'dma.md'), 'w') as f:
            f.write('# DMA\n\n## The ring\n')
        self.assertEqual(cl.scan(self.tmp.name)['x'][0]['filled'], 10)
        with open(os.path.join(d, 'dma.md'), 'w') as f:
            f.write('# DMA\n')
        self.assertEqual(cl.scan(self.tmp.name)['x'][0]['absent'], 10)

    def test_check_fails_only_for_complete_pages(self):
        a = full()
        del a['interrupts']
        self.page('open', '# Open\n\n## Registers\n\n' + table(a))
        self.page('none', '# None\n')
        rc, out, err = self.run_tool('--check')
        self.assertEqual(rc, 0)
        self.assertIn('no checklist yet: none', out)
        self.assertIn('devices 2, with a checklist 1, without 1', out)
        self.page('open', '# Open\n\n## Registers\n\n' + table(a, '\nChecklist: complete\n'))
        rc, out, err = self.run_tool('--check')
        self.assertEqual(rc, 1)
        self.assertIn('lacks: interrupts', err)
        self.assertEqual(self.run_tool()[0], 0)               # report mode never fails

    def test_complete_page_passes(self):
        self.page('ok', '# Ok\n\n## Registers\n\n' + table(full(), '\nChecklist: complete\n'))
        self.assertEqual(self.run_tool('--check')[0], 0)


if __name__ == '__main__':
    unittest.main()

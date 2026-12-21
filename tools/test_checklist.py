#!/usr/bin/env python3
"""Tests for the device behaviour checklist checker."""
import contextlib
import io
import os
import subprocess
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
        a['error behaviour'] = '[Registers](#registers); Unknown: no route'   # link beside Unknown
        a['bring-up sequence'] = '[Registers](#registers); Unknown: order; would be settled by a trace'
        del a['revision differences']
        self.page('x', '# X\n\n## Registers\n\n' + table(a))
        counts, complete, missing = cl.scan(self.tmp.name)['x']
        self.assertEqual(counts, {'filled': 7, 'not applicable': 1, 'unknown': 2, 'absent': 4})
        self.assertFalse(complete)
        self.assertEqual(missing, ['byte order', 'error behaviour', 'timing and ordering', 'revision differences'])

    def test_one_line_marks_sections_not_applicable(self):
        a = full()
        del a['algorithms'], a['pixel formats and arithmetic'], a['board wiring']
        a['errata and driver workarounds'] = 'Unknown: none seen; would be settled by a driver read'
        line = '\nNot applicable (Algorithms, pixel formats and arithmetic): no computation\n'
        self.page('x', '# X\n\n## Registers\n\n' + table(a, line))
        counts, _, missing = cl.scan(self.tmp.name)['x']
        self.assertEqual(counts, {'filled': 10, 'not applicable': 2, 'unknown': 1, 'absent': 1})
        self.assertEqual(missing, ['board wiring'])

    def test_row_beats_the_not_applicable_line(self):
        a = full()
        a['algorithms'] = 'Unknown: not read; would be settled by a driver read'
        self.page('x', '# X\n\n## Registers\n\n' + table(a, '\nNot applicable (algorithms): none\n'))
        counts = cl.scan(self.tmp.name)['x'][0]
        self.assertEqual((counts['unknown'], counts['not applicable']), (1, 0))

    def test_links_to_sibling_page_and_anchor(self):
        d = self.page('x', '# X\n\n' + table(full('[dma](dma.md#the-ring)')))
        with open(os.path.join(d, 'dma.md'), 'w') as f:
            f.write('# DMA\n\n## The ring\n')
        self.assertEqual(cl.scan(self.tmp.name)['x'][0]['filled'], 14)
        with open(os.path.join(d, 'dma.md'), 'w') as f:
            f.write('# DMA\n')
        self.assertEqual(cl.scan(self.tmp.name)['x'][0]['absent'], 14)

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

    def commit(self, msg):
        git = ['git', '-C', self.tmp.name, '-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false']
        subprocess.run([*git, 'add', '-A'], check=True)
        subprocess.run([*git, 'commit', '-qm', msg], check=True)
        return subprocess.run([*git, 'rev-parse', '--short=12', 'HEAD'], check=True,
                              capture_output=True, text=True).stdout.strip()

    def test_cold_read_current_then_stale(self):
        subprocess.run(['git', '-C', self.tmp.name, 'init', '-q'], check=True)
        body = '# X\n\n## Registers\n\n' + table(full(), '\nChecklist: complete\n')
        self.page('x', body)
        self.page('y', body)
        sha = self.commit('pages')
        stamp = '\n## Cold read\nLast read at %s on 2026-12-21: 3 gaps fixed, 2 hardware-only, 1 model approximations listed below.\n- a\n'
        self.page('x', body.replace('## Registers', '## Registers\nfixed') + stamp % sha)  # fixes land with the stamp
        self.commit('stamp x')
        rc, out, _ = self.run_tool()
        self.assertIn('cold read: current 1, partial 0, stale 0, none 1', out)
        self.assertIn('cold read current 2026-12-21', out)
        self.page('y', body + (stamp % sha).replace('below.', 'below. Partial: skimmed z.md.'))
        self.commit('stamp y partial')
        self.assertIn('partial cold read: y\n', self.run_tool()[1])
        self.page('x', body.replace('# X', '# X changed') + stamp % sha)
        self.commit('edit x')
        rc, out, _ = self.run_tool()
        self.assertIn('cold read: current 0, partial 1, stale 1, none 0', out)
        self.assertIn('stale cold read: x\n', out)
        self.assertEqual(self.run_tool('--check')[0], 0)      # report only, unless the repository opts in
        os.makedirs(os.path.join(self.tmp.name, 'tools', 'config'))
        with open(os.path.join(self.tmp.name, 'tools', 'config', 'checklist.json'), 'w') as f:
            f.write('{"require_cold_read": true}')
        rc, _, err = self.run_tool('--check')
        self.assertEqual(rc, 1)
        self.assertIn('x: declared complete without a current cold read (stale)', err)

    def test_check_fails_on_a_stamp_naming_a_foreign_commit(self):
        subprocess.run(['git', '-C', self.tmp.name, 'init', '-q'], check=True)
        self.page('x', '# X\n\n## Registers\n\n' + table(full()) + '\n## Cold read\nLast read at e1b4d9889483 on 2026-12-21: 1 gaps fixed.\n')
        self.commit('stamp')
        rc, _, err = self.run_tool('--check')
        self.assertEqual(rc, 1)
        self.assertIn('x: cold read stamp names e1b4d9889483, which is not a commit here', err)


if __name__ == '__main__':
    unittest.main()

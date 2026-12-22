#!/usr/bin/env python3
"""promkit build, against a MIPS blob and a source tree written here (never SGI bytes or text).

Run: python3 tools/prom/tests/test_build.py
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom import analyze, build, cli  # noqa: E402
from prom.schema import validate  # noqa: E402
from prom.symbols import corrections  # noqa: E402
from test_bounds import BASE as UBASE, JR_RA, NOP, addiu, assemble, main_calling, pop, push, unit  # noqa: E402
from test_symbols import C_SOURCE, Tree, link, sample_blob  # noqa: E402

NAME = 'blob.img'


def built(case, source=True):
    t = Tree({'lib/secretdir/zzfile.c': C_SOURCE}, case)
    data = link(sample_blob)[0]
    return build.build(data, NAME, None, [t.root] if source else [], 'ip32')[0], t


class BuildTests(unittest.TestCase):
    def test_writes_the_files_publish_writes_and_they_validate(self):
        out, _ = built(self)
        self.assertEqual(sorted(out), [NAME + s for s in ('.code.json', '.heldout.json', '.prom.json', '.types.h')])
        for n in ('.code.json', '.prom.json'):
            validate(json.loads(out[NAME + n]))
        json.loads(out[NAME + '.heldout.json'])

    def test_two_builds_write_the_same_bytes(self):
        a, _ = built(self)
        b, _ = built(self)
        self.assertEqual(a, b)

    def test_without_a_source_every_routine_is_named_for_its_address_and_gets_a_derived_prototype(self):
        out, _ = built(self, source=False)
        funcs = json.loads(out[NAME + '.code.json'])['functions']
        self.assertTrue(funcs)
        for f in funcs:
            self.assertEqual(f['name'], 'fn_%x' % int(f['address']['address'], 16))
            self.assertEqual((f['method'], f['grade']), ('address', 'unknown'))
        protos = [f['prototype'] for f in funcs if 'prototype' in f]
        self.assertTrue(protos)
        for f in funcs:
            if 'prototype' in f:
                self.assertRegex(f['prototype'], r'^(int|void) %s\(' % f['name'])

    def test_with_a_source_the_names_and_source_prototypes_come_from_it(self):
        out, _ = built(self)
        funcs = {f['name']: f for f in json.loads(out[NAME + '.code.json'])['functions']}
        held = {e['name']: e['prototype'] for e in json.loads(out[NAME + '.heldout.json'])}
        self.assertEqual(sorted(funcs), ['alpha', 'beta', 'gamma_leaf', 'helper'])
        self.assertEqual(funcs['alpha']['method'], 'string-anchor')
        self.assertEqual(funcs['gamma_leaf']['method'], 'call-graph')
        held.update({n: f['prototype'] for n, f in funcs.items() if 'prototype' in f})
        self.assertEqual(held['gamma_leaf'], 'int gamma_leaf(void)')

    def test_no_source_path_or_file_name_is_written(self):
        out, t = built(self)
        text = ''.join(out.values())
        for leak in (t.root, 'secretdir', 'zzfile'):
            self.assertNotIn(leak, text)

    def test_the_types_header_holds_only_what_the_prototypes_use(self):
        out, _ = built(self)
        self.assertEqual(out[NAME + '.types.h'].count('typedef'), 0)
        self.assertEqual(build.used_types(['int f(struct_thing * a0, int a1)', 'void g(void)']), 'typedef struct struct_thing struct_thing;\n')

    def test_command_writes_the_files_into_out(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        src = Tree({'lib/secretdir/zzfile.c': C_SOURCE}, self)
        image = os.path.join(tmp.name, NAME)
        with open(image, 'wb') as f:
            f.write(link(sample_blob)[0])
        index = os.path.join(tmp.name, 'index.json')
        with open(index, 'w') as f:
            json.dump({'proms': []}, f)
        out = os.path.join(tmp.name, 'out')
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(['build', image, '--source', src.root, '--board', 'ip32', '--catalog', index, '--out', out]), 0)
        self.assertEqual(sorted(os.listdir(out)), [NAME + s for s in ('.code.json', '.heldout.json', '.prom.json', '.types.h')])


class ConvergeTests(unittest.TestCase):
    def test_findings_are_applied_until_the_checker_has_none(self):
        items = main_calling('a') + [('label', 'a'), *push(), addiu(8, 8, 1), ('label', 'second'), addiu(9, 8, 2), *pop()]
        data, at = assemble(items)
        img = unit(items, ['main', 'a', 'second'])[0]
        funcs = corrections_funcs(img, [at['main'], at['a'], at['second']])
        got, found = corrections.converge(img, funcs, 'seg')
        self.assertEqual([f.start for f in got], [at['main'], at['a']])
        self.assertEqual([k for k, _ in found], ['merge'])


def corrections_funcs(img, starts):
    from prom.symbols import binary
    return binary.analyse(img, sorted(starts))


if __name__ == '__main__':
    unittest.main()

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
from prom import analyze, build, cli, measure  # noqa: E402
from prom.schema import SchemaError, validate, validate_routines  # noqa: E402
from prom.symbols import corrections, protos  # noqa: E402
from test_bounds import A0, A1, BASE as UBASE, JR_RA, NOP, T0, T1, addiu, assemble, main_calling, pop, push, unit  # noqa: E402
from test_symbols import C_SOURCE, Tree, link, sample_blob  # noqa: E402

NAME = 'blob.img'


def built(case, source=True):
    t = Tree({'lib/secretdir/zzfile.c': C_SOURCE}, case)
    data = link(sample_blob)[0]
    return build.build(data, NAME, None, [t.root] if source else [], 'ip32')[0], t


class BuildTests(unittest.TestCase):
    def test_writes_the_files_publish_writes_and_they_validate(self):
        out, _ = built(self)
        self.assertEqual(sorted(out), [NAME + s for s in ('.code.json', '.heldout.json', '.pointers.json', '.prom.json', '.prototype-findings.json', '.types.h')])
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
            self.assertEqual((f['method'], f['grade'], f['confidence']), ('address', 'unknown', 0))
            self.assertEqual(f['name_kind'], 'placeholder')
        protos = [f['prototype'] for f in funcs if 'prototype' in f]
        self.assertTrue(protos)
        for f in funcs:
            if 'prototype' in f:
                self.assertRegex(f['prototype'], r'^(undefined4|void) %s\(' % f['name'])

    def test_a_tail_a_call_enters_is_a_routine_and_one_only_jumps_enter_stays_a_tail(self):
        items = main_calling('a', 'second', 'b', 'c') + [
            ('label', 'a'), *push(), addiu(T0, T0, 1), ('label', 'second'), addiu(T1, T0, 2), *pop(),
            ('label', 'b'), *push(), ('bnez', A0, 'shared'), NOP, *pop(),
            ('label', 'c'), *push(), ('bnez', A1, 'shared'), NOP, *pop(),
            ('label', 'shared'), addiu(T0, T0, 5), *pop(), *[NOP] * 6]
        data, at = assemble(items)
        out, report = build.build(data, NAME, None, [], 'ip32')
        kinds = {int(f['address']['address'], 16) - UBASE: f['kind'] for f in json.loads(out[NAME + '.code.json'])['functions']}
        self.assertEqual((kinds[at['second']], kinds[at['shared']], report['promoted_tails']), ('function', 'tail', 1))

    def test_a_finished_code_file_with_an_unnamed_routine_is_refused(self):
        doc = json.loads(built(self)[0][NAME + '.code.json'])
        validate_routines(doc)
        del doc['functions'][0]['name']
        with self.assertRaisesRegex(SchemaError, 'has no name'):
            validate_routines(doc)

    def test_with_a_source_the_names_come_from_it_and_the_prototypes_stay_derived(self):
        out, _ = built(self)
        funcs = {f['name']: f for f in json.loads(out[NAME + '.code.json'])['functions']}
        self.assertEqual(sorted(funcs), ['alpha', 'beta', 'gamma_leaf', 'helper'])
        self.assertEqual(funcs['alpha']['method'], 'string-anchor')
        self.assertEqual(funcs['gamma_leaf']['method'], 'call-graph')
        self.assertEqual(json.loads(out[NAME + '.heldout.json']), [])
        self.assertEqual(funcs['alpha']['prototype'], 'undefined4 alpha(void)')        # the source says int alpha(int); the binary reads no argument
        self.assertEqual(funcs['gamma_leaf']['prototype'], 'undefined4 gamma_leaf(void)')

    def test_a_source_prototype_that_disagrees_is_a_finding_and_never_replaces_the_derived_one(self):
        out, _ = built(self)
        found = json.loads(out[NAME + '.prototype-findings.json'])
        self.assertEqual([(e['name'], e['derived'], e['source']) for e in found],
                         [('alpha', 'undefined4 alpha(void)', 'int alpha(int a0)'), ('beta', 'void beta(void)', 'int beta(int a0)')])
        self.assertEqual(sorted(found[0]), ['address', 'derived', 'name', 'segment', 'source'])
        self.assertEqual(found[0]['address'], '0xbfc00000')

    def test_without_a_source_there_are_no_findings(self):
        out, _ = built(self, source=False)
        self.assertEqual(json.loads(out[NAME + '.prototype-findings.json']), [])

    def test_every_row_says_whether_its_name_is_a_working_label_or_a_placeholder(self):
        out, _ = built(self)
        doc = json.loads(out[NAME + '.code.json'])
        self.assertEqual({f['name']: f['name_kind'] for f in doc['functions']}, {n: 'working-label' for n in ('alpha', 'beta', 'gamma_leaf', 'helper')})
        self.assertTrue(doc['data'])
        for row in doc['data']:
            self.assertEqual(row['name_kind'], 'placeholder')       # str_<address>, var_<address>
        bare, _ = built(self, source=False)
        for f in json.loads(bare[NAME + '.code.json'])['functions']:
            self.assertEqual(f['name_kind'], 'placeholder')

    def test_name_kind_follows_the_method_and_a_nameless_row_is_a_placeholder(self):
        doc = {'functions': [{'name': 'a', 'method': m} for m in ('image-symtab', 'symtab-match', 'string-anchor', 'data-table', 'call-graph', 'constant',
                                                                 'facts', 'address')] + [{}],
               'objects': [{'name': 'o', 'method': 'image-symtab'}]}
        protos.mark_names(doc)
        self.assertEqual([f['name_kind'] for f in doc['functions']], ['working-label'] * 6 + ['own', 'placeholder', 'placeholder'])
        self.assertEqual(doc['objects'][0]['name_kind'], 'working-label')

    def test_no_source_path_or_file_name_is_written(self):
        out, t = built(self)
        text = ''.join(out.values())
        for leak in (t.root, 'secretdir', 'zzfile'):
            self.assertNotIn(leak, text)

    def test_the_types_header_is_written_only_for_types_the_prototypes_use(self):
        out, _ = built(self)
        self.assertEqual(out[NAME + '.types.h'], build.BANNER + 'typedef unsigned int undefined4;\n')
        self.assertEqual(build.used_types(['void g(void *a0)']), '')
        self.assertEqual(build.used_types(['undefined8 f(undefined4 a0)']),
                         'typedef unsigned int undefined4;\ntypedef unsigned long long undefined8;\n')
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
        self.assertEqual(sorted(os.listdir(out)), [NAME + s for s in ('.code.json', '.heldout.json', '.pointers.json', '.prom.json', '.prototype-findings.json', '.types.h')])


class MeasureTests(unittest.TestCase):
    def doc(self, funcs, data=()):
        def addr(a):
            return {'segment': 's', 'address': '0x%x' % a}
        return {'functions': [dict(address=addr(a), size='0x%x' % z, **extra) for a, z, extra in funcs],
                'data': [dict(address=addr(a), size='0x4', type='unsigned int', name='v', **w) for a, w in data]}

    def test_counts_starts_sizes_prototypes_names_and_writable_flags(self):
        built = self.doc([(0x10, 8, {'name': 'fn_10', 'prototype': 'void fn_10(void)'}), (0x20, 8, {'name': 'a'}), (0x40, 4, {'name': 'x'})],
                         [(0x100, {'writable': False}), (0x104, {'writable': True}), (0x108, {})])
        other = self.doc([(0x10, 8, {'name': 'f', 'prototype': 'void f(void)'}), (0x20, 12, {'name': 'a'}), (0x30, 4, {'name': 'b'})],
                         [(0x100, {'writable': True}), (0x104, {'writable': True}), (0x10c, {'writable': False})])
        got = measure.compare(built, other, [], [{'address': '0x30'}])
        self.assertEqual(got['routines'], {'other': 3, 'built': 3, 'starts matched': 2, 'sizes matched': 1, 'only in built': 1, 'only in other': 1})
        self.assertEqual((got['prototypes']['other'], got['prototypes']['built']), (2, 1))
        self.assertEqual(got['names'], {'other': 3, 'built': 2, 'equal': 1, 'working labels in other': 3, 'working labels in built': 2,
                                        'working labels equal': 1})
        self.assertEqual((got['data']['matched'], got['data']['built false, other true'], got['data']['built true, other false']), (2, 1, 0))
        self.assertEqual(got['data']['writable true / false / unknown in built'], [1, 1, 1])

    def test_a_name_the_facts_gave_or_an_address_name_is_not_a_working_label(self):
        built = self.doc([(0x10, 8, {'name': 'a', 'method': 'call-graph'}), (0x20, 8, {'name': 'fn_20', 'method': 'address'}),
                          (0x30, 8, {'name': 'c', 'method': 'facts', 'name_kind': 'own'})])
        other = self.doc([(0x10, 8, {'name': 'a', 'method': 'facts'}), (0x20, 8, {'name': 'b', 'method': 'string-anchor'}),
                          (0x30, 8, {'name': 'c', 'method': 'facts'})])
        got = measure.compare(built, other)['names']
        self.assertEqual((got['working labels in other'], got['working labels in built'], got['working labels equal']), (1, 1, 0))

    def test_command_builds_the_image_and_compares_it(self):
        out, _ = built(self, source=False)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        image, code = os.path.join(tmp.name, NAME), os.path.join(tmp.name, NAME + '.code.json')
        with open(image, 'wb') as f:
            f.write(link(sample_blob)[0])
        with open(code, 'w') as f:
            f.write(out[NAME + '.code.json'])
        index = os.path.join(tmp.name, 'index.json')
        with open(index, 'w') as f:
            json.dump({'proms': []}, f)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(cli.main(['measure', image, code, '--json', '--catalog', index]), 0)
        res = json.loads(buf.getvalue())
        self.assertEqual(res['routines']['starts matched'], res['routines']['other'])
        self.assertEqual(res['routines']['sizes matched'], res['routines']['other'])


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

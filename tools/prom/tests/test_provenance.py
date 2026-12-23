#!/usr/bin/env python3
"""A facts name that the source, a shipped symbol table or the image's own strings already carry is a working label, not ours.

Run: python3 tools/prom/tests/test_provenance.py
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom import analyze  # noqa: E402
from prom.schema import validate  # noqa: E402
from prom.symbols import provenance, source  # noqa: E402
from test_symbols import Tree, link, sample_blob, tiny_elf  # noqa: E402


class Demote(unittest.TestCase):
    def doc(self):
        names = ['from_source', 'from_symbols', 'from_strings', 'ours', 'from_source_and_symbols']
        row = lambda n: {'address': {'segment': 's', 'address': '0x1000'}, 'grade': 'inferred', 'kind': 'function', 'name': n,
                         'method': 'facts', 'confidence': 100, 'name_kind': 'own'}
        return {'functions': [row(n) for n in names] + [dict(row('from_source'), name_kind='working-label')],
                'objects': [row('from_source')], 'data': [{'address': {'segment': 's', 'address': '0x2000'}, 'size': '0x4', 'type': 'int',
                                                          'name': 'from_strings', 'name_kind': 'own'}]}

    def test_each_kind_of_match_is_named_and_a_name_that_is_ours_stays(self):
        t = Tree({'one.c': 'int from_source(void) { return from_source_and_symbols; }\n'}, self)
        data, _, _ = link(sample_blob)
        an = analyze(data + b'\0log from_strings failed\0')
        doc = self.doc()
        counts = provenance.demote(doc, an, source.build(t.root), [tiny_elf([('from_symbols', 0x80100000, 8), ('from_source_and_symbols', 0x80100008, 8)])])
        got = [(r['name'], r['name_kind'], r.get('name_source')) for r in doc['functions'][:5]]
        self.assertEqual(got, [('from_source', 'working-label', 'source-identifier'), ('from_symbols', 'working-label', 'symbol'),
                               ('from_strings', 'working-label', 'image-string'), ('ours', 'own', None),
                               ('from_source_and_symbols', 'working-label', 'source-identifier')])
        self.assertEqual((doc['objects'][0]['name_source'], doc['data'][0]['name_source']), ('source-identifier', 'image-string'))
        self.assertEqual(counts, {'source-identifier': 3, 'symbol': 1, 'image-string': 2})
        self.assertNotIn('name_source', doc['functions'][5])

    def test_a_name_inside_a_longer_identifier_is_not_a_match(self):
        t = Tree({'one.c': 'int from_source_two(void) { return 1; }\n'}, self)
        doc = {'functions': [{'name': 'from_source', 'name_kind': 'own'}]}
        provenance.demote(doc, analyze(link(sample_blob)[0]), source.build(t.root))
        self.assertEqual(doc['functions'][0], {'name': 'from_source', 'name_kind': 'own'})

    def test_the_schema_takes_the_field(self):
        doc = {'schema': 'sgi-prom', 'version': 1, 'kind': 'code', 'tool': {'name': 't', 'revision': 'x'}, 'image': {'sha256': '0' * 64},
               'functions': [{'address': {'segment': 's', 'address': '0x1000'}, 'grade': 'unknown', 'name': 'a', 'name_kind': 'working-label',
                              'name_source': 'symbol'}], 'calls': [], 'device_accesses': [], 'matches': [], 'modules': []}
        validate(doc)
        doc['functions'][0]['name_source'] = 'file'
        with self.assertRaises(Exception):
            validate(doc)


if __name__ == '__main__':
    unittest.main()

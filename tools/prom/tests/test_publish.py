#!/usr/bin/env python3
"""promkit publish, against a MIPS blob and a source tree written here (never SGI bytes or text).

Run: python3 tools/prom/tests/test_publish.py
"""
import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom import cli, publish  # noqa: E402
import fixtures as fx  # noqa: E402
from test_symbols import C_SOURCE, Tree, link, sample_blob  # noqa: E402

PROMKIT = os.path.join(os.path.dirname(HERE), 'promkit')


def catalogue(data, **row):
    sha = hashlib.sha256(data).hexdigest()
    return {'base_url': 'x', 'format': 1, 'proms': [dict({
        'board': 'ip32', 'version': '1.0', 'rev': '', 'part': '', 'kind': 'shipped', 'name': 'prom/blob.img',
        'size': len(data), 'sha256': sha, 'url': 'https://invalid.example/prom/blob.img'}, **row)]}


class PublishTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data = link(sample_blob)[0]
        self.images = os.path.join(self.tmp.name, 'images')
        os.makedirs(self.images)
        with open(os.path.join(self.images, 'blob.img'), 'wb') as f:
            f.write(self.data)
        self.index = os.path.join(self.tmp.name, 'index.json')
        with open(self.index, 'w') as f:
            json.dump(catalogue(self.data), f)
        self.src = Tree({'lib/secretdir/zzfile.c': C_SOURCE}, self)

    def target(self, name):
        path = os.path.join(self.tmp.name, name)
        os.makedirs(os.path.join(path, 'software', 'firmware', 'ip32'))
        return path

    def publish(self, target, extra=(), env=None, source=None):
        return subprocess.run([sys.executable, PROMKIT, 'publish', '--target', target, '--source', source or self.src.root,
                               '--images', self.images, '--catalog', self.index, *extra],
                              env=dict(os.environ, **(env or {})), capture_output=True, text=True, cwd=self.tmp.name)

    @staticmethod
    def tree(target):
        out = {}
        for d, _, files in os.walk(target):
            for n in files:
                with open(os.path.join(d, n), 'rb') as f:
                    out[os.path.relpath(os.path.join(d, n), target)] = f.read()
        return out

    def test_two_runs_write_identical_bytes(self):
        a, b = self.target('a'), self.target('b')
        for t, seed in ((a, '1'), (b, '2')):       # a different hash seed too
            r = self.publish(t, env={'PYTHONHASHSEED': seed})
            self.assertEqual(r.returncode, 0, r.stderr)
        files = self.tree(a)
        self.assertEqual(files, self.tree(b))
        self.assertEqual(sorted(files), ['software/firmware/generated-index.json',
                                         'software/firmware/ip32/generated/blob.img.code.json',
                                         'software/firmware/ip32/generated/blob.img.pointers.json',
                                         'software/firmware/ip32/generated/blob.img.prom.json'])
        again = self.publish(a)
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual(files, self.tree(a))

    def test_a_family_that_asks_for_derived_prototypes_types_the_routines_of_an_image_with_no_facts(self):
        t = self.target('a')
        with open(os.path.join(t, 'software', 'firmware', 'ip32', 'promkit.toml'), 'w') as f:
            f.write('prototypes = "derived"\n')
        r = self.publish(t)
        self.assertEqual(r.returncode, 0, r.stderr)
        fw = os.path.join(t, 'software', 'firmware')
        with open(os.path.join(fw, 'ip32', 'generated', 'blob.img.code.json')) as f:
            funcs = json.load(f)['functions']
        self.assertTrue(all('prototype' in x for x in funcs if x['kind'] == 'function'), funcs)
        with open(os.path.join(fw, 'generated-index.json')) as f:
            self.assertEqual(json.load(f)['images'][0]['steps'][-1], 'prototypes')
        self.assertFalse([n for n in os.listdir(os.path.join(fw, 'ip32', 'generated')) if n.endswith('.heldout.json')])
        with open(os.path.join(fw, 'ip32', 'generated', 'blob.img.types.h')) as f:
            self.assertIn('typedef unsigned int undefined4;', f.read())
        self.assertEqual({x['prototype_basis'] for x in funcs if 'prototype' in x}, {'binary'})

    def test_index_names_the_steps_and_outputs_validate(self):
        t = self.target('a')
        self.assertEqual(self.publish(t).returncode, 0)
        fw = os.path.join(t, 'software', 'firmware')
        with open(os.path.join(fw, 'generated-index.json')) as f:
            entry, = json.load(f)['images']
        self.assertEqual((entry['image'], entry['family'], entry['sha256'], entry['version'], entry['steps']),
                         ('blob.img', 'ip32', hashlib.sha256(self.data).hexdigest(), '1.0',
                          ['identify', 'unpack', 'facts', 'symbols', 'pointers']))
        with contextlib.redirect_stdout(io.StringIO()):
            gen = os.path.join(fw, 'ip32', 'generated')
            self.assertEqual(cli.main(['validate', *(os.path.join(gen, n) for n in sorted(os.listdir(gen)))]), 0)

    def test_every_routine_row_has_a_name_and_a_placeholder_one_is_marked(self):
        t = self.target('a')
        empty = os.path.join(self.tmp.name, 'empty')
        os.makedirs(empty)
        r = self.publish(t, source=empty)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(t, 'software', 'firmware', 'ip32', 'generated', 'blob.img.code.json')) as f:
            funcs = json.load(f)['functions']
        self.assertTrue(funcs)
        for fn in funcs:
            self.assertEqual({k for k in ('name', 'method', 'confidence', 'name_kind') if k in fn}, {'name', 'method', 'confidence', 'name_kind'})
            if fn['method'] == 'address':
                self.assertEqual((fn['name'], fn['name_kind']), ('fn_%x' % int(fn['address']['address'], 16), 'placeholder'))

    def test_a_corrections_file_is_applied_and_one_for_another_image_fails_it(self):
        t = self.target('a')
        self.assertEqual(self.publish(t).returncode, 0)
        fw = os.path.join(t, 'software', 'firmware')
        code = os.path.join(fw, 'ip32', 'generated', 'blob.img.code.json')
        with open(code) as f:
            funcs = json.load(f)['functions']
        first, last = funcs[0], funcs[-1]
        fixes = os.path.join(fw, 'ip32', 'corrections', 'blob.img.toml')
        os.makedirs(os.path.dirname(fixes))
        for sha, ok in ((hashlib.sha256(self.data).hexdigest(), True), ('0' * 64, False)):
            with open(fixes, 'w') as f:
                f.write('sha256 = "%s"\n\n[[remove]]\nsegment = "%s"\naddress = "%s"\n' % (
                    sha, last['address']['segment'], last['address']['address']))
            r = self.publish(t)
            with open(os.path.join(fw, 'generated-index.json')) as f:
                entry, = json.load(f)['images']
            with open(code) as f:
                starts = [x['address']['address'] for x in json.load(f)['functions']]
            if ok:
                self.assertEqual((r.returncode, entry['steps'][-1], last['address']['address'] in starts), (0, 'corrections', False))
                self.assertIn(first['address']['address'], starts)
            else:
                self.assertEqual((r.returncode, 'failed' in entry), (1, True))

    def test_no_path_or_source_file_name_is_written(self):
        t = self.target('a')
        self.assertEqual(self.publish(t).returncode, 0)
        text = b''.join(self.tree(t).values()).decode()
        for leak in (self.src.root, self.tmp.name, 'secretdir', 'zzfile', os.path.expanduser('~')):
            if len(leak) < 2:
                continue
            self.assertNotIn(leak, text)
        self.assertIn('"name":"alpha"', text)       # the routine names do get through

    def test_scan_refuses_a_path_or_a_source_file_name(self):
        publish.scan('clean', {'/src'}, {'zzfile.c'}, 'x')
        for text in ('at /src/lib', 'in zzfile.c'):
            with self.assertRaises(publish.PublishError):
                publish.scan(text, {'/src'}, {'zzfile.c'}, 'x')

    def test_a_held_ip19_image_lands_in_the_io4_family(self):
        t = self.target('a')
        os.makedirs(os.path.join(t, 'software', 'firmware', 'io4'))
        with open(self.index, 'w') as f:
            json.dump(catalogue(self.data, board='ip19', url=None), f)
        self.assertEqual(self.publish(t, ['--held', self.images]).returncode, 0)
        self.assertTrue(os.path.isfile(os.path.join(t, 'software', 'firmware', 'io4', 'generated', 'blob.img.prom.json')))

    def test_a_held_l1_image_lands_in_the_l1_sysco_family_with_its_command_table(self):
        t = self.target('a')
        os.makedirs(os.path.join(t, 'software', 'firmware', 'l1-sysco'))
        image = fx.estf(fx.l1_body(['flash', 'reboot_l1', 'version|ver', 'pbay', 'test|tst', 'scan'])[0], rev=2)
        with open(os.path.join(self.images, 'l1.bin'), 'wb') as f:
            f.write(image)
        with open(self.index, 'w') as f:
            json.dump(catalogue(image, board='l1', url=None, name='prom/l1prom-unknown.bin'), f)
        self.assertEqual(self.publish(t, ['--held', self.images]).returncode, 0)
        with open(os.path.join(t, 'software', 'firmware', 'l1-sysco', 'generated', 'l1prom-unknown.bin.prom.json')) as f:
            doc = json.load(f)
        self.assertEqual(([x['name'] for x in doc['tables']], doc['identity']['container']), (['l1.commands'], 'estf'))

    def test_unpublished_image_not_held_is_skipped_and_a_board_without_a_family_too(self):
        t = self.target('a')
        for row in ({'url': None}, {'board': 'ip5', 'url': None}):
            with open(self.index, 'w') as f:
                json.dump(catalogue(b'not held', **row), f)
            self.assertEqual(self.publish(t).returncode, 0)
            with open(os.path.join(t, 'software', 'firmware', 'generated-index.json')) as f:
                entry = [e for e in json.load(f)['images'] if e['sha256'] == hashlib.sha256(b'not held').hexdigest()][0]
            self.assertEqual(entry['steps'], [])
            self.assertIn('skipped', entry)

    def test_image_limits_a_publish_to_the_named_image(self):
        t = self.target('only')
        rows = catalogue(self.data)
        rows['proms'].append(dict(rows['proms'][0], name='prom/other.img', sha256='0' * 64, url=None))
        with open(self.index, 'w') as f:
            json.dump(rows, f)
        self.assertEqual(self.publish(t, ['--image', 'blob.img']).returncode, 0)
        with open(os.path.join(t, 'software', 'firmware', 'generated-index.json')) as f:
            self.assertEqual([e['image'] for e in json.load(f)['images']], ['blob.img'])


if __name__ == '__main__':
    unittest.main()

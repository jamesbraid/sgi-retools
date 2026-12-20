#!/usr/bin/env python3
"""Tests for gen_scope.py.

Run: python3 tools/chips/test_gen_scope.py
"""
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gen_scope  # noqa: E402


class IsBig(unittest.TestCase):
    def test_every_linked_kernel_name_counts(self):
        for label in ('IP27/unix', '6.5.22/unix.IP27', '6.5.30/miniroot/unix.IP35', '6.5-base/usr/cpu/sysgen/IP22boot/kernel.o',
                      'sbin/stand/symmon.IP32'):
            self.assertTrue(gen_scope.is_big(label), label)

    def test_a_member_named_like_a_kernel_does_not(self):
        self.assertFalse(gen_scope.is_big('IP27/usr/cpu/sysgen/IP27boot/oncrpc.a(kauth_unix.o)'))


class Build(unittest.TestCase):
    def test_a_prom_image_stays_whole_in_scope(self):
        """A firmware image is scanned for registers throughout and fits no object class."""
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, 'tools', 'configs'))
            os.makedirs(os.path.join(tmp, 'generated', 'inventory'))
            row = {'binary': 'firmware/p.img(p)', 'name': 'f', 'size': 0, 'address': '0x0'}
            with open(os.path.join(tmp, 'generated', 'inventory', 'functions.jsonl'), 'w') as f:
                f.write(json.dumps(row) + '\n')
            saved = gen_scope.REPO, gen_scope.LAYOUT
            gen_scope.REPO, gen_scope.LAYOUT = tmp, gen_scope.Layout(tmp)
            try:
                self.assertEqual(gen_scope.build()[0], [])
            finally:
                gen_scope.REPO, gen_scope.LAYOUT = saved


class CensusFunctions(unittest.TestCase):
    def test_a_config_without_images_does_not_stop_the_scan(self):
        """A reset-values config sits beside the census configs in tools/configs and lists no images."""
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, 'tools', 'configs'))
            for name, cfg in (('a.json', {'images': [{'label': 'x/unix', 'path': 'root/x/unix'}]}),
                              ('a-resets.json', {'reset_value': 1})):
                with open(os.path.join(tmp, 'tools', 'configs', name), 'w') as f:
                    json.dump(cfg, f)
            saved = gen_scope.REPO
            gen_scope.REPO = tmp
            try:
                self.assertEqual(gen_scope.census_functions({}, {}, []), {})
            finally:
                gen_scope.REPO = saved


if __name__ == '__main__':
    unittest.main()

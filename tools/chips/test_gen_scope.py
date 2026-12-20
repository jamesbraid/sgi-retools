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

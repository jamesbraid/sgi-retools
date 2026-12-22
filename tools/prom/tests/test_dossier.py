#!/usr/bin/env python3
"""promkit dossier: the text block per routine, and the routines matched to another image's, against MIPS words
assembled here (no SGI bytes).

Run: python3 tools/prom/tests/test_dossier.py
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom.symbols import abi, binary, dossier  # noqa: E402
from test_bounds import A0, BASE, JR_RA, NOP, addiu, assemble, pop, push  # noqa: E402

V0 = 2

TEXT = int.from_bytes(b'hell', 'big'), int.from_bytes(b'o th', 'big'), int.from_bytes(b'ere\0', 'big')


def image(items, names):
    data, at = assemble(items)
    img = binary.Image(binary.Unit('seg', BASE, data, None))
    starts = sorted(at[n] for n in names)
    ents = list(zip(starts, [e - s for s, e in zip(starts, starts[1:] + [len(data)])]))
    funcs = [binary.Func(s, z, (), (), frozenset(), {}) for s, z in ents]
    return img, funcs, abi.analyse(img, ents)[0], at


class Dossier(unittest.TestCase):
    ITEMS = [('label', 'main'), *push(), ('la', A0, 'msg'), ('jal', 'leaf'), NOP, *pop(),
             ('label', 'leaf'), addiu(V0, A0, 1), JR_RA, NOP,
             ('label', 'msg'), *TEXT]

    def test_a_block_names_the_strings_neighbours_and_instructions(self):
        img, funcs, ev, at = image(self.ITEMS, ['main', 'leaf'])
        listing = dossier.listing('c0:\t27bdffe8 \tdaddiu\tsp,sp,-24\n%x:\t03e00008 \tjr\tra\n' % (BASE + at['leaf'] + 4))
        out = dossier.build(img, funcs, ev, {at['leaf']: 'add_one'}, listing)
        self.assertIn("string: 'hello there'", out[at['main']])
        self.assertIn('calls: 0x%x add_one' % (BASE + at['leaf']), out[at['main']])
        self.assertIn('called by: 0x%x (unnamed)' % BASE, out[at['leaf']])
        self.assertIn('returns=value', out[at['leaf']])
        self.assertIn('jr ra', out[at['leaf']])

    def test_a_routine_with_one_match_in_another_image_takes_its_name_and_a_shared_shape_does_not(self):
        a, fa, _, at = image(self.ITEMS, ['main', 'leaf'])
        other = [('label', 'main'), *push(), ('la', A0, 'msg'), ('jal', 'leaf'), NOP, ('label', 'leaf2'), NOP, *pop(),
                 ('label', 'leaf'), addiu(V0, A0, 1), JR_RA, NOP, ('label', 'msg'), *TEXT]
        b, fb, _, bt = image(other, ['main', 'leaf'])
        got = dossier.like(a, fa, b, fb, {bt['leaf']: 'add_one'})
        self.assertEqual(got, {at['leaf']: 'add_one'})
        self.assertEqual(dossier.like(a, fa, b, fb + fb, {bt['leaf']: 'add_one'}), {})


if __name__ == '__main__':
    unittest.main()

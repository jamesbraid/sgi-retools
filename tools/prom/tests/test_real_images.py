#!/usr/bin/env python3
"""promkit against catalogued PROM images, found by sha256 anywhere under the directory RETOOLS_PROM_IMAGES names.

An image that is not there skips its test and prints the sha256 to fetch. The expected results are the golden
sgi-prom documents in golden/ (derived numbers only, no image bytes) and the values the chips pages establish.
`PROM_WRITE_GOLDEN=1` rewrites the goldens from the tool's own output; review the diff before committing.

Run: RETOOLS_PROM_IMAGES=DIR python3 tools/prom/tests/test_real_images.py
"""
import atexit
import contextlib
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom import analyze, cli, facts  # noqa: E402
from prom.assets import extract  # noqa: E402
from prom.model import JR_RA, document  # noqa: E402
from prom.schema import validate  # noqa: E402

GOLDEN = os.path.join(HERE, 'golden')
GOLDEN_ASSETS = os.path.join(GOLDEN, 'assets')
GOLDEN_FACTS = os.path.join(GOLDEN, 'facts')
_found = {}


def find(sha):
    """Path of the file under RETOOLS_PROM_IMAGES whose sha256 is sha, else None."""
    root = os.environ.get('RETOOLS_PROM_IMAGES')
    if root and not _found and os.path.isdir(root):
        for top, dirs, names in os.walk(root, followlinks=True):
            dirs.sort()
            for name in sorted(names):
                path = os.path.join(top, name)
                with open(path, 'rb') as f:
                    _found.setdefault(hashlib.sha256(f.read()).hexdigest(), path)
    return _found.get(sha)


def load(sha):
    path = find(sha)
    if path is None:
        raise unittest.SkipTest('image %s not found under RETOOLS_PROM_IMAGES' % sha)
    with open(path, 'rb') as f:
        return f.read()


def normalized(an):
    doc = document(an, '', {i: 'segments/%s.bin' % s.name for i, s in enumerate(an.segments)}, None, '')
    validate(doc)
    del doc['tool']
    for key in ('file', 'catalog', 'family'):
        del doc['identity'][key]
    return doc


# What the chips pages establish, keyed by the image's sha256 (prefix) and the segment: the payload sha256 table of
# the IO4 payload page (decompressed bytes), and the loader lengths and the header checksum it gives.
IO4_PAYLOADS = {
    '10d24938': {'ip19': '3df8837b4097f934244900ae0f18215fd47b14ec8c17a80d7adedb65531e39a2', 'ip21': '53410dad9068abee035cb35a22ce72730b7d26a04ae3c3b34c40bf10a7941d0e', 'graphics': 'f94b68cfec6731444ce900794e1a732931c062d05c789f3b0a3c09170abea164'},
    'cf617388': {'ip19': 'cd4d6ad92e7259501f5b1fab16c61c8370484133421d021685373558c190edce', 'ip21': 'c84efcbd401ba56f348d13b280156fef5d8de87398b1b1ab471d2e8e5df746a8', 'graphics': 'f94b68cfec6731444ce900794e1a732931c062d05c789f3b0a3c09170abea164'},
    'a639d23e': {'ip19': '373d5a2104d994a8b4ea6832ea22df6a6556714c8e4dc450ebfd5421bbaa14b6', 'ip21': '817bc14835f6d8c8a1b400fce1935186f3e7604ef1533275cb6d797ff5f80a0f', 'graphics': 'f94b68cfec6731444ce900794e1a732931c062d05c789f3b0a3c09170abea164'},
    '31c657b4': {'ip19': 'ecc1c75eed440b0cc68d539f30f0a2d0398ac3d39fc67b26de8ac0709754f001', 'ip21': '43e4181126ed46939dfc486cdea3f191e71372e9ee86579c8adda7731ca3ef61', 'graphics': 'f94b68cfec6731444ce900794e1a732931c062d05c789f3b0a3c09170abea164'},
    '935cda24': {'ip19': 'a83d4c4c1b62cdf8b67c2a2801a4dc952575aedfd112a15718b37ce968b33dfd', 'ip21': 'cc9ebf7b725b1195d01999a58d9613d7922cbf5b8b823cdf197f4fb3ce35315c', 'ip25': '143a0ccaa2a95dc6396830f34dbf1bc00a05fc4393ee2ac5ceec0d8873d93b6f'},
    '7019deae': {'ip19': '50b71b3dc7bdc4d09e3ed26d86ef040fec6b2d9dfbc1885313ffb8c3b1162535', 'ip21': '9d1f00d7ffba23c8f63be603a169e28c9df54e27d8e00257c5f29ac49bf0e2e6', 'ip25': '4ff8984a3bd50804354bae2a7c06e343e36cfbbafa8dacf83c5f9729ed8f5a39'},
    'bc9e654a': {'ip19': 'bbbc0be25b7e698960ee33adf7284187cf81f797d4c093a26c28c4b3535da679', 'ip21': 'bc9e9412aa1aca49ff6da21dd00b27a6ba11de8fa9baf779c30a9bff1c200daf', 'ip25': 'd41322da06fa9804f780862b3cf3a95c4ac5fe6aa51924498eba6f357d1af76a'},
}
IO4_FLAT = {   # image -> start of the flat IP19 payload's sha256
    '248cfc68': 'f1ca1b8d', '53f19c35': '5abe1fea', 'e07b482e': 'bf849c7c',
    '4b068858': '004cbbc6', '037b1174': '0ebc962f', '1d598680': 'ba6478c1'}
IO4_LOADER_LENGTH = {'10d24938': 0x3570, 'cf617388': 0x3570, 'a639d23e': 0x3570, '31c657b4': 0x3570,
                     '935cda24': 0x4870, '7019deae': 0x4870, 'bc9e654a': 0x4600}
# O2 flash segments as (name, flash offset, length); the file holds the 0x100-byte header before the flash.
O2_SEGMENTS = {
    '11230c35': [('sloader', 0, 0x4000), ('env', 0x4000, 0x400), ('post1', 0x4400, 0x4d44),
                 ('firmware', 0x9200, 0x5fffc), ('version', 0x69200, 0x388)],
    '820585be': [('sloader', 0, 0x4000), ('env', 0x4000, 0x400), ('post1', 0x4400, 0x4c34),
                 ('firmware', 0x9200, 0x5f27c), ('version', 0x68600, 0x388)],
}
# Visual Workstation images: the sections' decoded lengths from the chips firmware page.
VISWS_SECTIONS = {
    'b59e7ee0105f': [('main', 0x530a0), ('data1', 0xb924), ('data2', 0x48554), ('copy1', 0x264)],
    '3ee2ca7ba883': [('main', 0x472d6), ('data1', 0xc07c), ('data2', 0x42cbc), ('copy1', 0x264)],
}
O2_418_LOAD_MAP = [('text', 0x81000000, 0x48e70), ('rodata', 0x81048e70, 0xb290), ('data', 0x81054100, 0xbee0)]


class RealImages(unittest.TestCase):
    def full(self, prefix):
        for name in os.listdir(GOLDEN):
            if name.startswith(prefix[:8]):
                with open(os.path.join(GOLDEN, name)) as f:
                    return json.load(f)['identity']['sha256']
        raise AssertionError('no golden for %s' % prefix)

    def an(self, prefix):
        return analyze(load(self.full(prefix)))

    def test_io4_payloads_match_the_chips_table(self):
        for prefix, table in IO4_PAYLOADS.items():
            with self.subTest(image=prefix):
                an = self.an(prefix)
                self.assertTrue(an.ok)
                self.assertEqual({s.name: hashlib.sha256(s.data).hexdigest() for s in an.segments[1:]}, table)
                self.assertEqual(an.segments[0].stored_length, IO4_LOADER_LENGTH[prefix])
                self.assertEqual(len(an.segments), 4)

    def test_io4_flat_payloads_match_the_chips_table(self):
        for prefix, start in IO4_FLAT.items():
            with self.subTest(image=prefix):
                an = self.an(prefix)
                self.assertTrue(an.ok)
                self.assertTrue(hashlib.sha256(an.segments[0].data).hexdigest().startswith(start))

    def test_the_1996_header_checksum_is_the_one_chips_gives(self):
        data = load(self.full('7019deae'))
        self.assertEqual(data[4:8].hex(), '06a8fd00')

    def test_o2_segment_tables_match_the_chips_page(self):
        for prefix, table in O2_SEGMENTS.items():
            with self.subTest(image=prefix):
                an = self.an(prefix)
                self.assertTrue(an.ok)
                self.assertEqual([(s.name, s.offset - 0x100, s.stored_length) for s in an.segments], table)

    def test_visws_sections_expand_to_the_lengths_the_chips_page_gives(self):
        for prefix, table in VISWS_SECTIONS.items():
            with self.subTest(image=prefix):
                an = analyze(load(self.full(prefix)))
                self.assertTrue(an.ok)
                self.assertEqual([(s.name, len(s.data)) for s in an.segments], table)

    def test_o2_418_load_map_matches_the_chips_page(self):
        fw = self.an('11230c35').segments[3]
        self.assertEqual([(r['name'], r['address'], r['length']) for r in fw.regions], O2_418_LOAD_MAP)
        # each chunk after the first starts 8 bytes after its record; the closing record follows the last chunk
        self.assertEqual([r['offset'] for r in fw.regions], [0, 0x48e78, 0x54110])
        data = fw.regions[2]
        self.assertEqual(data['offset'] + data['length'], 0x5fff0)
        self.assertEqual(fw.data[0x48e70:0x48e78], bytes.fromhex('81048e70') + (0xb290).to_bytes(4, 'big'))

    def test_the_swapped_indigo_dump_swaps_back_to_big_endian_code(self):
        data = load('5c758f4b89dbe5607915c869363af9a231f1a2f4d99baeee7f7fd32739d1d3d0')
        an = analyze(data)
        self.assertEqual([t['name'] for t in an.transforms], ['swap16'])
        self.assertEqual(sum(1 for i in range(0, len(an.data) - 3, 4) if an.data[i:i + 4] == JR_RA), 753)


# What chips platforms/ip32/prom-assets.md gives for the two O2 builds, 4.18 first: the routines the assets are found
# through, where the logo and tune arrays sit, and the icon objects (menu items in order, then the install dialog's).
O2_ASSETS = {
    '11230c35': {'palette': 0x81030270, 'gradient': 0x810461a0, 'menu': 0x810423ec, 'background': 0x81048a10,
                 'lookup': 0x8104629c, 'tagline': 0x810488d8, 'logo': 0x8105ed04, 'tunes': 0x81054394, 'jump_table': 0x81049414,
                 'fonts': (0x8105b970, 0x8105cffc, 0x8105d08c, 0x8105e2e4),
                 'icons': (0x81057498, 0x810578a0, 0x81057bd4, 0x81057f70, 0x81058320, 0x81058630,
                           0x81057234, 0x81056520, 0x81055e54, 0x81056a54)},
    '820585be': {'palette': 0x8102f7d0, 'gradient': 0x81045680, 'menu': 0x810418cc, 'background': 0x81047ef0,
                 'lookup': 0x8104577c, 'tagline': 0x81047db8, 'logo': 0x8105df84, 'tunes': 0x81053704, 'jump_table': 0x810488f4,
                 'fonts': (0x8105abf0, 0x8105c27c, 0x8105c30c, 0x8105d564),
                 'icons': (0x81056728, 0x81056b30, 0x81056e64, 0x81057200, 0x810575b0, 0x810578c0,
                           0x810564c4, 0x810557b0, 0x810550e4, 0x81055ce4)},
}
ICON_LAYERS = (10, 10, 6, 6, 5, 10, 9, 7, 8, 8)
TUNE_VOICES = (7, 5, 6, 6, 5, 5, 4, 5, 7, 7, 7)
TUNE_TOTALS = (0x1e576, 0x1ec2f, 0x22740, 0x21f4b, 0x1eb23, 0x1ec2f, 0x1ef43, 0x21119, 0x1e576, 0x1e576, 0x1e576)
_assets = {}


def assets_of(image):
    """(manifest assets, output directory) of the image, extracted once per run."""
    if image not in _assets:
        out = tempfile.mkdtemp()
        atexit.register(shutil.rmtree, out, True)
        _assets[image] = (extract(analyze(image), out), out)
    return _assets[image]


class RealAssets(unittest.TestCase):
    def setUp(self):
        self.full = RealImages().full

    def load(self, prefix):
        files, out = assets_of(load(self.full(prefix)))
        self.by = {f['name']: f for f in files}
        self.out = out
        self.want = O2_ASSETS[prefix]

    def doc(self, name):
        with open(os.path.join(self.out, self.by[name]['file'])) as f:
            return json.load(f)

    def each(self):
        for prefix in O2_ASSETS:
            with self.subTest(image=prefix):
                self.load(prefix)
                yield prefix

    def test_every_output_is_listed_with_its_hash_and_source_address(self):
        for _ in self.each():
            files, out = assets_of(load(self.full(_)))
            self.assertEqual(len(files), 111)
            for f in files:
                with open(os.path.join(out, f['file']), 'rb') as g:
                    self.assertEqual(hashlib.sha256(g.read()).hexdigest(), f['sha256'])
                self.assertEqual(f['address']['segment'], 'firmware')

    def test_the_routines_are_the_ones_the_chips_page_names(self):
        for _ in self.each():
            at = lambda name: int(self.by[name]['address']['address'], 16)
            self.assertEqual(at('palette'), self.want['palette'])
            self.assertEqual(at('background gradient'), self.want['gradient'])
            self.assertEqual(self.doc('menu and logo layout')['menu']['routine'], '0x%x' % self.want['menu'])
            self.assertEqual(self.doc('menu and logo layout')['background']['routine'], '0x%x' % self.want['background'])
            self.assertEqual(self.doc('tagline glyphs')['routine'], '0x%x' % self.want['tagline'])
            self.assertEqual(self.doc('font 0')['lookup']['routine'], '0x%x' % self.want['lookup'])

    def test_palette_has_the_ramp_and_the_page_colour_entries(self):
        for _ in self.each():
            d = self.doc('palette')
            self.assertEqual((len(d['entries']), len(d['unwritten'])), (201, 55))
            self.assertEqual((d['ramp']['first_index'], d['ramp']['count']), (0x60, 160))
            self.assertEqual([c['step'] for c in d['ramp']['channels']], ['0x8199', '0xb800', '0xb333'])
            self.assertEqual([e['index'] for e in d['entries'] if 'source' in e], [9, 10])
            self.assertEqual(self.doc('background gradient')['numerator'], '0xa00000')

    def test_fonts_have_the_chips_entry_counts_heights_and_descents(self):
        for _ in self.each():
            fonts = [self.doc('font %d' % k) for k in range(4)]
            self.assertEqual([f['entry_count'] for f in fonts], [190, 7, 95, 95])
            self.assertEqual([(f['height'], f['descent']) for f in fonts], [(17, 4), (20, 4), (23, 5), (14, 3)])
            self.assertEqual([f['bitmap_address'] for f in fonts], ['0x%x' % a for a in self.want['fonts']])
            self.assertEqual(fonts[0]['fixed_advance'], 9)
            self.assertEqual([e['index'] for e in fonts[1]['entries'] if 'drawable' in e], [4])
            self.assertEqual([e['index'] for f in (fonts[0], fonts[2], fonts[3]) for e in f['entries'] if 'drawable' in e], [])

    def test_the_tagline_has_nineteen_glyphs_and_a_33_character_index(self):
        for _ in self.each():
            d = self.doc('tagline glyphs')
            self.assertEqual((d['entry_count'], len(d['index']), d['pool_size']), (19, 33, 660))

    def test_the_logo_is_1095_bytes_of_494_by_237(self):
        for _ in self.each():
            f = self.by['logo']
            self.assertEqual((f['details']['width'], f['details']['height'], f['details']['encoded_length']), (494, 237, 1095))
            self.assertEqual(f['address']['address'], '0x%x' % self.want['logo'])

    def test_ten_icons_with_the_chips_layer_counts_in_use_order(self):
        for _ in self.each():
            d = self.doc('icon list')['icons']
            self.assertEqual([len(i['layers']) for i in d], list(ICON_LAYERS))
            self.assertEqual([i['object_address'] for i in d], ['0x%x' % a for a in self.want['icons']])
            self.assertEqual((min(i['width'] for i in d), max(i['width'] for i in d), max(i['height'] for i in d)), (15, 67, 64))
            self.assertEqual([i['yoffset'] for i in d if i['yoffset']], [-2])

    def test_sixty_four_voices_in_eleven_tunes_laid_out_as_chips_gives(self):
        for _ in self.each():
            d = self.doc('tune and voice descriptors')
            self.assertEqual(d['jump_table'], '0x%x' % self.want['jump_table'])
            self.assertEqual([t['voice_count'] for t in d['tunes']], list(TUNE_VOICES))
            self.assertEqual([t['total_length'] for t in d['tunes']], list(TUNE_TOTALS))
            self.assertEqual(sum(len(t['voices']) for t in d['tunes']), 64)
            self.assertEqual({v['sample_count'] for t in d['tunes'] for v in t['voices']}, {88200})
            self.assertEqual(min(int(t['array_address'], 16) for t in d['tunes']), self.want['tunes'])

    def test_both_builds_carry_the_same_payloads(self):
        outs = []
        for prefix in O2_ASSETS:
            self.load(prefix)
            outs.append({n: f['sha256'] for n, f in self.by.items()})
        shared = ('logo', 'palette swatch', 'tagline glyph bitmap', 'font 0 bitmap', 'font 1 bitmap', 'font 2 bitmap',
                  'font 3 bitmap') + tuple('menu-%d' % k for k in range(6)) + tuple('install-%d' % k for k in range(4))
        for name in shared:
            self.assertEqual(outs[0][name], outs[1][name], name)

    def test_the_assets_command_writes_a_valid_document_that_lists_them(self):
        for prefix in O2_ASSETS:
            with self.subTest(image=prefix):
                load(self.full(prefix))            # skips when the image is absent
                path = find(self.full(prefix))
                out = tempfile.mkdtemp()
                self.addCleanup(shutil.rmtree, out, True)
                index = os.path.join(out, 'index.json')
                with open(index, 'w') as f:
                    f.write('{"proms": []}')
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(cli.main(['assets', path, '--out', out, '--catalog', index]), 0)
                with open(os.path.join(out, os.path.basename(path) + '.prom.json')) as f:
                    doc = json.load(f)
                validate(doc)
                self.assertEqual(len(doc['assets']), 111)
                self.assertEqual(doc['assets'], assets_of(load(self.full(prefix)))[0])


def assets_golden_test(name):
    def test(self):
        path = os.path.join(GOLDEN_ASSETS, name)
        with open(path) as f:
            want = json.load(f)
        got = {'image': want['image'], 'assets': assets_of(load(want['image']))[0]}
        if os.environ.get('PROM_WRITE_GOLDEN'):
            with open(path, 'w') as f:
                json.dump(got, f, indent=1)
                f.write('\n')
        self.assertEqual(got, want)
    return test


if os.path.isdir(GOLDEN_ASSETS):
    for _name in sorted(os.listdir(GOLDEN_ASSETS)):
        setattr(RealAssets, 'test_golden_' + _name[:16], assets_golden_test(_name))


def golden_test(name):
    def test(self):
        path = os.path.join(GOLDEN, name)
        with open(path) as f:
            want = json.load(f)
        got = normalized(analyze(load(want['identity']['sha256'])))
        if os.environ.get('PROM_WRITE_GOLDEN'):
            with open(path, 'w') as f:
                json.dump(got, f, indent=1)
                f.write('\n')
        self.assertEqual(got, want)
    return test


for _name in sorted(os.listdir(GOLDEN)):
    if _name.endswith('.json'):
        setattr(RealImages, 'test_golden_' + _name[:16], golden_test(_name))


def facts_of(data):
    """The facts of an image reduced to derived numbers: each table's place, shape and a hash of its decoded entries."""
    tables, strings = facts.find(analyze(data).segments)
    rows = []
    for t in tables:
        row = {k: t[k] for k in ('name', 'address', 'grade', 'method', 'layout', 'stride', 'count', 'terminated') if k in t}
        row['entries_sha256'] = hashlib.sha256(json.dumps(t.get('entries', t.get('fields')), sort_keys=True).encode()).hexdigest()
        rows.append(row)
    return {'tables': rows, 'strings': strings}


POINTER_COUNTS = {      # image sha256 prefix -> {(target kind, sure): rows} of the pointers promkit build lists
    '11230c353cb14fcc': {('routine', True): 205, ('routine', False): 1, ('data', True): 627, ('data', False): 155, ('label', True): 1365},
    '0dbd5d5f7027e380': {('routine', True): 653, ('routine', False): 48, ('data', True): 2403, ('data', False): 504, ('label', True): 2711},
    '024d2f28b526933e': {('routine', True): 454, ('routine', False): 44, ('data', True): 1160, ('data', False): 279, ('label', True): 1523},
    'd74b4b7ef9c11c66': {('routine', True): 1465, ('routine', False): 66, ('data', True): 3659, ('data', False): 614, ('label', True): 3406},
}


class RealPointers(unittest.TestCase):
    def test_the_pointers_of_four_images_are_sure_only_with_a_table_or_a_use_and_name_a_row(self):
        from prom import build
        from prom.schema import validate_pointers
        for prefix, want in POINTER_COUNTS.items():
            find('')                # fills _found
            full = next((sha for sha in _found if sha.startswith(prefix)), None)
            if full is None:
                raise unittest.SkipTest('image %s... not found under RETOOLS_PROM_IMAGES' % prefix)
            data = load(full)
            out, _ = build.build(data, 'image', None, [], None)
            rows = json.loads(out['image.pointers.json'])
            validate_pointers(rows)
            code = json.loads(out['image.code.json'])
            starts = {f['address']['address'] for f in code['functions']}
            drows = {r['address']['address'] for r in code['data']}
            counts = {}
            for r in rows:
                counts[(r['target_kind'], r['sure'])] = counts.get((r['target_kind'], r['sure']), 0) + 1
                self.assertIn(r['target_row'], drows if r['target_kind'] == 'data' else starts, prefix)
                self.assertTrue(r['why'])
                if r['sure']:
                    self.assertRegex(r['why'], r'^entry \d+ of \d+ |code at |beside the sure pointer')
            self.assertEqual(counts, want, prefix)


IP24_53 = '333a0b2e39bb828a28a758b6f633ae7290030129dc747297a1be68dc317b86ae'
O2_418 = '11230c353cb14fcc50ede286df228e169e32fc9e5a2206276ae29c259fafb23c'
IP35_6104 = '044a1205d655d6859f8876e6140ce932c37fd2399ac199ee58d09afd395faaaf'
IP35_637 = '306f5e0a5a61ec4925f28fc68cfc2df5d264b3a0eb1743eeab390d5af5f41c1c'
IP35_6131 = '1b57acbc5923db9a02c80a1ebc1e622c633eec3e752b4820e09ead3ce3081821'
IP35_6142 = 'e636e56b309bedb35d6df64ac7101b37f01b5787cccc01fd222a16b084b7d81d'
IO6_6156 = '024d2f28b526933e8f00d964fefdfcd9b0e873d504a43d9307099579e2b59ae9'


def settled(sha, segment):
    from prom.symbols import prepare, settle, units
    ready = [(u, prepare(u, None, True)) for u, _ in units(analyze(load(sha)), True)]
    settle([i for _, i in ready if i])
    return next(i for u, i in ready if i and u.segment == segment)


class RealUnsureRoutines(unittest.TestCase):
    def test_the_o2_driver_tables_are_sure_and_the_one_word_left_is_a_flash_base(self):
        from prom import build
        out, _ = build.build(load(O2_418), 'image', None, [], None)
        rows = {int(r['address'], 16): r for r in json.loads(out['image.pointers.json'])}
        for at in (0x81055818, 0x81055824):
            self.assertTrue(rows[at]['sure'], hex(at))
            self.assertRegex(rows[at]['why'], r'loads it through a pointer that starts at 0x81055818 and steps 12 bytes, and calls through it')
        for at in (0x810586c4, 0x810586c8, 0x810586dc, 0x810586f8, 0x81058710):
            self.assertTrue(rows[at]['sure'], hex(at))
            self.assertIn('routine pointers in records at most 64 bytes apart', rows[at]['why'])
        self.assertEqual(sorted(a for a, r in rows.items() if r['target_kind'] == 'routine' and not r['sure']), [0xbfc01e70])


class RealSwitch(unittest.TestCase):
    def test_the_o2_dispatch_at_0x81000870_is_a_table_of_eight_labels_in_its_routine(self):
        from prom import build
        data = load(O2_418)
        out, _ = build.build(data, 'image', None, [], None)
        rows = {int(r['address'], 16): r for r in json.loads(out['image.pointers.json'])}
        code = json.loads(out['image.code.json'])
        for k in range(8):
            r = rows[0x8104938c + 4 * k]
            self.assertEqual((r['sure'], r['target_kind'], r['target_row']), (True, 'label', '0x81000848'))
            self.assertIn('entry %d of 8 of the switch table at 0x8104938c' % (k + 1), r['why'])
            self.assertTrue(0x81000848 < int(r['target'], 16) < 0x81000848 + 0x200)
        row = next(r for r in code['data'] if r['address']['address'] == '0x8104938c')
        self.assertEqual((row['type'], row['size']), ('void *[8]', '0x20'))


    def test_an_io6_table_may_land_on_case_blocks_the_map_cut_into_routines_of_their_own(self):
        from prom import build
        out, _ = build.build(load(IO6_6156), 'image', None, [], None)
        rows = {int(r['address'], 16): r for r in json.loads(out['image.pointers.json'])}
        hit = [r for a, r in rows.items() if 0xc000000011c86db0 <= a < 0xc000000011c86db0 + 8 * 32]
        self.assertEqual(len(hit), 32)
        self.assertEqual({r['sure'] for r in hit}, {True})
        self.assertTrue(all('switch table at 0xc000000011c86db0' in r['why'] for r in hit))


class RealLinked(unittest.TestCase):
    def test_the_o2_second_stage_copies_0x2150_bytes_to_0xa0004000_and_every_call_into_it_lands_on_a_routine(self):
        from prom.symbols import binary
        img = settled(O2_418, 'post1')
        self.assertEqual([(img.base + b.rom, b.length, b.link, b.exact, b.how) for b in img.links],
                         [(0xbfc06fd0, 0x2150, 0xa0004000, True, 'copy')])
        starts = {img.base + s for s in binary.find_functions(img, [0])}
        for rom in (0xbfc07354, 0xbfc077a0, 0xbfc077f0):
            self.assertIn(rom, starts)
        calls = {img.offset28((w & 0x3ffffff) << 2, 4 * i) for i, w in enumerate(img.words) if w >> 26 in (2, 3)} - {None}
        self.assertFalse({img.base + o for o in calls if img.links[0].rom <= o < img.links[0].rom + img.links[0].length} - starts)

    def test_an_old_ip35_image_has_the_embedded_elf_files_load_as_its_block_and_an_io6_image_has_none(self):
        from prom.symbols import binary
        for sha, rom, size in ((IP35_637, 0x563a0, 0xb4cd6), (IP35_6104, 0x7dd00, 0x11b226), (IP35_6131, 0x86f00, 0x136f76)):
            img = settled(sha, 'ip35prom')
            self.assertEqual([(b.rom, b.length, b.link, b.exact, b.how) for b in img.links], [(rom, size, 0xc000000013000000, True, 'elf')])
            starts = binary.find_functions(img, [0])
            self.assertIn(rom + 0x140, starts, sha)         # the file's entry point
            self.assertEqual([s for s in starts if rom <= s < rom + 0x140], [], sha)      # its headers hold no routine
        self.assertEqual(settled(IP35_6142, 'ip35prom').links, [])          # a compressed payload is not a unit
        self.assertEqual(settled(IO6_6156, 'io6prom').links, [])

    def test_the_o2_code_file_lists_the_block_and_gives_its_routines_their_link_addresses(self):
        from prom import build
        out, _ = build.build(load(O2_418), 'image', None, [], None)
        code = json.loads(out['image.code.json'])
        self.assertEqual([(b['address']['address'], b['length'], b['link_address'], b['grade']) for b in code['linked']],
                         [('0xbfc06fd0', '0x2150', '0xa0004000', 'established')])
        rows = {f['address']['address']: f.get('link_address') for f in code['functions'] if f['address']['segment'] == 'post1'}
        self.assertEqual([rows[a] for a in ('0xbfc06fd0', '0xbfc07354', '0xbfc077a0', '0xbfc077f0')],
                         ['0xa0004000', '0xa0004384', '0xa00047d0', '0xa0004820'])
        self.assertIsNone(rows['0xbfc04448'])


class RealCompressedElf(unittest.TestCase):
    def test_a_gzipped_elf_file_is_a_segment_whose_entry_and_calls_are_found_inside_it(self):
        from prom import analyze, build
        for sha, parent, at, floor in ((IP35_6142, 'ip35prom', 0xc000000013000000, 2000), (IP27_6156, 'ip27prom', 0xc000000011c00000, 1500)):
            data = load(sha)
            seg = [s for s in analyze(data).segments if s.parent == parent]
            self.assertEqual([(s.name, s.format, s.compression, s.load) for s in seg], [(parent + '-elf', 'elf', 'gzip', at)])
            code = json.loads(build.build(data, 'image', None, [], None)[0]['image.code.json'])
            funcs = {int(f['address']['address'], 16) for f in code['functions'] if f['address']['segment'] == parent + '-elf'}
            self.assertGreater(len(funcs), floor)
            self.assertIn(seg[0].entry, funcs)
            self.assertFalse([f for f in funcs if not at <= f < at + len(seg[0].data)])


class RealBootHead(unittest.TestCase):
    def test_the_indy_prom_unpacks_to_the_load_address_and_regions_of_the_published_manifest(self):
        from prom import analyze
        from prom.model import document
        an = analyze(load(IP24_53))
        doc = document(an, 'ip24prom-5.3revb10.bin', {0: 'segments/image.bin'}, None, '')
        seg, = doc['segments']
        self.assertEqual(seg['load'], '0xbfc00000')
        self.assertEqual([(r['name'], r['kind'], r['address'], r['offset'], r['length']) for r in seg['regions']],
                         [('vectors', 'vectors', '0xbfc00000', '0x0', '0x3c0'), ('code', 'code', '0xbfc003c0', '0x3c0', '0x7fc40')])


class RealDerivedPublish(unittest.TestCase):
    def test_the_indy_prom_published_from_the_image_alone_has_data_apart_from_code_prototypes_and_read_only_rows(self):
        from prom import publish
        from prom.symbols import source
        row = {'name': 'prom/ip24prom-5.3revb10.bin', 'board': 'ip24', 'version': '5.3', 'rev': 'B10'}
        _, out = publish.process(row, load(IP24_53), source.Index().finish(), '', set(), set(), 'ip22', derived=True)
        code = json.loads(out['ip24prom-5.3revb10.bin.code.json'])
        regions = [(r['kind'], int(r['address'], 16), int(r['length'], 16))
                   for r in json.loads(out['ip24prom-5.3revb10.bin.prom.json'])['segments'][0]['regions']]
        table = 0xbfc4a8a0      # the head of a run of tables that a map with no data split took for one routine
        self.assertEqual([k for k, a, n in regions if a <= table < a + n], ['data'])
        funcs = code['functions']
        self.assertFalse([f for f in funcs if int(f['address']['address'], 16) <= table < int(f['address']['address'], 16) + int(f['size'], 16)])
        self.assertGreater(sum('prototype' in f for f in funcs), len(funcs) * 9 // 10)
        self.assertFalse([f['prototype'] for f in funcs if 'undefined8' in f.get('prototype', '')])       # a 32-bit PROM
        self.assertGreater(len(code['data']), 2000)


class RealLinkedPointers(unittest.TestCase):
    def test_the_o2_table_a_loop_in_the_copied_block_calls_through_is_two_sure_routine_pointers(self):
        from prom import build
        out, _ = build.build(load(O2_418), 'image', None, [], None)
        rows = {r['address']: r for r in json.loads(out['image.pointers.json'])}
        got = [(rows[a]['sure'], rows[a]['target'], rows[a]['target_row']) for a in ('0xbfc08b30', '0xbfc08b34')]
        self.assertEqual(got, [(True, '0xa00042c0', '0xbfc07290'), (True, '0xa0005404', '0xbfc083d4')])
        self.assertIn('calls through it', rows['0xbfc08b30']['why'])


class RealLinkedManifest(unittest.TestCase):
    def regions(self, sha, segment):
        from prom import build
        out, _ = build.build(load(sha), 'image', None, [], None)
        return next(s for s in json.loads(out['image.prom.json'])['segments'] if s['name'] == segment)['regions']

    def test_the_o2_manifest_lists_the_second_stage_copy_as_a_region_at_its_link_address(self):
        regions = self.regions(O2_418, 'post1')
        *own, block = regions
        self.assertEqual((block['name'], block['address'], block['offset'], block['length']), ('linked', '0xa0004000', '0x2bd0', '0x2150'))
        self.assertEqual((block['link_exact'], block['grade']), (True, 'established'))
        spans = [(int(r['offset'], 16), int(r['offset'], 16) + int(r['length'], 16)) for r in own]
        self.assertEqual((spans[0][0], spans[-1][1], [a for (_, a), (b, _) in zip(spans, spans[1:]) if a != b]), (0, 0x4d44, []))
        self.assertEqual({r['kind'] for r in own}, {'code', 'data'})

    def test_an_image_with_no_block_lists_no_linked_region(self):
        self.assertFalse([r for r in self.regions(IO6_6156, 'io6prom') if 'link_exact' in r])


class RealFacts(unittest.TestCase):
    def tables(self, sha):
        return {t['name']: t for t in facts_of(load(sha))['tables']}

    def test_o2_418_tables_have_the_counts_the_chips_page_gives(self):
        t = self.tables('11230c353cb14fcc50ede286df228e169e32fc9e5a2206276ae29c259fafb23c')
        self.assertEqual([t[n]['count'] for n in ('monitor.commands', 'arcs.firmware_vector', 'arcs.private_vector')], [28, 35, 13])
        self.assertEqual((t['arcs.device_names']['count'], t['environment.defaults']['count']), (30, 26))
        self.assertEqual(t['arcs.firmware_vector']['address']['address'], '0x81058840')

    def test_o2_48_has_one_fewer_environment_default(self):
        t = self.tables('820585bed598df75dc2a1dda887b5cd336c560f0575aa065a7cdbc2edbccfab8')
        self.assertEqual(t['environment.defaults']['count'], 25)

    def test_ip22_53e_places_match_the_chips_page(self):
        t = self.tables('7b3eb33889bcc40c3dadc7093c06d3e221b6e2a5073acc556f62932b08b6cd8a')
        self.assertEqual([(n, t[n]['address']['address']) for n in ('arcs.firmware_vector', 'arcs.private_vector', 'environment.nvram')],
                         [('arcs.firmware_vector', '0xbfc77770'), ('arcs.private_vector', '0xbfc777fc'),
                          ('environment.nvram', '0xbfc69f60')])
        self.assertEqual(t['environment.nvram']['count'], 28)

    def test_ip30_417_variables_are_27_rows_at_the_chips_address(self):
        t = self.tables('ee4722ca6f9b821ffadf156346c4d69bf5be71fc4b911cee75e36a1f51a49972')
        self.assertEqual((t['environment.nvram']['address']['address'], t['environment.nvram']['count'], t['environment.nvram']['stride']),
                         ('0xbfcd4de8', 27, 48))


def facts_golden_test(name):
    def test(self):
        path = os.path.join(GOLDEN_FACTS, name)
        with open(path) as f:
            want = json.load(f)
        got = dict(image=want['image'], **facts_of(load(want['image'])))
        if os.environ.get('PROM_WRITE_GOLDEN'):
            with open(path, 'w') as f:
                json.dump(got, f, indent=1)
                f.write('\n')
        self.assertEqual(got, want)
    return test


if os.path.isdir(GOLDEN_FACTS):
    for _name in sorted(os.listdir(GOLDEN_FACTS)):
        setattr(RealFacts, 'test_golden_' + _name[:16], facts_golden_test(_name))


class RealControllers(unittest.TestCase):
    """The IRIX 6.5.12 L1 (release 1.4.1) and L2 (1.4.2) images."""
    L1 = '8a6b608cdd4b28ab4758020afbcda5eea94429ffcc92d12fa401a6db41254add'
    L2 = '19470c6256eb3563c96a48c335701bbe90dc419c1a29cce0091bc5e0e4c5abdb'

    def test_l1_has_its_release_stamp_and_version_command_where_the_bytes_put_them(self):
        tables, strs = facts.find(analyze(load(self.L1)).segments)
        self.assertIn(('0xffe715bc', '20010322143728 1.4.1'), [(s['address']['address'], s['text']) for s in strs])
        version = [e for e in tables[0]['entries'] if e['name'] == 'version|ver'][0]
        self.assertEqual((tables[0]['count'], version['handler'], version['help']),
                         (326, '0xffe3bb94', 'return the current firmware image version'))

    def test_l2_has_its_release_and_a_kernel_that_inflates_to_the_length_the_stream_gives(self):
        an = analyze(load(self.L2))
        flash, kernel = an.segments
        self.assertTrue(an.ok)
        self.assertEqual((flash.extra['version'], flash.extra['build'], len(kernel.data), kernel.stored_length),
                         ('1.4.2', 20010322111315, 1017936, 0x6a09c))


IP27_6156 = '0dbd5d5f7027e380383ce81523e1f614d58343ca82e07ec48bb4740b287eba0e'


class RealLayout(unittest.TestCase):
    @classmethod
    def made(cls, sha):
        from prom import build
        out, _ = build.build(load(sha), 'image', None, [], None)
        return json.loads(out['image.code.json']), json.loads(out['image.prom.json'])

    def test_the_ip27_vector_table_is_vector_slots_and_regions_and_no_routine_holds_it(self):
        code, prom = self.made(IP27_6156)
        self.assertEqual(len(code['vectors']), 108)
        self.assertEqual([hex(int(v['address']['address'], 16) & 0xffff) for v in code['vectors'][:2]], ['0x0', '0x8'])
        self.assertEqual(code['functions'][0]['address']['address'][-6:], 'c00800')
        kinds = [(r['kind'], r['offset'], r['length']) for r in prom['segments'][0]['regions']]
        self.assertEqual(kinds[:5], [('vectors', '0x0', '0x60'), ('data', '0x60', '0xa0'), ('vectors', '0x100', '0x300'), ('data', '0x400', '0x400'), ('code', '0x800', '0x492c')])

    def test_the_io6_entry_is_a_routine_and_its_elf_headers_are_data(self):
        code, prom = self.made(IO6_6156)
        self.assertEqual(code['functions'][0]['address']['address'], '0xc000000011c00140')
        self.assertEqual([(r['kind'], r['offset'], r['length']) for r in prom['segments'][0]['regions']][:2], [('data', '0x0', '0x140'), ('code', '0x140', '0x49c')])

    def test_the_memory_an_image_uses_names_its_stacks_and_the_instructions_that_set_them(self):
        code, _ = self.made(O2_418)
        stacks = [m for m in code['memory'] if m['kind'] == 'stack']
        self.assertTrue(stacks)
        self.assertTrue(all(m['evidence'] and int(m['low'], 16) < int(m['high'], 16) for m in stacks))
        self.assertEqual([(m['low'], m['high'], m['sure']) for m in code['memory'] if m['kind'] == 'copy-target'], [('0xa0004000', '0xa0006150', True)])


class RealWordTables(unittest.TestCase):
    WORDS = ('unsigned int', 'unsigned long long', 'void *')

    def test_the_ip27_cache_self_test_tables_are_word_arrays_from_end_to_end(self):
        from prom import build
        code = json.loads(build.build(load(IP27_6156), 'image', None, [], None)[0]['image.code.json'])
        rows = [(int(r['address']['address'], 16), int(r['size'], 16), r['type']) for r in code['data']]
        base = 0xc00000001fc00000
        covered = {a + i: t for a, n, t in rows for i in range(n)}
        for off in range(0x74b00, 0x74c28):
            self.assertTrue(covered.get(base + off, '').startswith(self.WORDS), hex(off))

    def test_every_word_the_code_loads_in_the_image_of_a_64_bit_prom_is_in_a_word_row(self):
        from prom import build
        find('')
        for sha in (IP27_6156, next((x for x in _found if x.startswith('d74b4b7ef9c11c66')), None)):
            if sha is None:
                raise unittest.SkipTest('IP35 6.210 not found under RETOOLS_PROM_IMAGES')
            out, rep = build.build(load(sha), 'image', None, [], None)
            rows = sorted((int(r['address']['address'], 16), int(r['address']['address'], 16) + int(r['size'], 16), r['type'])
                          for r in json.loads(out['image.code.json'])['data'])
            end = max(int(f['address']['address'], 16) + int(f['size'], 16) for f in json.loads(out['image.code.json'])['functions'])
            access = {}
            for st in rep['stats']:
                for a, w in st['refs'].access.items():
                    access.setdefault(a, set()).update(w)
            bad = [hex(a) for a, w in access.items() if a >= end and w <= {4, 8} and not any(x <= a < y and t.startswith(self.WORDS) for x, y, t in rows)
                   and any(x <= a < y for x, y, _ in rows)]
            self.assertEqual(bad, [], sha)


class RealPointerRows(unittest.TestCase):
    NARROW = ('unsigned int', 'unsigned short', 'unsigned char')

    def test_no_sure_8_byte_pointer_sits_in_a_row_of_narrow_elements_in_a_64_bit_prom(self):
        from prom import build
        find('')
        for sha in (IP27_6156, IO6_6156, next((x for x in _found if x.startswith('d74b4b7ef9c11c66')), None)):
            if sha is None:
                raise unittest.SkipTest('IP35 6.210 not found under RETOOLS_PROM_IMAGES')
            out, _ = build.build(load(sha), 'image', None, [], None)
            rows = sorted((int(r['address']['address'], 16), int(r['address']['address'], 16) + int(r['size'], 16), r['type'])
                          for r in json.loads(out['image.code.json'])['data'])
            sure = [int(r['address'], 16) for r in json.loads(out['image.pointers.json']) if r['sure'] and r['width'] == 8]
            self.assertGreater(len(sure), 1000, sha)
            bad = [hex(a) for a in sure for x, y, t in rows if x <= a < y and t.partition('[')[0] in self.NARROW]
            self.assertEqual(bad, [], sha)


class RealWidths(unittest.TestCase):
    def counts(self, sha):
        from prom import build
        out, _ = build.build(load(sha), 'image', None, [], None)
        got = {}
        for f in json.loads(out['image.code.json'])['functions']:
            if 'prototype' in f:
                head, params = f['prototype'].split('(', 1)
                for t in [head.split()[0]] + [p.split()[0] for p in params.rstrip(')').split(',') if p.strip() not in ('void', '...')]:
                    got[t] = got.get(t, 0) + 1
        return got

    def test_a_64_bit_prom_has_long_arguments_and_results_unless_a_32_bit_value_is_shown_and_a_32_bit_one_has_none(self):
        got = self.counts(IO6_6156)
        self.assertEqual((got['undefined4'], got['undefined8']), (309, 3042))       # pointers are void *
        self.assertNotIn('undefined8', self.counts(O2_418))


def _simm(w):
    return (w & 0xffff) - 0x10000 if w & 0x8000 else w & 0xffff


def wide_uses(img, lo, hi, start, taint):
    """[address] of the instructions in words [lo, hi) of img that use a tainted register as a doubleword, on any path from
    word start with the registers of taint holding the value; or, and, xor, nor, ori, xori and conditional moves copy it,
    a call keeps the saved registers only. Written apart from abi.py: a path walk over words with the delay slot after
    its branch."""
    from prom.symbols.abi import CLOBBERED, effect, use_kind
    found, seen, todo = [], set(), [(start, frozenset(taint))]
    while todo:
        i, t = todo.pop()
        if (i, t) in seen or not lo <= i < hi or not t:
            continue
        seen.add((i, t))
        w = img.words[i]
        op, rs, rt, rd, f = w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31, w & 63
        branch = op in (4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17, 1) or op == 0x11 and rs == 8
        jump, call = op in (2, 3), op == 3 or op == 0 and f == 9
        reg_jump = op == 0 and f in (8, 9)
        delay = branch or jump or reg_jump
        for j in (i, i + 1) if delay else (i,):
            wj = img.words[j]
            u, d = effect(wj)
            if any(u >> r & 1 and use_kind(wj, r) == 'wide' for r in t):
                found.append(img.base + 4 * j)
            if j == i and delay:
                continue
            o, a, b, c, g = wj >> 26, (wj >> 21) & 31, (wj >> 16) & 31, (wj >> 11) & 31, wj & 63
            new = {a, b} if o == 0 and g in (0x24, 0x25, 0x26, 0x27) else {a, c} if o == 0 and g in (0xa, 0xb) else {a} if o in (0xd, 0xe) else set()
            hold = bool(new & t)
            t = frozenset(r for r in t if not d >> r & 1) | (frozenset(x for x in range(32) if d >> x & 1 and x) if hold else frozenset())
        nxt = []
        if branch:
            nxt = [i + 1 + _simm(w)] if op == 4 and rs == rt else [i + 2, i + 1 + _simm(w)]      # beq r, r always branches
        elif jump:
            nxt = [(((img.base + 4 * i) & 0xf0000000 | (w & 0x3ffffff) << 2) - img.base) // 4] if op == 2 else [i + 2]
        elif reg_jump:
            nxt = [i + 2] if f == 9 else []
        else:
            nxt = [i + 1]
        if call:
            t = frozenset(r for r in t if r not in CLOBBERED)
        todo += [(n, t) for n in nxt]
    return found


def result_reads(img, lo, hi, start, returns):
    """[address] of the instructions in words [lo, hi) of img that read v0 or v1 on a path from word start before either is
    written, where a return reads v0 when returns is true. A call writes them. Written apart
    from abi.py: a path walk over words with the delay slot after its branch."""
    from prom.symbols.abi import effect, likely
    found, seen, todo = [], set(), [(start, 3)]
    while todo:
        i, live = todo.pop()
        if (i, live) in seen or not live:
            continue
        seen.add((i, live))
        if not lo <= i < hi:
            continue
        w = img.words[i]
        op, rs, rt, f = w >> 26, (w >> 21) & 31, (w >> 16) & 31, w & 63
        branch = op in (4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17, 1) or op == 0x11 and rs == 8
        call, jump = op == 3 or op == 0 and f == 9, op == 2
        delay = branch or jump or call or op == 0 and f == 8
        skip = live        # a likely branch runs its delay slot only when it is taken
        for j in (i, i + 1) if delay else (i,):
            u, d = effect(img.words[j])
            if u >> 2 & live & 1 or u >> 3 & live >> 1 & 1:
                found.append(img.base + 4 * j)
            if j == i and delay and not (op == 0 and f == 8 and rs == 31):
                continue
            live &= ~((d >> 2 & 1) | (d >> 3 & 1) << 1)
        if op == 0 and f == 8 and rs == 31 and returns and live & 1:      # only v0 is the result of a routine typed with a value
            found.append(img.base + 4 * i)
        if call:
            live = 0
        if branch:
            taken = i + 1 + _simm(w)
            nxt = [(taken, live)] if op == 4 and rs == rt else [(i + 2, skip if likely(w) else live), (taken, live)]
        elif jump:
            nxt = [(((((img.base + 4 * i) & 0xf0000000 | (w & 0x3ffffff) << 2) - img.base) // 4), live)]
        elif op == 0 and f == 8 or call:
            nxt = []
        else:
            nxt = [(i + 1, live)]
        todo += nxt
    return found


class RealReturns(unittest.TestCase):
    def test_the_three_o2_routines_that_return_a_value_through_wrappers_are_not_void(self):
        from prom import build
        out, _ = build.build(load(O2_418), 'image', None, [], None)
        shown = {f['address']['address']: f.get('prototype', '') for f in json.loads(out['image.code.json'])['functions']}
        for at in ('0x8102c228', '0x8102c714', '0x8103b63c'):
            self.assertTrue(shown[at].startswith('undefined4 '), (at, shown[at]))

    def test_no_routine_typed_void_has_a_caller_that_reads_v0_or_v1_after_the_call(self):
        from prom import build
        from prom.symbols import prepare, settle, units
        find('')
        for sha in (O2_418, IP27_6156, IO6_6156, next((x for x in _found if x.startswith('d74b4b7ef9c11c66')), None)):
            if sha is None:
                raise unittest.SkipTest('IP35 6.210 not found under RETOOLS_PROM_IMAGES')
            data = load(sha)
            out, _ = build.build(data, 'image', None, [], None)
            ready = [(u, prepare(u, None, True)) for u, _ in units(analyze(data), True)]
            settle([i for _, i in ready if i])
            img = {u.segment: i for u, i in ready if i}
            funcs = [f for f in json.loads(out['image.code.json'])['functions'] if f['address']['segment'] in img and f.get('size')]
            typed = {(f['address']['segment'], int(f['address']['address'], 16)): f.get('prototype', '') for f in funcs}
            bad, voids, valued = [], 0, 0
            called = set()      # a routine nothing calls has no caller to hand a result to, whatever type a guess gave it
            for f in funcs:
                m = img[f['address']['segment']]
                for w in m.words[(int(f['address']['address'], 16) - m.base) // 4:(int(f['address']['address'], 16) + int(f['size'], 16) - m.base) // 4]:
                    if w >> 26 in (2, 3):
                        t = m.offset28((w & 0x3ffffff) << 2, int(f['address']['address'], 16) - m.base)
                        called.add((f['address']['segment'], m.base + t) if t is not None else None)
            for f in funcs:
                seg, m = f['address']['segment'], img[f['address']['segment']]
                lo = (int(f['address']['address'], 16) - m.base) // 4
                hi = lo + int(f['size'], 16) // 4
                here = typed[seg, int(f['address']['address'], 16)]
                returns = here != '' and not here.startswith('void ') and (seg, int(f['address']['address'], 16)) in called
                for i in range(lo, hi - 1):
                    w = m.words[i]
                    if w >> 26 != 3:
                        continue
                    t = m.offset28((w & 0x3ffffff) << 2, 4 * i)
                    callee = typed.get((seg, m.base + t)) if t is not None else None
                    if callee is None:
                        continue
                    reads = result_reads(m, lo, hi, i + 2, returns)
                    if callee.startswith('void '):
                        voids += 1
                        bad += ['%s calls %s at %x and %x reads the result' % (f['name'], callee, m.base + 4 * i, reads[0])] if reads else []
                    elif reads:
                        valued += 1
            self.assertGreater(voids, 100, sha)
            self.assertGreater(valued, 100, sha)
            self.assertEqual(bad[:10], [], sha)


class RealWalkedTable(unittest.TestCase):
    def test_the_o2_table_a_loop_walks_in_12_byte_steps_has_its_first_two_pointers_sure(self):
        from prom import build
        out, _ = build.build(load(O2_418), 'image', None, [], None)
        rows = {r['address']: r for r in json.loads(out['image.pointers.json'])}
        for address, target in (('0x81054280', '0x81003a54'), ('0x8105428c', '0x8102f8d0')):
            self.assertEqual((rows[address]['sure'], rows[address]['target']), (True, target))
            self.assertIn('code at 0x8100c410 loads it through a pointer that starts at 0x81054280 and steps 12 bytes', rows[address]['why'])


class RealEnteredTail(unittest.TestCase):
    def test_the_ip27_routine_five_calls_enter_after_a_fall_through_is_a_routine_not_a_tail(self):
        from prom import build
        out, rep = build.build(load(IP27_6156), 'image', None, [], None)
        kinds = {f['address']['address']: f['kind'] for f in json.loads(out['image.code.json'])['functions']}
        self.assertEqual(kinds['0xc00000001fc55918'], 'function')
        self.assertGreater(rep['promoted_tails'], 0)


class RealWidthUses(unittest.TestCase):
    def test_no_int_argument_or_result_of_a_64_bit_prom_is_used_as_a_doubleword_on_any_path(self):
        import re
        from prom import build
        from prom.symbols import prepare, settle, units
        from prom.symbols.abi import ABIS
        find('')
        regs = ABIS['n32']['regs']
        for sha in (IP27_6156, IO6_6156, next((x for x in _found if x.startswith('d74b4b7ef9c11c66')), None)):
            if sha is None:
                raise unittest.SkipTest('IP35 6.210 not found under RETOOLS_PROM_IMAGES')
            data = load(sha)
            out, _ = build.build(data, 'image', None, [], None)
            ready = [(u, prepare(u, None, True)) for u, _ in units(analyze(data), True)]
            settle([i for _, i in ready if i])
            img = {u.segment: i for u, i in ready if i}
            funcs = [f for f in json.loads(out['image.code.json'])['functions'] if f.get('prototype') and f['address']['segment'] in img]
            bounds = {}
            for f in funcs:
                m = img[f['address']['segment']]
                s = (int(f['address']['address'], 16) - m.base) // 4
                bounds[f['address']['segment'], s] = (s, s + int(f['size'], 16) // 4)
            bad, ints, results = [], 0, 0
            for f in funcs:
                m = img[f['address']['segment']]
                lo, hi = bounds[f['address']['segment'], (int(f['address']['address'], 16) - m.base) // 4]
                head, params = f['prototype'].split('(', 1)
                for k, p in enumerate(x.strip() for x in params.rstrip(')').split(',')):
                    if p.startswith('undefined4 a') and k < len(regs):
                        ints += 1
                        bad += ['%s a%d at %x' % (f['name'], k, a) for a in wide_uses(m, lo, hi, lo, {regs[k]})]
                if head.startswith('undefined4 '):
                    results += 1
                    target = (int(f['address']['address'], 16) - m.base) // 4
                    for (seg, s), (clo, chi) in bounds.items():
                        if seg == f['address']['segment']:
                            for i in range(clo, chi - 1):
                                w = m.words[i]
                                if w >> 26 == 3 and ((m.base + 4 * i) & 0xf0000000 | (w & 0x3ffffff) << 2) == m.base + 4 * target:
                                    bad += ['result of %s used at %x' % (f['name'], a) for a in wide_uses(m, clo, chi, i + 2, {2})]
            self.assertGreater(ints, 40, sha)
            self.assertGreater(results, 40, sha)
            self.assertEqual(bad[:10], [], sha)


class RealDataRows(unittest.TestCase):
    def rows(self):
        from prom import build
        out, _ = build.build(load(O2_418), 'image', None, [], None)
        return {int(r['address']['address'], 16): r for r in json.loads(out['image.code.json'])['data'] if r['address']['segment'] == 'firmware'}

    def test_the_o2_tables_facts_decodes_are_typed_rows_of_their_records(self):
        rows = self.rows()
        for addr, typ, size in ((0x81054100, 'void *[84]', 336), (0x810552f4, 'unsigned int[78]', 312), (0x8105fb00, 'unsigned int[90]', 360)):
            self.assertEqual((rows[addr]['type'], int(rows[addr]['size'], 16)), (typ, size), hex(addr))

    def test_the_o2_data_after_the_code_has_a_row_for_most_of_its_bytes_and_none_overlap(self):
        rows = sorted((a, int(r['size'], 16)) for a, r in self.rows().items())
        self.assertFalse([1 for (a, n), (b, _) in zip(rows, rows[1:]) if a + n > b])
        self.assertGreater(sum(n for a, n in rows if 0x81048e70 <= a < 0x8105ffe0), 56000)       # of 94576 bytes, 27150 before


if __name__ == '__main__':
    unittest.main()

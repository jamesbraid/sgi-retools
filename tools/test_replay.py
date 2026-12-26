#!/usr/bin/env python3
"""Tests of the objdump dataflow (_replay.py) and of the token and packet rules (_rules.py) through it.

Run from the repository root: python3 tools/test_replay.py
"""
import io
import os
import sys
import unittest

try:
    from elftools.elf.elffile import ELFFile
except ImportError:      # the toolchain image has pyelftools; a bare host may not
    ELFFile = None

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import inventory as inv  # noqa: E402
import _replay as replay  # noqa: E402


@unittest.skipIf(ELFFile is None, 'pyelftools is not installed')
class GpLiterals(unittest.TestCase):
    """A linked kernel without a GOT keeps its address constants in small-data sections and loads them through
    gp; the scan reads them only for the images a gp_literals rule names."""
    POOL = 0xc000000001000000       # .sdata address
    GP = POOL + 0x10
    LIT = 0x9200000001000000        # the literal at POOL + 8

    @classmethod
    def kernel(cls):
        """A big-endian 64-bit MIPS ET_EXEC image: .MIPS.options (gp), .sdata (the literal), .shstrtab."""
        import struct
        opts = struct.pack('>BBHI', 1, 40, 0, 0) + struct.pack('>II4IQ', 0, 0, 0, 0, 0, 0, cls.GP)
        sdata = struct.pack('>QQQQ', 0, cls.LIT, 0, 0)
        shstr = b'\0.MIPS.options\0.sdata\0.shstrtab\0'
        parts = [(opts, 1, 0x7000000d, 2, cls.POOL - 0x1000), (sdata, 15, 1, 3, cls.POOL), (shstr, 22, 3, 0, 0)]
        shdrs, off = struct.pack('>2I4Q2I2Q', *([0] * 10)), 64
        for data, nm, ty, fl, addr in parts:
            shdrs += struct.pack('>2I4Q2I2Q', nm, ty, fl, addr, off, len(data), 0, 0, 8, 0)
            off += len(data)
        body = b''.join(d for d, *_ in parts)
        ehdr = b'\x7fELF\x02\x02\x01' + b'\0' * 9 + struct.pack('>HHIQQQIHHHHHH', 2, 8, 1, 0, 0, 64 + len(body),
                                                                  0x30000000, 64, 0, 0, 64, 4, 3)
        return ehdr + body + shdrs

    def info(self, sections):
        return inv.ImageInfo(ELFFile(io.BytesIO(self.kernel())), sections)

    def test_reads_the_literal_at_gp_plus_displacement(self):
        info = self.info(['.sdata'])
        self.assertEqual(info.gp0 & (1 << 64) - 1, self.GP)
        self.assertEqual(info.read_gp(-8, 8) & (1 << 64) - 1, self.LIT)
        self.assertEqual(info.read_gp(-16, 8), 0)
        self.assertIsNone(info.read_gp(0x100, 8))         # past the section
        self.assertIsNone(info.read_gp(-0x1000, 8))       # before it

    def test_an_image_the_config_does_not_name_reads_nothing(self):
        info = self.info([])
        self.assertEqual(info.gp_lit, [])
        self.assertIsNone(info.read_gp(-8, 8))

    def replayed(self, rules):
        """Offsets the Hub window reaches in `ld t0,-8(gp); ld t1,0x90(t0); jr ra`, under the given gp_literals."""
        cfg = {'windows': [{'name': 'HUB', 'size': '0x800000'}],
               'bases': [{'type': 'constant', 'lo': '0x9200000001000000', 'hi': '0x9200000001800000',
                          'window': 'HUB', 'translate': False}],
               'gp_literals': rules}
        insns = [[0x1000, 'ld', ['$8', '-8($28)'], None, None], [0x1004, 'ld', ['$9', '144($8)'], None, None],
                 [0x1008, 'jr', ['$31'], None, None], [0x100c, 'nop', [], None, None]]
        img = {'elf': ELFFile(io.BytesIO(self.kernel())), 'tmp': 'unused', 'label': '6.5.30/unix.IP99',
               'path': '6.5.30/unix.IP99', 'group': {}, 'functab': {}}
        saved = replay.run_objdump, replay.split_runs
        replay.run_objdump, replay.split_runs = (lambda path: [('f', insns)]), (lambda funcs, tab: funcs)
        try:
            u = replay.Replay(inv.Model(cfg), cfg, [img]).run()
        finally:
            replay.run_objdump, replay.split_runs = saved
        return sorted(k for k in u.out_mmio), u.touch

    def test_a_gp_load_of_a_window_literal_reaches_the_window(self):
        keys, touch = self.replayed([{'binaries': ['*unix.IP99'], 'sections': ['.sdata']}])
        self.assertEqual(keys, [('HUB', 0x90)])
        self.assertEqual(touch, {('6.5.30/unix.IP99', 'f')})

    def test_without_a_rule_the_same_load_reaches_nothing(self):
        for rules in ([], [{'binaries': ['*unix.IP27'], 'sections': ['.sdata']}]):
            keys, touch = self.replayed(rules)
            self.assertEqual((keys, touch), ([], set()))

    def test_a_returned_window_pointer_without_an_offset_counts_as_unresolved(self):
        """`return` bases with a null offset: the routine maps a window at a caller-chosen offset."""
        cfg = {'windows': [{'name': 'XTALK', 'size': '0x1000000'}],
               'bases': [{'type': 'return', 'function': 'map_window', 'window': 'XTALK', 'offset': None}]}
        insns = [[0x1000, 'jal', ['4000'], None, 'map_window'], [0x1004, 'nop', [], None, None],
                 [0x1008, 'ld', ['$9', '16($2)'], None, None], [0x100c, 'jr', ['$31'], None, None],
                 [0x1010, 'nop', [], None, None]]
        img = {'elf': ELFFile(io.BytesIO(self.kernel())), 'tmp': 'unused', 'label': '6.5.30/unix.IP99',
               'path': '6.5.30/unix.IP99', 'group': {}, 'functab': {}}
        saved = replay.run_objdump, replay.split_runs
        replay.run_objdump, replay.split_runs = (lambda path: [('f', insns)]), (lambda funcs, tab: funcs)
        try:
            u = replay.Replay(inv.Model(cfg), cfg, [img]).run()
        finally:
            replay.run_objdump, replay.split_runs = saved
        self.assertEqual(u.out_mmio, {})
        self.assertEqual(dict(u.unresolved), {('6.5.30/unix.IP99', 'XTALK'): 1})
        self.assertEqual(u.touch, {('6.5.30/unix.IP99', 'f')})


@unittest.skipIf(ELFFile is None, 'pyelftools is not installed')
class FirstStoreTokens(unittest.TestCase):
    """A `first_store_only` token source counts the first constant a function stores to its window on each
    path, not only the first in address order."""
    CFG = {'windows': [{'name': 'pipe', 'size': '0x10000'}],
           'bases': [{'type': 'constant', 'lo': '0x4000', 'hi': '0x8000', 'window': 'pipe', 'label': 'fifo'}],
           'tokens': {'sources': [{'type': 'stores', 'label': 'fifo', 'window': 'pipe', 'lo': '0x0', 'hi': '0x4000',
                                   'first_store_only': True}]}}

    def tokens(self, body, **source):
        """The constants counted for `body`, one function, each with its site count."""
        cfg = dict(self.CFG, tokens={'sources': [dict(self.CFG['tokens']['sources'][0], **source)]})
        insns = [[0x1000 + 4 * i] + list(x) + [None, None] for i, x in enumerate(body)]
        img = {'elf': ELFFile(io.BytesIO(GpLiterals.kernel())), 'tmp': 'unused', 'label': 'x/gl.so',
               'path': 'x/gl.so', 'group': {}, 'functab': {}}
        saved = replay.run_objdump, replay.split_runs
        replay.run_objdump, replay.split_runs = (lambda path: [('f', insns)]), (lambda funcs, tab: funcs)
        try:
            u = replay.Replay(inv.Model(cfg), cfg, [img]).run()
        finally:
            replay.run_objdump, replay.split_runs = saved
        return {k[2]: e['sites'] for k, e in u.tokens.items()}

    def test_each_branch_counts_its_own_first_store(self):
        got = self.tokens([('li', ['$3', '228']), ('li', ['$2', '17']), ('beq', ['$4', '$0', '101c']), ('nop', []),
                           ('sw', ['$3', '16384($0)']), ('jr', ['$31']), ('nop', []),
                           ('sw', ['$2', '16384($0)']), ('sw', ['$0', '16384($0)']), ('jr', ['$31']), ('nop', [])])
        self.assertEqual(got, {228: 1, 17: 1})

    def test_a_store_after_the_paths_rejoin_is_payload(self):
        got = self.tokens([('li', ['$3', '228']), ('li', ['$2', '17']), ('beq', ['$4', '$0', '101c']), ('nop', []),
                           ('sw', ['$3', '16384($0)']), ('j', ['1020']), ('nop', []),
                           ('sw', ['$2', '16384($0)']), ('li', ['$5', '9']), ('sw', ['$5', '16384($0)']),
                           ('jr', ['$31']), ('nop', [])])
        self.assertEqual(got, {228: 1, 17: 1})

    PAYLOAD_WORD = [('sll', ['$2', '$4', '16']), ('sll', ['$3', '$5', '16']), ('ori', ['$2', '$2', '0x8e']),
                    ('sw', ['$2', '16384($0)']), ('jr', ['$31']), ('sw', ['$3', '16384($0)'])]

    def test_a_word_with_payload_above_the_token_counts_when_the_source_asks(self):
        """`(x << 16) | token`: the low 16 bits are known although the word is not a constant."""
        self.assertEqual(self.tokens(self.PAYLOAD_WORD, value_mask='0xffff', partial_words=True), {0x8e: 1})
        self.assertEqual(self.tokens(self.PAYLOAD_WORD, value_mask='0xffff'), {})

    def test_a_word_with_unknown_bits_under_the_mask_does_not_count(self):
        body = [('sll', ['$2', '$4', '8']), ('ori', ['$2', '$2', '0x8e']), ('sw', ['$2', '16384($0)']),
                ('jr', ['$31']), ('nop', [])]
        self.assertEqual(self.tokens(body, value_mask='0xffff', partial_words=True), {})
        self.assertEqual(self.tokens(body, value_mask='0xff', partial_words=True), {0x8e: 1})

    def test_only_a_32_bit_shift_gives_an_exact_constant(self):
        """`andi x,y,0` zeroes the low word but not bits 63:32, so an `sd` of it is not the constant 0."""
        val = {'$4': ('k', 0xff, 0), '$5': None}.get
        for mn, ops, kind in (('andi', ['$2', '$5', '0'], 'k'), ('ori', ['$2', '$4', '0xff00'], 'k'),
                              ('sll', ['$2', '$4', '8'], 'k'), ('srl', ['$2', '$4', '0'], 'k')):
            got = replay.partial_word(mn, ops, val)
            self.assertEqual(got and got[0], kind, (mn, got))
        got = replay.partial_word('sll', ['$2', '$4', '24'], {'$4': ('k', 0xff, 0xffffff00)}.get)
        self.assertEqual(got, ('c', replay.s32(0xff000000)))

    def test_a_byte_masked_into_the_word_leaves_the_bits_above_it_known(self):
        body = [('sll', ['$2', '$4', '24']), ('andi', ['$3', '$5', '0xff']), ('sll', ['$3', '$3', '16']),
                ('or', ['$2', '$2', '$3']), ('ori', ['$2', '$2', '0x61']), ('sw', ['$2', '16384($0)']),
                ('jr', ['$31']), ('nop', [])]
        self.assertEqual(self.tokens(body, value_mask='0xffff', partial_words=True), {0x61: 1})


@unittest.skipIf(ELFFile is None, 'pyelftools is not installed')
class PacketHeaders(unittest.TestCase):
    """A constant that fits a command-packet header form counts as a site of the register it names when it is
    stored through a buffer pointer, the data words follow it and the pointer is stepped past the packet."""
    RULE = {'label': 'type-0 header', 'window': 'mmio',
            'type': {'shift': 30, 'mask': '0x3', 'eq': 0},
            'count': {'shift': 16, 'mask': '0x3fff', 'bias': 1},
            'index': {'shift': 0, 'mask': '0x1fff', 'scale': 4},
            'same_register': {'mask': '0x8000'}, 'reserved': '0x6000', 'max_words': 8, 'registers': 'spec'}
    ROWS = [['T', '1', 'mmio', '0x2180', 'A', 1, 0, 32, 'RW'], ['T', '1', 'mmio', '0x2310', 'B', 4, 4, 32, 'RW'],
            ['T', '1', 'mmio', '0x221c', 'C', 1, 0, 32, 'RW']]

    def replayed(self, body, rule=None, rows=None):
        """(sites by offset, their access sets) of `body`, one function, under the packet rule."""
        cfg = {'windows': [{'name': 'mmio', 'size': '0x10000'}],
               'packets': [rule or self.RULE],
               'spec_registers': [{'type': 'rows', 'spec': 's', 'rows': self.ROWS if rows is None else rows}]}
        insns = [[0x1000 + 4 * i] + list(x) + [None, None] for i, x in enumerate(body + [('jr', ['$31']), ('nop', [])])]
        img = {'elf': ELFFile(io.BytesIO(GpLiterals.kernel())), 'tmp': 'unused', 'label': 'x/dri.so',
               'path': 'x/dri.so', 'group': {}, 'functab': {}}
        saved = replay.run_objdump, replay.split_runs
        replay.run_objdump, replay.split_runs = (lambda path: [('f', insns)]), (lambda funcs, tab: funcs)
        try:
            u = replay.Replay(inv.Model(cfg), cfg, [img]).run()
        finally:
            replay.run_objdump, replay.split_runs = saved
        return {k[1]: sorted(e['acc']) for k, e in sorted(u.out_mmio.items())}

    def test_a_header_and_its_data_through_a_stepped_pointer_is_a_site(self):
        got = self.replayed([('li', ['$9', '0x860']),          # count 0, index 0x860: the register at 0x2180
                             ('sw', ['$9', '16($11)']), ('sw', ['$5', '20($11)']),
                             ('addiu', ['$11', '$11', '24'])])
        self.assertEqual(got, {0x2180: ['packet']})

    def test_a_run_credits_every_register_it_covers(self):
        got = self.replayed([('lui', ['$9', '0x2']), ('ori', ['$9', '$9', '0x8c4']),    # 3 words from 0x2310
                             ('sw', ['$9', '0($4)']), ('sw', ['$5', '4($4)']), ('swc1', ['$f4', '8($4)']),
                             ('sd', ['$6', '12($4)']), ('addiu', ['$4', '$4', '16'])])
        self.assertEqual(got, {0x2310: ['packet'], 0x2314: ['packet'], 0x2318: ['packet']})

    def test_the_step_may_come_before_the_stores_and_data_may_precede_the_header(self):
        got = self.replayed([('addiu', ['$11', '$11', '8']), ('li', ['$9', '0x860']),
                             ('sw', ['$5', '-8($11)']), ('sw', ['$9', '-4($11)']), ('sw', ['$6', '0($11)']),
                             ('addiu', ['$11', '$11', '8'])])
        self.assertEqual(got, {0x2180: ['packet']})

    def test_a_same_register_header_credits_the_one_register(self):
        got = self.replayed([('lui', ['$9', '0x1']), ('ori', ['$9', '$9', '0x8887']),   # 2 words, all to 0x221c
                             ('sw', ['$9', '0($4)']), ('sw', ['$5', '4($4)']), ('sw', ['$6', '8($4)']),
                             ('addiu', ['$4', '$4', '12'])])
        self.assertEqual(got, {0x221c: ['packet']})

    def test_the_pointer_may_move_to_another_register_by_a_constant_register(self):
        """The 64-bit build steps the cursor with `daddu next,cursor,r` where r holds the byte count."""
        got = self.replayed([('li', ['$12', '8']), ('li', ['$9', '0x860']),
                             ('sw', ['$9', '0($11)']), ('sw', ['$5', '4($11)']),
                             ('daddu', ['$13', '$11', '$12']),
                             ('li', ['$9', '0x887']),
                             ('sw', ['$9', '0($13)']), ('sw', ['$5', '4($13)']),
                             ('daddu', ['$13', '$13', '$12'])])
        self.assertEqual(got, {0x2180: ['packet'], 0x221c: ['packet']})

    def test_a_step_by_an_unknown_amount_ends_the_stream(self):
        got = self.replayed([('li', ['$9', '0x860']), ('sw', ['$9', '0($11)']), ('sw', ['$5', '4($11)']),
                             ('daddu', ['$11', '$11', '$6'])])
        self.assertEqual(got, {})

    def test_a_data_word_that_reads_as_a_header_makes_the_pair_ambiguous(self):
        """A table fill stores one small constant after another; a packet's data is rarely a header too."""
        got = self.replayed([('li', ['$9', '0x860']), ('sw', ['$9', '0($11)']), ('sw', ['$9', '4($11)']),
                             ('sw', ['$9', '8($11)']), ('addiu', ['$11', '$11', '12'])])
        self.assertEqual(got, {})

    def test_min_chain_wants_packets_that_begin_where_the_last_ended(self):
        rule = dict(self.RULE, min_chain=2)
        one = [('li', ['$9', '0x860']), ('sw', ['$9', '0($11)']), ('sw', ['$5', '4($11)']),
               ('addiu', ['$11', '$11', '8'])]
        two = one[:3] + [('li', ['$10', '0x887']), ('sw', ['$10', '8($11)']), ('sw', ['$5', '12($11)']),
                         ('addiu', ['$11', '$11', '16'])]
        gap = one[:3] + [('li', ['$10', '0x887']), ('sw', ['$10', '16($11)']), ('sw', ['$5', '20($11)']),
                         ('addiu', ['$11', '$11', '24'])]
        self.assertEqual(self.replayed(one, rule), {})
        self.assertEqual(self.replayed(two, rule), {0x2180: ['packet'], 0x221c: ['packet']})
        self.assertEqual(self.replayed(gap, rule), {})

    def test_two_headers_written_at_one_position_are_both_sites(self):
        """The two arms of a branch each write their own header into the same word."""
        got = self.replayed([('li', ['$9', '0x860']), ('sw', ['$9', '0($11)']), ('sw', ['$5', '4($11)']),
                             ('li', ['$10', '0x887']), ('sw', ['$10', '0($11)']), ('sw', ['$6', '4($11)']),
                             ('addiu', ['$11', '$11', '8'])])
        self.assertEqual(got, {0x2180: ['packet'], 0x221c: ['packet']})

    def test_function_patterns_limit_the_routines_that_count(self):
        body = [('li', ['$9', '0x860']), ('sw', ['$9', '0($11)']), ('sw', ['$5', '4($11)']),
                ('addiu', ['$11', '$11', '8'])]
        self.assertEqual(self.replayed(body, dict(self.RULE, functions=['f'])), {0x2180: ['packet']})
        self.assertEqual(self.replayed(body, dict(self.RULE, functions=['g'])), {})
        self.assertEqual(self.replayed(body, dict(self.RULE, exclude_functions=['f.*'])), {})

    def test_max_displacement_rejects_a_field_far_into_a_record(self):
        body = [('li', ['$9', '0x860']), ('sw', ['$9', '2000($11)']), ('sw', ['$5', '2004($11)']),
                ('addiu', ['$11', '$11', '2008'])]
        self.assertEqual(self.replayed(body), {0x2180: ['packet']})
        self.assertEqual(self.replayed(body, dict(self.RULE, max_displacement=1024)), {})

    def test_a_header_without_its_data_words_is_not_a_site(self):
        got = self.replayed([('li', ['$9', '0x860']), ('sw', ['$9', '0($11)']), ('addiu', ['$11', '$11', '8'])])
        self.assertEqual(got, {})

    def test_a_pointer_that_is_never_stepped_is_not_a_stream(self):
        got = self.replayed([('li', ['$9', '0x860']), ('sw', ['$9', '0($11)']), ('sw', ['$5', '4($11)'])])
        self.assertEqual(got, {})

    def test_a_pointer_reloaded_between_header_and_data_is_not_a_stream(self):
        got = self.replayed([('li', ['$9', '0x860']), ('sw', ['$9', '0($11)']), ('lw', ['$11', '8($4)']),
                             ('sw', ['$5', '4($11)']), ('addiu', ['$11', '$11', '8'])])
        self.assertEqual(got, {})

    def test_a_pointer_stepped_short_of_the_packet_end_is_not_a_stream(self):
        got = self.replayed([('lui', ['$9', '0x2']), ('ori', ['$9', '$9', '0x8c4']),
                             ('sw', ['$9', '0($4)']), ('sw', ['$5', '4($4)']), ('sw', ['$5', '8($4)']),
                             ('sw', ['$5', '12($4)']), ('addiu', ['$4', '$4', '8'])])
        self.assertEqual(got, {})

    def test_frame_global_and_window_stores_are_not_streams(self):
        for base in ('$29', '$28', '$0'):
            got = self.replayed([('li', ['$9', '0x860']), ('sw', ['$9', '0(%s)' % base]),
                                 ('sw', ['$5', '4(%s)' % base]), ('addiu', [base, base, '8'])])
            self.assertEqual(got, {}, base)

    def test_a_constant_outside_the_header_form_is_not_a_header(self):
        for hdr in ('0xc0000860',      # type 3
                    '0x2860',          # a reserved bit set
                    '0x90860',         # more data words than the rule allows
                    '0x0'):            # no words
            body = [('lui', ['$9', hex(int(hdr, 16) >> 16)]), ('ori', ['$9', '$9', hex(int(hdr, 16) & 0xffff)]),
                    ('sw', ['$9', '0($11)'])] + [('sw', ['$5', '%d($11)' % (4 * i)]) for i in range(1, 12)] + \
                   [('addiu', ['$11', '$11', '48'])]
            self.assertEqual(self.replayed(body), {}, hdr)

    def test_a_register_the_spec_does_not_list_is_not_credited(self):
        got = self.replayed([('li', ['$9', '0x861']), ('sw', ['$9', '0($11)']), ('sw', ['$5', '4($11)']),
                             ('addiu', ['$11', '$11', '8'])])
        self.assertEqual(got, {})

    def test_without_a_packets_entry_nothing_is_credited(self):
        cfg_body = [('li', ['$9', '0x860']), ('sw', ['$9', '0($11)']), ('sw', ['$5', '4($11)']),
                    ('addiu', ['$11', '$11', '8'])]
        rule = dict(self.RULE, window='mmio', binaries=['*other.so'])
        self.assertEqual(self.replayed(cfg_body, rule), {})


if __name__ == '__main__':
    unittest.main()

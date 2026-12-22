#!/usr/bin/env python3
"""promkit bounds and the corrections it writes, against MIPS words assembled here (no SGI bytes).

Run: python3 tools/prom/tests/test_bounds.py
"""
import contextlib
import io
import json
import os
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom import analyze, cli  # noqa: E402
from prom.schema import validate  # noqa: E402
from prom.symbols import binary, bounds, corrections  # noqa: E402
from test_symbols import Tree  # noqa: E402

BASE = 0x80100000
A0, A1, T0, T1, S0, GP, SP, RA = 4, 5, 8, 9, 16, 28, 29, 31
NOP, JR_RA, BREAK = 0, 0x03e00008, 0x0d


def i_type(op, rs, rt, imm):
    return op << 26 | rs << 21 | rt << 16 | imm & 0xffff


def addiu(rt, rs, imm):
    return i_type(9, rs, rt, imm)


def sw(rt, off, base=SP):
    return i_type(0x2b, base, rt, off)


def lw(rt, off, base=SP):
    return i_type(0x23, base, rt, off)


def jr(rs):
    return rs << 21 | 8


def daddu(rd, rs, rt):
    return [rs << 21 | rt << 16 | rd << 11 | 0x2d]


def lui(rt, imm):
    return i_type(0xf, 0, rt, imm)


def sltiu(rt, rs, imm):
    return i_type(0xb, rs, rt, imm)


def push(n=24):
    return [addiu(SP, SP, -n), sw(RA, n - 4)]


def pop(n=24):
    return [lw(RA, n - 4), JR_RA, addiu(SP, SP, n)]


def assemble(items):
    """(bytes, {label: byte offset}). Items: a word, ('label', name), ('jal', name), ('b', name) for an
    unconditional branch, ('bal', name), ('bnez', reg, name), ('word', name) for the address of a label, ('dword', name) for it
    sign-extended to 64 bits or ('la', reg, name) for the lui and addiu pair that build it."""
    at, off = {}, 0
    for it in items:
        if isinstance(it, tuple) and it[0] == 'label':
            at[it[1]] = off
        else:
            off += 8 if isinstance(it, tuple) and it[0] in ('dword', 'la') else 4
    words = []
    for it in items:
        if isinstance(it, int):
            words.append(it)
        elif it[0] in ('jal', 'j'):
            words.append((3 if it[0] == 'jal' else 2) << 26 | ((BASE + at[it[1]]) >> 2) & 0x3ffffff)
        elif it[0] == 'b':
            words.append(i_type(4, 0, 0, (at[it[1]] - len(words) * 4 - 4) // 4))
        elif it[0] == 'bal':
            words.append(i_type(1, 0, 0x11, (at[it[1]] - len(words) * 4 - 4) // 4))
        elif it[0] in ('bnez', 'b0'):                    # b0: branch if the register is zero
            words.append(i_type(5 if it[0] == 'bnez' else 4, it[1], 0, (at[it[2]] - len(words) * 4 - 4) // 4))
        elif it[0] == 'word':
            words.append(BASE + at[it[1]])
        elif it[0] == 'dword':
            words += [0xffffffff, BASE + at[it[1]]]
        elif it[0] == 'la':
            where = BASE + at[it[2]]
            words += [lui(it[1], (where + 0x8000) >> 16), addiu(it[1], it[1], where)]
    return struct.pack('>%dI' % len(words), *words), at


def unit(items, entries):
    """(Image, [(offset, size)]) for the entries named, each ending where the next begins."""
    data, at = assemble(items)
    starts = sorted(at[e] for e in entries)
    ends = starts[1:] + [len(data)]
    return binary.Image(binary.Unit('seg', BASE, data, None)), list(zip(starts, (e - s for s, e in zip(starts, ends)))), at


def main_calling(*names):
    body = []
    for n in names:
        body += [('jal', n), NOP]
    return [('label', 'main'), *push(), *body, *pop()]


def kinds(findings):
    return sorted((f.kind, f.address, f.into) for f in findings)


class Calls(unittest.TestCase):
    pad = [NOP] * 10

    def starts(self, items):
        data, at = assemble(items)
        img = binary.Image(binary.Unit('seg', BASE, data, None))
        return binary.find_functions(img, [0]), at, img

    def test_a_bal_target_is_a_routine_and_a_bal_does_not_extend_its_caller(self):
        items = [('label', 'a'), *push(), ('bal', 'sub'), NOP, *pop(), ('label', 'sub'), addiu(T0, T0, 1), JR_RA, NOP, *self.pad]
        starts, at, img = self.starts(items)
        self.assertIn(at['sub'], starts)
        self.assertEqual(binary._end_of(img, 0, len(img.words), {s // 4 for s in starts}), at['sub'] // 4)

    def test_a_call_that_only_reads_the_pc_starts_no_routine(self):
        n = len(self.pad)
        for first in (3 << 26 | (BASE + 4 * (n + 2)) >> 2, i_type(1, 0, 0x11, 1)):      # jal and bal to the word after the delay slot
            starts, _, _ = self.starts([*self.pad, first, NOP, addiu(T0, T0, 1), JR_RA, NOP, *self.pad])
            self.assertEqual(starts, [0])

    def test_a_bal_among_words_that_are_not_code_starts_no_routine(self):
        junk = [0x74000000] * 12
        items = [('label', 'a'), JR_RA, NOP, *junk, ('bal', 'sub'), NOP, *junk, ('label', 'sub'), addiu(T0, T0, 1), JR_RA, NOP]
        starts, at, _ = self.starts(items)
        self.assertNotIn(at['sub'], starts)


class Findings(unittest.TestCase):
    def test_a_map_the_instructions_agree_with_is_clean(self):
        img, ents, _ = unit(main_calling('a', 'b') + [('label', 'a'), *push(), *pop(), ('label', 'b'), JR_RA, NOP],
                            ['main', 'a', 'b'])
        self.assertEqual(bounds.check(img, ents), [])

    def test_the_second_half_of_a_routine_is_merged_into_the_first(self):
        items = main_calling('a') + [('label', 'a'), *push(), addiu(T0, T0, 1),
                                     ('label', 'second'), addiu(T1, T0, 2), *pop()]
        img, ents, at = unit(items, ['main', 'a', 'second'])
        self.assertEqual(kinds(bounds.check(img, ents)), [('merge', at['second'], at['a'])])

    def test_a_jal_to_the_next_word_only_reads_the_pc_so_the_entry_after_it_is_a_second_half(self):
        items = main_calling('a') + [('label', 'a'), *push(), ('jal', 'second'), NOP,
                                     ('label', 'second'), addiu(T1, T0, 2), *pop()]
        img, ents, at = unit(items, ['main', 'a', 'second'])
        self.assertEqual(kinds(bounds.check(img, ents)), [('merge', at['second'], at['a'])])

    def test_code_that_falls_into_a_called_entry_marks_it_a_tail(self):
        items = main_calling('a', 'second') + [('label', 'a'), *push(), addiu(T0, T0, 1),
                                                ('label', 'second'), addiu(T1, T0, 2), *pop()]
        img, ents, at = unit(items, ['main', 'a', 'second'])
        self.assertEqual(kinds(bounds.check(img, ents)), [('tail', at['second'], None)])

    def test_code_two_routines_branch_to_is_a_tail(self):
        items = main_calling('a', 'b') + [
            ('label', 'a'), *push(), ('bnez', A0, 'shared'), NOP, *pop(),
            ('label', 'b'), *push(), ('bnez', A1, 'shared'), NOP, *pop(),
            ('label', 'shared'), addiu(T0, T0, 5), *pop()]
        img, ents, at = unit(items, ['main', 'a', 'b', 'shared'])
        self.assertEqual(kinds(bounds.check(img, ents)), [('tail', at['shared'], None)])

    def test_code_that_runs_on_into_a_handler_a_vector_names_is_a_tail_not_removed(self):
        items = main_calling('a') + [('label', 'a'), *push(), *pop(), ('j', 'handler'), NOP,
                                     ('label', 'pre'), addiu(T0, T0, 1), ('label', 'handler'), addiu(T1, T0, 2), *pop()]
        img, ents, at = unit(items, ['main', 'a', 'pre', 'handler'])
        self.assertEqual(kinds(bounds.check(img, ents)), [('tail', at['pre'], None), ('tail', at['handler'], None)])

    def test_a_branch_into_the_middle_of_another_entry_splits_it(self):
        items = main_calling('a', 'b') + [
            ('label', 'a'), *push(), ('bnez', A0, 'mid'), NOP, *pop(),
            ('label', 'b'), *push(), addiu(T0, T0, 1), ('label', 'mid'), addiu(T1, T1, 1), *pop()]
        img, ents, at = unit(items, ['main', 'a', 'b'])
        self.assertEqual(kinds(bounds.check(img, ents)), [('split', at['mid'], None)])

    def test_a_marked_tail_is_not_reported_again(self):
        items = main_calling('a') + [('label', 'a'), *push(), addiu(T0, T0, 1), ('label', 't'), *pop()]
        img, ents, at = unit(items, ['main', 'a', 't'])
        self.assertTrue(bounds.check(img, ents))
        self.assertEqual(bounds.check(img, ents, [at['t']]), [])

    def test_a_trap_ends_a_routine_and_a_loop_that_never_leaves_still_does(self):
        items = main_calling('a', 'b') + [('label', 'a'), *push(), ('bnez', A0, 'ok'), NOP, BREAK, ('label', 'ok'), *pop(),
                                          ('label', 'b'), ('label', 'spin'), ('b', 'spin'), NOP]
        img, ents, _ = unit(items, ['main', 'a', 'b'])
        self.assertEqual(bounds.check(img, ents), [])

    def test_a_jump_table_keeps_its_cases_with_the_routine(self):
        items = main_calling('a') + [
            ('label', 'a'), sltiu(1, A0, 2), ('bnez', 0, 'done'), NOP, lui(1, (BASE + 0x8000) >> 16), addiu(1, 1, 0),
            i_type(0x23, 1, 2, 0), jr(2), NOP,
            ('label', 'case0'), addiu(T0, T0, 1), ('b', 'done'), NOP,
            ('label', 'case1'), addiu(T0, T0, 2),
            ('label', 'done'), JR_RA, NOP,
            ('label', 'table'), ('word', 'case0'), ('word', 'case1')]
        data, at = assemble(items)
        # patch the table base into the lui/addiu pair now the layout is known
        base = BASE + at['table']
        words = list(struct.unpack('>%dI' % (len(data) // 4), data))
        k = (at['a'] + 16) // 4
        words[k], words[k + 1] = lui(1, (base + 0x8000) >> 16), addiu(1, 1, base & 0xffff)
        img = binary.Image(binary.Unit('seg', BASE, struct.pack('>%dI' % len(words), *words), None))
        ents = [(0, at['a']), (at['a'], at['table'] - at['a'])]
        self.assertEqual(bounds.check(img, ents), [])

    def test_an_epilogue_left_after_a_loop_is_not_a_routine(self):
        items = main_calling('a') + [('label', 'a'), *push(), ('label', 'spin'), ('b', 'spin'), NOP,
                                     ('label', 'dead'), *pop()]
        img, ents, at = unit(items, ['main', 'a', 'dead'])
        self.assertEqual(kinds(bounds.check(img, ents)), [('remove', at['dead'], None)])

    def test_a_stray_entry_inside_a_routine_is_merged_into_it(self):
        items = main_calling('a') + [('label', 'a'), *push(), ('bnez', A0, 'mid'), NOP, *pop(),
                                     ('label', 'stray'), addiu(T0, T0, 1), ('label', 'mid'), addiu(T1, T1, 1), *pop()]
        img, ents, at = unit(items, ['main', 'a', 'stray'])
        self.assertEqual(kinds(bounds.check(img, ents)), [('merge', at['stray'], at['a'])])

    def test_no_split_is_proposed_inside_an_entry_that_is_removed(self):
        items = main_calling('a', 'b') + [('label', 'a'), *push(), *pop(),
                                          ('label', 'dead'), addiu(T0, T0, 1), ('label', 'mid'), addiu(T1, T1, 1), *pop(),
                                          ('label', 'b'), *push(), ('bnez', A0, 'mid'), NOP, *pop()]
        img, ents, at = unit(items, ['main', 'a', 'dead', 'b'])
        self.assertEqual(kinds(bounds.check(img, ents)), [('remove', at['dead'], None)])

    def test_an_entry_a_jump_in_unwalked_code_names_is_not_removed(self):
        items = main_calling('a') + [('label', 'a'), *push(), *pop(), ('j', 'handler'), NOP, ('label', 'handler'), *pop()]
        img, ents, at = unit(items, ['main', 'a', 'handler'])
        self.assertEqual(bounds.check(img, ents), [])
        self.assertEqual(kinds(bounds.check(img, ents[:2] + [(at['handler'], 12)])), [])
        items = [i for i in items if i != ('j', 'handler')]
        img, ents, at = unit(items, ['main', 'a', 'handler'])
        self.assertEqual(kinds(bounds.check(img, ents)), [('remove', at['handler'], None)])

    def test_stack_given_back_before_a_routine_starts_is_trimmed_off(self):
        items = main_calling('a') + [('label', 'a'), *push(), JR_RA, NOP,
                                     ('label', 'pad'), addiu(SP, SP, 24), ('label', 'real'), *push(), *pop()]
        img, ents, at = unit(items, ['main', 'a', 'pad'])
        self.assertEqual(kinds(bounds.check(img, ents)), [('trim', at['pad'], at['real'])])

    def test_text_in_the_map_is_trimmed_or_removed(self):
        text = [int.from_bytes(t, 'big') for t in (b'loop', b'ing ', b'%d\0\0', b'done', b'.\n\0\0')]
        items = main_calling('a') + [('label', 'a'), *push(), *pop(), ('label', 'str'), *text,
                                     ('label', 'real'), *push(), *pop(), ('label', 'str2'), *text]
        img, ents, at = unit(items, ['main', 'a', 'str', 'str2'])
        self.assertEqual(kinds(bounds.check(img, ents)), [('remove', at['str2'], None), ('trim', at['str'], at['real'])])

    def test_a_64_bit_jump_table_is_followed_and_its_cases_belong_to_the_routine(self):
        items = main_calling('a') + [
            ('label', 'a'), *push(), sltiu(T0, A0, 2), ('b0', T0, 'done'), NOP,
            i_type(0, 0, A0, 0) | A0 << 11 | 3 << 6,                    # dsll a0, a0, 3
            ('la', T1, 'table'), *daddu(T1, T1, A0), i_type(0x37, T1, T0, 0), jr(T0), NOP,
            ('label', 'case0'), addiu(T0, T0, 1), ('b', 'done'), NOP,
            ('label', 'case1'), addiu(T0, T0, 2),
            ('label', 'done'), *pop(),
            ('label', 'table'), ('dword', 'case0'), ('dword', 'case1')]
        img, ents, at = unit(items, ['main', 'a', 'case0', 'case1', 'done', 'table'])
        self.assertEqual(kinds(bounds.check(img, ents[:-1] + [(at['table'], 16)])),
                         [('merge', at['case0'], at['a']), ('merge', at['case1'], at['a']), ('merge', at['done'], at['a'])])

    def test_a_table_base_read_from_the_image_through_gp_is_followed(self):
        items = [('label', 'got'), ('dword', 'table'), ('label', 'table'), ('dword', 'case0'), ('dword', 'case1'),
                 ('label', 'start'), ('la', GP, 'got'), JR_RA, NOP] + main_calling('a') + [
            ('label', 'a'), *push(), sltiu(T0, A0, 2), ('b0', T0, 'done'), NOP,
            i_type(0, 0, A0, 0) | A0 << 11 | 3 << 6,
            i_type(0x37, GP, T1, 0), *daddu(T1, T1, A0), i_type(0x37, T1, T0, 0), jr(T0), NOP,
            ('label', 'case0'), addiu(T0, T0, 1), ('b', 'done'), NOP,
            ('label', 'case1'), addiu(T0, T0, 2),
            ('label', 'done'), *pop()]
        img, ents, at = unit(items, ['start', 'main', 'a', 'case0', 'case1', 'done'])
        self.assertEqual(kinds(bounds.check(img, ents)),
                         [('merge', at['case0'], at['a']), ('merge', at['case1'], at['a']), ('merge', at['done'], at['a'])])

    def test_a_jump_to_an_address_the_code_built_goes_there(self):
        items = [('label', 'a'), ('la', T0, 'there'), jr(T0), NOP, ('label', 'there'), JR_RA, NOP]
        data, at = assemble(items)
        flow = bounds.Flow(binary.Image(binary.Unit('seg', BASE, data, None)))
        self.assertEqual(flow.table(at['a'] // 4 + 2), [at['there'] // 4])

    def test_code_that_runs_into_data_is_cut_and_entries_of_data_are_removed(self):
        junk = [0x01280000] * 4                                         # sll with rs set: no CPU decodes it
        items = main_calling('a') + [('label', 'a'), *push(), ('jal', 'main'), NOP, ('label', 'data'), *junk,
                                     ('label', 'more'), *junk]
        img, ents, at = unit(items, ['main', 'a'])
        self.assertEqual(kinds(bounds.check(img, ents)), [('cut', at['a'], at['data'])])
        img, ents, at = unit(items, ['main', 'a', 'data', 'more'])
        self.assertEqual(kinds(bounds.check(img, ents)), [('remove', at['data'], None), ('remove', at['more'], None)])

    def test_a_delay_slot_that_is_the_next_entrys_first_word_is_cut_off(self):
        items = [('label', 'a'), addiu(T0, T0, 1), JR_RA, ('label', 'b'), addiu(T1, T1, 1), JR_RA, NOP]
        img, _, at = unit(items, ['a', 'b'])
        self.assertEqual(kinds(bounds.check(img, [(at['a'], 16), (at['b'], 12)])), [('cut', at['a'], at['b'])])

    def test_only_words_no_cpu_decodes_are_not_instructions(self):
        self.assertTrue(all(map(bounds.is_insn, (NOP, JR_RA, addiu(SP, SP, -8), lw(RA, 4), lui(1, 5), 0x4085e000))))
        self.assertFalse(any(map(bounds.is_insn, (0x01280000, 0x3b << 26, 0x0000000e, 0x3c200000))))


class Corrections(unittest.TestCase):
    def setUp(self):
        self.items = main_calling('a') + [('label', 'a'), *push(), ('label', 'inner'), addiu(T0, T0, 1),
                                          ('label', 'second'), addiu(T1, T0, 2), *pop(),
                                          ('label', 'pad'), addiu(SP, SP, 24), ('label', 'real'), *push(), *pop()]
        self.img, _, self.at = unit(self.items, ['main'])
        self.funcs = binary.analyse(self.img, [self.at[n] for n in ('main', 'a', 'second', 'pad')])

    def fix(self, kind, **fields):
        return [(kind, dict({'segment': 'seg'}, **{k: hex(BASE + self.at[v]) for k, v in fields.items()}))]

    def apply(self, found):
        return {f.start: f for f in corrections.apply(self.img, self.funcs, found, 'seg')}

    def test_merge_joins_the_second_half_and_rescans_it(self):
        out = self.apply(self.fix('merge', address='second', into='a'))
        self.assertNotIn(self.at['second'], out)
        self.assertEqual(out[self.at['a']].size, self.at['pad'] - self.at['a'])

    def test_trim_starts_the_entry_later(self):
        out = self.apply(self.fix('trim', address='pad', to='real'))
        self.assertEqual(out[self.at['real']].size, self.funcs[-1].size - 4)
        self.assertNotIn(self.at['pad'], out)

    def test_split_cuts_an_entry_and_remove_drops_one(self):
        out = self.apply(self.fix('split', address='real'))
        self.assertEqual(out[self.at['pad']].size, self.at['real'] - self.at['pad'])
        self.assertIn(self.at['real'], out)
        self.assertNotIn(self.at['pad'], self.apply(self.fix('remove', address='pad')))

    def test_cut_ends_the_entry_earlier(self):
        out = self.apply(self.fix('cut', address='a', to='inner'))
        self.assertEqual(out[self.at['a']].size, self.at['inner'] - self.at['a'])

    def test_rename_keeps_the_bounds_and_names_the_entry(self):
        found = self.fix('rename', address='second')
        found[0][1]['name'] = 'second_half'
        self.assertEqual(self.apply(found), {f.start: f for f in self.funcs})
        self.assertEqual(corrections.names(self.img, found, 'seg'), {self.at['second']: 'second_half'})
        with self.assertRaises(corrections.CorrectionError):
            self.apply([('rename', dict(found[0][1], address=hex(BASE + self.at['inner'])))])
        with self.assertRaises(corrections.CorrectionError):
            corrections.load('sha256 = "x"\n[[rename]]\nsegment = "s"\naddress = "0x1"\n', 'x')

    def test_tail_marks_without_changing_bounds(self):
        out = self.apply(self.fix('tail', address='second'))
        self.assertTrue(out[self.at['second']].tail)
        self.assertEqual(out[self.at['second']].size, self.funcs[2].size)

    def test_a_correction_that_does_not_fit_the_map_is_refused(self):
        for kind, fields in (('remove', {'address': 'real'}), ('merge', {'address': 'second', 'into': 'main'}),
                             ('trim', {'address': 'pad', 'to': 'a'}), ('split', {'address': 'main'}),
                             ('cut', {'address': 'pad', 'to': 'a'})):
            with self.assertRaises(corrections.CorrectionError, msg=kind):
                self.apply(self.fix(kind, **fields))

    def test_a_file_round_trips_and_names_its_image(self):
        found = self.fix('merge', address='second', into='a') + self.fix('remove', address='pad')
        found[0][1]['why'] = 'a reason'
        text = corrections.dump('ab' * 32, found)
        self.assertEqual(sorted(k for k, _ in corrections.load(text, 'ab' * 32)), ['merge', 'remove'])
        with self.assertRaises(corrections.CorrectionError):
            corrections.load(text, 'cd' * 32)
        with self.assertRaises(corrections.CorrectionError):
            corrections.load('sha256 = "x"\n[[merge]]\nsegment = "s"\naddress = "0x1"\n', 'x')

    def test_findings_become_corrections_that_leave_a_clean_map(self):
        img, ents, _ = unit(self.items, ['main', 'a', 'second', 'pad'])
        found = corrections.records(bounds.check(img, ents), img, 'seg')
        self.assertEqual(sorted(k for k, _ in found), ['merge', 'trim'])
        funcs = corrections.apply(img, binary.analyse(img, [s for s, _ in ents]), found, 'seg')
        self.assertEqual(bounds.check(img, [(f.start, f.size) for f in funcs]), [])


class CommandLine(unittest.TestCase):
    """promkit bounds finds what the corrections then fix, in a code file promkit symbols writes."""

    def blob(self, d, items):
        data, at = assemble(items)
        image = os.path.join(d, 'blob.bin')
        with open(image, 'wb') as f:
            f.write(data)
        return image, data, at

    def test_findings_written_as_corrections_make_the_next_map_clean(self):
        items = main_calling('a') + [('label', 'a'), *push(), *pop(),
                                     ('label', 'pad'), addiu(SP, SP, 24), ('label', 'real'), *push(), *pop()]
        with tempfile.TemporaryDirectory() as d:
            image, data, at = self.blob(d, items)
            fixes, out = os.path.join(d, 'fixes.toml'), os.path.join(d, 'out')
            args = ['bounds', image, '--load', hex(BASE)]
            with contextlib.redirect_stdout(io.StringIO()) as shown:
                self.assertEqual(cli.main(args + ['--out', fixes]), 1)
            self.assertEqual(shown.getvalue().split()[:2], ['trim', '0x%x' % (BASE + at['pad'])])
            tree = Tree({'x.c': 'int x;\n'}, self)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(['symbols', image, '--source', tree.root, '--out', out, '--load', hex(BASE),
                                           '--corrections', fixes, '--board', 'ip32']), 0)
            with open(os.path.join(out, 'blob.bin.code.json')) as f:
                fixed = json.load(f)
            validate(fixed)
            starts = [int(x['address']['address'], 16) - BASE for x in fixed['functions']]
            self.assertEqual(starts, [at['main'], at['a'], at['real']])
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(args + ['--map', os.path.join(out, 'blob.bin.code.json')]), 0)
                self.assertEqual(cli.main(args + ['--corrections', fixes]), 0)

    def test_out_keeps_the_corrections_it_was_given(self):
        items = main_calling('a') + [('label', 'a'), *push(), ('label', 'spin'), ('b', 'spin'), NOP, ('label', 'dead'), *pop(),
                                     ('label', 'pad'), addiu(SP, SP, 24), ('label', 'real'), *push(), *pop()]
        with tempfile.TemporaryDirectory() as d:
            image, data, at = self.blob(d, items)
            an = analyze(data)
            given, out = os.path.join(d, 'given.toml'), os.path.join(d, 'out.toml')
            with open(given, 'w') as f:
                f.write(corrections.dump(an.sha256, [('remove', {'segment': an.segments[0].name, 'address': hex(BASE + at['dead']), 'why': 'x'})]))
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(['bounds', image, '--load', hex(BASE), '--corrections', given, '--out', out]), 1)
            with open(out) as f:
                self.assertEqual(sorted(k for k, _ in corrections.load(f.read())), ['remove', 'trim'])

    def test_a_map_file_is_checked_the_same_way(self):
        items = main_calling('a') + [('label', 'a'), *push(), addiu(T0, T0, 1), ('label', 'second'), addiu(T1, T0, 2), *pop(),
                                     JR_RA, NOP]
        with tempfile.TemporaryDirectory() as d:
            image, data, at = self.blob(d, items)
            an = analyze(data)
            fns = [{'kind': 'function', 'address': {'segment': an.segments[0].name, 'address': hex(BASE + at[n])},
                    'size': hex(z), 'grade': 'unknown'}
                   for n, z in (('main', at['a']), ('a', at['second'] - at['a']), ('second', len(data) - at['second']))]
            code = os.path.join(d, 'map.json')
            with open(code, 'w') as f:
                json.dump({'image': {'sha256': an.sha256}, 'functions': fns}, f)
            with contextlib.redirect_stdout(io.StringIO()) as shown:
                self.assertEqual(cli.main(['bounds', image, '--load', hex(BASE), '--map', code]), 1)
            self.assertEqual(shown.getvalue().split()[:2], ['merge', '0x%x' % (BASE + at['second'])])

    def test_a_map_of_another_image_is_refused(self):
        data, _ = assemble(main_calling('a') + [('label', 'a'), *pop(), *pop(), *pop()])
        with tempfile.TemporaryDirectory() as d:
            image, code = os.path.join(d, 'blob.bin'), os.path.join(d, 'map.json')
            with open(image, 'wb') as f:
                f.write(data)
            with open(code, 'w') as f:
                json.dump({'image': {'sha256': '0' * 64}, 'functions': []}, f)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main(['bounds', image, '--load', hex(BASE), '--map', code]), 2)

    def test_the_schema_takes_kind_tail(self):
        validate({'schema': 'sgi-prom', 'version': 1, 'kind': 'code', 'tool': {'name': 'promkit', 'revision': ''},
                  'image': {'sha256': '0' * 64},
                  'functions': [{'kind': 'tail', 'address': {'segment': 's', 'address': '0x10'}, 'size': '0x8', 'grade': 'unknown'}],
                  'calls': [], 'device_accesses': [], 'matches': [], 'modules': []})


if __name__ == '__main__':
    unittest.main()

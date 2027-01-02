#!/usr/bin/env python3
"""promkit abi and protos, and the facts publish applies, against MIPS words assembled here (no SGI bytes or text).

Run: python3 tools/prom/tests/test_protos.py
"""
import contextlib
import hashlib
import io
import json
import os
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom import cli  # noqa: E402
from prom.symbols import abi, access, binary, corrections, protos, protosrc, regions  # noqa: E402
import test_publish  # noqa: E402
from test_bounds import (A0, A1, BASE, JR_RA, NOP, RA, SP, T0, T1, addiu, assemble, i_type, jr, lw, lui, pop,  # noqa: E402
                         push, sw)
from test_symbols import Tree  # noqa: E402

A2, A3, V0, V1, T4 = 6, 7, 2, 3, 12


def move(rd, rs):
    return rs << 21 | rd << 11 | 0x25


def ret(*delay):
    return [JR_RA, *(delay or [NOP])]


def evidence(items, entries, mode=None, tails=()):
    data, at = assemble(items)
    img = binary.Image(binary.Unit('seg', BASE, data, None))
    starts = sorted(at[e] for e in entries)
    ents = list(zip(starts, [e - s for s, e in zip(starts, starts[1:] + [len(data)])]))
    found, used = abi.analyse(img, ents, mode, [at[t] for t in tails])
    return {n: found[at[n] // 4] for n in entries}, used


class Registers(unittest.TestCase):
    def test_arguments_read_before_written_and_a_value_returned(self):
        ev, used = evidence([('label', 'f'), i_type(0x23, A0, T0, 0), i_type(0x2b, A1, T0, 0), addiu(V0, 0, 1), *ret()], ['f'])
        self.assertEqual(used, 'o32')
        self.assertEqual((ev['f']['args'], ev['f']['v0'], ev['f']['returns']), (2, 'own', 'value'))

    def test_a_scratch_v0_is_not_a_return_value(self):
        items = [('label', 'main'), *push(), ('jal', 'f'), NOP, ('jal', 'f'), NOP, *pop(),
                 ('label', 'f'), i_type(0x23, A0, V0, 0), i_type(0x2b, V0, A1, 4), *ret()]
        ev, _ = evidence(items, ['main', 'f'])
        self.assertEqual((ev['f']['v0'], ev['f']['returns']), ('read', 'void'))

    def test_a_routine_whose_every_path_ends_where_nothing_returns_is_void(self):
        items = [('label', 'stub'), ('bnez', T0, 'other'), NOP, ('j', 'hang'), NOP, ('label', 'other'), ('j', 'hang'), NOP,
                 ('label', 'hang'), ('b', 'hang'), NOP, ('label', 'back'), ('jal', 'f'), NOP, *ret(), ('label', 'f'), *ret()]
        ev, _ = evidence(items, ['stub', 'hang', 'back', 'f'])
        self.assertEqual([ev[n]['never_returns'] for n in ('stub', 'hang', 'back', 'f')], [True, True, False, False])
        self.assertEqual(ev['stub']['returns'], 'void')

    def test_a_stub_that_panics_and_then_returns_a_value_keeps_it_when_a_caller_reads_it(self):
        items = [('label', 'main'), *push(), ('jal', 'stub'), NOP, i_type(0x2b, SP, V0, 8), *pop(),
                 ('label', 'stub'), *push(), ('jal', 'hang'), NOP, i_type(0x23, A0, V0, 0), *pop(), ('label', 'hang'), ('b', 'hang'), NOP]
        ev, _ = evidence(items, ['main', 'stub', 'hang'])
        self.assertEqual((ev['stub']['never_returns'], ev['stub']['returns']), (True, 'value'))

    def test_a_caller_that_reads_v0_makes_the_routine_return_a_value(self):
        items = [('label', 'main'), *push(), ('jal', 'f'), NOP, i_type(0x2b, SP, V0, 8), *pop(),
                 ('label', 'f'), i_type(0x23, A0, V0, 0), i_type(0x2b, V0, A1, 4), *ret()]
        ev, _ = evidence(items, ['main', 'f'])
        self.assertEqual((ev['f']['callers_read_v0'], ev['f']['returns']), (1, 'value'))

    def test_a_value_left_in_v0_into_the_callers_return_is_a_value_all_the_way_down(self):
        items = [('label', 'main'), *push(), ('jal', 'outer'), NOP, i_type(0x2b, SP, V0, 8), *pop(),
                 ('label', 'outer'), *push(), ('bnez', A0, 'out_call'), NOP, addiu(V0, 0, 15), ('b', 'out_end'), NOP,
                 ('label', 'out_call'), ('jal', 'mid'), NOP, ('label', 'out_end'), *pop(),
                 ('label', 'mid'), *push(), ('jal', 'leaf'), NOP, *pop(),
                 ('label', 'leaf'), addiu(V0, A0, 1), *ret()]
        ev, _ = evidence(items, ['main', 'outer', 'mid', 'leaf'])
        self.assertEqual([(n, ev[n]['returns']) for n in ('outer', 'mid', 'leaf')], [(n, 'value') for n in ('outer', 'mid', 'leaf')])
        self.assertEqual((ev['mid']['callers_read_v0'], ev['leaf']['callers_read_v0']), (1, 1))

    def test_a_jump_into_another_routine_hands_it_the_callers_read(self):
        items = [('label', 'main'), *push(), ('jal', 'wrap'), NOP, i_type(0x2b, SP, V0, 8), *pop(),
                 ('label', 'wrap'), ('j', 'inner'), NOP,
                 ('label', 'inner'), addiu(V0, A0, 1), *ret()]
        ev, _ = evidence(items, ['main', 'wrap', 'inner'])
        self.assertEqual((ev['wrap']['returns'], ev['inner']['returns'], ev['inner']['callers_read_v0']), ('value', 'value', 1))

    def test_a_value_nothing_up_the_chain_reads_is_still_void(self):
        items = [('label', 'main'), *push(), ('jal', 'wrap'), NOP, *pop(),
                 ('label', 'wrap'), *push(), ('jal', 'leaf'), NOP, *pop(),
                 ('label', 'leaf'), i_type(0x2b, A0, A1, 0), *ret()]
        ev, _ = evidence(items, ['main', 'wrap', 'leaf'])
        self.assertEqual([ev[n]['returns'] for n in ('wrap', 'leaf')], ['void', 'void'])

    def test_a_delay_slot_that_sets_an_argument_is_not_an_argument_read(self):
        items = [('label', 'main'), *push(), move(A1, T0), ('jal', 'f'), addiu(A0, 0, 1), *pop(),
                 ('label', 'f'), addiu(V0, A0, 1), addiu(V1, A1, 1), *ret()]
        ev, _ = evidence(items, ['main', 'f'])
        self.assertEqual(ev['f']['args'], 2)
        self.assertEqual(ev['main']['args'], 0)

    def test_a_call_reads_the_arguments_its_callee_reads(self):
        items = [('label', 'outer'), *push(), addiu(A1, 0, 7), ('jal', 'inner'), NOP, *pop(),
                 ('label', 'inner'), addiu(V0, A0, 1), addiu(V1, A1, 1), *ret()]
        ev, _ = evidence(items, ['outer', 'inner'])
        self.assertEqual(ev['outer']['args'], 1)            # a1 is set before the call, a0 is passed through

    def test_a_branch_likely_runs_its_delay_slot_only_when_taken(self):
        likely = i_type(0x15, T0, T1, 2)                    # bnel t0,t1,+2: the delay slot writes a0 when taken
        ev, _ = evidence([('label', 'f'), likely, addiu(A0, 0, 1), addiu(V0, A0, 0), *ret()], ['f'])
        self.assertEqual(ev['f']['args'], 1)                # not taken: a0 is still the caller's

    def test_stack_arguments_and_home_stores(self):
        body = [('label', 'f'), addiu(SP, SP, -16), lw(V0, 16 + 16 + 4), sw(A0, 16), *ret(addiu(SP, SP, 16))]
        ev, _ = evidence(body, ['f'])
        self.assertEqual((ev['f']['stack_args'], ev['f']['frame']), (2, 16))

    def test_variable_arguments_are_found_from_the_stores_and_the_address_taken(self):
        body = [('label', 'f'), addiu(SP, SP, -24), sw(A1, 28), sw(A2, 32), sw(A3, 36), addiu(A1, SP, 28),
                i_type(0x23, A0, V0, 0), *ret(addiu(SP, SP, 24))]
        ev, _ = evidence(body, ['f'])
        self.assertEqual((ev['f']['varargs'], ev['f']['args_used'], ev['f']['spilled_only']), (True, 1, [1, 2, 3]))

    def test_an_n32_save_area_is_variable_arguments_not_eight_arguments(self):
        regs = range(A0, A0 + 8)
        body = [('label', 'f'), i_type(0x19, SP, SP, -0x50), *[i_type(0x3f, SP, r, 0x10 + 8 * k) for k, r in enumerate(regs)],
                i_type(0x19, SP, A3, 0x18), move(V0, A0), *ret(i_type(0x19, SP, SP, 0x50))]
        ev, _ = evidence(body, ['f'], 'n32')
        self.assertEqual((ev['f']['varargs'], ev['f']['args_used'], ev['f']['stack_args']), (True, 1, 0))
        plain = [x for x in body if x != i_type(0x19, SP, A3, 0x18)]     # no address taken: eight arguments
        ev, _ = evidence(plain, ['f'], 'n32')
        self.assertEqual((ev['f']['varargs'], ev['f']['args_used']), (False, 8))

    def test_a_frame_taken_after_a_dozen_setup_words_is_still_the_frame(self):
        items = [('label', 'f'), *[addiu(V0, V0, 1)] * 12, i_type(0x19, SP, SP, -32), i_type(0x37, SP, T0, 32), *ret(i_type(0x19, SP, SP, 32))]
        ev, _ = evidence(items, ['f'], 'n32')
        self.assertEqual((ev['f']['frame'], ev['f']['stack_args']), (32, 1))

    def test_a_fragment_has_no_frame_so_its_stack_reads_are_not_arguments(self):
        items = [('label', 'f'), i_type(0x37, SP, T0, 0x138), *ret()]
        self.assertEqual(evidence(items, ['f'], 'n32')[0]['f']['stack_args'], 40)
        ev, _ = evidence(items, ['f'], 'n32', ['f'])
        self.assertEqual((ev['f']['stack_args'], ev['f']['fragment']), (0, True))

    def test_a_tail_jump_takes_the_callee_arguments_and_return(self):
        items = [('label', 'wrap'), 2 << 26 | ((BASE + 8) >> 2) & 0x3ffffff, NOP,
                 ('label', 'inner'), addiu(V0, A0, 1), addiu(V1, A1, 1), *ret()]
        ev, _ = evidence(items, ['wrap', 'inner'])
        self.assertEqual((ev['wrap']['args'], ev['wrap']['v0']), (2, 'call'))

    def test_the_abi_comes_from_how_the_code_saves_ra(self):
        o32 = [i_type(0x2b, SP, RA, 20)]
        n32 = [i_type(0x3f, SP, RA, 16)]
        self.assertEqual((abi.detect([x for x in o32]), abi.detect(n32)), ('o32', 'n32'))
        ev, used = evidence([('label', 'f'), addiu(V0, 8, 0), *ret()], ['f'], 'n32')
        self.assertEqual((used, ev['f']['args']), ('n32', 5))      # $8 is the fifth argument register under n32


T5 = 13


def rtype(f, rd, rs, rt):
    return rs << 21 | rt << 16 | rd << 11 | f


class Widths(unittest.TestCase):
    """T4 and T5 are not argument registers under n32. A 64-bit unit's derived prototype says long unless the instructions show a 32-bit value."""

    def derived(self, items, entries, name):
        ev, used = evidence(items, entries, 'n32')
        return protos.derive('f', ev[name], used, guess=True)[0]

    def test_an_argument_is_int_only_where_it_is_read_as_a_32_bit_value(self):
        body = [('label', 'f'), rtype(0x21, T4, A0, A0),            # addu: a0 is an int
                i_type(0x37, A1, T5, 0),                            # ld through a1: an address
                i_type(0x3f, T4, A2, 0),                            # sd of a2: a doubleword
                rtype(0x2a, T5, A3, 0), addiu(V0, T4, 1), *ret()]    # slt tests all of a3; the result is an addiu
        self.assertEqual(self.derived(body, ['f'], 'f'), 'undefined4 f(undefined4 a0, unsigned long long *a1, undefined8 a2, undefined8 a3)')

    def test_an_argument_compared_as_a_whole_register_is_a_long(self):
        slti, slt = i_type(0xa, A1, V1, 1), rtype(0x2a, V0, T4, A0)
        body = [('label', 'f'), slti, rtype(0x0b, A1, 0, V1), move(T4, A1), slt, rtype(0x21, T5, A0, A0),
                addiu(T5, A1, -1), *ret(addiu(V0, 0, 1))]           # a1: slti then addiu; a0: addu, and slt
        self.assertEqual(self.derived(body, ['f'], 'f'), 'undefined4 f(undefined8 a0, undefined8 a1)')

    def test_a_32_bit_store_or_shift_makes_an_int_and_a_doubleword_use_beside_it_makes_a_long(self):
        body = [('label', 'f'), addiu(T4, 0, 0x100), i_type(0x2b, T4, A0, 0), rtype(0, T5, 0, A1) | 4 << 6, i_type(0x2b, T4, A1, 4), rtype(0x2d, T5, A1, A1),
                addiu(V0, 0, 1), *ret()]                            # sw a0; sll a1 then sw a1 and daddu a1
        self.assertEqual(self.derived(body, ['f'], 'f'), 'undefined4 f(undefined4 a0, undefined8 a1)')

    def test_a_result_is_int_when_it_comes_from_a_32_bit_producer_and_long_otherwise(self):
        for producer, want in ((addiu(V0, A0, 1), 'undefined4'), (i_type(0x23, A0, V0, 0), 'undefined4'), (rtype(0x2d, V0, A0, A0), 'undefined8'),
                               (move(V0, A0), 'undefined8'), (i_type(0x37, A0, V0, 0), 'undefined8')):
            self.assertEqual(self.derived([('label', 'f'), producer, *ret()], ['f'], 'f').split(' ')[0], want)

    def test_a_result_that_is_a_callees_is_int_when_the_callee_returns_an_int(self):
        def items(inner):
            return [('label', 'main'), *push(), ('jal', 'f'), NOP, i_type(0x2b, SP, V0, 8), *pop(),
                    ('label', 'f'), *push(), ('jal', 'inner'), NOP, *pop(), ('label', 'inner'), inner, *ret()]
        self.assertEqual(self.derived(items(i_type(0x23, A0, V0, 0)), ['main', 'f', 'inner'], 'f').split(' ')[0], 'undefined4')
        self.assertEqual(self.derived(items(move(V0, A0)), ['main', 'f', 'inner'], 'f').split(' ')[0], 'undefined8')

    def test_a_copy_of_an_argument_used_as_a_doubleword_makes_it_a_long_and_one_used_as_a_word_does_not(self):
        for store, want in ((i_type(0x3f, T5, T4, 0), 'undefined8'), (i_type(0x2b, T5, T4, 0), 'undefined4')):
            body = [('label', 'f'), rtype(0x21, T5, A0, A0), move(T4, A0), store, addiu(V0, 0, 1), *ret()]
            self.assertEqual(self.derived(body, ['f'], 'f').split('(')[1].split(',')[0], want + ' a0)')

    def test_a_doubleword_use_in_a_delay_slot_makes_an_argument_a_long(self):
        body = [('label', 'f'), rtype(0x21, T5, A0, A0), addiu(V0, 0, 1), JR_RA, rtype(0x2d, T4, A0, 0)]
        self.assertEqual(self.derived(body, ['f'], 'f').split('(')[1].split(',')[0], 'undefined8 a0)')

    def test_a_result_a_caller_uses_as_a_doubleword_is_long_and_so_is_one_that_result_is_returned_from(self):
        def items(use):
            return [('label', 'main'), *push(), ('jal', 'g'), NOP, use, *pop(),
                    ('label', 'g'), *push(), ('jal', 'f'), NOP, *pop(), ('label', 'f'), addiu(V0, A0, 1), *ret()]
        entries = ['main', 'g', 'f']
        for use, want in ((rtype(0x2d, T4, V0, V0), 'undefined8'), (i_type(0x2b, SP, V0, 8), 'undefined4')):
            self.assertEqual((self.derived(items(use), entries, 'g').split(' ')[0], self.derived(items(use), entries, 'f').split(' ')[0]), (want, want))

    def test_an_argument_passed_on_to_a_call_is_a_long_and_a_32_bit_unit_is_unchanged(self):
        body = [('label', 'f'), *push(), ('jal', 'g'), NOP, rtype(0x21, T4, A0, A0), *pop(), ('label', 'g'), i_type(0x23, A0, V0, 0), *ret()]
        self.assertEqual(self.derived(body, ['f', 'g'], 'f').split('(')[1].split(',')[0], 'undefined8 a0)')
        ev, used = evidence([('label', 'f'), rtype(0x2d, V0, A0, A1), *ret()], ['f'], 'o32')
        self.assertEqual(protos.derive('f', ev['f'], used), ('undefined4 f(undefined4 a0, undefined4 a1)', None))


class Declarations(unittest.TestCase):
    header = protos.Header('typedef unsigned int ULONG;\ntypedef unsigned long long U64;\nstruct node;\ntypedef struct node NODE;\n#define LIMIT 4\n')

    def parse(self, text):
        return protos.parse(text, self.header)

    def test_declarations_parse_with_pointers_function_pointers_and_varargs(self):
        p = self.parse('int printf(const char *fmt, ...)')
        self.assertEqual((p.name, len(p.params), p.variadic), ('printf', 1, True))
        p = self.parse('void on(int (*cb)(int, int), NODE *n, char names[4])')
        self.assertEqual([x.pointer for x in p.params], [True, True, True])

    def test_a_type_the_header_does_not_define_is_refused(self):
        with self.assertRaises(protos.FactsError):
            self.parse('void f(widget_t w)')
        with self.assertRaises(protos.FactsError):
            self.parse('void f(struct missing *p)')

    def test_a_header_may_define_only_object_like_constants(self):
        with self.assertRaises(protos.FactsError):
            protos.Header('#include <stdio.h>\n')

    def test_o32_layout_aligns_doublewords_and_counts_stack_slots(self):
        self.assertEqual(protos.layout(self.parse('void f(int a, U64 b)'), self.header, 'o32'), (4, 0))
        self.assertEqual(protos.layout(self.parse('void f(int a, int b, int c, int d, int e, int f)'), self.header, 'o32'), (4, 2))
        self.assertEqual(protos.layout(self.parse('void f(int a, int b, int c, int d, int e, int f)'), self.header, 'n32'), (6, 0))
        self.assertIsNone(protos.layout(self.parse('void f(NODE n)'), self.header, 'o32'))

    def evidence(self, items, name='f'):
        ev, used = evidence(items, [n for n in ('main', name) if any(i == ('label', n) for i in items)])
        return ev[name], used

    def test_a_prototype_the_instructions_contradict_is_an_error(self):
        ev, used = self.evidence([('label', 'f'), addiu(V0, A1, 1), *ret()])
        self.assertEqual(protos.check(self.parse('int f(int a, int b)'), self.header, ev, used), [])
        sev = lambda text: [s for s, _ in protos.check(self.parse(text), self.header, ev, used)]   # noqa: E731
        self.assertEqual(sev('int f(int a)'), ['error'])             # reads a1 but passes one
        self.assertEqual(sev('void f(int a, int b)'), ['error'])     # returns a value but is void
        self.assertEqual(sev('int f(int a, int b, int c)'), ['note'])  # an argument nothing reads is allowed

    def test_an_unnamed_routine_can_be_held_out(self):
        ev, used = self.evidence([('label', 'f'), addiu(V0, A1, 1), *ret()])
        at = next(a for a in range(0, 0x4000, 4) if protos.held_out('s', '0x%x' % a))
        fn = [{'address': {'segment': 's', 'address': '0x%x' % at}}]
        stats = [{'segment': 's', 'abi': used, 'evidence': {at: ev}}]
        facts = ({('s', at): {'prototype': 'int f(int a, int b)', 'basis': 'source'}}, [])
        held, _ = protos.annotate(fn, stats, facts, self.header)
        self.assertEqual(held, [{'address': '0x%x' % at, 'name': 'f', 'prototype': 'int f(int a, int b)'}])

    def test_a_row_records_the_basis_of_its_prototype(self):
        ev, used = self.evidence([('label', 'f'), addiu(V0, A1, 1), *ret()])
        at = next(a for a in range(0, 0x4000, 4) if not protos.held_out('s', '0x%x' % a))
        stats = [{'segment': 's', 'abi': used, 'evidence': {at: ev}}]
        for fact, want in (({'prototype': 'int f(int a, int b)', 'basis': 'source'}, 'source'), ({}, 'binary')):
            fn = [{'address': {'segment': 's', 'address': '0x%x' % at}, 'name': 'f'}]
            protos.annotate(fn, stats, ({('s', at): fact}, []), self.header)
            self.assertEqual(fn[0]['prototype_basis'], want)

    def test_a_prototype_from_the_instructions_alone(self):
        ev, used = self.evidence([('label', 'f'), addiu(V0, A1, 1), *ret()])
        self.assertEqual(protos.derive('f', ev, used), ('undefined4 f(undefined4 a0, undefined4 a1)', None))
        ev, used = self.evidence([('label', 'f'), i_type(0x2b, A0, A1, 0), *ret()])
        self.assertEqual(protos.derive('f', ev, used)[0], 'void f(unsigned int *a0, undefined4 a1)')
        ev['returns'] = 'unsure'
        self.assertIsNone(protos.derive('f', ev, used)[0])
        self.assertEqual(protos.derive('f', ev, used, guess=True)[0], 'undefined4 f(unsigned int *a0, undefined4 a1)')

    def test_an_argument_used_as_a_memory_base_is_a_pointer(self):
        ev, _ = evidence([('label', 'f'), i_type(0x23, A0, T0, 0), *ret(i_type(0x2b, A1, T0, 4))], ['f'])
        self.assertEqual(ev['f']['arg_ptr'], [0, 1])       # a load, and a store in the delay slot
        # arithmetic first, a redefinition, and a pass to a call prove nothing
        for body in ([addiu(A0, A0, 4), i_type(0x23, A0, T0, 0), *ret()],
                     [rtype(0x21, T0, A0, A1), i_type(0x23, T0, V0, 0), *ret()],
                     [move(A0, T1), i_type(0x23, A0, T0, 0), *ret()]):
            ev, _ = evidence([('label', 'f'), *body], ['f'])
            self.assertEqual(ev['f']['arg_ptr'], [], body)
        ev, used = evidence([('label', 'f'), *push(), ('jal', 'g'), NOP, i_type(0x23, A0, T0, 0), *pop(),
                             ('label', 'g'), addiu(V0, A0, 1), *ret()], ['f', 'g'])
        self.assertEqual(ev['f']['arg_ptr'], [])           # the call may have changed a0
        ev, used = evidence([('label', 'f'), i_type(0x23, A0, V0, 0), *ret()], ['f'])
        self.assertEqual(protos.derive('f', ev['f'], used), ('undefined4 f(unsigned int *a0)', None))

    def test_a_pointer_takes_its_element_from_the_accesses_only_when_nothing_else_uses_it(self):
        for body, want in (([i_type(0x28, A0, 0, 0), i_type(0x24, A0, T0, 0), *ret()], 'unsigned char *a0'),
                           ([i_type(0x25, A0, T0, 0), *ret()], 'unsigned short *a0'),
                           ([i_type(0x24, A0, T0, 0), i_type(0x24, A0, T0, 4), *ret()], 'void *a0'),
                           ([i_type(0x24, A0, T0, 0), move(T1, A0), *ret()], 'void *a0')):
            ev, used = evidence([('label', 'f'), *body], ['f'])
            self.assertEqual(protos.derive('f', ev['f'], used, guess=True)[0].split('(')[1].split(',')[0].rstrip(')'), want, body)

    def test_registers_a_routine_only_stores_are_not_arguments(self):
        ev, used = evidence([('label', 'f'), i_type(0x2b, A0, 25, 0), *ret(move(V0, 0))], ['f'])
        self.assertEqual(ev['f']['other_regs'], [])
        self.assertEqual(protos.derive('f', ev['f'], used)[0], 'undefined4 f(unsigned int *a0)')

    def test_a_routine_that_reads_a_frame_it_never_took_gets_no_prototype(self):
        ev, used = self.evidence([('label', 'f'), i_type(0x37, SP, T0, 0x138), *ret()])
        ev['stack_args'] = 40
        self.assertEqual(protos.derive('f', ev, 'n32')[0], None)

    def test_a_variadic_prototype_always_names_its_first_parameter(self):
        ev, used = self.evidence([('label', 'f'), addiu(SP, SP, -24), sw(A1, 28), sw(A2, 32), sw(A3, 36), addiu(A1, SP, 28),
                                  *ret(addiu(SP, SP, 24))])
        self.assertEqual((ev['varargs'], ev['args_used']), (True, 0))
        self.assertEqual(protos.derive('f', ev, used)[0], 'void f(undefined4 a0, ...)')
        self.assertEqual([s for s, _ in protos.check(self.parse('void f(...)'), self.header, ev, used)][:1], ['error'])

    def test_held_out_routines_are_a_fixed_tenth(self):
        held = [a for a in range(0x1000, 0x2000, 4) if protos.held_out('seg', '0x%x' % a)]
        self.assertEqual(held, [a for a in range(0x1000, 0x2000, 4) if protos.held_out('seg', '0x%x' % a)])
        self.assertTrue(0.05 < len(held) / 1024 < 0.15)

    def test_facts_name_their_image_and_refuse_odd_fields(self):
        text = 'sha256 = "ab"\n\n[[routine]]\nsegment = "s"\naddress = "0x10"\nname = "f"\nbasis = "source"\n'
        self.assertEqual(list(protos.load(text, 'ab')[0]), [('s', 16)])
        with self.assertRaises(protos.FactsError):
            protos.load(text, 'cd')
        with self.assertRaises(protos.FactsError):
            protos.load(text.replace('"source"', '"guess"'), 'ab')
        with self.assertRaises(protos.FactsError):
            protos.load(text + 'colour = "red"\n', 'ab')

    def test_a_facts_file_written_back_reads_the_same(self):
        routines = {('s', 0x20): {'name': 'g', 'confidence': 70, 'why': 'says "g"\\n'}, ('s', 0x10): {'prototype': 'int f(int a0)', 'basis': 'source'}}
        data = [{'segment': 's', 'address': '0x40', 'size': '0x4', 'type': 'unsigned int', 'name': 'v'}]
        text = protos.dump('ab', routines, data)
        self.assertLess(text.index('0x10'), text.index('0x20'))
        self.assertEqual(protos.load(text, 'ab'), ({k: dict(v, segment=k[0], address='0x%x' % k[1]) for k, v in routines.items()}, data))


class Source(unittest.TestCase):
    TEXT = '''
static int fix(ADDR, int);
typedef struct thing { int a; } thing_t;

int
plain(const char *s, thing_t *t, int n)
{ return 0; }

void
oldstyle(a, b)
unsigned char a;
long *b;
{ }

int vararg(char *fmt, ...) { return 0; }
'''

    def test_definitions_are_found_and_a_declaration_before_a_typedef_is_not_one(self):
        found = {d[0]: d for d in protosrc.definitions(self.TEXT)}
        self.assertEqual(sorted(found), ['oldstyle', 'plain', 'vararg'])
        self.assertEqual(found['oldstyle'][2:], ('a, b', 'unsigned char a;\nlong *b;'))

    def test_a_definition_restates_in_plain_types_without_names_or_tags(self):
        t = Tree({'x.c': self.TEXT, 'x.h': 'typedef unsigned int ULONG;\ntypedef unsigned char u_char;\n'}, self)
        tree = protosrc.Tree(t.root)
        header = protos.Header('typedef unsigned int ULONG;\n')
        out = {d[0]: protosrc.plain_prototype(tree, header, d[0], *d[1:], 'o32') for d in tree.defs.items() for d in [(d[0], *d[1][0][1:])]}
        self.assertEqual(out['plain'], 'int plain(const char * a0, void * a1, int a2)')
        self.assertEqual(out['oldstyle'], 'void oldstyle(unsigned char a0, long * a1)')
        self.assertEqual(out['vararg'], 'int vararg(char * a0, ...)')

    def test_a_source_prototype_the_instructions_contradict_is_not_drafted(self):
        t = Tree({'x.c': 'int one(int a) { return a; }\nint two(int a, int b) { return a + b; }\n'}, self)
        data, at = assemble([('label', 'one'), addiu(V0, A1, 1), *ret(), ('label', 'two'), addiu(V0, A0, 1), *ret()])
        img = binary.Image(binary.Unit('seg', BASE, data, None))
        ents = [(at['one'], at['two']), (at['two'], len(data) - at['two'])]
        found, used = abi.analyse(img, ents)
        ev = {('seg', BASE + 4 * k): v for k, v in found.items()}
        named = [('seg', BASE + at['one'], 'one'), ('seg', BASE + at['two'], 'two')]
        got, skipped = protosrc.draft(protosrc.Tree(t.root), protos.Header(''), named, ev, used)
        self.assertEqual(sorted(got.values()), ['int two(int a0, int a1)'])        # two(a, b) is declared wider than it reads
        self.assertEqual(skipped.get('contradicted'), 1)

    def test_a_static_or_one_of_several_unrestatable_definitions_supplies_nothing(self):
        t = Tree({'own.c': 'void both(struct s v, int a) { }\n',
                  'lib.c': 'static void both(int a) { }\nstatic int\nalone(int a) { return a; }\nstatic\nint\nsplit(int a) { return a; }\n'}, self)
        data, at = assemble([('label', 'f'), addiu(V0, A0, 1), *ret()])
        img = binary.Image(binary.Unit('seg', BASE, data, None))
        found, used = abi.analyse(img, [(at['f'], len(data))])
        ev = {('seg', addr): found[0] for addr in (0x100, 0x200, 0x300)}
        named = [('seg', 0x100, 'both'), ('seg', 0x200, 'alone'), ('seg', 0x300, 'split')]
        got, skipped = protosrc.draft(protosrc.Tree(t.root), protos.Header(''), named, ev, used)
        self.assertEqual(got, {})
        self.assertEqual(skipped, {'unsized': 1, 'no candidate': 2})

    def test_compare_reports_a_source_declaration_that_says_otherwise_about_slots_or_return(self):
        t = Tree({'x.c': 'int one(int a) { return a; }\nvoid two(int a) { }\nint three(int a, int b) { return a; }\n'}, self)
        named = [('seg', 0x100, 'one'), ('seg', 0x200, 'two'), ('seg', 0x300, 'three'), ('seg', 0x400, 'absent')]
        derived = {('seg', 0x100): 'int one(int a0)', ('seg', 0x200): 'int two(int a0)', ('seg', 0x300): 'int three(int a0)'}
        got, counts = protosrc.compare(protosrc.Tree(t.root), protos.Header(''), named, derived, 'o32')
        self.assertEqual([(e['name'], e['derived'], e['source']) for e in got],
                         [('two', 'int two(int a0)', 'void two(int a0)'), ('three', 'int three(int a0)', 'int three(int a0, int a1)')])
        self.assertEqual(counts, {'agree': 1, 'disagree': 2, 'not derived': 1})


class Data(unittest.TestCase):
    def test_strings_and_variables_are_found_from_constant_addresses(self):
        text = b'hello\0'
        body = [lui(T0, (BASE + 0x100) >> 16), addiu(A0, T0, (BASE + 0x100) & 0xffff),
                lui(T1, (BASE + 0x200) >> 16), i_type(0x23, T1, V0, (BASE + 0x200) & 0xffff), *ret()]
        raw = struct.pack('>%dI' % len(body), *body).ljust(0x100, b'\0') + text.ljust(0x100, b'\0')
        img = binary.Image(binary.Unit('seg', BASE, raw, None))
        func = binary.Func(0, 4 * len(body), (), (), frozenset(), {})
        got = {r['address']: (r['type'], r['size']) for r in regions.find(img, [func], BASE + 0x40, BASE + 0x400)}
        self.assertEqual(got[BASE + 0x100], ('char[6]', 6))
        self.assertEqual(got[BASE + 0x200], ('unsigned int', 4))


    def test_a_64_bit_address_built_with_dsll32_is_followed(self):
        base = 0xc00000001fc00000
        body = [lui(T0, 0xc000), i_type(0x19, T0, T0, 0), T0 << 16 | T0 << 11 | 0x3c, lui(T1, 0x1fc0), i_type(0x19, T1, T1, 0x100),
                T0 << 21 | T1 << 16 | T0 << 11 | 0x2d, i_type(0x23, T0, V0, 0), *ret()]
        raw = struct.pack('>%dI' % len(body), *body).ljust(0x100, b'\0') + b'text\0'.ljust(0x100, b'\0')
        img = binary.Image(binary.Unit('seg', base, raw, None))
        func = binary.Func(0, 4 * len(body), (), (), frozenset(), {})
        got = {r['address']: (r['type'], r['size']) for r in regions.find(img, [func], base + 0x40, base + 0x400)}
        self.assertEqual(got, {base + 0x100: ('char[5]', 5)})

    def test_a_pointer_loaded_from_the_global_table_is_followed(self):
        base, GP = 0xc00000001fc00000, 28
        build = [lui(GP, 0xc000), i_type(0x19, GP, GP, 0), GP << 16 | GP << 11 | 16 << 6 | 0x38, i_type(0x19, GP, GP, 0x1fc0),
                 GP << 16 | GP << 11 | 16 << 6 | 0x38, i_type(0x19, GP, GP, 0x200)]        # gp = base + 0x200, built with dsll
        body = [i_type(0x37, GP, T0, -8), i_type(0x24, T0, V0, 0), *ret()]
        raw = struct.pack('>%dI' % (len(build) + len(body)), *build, *body).ljust(0x1f8, b'\0')
        raw += struct.pack('>Q', base + 0x300).ljust(0x108, b'\0') + b'text\0'.ljust(0x100, b'\0')
        img = binary.Image(binary.Unit('seg', base, raw, None))
        func = binary.Func(4 * len(build), 4 * len(body), (), (), frozenset(), {})
        got = {r['address']: (r['type'], r['size']) for r in regions.find(img, [func], base + 0x40, base + 0x400)}
        self.assertEqual(got, {base + 0x300: ('char[5]', 5)})


class Accessed(unittest.TestCase):
    """Data rows take the width the instructions use."""
    def rows(self, items, funcs, data, typ='unsigned char', declared=None, pad=False, follow=False):
        code, at = assemble(items)
        img = binary.Image(binary.Unit('seg', BASE, code.ljust(0x100, b'\0') + bytes(0x100), None))
        starts = [at[f] for f in funcs] + [len(code)]
        doc = {'functions': [{'address': {'segment': 'seg', 'address': hex(BASE + a)}, 'size': hex(b - a)} for a, b in zip(starts, starts[1:])],
               'data': [{'address': {'segment': 'seg', 'address': hex(BASE + a)}, 'size': hex(n), 'type': '%s[%d]' % (typ, n),
                         'name': 'd', 'name_kind': 'placeholder'} for a, n in data]}
        access.apply(doc, [(img.unit, img)], {}, declared={BASE + at[f]: v for f, v in (declared or {}).items()})
        if follow:
            access.apply(doc, [(img.unit, img)], {}, follow=True)
        if pad:
            access.pad(doc, [(img.unit, img)], {})
        return [(int(r['address']['address'], 16) - BASE, r['type'], r.get('accessed', False)) for r in doc['data']]

    def test_a_table_walked_to_an_end_pointer_is_words_over_its_whole_extent(self):
        build = [lui(T0, BASE >> 16), addiu(T1, T0, 0x120), addiu(T0, T0, 0x100)]
        items = [('label', 'f'), *build, ('label', 'loop'), i_type(0x23, T0, V0, 0), i_type(0x23, T0, V1, 4),
                 addiu(T0, T0, 8), ('bnez', T0, 'loop'), NOP, *ret()]
        self.assertEqual(self.rows(items, ['f'], [(0x100, 4)]), [(0x100, 'unsigned int[8]', True)])

    def test_a_walk_stops_at_text(self):
        items = [('label', 'f'), lui(T0, BASE >> 16), addiu(T0, T0, 0x100), ('label', 'loop'), i_type(0x23, T0, V0, 0),
                 addiu(T0, T0, 4), ('bnez', V0, 'loop'), NOP, *ret()]
        self.assertEqual(self.rows(items, ['f'], [(0x108, 4)], 'char'), [(0x100, 'unsigned int[2]', True), (0x108, 'char[4]', False)])

    def test_a_struct_prototype_types_fields_no_routine_reads(self):
        header = protos.Header('struct _S { unsigned int a; unsigned short b; unsigned short c; char *d; }; typedef struct _S S;')
        functions = [{'address': {'segment': 'seg', 'address': hex(BASE)}, 'prototype': 'void f(S *a0)'}]
        declared = {'f': protos.declared(functions, header)[BASE]}
        items = [('label', 'main'), lui(A0, BASE >> 16), ('jal', 'f'), addiu(A0, A0, 0x100), *ret(), ('label', 'f'), *ret()]
        self.assertEqual(self.rows(items, ['main', 'f'], [(0x100, 12)], declared=declared),
                         [(0x100, 'unsigned int', True), (0x104, 'unsigned short[2]', True), (0x108, 'unsigned int', True)])

    def test_zeros_nothing_reads_are_marked_as_padding(self):
        items = [('label', 'f'), *ret()]
        got = self.rows(items, ['f'], [(0x100, 8)], pad=True)
        self.assertIn((0x100, 'char[8]', False), got)

    def test_strings_too_short_for_a_row_follow_the_string_before_them(self):
        code, _ = assemble([('label', 'f'), *ret()])
        img = binary.Image(binary.Unit('seg', BASE, code.ljust(0x100, b'\0') + b'long\0\0\0\0A1\0\0', None))
        doc = {'functions': [{'address': {'segment': 'seg', 'address': hex(BASE)}, 'size': hex(len(code))}],
               'data': [{'address': {'segment': 'seg', 'address': hex(BASE + 0x100)}, 'size': '0x8', 'type': 'char[8]', 'name': 's', 'name_kind': 'placeholder'}]}
        access.pad(doc, [(img.unit, img)], {})
        self.assertEqual([(r['size'], r['type'], r.get('padding', False)) for r in doc['data']][-1], ('0x4', 'char[4]', False))

    def test_a_data_fact_keeps_its_reason(self):
        fact = {'segment': 'seg', 'address': hex(BASE), 'size': '0x4', 'type': 'char[4]', 'name': 'd', 'why': 'loaded with lbu'}
        self.assertEqual(protos.data_list([], ({}, [fact]), protos.Header(''))[0]['why'], 'loaded with lbu')

    def test_a_data_fact_can_say_its_bytes_are_accessed(self):
        fact = {'segment': 'seg', 'address': hex(BASE), 'size': '0x6', 'type': 'unsigned char[6]', 'name': 'd', 'accessed': True}
        self.assertTrue(protos.data_list([], protos.load(protos.dump('ab', {}, [fact])), protos.Header(''))[0]['accessed'])

    def test_a_pointer_kept_in_memory_types_what_it_leads_to(self):
        items = [('label', 'main'), lui(T0, BASE >> 16), addiu(T0, T0, 0x120), lui(T1, (BASE >> 16) + 1), i_type(0x2b, T1, T0, 0),
                 ('jal', 'f'), NOP, *ret(),
                 ('label', 'f'), lui(T1, (BASE >> 16) + 1), i_type(0x23, T1, T0, 0), i_type(0x25, T0, V0, 2), *ret()]
        self.assertIn((0x122, 'unsigned short', True), self.rows(items, ['main', 'f'], [(0x120, 8)], follow=True))

    def test_a_byte_row_read_through_an_argument_takes_the_fields_widths(self):
        items = [('label', 'main'), lui(A0, BASE >> 16), ('jal', 'f'), addiu(A0, A0, 0x100), *ret(),
                 ('label', 'f'), i_type(0x23, A0, V0, 0), i_type(0x25, A0, V1, 4), i_type(0x25, A0, V1, 6), *ret()]
        self.assertEqual(self.rows(items, ['main', 'f'], [(0x100, 12)]),
                         [(0x100, 'unsigned int', True), (0x104, 'unsigned short[2]', True), (0x108, 'unsigned char[4]', False)])

    def test_a_field_read_through_a_block_copy_types_what_was_copied(self):
        S0 = 16
        walk = lambda load, store, step, loop: [('label', loop), i_type(load, A0, T0, 0), i_type(store, A1, T0, 0), addiu(A0, A0, step),
                                                addiu(A1, A1, step), ('bnez', A2, loop), NOP]
        items = [('label', 'main'), lui(A0, BASE >> 16), ('jal', 'dup'), addiu(A0, A0, 0x100), i_type(0x23, V0, V1, 4), *ret(),
                 ('label', 'dup'), move(S0, A0), ('jal', 'alloc'), NOP, move(A1, V0), move(V1, V0), move(A0, S0),
                 move(S0, V1), ('jal', 'copy'), addiu(A2, 0, 8), *ret(move(V0, S0)),
                 ('label', 'alloc'), *ret(addiu(V0, 0, 64)),
                 ('label', 'copy'), *walk(0x24, 0x28, 1, 'bytes'), *walk(0x23, 0x2b, 4, 'words'), *ret()]
        self.assertEqual(self.rows(items, ['main', 'dup', 'alloc', 'copy'], [(0x100, 8)]),
                         [(0x100, 'unsigned char[4]', False), (0x104, 'unsigned int', True)])


class Writable(unittest.TestCase):
    """A data region is writable when a store resolves into it, read-only when none does and nothing hides one."""
    A, B, C = BASE + 0x100, BASE + 0x200, BASE + 0x300

    def refs(self, items):
        data, _ = assemble(items + [('label', 'f'), *ret()])
        img = binary.Image(binary.Unit('seg', BASE, data.ljust(0x400, b'\0'), None))
        return regions.gather(img, [binary.Func(0, len(data), (), (), frozenset(), {})])

    def test_a_resolved_store_makes_a_region_writable_and_a_load_does_not(self):
        r = self.refs([lui(T0, BASE >> 16), i_type(0x2b, T0, V0, 0x100), i_type(0x23, T0, V1, 0x200),
                       i_type(0x2a, T0, V0, 0x302), i_type(0x28, T0, V0, 0x3f0)])      # sw, lw, swl, sb
        got = [r.writable(a, n) for a, n in ((self.A, 4), (self.B, 4), (self.C, 4), (self.C + 0x10, 4), (self.C + 0xf0, 1),
                                             (self.C + 0xf1, 1))]
        self.assertEqual(got, [True, False, True, False, True, False])

    def test_a_pointer_that_leaves_the_scan_makes_a_table_unknown_but_not_a_string(self):
        build = [lui(T0, BASE >> 16), addiu(T0, T0, 0x100)]
        for what, items in (('passed to a call', [*build, move(A0, T0), ('jal', 'f'), NOP]),
                            ('stored to memory', [*build, i_type(0x2b, SP, T0, 8)]),
                            ('indexed by an unknown', [*build, T0 << 21 | V0 << 16 | T1 << 11 | 0x21, i_type(0x23, T1, V1, 0)]),
                            ('held past a branch target', [*build, ('bnez', V0, 'more'), NOP, ('label', 'more'), i_type(0x23, T0, V1, 0)])):
            r = self.refs(items)
            self.assertEqual((r.writable(self.A, 16), r.writable(self.A, 16, string=True)), (None, False), what)

    def test_a_store_wins_over_an_escape_and_the_data_list_leaves_unknown_out(self):
        r = self.refs([lui(T0, BASE >> 16), addiu(A1, T0, 0x100), addiu(A0, T0, 0x200), i_type(0x2b, T0, V0, 0x100), ('jal', 'f'), NOP])
        stats = [{'segment': 'seg', 'refs': r, 'regions': [{'address': a, 'size': 16, 'type': t, 'name': n} for a, t, n in
                                                          ((self.A, 'unsigned int', 'a'), (self.B, 'unsigned int', 'b'),
                                                           (self.C, 'char[16]', 'c'))]}]
        got = {d['name']: d.get('writable', 'unknown') for d in protos.data_list(stats, ({}, []), protos.Header(''))}
        self.assertEqual(got, {'a': True, 'b': 'unknown', 'c': False})


class WritableReach(unittest.TestCase):
    """A region a store can reach through $gp or through a pointer held in memory is not read-only."""
    GP, A = 28, BASE + 0x200

    def refs(self, body, tail=b''):
        """Gather a routine that builds $gp, then another that does not and runs body."""
        build = [lui(self.GP, BASE >> 16), addiu(self.GP, self.GP, 0), *ret()]       # gp = BASE
        words = [*build, *body, *ret()]
        raw = struct.pack('>%dI' % len(words), *words).ljust(0x200, b'\0') + b'\0' * 0x100 + tail
        img = binary.Image(binary.Unit('seg', BASE, raw, None))
        return regions.gather(img, [binary.Func(0, 4 * len(build), (), (), frozenset(), {}),
                                    binary.Func(4 * len(build), 4 * (len(words) - len(build)), (), (), frozenset(), {})])

    def test_a_store_relative_to_gp_resolves_into_the_region(self):
        r = self.refs([i_type(0x2b, self.GP, V0, 0x200)])
        self.assertEqual(r.writable(self.A, 4), True)

    def test_the_address_of_a_gp_relative_variable_passed_on_makes_it_unknown(self):
        r = self.refs([addiu(A0, self.GP, 0x200), 3 << 26 | (BASE >> 2) & 0x3ffffff, NOP])
        self.assertEqual(r.writable(self.A, 4), None)

    def test_a_pointer_the_data_holds_makes_its_target_unknown(self):
        r = self.refs([], tail=struct.pack('>I', self.A))
        self.assertEqual((r.writable(self.A, 4), r.writable(self.A, 4, string=True)), (None, False))
        self.assertEqual(r.writable(self.A + 0x40, 4), False)


class Publish(unittest.TestCase):
    """publish reads a facts file and a types header beside the corrections and writes the facts' outputs."""
    setUp, target, publish = (test_publish.PublishTests.__dict__[n] for n in ('setUp', 'target', 'publish'))

    def facts(self, t, extra, header='typedef unsigned int ULONG;\n'):
        fw = os.path.join(t, 'software', 'firmware')
        self.assertEqual(self.publish(t).returncode, 0)
        with open(os.path.join(fw, 'ip32', 'generated', 'blob.img.code.json')) as f:
            code = json.load(f)
        at = {x['name']: x['address'] for x in code['functions'] if 'name' in x}
        d = os.path.join(fw, 'ip32', 'corrections')
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, 'blob.img.facts.toml'), 'w') as f:
            f.write('sha256 = "%s"\n%s' % (hashlib.sha256(self.data).hexdigest(), extra(at)))
        with open(os.path.join(d, 'blob.img.types.h'), 'w') as f:
            f.write(header)
        return fw, at

    def routine(self, at, which, **kw):
        a = at[which]
        return '\n[[routine]]\nsegment = "%s"\naddress = "%s"\n' % (a['segment'], a['address']) + ''.join(
            '%s = "%s"\n' % kv for kv in kw.items())

    def test_facts_name_routines_type_them_and_write_the_header_and_held_out_files(self):
        t = self.target('a')
        fw, at = self.facts(t, lambda at: self.routine(at, 'beta', prototype='int beta(int x)', basis='source') +
                            self.routine(at, 'gamma_leaf', name='make_constant', prototype='int make_constant(void)'))
        self.assertEqual(self.publish(t).returncode, 0)
        gen = os.path.join(fw, 'ip32', 'generated')
        with open(os.path.join(gen, 'blob.img.code.json')) as f:
            code = json.load(f)
        with open(os.path.join(gen, 'blob.img.heldout.json')) as f:
            held = json.load(f)
        shown = {x['name']: x.get('prototype') for x in code['functions'] if 'name' in x}
        self.assertEqual(shown['make_constant'], 'int make_constant(void)')
        with open(os.path.join(fw, 'ip32', 'generated', 'blob.img.code.json')) as f:
            basis = {x['name']: x.get('prototype_basis') for x in json.load(f)['functions']}
        self.assertEqual(basis['make_constant'], 'binary')     # a facts row that names no basis
        self.assertEqual({x['name']: x['name_kind'] for x in code['functions'] if x.get('name') in ('make_constant', 'beta')},
                         {'make_constant': 'own', 'beta': 'working-label'})
        beta = at['beta']['address']
        if protos.held_out(at['beta']['segment'], beta):
            self.assertEqual((shown['beta'], [h['name'] for h in held]), (None, ['beta']))
        else:
            self.assertEqual((shown['beta'], held), ('int beta(int x)', []))
        self.assertIn('ULONG', open(os.path.join(gen, 'blob.img.types.h')).read())
        self.assertIsInstance(code['data'], list)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(['validate', os.path.join(gen, 'blob.img.code.json')]), 0)

    def test_a_facts_row_with_an_empty_name_withdraws_the_name(self):
        t = self.target('a')
        fw, at = self.facts(t, lambda at: self.routine(at, 'gamma_leaf', name=''))
        self.assertEqual(self.publish(t).returncode, 0)
        with open(os.path.join(fw, 'ip32', 'generated', 'blob.img.code.json')) as f:
            row = {x['address']['address']: x for x in json.load(f)['functions']}[at['gamma_leaf']['address']]
        number = int(at['gamma_leaf']['address'], 16)
        self.assertEqual((row['name'], row['name_kind'], row['method']), ('fn_%x' % number, 'placeholder', 'address'))
        self.assertIn(' unnamed_%x(' % number, row['prototype'])

    def test_a_facts_row_naming_what_the_matcher_guessed_still_applies(self):
        t = self.target('a')
        fw, at = self.facts(t, lambda at: self.routine(at, 'beta', name='beta'))
        self.assertEqual(self.publish(t).returncode, 0)
        with open(os.path.join(fw, 'ip32', 'generated', 'blob.img.code.json')) as f:
            row = {x['address']['address']: x for x in json.load(f)['functions']}[at['beta']['address']]
        self.assertEqual((row['name'], row['method'], row['confidence']), ('beta', 'facts', 100))

    def test_a_type_a_device_reads_is_laid_out_in_the_code_file(self):
        row = '\n[[type]]\ntype = "struct cmd"\naccess = "device-read"\ngrade = "established"\nwhy = "the chip fetches it"\n'
        t = self.target('a')
        fw, _ = self.facts(t, lambda at: row)
        corr = os.path.join(fw, 'ip32', 'corrections', 'blob.img.types.h')
        with open(corr, 'a', encoding='utf-8') as f:
            f.write('struct cmd { unsigned char op; unsigned char pad[2]; unsigned int addr; unsigned short len; };\n')
        r = self.publish(t)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(fw, 'ip32', 'generated', 'blob.img.code.json')) as f:
            got, = json.load(f)['types']
        self.assertEqual((got['access'], got['size']), ('device-read', '0xc'))
        self.assertEqual([(x['name'], x['offset'], x['width'], x['count']) for x in got['fields']],
                         [('op', '0x0', 1, 1), ('pad', '0x1', 1, 2), ('addr', '0x4', 4, 1), ('len', '0x8', 2, 1)])

    def test_a_host_only_type_lists_the_fields_of_the_structs_nested_in_it(self):
        header = protos.Header('struct in { unsigned int a; unsigned char b; };\n'
                               'struct out { unsigned char tag; struct in one; struct in *next; };\n')
        got, = protos.typed([{'type': 'struct out', 'access': 'host', 'grade': 'inferred', 'why': 'w'}], header)
        self.assertEqual(got['size'], '0x10')
        self.assertEqual([(x['name'], x['offset'], x['width']) for x in got['fields']],
                         [('tag', '0x0', 1), ('one.a', '0x4', 4), ('one.b', '0x8', 1), ('next', '0xc', 4)])

    def test_a_type_that_lives_in_the_flash_part_is_accepted(self):
        row, = protos.load_types('[[type]]\ntype = "struct hdr"\naccess = "flash"\ngrade = "inferred"\nwhy = "w"\n')
        got, = protos.typed([row], protos.Header('struct hdr { unsigned int magic; unsigned char name[4]; };\n'))
        self.assertEqual((got['access'], [x['width'] for x in got['fields']]), ('flash', [4, 1]))

    def test_a_type_row_that_cannot_be_laid_out_or_has_an_unknown_access_is_refused(self):
        rows = [{'type': 'struct gone', 'access': 'device-read', 'grade': 'inferred', 'why': 'w'}]
        with self.assertRaises(protos.FactsError):
            protos.typed(rows, protos.Header(''))
        with self.assertRaises(protos.FactsError):
            protos.load_types('[[type]]\ntype = "struct gone"\naccess = "dma"\ngrade = "inferred"\nwhy = "w"\n')

    def test_a_draft_keeps_the_facts_it_is_given_and_adds_source_prototypes(self):
        t = self.target('a')
        fw, at = self.facts(t, lambda at: self.routine(at, 'gamma_leaf', name='make_constant', why='returns a constant'))
        self.assertEqual(self.publish(t).returncode, 0)
        gen, corr = os.path.join(fw, 'ip32', 'generated'), os.path.join(fw, 'ip32', 'corrections')
        image, out = os.path.join(t, 'blob.img'), os.path.join(t, 'draft.toml')
        with open(image, 'wb') as f:
            f.write(self.data)
        argv = ['protos', image, '--map', os.path.join(gen, 'blob.img.code.json'), '--facts', os.path.join(corr, 'blob.img.facts.toml'),
                '--types', os.path.join(corr, 'blob.img.types.h'), '--source', self.src.root, '--draft', out]
        with contextlib.redirect_stderr(io.StringIO()):
            cli.main(argv)
        with open(out, encoding='utf-8') as f:
            got = protos.load(f.read(), hashlib.sha256(self.data).hexdigest())[0]
        row = got[(at['gamma_leaf']['segment'], int(at['gamma_leaf']['address'], 16))]
        self.assertEqual((row['name'], row['why']), ('make_constant', 'returns a constant'))
        self.assertTrue(any(r.get('basis') == 'source' for r in got.values()))

    def test_a_prototype_the_instructions_contradict_stops_the_publish(self):
        t = self.target('a')
        self.facts(t, lambda at: self.routine(at, 'alpha', prototype='int alpha(...)'))
        r = self.publish(t)
        self.assertEqual(r.returncode, 1)
        self.assertIn('contradict', r.stderr)

    def test_a_void_that_a_caller_reads_the_result_of_is_overridden_and_recorded(self):
        t = self.target('a')
        fw, at = self.facts(t, lambda at: self.routine(at, 'gamma_leaf', prototype='void gamma_leaf(void)', basis='source'))
        self.assertEqual(self.publish(t).returncode, 0)
        gen = os.path.join(fw, 'ip32', 'generated')
        with open(os.path.join(gen, 'blob.img.code.json')) as f:
            shown = {x['name']: x.get('prototype') for x in json.load(f)['functions'] if 'name' in x}
        with open(os.path.join(gen, 'blob.img.prototype-findings.json')) as f:
            found = json.load(f)
        self.assertEqual(shown['gamma_leaf'], 'undefined4 gamma_leaf(void)')
        self.assertEqual([(e['name'], e['derived'], e['source']) for e in found], [('gamma_leaf', 'undefined4 gamma_leaf(void)', 'void gamma_leaf(void)')])
        with open(os.path.join(gen, 'blob.img.types.h')) as f:
            self.assertIn('typedef unsigned int undefined4;', f.read())

    def test_an_added_entry_is_applied_by_the_corrections(self):
        data, at = assemble([('label', 'main'), *push(), *pop(), ('label', 'lone'), *push(), addiu(V0, 0, 3), *pop()])
        img = binary.Image(binary.Unit('seg', BASE, data, None))
        funcs = binary.analyse(img, [0])
        got = corrections.apply(img, funcs, [('add', {'segment': 'seg', 'address': hex(BASE + at['lone'])})], 'seg')
        self.assertEqual([f.start for f in got], [0, at['lone']])
        for bad in ({'address': hex(BASE + 4)}, {'address': hex(BASE + at['lone']), 'size': '0x4000'}):
            with self.assertRaises(corrections.CorrectionError):
                corrections.apply(img, funcs, [('add', dict({'segment': 'seg'}, **bad))], 'seg')


class Longs(unittest.TestCase):
    def test_a_32_bit_arcs_long_is_reported_and_a_long_one_is_not(self):
        self.assertEqual(protos.narrow_longs('typedef int LONG;\ntypedef unsigned int ULONG;\ntypedef unsigned int u_int;\n'), ['LONG', 'ULONG'])
        self.assertEqual(protos.narrow_longs('typedef long LONG;\ntypedef unsigned long ULONG;\n'), [])

if __name__ == '__main__':
    unittest.main()

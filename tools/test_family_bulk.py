#!/usr/bin/env python3
"""Tests of the bulk family entries (_family_bulk.py) and the hardware guard, on synthetic rows.

Needs no root/ and no pyelftools. Run from the repository root: python3 tools/test_family_bulk.py
"""
import contextlib
import io
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _family_bulk as bulk  # noqa: E402
import inventory_grade as grade  # noqa: E402
import test_inventory_status as tis  # noqa: E402
from inventory_grade import RANK, put_status, role_cap  # noqa: E402

LIB = '6.5/lib/libc.so.1'
OTHER = '6.5/usr/cpu/IP27boot/os.a(str.o)'
BLOCK = """admit: binary, hash
binaries: */lib/libc.so.1
members: str*, mem*
read: strcpy in 6.5/lib/libc.so.1 at 0x1000; strlen in 6.5/lib/libc.so.1 at 0x1040; strcmp in 6.5/lib/libc.so.1 at 0x1080;
  strchr in 6.5/lib/libc.so.1 at 0x10c0; memcpy in 6.5/lib/libc.so.1 at 0x1100
cite: strcpy(3C), strlen(3C), POSIX.1 string.h
role: Standard C library string and memory routines, behaviour as the published manual pages state; no hardware access.""".split('\n')


def row(name, binary=LIB, addr=0x1000, sha=None, **kw):
    r = {'binary': binary, 'name': name, 'address': '0x%x' % addr, 'size': 64, 'code_sha': sha or 'h_' + name,
         'scope': 'in', 'rejected': '', '_unknown': False, '_out': False, 'status': 'undocumented'}
    r.update(kw)
    return r


def libc_rows():
    names = ['strcpy', 'strlen', 'strcmp', 'strchr', 'memcpy', 'strtok', 'memset']
    return [row(n, addr=0x1000 + 0x40 * i) for i, n in enumerate(names)]


def parsed(*drop, **change):
    lines = [ln for ln in BLOCK if not any(ln.startswith(k + ':') for k in drop + tuple(change))]
    lines += ['%s: %s' % (k, v) for k, v in change.items()]
    return bulk.parse(lines)


def credited(fam, rows, copies=None, tables=None):
    fam.where, fam.ref, fam.section = 'page.md:1', 'page.md#libc', 'libc'
    return bulk.credit(fam, rows, copies or {}, bulk.hardware_refs(tables or {}))


class Parse(unittest.TestCase):
    def test_a_complete_block_parses(self):
        b, problems = parsed()
        self.assertEqual(problems, [])
        self.assertEqual((b.admit, b.binaries, b.members, len(b.reads)),
                         (['binary', 'hash'], ['*/lib/libc.so.1'], ['str*', 'mem*'], 5))
        self.assertEqual(b.reads[0], ('strcpy', LIB, 0x1000))

    def test_is_bulk_means_an_admit_line(self):
        self.assertTrue(bulk.is_bulk(BLOCK))
        self.assertFalse(bulk.is_bulk([ln for ln in BLOCK if not ln.startswith('admit')]))

    def test_each_required_key(self):
        for key in ('admit', 'members', 'role'):
            self.assertEqual(parsed(key)[1], ['no "%s" line' % key])

    def test_binary_admission_needs_a_claim_and_a_claim_needs_binary_admission(self):
        self.assertIn('a "binaries" line', parsed('binaries')[1][0])
        self.assertIn('claims nothing', parsed(admit='hash')[1][0])

    def test_hash_admission_needs_read_routines(self):
        _b, problems = bulk.parse(['admit: hash', 'members: str*', BLOCK[-1]])
        self.assertIn('a "read" line', problems[0])

    def test_a_glob_of_wildcards_alone_is_refused(self):
        self.assertIn('"members" has a glob of wildcards alone', parsed(members='*')[1][0])
        self.assertIn('"binaries" has a glob of wildcards alone', parsed(binaries='*')[1][0])

    def test_a_malformed_read_and_an_unknown_admit_are_named(self):
        self.assertIn('read "strcpy 0x10" is not NAME in BINARY at 0xADDR', parsed(read='strcpy 0x10')[1][0])
        self.assertIn('admit "name" is not one of', parsed(admit='binary, name')[1][0])

    def test_the_byte_family_keys_are_not_bulk_keys(self):
        self.assertIn('unknown key "match"', bulk.parse(BLOCK + ['match: 8c 19 .. ..'])[1][0])

    def test_no_software_dependency_is_not_available(self):
        _b, problems = parsed(role='No shipped software or published source reads this; the routines compute things.')
        self.assertIn('cannot take no-software-dependency', problems[0])

    def test_a_short_role_credits_nothing(self):
        self.assertIn('fewer than 8 words', parsed(role='String routines.')[1][0])

    def test_the_page_review_rule_has_the_last_word(self):
        _b, problems = bulk.parse(BLOCK, lambda text: 'needs a review')
        self.assertEqual(problems, ['needs a review'])

    def test_a_vague_glob_or_citation_is_refused(self):
        for members in ('*_*', '_*', 'a*', '__*', 'str*, *'):
            self.assertIn('literal prefix', ' '.join(parsed(members=members)[1]), members)
        for binaries in ('*/*', '*.o', '*/lib/*', '*/unix.IP27, *'):
            self.assertTrue(parsed(binaries=binaries)[1], binaries)
        self.assertIn('needs a path component', parsed(binaries='*/*')[1][0])
        self.assertIn('names no document', parsed(cite='strlen')[1][0])
        for cite in ('strlen(3C)', '007-0701-100', 'POSIX.1 string.h'):
            self.assertIsNotNone(parsed(cite=cite)[0], cite)

    def test_a_precise_glob_is_accepted(self):
        self.assertIsNotNone(parsed(members='str*, vn_*, __div*, strlen', binaries='*/libc.so.1, *sgi.a(libc_src.o)')[0])


class Grade(unittest.TestCase):
    NAMES = {'strlen', 'strcpy', 'strcmp', 'strchr', 'memcpy', 'strtok'}

    def test_grade_needs_a_citation_and_distinct_members_read(self):
        b = parsed()[0]
        self.assertEqual(b.grade(self.NAMES), 'understood')
        b.cite = ''
        self.assertEqual(b.grade(self.NAMES), 'located')
        b.cite, b.reads = 'x(3C)', b.reads[:4]
        self.assertEqual((b.grade(self.NAMES), b.grade(set(list(self.NAMES)[:4]))), ('located', 'understood'))

    def test_one_routine_read_in_five_builds_is_one_member_read(self):
        reads = '; '.join('strlen in 6.%d/lib/libc.so.1 at 0x1000' % n for n in range(5))
        fam = parsed(read=reads, binaries='*/libc.so.1')[0]
        rows = [row('strlen', binary='6.%d/lib/libc.so.1' % n, sha='h%d' % n) for n in range(5)]
        rows += [row(n, addr=0x2000 + 0x40 * i) for i, n in enumerate(('strcpy', 'strcmp', 'strchr', 'memcpy'))]
        got, problems = credited(fam, rows)
        self.assertEqual(problems, [])
        self.assertEqual({x['grade'] for x in got}, {'located'})
        fam = parsed(read=reads + '; strcpy in %s at 0x2000' % LIB, binaries='*/libc.so.1')[0]
        self.assertEqual({x['grade'] for x in credited(fam, rows)[0]}, {'located'})

    def test_a_hedged_role_caps_at_located(self):
        roles = ['Role (from name): standard C string routines that scan caller memory byte by byte with no hardware.',
                 'Standard C string routines that scan caller memory byte by byte with no hardware access. Unverified.',
                 'Presumably standard C string routines that scan caller memory byte by byte with no hardware access.',
                 'Standard C string routines whose role is unknown beyond scanning caller memory byte by byte.']
        for role in roles:
            b, problems = bulk.parse([ln for ln in BLOCK if not ln.startswith('role')] + ['role: ' + role], None,
                                     role_cap)
            self.assertEqual(problems, [])
            self.assertTrue(b.hedged, role)
            self.assertEqual(b.grade({'strlen'}), 'located', role)
        plain, _p = bulk.parse(BLOCK, None, role_cap)
        self.assertEqual((plain.hedged, plain.grade(self.NAMES)), ('', 'understood'))


class Admission(unittest.TestCase):
    def setUp(self):
        self.fam = parsed()[0]

    def names(self, results, ok=True):
        return sorted(x['row']['name'] for x in results if x['ok'] == ok)

    def test_members_in_a_claimed_binary_are_credited_with_the_entry_grade(self):
        got, problems = credited(self.fam, libc_rows() + [row('printf', addr=0x2000)])
        self.assertEqual(problems, [])
        self.assertEqual(self.names(got), ['memcpy', 'memset', 'strchr', 'strcmp', 'strcpy', 'strlen', 'strtok'])
        self.assertEqual({(x['grade'], x['by']) for x in got}, {('understood', 'binary'), ('understood', 'binary+hash')})

    def test_a_name_alone_admits_nothing(self):
        stray = row('strdup', binary='6.5/usr/bin/other', addr=0x500)
        self.assertEqual(self.names(credited(self.fam, libc_rows() + [stray])[0]).count('strdup'), 0)

    def test_the_same_code_in_another_binary_is_admitted_by_hash(self):
        same = row('strcpy', binary=OTHER, addr=0x30, sha='h_strcpy')
        diff = row('strlen', binary=OTHER, addr=0x70, sha='someone else')
        got = credited(self.fam, libc_rows() + [same, diff])[0]
        extra = [(x['row']['binary'], x['row']['name'], x['by']) for x in got if x['row']['binary'] == OTHER]
        self.assertEqual(extra, [(OTHER, 'strcpy', 'hash')])

    def test_a_row_in_both_ways_says_so(self):
        got = credited(self.fam, libc_rows())[0]
        self.assertEqual({x['by'] for x in got if x['row']['name'] in ('strcpy', 'strlen')}, {'binary+hash'})

    def test_a_byte_identical_copy_label_is_claimed_too(self):
        rows = [row(n, binary='6.5/usr/lib/libc.so.1', addr=a) for n, a in
                (('strcpy', 0x1000), ('strlen', 0x1040), ('strcmp', 0x1080), ('strchr', 0x10c0), ('memcpy', 0x1100))]
        self.fam.binaries = ['*/lib32/libc.so.1']
        self.fam.reads = [(n, '6.5/lib32/libc.so.1', a) for n, _b, a in self.fam.reads]
        got, problems = credited(self.fam, rows, {'6.5/usr/lib/libc.so.1': ['6.5/lib32/libc.so.1']})
        self.assertEqual((problems, len(got)), ([], 5))

    def test_a_row_out_of_scope_is_credited_like_any_other_so_widening_the_scope_needs_no_rewrite(self):
        got = credited(self.fam, libc_rows() + [row('strfoo', addr=0x3000, _out=True)])[0]
        self.assertIn('strfoo', self.names(got))

    def test_a_row_with_no_address_is_refused(self):
        rows = libc_rows() + [row('strbar', addr=0x3040, rejected='address-unknown', _unknown=True)]
        self.assertEqual(self.names(credited(self.fam, rows)[0], ok=False), ['strbar'])

    def test_an_ambiguous_name_is_refused_not_credited(self):
        rows = libc_rows() + [row('strdup', addr=0x3000, rejected='multi-unit', _multi=True)]
        got = credited(self.fam, rows)[0]
        self.assertEqual(self.names(got, ok=False), ['strdup'])
        self.assertIn('ambiguous', [x for x in got if not x['ok']][0]['why'])


class Guard(unittest.TestCase):
    def setUp(self):
        self.fam = parsed()[0]
        self.rows = libc_rows()

    def refused(self, rows, tables=None):
        got, problems = credited(self.fam, rows, tables=tables)
        return sorted(x['row']['name'] for x in got if not x['ok']), [x['why'] for x in got if not x['ok']], problems

    def test_a_routine_that_touches_a_register_window_is_never_credited(self):
        self.rows[5]['_touch'] = True            # strtok
        names, why, _p = self.refused(self.rows)
        self.assertEqual(names, ['strtok'])
        self.assertIn('register window', why[0])

    def test_a_routine_listed_against_a_register_offset_is_never_credited(self):
        mmio = [{'window': 'W', 'offset': '0x8', 'functions': 'memset;+3 more', 'example': ''}]
        self.assertEqual(self.refused(self.rows, {'mmio': mmio})[0], ['memset'])

    def test_the_routine_an_example_names_is_never_credited_even_when_the_list_was_cut_short(self):
        mmio = [{'functions': 'a;b;c;d;e;f;+2 more', 'example': LIB + ':strtok'}]
        self.assertEqual(self.refused(self.rows, {'mmio': mmio})[0], ['strtok'])

    def test_the_cut_short_tail_of_a_function_list_is_not_a_name(self):
        tables = {'mmio': [{'functions': 'a;b;c;d;e;f;+12 more', 'example': 'x/y:a'}, {'functions': 'g;+1 more'},
                           {'functions': 'h'}, {'functions': '+3 more'}]}
        pairs, names = bulk.hardware_refs(tables)
        self.assertEqual((pairs, names), ({('x/y', 'a')}, set('abcdefgh')))

    def test_an_ioctl_handler_and_a_token_name_are_never_credited(self):
        tables = {'ioctls': [{'handler': 'strcmp', '_names': ['strcmp'], 'senders': 'strchr;memcpy', 'example': ''}],
                  'tokens': [{'_names': ['memset'], 'example': ''}]}
        self.assertEqual(self.refused(self.rows, tables)[0], ['memcpy', 'memset', 'strchr', 'strcmp'])

    def test_a_routine_the_entry_read_cannot_be_hardware(self):
        self.rows[0]['_touch'] = True            # strcpy, which the block says it read
        _n, _w, problems = self.refused(self.rows)
        self.assertIn('read strcpy touches a register window', problems[0])

    def test_a_read_that_names_no_such_row_stops_the_run(self):
        self.fam.reads[1] = ('strlen', LIB, 0x9999)
        self.assertIn('read strlen in %s at 0x9999 is not' % LIB, self.refused(self.rows)[2][0])

    def test_a_read_outside_the_claimed_binaries_stops_the_run(self):
        rows = libc_rows()
        rows[1]['binary'] = '6.5/usr/bin/other'
        self.fam.reads[1] = ('strlen', '6.5/usr/bin/other', 0x1040)
        self.assertIn('read strlen is not in a claimed binary', self.refused(rows)[2][0])

    def test_an_entry_that_admits_nothing_stops_the_run(self):
        self.assertIn('no function row is admitted', credited(self.fam, [row('zzz')])[1][-1])


class Apply(unittest.TestCase):
    def grade(self, status):
        fam = parsed()[0]
        rows = libc_rows()
        for r in rows:
            r['status'] = status
        got, _p = credited(fam, rows)
        bulk.apply(got, put_status, RANK)
        return {r['status'] for r in rows}

    def test_it_lifts_a_row_and_never_lowers_or_replaces_a_better_one(self):
        self.assertEqual(self.grade('undocumented'), {'understood'})
        self.assertEqual(self.grade('located'), {'understood'})
        self.assertEqual(self.grade('understood'), {'understood'})

    def test_it_leaves_a_no_software_dependency_row_alone(self):
        self.assertEqual(self.grade('no-software-dependency'), {'no-software-dependency'})

    def test_a_located_entry_does_not_replace_an_understood_row(self):
        fam = parsed(cite='')[0]
        rows = libc_rows()
        rows[0]['status'], rows[1]['status'] = 'understood', 'located'
        got, _p = credited(fam, rows)
        bulk.apply(got, put_status, RANK)
        self.assertEqual([r['status'] for r in rows[:3]], ['understood', 'located', 'located'])


class InWorkspace(tis.Workspace):
    """The status step end to end on a committed checklist whose binaries have no root/."""
    PAGE = ('# Libc\n\n## String routines\n\n```family\n' + '\n'.join(
        ['admit: binary', 'binaries: usr/lib/crm.o', 'members: crm*',
         'read: crmA in usr/lib/crm.o at 0x1000; crmB in usr/lib/crm.o at 0x1040; crmC in usr/lib/crm.o at 0x1080',
         'cite: crm(3C), POSIX.1 string.h',
         'role: Checksum helper routines, behaviour as the manual pages state, with no hardware access.']) + '\n```\n')

    def rows(self, **touch):
        out = []
        for n, a in (('crmA', 0x1000), ('crmB', 0x1040), ('crmC', 0x1080), ('crmD', 0x10c0)):
            r = tis.frow(n, a)
            if n in touch:
                r['_touch'] = True
            out.append(r)
        return out

    def setUp(self):
        super().setUp()
        self.write('software/k/page.md', self.PAGE)
        self.write_checklist(functions=self.rows(crmD=True))

    def statuses(self):
        t = json.loads(self.read('generated/inventory/summary.json'))['tables']
        return next(r for r in t if r['table'] == 'functions')

    def test_the_entry_credits_its_members_and_the_guard_keeps_the_touching_one_out(self):
        self.assertEqual(self.status()[0], 0)
        f = self.statuses()
        self.assertEqual((f['grades']['located'], f['grades']['understood']), (0, 3))
        fam = [json.loads(ln) for ln in self.read('generated/inventory/families.jsonl').splitlines()]
        self.assertEqual([(r['name'], r['result'], r['grade']) for r in fam],
                         [('crmA', 'ok', 'understood'), ('crmB', 'ok', 'understood'), ('crmC', 'ok', 'understood'),
                          ('crmD', 'refused', 'understood')])
        self.assertIn('register window', fam[3]['detail'])
        self.assertIn('Bulk family entries credit 3 function rows', self.read('COVERAGE.md'))

    def test_a_family_that_read_too_few_members_credits_located(self):
        self.write('software/k/page.md', self.PAGE.replace('; crmC in usr/lib/crm.o at 0x1080', ''))
        self.assertEqual(self.status()[0], 0)
        self.assertEqual(self.statuses()['grades']['located'], 3)

    def test_a_family_that_cites_nothing_credits_located(self):
        self.write('software/k/page.md', self.PAGE.replace('cite: crm(3C), POSIX.1 string.h\n', ''))
        self.assertEqual(self.status()[0], 0)
        self.assertEqual(self.statuses()['grades']['located'], 3)

    def test_editing_the_block_does_not_make_the_checklist_stale(self):
        self.assertEqual(self.status()[0], 0)
        self.write('software/k/page.md', self.PAGE.replace('members: crm*', 'members: crm[A-C]'))
        self.assertEqual(self.status()[0], 0)
        self.assertEqual(self.statuses()['grades']['understood'], 3)

    def run_status(self):
        with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()):
            grade.cmd_status(self.repo, self.args())
        return err.getvalue()

    def test_a_config_with_no_windows_is_warned_about_and_one_with_windows_is_not(self):
        self.assertIn('declares none', self.run_status())
        self.cfg['windows'] = [{'name': 'W', 'size': '0x100', 'physical': '0x1000'}]
        self.write('tools/config/inventory-config.json', json.dumps(self.cfg))
        self.write_checklist(functions=self.rows(crmD=True))
        self.assertNotIn('declares none', self.run_status())

    def test_a_bad_bulk_block_stops_the_run(self):
        self.write('software/k/page.md', self.PAGE.replace('admit: binary', 'admit: binary, name'))
        with self.assertRaises(SystemExit) as ex:
            self.status()
        self.assertIn('admit "name" is not one of', str(ex.exception))

    def test_a_family_whose_read_is_not_a_row_stops_the_run(self):
        self.write('software/k/page.md', self.PAGE.replace('0x1040', '0x1041'))
        with self.assertRaises(SystemExit) as ex:
            self.status()
        self.assertIn('crmB in usr/lib/crm.o at 0x1041 is not', str(ex.exception))

    def test_a_byte_family_and_a_bulk_family_share_one_page(self):
        page = self.PAGE + '\n```family\nbinaries: usr/lib/crm.o\nmembers: crmZ*\nshape: s\nvaries: v\nrole: r\n```\n'
        self.write('software/k/page.md', page)
        with self.assertRaises(SystemExit) as ex:
            self.status()
        self.assertIn('no "match" line', str(ex.exception))


if __name__ == '__main__':
    unittest.main()

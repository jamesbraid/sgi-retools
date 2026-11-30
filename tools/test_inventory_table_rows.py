"""A table row is credited to the item in its subject cell, not counted against the line cap as a whole."""

import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import inventory_grade as grade  # noqa: E402

REG_HEAD = ['offset', 'name', 'access seen in irix', 'grade']
SOURCED = ('| `+0x6a064` | `GE7_LOAD_UCODE` | write: fifth word of each GE7 microcode record; read back masked '
           'with `0x03dfffff` | established (`Gr2DownloadGE7`) |')
UNSOURCED = ('| `+0x6a048` | `FIN1` (ide: Finish Flag 1) | write 0 by the diagnostic program, the 4.0.5G PROM '
             'and the R3000 Indigo PROM before a pixel DMA; clears status bit 2 | established [binary] |')
NAME_ONLY = '| `+0x6a05c` | `FIFO_FULL` | | established |'
BIN_HEAD = ['file', 'what it holds', 'grade']
BIG_ROW = ('| `hq2.bin` | HQ2 microcode: magic half-word `0x965e`, then header words `0x1c, 0xe0, 0x8cc, 0x4, 0xfc`. '
           'The loader (`Gr2DownloadHQ2`, at 0xeac) copies 16 words from image offset 0xfc into the jump table '
           'and then the records. | established |')
LIST_ROW = ('| `PassBlendFunc`, `EnableBlendFunc`, `PassLogicOp`, `EnableLogicOp` | the core stores the blend mode '
            'and the logic op in the context before each draw | established (`__glExpPassBlend`) |')

MMIO_HEAD = ['offset', 'name', 'width', 'access', 'rating', 'notes']
HEART_ROW = ('| `0x80` | STATUS | 8 | r | established | Bits 3:0 are the widget number HEART answers to (passed to the '
             'widget registration in `heart_startup` at 0xa80000002003ee44); bits 10:8 are `TRITON`, `R4K` and '
             '`BIG_ENDIAN` in the public header; `symmon.IP30` tests the first two (`andi 0x600`). |')
READERS_ROW = ('| `0x220048` | `MD_SLOTID_USTAT` | 8 | r | inferred | Slot identification: `get_my_slotid`, '
               '`get_node_slotid` and `sn0drv_ioctl` read it; the PROM reads it in a routine at 0x1fc5aa80. |')
EFFECT_ROW = READERS_ROW.replace('Slot identification:', 'Slot identification: stores the slot number in bits 7:0 and')
FAMILY_ROW = ('| `FOO_FN` | see also `a_one`, `b_two`, `c_three`, `d_four`, `e_five`, `f_six`, `g_seven`, `h_eight`, '
              '`i_nine`, `j_ten`, `k_eleven`, `l_twelve` for the rest of the family in ml/foo.c | established '
              '(`zeta_six`) |')


def keys(row, head):
    return frozenset(grade.unit_keys(grade.row_subject(row, head)))


class TableRows(unittest.TestCase):
    def index(self, doc):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root)
        with open(os.path.join(root, 'page.md'), 'w') as f:
            f.write(doc)
        return grade.DocIndex(root, {'docs': {'prose': ['page.md'], 'index': [], 'skip': []}})

    def table(self, head, *rows):
        cols = len(head)
        return '\n'.join(['| ' + ' | '.join(head) + ' |', '|' + '---|' * cols] + list(rows)) + '\n'

    def status(self, doc, *values):
        docs = self.index(doc)
        return docs.best(docs.value_hits(list(values)))[0]

    def test_a_routine_in_the_grade_cell_is_the_citation(self):
        self.assertEqual(grade.classify(SOURCED, keys(SOURCED, REG_HEAD), REG_HEAD)[0], 'understood')
        self.assertEqual(self.status(self.table(REG_HEAD, SOURCED), 0x6a064), 'understood')

    def test_a_row_whose_cells_cite_nothing_stays_below_done(self):
        self.assertEqual(grade.classify(UNSOURCED, keys(UNSOURCED, REG_HEAD), REG_HEAD)[0], 'named-only')

    def test_a_routine_in_a_cell_with_no_grade_or_source_heading_is_not_a_citation(self):
        head = ['offset', 'name', 'access seen in irix', 'note']
        self.assertEqual(grade.classify(SOURCED, keys(SOURCED, head), head)[0], 'named-only')

    def test_a_register_or_constant_in_the_grade_cell_is_not_the_citation(self):
        for cited in ('`MD_SLOTID_USTAT`', '`DIAG_FINISH2`', '`R4K`'):
            row = SOURCED.replace('`Gr2DownloadGE7`', cited)
            self.assertEqual(grade.classify(row, keys(row, REG_HEAD), REG_HEAD)[0], 'named-only', cited)

    def test_a_routine_the_grade_cell_compares_to_is_not_the_citation(self):
        row = SOURCED.replace('established (`Gr2DownloadGE7`)', 'inferred, like `Gr2DownloadGE6`')
        self.assertEqual(grade.classify(row, keys(row, REG_HEAD), REG_HEAD)[0], 'named-only')

    def test_a_routine_in_a_column_that_only_contains_a_grade_word_is_not_the_citation(self):
        head = ['offset', 'name', 'access seen in irix', 'operating mode']
        self.assertEqual(grade.classify(SOURCED, keys(SOURCED, head), head)[0], 'named-only')

    def test_every_name_in_a_run_after_a_comparison_is_skipped(self):
        for cell in ('inferred, like `Gr2DownloadGE6` and `Gr2DownloadGE5`',
                     'inferred, unlike `Gr2DownloadGE6`, `Gr2DownloadGE5`',
                     'inferred, cf. `Gr2DownloadGE6` or `Gr2DownloadGE5`',
                     'inferred, same as `Gr2DownloadGE6`, then `Gr2DownloadGE5`',
                     'inferred, not `Gr2DownloadGE6` (0x10), `Gr2DownloadGE5`'):
            row = SOURCED.replace('established (`Gr2DownloadGE7`)', cell)
            with self.subTest(cell):
                self.assertEqual(grade.classify(row, keys(row, REG_HEAD), REG_HEAD)[0], 'named-only')

    def test_a_routine_written_with_call_parentheses_in_the_grade_cell_is_the_citation(self):
        row = SOURCED.replace('(`Gr2DownloadGE7`)', '(`Gr2DownloadGE7()`)')
        self.assertEqual(grade.classify(row, keys(row, REG_HEAD), REG_HEAD)[0], 'understood')

    def test_a_row_that_only_names_the_register_is_not_credited(self):
        self.assertEqual(grade.classify(NAME_ONLY, keys(NAME_ONLY, REG_HEAD), REG_HEAD)[0], 'named-only')
        self.assertEqual(self.status(self.table(REG_HEAD, NAME_ONLY), 0x6a05c), 'named-only')

    def test_a_row_stating_many_values_is_credited_to_its_one_subject(self):
        keys_ = keys(BIG_ROW, BIN_HEAD)
        self.assertEqual(grade.classify(BIG_ROW, keys_, BIN_HEAD)[0], 'understood')
        docs = self.index(self.table(BIN_HEAD, BIG_ROW))
        self.assertEqual(docs.by_name('hq2.bin')[0], 'understood')

    def test_a_row_whose_subject_cell_lists_several_items_credits_none(self):
        docs = self.index(self.table(['routines', 'what they do', 'grade'], LIST_ROW))
        self.assertEqual(docs.by_name('PassBlendFunc')[0], 'named-only')

    def test_a_row_listing_the_routines_that_read_it_says_nothing_of_its_role(self):
        self.assertEqual(self.status(self.table(MMIO_HEAD, READERS_ROW), 0x220048), 'named-only')
        self.assertEqual(self.status(self.table(MMIO_HEAD, EFFECT_ROW), 0x220048), 'understood')

    def test_a_row_listing_a_family_of_routines_credits_its_subject_nothing(self):
        doc = self.table(['routine', 'note', 'grade'], FAMILY_ROW)
        self.assertEqual(self.index(doc).by_name('FOO_FN')[0], 'named-only')
        verb = FAMILY_ROW.replace('see also', 'sets up the family: see also')
        self.assertEqual(self.index(self.table(['routine', 'note', 'grade'], verb)).by_name('FOO_FN')[0], 'named-only')

    def test_a_row_naming_a_few_fields_and_one_routine_keeps_its_credit(self):
        self.assertEqual(self.status(self.table(MMIO_HEAD, HEART_ROW), 0x80), 'understood')

    def test_a_list_of_routines_is_counted_however_it_is_written(self):
        forms = ['`a_one()`, `b_two()`, `c_three()`', '`a_one` (0x100), `b_two` (0x104), `c_three` (0x108)',
                 '`a_one+0x10`, `b_two+0x20`, `c_three+0x30`', '`a_one`, then `b_two`, then `c_three`']
        head = ['offset', 'name', 'notes']
        for form in forms:
            row = '| `0x40` | `REG_X` | seen in %s |' % form
            with self.subTest(form):
                self.assertTrue(grade.listed_without_effect(row, keys(row, head), head))
        row = '| `0x40` | `REG_X` | seen in `a_one()` and `b_two()` |'
        self.assertFalse(grade.listed_without_effect(row, keys(row, head), head))

    def test_a_heading_that_only_contains_a_grade_word_does_not_hide_a_list(self):
        row = '| `0x40` | `REG_X` | `a_one`, `b_two`, `c_three` |'
        for word in ('resources', 'degrade', 'sourcefile'):
            head = ['offset', 'name', word]
            with self.subTest(word):
                self.assertTrue(grade.listed_without_effect(row, keys(row, head), head))
        head = ['offset', 'name', 'source']
        self.assertFalse(grade.listed_without_effect(row, keys(row, head), head))

    def test_a_routine_deep_in_the_first_cell_sentence_is_not_the_subject(self):
        row = ('| Needs a PROM at revision 6.25 or later, which `hinv` shows on the console | established, read at '
               '0x1f0 (`ge7_diag`, `diag_finish`, `DIAG_FINISH2`) | the boot log |')
        doc = self.table(['fact', 'rating', 'source'], row)
        self.assertEqual(self.index(doc).by_name('hinv')[0], 'named-only')

    def test_an_offset_into_a_routine_is_not_a_register_offset(self):
        row = ('| Boot arm | `migr_init+0xa0` calls `migr_effthreshold_diff_set` for every node | stores the '
               'threshold word with bit 63 set at +0x40, before the counters are initialised | established |')
        doc = self.table(['step', 'where', 'what', 'grade'], row)
        self.assertEqual(self.status(doc, 0xa0), 'named-only')
        self.assertIn(('hex', 0x41), grade.unit_keys('MBAR+0x41'))

    def test_a_routine_mentioned_in_a_sentence_of_a_later_cell_is_not_the_subject(self):
        row = ('| window offset 0x3d8 | the data port: the diagnostic\'s `vcWriteIncr` stores it and `vcReadIncr` '
               'loads it, read at 0x1f0 | established (`ge7_diag`, `diag_finish`, `DIAG_FINISH2`) |')
        doc = self.table(['constant', 'role', 'grade'], row)
        self.assertEqual(self.index(doc).by_name('vcWriteIncr')[0], 'named-only')

    def test_a_prose_entry_is_graded_as_before(self):
        prose = ('- `+0x6a064` `GE7_LOAD_UCODE`: write the fifth word of each GE7 microcode record; read back masked '
                 'with `0x03dfffff`. Established (`Gr2DownloadGE7`).')
        self.assertEqual(grade.classify(prose, frozenset(grade.unit_keys('+0x6a064')))[0], 'named-only')
        real = ('- `odsy_EdidCksum` (`odsy_ddc.o`, offset 0x1c58): **established.** Computes the EDID block checksum: '
                'it adds the 128 bytes at its argument, keeps the sum modulo 256 and returns it, so a valid block '
                'gives 0.')
        self.assertEqual(grade.classify(real, frozenset(grade.unit_keys('odsy_EdidCksum')))[0], 'understood')


if __name__ == '__main__':
    unittest.main()

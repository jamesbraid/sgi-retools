import unittest

from ucode_formats import decode_record

SYMBOLS = {0x100: ('bad', None), 0x200: ('list', 'list')}
WORD = {'type': 'fields', 'fields': [{'name': 'w', 'bits': [7, 0]}, {'name': 'mode', 'bits': [8, 8], 'unknown': True}]}


def decode(spec, words, repeat=False):
    return decode_record({'words': spec, 'repeat': repeat}, words, SYMBOLS.get, pc=0x100)[1]


class Decode(unittest.TestCase):
    def test_only_fully_accounted_words_have_no_gaps(self):
        self.assertEqual(decode([WORD], [0x12]), [])
        self.assertEqual(decode([WORD], [0x112]), ['mode'])
        self.assertEqual(decode([WORD], [0x212]), ['uncovered bits 0x200'])

    def test_a_field_that_must_repeat_another(self):
        word = {'type': 'fields', 'fields': [{'name': 'w', 'bits': [15, 8]},
                                             {'name': 'low', 'bits': [7, 0], 'same_as': 'w'}]}
        self.assertEqual(decode([word], [0x0808]) + decode([word], [0x0800]), [])
        self.assertEqual(decode([word], [0x0010]), ['low differs from w'])

    def test_pointer_branch_and_size(self):
        ptr = {'type': 'ptr', 'name': 'p', 'format': 'list'}
        self.assertEqual(decode([ptr], [0x200]), [])
        self.assertEqual(decode([ptr], [0x100]), ['p is not a list'])
        self.assertEqual(decode([ptr], [0x300]), ['p points at no symbol'])
        self.assertEqual(decode([{'type': 'branch', 'target': 'bad'}], [0xeafffffe]), [])
        self.assertEqual(decode([WORD], [1, 2]), ['size 2 words does not fit 1-word records'])
        self.assertEqual(decode([WORD], [1, 2], repeat=True), [])


if __name__ == '__main__':
    unittest.main()

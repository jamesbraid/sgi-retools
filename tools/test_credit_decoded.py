import os
import tempfile
import unittest

from inventory_grade import DECODED, credit_decoded


def row(program, kind, name, status='located'):
    return {'program': program, 'kind': kind, 'address': '1', 'name': name, '_names': [name], 'status': status}


class CreditDecoded(unittest.TestCase):
    def test_only_a_gapless_row_with_done_labels_is_credited(self):
        lines = ['program\tkind\taddress\tname\tformat\tgaps\tneeds',
                 'geif.u\tdispatch entry\t1\tgood\tidx\t\tgood',
                 'geif.u\tdispatch entry\t1\topen\tidx\t\topen',
                 'geif.u\tdispatch entry\t1\tgap\tidx\tbit 25\t']
        rows = [row('ge.u', 'label', 'good', 'understood'), row('ge.u', 'label', 'open')]
        rows += [row('geif.u', 'dispatch entry', n) for n in ('good', 'open', 'gap')]
        with tempfile.TemporaryDirectory() as repo:
            os.makedirs(os.path.join(repo, os.path.dirname(DECODED)))
            with open(os.path.join(repo, DECODED), 'w') as fh:
                fh.write('\n'.join(lines) + '\n')
            credit_decoded(repo, rows)
        self.assertEqual([r['status'] for r in rows[2:]], ['understood', 'located', 'located'])


if __name__ == '__main__':
    unittest.main()

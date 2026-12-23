"""The vector table at the head of a unit, as the rows of the code file's vectors list (binary.slot_runs finds the slots)."""


def vector_rows(img, segment):
    """The code file's vectors list for one unit: an 8-byte slot (a jump and its nop) per slot of the unit's vector table."""
    out = []
    for off, target in img.vector_slots:
        row = {'address': {'segment': segment, 'address': '0x%x' % (img.base + off)}, 'size': '0x8', 'grade': 'inferred'}
        if target is not None:
            row['target'] = '0x%x' % (img.base + target)
        out.append(row)
    return out

"""Byte-pair compression (Gage's BPE) in the Visual Workstation PROM's modules: blocks of a pair table and a packed run."""


def decompress(data, length):
    """(output, bytes consumed) of the blocks that make up length output bytes; the block format is described in
    docs/designs/prom-toolkit.md. Raises ValueError on a cut, circular or overlong stream."""
    pos, out = 0, bytearray()

    def take():
        nonlocal pos
        if pos >= len(data):
            raise ValueError('byte-pair stream is cut short')
        pos += 1
        return data[pos - 1]

    while len(out) < length:
        left, right = list(range(256)), [0] * 256
        i, count = 0, take()
        while True:
            if count > 127:
                i += count - 127
                count = 0
            if i >= 256:
                break
            if i + count + 1 > 256:
                raise ValueError('byte-pair table runs past 256 entries')
            for _ in range(count + 1):
                left[i] = take()
                if left[i] != i:
                    right[i] = take()
                i += 1
            if i >= 256:
                break
            count = take()
        if i != 256:
            raise ValueError('byte-pair table runs past 256 entries')
        size = take() << 8
        size |= take()
        end, stack = pos + size, []
        if end > len(data):
            raise ValueError('byte-pair block is cut short')
        while stack or pos < end:
            c = stack.pop() if stack else take()
            if left[c] == c:
                out.append(c)
                if len(out) > length:       # also stops a table whose code expands into itself
                    raise ValueError('byte-pair output is longer than %#x bytes' % length)
            else:
                stack += (right[c], left[c])
                if len(stack) > 512:        # a table whose codes expand into each other
                    raise ValueError('byte-pair table is circular')
    if len(out) != length:
        raise ValueError('byte-pair output is %#x bytes, expected %#x' % (len(out), length))
    return bytes(out), pos

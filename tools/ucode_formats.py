"""Table-driven decode of fixed-layout words. The formats are data in the RE repository
(software/ucode/formats.toml); nothing here knows a particular chip.

A word is decoded only when every bit of it is accounted for. A nonzero field marked `unknown`,
a set bit no field covers, or a pointer that lands nowhere is returned as a named gap."""


def bits(value, hi, lo):
    return (value >> lo) & ((1 << (hi - lo + 1)) - 1)


def fields_of(spec, word):
    """(text, gaps) for one word split into the bit fields of spec."""
    text, gaps, covered, seen = [], [], 0, {}
    for f in spec:
        hi, lo = f['bits']
        v = seen[f['name']] = bits(word, hi, lo)
        covered |= ((1 << (hi - lo + 1)) - 1) << lo
        names = f.get('values')
        if names is not None:
            if str(v) in names:
                text.append('%s=%s' % (f['name'], names[str(v)]))
            else:
                text.append('%s=%d' % (f['name'], v))
                gaps.append('%s value %d' % (f['name'], v))
        elif v:
            text.append('%s=0x%x' % (f['name'], v))
        if v and f.get('unknown'):
            gaps.append(f['name'])
        same = f.get('same_as')         # nothing reads any other value of the field
        if same and v and v != seen[same]:
            gaps.append('%s differs from %s' % (f['name'], same))
    if word & ~covered:
        gaps.append('uncovered bits 0x%x' % (word & ~covered))
    return text, gaps


def decode_word(spec, word, resolve):
    """(text, gaps) for one word. resolve(address) is (name, format or None) or None."""
    kind = spec.get('type', 'int')
    name = spec.get('name', 'word')
    if kind == 'fields':
        return fields_of(spec['fields'], word)
    if kind == 'int':
        return ['%s=%d' % (name, word)], []
    if kind in ('const', 'runtime'):
        want = 0xffffffff if kind == 'runtime' else spec['value']
        return [name], [] if word == want else ['%s is 0x%08x, not 0x%08x' % (name, word, want)]
    if kind == 'branch':        # ARM unconditional B
        off = (word & 0xffffff) - ((word & 0x800000) << 1)
        hit = resolve(spec['pc'] + 8 + 4 * off) if word >> 24 == 0xea else None
        ok = hit is not None and hit[0] == spec['target']
        return ['b %s' % spec['target']], [] if ok else ['not a branch to %s' % spec['target']]
    if kind in ('ptr', 'ptr0'):
        if word == 0 and kind == 'ptr0':
            return ['%s=0' % name], []
        hit = resolve(word)
        if hit is None:
            return ['%s=0x%08x' % (name, word)], ['%s points at no symbol' % name]
        want = spec.get('format')
        return ['%s=&%s' % (name, hit[0])], [] if want in (None, hit[1]) else ['%s is not a %s' % (name, want)]
    raise ValueError('unknown word type %r' % kind)


def decode_record(fmt, words, resolve, pc=0):
    """(lines, gaps) for a record, or for an array of them when fmt says repeat."""
    spec = fmt['words']
    n = len(spec)
    if not words or len(words) % n or (len(words) > n and not fmt.get('repeat')):
        return [], ['size %d words does not fit %d-word records' % (len(words), n)]
    lines, gaps = [], []
    for i in range(0, len(words), n):
        parts = []
        for k, s in enumerate(spec):
            text, g = decode_word(dict(s, pc=pc + 4 * (i + k)), words[i + k], resolve)
            parts += text
            gaps += g
        lines.append(' '.join(parts))
    return lines, list(dict.fromkeys(gaps))

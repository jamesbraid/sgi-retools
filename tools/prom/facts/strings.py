"""Version and banner strings: the printable runs of an image that read as a PROM's name, release or build date."""
import re

PATTERNS = (
    ('banner', rb'SGI Version [^\r\n\0]{3,60}'),
    ('banner', rb'Version [\d.]+ Rev [\w.]+ IP\d+ [A-Z][a-z]{2} +\d+, \d{4}'),
    ('banner', rb'IP\d+ PROM[^\r\n\0]{0,70}Version[^\r\n\0]{3,60}'),
    ('banner', rb'PROM Monitor[^\r\n\0]{0,50}'),
    ('version', rb'\b[Vv]ersion \d[\d.]*[A-Za-z]?\s*(?:Rev [\w.]+\s*)?IP\d+,?\s+[A-Z][a-z]{2} +\d+, \d{4}'),
    # Controller firmware: its banners, the Linux kernel of the L2, and the build stamp and release the L1 and L2
    # images keep as two NUL-terminated strings (text is the two joined by a space).
    ('banner', rb'SGI (?:[A-Z0-9]+ )?L[12] Controller[^\r\n\0]{0,40}'),
    ('banner', rb'Copyright \(c\) [\d-]+ ATI - Nucleus PLUS[^\r\n\0]{0,60}'),
    ('banner', rb'Linux version [^\r\n\0]{3,150}'),
    ('version', rb'Firmware Image %c: Rev\. %s, Built[^\r\n\0]{3,60}'),
    ('version', rb'(20\d{12})\0{1,2}(\d+\.\d+\.\d+)\0'),
)


def find(space):
    """[{'address', 'text', 'grade', 'kind'}] in address order; a match inside a longer one is dropped."""
    out = []
    for piece in space.pieces:
        found = sorted(((kind, m) for kind, pat in PATTERNS for m in re.finditer(pat, piece.data)),
                       key=lambda km: (km[1].start(), -km[1].end(), km[0]))
        end = 0
        for kind, m in found:
            if m.end() <= end:      # inside a longer match already kept
                continue
            end = m.end()
            out.append({'address': space.where(piece, m.start()),
                        'text': (b' '.join(m.groups()) if m.re.groups else m.group()).decode('ascii').rstrip(),
                        'grade': 'established', 'kind': kind})
    return sorted(out, key=lambda s: (s['address']['segment'], int(s['address']['address'], 16)))

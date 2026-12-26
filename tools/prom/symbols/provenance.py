"""Where a facts name came from. A name the facts file gives is ours unless it is an identifier the IRIX source, a shipped
symbol table or the image's own strings already carry: then it is a working label. Matching is in memory; only the kind
of match is written."""
import re

from .. import elf

SOURCE, SYMBOL, STRING = 'source-identifier', 'symbol', 'image-string'
_RUN = re.compile(rb'[\x20-\x7e\t\n\r]{4,}')
_IDENT = re.compile(rb'[A-Za-z_]\w*')


def image_words(an):
    """The identifiers inside the printable strings of an Analysis's segments."""
    return {m.decode() for s in an.segments for run in _RUN.findall(s.data) for m in _IDENT.findall(run)}


def symbol_names(files):
    """The symbol names of the ELF files (their bytes)."""
    out = set()
    for data in files:
        parsed = elf.parse(data) if data[:4] == b'\x7fELF' else None
        out |= {name for name, _, _, _ in parsed[1]} if parsed else set()
    return out


def demote(doc, an, idx, elfs=()):
    """Turn each name_kind own row of a code document (functions, objects and data) whose name is one of those into a
    working label with name_source saying which. Returns {name_source: rows}."""
    pools = ((SOURCE, idx.words), (SYMBOL, symbol_names(elfs)), (STRING, image_words(an)))
    counts = {}
    for row in doc['functions'] + doc.get('objects', []) + doc.get('data', []):
        if row.get('name_kind') != 'own':
            continue
        for why, pool in pools:
            if row['name'] in pool:
                row['name_kind'], row['name_source'] = 'working-label', why
                counts[why] = counts.get(why, 0) + 1
                break
    return counts

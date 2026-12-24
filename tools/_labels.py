"""The labels a repository grades its facts with.

Our RE repositories use three: established, inferred, unknown. A repository that grades differently
(a fork whose upstream has its own scheme) names its set in tools/config/labels.json:

    {"labels": ["established", "secondary", "inferred", "unknown"],
     "grades": ["established", "inferred", "unknown"]}

"labels" is the set prose, tables and legends use. "grades" is the narrower set the register maps
(defs) accept; it defaults to "labels". Names are lower case. "partial": false (default true) stops
lint-ratings flagging a list or legend that names only some of a set larger than three, for a repository
whose pages each define the labels they use.

FINER maps the finer labels earlier sweeps spread over our repositories onto the three.
"""
import collections
import json
import os
import re
import sys

DEFAULT = ('established', 'inferred', 'unknown')
CONFIG = os.path.join('tools', 'config', 'labels.json')
FINER = {'observed': 'established', 'software expectation': 'established', 'approximation': 'inferred'}
# Prose and table cells: a software expectation is not a hardware fact, so it is inferred from software.
# Grade fields and list items keep FINER, because they must name one of the three.
PROSE = dict(FINER, **{'software expectation': 'inferred from software'})


class Labels:
    def __init__(self, labels=DEFAULT, grades=None, partial=True):
        self.labels = tuple(labels)
        self.grades = tuple(grades or labels)
        self.partial = partial

    @property
    def default(self):
        return self.labels == DEFAULT and self.grades == DEFAULT


def check(name, values, path):
    if (not isinstance(values, list) or not values or len(set(values)) != len(values)
            or not all(isinstance(v, str) and v and v == v.lower() for v in values)):
        sys.exit('%s: "%s" must be a list of distinct lower-case names' % (path, name))


def load(root):
    """The labels configured in the workspace at root, or the three."""
    path = os.path.join(root, CONFIG)
    if not os.path.isfile(path):
        return Labels()
    with open(path, encoding='utf-8') as f:
        try:
            cfg = json.load(f)
        except ValueError as e:
            sys.exit('%s: %s' % (path, e))
    unknown = set(cfg) - {'labels', 'grades', 'partial'}
    if unknown:
        sys.exit('%s: unknown key %s' % (path, ', '.join(sorted(unknown))))
    check('labels', cfg.get('labels'), path)
    if 'grades' in cfg:
        check('grades', cfg['grades'], path)
        if not set(cfg['grades']) <= set(cfg['labels']):
            sys.exit('%s: every grade must also be a label' % path)
    return Labels(cfg['labels'], cfg.get('grades'), cfg.get('partial', True))


# Moving the finer labels onto the three. A finer word is a label, not ordinary English, only in a label position
# (label_span); "observed on hardware" and "an approximation of X" in running prose are left as they are.
FINER_WORD = r'(?:software\s+expectation|observed|approximation)'
ANY_WORD = r'(?:established|inferred|unknown|software\s+expectation|observed|approximation)'
GAP = r'(?:[ \t]+|[ \t]*\n[ \t]*)'
GLOSS = r'(?:[ \t]*\((?:[^()\n]|\([^()\n]*\))*\))?'
ITEM = r'(?:\*\*|`)?%s(?:\*\*|`)?%s' % (ANY_WORD, GLOSS)
SEP = r'(?:,%s(?:(?:and|or)%s)?|;%s|%s(?:and|or)%s|[ \t]*/[ \t]*)' % (GAP, GAP, GAP, GAP, GAP)
LIST = re.compile(r'(?<![\w*`])%s(?:%s%s)+(?![\w])(?!\s+(?:on|in|at|when|that|during|while|with|to|the|a|an|of)\b)' % (ITEM, SEP, ITEM), re.I)
ITEM_RE = re.compile(ITEM, re.I)
SEP_RE = re.compile(SEP, re.I)
ITEM_PARTS = re.compile(r'(?P<pre>(?:\*\*|`)?)(?P<label>%s)(?P<rest>.*)$' % ANY_WORD, re.I | re.S)
FINER_RE = re.compile(r'(?<![\w-])%s(?![\w-])' % FINER_WORD, re.I)
# Not a hardware capture: the claim is about what a model or emulator run did.
MODEL_RUN = re.compile(r'\b(?:model|emulat\w*|simulat\w*|guest)\b', re.I)
MARK_BEFORE = re.compile(r'\b(?:ratings?|grades?|labels?)\**\s*[:=]\s*\**\s*(?:as\s+)?\Z|'
                         r'\b(?:rated|graded|labell?ed)\s+(?:as\s+)?(?:\*\*|`)?\Z', re.I)
START_BEFORE = re.compile(r'(?:^|[.!?:]\s+|^[ \t]*[-*]\s+)(?:\*\*)?\Z', re.M)
START_AFTER = re.compile(r'(?:\*\*)?(?:[:.,;)]|\s*\[|\s+\(|\s+(?:for|from|by|where|here|as)\b)', re.I)
# "is software expectation", "marked as an approximation": the word grades the fact, so the article goes with it.
# Only for the two words that are not ordinary English as a participle.
PREDICATE_BEFORE = re.compile(r'\b(?:is|are|was|were|be|as|rated|graded|labell?ed|treat\s+it\s+as)\s+(a\s+|an\s+)?\Z', re.I)
PAREN_BEFORE = re.compile(r'\(((?:a|an)\s+)?(?:\*\*|\*|`)?\Z', re.I)
CLOSED_BEFORE = re.compile(r'[,;]\s+(?:\*\*|\*|`)?\Z')
CLOSED_AFTER = re.compile(r'(?:\*\*|\*|`)?(?:\s*[)\]|:;.]|,\s)')
NOUN_BEFORE = re.compile(r'\b(?:the|this|that|these|those|of|any|no|each|every|such|its|their|our|per)\s+(?:\*\*|\*|`|")?\Z', re.I)
ARTICLE_BEFORE = re.compile(r'\b(?:an?)\s+\Z', re.I)
ARTICLE_MARK = re.compile(r'\b(an?)\s+((?:\*\*|\*|`)?)\Z', re.I)
# "from software expectation" names a source, not a label: writing "from established" would invent one.
FROM_BEFORE = re.compile(r'\bfrom\s+(?:an?\s+|the\s+)?(?:\*\*|`)?\Z', re.I)
# "established as software expectation" and "Established (software expectation)" are one label: established from software.
SW_PAIR = re.compile(r'(?P<o>\*\*|`)?\b(?P<w>established)(?:\*\*|`)?'
                     r'(?:\s+as\s+(?:\*\*|`)?software\s+expectation(?:\*\*|`)?|\s*\((?:\*\*|`)?software\s+expectation(?:\*\*|`)?\))', re.I)
HEDGE_BEFORE = re.compile(r'\b(?:at\s+(?:best|most)|only|merely|just|no\s+more\s+than)\s+(?:an?\s+)?(?:\*\*|\*|`)?\Z', re.I)
# A sentence that defines a finer label (the page needs it deleted, not moved to a label it does not define).
DEFINES = re.compile(r'(?:%s)["*`]*\s+(?:means|names|is what|is the|are what|stands for)\b' % FINER_WORD, re.I)
DUPLICATE = re.compile(r'\b(established|inferred)(\*\*|`)?(?:,%s(?:(?:and|or)%s)?|%s(?:and|or)%s)(?:\*\*|`)?\1\b(?![ \t]*\()'
                       % (GAP, GAP, GAP, GAP), re.I)
VOWEL = re.compile(r'\b(a)(\s+(?:\*\*|\*|`)?(?:established|inferred)\b)', re.I)


def norm(word):
    return re.sub(r'\s+', ' ', word.lower())


def case_like(word, new):
    return new.capitalize() if word[:1].isupper() else new


def label_span(text, m):
    """(start, end) of the text to replace when the finer word at match m is a label rather than ordinary English
    (the span takes an article that goes with a label), else None."""
    w = norm(m.group(0))
    before, after = text[max(0, m.start() - 200):m.start()], text[m.end():m.end() + 200]
    if m.start() > 200:
        before = '\x01' + before
    if w == 'observed' and MODEL_RUN.search(re.split(r'[.;|]', after[:80])[0]):
        return None
    span = (m.start(), m.end())
    if re.search(r'(?:\*\*|\*|`)\Z', before) and re.match(r'[:.,;]?(?:\*\*|\*|`)', after):
        return span
    if re.search(r'\|[ \t]*(?:\*\*|`)?\Z', before) or re.search(r'\((?:\*\*|`)?\Z', before):
        return span
    if MARK_BEFORE.search(before) or (START_BEFORE.search(before) and START_AFTER.match(after)):
        return span
    if re.search(r'(?:\*\*|\*)\Z', before) and START_AFTER.match(after):
        return span
    if CLOSED_BEFORE.search(before) and CLOSED_AFTER.match(after):
        return span
    if w != 'observed':
        for rx in (PAREN_BEFORE, PREDICATE_BEFORE):
            p = rx.search(before)
            if p:
                return m.start() - len(p.group(1) or ''), m.end()
    if w == 'software expectation':
        # The phrase is a label, not English, anywhere but a heading, link text or a noun reference.
        line = before[before.rfind('\n') + 1:]
        link = line.rfind('[') > line.rfind(']') and re.match(r'[^\]\n]*\][(\[]', after)
        if line.startswith('#') or link or NOUN_BEFORE.search(before):
            return None
        art = ARTICLE_BEFORE.search(before)
        return (m.start() - len(art.group(0)) if art else m.start()), m.end()
    return None


GRADE_HEADER = re.compile(r'\b(?:grade|rating)s?\b', re.I)
NOT_RATING_HEADER = re.compile(r'\b(?:and|or)\b|[,/;:]|source|seen use|notes?|upgrade|basis|evidence|cite', re.I)


def rating_header(h):
    """Whether a table header names a column of our labels: "Grade", "Rating", not "Grade and source" or "QEMU rating"."""
    if re.search(r'\bqemu\b', h, re.I):
        return False
    h = re.sub(r'\([^)]*\)', '', h)
    return bool(GRADE_HEADER.search(h)) and not NOT_RATING_HEADER.search(h)


def model_cells(text, counts):
    """A rating cell that starts "observed" and says a model or emulator run showed it is not a real-hardware capture:
    it becomes "inferred (observed ...)", keeping what it said."""
    lines, cols, out = text.split('\n'), None, []
    for n, line in enumerate(lines):
        if not line.lstrip().startswith('|'):
            cols = None
        elif cols is None and n + 1 < len(lines) and re.match(r'^\s*\|?\s*:?-{2,}', lines[n + 1]):
            cols = [k for k, h in enumerate(re.split(r'(?<!\\)\|', line.strip().strip('|'))) if rating_header(h.strip())]
            line = line
        elif cols:
            parts = re.split(r'(?<!\\)\|', line)
            for k in cols:
                if k + 1 < len(parts) - 1:
                    cell = parts[k + 1].strip()
                    if re.match(r'(?:\*\*|`)?observed\b', cell, re.I) and MODEL_RUN.search(re.split(r'[.;|]', cell[8:88])[0]):
                        parts[k + 1] = ' inferred (%s) ' % cell
                        counts['observed (model run)'] += 1
            line = '|'.join(parts)
        out.append(line)
    return '\n'.join(out)


# Text that speaks of another scheme on purpose: the QEMU manual-page ratings, in a sentence about them or in a
# "QEMU rating" column of a table that maps our grades onto them.
OTHER_SCHEME = re.compile(r"\b(?:QEMU|emulator)\b['\u2019]?s?\s+(?:manual[- ]pages?\b(?:\s+(?:format|ratings?)\b)?|ratings?\b)|\bmanual[- ]page\s+(?:format|ratings?)\b", re.I)


def blank(text):
    return FINER_RE.sub(lambda m: 'x' * len(m.group(0)), text)


def mask(text):
    """text with the finer words of other-scheme lines and columns blanked (same length), so no rule reads them."""
    out, qemu = [], None
    for line in text.split('\n'):
        if not line.lstrip().startswith('|'):
            qemu = None
            out.append(blank(line) if OTHER_SCHEME.search(line) else line)
            continue
        cells = line.split('|')
        if qemu is None:
            qemu = {i for i, c in enumerate(cells) if re.search(r'\bqemu\b', c, re.I)}
        if qemu:
            out.append('|'.join(blank(c) if i in qemu else c for i, c in enumerate(cells)))
        else:
            out.append(blank(line) if OTHER_SCHEME.search(line) else line)
    return '\n'.join(out)


SIX_COUNT = re.compile(r'\b(?:six|6)([- ])(ratings?|grades?|labels?|point scale)\b', re.I)


def six_counts(text):
    """Spans of "six ratings" and the like on lines that do not speak of the QEMU scheme."""
    pos = 0
    for line in text.split('\n'):
        if not OTHER_SCHEME.search(line) and not re.search(r'qemu|emulator|manual[- ]page', line, re.I):
            for m in SIX_COUNT.finditer(line):
                yield pos + m.start(), pos + m.end(), m
        pos += len(line) + 1


# "model approximation" says what a model does; it does not rate the hardware.
MODEL_BEFORE = re.compile(r'\bmodel[ \t\n-]+(?:\*\*|`)?\Z', re.I)


LEGEND_BEFORE = re.compile(r'\b(?:grades?|labels?|ratings?)\b[^.\n]{0,80}?(?:[:=]|\b(?:are|is|follow|follows)\b)\s*\Z', re.I)


def rewrite_list(s, counts, before=''):
    """A list of label items with the finer ones moved onto the three; the later of two items that name the same
    label drops, with its gloss when the list is a legend (it defines each of the labels it names). A dropped
    "(see ...)" pointer moves to the end of the list."""
    items, seps, pos = [], [], 0
    while True:
        m = ITEM_RE.match(s, pos)
        items.append(m.group(0))
        pos = m.end()
        sm = SEP_RE.match(s, pos)
        if not sm:
            break
        seps.append(sm.group(0))
        pos = sm.end()
    parts = [ITEM_PARTS.match(x) for x in items]
    words = [norm(p.group('label')) for p in parts]
    if words[0] == 'approximation' and MODEL_BEFORE.search(before):
        words[0] = 'model approximation'
    finer = [w for w in words if w in FINER]
    if not finer:
        return s
    legend = (len(set(finer)) >= 2 and len(set(words)) >= 4) or bool(LEGEND_BEFORE.search(before[-120:]))
    out, seen, pointer = [], set(), ''
    for x, p, w in zip(items, parts, words):
        new = FINER.get(w, w)
        counts[w] += w in FINER
        gloss = p.group('rest').strip('*`').strip()
        if new in seen and (legend or not gloss):
            if re.match(r'\(see\b', gloss):
                pointer = ' ' + gloss
            continue
        seen.add(new)
        out.append(p.group('pre') + case_like(p.group('label'), new) + p.group('rest') if w in FINER else x)
    if len(out) == len(items):
        return ''.join(x + (seps[i] if i < len(seps) else '') for i, x in enumerate(out))
    if len(out) == 1:
        return out[0] + pointer
    base = re.sub(r'\s+', ' ', seps[0])
    last = re.sub(r'\s+', ' ', seps[-1])
    word = last if re.search(r'\b(?:and|or)\b', last) else base
    if len(out) == 2 and word.startswith(',') and re.search(r'\b(?:and|or)\b', word):
        word = ' ' + word.lstrip(', ')
    return base.join(out[:-1]) + word + out[-1] + pointer


def doubles(before, label):
    """True when the word just before a finer label already says the label it would become ("established (observed)")."""
    return re.search(r'\b%s\b[ \t*`(,]{0,8}(?:as[ \t*`(]{1,8})?\Z' % label, before[-60:], re.I) is not None


def rewrite(text):
    """(new text, Counter of finer words moved) with finer labels in lists and label positions moved onto the three."""
    counts = collections.Counter()
    text = model_cells(text, counts)
    edits = []
    seen = mask(text)
    for m in SW_PAIR.finditer(seen):
        o = m.group('o') or ''
        edits.append((m.start(), m.end(), o + m.group('w') + ' from software' + o))
    for m in LIST.finditer(seen):
        new = rewrite_list(m.group(0), counts, seen[:m.start()])
        if new != m.group(0):
            edits.append((m.start(), m.end(), new))
    covered = [(a, b) for a, b, _ in edits]
    for m in FINER_RE.finditer(seen):
        span = label_span(seen, m)
        if span and not any(a <= m.start() < b for a, b in covered) and not DEFINES.match(seen, m.start()):
            word = norm(m.group(0))
            new, a = PROSE[word], span[0]
            # "approximation" is a judgement for a person; "from X" names a source, not a label.
            if word == 'approximation' or FROM_BEFORE.search(seen[:a]):
                continue
            if HEDGE_BEFORE.search(seen[:a]):
                # "at best a software expectation" says the claim is not about the hardware
                new = 'inferred from software' if word == 'software expectation' else 'inferred'
            if doubles(seen[:a], new.split()[0]):
                continue
            counts[word] += 1
            art = ARTICLE_MARK.search(seen[:a])
            if art:
                new, a = art.group(2) + new, art.start()    # the label is a name here, so "an **observed**" loses its article
            edits.append((a, span[1], case_like(text[span[0]:span[0] + 1], new) if not art else new))
    for a, b, m in six_counts(seen):
        if not any(x <= a < y for x, y, _ in edits):
            counts['six'] += 1
            noun = re.sub(r'(?i)^rating', lambda r: 'Label' if r.group(0)[0].isupper() else 'label', m.group(2))
            edits.append((a, b, case_like(m.group(0), 'three') + m.group(1) + noun))
    for a, b, new in sorted(edits, reverse=True):
        text = text[:a] + new + text[b:]
    return VOWEL.sub(lambda m: m.group(1) + 'n' + m.group(2), DUPLICATE.sub(lambda m: m.group(1), text)) if edits else text, counts


def finer_positions(text):
    """Offsets where rewrite would change the text."""
    text = mask(text)
    spans = [(m.start(), m.end()) for m in LIST.finditer(text)
             if rewrite_list(m.group(0), collections.Counter(), text[:m.start()]) != m.group(0)]
    return sorted({a for a, _ in spans} | {a for a, _, _ in six_counts(text)} | {m.start() for m in FINER_RE.finditer(text)
                                           if label_span(text, m) and not any(a <= m.start() < b for a, b in spans)})

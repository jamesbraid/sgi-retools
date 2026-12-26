"""The status half of the inventory: grade the committed checklist rows against the repository's pages and
headers, and write the status files. Not part of the checklist key: editing it never forces a rebuild."""

import collections
import difflib
import fnmatch
import glob
import hashlib
import json
import os
import pickle
import re
import subprocess
import sys

# Child tools and every sort must not depend on the caller's locale: text is read and written as UTF-8
# explicitly, and the tools run under the C locale.
os.environ['LC_ALL'] = os.environ['LANG'] = 'C'
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _families  # noqa: E402
import _labels  # noqa: E402
import _family_bulk  # noqa: E402
import inventory_io  # noqa: E402
from _families import family_key, scan_families  # noqa: E402
from _layout import Layout, env_siblings  # noqa: E402
from _workspace import expand, find_workspace, repo_arg  # noqa: E402
from inventory_common import (  # noqa: E402
    CHECKLIST_META, FAMILY_CHECK, TABLES, doc_files, file_sha256, globs_match, key_parts, num,
    read_checklist_meta, root_manifest, sibling_pins, spec_span, write_text
)


STATUSES = ('undocumented', 'named-only', 'located', 'understood', 'no-software-dependency')
# not-hardware ranks lowest, so a routine with several copies is skipped only when every copy is
RANK = {'understood': 4, 'no-software-dependency': 3, 'located': 2, 'named-only': 1, 'undocumented': 0,
        'not-hardware': -1}
NSD_PHRASE = re.compile(r'no\s+shipped\s+software\s+or\s+published\s+source', re.I)
NSD_ROUTES = re.compile(r'\b(?:routes?|tried)\b', re.I)
MAX_ITEMS = 3          # a line naming more items than this documents none of them
MIN_ROLE_WORDS = 6     # plain words an entry needs to state a role and a hardware effect
TEMPLATE_CAP = 5       # entries that contain one sentence skeleton: more than this and that sentence earns nothing
MIN_DATA = 2           # items an entry states about its subject: numbers or code names, citation included
MARK_BEGIN, MARK_END = '<!-- inventory:begin -->', '<!-- inventory:end -->'
OLD_MARKS = (re.compile(r'<!-- inventory:start[^>]*-->'),)

# ===================================================================== docs

def slug(h):
    h = re.sub(r'[`*_]', lambda m: '_' if m.group(0) == '_' else '', h.strip().lower())
    h = re.sub(r'[^\w\s-]', '', h)
    return re.sub(r'\s', '-', h)


IDENT = re.compile(r'[A-Za-z_][A-Za-z0-9_$.]*[A-Za-z0-9_$]|[A-Za-z_]')
CODELIKE = re.compile(r'(?=.*[_0-9])|(?=.*[a-z][A-Z])')
HEXLIT = re.compile(r'(\+?)\b0[xX]([0-9a-fA-F]+)\b')
DECLIT = re.compile(r'(?<![\w.+-])(\d{1,10})(?![\w.])')
FILELIKE = re.compile(r'[A-Za-z0-9_+@-]+(?:\.[A-Za-z0-9_+@-]+)+')
WORD = re.compile(r'\b[A-Za-z]{2,}\b')


def plain_list(text):
    text = re.sub(r'`[^`]*`', ' ', text)
    text = re.sub(r'\]\([^)]*\)', ' ', text)
    text = re.sub(r'0[xX][0-9a-fA-F]+|\b\w*[_0-9]\w*\b|\b\w+[a-z][A-Z]\w*\b', ' ', text)
    return WORD.findall(text)


def plain_words(text):
    return len(plain_list(text))


def name_parts(subj):
    """The lower-case words an item's identifiers are made of: split at underscores, digits and case."""
    parts = set()
    for k in subj:
        if k[0] == 'id':
            for p in re.findall(r'[A-Z]+(?![a-z])|[A-Z]?[a-z]+', k[1]):
                if len(p) >= 2:
                    parts.add(p.lower())
    return parts


def from_name(word, parts):
    """True when a word of prose is one of the identifier's own words, an inflection of it, or the
    word an abbreviation in it stands for (exp, exponential): restating the name says nothing."""
    w = word.lower()
    for p in parts:
        if w == p or (len(p) >= 3 and w.startswith(p)) or (len(w) >= 4 and p.startswith(w)):
            return True
    return False


def role_words(text, subj):
    """The plain words of an entry that do not come from its subject's name or its label."""
    parts = name_parts(subj)
    return [w for w in plain_list(text)
            if not LABEL.fullmatch(w) and not from_name(w, parts)]


LABELS = [n for n in _labels.load(find_workspace(repo_arg(sys.argv[1:]))).labels if n != 'unknown']
LABEL = re.compile(r'\b(?:%s)\b' % '|'.join(r'\s+'.join(n.split()) for n in LABELS), re.I)
UNKNOWN = re.compile(r'\bunknown\b', re.I)
# A sentence that says "unknown" about the entry's role or effect leaves nothing to understand; one that
# says it about a sub-fact (which unit serves which source, the width of one field) does not.
ROLE_UNKNOWN = re.compile(r'\b(?:role|effect|purpose|function|behaviou?r|meaning|semantics)\b|'
                          r'\bwhat\b[^.;]{0,40}\b(?:does|do|is\s+for|are\s+for|means|computes)\b|\bused\s+for\b', re.I)
# An entry "computes" when it names the routine's inputs and outputs and describes an operation on data:
# arithmetic, conversion, packing or a decision. The input and output words alone say nothing about what the
# routine does, so the credit keys on the operation: the words below, read in the description and not in a
# sentence that only restates inputs and outputs. A routine that only moves words (a copy, store, load or
# dispatch) earns it only when it also describes two different operations of its own.
COMPUTES_IN = re.compile(r'\b(?:inputs?|operands?|arguments?|takes|consumes)\b', re.I)
COMPUTES_OUT = re.compile(r'\b(?:outputs?|results?|returns|produces|yields)\b', re.I)
COMPUTES_OP = re.compile(r'\b(?:computes?|calculates?|evaluates?|converts?|converted|multipl(?:ies|y|ied)|'
                         r'divides?|divided|subtracts?|subtracted|clamps?|clamped|normali[sz](?:es?|ed)|'
                         r'interpolates?|rounds?|rounded|scales?|scaled|packs?|packed|unpacks?|unpacked|shifts?|'
                         r'combines?|compares?|compared|derives?|accumulates?|negates?|sums?|squares?|truncates?|'
                         r'reciprocals?|transforms?|adds)\b(?!\s+(?:of|at)\b)', re.I)
# "does no arithmetic", "nothing converts": the entry says it performs no operation
COMPUTES_NEG = re.compile(r'\b(?:does|performs|with|without|has)\s+(?:no|any)\s+(?:arithmetic|computation|conversion)\b|'
                          r'\bnothing\s+(?:converts|is\s+computed)\b', re.I)
# an entry that opens by saying the routine moves words
COMPUTES_MOVE = re.compile(r'^\W*(?:an?\s+)?(?:[\w-]+\s+)?(?:copies|copy|moves?|stores?|loads?|forwards?|'
                           r'dispatch\w*|clears?|fills?|writes?|reads?|passes|sets?|zeroes|splits|sends?|latches?)\b',
                           re.I)
# A hedge says the role was not derived from the item itself, so it demotes the entry as "unknown" does.
HEDGE = re.compile(
    r"\bnot\s+(?:yet\s+)?(?:derived|shown|determined|known|established|decoded|identified|verified|"
    r"confirmed|explained|understood)\b|\bnever\s+(?:decoded|derived)\b|"
    r"\bguess(?:ed|es|work)?\b|\bpresum(?:ably|ed|es|ing)\b|\bspeculat\w*|\bassum(?:ed|ing)\b|"
    r"\bnamed\s+(?:for|after)\b|\bfrom\s+(?:its|the|their)\s+(?:names?|labels?)\b|\bname[- ]only\b|"
    r"\bname-derived\b|\bun(?:determined|identified|confirmed|verified|clear)\b", re.I)
# A hedge about the whole role, not about one fact in it: the sentence says the routine's role, purpose or
# function is open, not derived or not shown, or that what the routine does is. A fact the entry can still be
# missing ("the stored value is unknown", "what the callee does is not visible") leaves the role standing, so
# the sentence has to be about the role itself. "The role is partly open" says part of it is known and is not
# a hedge; "the role beyond X is open" says the rest is not and is.
_NOT_SHOWN = (r"(?:unknown|open|unclear|undetermined|unresolved|unsettled|"
              r"not\s+(?:yet\s+|fully\s+|really\s+)?(?:shown|derived|established|known|settled|clear|visible|"
              r"determined|decoded|identified|stated|given|read|resolved|explained|understood|confirmed))")
_ROLE_NOUN = r"(?:role|purpose|function|reading)"
_SELF_NOUN = r"(?:routine|function|handler|wrapper|entry|stub)"
# The subject of "... is open": the routine's role. "Its" counts only where it can only mean the routine, at the
# start of a sentence or after "so": mid-sentence it is as often a field or a block of stores. "Its purpose" is
# left out for the same reason, and "the purpose of X" names X, which is a sub-fact.
_ROLE_SUBJ = (r"(?:(?:^|(?<=\.\s)|(?<=;\s)|(?<=\bso\s))its\s+(?:role|function|reading)|"
              r"the\s+(?:role|function|reading|purpose)|"
              r"(?:the|this)\s+" + _SELF_NOUN + r"'s\s+" + _ROLE_NOUN + r")")
ROLE_HEDGE = re.compile(
    # "its role is open", "the purpose stays open", "so the reading is open", "the role beyond X is not derived"
    r"\b" + _ROLE_SUBJ + r"\b(?!\s+(?:in|within|during|on|of)\b)"
    r"(?:\s+(?:beyond|past)\b[^.;|,]{0,50}?)?\s+(?:is|are|was|stays?|remains?|is\s+left|is\s+still)\s+"
    r"(?!(?:only\s+|just\s+)?(?:partly|partially|in\s+part)\b)(?:still\s+|left\s+)?" + _NOT_SHOWN + r"\b|"
    # "the facts do not show the role"
    r"\b(?:do|does|did)\s+not\s+(?:show|say|state|derive|establish|reveal|give|explain|determine|name|tell)\w*"
    r"\s+(?:the|its|this)\s+(?:routine's\s+)?" + _ROLE_NOUN + r"\b|"
    # "what the routine does is not established", "what it does is open"
    r"\bwhat\s+(?:the\s+" + _SELF_NOUN + r"|this\s+" + _SELF_NOUN + r"|it)\s+(?:does|is\s+for)\s+"
    r"(?:is|remains|stays)\s+" + _NOT_SHOWN + r"\b|"
    # "the meaning of the result is unknown"
    r"\b(?:meaning|semantics)\s+of\s+(?:the|its)\s+(?:result|return(?:ed)?\s+value|routine)\s+"
    r"(?:is|are|remains|stays)\s+" + _NOT_SHOWN + r"\b", re.I)


def role_hedge(text, subj=frozenset()):
    """The match of a sentence that says the routine's whole role is open, not derived or not shown
    (ROLE_HEDGE), or None. The routine's own name stands in for "it" in "what NAME does is not shown"."""
    m = ROLE_HEDGE.search(text)
    if m:
        return m
    names = sorted({re.escape(k[1]) for k in subj if k[0] == 'id'}, key=len, reverse=True)
    if names and 'what' in text.lower():
        return re.search(r"\bwhat\s+`?(?:" + '|'.join(names) + r")`?\s+(?:does|is\s+for)\s+(?:is|remains|stays)\s+"
                         + _NOT_SHOWN + r"\b", text, re.I)
    return None


# What a citation must name to tie an entry to its own item: an offset, an address, a callee or
# caller, or a source file. A release or a binary name is shared by every item of the build.
CITE_OFFSET = re.compile(r'\+0[xX]([0-9a-fA-F]+)|\b(?:[Oo]ffsets?|[Aa]ddress(?:es)?|[Aa]ddr|[Aa]t|[Ee]ntry|[Rr]ecord)\s*[:=]?\s*'
                         r'0[xX]([0-9a-fA-F]+)|@\s*0[xX]([0-9a-fA-F]+)')
# A call word, then every routine written in code in the list that follows it ("calls `a`, `b` and `c`").
# Each name of the list is a callee or caller citation, and none counts against the items on the line.
CALL_LIST = re.compile(r'\b(?:calls?|callees?|callers?|calling|called\s+(?:from|by)|reached\s+from)\b[^.|;`]{0,30}'
                       r'((?:`[^`]+`)(?:\s*(?:,|;|/|\band\b|\bor\b)\s*(?:and\s+|or\s+)?`[^`]+`)*)', re.I)
# A path written in an entry: at least two slashes, or one slash and a file extension. Its directory
# names are where the file is, not items the entry states.
PATHLIKE = re.compile(r'(?<![\w/.+@$-])(?:[\w.+@$-]+/){2,}[\w.+@$-]+(?:\([\w.+@$-]+\))?|'
                      r'(?<![\w/.+@$-])[\w.+@$-]+/[\w+@$-]+\.[\w+@$-]+')
# The words a derivation by body reading uses, and those of an identification by matching alone
# (the same name, size or number of calls as a public routine).
BODY_READ = re.compile(r'\bread\s+(?:in\s+full|end[- ]to[- ]end|against|from\s+(?:the|that|this)\s+(?:body|build)|'
                       r'the\s+(?:whole|full|entire)\s+(?:body|routine))|\b(?:whole|entire)\s+body\b', re.I)
MATCH_ONLY = re.compile(r'\bmatched\b[^.;|]{0,60}\b(?:names?|sizes?|calls?)\b|\bsame\s+number\s+of\s+calls\b|'
                        r'\b(?:comparable|similar)\s+size\b|\bis\s+the\s+specification\s+this\s+routine\s+is\s+'
                        r'generated\s+from\b', re.I)
# What a match cannot supply: a datum read from this build. An offset, an immediate value, or the address
# of a callee. The routine's own address and size are the row's identity, not such a datum.
_HEXN = r'0[xX][0-9a-fA-F]+'
BUILD_DATUM = re.compile(
    r'\+' + _HEXN + r'|\boffsets?\s+(?:of\s+)?`?(?:' + _HEXN + r'|\d+)|'
    r'\b(?:immediates?|constants?|literals?|opcodes?|masks?|values?)\s+(?:of\s+)?`?(?:' + _HEXN + r'|-?\d+(?:\.\d+)?)|'
    r'\b(?:calls?|calling|callees?|jumps?\s+to)\b(?:(?!\bbuilds?\b)[^.;|]){0,80}?\b(?:at|address)\s+(?:address\s+)?' + _HEXN,
    re.I)
# The sentence of an entry that says how it was derived, as opposed to what the item does.
EVIDENCE = re.compile(r'\bread\s+(?:in\s+full|against|from|end)\b|\bmatched\b|\bholds\s+the\s+same\b|'
                      r'\bsame\s+number\s+of\s+calls\b|\b(?:compared|checked|derived)\s+(?:with|against|from)\b|'
                      r'\bgenerated\s+from\b|\bdisassembl(?:y|ed)\b', re.I)
SIMILAR = 0.9          # role texts at least this alike are the same text, for the cross-workspace check
CITE_PATH = re.compile(r'\b[\w.+@-]+/[\w.+@-]+/[\w./+@-]+')
CITE_SOURCE = re.compile(r'\b[\w+@-]+\.(?:c|h|cc|cpp|s|asm|u|lst|y|l)\b')
CITE_BINARY = re.compile(r'[\w+@-]+\.(?:o|a|so|bin|elf|u)\b')
LOCATED = re.compile(r'\b(?:address(?:es)?|offsets?|sizes?|bytes?|records?|extents?|callers?|called|sites?|'
                     r'calls?|entry|entries|lanes?)\b|0[xX][0-9a-fA-F]+', re.I)
_NUM = r'(?:0[xX][0-9a-fA-F]+|\d+)'
_RANGE = _NUM + r'(?:\s*(?:[:\-\u2013]|\.\.|\bto\b)\s*' + _NUM + r')?'
_SEP = r'\s*(?:,|;|/|\band\b|\bor\b)\s*(?:and\s+|or\s+)?'
_FIELD = (r'(?:`[^`\s]+`|(?=\w*[_0-9A-Z])\w+)(?:\s*[\[(]\s*' + _RANGE + r'(?:' + _SEP + _RANGE +
          r')*\s*[\])])?')
# The bit positions and field names of the entry's own subject: a list that "bit(s)" or "field(s)" introduces
# and that holds nothing but numbers or field names, each with at most its own bit range. They describe the
# subject, so they are not extra items on the line.
FIELD_LIST = re.compile(r'\bbits?(?:\s+positions?)?\b\s*:?\s*\[?' + _RANGE + r'\]?(?:' + _SEP + r'\[?' + _RANGE +
                        r'\]?)*|\bfields?\b\s*(?::|\bare\b|\bis\b)?\s*' + _FIELD + r'(?:' + _SEP + _FIELD + r')*',
                        re.I)
NUMLIST = re.compile(r'\b(?:0[xX][0-9a-fA-F]+|\d+)\b(?:\s*(?:,|;|\band\b|\bor\b)\s*\b(?:0[xX][0-9a-fA-F]+|\d+)\b)+')
ADDRESS_HEAD = ('offset', 'address', 'addr', 'entry', 'record')
IDENTITY_HEAD = ('address', 'addr', 'offset', 'slot', 'index', 'idx', 'entry', 'record', 'routine', 'ioctl',
                 'request', 'row', 'number', 'no.', '#')   # a column of a data table that says where the row is
SUBJECT_LEAD_WORDS = 3  # a row's subject opens its first cell: at most this many words come before it
ROW_LISTED_ROUTINES = 3  # a row listing this many routines beyond its subject cell must also say what the subject does
ROW_MAX_ROUTINES = 6     # and one listing more than this documents none of them
DATA_CELL_WORDS = 5    # a cell of a data table holds a value, not a sentence: at most this many words
NUMBER_HEAD = ('ioctl', 'entry', 'record', 'routine', 'slot', 'request')
LEAD = re.compile(r'^\s*(?:(?:[-*+]|\d+\.)\s+)?[*_]*')


def bare_text(text):
    """The text without the targets of markdown links."""
    return re.sub(r'\]\([^)]*\)', ']', text)


def unit_keys(u):
    """The items a subject span names: identifiers, numbers and file names."""
    keys = set()
    for m in IDENT.finditer(u):
        nm = m.group(0).rstrip('.')
        if not re.fullmatch(r'[xX][0-9a-fA-F]+', nm):
            keys.add(('id', nm))
    for m in HEXLIT.finditer(u):
        base = re.search(r'([A-Za-z_][\w$]*)$', u[:m.start()]) if m.group(1) else None
        if base and not CONSTANT.fullmatch(base.group(1)):
            continue                      # routine+0xNN is an offset into the routine; REG+0xNN is a register
        keys.add(('hex', int(m.group(2), 16)))
    for m in DECLIT.finditer(u):
        keys.add(('dec', int(m.group(1))))
    for m in FILELIKE.finditer(u):
        keys.add(('file', m.group(0)))
    return keys


def leading_unit(text, bare_numbers=False):
    """The leading identifier of a list item or paragraph: a code span, a code-like word or a
    hex number at its start, after any bullet and emphasis. '' when it starts with prose."""
    t = bare_text(text)
    t = LEAD.sub('', t, count=1)
    t = re.sub(r'^\[(?=`)', '', t)
    m = re.match(r'`([^`]+)`', t)
    if m:
        return m.group(1)
    m = re.match(r'(\+?0[xX][0-9a-fA-F]+|[A-Za-z_][A-Za-z0-9_$.]*[A-Za-z0-9_$])(?![\w(])', t)
    if m and (m.group(0)[0] in '+0' or CODELIKE.match(m.group(0))):
        return m.group(0)
    m = re.match(r'([A-Za-z_][A-Za-z0-9_$]*)\(\)', t)
    if m:
        return m.group(1)
    return ''


def cell_unit(cell, head_cell=''):
    """The subject span of one table cell, or '' when the cell holds no identifier."""
    c = bare_text(cell).strip()
    m = re.search(r'`([^`]+)`', c)
    if m:
        return m.group(1)
    if re.fullmatch(r'[*_]*\+?0[xX][0-9a-fA-F]+[*_]*', c):
        return c.strip('*_')
    if re.fullmatch(r'[*_]*\d+[*_]*', c):
        return c.strip('*_') if any(w in head_cell for w in NUMBER_HEAD) else ''
    for w in c.replace('(', ' (').split():
        w = w.strip('*_,;:')
        if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_$.]*[A-Za-z0-9_$]', w) and CODELIKE.match(w):
            return w
    return ''


def row_subject(text, head):
    """The subject span of a table row: its first cell that holds an identifier."""
    cells = [c.strip() for c in text.strip().strip('|').split('|')]
    if all(re.fullmatch(r':?-{2,}:?|', c) for c in cells):
        return ''
    for k, c in enumerate(cells):
        u = cell_unit(c, head[k] if head and k < len(head) else '')
        if u:
            return u
    return ''


def subject_cell(text, head):
    """The cell of a table row that holds its subject: a short label cell, or the row's first cell when the
    subject opens it. A routine named deeper in a sentence is not the subject: the whole row."""
    cells = [c.strip() for c in text.strip().strip('|').split('|')]
    lead = next((k for k, c in enumerate(cells) if c), 0)
    for k, c in enumerate(cells):
        unit = cell_unit(c, head[k] if head and k < len(head) else '')
        if unit:
            opens = k == lead and len(bare_text(c).split(unit)[0].split()) <= SUBJECT_LEAD_WORDS
            return c if opens or len(c.split()) <= DATA_CELL_WORDS else text
    return text


CITE_COLUMN = re.compile(r'\b(?:grade|source|evidence|basis|rating)s?\b', re.I)   # says how the row was derived
CONSTANT = re.compile(r'[A-Z0-9_$]+')     # a register or constant name, not a routine


def routine_shaped(name):
    return bool(CODELIKE.match(name)) and not CONSTANT.fullmatch(name)


EFFECT = re.compile(r'\b(?:sets?|clears?|enables?|disables?|selects?|stores?|loads?|writes?|replaces?|masks?|shifts?|'
                    r'returns?|computes?|counts?|holds?|controls?|triggers?|raises?|asserts?|resets?|latch(?:es)?|'
                    r'programs?|reports?|indicates?|contains?|bits?)\b', re.I)
_ITEM = r'`[^`]+`(?:\s*\([^)]*\))?'
_SEP = r'\s*(?:,|;|/|\band\b|\bor\b|\bthen\b)\s*(?:(?:and|or|then)\s+)?'
ROUTINE_RUN = re.compile(_ITEM + '(?:' + _SEP + _ITEM + ')+')
SPAN_TAIL = re.compile(r'(?:\s*\([^)]*\)|\+0[xX][0-9a-fA-F]+)+$')


def cite_column(heading):
    """True when a table heading is a column that says how the row was derived (whole words only)."""
    return bool(CITE_COLUMN.search(heading))


def span_routine(span):
    """The routine a code span names, without a trailing (), +0xNN or parenthesised address, or ''."""
    name = SPAN_TAIL.sub('', span.strip())
    return name if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_$]*', name) and routine_shaped(name) else ''


def row_lists(text, subj, head):
    """The longest run of routines written as a list in a table row's cells other than its subject cell and
    its grade or source cells, and the words of those cells that are not code."""
    subject = subject_cell(text, head)
    longest, plain = 0, []
    for k, cell in enumerate(text.strip().strip('|').split('|')):
        if cell.strip() == subject or (k < len(head) and cite_column(head[k])):
            continue
        cell = CALL_LIST.sub(lambda m: m.group(0)[:m.start(1) - m.start(0)], bare_text(cell))
        for run in ROUTINE_RUN.finditer(cell):
            names = (span_routine(x) for x in re.findall(r'`([^`]+)`', run.group(0)))
            longest = max(longest, sum(1 for nm in names if nm and ('id', nm) not in subj))
        plain.append(re.sub(r'`[^`]*`', ' ', cell))
    return longest, ' '.join(plain)


def listed_without_effect(text, subj, head):
    """True when a table row lists routines beyond its subject (the readers of a register, a family to see
    also) without saying what the subject does."""
    longest, plain = row_lists(text, subj, head)
    return longest > ROW_MAX_ROUTINES or (longest >= ROW_LISTED_ROUTINES and not EFFECT.search(plain))


def split_cells(text):
    return [c.strip() for c in bare_text(text).strip().strip('|').split('|')]


def value_cell(cell):
    """The normalised text of a table cell that holds a decoded value: short, with a digit or a code
    span in it (`60`, `0x2bdc`, `1280x1624`, `20 states`, `table at 0x2bdc`). '' for a cell that is
    empty, a dash, or text."""
    c = re.sub(r'[*_]+', '', cell.strip())
    if not c or re.fullmatch(r'[-\u2013\u2014 ]*', c):
        return ''
    if len(c.split()) > DATA_CELL_WORDS or re.search(r'[.!?;:]\s', c):
        return ''
    if re.search(r'\d', c) or '`' in c:
        return c.replace('`', '')
    return ''


def data_row(text, head, subj):
    """The decoded values a row of a structured data table states, as {(column, value)}, or None when
    the row is not one. A data table's rows are mostly values: at least MIN_DATA of the row's cells hold
    one and they are at least half of its cells. The subject's cell and the columns headed address,
    offset, slot or index say where the row is, not what it holds, so they give no value and do not count."""
    cells = split_cells(text)
    if not head or not text.strip().startswith('|') or all(re.fullmatch(r':?-{2,}:?|', c) for c in cells):
        return None
    sk = None
    for k, c in enumerate(cells):
        if cell_unit(c, head[k] if k < len(head) else ''):
            sk = k
            break
    vals, other = set(), 0
    for k, c in enumerate(cells):
        h = head[k] if k < len(head) else ''
        if k == sk or any(w in h for w in IDENTITY_HEAD) or not re.sub(r'[*_`\s]+', '', c):
            continue
        v = value_cell(c)
        if v:
            vals.add((k, v))
        else:
            other += 1
    if len(vals) < MIN_DATA or 2 * len(vals) < len(vals) + other:
        return None
    return vals


def own_values(cells, head=None, data=False):
    """The numbers a table row's own cells hold by themselves: its address, slot or index. They say
    where the row's subject is, so they are its identity, not a derivation of it."""
    own = set()
    for k, c in enumerate(cells or ()):
        h = head[k] if head and k < len(head) else ''
        if data and not any(w in h for w in IDENTITY_HEAD):
            continue
        m = re.fullmatch(r'[*_`]*\+?(?:0[xX]([0-9a-fA-F]+)|(\d+))[*_`]*', c.strip())
        if m:
            v = int(m.group(1), 16) if m.group(1) else int(m.group(2))
            own.add(v)
            own.add(v & 0xfffff)
    return own


COMPARED = re.compile(r'(?:\b(?:like|unlike|not)\b|\bcf\.|\bsame\s+as\b)\s*(?:the\s+)?'
                      + _ITEM + '(?:' + _SEP + _ITEM + ')*', re.I)


def sourced(text, subj, head):
    """True when the grade or source cell of a table row names a routine other than its subject. A constant,
    or a routine only compared with ("like X", "not X"), is not one."""
    if head is None or not text.lstrip().startswith('|'):
        return False
    for k, cell in enumerate(text.strip().strip('|').split('|')):
        if k < len(head) and cite_column(head[k]):
            for sp in re.findall(r'`([^`]+)`', COMPARED.sub(' ', cell)):
                name = span_routine(sp)
                if name and ('id', name) not in subj:
                    return True
    return False


def item_cite(text, subj, own=frozenset(), head=None):
    """True when the entry names an offset, address, callee or source file other than its own
    subject or the row's own address cells. A table row's grade or source cell may name the routine."""
    t = bare_text(text)
    for m in CITE_OFFSET.finditer(t):
        h = int(next(g for g in m.groups() if g), 16)
        if ('hex', h) not in subj and h not in own and (h & 0xfffff) not in own:
            return True
    for m in CALL_LIST.finditer(t):
        if any(('id', n.strip()) not in subj for n in re.findall(r'`([^`]+)`', m.group(1))):
            return True
    for m in CITE_PATH.finditer(t):
        if ('file', m.group(0)) not in subj:
            return True
    for m in CITE_SOURCE.finditer(t):
        if ('file', m.group(0)) not in subj and ('id', m.group(0)) not in subj:
            return True
    # a binary together with a routine of it other than the subject: where the derivation was read
    if CITE_BINARY.search(t):
        for sp in re.findall(r'`([^`]+)`', t):
            sp = sp.strip()
            if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_$]*', sp) and ('id', sp) not in subj:
                return True
    return sourced(t, subj, head)


def data_items(text, subj, own=frozenset()):
    """The items an entry states about its subject: numbers and code names other than the subject's
    own and the row's address cells."""
    t = bare_text(text)
    items = set()
    for plus, h in HEXLIT.findall(t):
        v = int(h, 16)
        if ('hex', v) not in subj and v not in own and (v & 0xfffff) not in own:
            items.add(('hex', v))
    for m in DECLIT.finditer(t):
        v = int(m.group(1))
        if v >= 2 and ('dec', v) not in subj and v not in own:
            items.add(('dec', v))
    for sp in re.findall(r'`([^`]+)`', t):
        sp = sp.strip()
        if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_$.]*[A-Za-z0-9_$]', sp) and ('id', sp) not in subj:
            items.add(('id', sp))
    return items


def open_split(text):
    """The entry without the sentences that say something is unknown, and those sentences."""
    cells, dropped = [], []
    for cell in bare_text(text).split('|'):
        keep = []
        for sent in re.split(r'(?<=[.!?;])\s+', cell.strip()):
            if UNKNOWN.search(sent):
                dropped.append(sent)
            elif sent:
                keep.append(sent)
        cells.append(' ' + ' '.join(keep) + ' ' if keep else ' ')
    return '|'.join(cells), dropped


def row_items(text, subj, own, head):
    """The items an entry states about its subject. A row of a structured data table gets one item per
    cell that holds a decoded value (a pure integer included), unless the column says where the row is;
    the rest of the row is read as before."""
    vals = data_row(text, head, subj)
    if vals is None:
        return data_items(text, subj, own)
    cells = split_cells(text)
    keep = ['' if any(k == c for c, v in vals) else cells[k] for k in range(len(cells))]
    own = own_values(cells, head, True)
    return data_items('|'.join(' %s ' % c for c in keep), subj, own) | {('cell', k, v) for k, v in vals}


def stated(text, subj, own, head=None):
    return bool(LABEL.search(text) and len(role_words(text, subj)) >= MIN_ROLE_WORDS
                and len(row_items(text, subj, own, head)) >= MIN_DATA)


def computes_lead(text):
    """The first clause that follows the entry's label (established or inferred), or its first clause."""
    m = LABEL.search(text)
    rest = text[m.end():] if m else text
    return re.split(r'(?<=[.;:])\s', rest.strip(), maxsplit=1)[0]


def computes(text):
    """True when the entry names inputs and outputs and describes an operation on data. The input and output
    words are no credit by themselves: the operation words decide, and an entry that opens as a copy, store,
    load or dispatch needs two different ones, because one is usually address or counter bookkeeping."""
    if not (COMPUTES_IN.search(text) and COMPUTES_OUT.search(text)):
        return False
    text = COMPUTES_NEG.sub('', text)
    ops = {m.group(0).lower() for m in COMPUTES_OP.finditer(text)}
    if not ops:
        return False
    lead = computes_lead(text)
    if COMPUTES_MOVE.match(lead) and not COMPUTES_OP.search(lead):
        return len(ops) >= 2
    return True


# An entry that closes with this label says its facts were written quickly and not yet checked against the
# binary or the source: whatever else it says, it earns at most "located".
UNVERIFIED = re.compile(r'\bunverified\.(\s*\|?\s*)$', re.I)

# An entry whose role comes from the routine's name, not from its facts, says so with this label
# (README-analysis.md, "Review cap"). A name is a guess about the role, so the entry earns at most located.
FROM_NAME = re.compile(r'\bRole \(from name\):', re.I)

# The marker a reviewer adds to an entry after checking it against its facts. A file that the config lists in
# "review_required" credits an entry beyond located only when the entry carries this line.
REVIEWED = re.compile(r'\bReviewed:\s*\d{4}-\d{2}-\d{2}\b')


def review_required(cfg, rel):
    """True when the config's review_required globs name the file at rel (a path under the repository)."""
    return any(fnmatch.fnmatchcase(rel, g) for g in cfg.get('review_required', []))


def role_cap(text):
    """The reason a bulk entry's role caps at located (a hedge, a name-derived or unverified role), or ''."""
    bare = bare_text(text)
    m = HEDGE.search(bare) or role_hedge(bare) or FROM_NAME.search(bare) or UNVERIFIED.search(bare) or UNKNOWN.search(bare)
    return 'the role says "%s"' % m.group(0).strip() if m else ''


def classify(text, subj=frozenset(), head=None):
    """The status of one entry (see classify_read). An entry that closes with the Unverified label is graded
    as if it closed with Inferred, so its content is read the same way and the hedge words do not read the
    label, and then capped at located. An entry with a "Role (from name):" sentence is capped the same way."""
    bare = bare_text(text)
    if FROM_NAME.search(bare):
        status, _ = classify_read(text, subj, head)
        return ('located' if status == 'understood' else status), False
    if not UNVERIFIED.search(bare):
        return classify_read(text, subj, head)
    status, _ = classify_read(UNVERIFIED.sub(r'Inferred.\1', text), subj, head)
    return ('located' if status == 'understood' else status), False


def classify_read(text, subj=frozenset(), head=None):
    """The status one entry (a table row, a list item, a paragraph or a header comment)
    earns for its subject. The entry must carry a derivation citation specific to the item, one
    that is not the row's own address. Behaviour labelled unknown, or hedged as not derived, is
    located. With an established or inferred label, enough words of role that do not merely
    restate the subject's name, and at least MIN_DATA items stated about the subject, it is
    understood. An "unknown" about a sub-fact does not demote an entry whose role and effect, read without
    the sentences that say it, still qualify: it stays understood and is returned as open, so the summary
    can count it. The result is (status, open)."""
    status, open_, _why = read_why(text, subj, head)
    return status, open_


MATCH_WHY = ('it identifies the routine by a match to a public routine and states no offset, constant or callee '
             'read from this build (at most located)')


def read_why(text, subj=frozenset(), head=None):
    """classify_read with the reason an entry falls short of understood, in words an author can act on
    ('' when it is understood). The result is (status, open, why)."""
    t = bare_text(text)
    own = frozenset()
    if head is not None and t.strip().startswith('|'):
        own = own_values([c.strip() for c in t.strip().strip('|').split('|')])
    if not item_cite(t, subj, own, head):
        return 'named-only', False, 'it cites no address, callee or source file beyond its own subject'
    if HEDGE.search(t):
        m = HEDGE.search(t)
        loc = LOCATED.search(t)
        return (('located' if loc else 'named-only'), False,
                'it says "%s", which leaves the role not derived (at most located)' % m.group(0))
    m = role_hedge(t, subj)
    if m:
        return (('located' if LOCATED.search(t) else 'named-only'), False,
                'it says "%s", which leaves the role open (at most located)' % m.group(0))
    if UNKNOWN.search(t):
        rest, dropped = open_split(t)
        if (not any(ROLE_UNKNOWN.search(d) for d in dropped) and item_cite(rest, subj, own, head)
                and stated(rest, subj, own, head)):
            st = identified('understood', rest, t)
            return st, True, MATCH_WHY if st != 'understood' else ''
        return (('located' if LOCATED.search(t) else 'named-only'), False,
                'a sentence says the role or effect is unknown (at most located)')
    if stated(t, subj, own, head):
        st = identified('understood', t, t)
        return st, False, MATCH_WHY if st != 'understood' else ''
    why = []
    if not LABEL.search(t):
        why.append('no %s label' % ' or '.join(n.capitalize() for n in LABELS))
    if len(role_words(t, subj)) < MIN_ROLE_WORDS:
        why.append('fewer than %d role words that do not restate the routine name' % MIN_ROLE_WORDS)
    if len(row_items(t, subj, own, head)) < MIN_DATA:
        why.append('fewer than %d items (numbers or code names) stated about the routine' % MIN_DATA)
    return 'named-only', False, ' and '.join(why) or 'the role is not stated'


def match_only(text):
    """True when an entry identifies its item by a match alone (the public routine of the same name, size
    or number of calls) and says nothing of reading the body."""
    return bool(MATCH_ONLY.search(text)) and not BODY_READ.search(text)


def build_datum(text):
    """True when an entry states something read from the binary's own build: an offset, an immediate value
    or the address of a callee."""
    return bool(BUILD_DATUM.search(text))


def identified(status, text, whole):
    """The status of an entry that would be understood. One that identifies its item by a match alone
    and states no datum of its own build is a claim about the public routine, not a reading of this one:
    it locates the item."""
    if status == 'understood' and match_only(whole) and not build_datum(whole):
        return 'located'
    return status


def skeleton(text):
    """The sentence skeleton of an entry: identifiers, file names and numbers masked, punctuation
    and case dropped. Entries that differ only in the items they name share one."""
    t = bare_text(text)
    t = re.sub(r'`[^`]*`', ' ID ', t)
    t = FILELIKE.sub(' ID ', t)
    t = HEXLIT.sub(' ID ', t)
    t = re.sub(r'\b\w*[_0-9]\w*\b|\b\w+[a-z][A-Z]\w*\b', ' ID ', t)
    t = re.sub(r'[^A-Za-z]+', ' ', t)
    out = []
    for w in t.lower().split():
        if w == 'id' and out and out[-1] == 'id':
            continue
        out.append(w)
    return ' '.join(out)


# The words a generated frame varies from row to row without saying anything new: the data type, its
# signedness and the count of components ("from three signed bytes", "from four unsigned shorts").
TYPE_WORD = re.compile(r'\b(?:un)?signed\b|\b(?:bytes?|shorts?|integers?|ints?|floats?|doubles?)\b|'
                       r'\b(?:one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|sixteen)\b', re.I)


def cap_key(text, short=False):
    """What the template cap compares. A sentence is its skeleton with the type and count words masked too, so
    one frame filled with different types is one sentence. A short cell of a data table is compared whole,
    as written: the same few words in many rows are one cell repeated, while the same words around
    different values (a register number, a bit) stay apart."""
    if short:
        return 'cell: ' + ' '.join(re.sub(r'[*_`]+', '', bare_text(text)).lower().split())
    out = []
    for w in skeleton(TYPE_WORD.sub(' TYPEWORD ', text)).split():
        if w == 'typeword' and out and out[-1] in ('typeword', 'id'):
            continue
        out.append(w)
    return ' '.join(out)


def sentences(text):
    """The sentences of an entry: each table cell, then each sentence inside it."""
    out = []
    for cell in bare_text(text).split('|'):
        for sent in re.split(r'(?<=[.!?;])\s+', cell.strip()):
            if sent.strip():
                out.append(sent.strip())
    return out


def sentence_cells(text):
    """(sentence, short) for each sentence of an entry: short is True for a sentence of a cell that is no
    more than a label or value (DATA_CELL_WORDS words)."""
    out = []
    for cell in bare_text(text).split('|'):
        short = len(re.sub(r'[*_`]+', '', cell).split()) <= DATA_CELL_WORDS
        for sent in re.split(r'(?<=[.!?;])\s+', cell.strip()):
            if sent.strip():
                out.append((sent.strip(), short))
    return out


READING_BINARY_EXT = re.compile(r'\.(?:o|so|a|ko|elf|sym|bin|exe)$')


def reading_head(line):
    """True for a heading that is the header of a routine reading: it gives an exact address and the binary
    the routine is in (a path, a file name with an extension, or a name written before the address as
    `name:0xADDR`). The paragraphs under it are one entry with it. A heading without both is a section
    title, and its paragraphs stay what they were."""
    t = re.sub(r'^#+\s*', '', line.strip()).replace('`', ' ')
    if not any(not plus for plus, _h in HEXLIT.findall(t)):
        return False
    if re.search(r'[A-Za-z_][\w.+-]*:0[xX][0-9a-fA-F]', t):
        return True
    for m in PATHTOK.finditer(HEXLIT.sub(' ', t)):
        tok = m.group(0).strip('.,;:')
        if '/' in tok or (FILELIKE.fullmatch(tok) and not tok.rsplit('.', 1)[-1].isdigit()):
            return True
    return False


def reading_list_head(line):
    """True for a list item that is only the header of a routine reading: `name` in `binary` at 0xADDR,
    with nothing after it. Indented paragraphs after it, blank lines between them included, are its text."""
    return bool(re.match(r'\s*[-*+]\s+`[^`]+`\s+in\s+`[^`]+`(?:\s+at\s+0[xX][0-9a-fA-F]+)?\s*[.:]?\s*$', line))


def heading_subject(line):
    """The routine a reading's heading names, or '' when it names none and the paragraph must: a leading
    code span that is not a binary, or else the one code-like word left when the binary and address are
    taken out."""
    t = re.sub(r'^#+\s*', '', line.strip())
    m = re.match(r'`([^`\s/]+)`', t)
    if m and not READING_BINARY_EXT.search(m.group(1)):
        return m.group(1)
    t = re.sub(r'`[^`]*(?:/|\.(?:o|so|a|ko|elf|sym|bin|exe))`', ' ', t)
    t = re.sub(r'\S*0[xX][0-9a-fA-F]+\S*', ' ', t)
    t = re.sub(r'\b\S+\.(?:o|so|a|ko)\b', ' ', t)
    t = re.sub(r'\S*/\S*', ' ', t)
    return cell_unit(t)


def md_entries(lines):
    """Group the lines of a document into entries. Returns (entries, entry_of, folded): entries is a list of
    the line indexes of each, entry_of maps a line index to its entry, and folded maps an entry to 'head'
    or 'list' when it is a routine header that blank lines do not close.
    An entry is a table row, a list item with its continuation lines, or a paragraph. A routine reading
    also takes the paragraphs after its header (reading_head, reading_list_head), so the binary and address
    the header gives are part of the entry that says what the routine does."""
    entry_of, entries, cur, efence = {}, [], None, False
    folded = {}          # entry -> 'head' or 'list' for a routine header that blank lines do not close
    fold = None
    for i, ln in enumerate(lines):
        s = ln.strip()
        if s.startswith('```'):
            efence, cur, fold = not efence, None, None
            continue
        if efence:
            continue
        listed = re.match(r'([-*+]|\d+\.)\s', s)
        if s.startswith('#'):
            cur = fold = None
            if reading_head(s):
                entries.append([i])
                entry_of[i] = fold = len(entries) - 1
                folded[fold] = 'head'
        elif not s:
            cur = None
        elif s.startswith('|'):
            entries.append([i])
            entry_of[i] = len(entries) - 1
            cur = fold = None
        else:
            if listed:
                fold = None
            elif cur is None and fold is not None:
                if folded[fold] == 'head' or ln[:1].isspace():
                    cur = fold
                else:
                    fold = None
            if cur is None or listed:
                entries.append([])
                cur = len(entries) - 1
                if reading_list_head(s):
                    fold = cur
                    folded[fold] = 'list'
            entries[cur].append(i)
            entry_of[i] = cur
    return entries, entry_of, folded


class Entry:
    """One table row, list item, paragraph or header comment, with what it earns."""
    __slots__ = ('text', 'level', 'skel', 'capped', 'nsd_capped', 'keys', 'subj', 'sents', 'nsd_sents',
                 'open', 'computes', 'data', 'reused')

    def __init__(self, text, level, subj=frozenset(), open_=False, data=False):
        self.text, self.level, self.subj, self.open, self.data = text, level, subj, open_, data
        self.computes = level == 'understood' and computes(open_split(text)[0] if open_ else bare_text(text))
        self.skel = skeleton(text)
        self.capped = self.nsd_capped = self.reused = False
        self.keys = None
        # (skeleton, role words) of each sentence long enough to state anything; the sentences that
        # say no software depends on a fact are counted apart, for the no-dependency status
        self.sents, self.nsd_sents = [], []
        for sent, short in sentence_cells(text):
            if NSD_PHRASE.search(sent):
                self.nsd_sents.append(skeleton(sent))
            elif open_ and UNKNOWN.search(sent):
                continue                  # an open sub-fact is not one of the entry's role sentences
            elif plain_words(sent) >= 3:
                # a short cell of a data-table row counts only as the same cell repeated in other rows
                self.sents.append((cap_key(sent, data and short), len(role_words(sent, subj)),
                                   bool(EVIDENCE.search(sent))))

    def cap(self, count):
        """True when too much of the entry is a sentence that more than TEMPLATE_CAP entries share:
        most of its sentences are, or what is left of it has too few role words to state a role. In a row of
        a structured data table that states decoded values of its own, repeated words
        around different values are not one sentence repeated: a short cell of such a row is a template only
        when the same cell, word for word, recurs in more than TEMPLATE_CAP entries."""
        over = [n for sk, n, ev in self.sents if count[sk] > TEMPLATE_CAP]
        if not over:
            return False
        # the sentence that says how the entry was derived is judged on its own: a unique role sentence
        # beside a shared evidence sentence does not make the evidence the entry's own
        if any(ev and count[sk] > TEMPLATE_CAP for sk, n, ev in self.sents if sk is not None):
            return True
        left = sum(n for sk, n, ev in self.sents if count[sk] <= TEMPLATE_CAP)
        return 2 * len(over) > len(self.sents) or left < MIN_ROLE_WORDS

    def tokens(self):
        """The file and path names the entry writes, for the binaries it cites."""
        if self.keys is None:
            self.keys = frozenset(m.group(0) for m in PATHTOK.finditer(self.text.replace('`', ' ')))
        return self.keys


# A path as a document writes it may start with ./, / or any number of ../ (a page in a deeper directory
# links into root/ with more of them); all of those are dropped before it is compared with a binary's path.
PATH_PREFIX = re.compile(r'^(?:\.\./|\./|/)+')
PATHTOK = re.compile(r'[\w.+@$-]+(?:/[\w.+@$-]+)*(?:\([\w.+@$-]+\))?')


def line_items(text, subj=frozenset()):
    """How many things one line names: distinct identifiers, plus numbers written as a list. For an entry
    with a subject, the bit positions and fields of that subject (FIELD_LIST) are not counted."""
    t = bare_text(text)
    if subj:
        t = FIELD_LIST.sub(' ', t)
    # a callee or caller is a citation of the subject, and a path says where its file is: neither is
    # another item the line documents
    t = CALL_LIST.sub(lambda m: m.group(0)[:m.start(1) - m.start(0)], t)
    t = PATHLIKE.sub(' ', t)
    items = set()
    for sp in re.findall(r'`([^`]*)`', t):
        sp = sp.strip()
        if re.fullmatch(r'[+-]?(?:0[xX][0-9a-fA-F]+|\d+)', sp):
            continue
        if re.search(r'\s', sp):
            items.add(sp)
            continue
        for m in IDENT.finditer(sp):
            nm = m.group(0)
            if '.' not in nm.strip('.') and not re.fullmatch(r'[xX][0-9a-fA-F]+', nm):
                items.add(nm)
    rest = re.sub(r'`[^`]*`', ' ', t)
    rest = re.sub(r'\b\d\w*', ' ', rest)
    for m in IDENT.finditer(rest):
        nm = m.group(0).rstrip('.')
        if '.' in nm:
            continue
        if CODELIKE.match(nm) or rest[m.end():m.end() + 1] == '(':
            items.add(nm)
    n = len(items)
    for m in NUMLIST.finditer(t):
        n += len(re.findall(r'0[xX][0-9a-fA-F]+|\d+', m.group(0)))
    return n


def ctx_match(ctx, words):
    return any(re.search(r'\b' + re.escape(w.strip()), ctx) for w in words)


def dec_contexts(text, head=None):
    """(value, context) for each decimal number in a line: the three words before it and the
    one after, or, for a table cell that is only the number, the column heading."""
    out = []
    cells = None
    if head is not None and text.strip().startswith('|'):
        cells = [c.strip() for c in text.strip().strip('|').split('|')]
    for m in DECLIT.finditer(text):
        before = re.findall(r'[A-Za-z0-9_]+', text[:m.start()])[-3:]
        after = re.findall(r'[A-Za-z0-9_]+', text[m.end():])[:1]
        ctx = ' '.join(before + after).lower()
        if cells is not None:
            for k, c in enumerate(cells):
                if c.strip('`*') == m.group(1) and k < len(head):
                    ctx += ' ' + head[k]
                    break
        out.append((int(m.group(1)), ctx))
    return out


SIZE_ONLY = re.compile(r'(?:id )?is an? # byte(?: [a-z])?(?: [a-z]+)? (?:routine|function)')


def role_signature(text):
    """The role clause of a list item or paragraph, masked for comparison across workspaces: the text
    after its heading ("`name` in path:") up to the first semicolon or sentence end and before "and it
    occupies"; code spans, numbers and case dropped. '' when it is too short to compare."""
    t = re.sub(r'^\s*(?:[-*+]|\d+\.)\s*', '', bare_text(text).strip())
    m = re.match(r'[^:;]{0,200}?:\s+', t)
    if m:
        t = t[m.end():]
    t = re.split(r';|(?<=[a-z0-9)])\.\s', t, maxsplit=1)[0]
    t = re.split(r',\s+and\s+(?:in\s+the\s+[^,;]*?\s+)?it\s+occupies', t, maxsplit=1)[0]
    t = re.sub(r'`[^`]*`', ' ID ', t)
    t = re.sub(r'\b(?:0[xX][0-9a-fA-F]+|\d+)\b', ' # ', t)
    t = ' '.join(re.sub(r'[^a-z# ]+', ' ', t.lower()).split())
    if SIZE_ONLY.fullmatch(t):
        return ''       # "`f` is a 440-byte routine": every reading opens so; it says nothing of the role
    return t if len(t.split()) >= 4 else ''


def similar(a, b, cache):
    """True when two masked role texts are identical or at least SIMILAR alike."""
    if a == b:
        return True
    key = (a, b) if a < b else (b, a)
    if key not in cache:
        sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
        cache[key] = (sm.real_quick_ratio() >= SIMILAR and sm.quick_ratio() >= SIMILAR
                      and sm.ratio() >= SIMILAR)
    return cache[key]


def ambiguous(name):
    return len(name) <= 3 or re.fullmatch(r'[a-z]+', name) is not None


class Hit:
    __slots__ = ('file', 'line', 'ref', 'section', 'level', 'nsd', 'code', 'ctx', 'order', 'ent', 'path')

    def __init__(self, file, line, ref, section, level, nsd, code, ctx, order, ent=None, path=''):
        self.path = path
        self.file, self.line, self.ref, self.section = file, line, ref, section
        self.level, self.nsd, self.code, self.ctx, self.order, self.ent = level, nsd, code, ctx, order, ent

    def raw(self):
        return 'no-software-dependency' if self.nsd else self.level

    def templated(self):
        """True when the entry's sentence skeleton is shared by too many entries to be credited."""
        if self.ent is None:
            return False
        if self.nsd:
            return self.ent.nsd_capped
        return self.ent.capped and RANK[self.raw()] > RANK['located']

    def reused(self):
        """True when the entry's role text is the sibling workspace's text for the same function and the
        entry states no datum of its own build."""
        return (self.ent is not None and self.ent.reused and not self.nsd
                and RANK[self.raw()] > RANK['located'])

    def status(self):
        return 'located' if self.templated() or self.reused() else self.raw()


_GRADER_VERSION = None


def grader_version():
    """A hash of the code a page's parse result is a function of."""
    global _GRADER_VERSION
    if _GRADER_VERSION is None:
        h = hashlib.sha256()
        for name in ('inventory_grade.py', '_families.py', '_family_bulk.py', 'inventory_common.py', 'inventory_io.py'):
            with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), name), 'rb') as f:
                h.update(f.read() + b'\0')
        _GRADER_VERSION = h.hexdigest()
    return _GRADER_VERSION


def page_key(kind, rel, index, needs_review, data):
    h = hashlib.sha256()
    for part in (grader_version(), kind, rel, str(index), str(needs_review)):
        h.update(part.encode() + b'\0')
    h.update(data)
    return h.hexdigest()


def load_record(path, key):
    """The cached parse of a page, or None when there is none, it is for other input or it cannot be read."""
    if path is None:
        return None
    try:
        with open(path, 'rb') as f:
            got_key, rec = pickle.load(f)
    except Exception:
        return None
    return rec if got_key == key else None


def store_record(path, key, rec):
    """Write the record beside the others, replacing the page's older one. A cache that cannot be written is
    skipped: it only makes the next run slower."""
    if path is None:
        return
    tmp = '%s.%d.tmp' % (path, os.getpid())
    try:
        blob = pickle.dumps((key, rec), pickle.HIGHEST_PROTOCOL)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(tmp, 'wb') as f:
            f.write(blob)
        os.replace(tmp, path)
    except (OSError, pickle.PickleError, RecursionError):
        try:
            os.remove(tmp)
        except OSError:
            pass


class DocIndex:
    """Where the repository's own text mentions each name and number."""

    def __init__(self, repo, cfg, siblings=None, cache=None):
        self.names = collections.defaultdict(list)
        self.files = collections.defaultdict(list)
        self.hexes = collections.defaultdict(list)     # value -> [(hit, plus)]
        self.decs = collections.defaultdict(list)
        self.defs = collections.defaultdict(list)      # value -> [hit] for header #define / enum values
        self.order = 0
        self.entries = []                              # every prose entry, for the template cap
        self.families, self.family_problems = [], []   # the family blocks of the prose, and what is wrong in them
        self.entry_log = []                            # (file, first line, folded kind, subject, entry) of each, for lint
        self.repo = repo
        self.cfg = cfg
        self.cache = cache                             # directory of per-page parse records, or None
        d = cfg['docs']
        index = set()
        for p in d.get('index', []):
            index.update(expand(self.repo, p))
        skip = set()
        for p in d.get('skip', []):
            skip.update(expand(self.repo, p))
        seen = set()
        for kind, pats in (('md', d.get('prose', [])), ('h', d.get('headers', []))):
            for pat in pats:
                for rel in expand(self.repo, pat):
                    if rel in seen or rel in skip:
                        continue
                    seen.add(rel)
                    self.read_page(kind, rel, rel in index)
        for rel in sorted(index):
            if rel not in seen and rel not in skip and os.path.isfile(os.path.join(self.repo, rel)):
                seen.add(rel)
                self.read_page('md', rel, True)
        dumps = set()
        for p in d.get('dumps', []):
            dumps.update(expand(self.repo, p))
        for pat in d.get('tables', []):
            for rel in expand(self.repo, pat):
                if rel in seen or rel in skip or rel in dumps:
                    continue
                seen.add(rel)
                self.read_page('table', rel, False)
        self.cap_entries()
        self.sibling_report = self.check_siblings(siblings)

    def read_page(self, kind, rel, index):
        """Add one page. What parsing a page gives depends only on the page, its path, the grader's code, `index`
        and whether it needs review, so the result is cached per page and replayed here in file order."""
        if kind == 'md':
            with open(os.path.join(self.repo, rel), encoding='utf-8', errors='replace') as f:
                data = '\n'.join(md_lines(rel, f.read())).encode()      # the text the parser sees
        else:
            with open(os.path.join(self.repo, rel), 'rb') as f:
                data = f.read()
        key = page_key(kind, rel, index, review_required(self.cfg, rel), data)
        path = os.path.join(self.cache, hashlib.sha256((kind + ' ' + rel).encode()).hexdigest() + '.pkl') \
            if self.cache else None
        rec = load_record(path, key)
        if rec is None:
            page = DocIndex(self.repo, {'docs': {}, 'review_required': self.cfg.get('review_required', [])})
            if kind == 'table':
                page.read_table(rel)
            else:
                (page.read_md if kind == 'md' else page.read_header)(rel, index)
            rec = page.record()
            store_record(path, key, rec)
        self.replay(rec)

    def record(self):
        """What parsing one page left in this (scratch) index, hits flattened in the order they were made."""
        hits = ([('names', k, None, h) for k, hs in self.names.items() for h in hs]
                + [('files', k, None, h) for k, hs in self.files.items() for h in hs]
                + [('hexes', k, plus, h) for k, hs in self.hexes.items() for h, plus in hs]
                + [('decs', k, None, h) for k, hs in self.decs.items() for h in hs]
                + [('defs', k, None, h) for k, hs in self.defs.items() for h in hs])
        hits.sort(key=lambda e: e[3].order)
        return {'hits': hits, 'n': self.order, 'entries': self.entries, 'entry_log': self.entry_log,
                'families': self.families, 'family_problems': self.family_problems}

    def replay(self, rec):
        """Append a page's record: its hits take the next order numbers, as if the page had been parsed here."""
        base, renumbered = self.order, set()
        for name, k, plus, h in rec['hits']:
            if id(h) not in renumbered:
                renumbered.add(id(h))
                h.order += base
            getattr(self, name)[k].append(h if plus is None else (h, plus))
        self.order = base + rec['n']
        self.entries += rec['entries']
        self.entry_log += rec['entry_log']
        self.families += rec['families']
        self.family_problems += rec['family_problems']

    def cap_entries(self):
        """Mark each entry that shares too many sentences with the others as templated."""
        count = collections.Counter(sk for e in self.entries for sk in {sk for sk, n, ev in e.sents if sk is not None})
        ncount = collections.Counter(sk for e in self.entries for sk in set(e.nsd_sents))
        for e in self.entries:
            e.capped = e.cap(count)
            e.nsd_capped = any(ncount[sk] > TEMPLATE_CAP for sk in e.nsd_sents)

    def check_siblings(self, siblings):
        """Mark each understood entry whose role text is, or is at least SIMILAR to, the sibling workspace's
        text for a function of the same name, when the entry states no datum of its own build: nobody
        showed that the text was read from this binary. Returns what was checked, for the headline."""
        roles, used, skipped = siblings if siblings is not None else ({}, {}, [('(none)', 'no sibling workspace configured')])
        report = {'siblings': sorted(used), 'commits': dict(used), 'skipped': skipped, 'compared': 0, 'reused': 0}
        if not used:
            return report
        cache = {}
        for e in self.entries:
            if e.level != 'understood' or e.text.lstrip().startswith('|'):
                continue
            sig = role_signature(e.text)
            if not sig:
                continue
            cands = [r for k in sorted(e.subj) if k[0] == 'id' for r in roles.get(k[1], ())]
            if not cands:
                continue
            report['compared'] += 1
            if not build_datum(e.text) and any(similar(sig, c, cache) for c in cands):
                e.reused = True
                report['reused'] += 1
        return report

    def hit(self, file, line, ref, section, level, nsd, code, ctx, ent=None, path=''):
        self.order += 1
        return Hit(file, line, ref, section, level, nsd, code, ctx, self.order, ent, path)

    def add_text(self, file, n, ref, section, text, level, nsd, code_spans, code_all, ctx, head=None,
                 subj=frozenset(), ent=None):
        """Index one line. code_spans are the parts written as code. level is what the
        entry holding the line earns, which a line naming many items does not get. Only the
        entry's subject (the keys in subj) earns it; every other item the line names is a mention."""
        if head is None:
            capped = line_items(text, subj) > MAX_ITEMS
        else:
            capped = (line_items(subject_cell(text, head), subj) > MAX_ITEMS
                      or listed_without_effect(text, subj, head))
        if capped:
            level, nsd = 'named-only', False

        def hit(k, code, c=ctx):
            if k in subj:
                return self.hit(file, n, ref, section, level, nsd, code, c, ent)
            return self.hit(file, n, ref, section, 'named-only', False, code, c, ent)
        code_text = ' '.join(code_spans)
        seen = set()
        for m in IDENT.finditer(code_text):
            nm = m.group(0).rstrip('.')
            if nm in seen:
                continue
            seen.add(nm)
            h = hit(('id', nm), True)
            if '/' in code_text[max(0, m.start() - 1):m.end() + 1]:
                # a name written as the end of a path: remember the path, for file rows that match by it
                h.path = next((t for t in PATHTOK.findall(code_text) if '/' in t and nm in t.split('/')[-1]), '')
            self.names[nm].append(h)
        if not code_all:
            for m in IDENT.finditer(re.sub(r'`[^`]*`', ' ', text)):
                nm = m.group(0).rstrip('.')
                if nm in seen:
                    continue
                call = text[m.end():m.end() + 1] == '('
                if not call and not CODELIKE.match(nm):
                    continue
                seen.add(nm)
                self.names[nm].append(hit(('id', nm), call))
        ftext = code_text if not code_all else text
        paths = [(m.start(), m.end(), m.group(0)) for m in PATHTOK.finditer(ftext)]
        for m in FILELIKE.finditer(ftext):
            # the path the document wrote around the file name: a file row is matched by it, not by the name
            wrote = next((t for a, b, t in paths if a <= m.start() and m.end() <= b), m.group(0))
            h = hit(('file', m.group(0)), True)
            h.path = wrote
            self.files[m.group(0)].append(h)
        for plus, h in set(HEXLIT.findall(text)):
            v = int(h, 16)
            self.hexes[v].append((hit(('hex', v), True), bool(plus)))
        for v, dctx in dec_contexts(text, head):
            self.decs[v].append(hit(('dec', v), True, dctx))

    def read_md(self, rel, index):
        lines = md_lines(rel, open(os.path.join(self.repo, rel), encoding='utf-8', errors='replace').read())
        section, ref = '', rel
        fence = False
        # paragraphs carry the "no shipped software" label to every line in them
        paras, cur = [], []
        for i, ln in enumerate(lines):
            s = ln.strip()
            brk = (not s or s.startswith('```') or s.startswith('#') or s.startswith('|')
                   or re.match(r'([-*+]|\d+\.)\s', s))
            if brk and cur:
                paras.append(cur)
                cur = []
            if s:
                cur.append(i)
                if s.startswith('|') or s.startswith('#') or s.startswith('```'):
                    paras.append(cur)
                    cur = []
        if cur:
            paras.append(cur)
        nsd_line = set()
        for p in paras:
            ptext = ' '.join(lines[i] for i in p)
            if NSD_PHRASE.search(ptext) and NSD_ROUTES.search(ptext):
                nsd_line.update(p)
        entries, entry_of, folded = md_entries(lines)
        in_family = set()
        for start, heading, body in ([] if index else _families.blocks(lines)):
            in_family.update(range(start + 1, start + 1 + len(body)))
            self.read_family(rel, start, heading, body)
        needs_review = review_required(self.cfg, rel)
        entry_obj = {}
        head_unit = {}       # the routine a folded heading's paragraph names, written on the heading line
        head = None
        prev_table = False
        hunit = ''
        for i, ln in enumerate(lines):
            n = i + 1
            st = ln.strip()
            if st.startswith('```'):
                fence = not fence
                continue
            if i in in_family:
                continue
            if not fence and re.match(r'#{1,6}\s', ln):
                section = re.sub(r'^#+\s*', '', ln).strip()
                ref = '%s#%s' % (rel, slug(section))
                hunit = cell_unit(section)
            is_table = not fence and st.startswith('|')
            is_head = is_table and not prev_table
            if is_head:
                head = [c.strip().lower() for c in st.strip('|').split('|')]
            prev_table = is_table
            subj, ent = frozenset(), None
            if fence:
                level = 'named-only'          # a listing restates its subject
                spans, code_all = [ln], True
            else:
                e = entry_of.get(i)
                if e is not None and e not in entry_obj:
                    etext = ' '.join(lines[j] for j in entries[e])
                    if e in folded:
                        # the header ends where the role begins, so an address in the role is not the header's
                        lead = re.sub(r'^#+\s*', '', lines[entries[e][0]].strip()).rstrip(':.')
                        etext = lead + ': ' + ' '.join(lines[j].strip() for j in entries[e][1:])
                    if is_table:
                        unit = '' if is_head else row_subject(ln, head)
                    elif folded.get(e) == 'head':
                        unit = heading_subject(lines[entries[e][0]]) or leading_unit(etext.split(': ', 1)[-1])
                    else:
                        unit = leading_unit(lines[entries[e][0]]) or hunit
                    keys = frozenset(unit_keys(unit)) if unit else frozenset()
                    lvl, opn = (('named-only', False) if is_head
                                else classify(etext, keys, head if is_table else None))
                    if (needs_review and RANK[lvl] > RANK['located'] and not is_head
                            and not REVIEWED.search(etext)):
                        lvl, opn = 'located', False
                    dvals = data_row(etext, head, keys) if is_table and not is_head else None
                    entry_obj[e] = (Entry(etext, lvl, keys, opn, dvals is not None and len(dvals) >= MIN_DATA), keys)
                    head_unit[e] = unit if folded.get(e) == 'head' else ''
                    if not is_head and not index:
                        self.entries.append(entry_obj[e][0])
                    if not is_table and not index:
                        self.entry_log.append((rel, entries[e][0] + 1, folded.get(e), unit, entry_obj[e][0]))
                if e in entry_obj:
                    ent, subj = entry_obj[e]
                level = ent.level if ent is not None else 'named-only'
                spans, code_all = re.findall(r'`([^`]+)`', ln), False
                if e is not None and head_unit.get(e) and i == entries[e][0]:
                    # the header line is where a reading names its routine, however long its paragraph is
                    spans = spans + [head_unit[e]]
            if index:
                level = 'named-only'
            nsd = (i in nsd_line) and not index
            ctx = (ln + ' ' + section).lower()
            self.add_text(rel, n, ref, section, ln, level, nsd, spans, code_all, ctx,
                          head if is_table else None, subj, ent)

    def read_family(self, rel, start, heading, body):
        """Read the family block that opens at line index `start`: its problems, or the family."""
        def role_why(text):
            st, _open, why = read_why(text)
            if st == 'understood' and classify(text)[0] != 'understood':
                return 'the grader caps it at located (a "Role (from name):" sentence or a closing "Unverified.")'
            if st == 'understood' and review_required(self.cfg, rel) and not REVIEWED.search(text):
                return 'the page needs a review and the role has no "Reviewed: DATE" line'
            return '' if st == 'understood' else why
        where = '%s:%d' % (rel, start + 1)
        if _family_bulk.is_bulk(body):
            def review_why(text):
                if review_required(self.cfg, rel) and not REVIEWED.search(text):
                    return 'the page needs a review and the role has no "Reviewed: DATE" line'
                return ''
            fam, problems = _family_bulk.parse(body, review_why, role_cap)
        else:
            fam, problems = _families.parse(body, role_why)
        if fam is None:
            self.family_problems += ['%s: %s' % (where, p) for p in problems]
            return
        fam.where, fam.section = where, heading
        fam.ref = '%s#%s' % (rel, slug(heading))
        self.families.append(fam)

    def read_header(self, rel, index):
        lines = open(os.path.join(self.repo, rel), encoding='utf-8', errors='replace').read().split('\n')
        # split each line into code and comment; a standalone comment line has no code
        parts = []
        incomment = False
        for ln in lines:
            code, comment = ln, ''
            if incomment:
                if '*/' in ln:
                    comment, code = ln.split('*/', 1)
                    incomment = False
                else:
                    comment, code = ln, ''
            if not incomment:
                while True:
                    m = re.search(r'/\*(.*?)(\*/|$)', code)
                    if not m:
                        break
                    comment += ' ' + m.group(1)
                    code = code[:m.start()] + ' ' + code[m.end():]
                    if not m.group(2):
                        incomment = True
                        break
                m2 = re.search(r'//(.*)$', code)
                if m2:
                    comment += ' ' + m2.group(1)
                    code = code[:m2.start()]
            text = comment.strip().lstrip('*').strip()
            parts.append((code, comment, text, not code.strip()))
        # paragraphs of standalone comment lines carry their word count and label to each line
        para = [None] * len(lines)
        i = 0
        while i < len(lines):
            if parts[i][3] and parts[i][2] and not re.fullmatch(r'[-=*/ ]*', parts[i][2]):
                j = i
                while j < len(lines) and parts[j][3] and parts[j][2] and not re.fullmatch(r'[-=*/ ]*', parts[j][2]):
                    j += 1
                text = ' '.join(parts[k][2] for k in range(i, j))
                info = (text, bool(NSD_PHRASE.search(text) and NSD_ROUTES.search(text)), j - 1)
                for k in range(i, j):
                    para[k] = info
                i = j
            else:
                i += 1
        section = ''
        banner = False
        last_para = None
        for i, ln in enumerate(lines):
            n = i + 1
            code, comment, c, standalone = parts[i]
            if re.match(r'\s*/\*\s*=+', ln):
                banner = True
            m = re.match(r'^[-=]{2,}\s*(\S.*?)\s*[-=]*$', c)
            if m and m.group(1) and not re.fullmatch(r'[-=*/ ]*', m.group(1)):
                section = m.group(1)[:80]
            elif banner and re.match(r'\d+\.\s+\S', c):
                section = c[:80]
                banner = False
            ref = '%s:%d' % (rel, n)
            ctx = (ln + ' ' + section).lower()
            if para[i] is not None:
                last_para = para[i]
            if standalone:
                if c:
                    # a comment on its own line has no subject: what it names is mentioned
                    self.add_text(rel, n, ref, section, comment, 'named-only', False,
                                  re.findall(r'`([^`]+)`', comment), False, ctx)
                continue
            above = last_para if (last_para and last_para[2] == i - 1) else None
            ctext = ' '.join(x for x in (above[0] if above else '', comment.strip()) if x)
            nsd = (bool(NSD_PHRASE.search(comment) and NSD_ROUTES.search(comment)) or
                   (above is not None and above[1])) and not index
            if comment.strip():
                self.add_text(rel, n, ref, section, comment, 'named-only', False,
                              re.findall(r'`([^`]+)`', comment), False, ctx)
            d = (re.match(r'\s*#\s*define\s+(\w+)\s+\(?\s*(-?0[xX][0-9a-fA-F]+|-?\d+)[uUlL]*\b', code) or
                 re.match(r'\s*(\w+)\s*=\s*\(?\s*(-?0[xX][0-9a-fA-F]+|-?\d+)[uUlL]*\)?\s*,?\s*$', code))
            if d:
                name, val = d.group(1), num(re.sub(r'[uUlL]+$', '', d.group(2)))
                # the definition is the subject of the comment above it and the one beside it
                skey = {('id', name), ('hex', val & 0xffffffffffffffff)}
                commented, opn = ('named-only', False) if index else classify(ctext, skey)
                ent = Entry(ctext, commented, frozenset(skey), opn)
                if ctext and not index:
                    self.entries.append(ent)
                h = self.hit(rel, n, ref, section, commented, nsd, True, ctx, ent)
                self.names[name].append(h)
                self.defs[val & 0xffffffffffffffff].append(h)
            else:
                for m in IDENT.finditer(code):
                    nm = m.group(0).rstrip('.')
                    self.names[nm].append(self.hit(rel, n, ref, section, 'named-only', False, True, ctx))
                for plus, h in set(HEXLIT.findall(code)):
                    v = int(h, 16)
                    self.hexes[v].append((self.hit(rel, n, ref, section, 'named-only', False, True, ctx), bool(plus)))

    def read_table(self, rel):
        for n, ln in enumerate(open(os.path.join(self.repo, rel), encoding='utf-8', errors='replace'), 1):
            if ln.startswith('#'):
                continue
            for cell in ln.rstrip('\n').split('\t'):
                cell = cell.strip()
                if IDENT.fullmatch(cell):
                    self.names[cell].append(self.hit(rel, n, rel, '', 'named-only', False, True, ''))
                for plus, h in HEXLIT.findall(cell):
                    self.hexes[int(h, 16)].append((self.hit(rel, n, rel, '', 'named-only', False, True, ''), bool(plus)))

    # ---------------------------------------------------------------- queries

    @staticmethod
    def best(hits, demote=None):
        """(status, doc, section, skeleton, templated, open, computes) of the best hit; first in index
        order on a tie. A hit that demote() names earns at most located. open and computes describe the
        entry behind an understood status."""
        top, tst = None, None
        for h in hits:
            st = h.status()
            if demote is not None and RANK[st] > RANK['located'] and demote(h):
                st = 'located'
            if top is None or RANK[st] > RANK[tst] or (RANK[st] == RANK[tst] and h.order < top.order):
                top, tst = h, st
        if tst == 'understood':
            # an entry with no open sub-fact is the better witness of an understood row
            clean = [h for h in hits if h.status() == 'understood' and not (h.ent is not None and h.ent.open)
                     and not (demote is not None and demote(h))]
            if top.ent is not None and top.ent.open and clean:
                top = min(clean, key=lambda h: h.order)
        if top is None:
            return ('undocumented', '', '', '', False, False, False, False)
        full = tst == 'understood' and top.ent is not None and top.level == 'understood'
        return (tst, top.ref, top.section, top.ent.skel if top.ent is not None else '', top.templated(),
                full and top.ent.open, full and top.ent.computes, top.reused() and not top.templated())

    def name_hits(self, name):
        hits = self.names.get(name, [])
        if ambiguous(name):
            hits = [h for h in hits if h.code]
        return hits

    def by_name(self, *names, demote=None):
        hits = []
        for n in names:
            if n:
                hits += self.name_hits(n)
        return self.best(hits, demote)

    def by_file(self, names, accept):
        """Hits for a file row. A mention counts by the path the document wrote, not by the file name:
        accept(path) says whether that path names this file and no other. A mention that is a bare name
        is the path of that name alone."""
        hits = []
        for n in names:
            if n:
                cand = list(self.files.get(n, []))
                if '.' not in n:
                    # an extensionless file name reads like any other name, with the same
                    # rules for names that are also English words
                    cand += self.name_hits(n)
                hits += [h for h in cand if accept(h.path or n)]
        return self.best(hits)

    def value_hits(self, values, files=None, context=None, plus_ok=True, bare=True, absolute=(), exclude=()):
        """Hits for numbers, in the files the table's namespace allows: `files` when the config
        lists them, otherwise every document except those `exclude` names (another table's chapters)."""
        out = []
        for v in values:
            for h in self.defs.get(v & 0xffffffffffffffff, []):
                if in_files(h.file, files) and not (files is None and globs_match(h.file, exclude)) \
                        and h.file.endswith('.h'):
                    out.append(h)
            for h, plus in self.hexes.get(v, []):
                if not in_files(h.file, files) or (files is None and globs_match(h.file, exclude)):
                    continue
                if plus and plus_ok:
                    out.append(h)
                elif bare and (context is None or any(c in h.ctx for c in context)):
                    out.append(h)
        for a in absolute:
            for h, plus in self.hexes.get(a, []):
                out.append(h)
            for h in self.defs.get(a, []):
                out.append(h)
        return out

    def pair_hits(self, values, subj_keys, files=None):
        """Hits for numbers written in an entry whose subject is one of subj_keys, at what the
        entry earns. A command word stored to a register is a pair: the register is the entry's
        subject and the word is the datum it states for it."""
        out = []
        for v in values:
            for h, plus in self.hexes.get(v, []):
                if h.ent is not None and (h.ent.subj & subj_keys) and in_files(h.file, files):
                    out.append(Hit(h.file, h.line, h.ref, h.section, h.ent.level, False, True, h.ctx, h.order, h.ent))
        return out

    def slot_hits(self, index, anchors):
        """Hits from entries whose subject is the number `index` and that name the table's program
        or the handler it points to. A pointer table's row is credited only by an entry of its own."""
        out = []
        for h in self.decs.get(index, []):
            if h.ent is not None and ('dec', index) in h.ent.subj and any(a in h.ent.text for a in anchors if a):
                out.append(h)
        for h, plus in self.hexes.get(index, []):
            if h.ent is not None and ('hex', index) in h.ent.subj and any(a in h.ent.text for a in anchors if a):
                out.append(h)
        return out

    def dec_hits(self, values, files=None, context=None):
        out = []
        for v in values:
            for h in self.decs.get(v, []):
                if in_files(h.file, files) and (context is None or ctx_match(h.ctx, context)):
                    out.append(h)
        return out


def in_files(f, files):
    return files is None or globs_match(f, files)


def md_lines(rel, text):
    """The lines of a prose page as the parser reads them: a generated block is blanked."""
    lines = text.split('\n')
    if rel.endswith('coverage.md') or any(inventory_io.README_BEGIN in ln for ln in lines):
        lines = strip_generated(lines)
    return lines


def strip_generated(lines):
    out, skip = [], False
    for ln in lines:
        if MARK_BEGIN in ln or inventory_io.README_BEGIN in ln or any(p.search(ln) for p in OLD_MARKS):
            skip = True
        if not skip:
            out.append(ln)
        else:
            out.append('')
        if MARK_END in ln or inventory_io.README_END in ln:
            skip = False
    return out


CONFLICT = re.compile(r'^(?:<{7}|>{7}|\|{7})(?: |$)', re.M)


def git(path, *args):
    return subprocess.run(['git', '-c', 'safe.directory=*', '-C', path] + list(args), capture_output=True,
                          text=True, encoding='utf-8', errors='replace')


def generated_span(text):
    """(start, end) of the generated block of the coverage page, first begin marker to last end marker."""
    i, j = text.find(MARK_BEGIN), text.rfind(MARK_END)
    if i < 0:
        i = next((m.start() for m in (p.search(text) for p in OLD_MARKS) if m), -1)
    return (i, j + len(MARK_END)) if i >= 0 and j > i else None


def conflict_problems(base, rels, label):
    """Problems for files with unresolved merge-conflict markers. The generated block of the coverage page
    is rewritten whole, so markers inside it are not an input."""
    out = []
    for rel in rels:
        text = open(os.path.join(base, rel), encoding='utf-8', errors='replace').read()
        if rel == Layout(base).coverage_file:
            span = generated_span(text)
            if span:
                text = text[:span[0]] + text[span[1]:]
        m = CONFLICT.search(text)
        if m:
            out.append('%s: %s has an unresolved merge conflict (line %d); resolve it first, and regenerate '
                       'tables instead of merging them' % (label, rel, text.count('\n', 0, m.start()) + 1))
    return out


def image_keys(label):
    """The ways a document can write a binary's name: its path from any directory down, and for an
    archive member the member alone or after the archive."""
    path, member = label, ''
    if label.endswith(')') and '(' in label:
        path, member = label[:-1].split('(', 1)
    comps = path.split('/')
    keys = set()
    for i in range(len(comps)):
        suf = '/'.join(comps[i:])
        keys.add(suf)
        if member:
            keys.add('%s(%s)' % (suf, member))
    if member:
        keys.add(member)
    return keys


def put_status(row, st):
    st = tuple(st) + (False,) * (8 - len(st))
    row['status'], row['doc'], row['section'], row['_skel'], row['_templated'] = st[:5]
    row['_open'], row['_computes'], row['_reused'] = st[5], st[6], st[7]


def window_files(cfg, win):
    for w in cfg.get('windows', []):
        if w['name'] == win:
            return w.get('docs')
        for r in w.get('regions', []):
            if r['name'] == win:
                return r.get('docs', w.get('docs'))
    return None


def window_forms(cfg, win, off):
    """The numbers a document may write for an offset: the offset, its value within the
    region, and the full physical address."""
    vals, absolute = [off], []
    for w in cfg.get('windows', []):
        regs = [r for r in w.get('regions', []) if r['name'] == win]
        if w['name'] == win or regs:
            if regs and num(regs[0]['lo']):
                vals.append(off - num(regs[0]['lo']))
            if w.get('physical') is not None:
                absolute.append(num(w['physical']) + off)
    return vals, absolute


def best_of(*sts):
    top = ('undocumented', '', '', '', False, False, False)
    for s in sts:
        if RANK[s[0]] > RANK[top[0]]:
            top = s
    return top


def other_namespace(cfg, table):
    """The documents that belong to another table: the token chapters when the table is a register
    window, the register chapters when it is tokens. A bare number in one of them names a command
    word or a register of that other table, not this table's item. Only tables whose config lists no
    documents of their own are restricted by it."""
    pats = []
    if table == 'registers':
        pats += cfg.get('tokens', {}).get('docs') or []
    else:
        for w in cfg.get('windows', []):
            pats += w.get('docs') or []
            for r in w.get('regions', []):
                pats += r.get('docs') or []
    return pats


def context_words(cfg, key):
    return cfg.get('docs', {}).get('context', {}).get(key)


STATUS_DIR = 'status'


# ---------------------------------------------------------------------- status

def load_checklist(repo, a, problems):
    meta = read_checklist_meta(a.out)
    if meta is None:
        problems.append('%s/%s is missing: run `inventory.py checklist` where root/ is available' %
                        (os.path.relpath(a.out, repo), CHECKLIST_META))
        return None, {}
    rows, sums = {}, meta.get('sha256', {})
    for n in [t + '.jsonl' for t in TABLES] + [FAMILY_CHECK]:
        p = os.path.join(a.out, n)
        if not os.path.isfile(p):
            problems.append('%s is missing: rebuild the checklist' % os.path.relpath(p, repo))
        elif sums.get(n) != file_sha256(p):
            problems.append('%s is not the file checklist.json recorded (a merge may have mixed two checklists): '
                            'rebuild the checklist' % os.path.relpath(p, repo))
        else:
            rows[n[:-len('.jsonl')] if n != FAMILY_CHECK else 'families-check'] = inventory_io.read_jsonl(p)
    return meta, rows


def dangling_docs(repo, cfg):
    """Documents the config reads that are links into a missing root/: the status step cannot read them."""
    out = []
    d = cfg['docs']
    for k in ('prose', 'headers', 'tables', 'index'):
        for pat in d.get(k, []):
            for p in glob.glob(os.path.join(repo, pat), recursive=True):
                if os.path.islink(p) and not os.path.exists(p):
                    out.append(os.path.relpath(p, repo))
    return out


def hydrate(cl_rows):
    """The image and function tables the grader reads, rebuilt from the committed rows."""
    imgs = []
    for r in cl_rows['binaries']:
        imgs.append({'label': r['binary'], 'path': r['_path'], 'member': r['_member'], 'copies': r['_copies'],
                     'load': int(r['_load'], 16) if r.get('_load') else None})
    funcs = collections.defaultdict(dict)
    for r in cl_rows['functions']:
        r['_out'] = r['scope'] != 'in'
        funcs[r['binary']][r['name']] = (r['elf_section'], None if r['_unknown'] else int(r['address'], 16),
                                         r['size'] or None, (), r['code_sha'])
    return imgs, funcs


DECODED = 'software/ucode/decoded.tsv'
FORMATS = 'software/ucode/formats.toml'
FORMATS_PAGE = 'software/ucode/formats.md'


def credit_decoded(repo, rows):
    """A microcode row whose word or record decodes with no gap under a documented format is Done, as a
    family's byte check is: the decode reads every bit, so no sentence per row is needed. The labels it
    points at must be Done themselves. DECODED is written by a decoder, one line per row, after a line
    with the hash of the FORMATS it applied."""
    path = os.path.join(repo, DECODED)
    if not os.path.exists(path):
        return
    with open(path, encoding='utf-8') as fh:
        stamp = fh.readline()
        lines = [ln.rstrip('\n').split('\t') for ln in fh]
    with open(os.path.join(repo, FORMATS), 'rb') as fh:
        if stamp.split()[-1:] != [hashlib.sha256(fh.read()).hexdigest()]:
            sys.exit('inventory: %s was not decoded from the present %s: run the decoder again' % (DECODED, FORMATS))
    decoded = {(p, kind, addr, name): (fmt, needs.split()) for p, kind, addr, name, fmt, gaps, needs in lines[1:]
               if not gaps}
    done = ('understood', 'no-software-dependency')
    labels = {'%s:%s' % (r['program'], n) for r in rows if r['kind'] == 'label' and r['status'] in done
              for n in r.get('_names', [])}
    for r in rows:
        hit = decoded.get((r['program'], r['kind'], r['address'], r['name']))
        if hit and r['status'] not in done and labels.issuperset(hit[1]):
            put_status(r, ('understood', FORMATS_PAGE, hit[0], '', False))


def grade_tables(cfg, docs, cl_rows, meta, fam_check):
    """Give every checklist row its status from the documents. Returns the tables with statuses, the family
    rows and the problems of the family entries."""
    out = {t: cl_rows[t] for t in TABLES}
    imgs, funcs = hydrate(cl_rows)
    spec = []
    for r in out['spec-registers']:
        s = dict(r)
        s['offset'] = num(r['offset'])
        s['span'] = spec_span(r)
        spec.append(s)
    spec_by_win = collections.defaultdict(list)
    for r in spec:
        spec_by_win[r['window']].append(r)

    def spec_names(win, off):
        return [r for r in spec_by_win.get(win, []) if r['offset'] <= off < r['offset'] + r['span']]

    def reg_name_status(r):
        base = r['name'].split('[')[0]
        names = {base, base.split('.')[-1], re.sub(r'\W+', '_', base)}
        return docs.by_name(*sorted(n for n in names if n and IDENT.fullmatch(n)))

    def offset_status(win, off, extra_names=()):
        vals, absolute = window_forms(cfg, win, off)
        files = window_files(cfg, win)
        hits = docs.value_hits(vals, files, context_words(cfg, 'registers') or REG_CONTEXT, absolute=absolute,
                               exclude=other_namespace(cfg, 'registers'))
        st = docs.best(hits)
        for r in spec_names(win, off):
            st = best_of(st, reg_name_status(r))
        if extra_names:
            st = best_of(st, docs.by_name(*extra_names))
        return st

    for row in out['mmio']:
        put_status(row, offset_status(row['window'], num(row['offset'])))
    for row, r in zip(out['spec-registers'], spec):
        put_status(row, best_of(reg_name_status(r), offset_status(r['window'], r['offset'])))

    tk = cfg.get('tokens', {})
    for row in out['tokens']:
        names, w, reg, kind = row['_names'], row['_w'], row['_reg'], row['kind']
        alt = [p + n for n in names for p in tk.get('name_prefixes', [])]
        st = docs.by_name(*(names + alt))
        if st[0] != 'understood':
            files = tk.get('docs')
            if reg is not None:
                keys = {('hex', reg)} | {('id', r['name'].split('[')[0]) for r in spec_names(tk.get('window', ''), reg)}
                st = best_of(st, docs.best(docs.pair_hits([w], keys, files)))
            elif kind in tk.get('value_match', []):
                ctx = tk.get('context', {}).get(kind) or REG_CONTEXT
                st = best_of(st, docs.best(docs.value_hits([w], files, ctx, exclude=other_namespace(cfg, 'tokens'))))
        put_status(row, st)

    ic = cfg.get('ioctls', {})
    for row in out['ioctls']:
        number = row['number']
        st = docs.by_name(*row['_names'])
        files = ic.get('docs')
        ctx = context_words(cfg, 'ioctls') or IOCTL_CONTEXT
        if number >= int(ic.get('min_decimal', 100)):
            st = best_of(st, docs.best(docs.dec_hits([number], files, ctx)))
        st = best_of(st, docs.best(docs.value_hits([number], files, ctx, absolute=())))
        put_status(row, st)

    token_images = path_owners(imgs)     # path written in a document -> binaries it names
    for r in out['ucode']:
        ptr = r.get('_pointer')
        if ptr is not None:
            put_status(r, pointer_status(docs, *ptr))
            continue
        st = docs.best([h for n in r.get('_names', []) if n for h in docs.name_hits(n)
                        if not header_names_binary(h.ent, n, token_images, r['program'])])
        rec = r.get('_record')
        if rec is not None and st[0] != 'understood':
            st = best_of(st, record_status(docs, rec, cfg))
        put_status(r, st)
    credit_decoded(docs.repo, out['ucode'])

    name_rows = code_groups(funcs, out['ucode'])
    cited = {}
    by_label = {i['label']: i for i in imgs}
    at_address = collections.defaultdict(list)     # (binary, section, address) -> the shared names there
    for r in out['functions']:
        if r['_shared']:
            at_address[(r['binary'], r['elf_section'], int(r['address'], 16))].append(r['name'])
    unnamed = Unnamed(out['functions'], imgs, token_images)
    for r in out['functions']:
        img = by_label[r['binary']]
        sec, addr, size = r['elf_section'], int(r['address'], 16), r['size'] or None
        hits, demote = function_hits(docs, r['name'], img, addr, size, funcs, name_rows, token_images, cited,
                                     multi=r['_multi'],
                                     alias=at_address[(r['binary'], sec, addr)] if r['_shared'] else None)
        st = function_status(docs, r['name'], hits, demote)
        if unnamed.is_unnamed(r):
            st = best_of(st, docs.best(unnamed.hits(docs, img, addr)))
        put_status(r, st)
    for row in out['binaries']:
        img = by_label[row['binary']]
        lab = img['label']
        base = os.path.basename(img['path'])
        mine = set()
        for l in [lab] + img['copies']:
            mine |= image_keys(l)

        def accept(path, lab=lab, mine=mine):
            path = PATH_PREFIX.sub('', path.strip('.,;:'))
            path = path[5:] if path.startswith('root/') else path
            return path in mine and token_images.get(path) == {lab}
        put_status(row, docs.by_file([img['member'] or base] + ([base] if img['member'] else []), accept))

    fam_results, fam_problems = credit_families(docs.families, out['functions'], fam_check, meta['families'])
    bulk_results, bulk_problems = credit_bulk(docs.families, out, imgs)
    return out, fam_results + bulk_results, fam_problems + bulk_problems


def credit_bulk(families, out, imgs):
    """Credit the members of each bulk family entry (see _family_bulk). Returns (results, problems)."""
    copies = {i['label']: i['copies'] for i in imgs}
    hw = _family_bulk.hardware_refs(out)
    results, problems = [], []
    for fam in families:
        if isinstance(fam, _family_bulk.Bulk):
            mine, bad = _family_bulk.credit(fam, out['functions'], copies, hw)
            results += mine
            problems += bad
    _family_bulk.apply(results, put_status, RANK)
    return results, problems


def credit_families(families, rows, fam_check, counts):
    """Credit each function row that a family entry covers and whose bytes matched the family's pattern when
    the checklist was built: the row is understood by that entry. Returns (results, problems)."""
    by_row = {(r['binary'], r['name']): r for r in rows}
    stored = collections.defaultdict(list)
    for s in fam_check:
        stored[s['key']].append(s)
    results, problems = [], []
    for fam in families:
        if isinstance(fam, _family_bulk.Bulk):
            continue
        key = family_key(fam)
        if key not in counts:
            problems.append('%s: the family block is new or changed since the checklist was built: rebuild it '
                            '(its byte check reads the binaries)' % fam.where)
            continue
        mine = [{'family': fam, 'row': by_row[(s['binary'], s['name'])], 'ok': s['ok'], 'values': dict(s['values']),
                 'why': s['why']} for s in stored.get(key, []) if (s['binary'], s['name']) in by_row]
        if not mine:
            problems.append('%s: the family matches no function of that size in its binaries' % fam.where)
        elif not any(r['ok'] for r in mine):
            problems.append('%s: none of its %d candidate functions has the pattern\'s bytes (%s: %s)'
                            % (fam.where, len(mine), mine[0]['row']['name'], mine[0]['why']))
        results += mine
    for r in results:
        row = r['row']
        if r['ok'] and RANK[row['status']] < RANK['understood'] and row['status'] != 'no-software-dependency':
            put_status(row, ('understood', r['family'].ref, r['family'].section, 'family ' + r['family'].ref))
    return results, problems


def own_roles(docs):
    """{function name: [masked role text]} of this workspace's entries, for the siblings to compare against."""
    roles = collections.defaultdict(set)
    for e in docs.entries:
        if e.text.lstrip().startswith('|'):
            continue
        sig = role_signature(e.text)
        if sig:
            for k in e.subj:
                if k[0] == 'id':
                    roles[k[1]].add(sig)
    return {k: sorted(v) for k, v in sorted(roles.items())}


def roles_file(cfg, docs):
    return inventory_io.roles_text(cfg.get('family'), own_roles(docs))


def load_sibling_roles(repo, cfg, given, problems, new_pins, skip=False, update=False):
    """(roles, used, skipped) as load_siblings gave them, from each sibling's committed roles.json at its
    pinned commit, so no sibling page is read or parsed."""
    spec = dict(cfg.get('siblings', {}))
    spec.update(env_siblings())
    spec.update(given)
    roles, used, skipped = collections.defaultdict(list), {}, []
    pins_rel = sibling_pins(repo)
    pins_path = os.path.join(repo, pins_rel)
    pins = json.load(open(pins_path, encoding='utf-8')) if os.path.isfile(pins_path) else {}
    new_pins.update(pins)
    for name in sorted(spec):
        if skip:
            skipped.append((name, 'skipped by --skip-siblings'))
            continue
        cands = [spec[name], os.path.join('.cache', 'siblings', name)]
        found = next((c for c in cands if os.path.exists(os.path.join(repo, c, '.git'))), None)
        if found is None:
            problems.append('sibling %s: no git checkout at %s (clone it into .cache/siblings/%s, or pass --sibling '
                            '%s=PATH; --skip-siblings runs without the cross-workspace check)' %
                            (name, ' or '.join(cands), name, name))
            continue
        src = os.path.normpath(os.path.join(repo, found))
        if update:
            head = git(src, 'rev-parse', 'HEAD')
            if head.returncode:
                problems.append('sibling %s at %s: cannot read HEAD: %s' % (name, found, head.stderr.strip()))
                continue
            new_pins[name] = head.stdout.strip()
        commit = new_pins.get(name)
        if not commit:
            problems.append('sibling %s: no commit recorded in %s (run with --update-pins)' % (name, pins_rel))
            continue
        if git(src, 'cat-file', '-e', commit + '^{commit}').returncode:
            problems.append('sibling %s at %s: commit %s is not in the checkout (a shallow clone? fetch it, or '
                            'move the pin)' % (name, found, commit[:12]))
            continue
        roles_path = '%s/%s' % (Layout(repo).inventory_dir, ROLES_FILE)
        tree = git(src, 'ls-tree', '--name-only', commit, '--', roles_path)
        if tree.returncode:
            problems.append('sibling %s at %s: cannot list %s at commit %s: %s' %
                            (name, found, roles_path, commit[:12], tree.stderr.strip()))
            continue
        if not tree.stdout.strip():
            # Siblings that pin each other cannot all land a roles.json first; --update-pins turns the check on later.
            skipped.append((name, 'no %s at %s' % (ROLES_FILE, commit[:12])))
            continue
        shown = git(src, 'show', '%s:%s' % (commit, roles_path))
        if shown.returncode:
            problems.append('sibling %s at %s: cannot read %s at commit %s: %s' %
                            (name, found, roles_path, commit[:12], shown.stderr.strip()))
            continue
        try:
            sib = json.loads(shown.stdout)
            sib_roles, sib_family = sib['roles'], sib.get('family')
            if not all(isinstance(v, list) and all(isinstance(t, str) for t in v) for v in sib_roles.values()):
                raise TypeError('roles')
        except (ValueError, KeyError, TypeError, AttributeError):
            problems.append('sibling %s at %s: %s/%s at commit %s is not a roles file ({"family", "roles": '
                            '{function: [role text]}}): regenerate it with `inventory.py status`' %
                            (name, found, Layout(repo).inventory_dir, ROLES_FILE, commit[:12]))
            continue
        if sib_family == cfg.get('family'):
            problems.append('sibling %s at %s is of this workspace\'s own family (%s): the role check would '
                            'compare the workspace with itself' % (name, found, cfg.get('family')))
            continue
        for k, v in sib_roles.items():
            roles[k] += v
        used[name] = commit
    if not spec:
        skipped.append(('(none)', 'no sibling workspace configured'))
    return roles, used, skipped


ROLES_FILE = 'roles.json'
PAGE_CACHE = '.cache/inventory-pages'


def apply_reach(path, functions, binaries, key, problems):
    """Grade `not-hardware` each function row that reach.jsonl clears, unless its documents already settle it
    or the checklist saw it reach a register, token or ioctl. A repository with no reach.jsonl is unchanged."""
    if not os.path.isfile(path):
        return
    meta, *rows = inventory_io.read_jsonl(path)
    if meta.get('checklist_key') != key or meta.get('tool') != inventory_io.tool_digest():
        problems.append('reach.jsonl is stale: rebuild it with `reach.py` where root/ is available')
        return
    sha = {b['binary']: b['sha256'] for b in binaries}
    clear = {(r['binary'], r['name']) for r in rows
             if r['verdict'] == 'not-hardware' and r['sha256'] == sha.get(r['binary'])}
    for r in functions:
        if (r['binary'], r['name']) in clear and not r.get('_touch') and RANK[r['status']] < RANK['no-software-dependency']:
            put_status(r, ('not-hardware', 'generated/inventory/reach.jsonl', '', '', False))


def apply_access(path, out, problems):
    """An mmio or spec-register row the documents say nothing about, whose register access.jsonl sees software
    reach, is located: the widths and stored values are its evidence. A repository with no access.jsonl is
    unchanged."""
    if not os.path.isfile(path):
        return
    meta, *rows = inventory_io.read_jsonl(path)
    if meta.get('access_schema') != 1:
        problems.append('access.jsonl has an unknown schema: rebuild it with `re-run --regaccess`')
        return
    seen = collections.defaultdict(list)
    for r in rows:
        if 'window' in r and 'offset' in r:
            seen[(r['window'], num(r['offset']))].append(r)
    for table in ('mmio', 'spec-registers'):
        for row in out[table]:
            if RANK[row['status']] >= RANK['located']:
                continue
            start = num(row['offset'])
            span = spec_span(row) if table == 'spec-registers' else 1
            hits = [r for (w, o), rs in seen.items() if w == row['window'] and start <= o < start + span for r in rs]
            if hits:
                put_status(row, ('located', 'generated/inventory/access.jsonl', access_summary(hits), '', False))


def access_summary(hits):
    """Widths seen and the constants stored, such as `r4 w4=0x0|0x1, 3 sites`."""
    kinds, values = set(), collections.defaultdict(set)
    for r in hits:
        kind = '%s%d' % (r['access'], r['width'])
        kinds.add(kind)
        values[kind].update(v for v in r['value'].split('|') if v.startswith('0x'))
    text = ' '.join(k + ('=' + '|'.join(sorted(values[k], key=lambda v: int(v, 16))[:8]) if values[k] else '')
                    for k in sorted(kinds))
    return '%s, %d sites' % (text, len({(r['binary'], r['site']) for r in hits}))


def cmd_rank(a):
    """`status --rank-families`: print the open routine groups from the committed files; write nothing."""
    import inventory_rank
    rows, tables = inventory_rank.load(a.out)
    report = inventory_rank.rank(rows, tables, a.top)
    print(json.dumps(report, indent=1, sort_keys=True) if a.json else inventory_rank.text(report), end='')
    return 0


def cmd_status(repo, a):
    if getattr(a, 'rank_families', False):
        return cmd_rank(a)
    cfg = json.load(open(a.config, encoding='utf-8'))
    problems = []
    meta, cl_rows = load_checklist(repo, a, problems)
    if meta is not None:
        fams = scan_families(repo, cfg)
        cur = key_parts(repo, cfg, fams, toolchain=False)
        stale = inventory_io.stale_parts(meta['parts'], cur)
        if stale:
            problems.append('the committed checklist is stale: %s changed since it was built (rebuild it with '
                            '`inventory.py checklist` where root/ is available; `inventory.py checklist --check` says why)' %
                            ', '.join(stale))
    files = doc_files(cfg, repo)
    problems += conflict_problems(repo, files, 'this workspace')
    problems += ['%s links into root/, which is not here: the status step cannot read it' % p for p in dangling_docs(repo, cfg)]
    pins = {}
    siblings = load_sibling_roles(repo, cfg, a.sibling, problems, pins, a.skip_siblings, a.update_pins)
    if problems:
        sys.exit('inventory: refusing to write status from inputs that are not what they should be:\n  ' +
                 '\n  '.join(problems))
    writes = {}
    if a.update_pins:
        writes[sibling_pins(repo)] = json.dumps(pins, indent=2, sort_keys=True) + '\n'
    docs = DocIndex(repo, cfg, siblings, os.path.join(repo, PAGE_CACHE))
    if docs.family_problems:
        sys.exit('inventory: refusing to write status, a family entry is wrong:\n  ' + '\n  '.join(docs.family_problems))
    if not cfg.get('windows') and any(isinstance(f, _family_bulk.Bulk) for f in docs.families):
        print('WARNING: bulk family entries rely on the config\'s register windows to find hardware code, and this '
              'config declares none', file=sys.stderr)
    sibrep = docs.sibling_report
    mpath = os.path.join(repo, root_manifest(repo))
    inputs = [{'table': 'input root manifest', 'rows': meta['root_files'], 'input': file_sha256(mpath)}]
    inputs += [{'table': 'input sibling ' + n, 'input': c} for n, c in sorted(sibrep['commits'].items())]
    inputs += [{'table': 'input sibling ' + n, 'input': 'skipped'} for n, why in sibrep['skipped'] if n != '(none)']
    for name, why in sibrep['skipped']:
        print('WARNING: cross-workspace role check skipped for %s: %s' % (name, why), file=sys.stderr)
    out, fam_results, fam_problems = grade_tables(cfg, docs, cl_rows, meta, cl_rows['families-check'])
    if fam_problems:
        sys.exit('inventory: refusing to write status, a family entry is wrong:\n  ' + '\n  '.join(fam_problems))
    apply_reach(os.path.join(a.out, 'reach.jsonl'), out['functions'], out['binaries'], meta['key'], problems)
    apply_access(os.path.join(a.out, 'access.jsonl'), out, problems)
    if problems:
        sys.exit('inventory: refusing to write status:\n  ' + '\n  '.join(problems))
    srows, bin_rows = summarise(a, out, meta)
    for r in srows:
        print('%-28s %7s  out-of-scope %5s  done %6s (%5s%%)  partial %6s  to do %6s' %
              (r['table'], r['rows'], r['out_of_scope'], r['done'], r['pct_done'], r['partial'], r['to_do']),
              file=sys.stderr)
    for t in meta['truncated']:
        print('WARNING: table read in part, %s' % t, file=sys.stderr)
    for t in TABLES:
        writes[os.path.join(os.path.relpath(a.out, repo), STATUS_DIR, t + '.jsonl')] = inventory_io.jsonl_text(
            {'row': i, 'state': inventory_io.STATE[r['status']], 'grade': r['status'], 'doc': r['doc'],
             'section': r['section']} for i, r in enumerate(out[t]) if r['status'] != 'undocumented')
    fam_path = os.path.join(os.path.relpath(a.out, repo), 'families.jsonl')
    writes[fam_path] = inventory_io.jsonl_text(family_rows(fam_results)) if docs.families else None
    summary = {'schema': 1, 'checklist_key': meta['key'], 'inputs': inputs_json(inputs),
               'tables': [row_json(r) for r in srows], 'functions_in': [row_json(r) for r in bin_rows]}
    writes[os.path.join(os.path.relpath(a.out, repo), 'summary.json')] = inventory_io.json_text(summary)
    writes[os.path.join(os.path.relpath(a.out, repo), ROLES_FILE)] = roles_file(cfg, docs)
    if not a.no_coverage:
        lay = Layout(repo)
        cpath = os.path.join(repo, lay.coverage_file)
        if os.path.exists(cpath):
            writes[lay.coverage_file] = coverage_text(repo, open(cpath, encoding='utf-8').read(), srows, meta, sibrep,
                                                      inputs, (len(docs.families), fam_results))
        rpath = os.path.join(repo, 'README.md')
        if os.path.exists(rpath):
            writes['README.md'] = inventory_io.replace_block(
                open(rpath, encoding='utf-8').read(),
                inventory_io.readme_block([r for r in srows if r['table'] in TABLES], meta, sibrep),
                inventory_io.README_BEGIN, inventory_io.README_END)
    return apply_writes(repo, a, writes)


def apply_writes(repo, a, writes):
    """Write the outputs, or with --check compare them with the committed ones and report each that differs."""
    bad = []
    for rel, text in sorted(writes.items()):
        path = os.path.join(repo, rel)
        if text is None:
            if os.path.exists(path):
                bad.append(rel + ' (should not exist)')
                if not a.check:
                    os.remove(path)
            continue
        have = open(path, encoding='utf-8').read() if os.path.exists(path) else None
        if have != text:
            bad.append(rel)
            if not a.check:
                write_text(path, text)
    if a.check:
        if bad:
            print('generated status differs from the committed files: %s\nrun `retools/tools/inventory.py status` '
                  'and commit the result' % ', '.join(bad))
            return 1
        print('status is current')
    return 0


def inputs_json(inputs):
    d = {'siblings': {}}
    for r in inputs:
        if r['table'] == 'input root manifest':
            d['root_manifest'] = {'sha256': r['input'], 'files': r['rows']}
        else:
            d['siblings'][r['table'][len('input sibling '):]] = r['input']
    return d


def row_json(r):
    """A summary row as JSON: the three states first, then the finer grades behind them."""
    keep = ('table', 'rows', 'out_of_scope', 'to_do', 'partial', 'done', 'pct_done', 'pct_partial_or_done',
            'pct_mentioned', 'understood_with_open', 'understood_distinct', 'templated', 'reused', 'unresolved_sites',
            'truncated', 'computes', 'multi_unit', 'shared_address', 'address_unknown', 'audited_real_pct',
            'audited_sample', 'audited_date', 'copies', 'copies_done', 'pct_done_copies', 'not_hardware')
    d = {k: r[k] for k in keep if k in r and r[k] != ''}
    d['grades'] = {g: r[g.replace('-', '_')] for g in inventory_io.GRADES}
    return d


def summarise(a, out, meta):
    audits = read_audits(os.path.join(a.out, 'audits.jsonl'))
    srows = []
    for t in TABLES:
        srows.append(summary_row(t, out[t], meta['unresolved_sites'] if t == 'mmio' else '',
                                 sum(1 for r in out[t] if r.get('_out')),
                                 by_code=bool(out[t]) and 'code_sha' in out[t][0]))
        if t == 'ucode':
            srows[-1]['truncated'] = '; '.join(meta['truncated'])
            srows[-1]['computes'] = sum(1 for r in out[t] if r['status'] == 'understood' and r.get('_computes'))
        if t == 'functions':
            best = {}
            for r in out['functions']:
                if r.get('_out') or r.get('_unknown'):
                    continue
                if r['name'] not in best or RANK[r['status']] > RANK[best[r['name']]['status']]:
                    best[r['name']] = r
            out_names = {r['name'] for r in out['functions'] if r.get('_out')} - set(best)
            srows.append(summary_row('functions (distinct names)', list(best.values()), '', len(out_names)))
            srows[-1]['multi_unit'] = srows[-1]['shared_address'] = srows[-1]['address_unknown'] = ''
    for r in srows:
        au = audits.get(r['table'])
        if au:
            r['audited_real_pct'], r['audited_sample'], r['audited_date'] = au['pct'], au['n'], au['date']
    by_bin = collections.OrderedDict()
    for r in out['functions']:
        by_bin.setdefault(r['binary'], []).append(r)
    bin_rows = [summary_row('functions in ' + b, rs, '', sum(1 for r in rs if r.get('_out')))
                for b, rs in by_bin.items()]
    return srows, bin_rows


REG_CONTEXT = ('register', 'offset', 'pio', 'window', 'fifo', 'port', 'status', 'flag', 'store', 'load',
               'read', 'write', 'address', 'field', 'word', 'command', 'block', 'bit', 'mask', 'interrupt',
               'dma', 'reset', 'base', 'map', 'token')
IOCTL_CONTEXT = ('ioctl',)


def cites_range(text, addr, size):
    """True when the text writes an absolute address inside [addr, addr + size): the citation that ties an
    entry to one of several same-named functions. An offset (+0x...) is not an address."""
    if not addr or not size:
        return False
    return any(not m.group(1) and addr <= int(m.group(2), 16) < addr + size for m in HEXLIT.finditer(text))


def path_owners(imgs):
    """{path a document can write: set of image labels it names}: every key of each image's label and of
    the labels of its byte-identical copies, credited to the image that stands for them. A key that is the
    full label of an image belongs to that image alone, so a label that is the tail of another build's label
    (`usr/x/a.o` and `6.5.22/usr/x/a.o`) can still be named."""
    owners = collections.defaultdict(set)
    exact = collections.defaultdict(set)
    for img in imgs:
        for lab in [img['label']] + img['copies']:
            exact[lab].add(img['label'])
            for k in image_keys(lab):
                owners[k].add(img['label'])
    owners.update(exact)
    return owners


def cites_binary(toks, img, owners):
    """True when a path among toks is the full label of the image or of one of its copies, or one of their
    other path keys that no other image shares (a root/ or ./ prefix is dropped)."""
    labels = [img['label']] + img['copies']
    for t in toks:
        t = PATH_PREFIX.sub('', t)
        t = t[5:] if t.startswith('root/') else t
        if t in labels or (any(t in image_keys(l) for l in labels) and owners.get(t) == {img['label']}):
            return True
    return False


def names_row_by_address(ent, names, addr, cites_binary):
    """True when the entry's header line names one of `names` as its subject, writes the exact address
    `addr` (not an offset) and cites the row's binary. Such an entry is about the bytes at that address,
    so it ties itself to every name there; an entry that only mentions the name, or sits at another
    address, does not."""
    if ent is None or not addr:
        return False
    head = ent.text.split('\n', 1)[0]
    if not any(('id', n) in ent.subj for n in names):
        return False
    if not any(not m.group(1) and int(m.group(2), 16) == addr for m in HEXLIT.finditer(head)):
        return False
    return cites_binary({m.group(0).strip('.,;:') for m in PATHTOK.finditer(head.replace('`', ' '))})


def cited_groups(ent, name, name_rows, token_images, cache):
    """The code groups of `name` that the paths written in the entry name: a path that several code
    groups share names none of them."""
    k = (id(ent), name)
    if k not in cache:
        rows_of, out = name_rows[name], set()
        for t in ent.tokens():
            t = PATH_PREFIX.sub('', t.strip('.,;:'))
            t = t[5:] if t.startswith('root/') else t
            got = {rows_of[b] for b in token_images.get(t, ()) if b in rows_of}
            if len(got) == 1:
                out |= got
        cache[k] = out
    return cache[k]


def function_hits(docs, name, img, addr, size, funcs, name_rows, token_images, cache, multi=False, alias=None):
    """(hits, demote) for the functions-table row of `name` in build `img` at `addr`: the document hits
    that may credit it, and the test docs.best() uses to cap a hit at located. `alias` is the list of
    names at this address when several share it."""
    grp = name_rows[name][img['label']]
    demote = None
    if len(set(name_rows[name].values())) > 1:
        demote = lambda h: h.ent is None or grp not in cited_groups(h.ent, name, name_rows, token_images, cache)
    hits = docs.name_hits(name)
    if multi:
        hits = [h for h in hits if h.ent is not None and cites_range(h.ent.text, addr, size)]
    if alias is not None:
        # the entry that gives this binary and this exact address credits every name there
        hits = [h for n in alias for h in docs.name_hits(n)
                if ('id', n) in (h.ent.subj if h.ent is not None else ())
                and names_row_by_address(h.ent, alias, addr, lambda toks: cites_binary(toks, img, token_images))]
    # an entry about this name that names a build and address credits this row only as header_keeps allows
    hits = [h for h in hits if header_keeps(h.ent, name, img, addr, grp, token_images, funcs, name_rows)]
    return hits, demote


IMAGE_OFFSET = re.compile(r'\b(?:image|file|segment)\s+offsets?\s+(0[xX][0-9a-fA-F]+)', re.I)
ADDRESS_LEAD_WORDS = 8     # an entry's subject address opens it: at most this many words come before it
CALLEE_BEFORE = re.compile(r'(?:\b(?:calls?|callees?|callers?|calling|called\s+(?:from|by)|reached\s+from|jumps?\s+to)\b|->)'
                           r'[^.;|]{0,30}$', re.I)
RANGE_END = re.compile(r'0[xX][0-9a-fA-F]+\s*(?:-|\u2013|\.\.|\bto\b)\s*$')


def subject_span(ent):
    """Where an entry writes its subject: a table row's first cell, else its first line after any bullet and
    bold opener, up to the first colon, closing bold or sentence end."""
    text = ent.text.strip()
    if text.startswith('|'):
        return next((c.strip() for c in text.strip('|').split('|') if c.strip()), '')
    head = LEAD.sub('', text.split('\n', 1)[0].strip(), count=1)
    cut = re.search(r':\s|\*\*|\.\s', head)
    return head[:cut.start()] if cut else head


def span_numbers(span):
    """(addresses, image offsets) the span writes within its first ADDRESS_LEAD_WORDS words, so a sentence
    that mentions an address deeper in is not about it. A number after "calls" or "->", the end of a range, or
    written `+0x..`, is neither."""
    plain = span.replace('`', '')

    def early(m):
        return len(plain[:m.start()].split()) <= ADDRESS_LEAD_WORDS

    offsets = {int(m.group(1), 16) for m in IMAGE_OFFSET.finditer(plain) if early(m)}
    plain = IMAGE_OFFSET.sub(lambda m: ' ' * len(m.group(0)), plain)
    return ({int(m.group(2), 16) for m in HEXLIT.finditer(plain)
             if not m.group(1) and early(m) and not CALLEE_BEFORE.search(plain[:m.start()])
             and not RANGE_END.search(plain[:m.start()])}, offsets)


class Unnamed:
    """Credit for `sub_<address>` rows from an entry whose subject is the address, or the image offset when the load
    address is known. An address two images share needs an entry that cites the image."""

    def __init__(self, rows, imgs, owners):
        self.owners = owners
        self.path = {i['label']: i['path'] for i in imgs}
        self.full = {lab: i['label'] for i in imgs for lab in [i['label']] + i['copies']}
        self.loads = {i['label']: i.get('load') for i in imgs}
        self.rows = {(r['binary'], int(r['address'], 16)) for r in rows if self.is_unnamed(r)}
        self.at = collections.Counter(a for _b, a in self.rows)
        self.cache = {}

    @staticmethod
    def is_unnamed(r):
        return not r['_unknown'] and r['name'] == 'sub_%x' % int(r['address'], 16)

    def numbers(self, ent):
        if id(ent) not in self.cache:
            named = set()
            for t in ent.tokens():      # a full label, or a path: a bare name such as `kernel` is prose, not a citation
                t = PATH_PREFIX.sub('', t.strip('.,;:')).removeprefix('root/')
                if t in self.full:
                    named.add(self.full[t])
                elif '/' in t and len({self.path[b] for b in self.owners.get(t, ())}) == 1:
                    named |= self.owners[t]      # a file's members, not the same path in several versions
            self.cache[id(ent)] = (span_numbers(subject_span(ent)), named)
        return self.cache[id(ent)]

    def alone(self, kind, v):
        """True when exactly one image has an unnamed routine at address v (or at image offset v)."""
        if kind == 0:
            return self.at[v] == 1
        return sum(1 for b, ld in self.loads.items() if ld is not None and (b, ld + v) in self.rows) == 1

    def hits(self, docs, img, addr):
        """The hits, at what their entry earns, that credit the unnamed routine at `addr` of `img`."""
        load = img.get('load')
        forms = [(addr, 0)] + ([(addr - load, 1)] if load is not None and addr >= load else [])
        out = []
        for v, kind in forms:
            for h, plus in docs.hexes.get(v, []):
                ent = h.ent
                if (plus or ent is None or line_items(subject_span(ent), ent.subj) > MAX_ITEMS
                        or any(k[0] == 'file' for k in ent.subj)):
                    continue        # an entry about a file that gives its load address is not about a routine
                numbers, named = self.numbers(ent)
                if v in numbers[kind] and (img['label'] in named if named else self.alone(kind, v)):
                    out.append(Hit(h.file, h.line, h.ref, h.section, ent.level, False, True, h.ctx, h.order, ent))
        return out


def function_status(docs, name, hits, demote):
    """docs.best() of the hits that credit a functions-table row. When none does but a document writes
    the name (an entry for another build, or one that cites no address), the row is mentioned: named-only,
    not undocumented, which means no entry names it at all."""
    st = docs.best(hits, demote)
    if st[0] == 'undocumented' and docs.name_hits(name):
        return ('named-only',) + tuple(st[1:])
    return st


def entry_head(ent):
    """The part of an entry's first line before its description (its first colon or bold lead)."""
    head = ent.text.split('\n', 1)[0]
    cut = re.search(r':\s|\*\*|\.\s', head)
    return head[:cut.start()] if cut else head


def header_names_binary(ent, name, owners, program):
    """True when the entry is about `name` and its header writes the path of a binary other than the
    microcode `program`: it describes that binary's function, not the microcode symbol of the same name."""
    if ent is None or ('id', name) not in ent.subj:
        return False
    toks = (PATH_PREFIX.sub('', m.group(0).strip('.,;:')) for m in PATHTOK.finditer(entry_head(ent).replace('`', ' ')))
    return any(owners.get(t.removeprefix('root/')) and os.path.basename(t) != program for t in toks)


def header_site(ent, name, owners):
    """None when the entry is not about `name`, or its header gives no binary or no address: it is matched by
    name alone. Otherwise (addresses, named, shared): the exact addresses the header writes, the builds whose
    full path or unshared path it writes, and the builds a bare name it writes could mean. The header is the
    part before the entry's description (its first colon or bold lead)."""
    if ent is None or ('id', name) not in ent.subj:
        return None
    head = entry_head(ent)
    addrs = frozenset(int(m.group(2), 16) for m in HEXLIT.finditer(head) if not m.group(1))
    # a `Build:` line right under the header names the build the entry was read from
    m = re.match(r'[^`]*`[^`]*`[^:]*:\s*(?:\*\*[^*]*\*\*)?\s*Build:\s*`?([^\s`]+)', ent.text)
    build = m.group(1) if m else ''
    named, shared = set(), set()
    for m in PATHTOK.finditer((head + ' ' + build).replace('`', ' ')):
        t = PATH_PREFIX.sub('', m.group(0).strip('.,;:'))
        got = owners.get(t[5:] if t.startswith('root/') else t, set())
        (named if len(got) == 1 else shared).update(got)
    if not addrs or not (named or shared):
        return None
    return addrs, frozenset(named), frozenset(shared)


def header_keeps(ent, name, img, addr, grp, owners, funcs, name_rows):
    """True when a hit on `name` credits the row of build `img` at `addr`, whose code group is `grp`. An
    entry that names a build and an address credits the row of that build at that address, and any row
    whose code is identical to the code the entry cites (the same routine byte for byte). A header that
    writes only a file name several builds share cannot say which build was read: it credits the builds
    that have the routine at that address only when they all run the same code there. Other hits are
    unaffected."""
    site = header_site(ent, name, owners)
    if site is None:
        return True
    addrs, named, shared = site
    cands = named or shared
    cited = {name_rows[name][c] for c in cands
             if name in funcs.get(c, {}) and funcs[c][name][1] in addrs}
    if not named and len(cited) > 1:
        return False
    if addr in addrs and img['label'] in cands:
        return True
    return grp in cited


def family_rows(results):
    """The rows of families.jsonl: one per candidate member, with its own field values or why it failed."""
    rows = [{'binary': r['row']['binary'], 'name': r['row']['name'], 'address': r['row']['address'],
             'size': r['row']['size'], 'result': 'ok' if r['ok'] else 'mismatch',
             'detail': _families.values_text(r['values']) if r['ok'] else r['why'],
             'doc': r['family'].ref, 'section': r['family'].section} for r in results if 'by' not in r]
    rows += _family_bulk.rows_json(r for r in results if 'by' in r)
    return sorted(rows, key=lambda r: (r['doc'], r['binary'], int(r['address'], 16), r['name']))


def code_groups(funcs, ucode_rows):
    """{name: {binary or program: code group}} for the per-build credit of the functions table. Builds with
    equal code share a group. A microcode program that defines the same name (an arm1.u symbol and an
    ELF function both called nic_setup) is a group of its own, so an entry about the microcode routine
    does not credit the ELF function: the entry has to cite the binary, as for any other second build."""
    groups = collections.defaultdict(dict)
    for lab, fl in funcs.items():
        for name, e in fl.items():
            groups[name][lab] = e[4] or 'L:' + lab
    for r in ucode_rows:
        if r.get('name') and r['name'] in groups:
            groups[r['name']].setdefault('U:' + r['program'], 'U:' + r['program'])
    return groups


def pointer_status(docs, program, index, target, zero):
    """A row of a pointer table (a slot, an entry, a command that names a handler) is credited only
    by an entry whose subject is that slot. What its handler is documented as is a mention of the
    handler, not of the slot; an entry that holds 0 points nowhere and is located by the file."""
    k = num(index) if re.fullmatch(r'(?:0[xX][0-9a-fA-F]+|\d+)', str(index).strip()) else None
    st = docs.best(docs.slot_hits(k, (program, target))) if k is not None else ('undocumented', '', '', '', False)
    if RANK[st[0]] < RANK['located'] and zero:
        return ('located', '', '', '', False)
    if st[0] == 'undocumented' and target and docs.by_name(target)[0] != 'undocumented':
        return ('named-only', '', '', '', False)
    return st


def record_status(docs, v, cfg):
    words = cfg.get('docs', {}).get('context', {}).get('ucode') or ('entry', 'entries', 'routine', 'record')
    return docs.best([h for h in docs.decs.get(v, []) if ctx_match(h.ctx, words)])


def audits_link(lay):
    """The markdown link from the coverage page to the audits table, its path written once and relative
    to the page (the label and the target are the same text)."""
    rel = os.path.relpath(lay.audits_file, os.path.dirname(lay.coverage_file))
    return '[%s](%s)' % (rel, rel)


def read_audits(path):
    """The latest independent audit of each table, from the inventory directory's audits.jsonl: the sampled rows
    graded real, shallow or wrong by someone who did not write them. The last row of a table with the
    latest date wins."""
    got = {}
    if not os.path.exists(path):
        return got
    for r in inventory_io.read_jsonl(path):
        try:
            n, real = int(r['sample']), int(r['real'])
        except (KeyError, ValueError):
            continue
        t = r.get('table', '')
        if n > 0 and (t not in got or r['date'] >= got[t]['date']):
            got[t] = {'date': r['date'], 'n': n, 'real': real, 'pct': '%.1f' % (100.0 * real / n),
                      'shallow': r.get('shallow', ''), 'wrong': r.get('wrong', '')}
    return got


def routines(rows):
    """One row per distinct routine: rows with the same name and code_sha are copies of it and stand for it
    as the copy with the best status, so a routine is Done when any copy is. A row with no name or no
    code_sha is its own."""
    best = {}
    for i, r in enumerate(rows):
        k = (r['name'], r['code_sha']) if r['name'] and r['code_sha'] else i
        if k not in best or RANK[r['status']] > RANK[best[k]['status']]:
            best[k] = r
    return list(best.values())


def summary_row(name, rows, unresolved, out_of_scope=0, by_code=False):
    """The counts of one table. Rows a scope rule excluded (`_out`) are left out of every count and are
    reported in `out_of_scope`, so the denominator never hides them. A function row with no recoverable
    address (`_unknown`, `rejected` = address-unknown) cannot be read or credited by address, so it is left
    out of the counts too and reported in `address_unknown`. With `by_code`, the states count distinct
    routines (see `routines`) and `copies*` keep the per-row counts."""
    rows = [r for r in rows if not r.get('_out')]
    flagged = any('_multi' in r for r in rows)
    unknown = sum(1 for r in rows if r.get('_unknown'))
    rows = [r for r in rows if not r.get('_unknown')]
    copies = rows
    if by_code:
        rows = routines(rows)
    skipped = sum(1 for r in rows if r['status'] == 'not-hardware')
    rows = [r for r in rows if r['status'] != 'not-hardware']
    dropped = 0
    if skipped:
        keys = {(r['name'], r['code_sha']) for r in rows if by_code}
        total = len(copies)
        copies = [r for r in copies if r['status'] != 'not-hardware' or (r.get('name'), r.get('code_sha')) in keys]
        dropped = total - len(copies)
    c = collections.Counter(r['status'] for r in rows)
    distinct = len({r.get('_skel', '') for r in rows if r['status'] == 'understood'})
    templated = sum(1 for r in copies if r.get('_templated'))
    n = len(rows)

    def pct(x):
        return '%.1f' % (100.0 * x / n) if n else '0.0'
    nsd = c['no-software-dependency']
    opened = sum(1 for r in rows if r['status'] == 'understood' and r.get('_open'))
    out = {'reused': sum(1 for r in copies if r.get('_reused')),
           'multi_unit': sum(1 for r in copies if r.get('_multi')) if flagged else '',
           'shared_address': sum(1 for r in copies if r.get('_shared')) if flagged else '',
           'address_unknown': unknown if flagged else '',
           'table': name, 'rows': n, 'out_of_scope': out_of_scope, 'understood': c['understood'],
           'understood_with_open': opened, 'understood_distinct': distinct,
           'templated': templated, 'located': c['located'],
           'named_only': c['named-only'], 'undocumented': c['undocumented'], 'no_software_dependency': nsd,
           'pct_understood': pct(c['understood']),
           'pct_located_or_better': pct(c['understood'] + c['located'] + nsd),
           'pct_mentioned': pct(n - c['undocumented']),
           'pct_done': pct(c['understood'] + nsd), 'pct_partial_or_done': pct(c['understood'] + c['located'] + nsd),
           'to_do': c['undocumented'] + c['named-only'], 'partial': c['located'], 'done': c['understood'] + nsd,
           'unresolved_sites': unresolved}
    if skipped:
        out['not_hardware'], out['not_hardware_copies'] = skipped, dropped
    if by_code:
        cc = collections.Counter(r['status'] for r in copies)
        out['copies'] = len(copies)
        out['copies_done'] = cc['understood'] + cc['no-software-dependency']
        out['pct_done_copies'] = '%.1f' % (100.0 * out['copies_done'] / len(copies)) if copies else '0.0'
    return out


def coverage_text(repo, text, srows, meta, sib, inputs, families=(0, ())):
    """The coverage page with its generated block replaced: the three states per table, the scope rules, the
    audits and the checks that ran."""
    lay = Layout(repo)
    inv_dir = lay.inventory_dir
    inv_link = os.path.relpath(inv_dir, os.path.dirname(lay.coverage_file))
    lines = [MARK_BEGIN, '## Measured coverage', '',
             'Generated by `retools/tools/inventory.py status` from the checklist of %d distinct files in scope, %d '
             'of them ELF images (checklist key `%s`). The rows are in [%s/](%s/README.md), which defines every '
             'column and state. A row is **Done** when an entry states a role and hardware effect, labelled '
             'established or inferred, with a derivation specific to its subject, or says no shipped software '
             'depends on it; **Partial** when an entry locates it but does not say what it does; **To do** when it '
             'is only named, or not mentioned. A mention alone is not understanding, and an entry credits only its '
             'subject. "Distinct" counts the differently worded entries behind the understood rows, so templated '
             'bulk shows. A functions row is a distinct routine: copies with the same name and code hash count once, and '
             'a routine is Done when any copy is. "Copies" counts every function row, "Copies done" the '
             'Done ones.' % (meta['images'], meta['elf_images'], meta['key'][:12], inv_dir, inv_link), '',
             '| Table | Rows | Out of scope | % Done | % Partial or done | Done | Partial | To do | Understood | '
             'No software dependency | With open | Distinct | Named only | Undocumented | Copies | Copies done |',
             '|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|']
    for r in srows:
        link = r['table'] if r['table'] in TABLES else None
        label = '[%s](%s/%s.jsonl)' % (link, inv_link, link) if link else r['table']
        lines.append('| %s | %d | %d | %s | %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %s | %s |' % (
            label, r['rows'], r['out_of_scope'], r['pct_done'], r['pct_partial_or_done'], r['done'], r['partial'],
            r['to_do'], r['understood'], r['no_software_dependency'], r['understood_with_open'],
            r['understood_distinct'], r['named_only'], r['undocumented'], r.get('copies', '-'),
            r.get('copies_done', '-')))
    if meta['scope_report']:
        total = sum(x['rows'] for x in meta['scope_report'])
        every = next((r.get('copies', r['rows']) + r['out_of_scope'] + r.get('not_hardware_copies', 0)
                      for r in srows if r['table'] == 'functions'), 0)
        lines += ['', '### Scope', '',
                  '%d of the %d function rows (%.1f%%) are out of scope: the rules of the config\'s `scope` list '
                  'name them, one reason each, and `functions.jsonl` marks them `out:<rule>` in `scope`. The rows, '
                  'percentages and counts of every other column leave them out; the `Out of scope` column and '
                  'the table below keep the excluded rows in view. A function that reaches a register window, a '
                  'token or an ioctl cannot be excluded: the run fails.' %
                  (total, every, 100.0 * total / every if every else 0.0), '',
                  '| Rule | Binaries | Rows | Reason |', '|---:|---|---:|---|']
        for x in meta['scope_report']:
            lines.append('| %d | %s | %d | %s |' % (x['rule'], x['binaries'].replace('|', '\\|'), x['rows'],
                                                  x['reason'].replace('|', '\\|')))
    audited = [r for r in srows if r.get('audited_date')]
    if audited:
        lines += ['', '### Audited', '',
                  'The share of understood rows that an independent audit found real when it re-derived a '
                  'random sample from the binaries (%s; the '
                  'sample is small, so read the sample size). The percentages above are what the entries claim; '
                  'this is how often the claim held up.' % audits_link(lay), '',
                  '| Table | Audited real | Sample | Date |', '|---|---:|---:|---|']
        for r in audited:
            lines.append('| %s | %s%% | %s | %s |' % (r['table'], r['audited_real_pct'], r['audited_sample'],
                                                    r['audited_date']))
    checks = ['Cross-workspace role check: ' + (
        'compared %d entries with the entries of %s for the same function and capped %d at Partial (the role '
        'text is the sibling\'s, at least %d%% alike, and states no offset, immediate value or callee address '
        'of its own build).' % (sib['compared'], ' and '.join(sib['siblings']), sib['reused'], round(100 * SIMILAR))
        if sib['siblings'] else 'skipped.')]
    if families[0]:
        byte = [r for r in families[1] if 'by' not in r]
        bulk = [r for r in families[1] if 'by' in r]
        ok = sum(1 for r in byte if r['ok'])
        if byte:
            checks.append('Family entries: %d. %d candidate function rows match their entry\'s byte pattern and are '
                          'understood by it; %d do not and keep the status the documents give them '
                          '([families.jsonl](%s/families.jsonl)).' % (families[0] - len({r['family'] for r in bulk}), ok,
                                                                 len(byte) - ok, inv_link))
        if bulk:
            done = [r for r in bulk if r['ok']]
            checks.append('Bulk family entries credit %d function rows by name plus evidence (%d understood, %d '
                          'located); %d admitted rows were refused (hardware access, a hardware table or an ambiguous name) '
                          '([families.jsonl](%s/families.jsonl)).' % (
                              len(done), sum(1 for r in done if r['grade'] == 'understood'),
                              sum(1 for r in done if r['grade'] == 'located'), len(bulk) - len(done), inv_link))
    skipped = sum(r.get('not_hardware', 0) for r in srows if r['table'] == 'functions')
    if skipped:
        checks.append('Not hardware: %d function routines cannot reach a device (grade `not-hardware`, evidence in '
                      '[reach.jsonl](%s/reach.jsonl)) and are left out of every count above.' % (skipped, inv_link))
    for name, why in sib['skipped']:
        checks.append('Skipped: sibling %s (%s). Rows are graded without it.' % (name, why))
    checks.append('Inputs (also in [summary.json](%s/summary.json)): ' % inv_link + '; '.join(
        '%s %s' % (r['table'][6:], (r['input'][:16] + (', %d files' % r['rows'] if r.get('rows') else ''))
                   if r['table'] == 'input root manifest' else r['input'][:12]) for r in inputs) + '.')
    fr = next((r for r in srows if r['table'] == 'functions'), None)
    if fr is not None and fr.get('multi_unit') != '':
        checks.append('Function rows rejected as ambiguous, at most To do: %s whose name is defined in several '
                      'compilation units, %s whose address another name shares (a row can be in both).'
                      % (fr['multi_unit'], fr['shared_address']))
        if fr['address_unknown']:
            checks.append('Function rows with no recoverable address (`rejected` = address-unknown): %s. They have '
                          'code but neither the symbol tables nor the debug information give where, so they are '
                          'left out of every count above and are not open work.' % fr['address_unknown'])
    lines += ['', '\n\n'.join(checks)]
    for r in [r for r in srows if r.get('truncated')]:
        lines += ['', 'Read in part: %s (%s).' % (r['table'], r['truncated'])]
    unres, resolved = meta['unresolved_sites'], meta['resolved_sites']
    tot = resolved + unres
    by_win = meta['unresolved_by_window']
    lines += ['',
              'Register access sites: %d found, %d resolved to an offset and %d (%s%%) unresolved, where the base '
              'is a known register window but the offset could not be traced.%s' % (
                  tot, resolved, unres, ('%.1f' % (100.0 * unres / tot)) if tot else '0.0',
                  (' Unresolved by window: %s.' % ', '.join('%s %d' % kv for kv in sorted(by_win.items())))
                  if by_win else ''),
              '', MARK_END]
    block = '\n'.join(lines)
    span = generated_span(text)
    if span:
        return text[:span[0]] + block + text[span[1]:]
    i = text.find('\n## ')
    return (text[:i] + '\n\n' + block + '\n' + text[i:]) if i >= 0 else text + '\n' + block + '\n'

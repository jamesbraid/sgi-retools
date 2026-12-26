# Hardware definitions: sources, checks and generated outputs

A repo describes its hardware once, in TOML, and everything else is generated from
that: C headers, a Rust crate, Python decode helpers, flat JSON, an export in the
Intel/Mesa genxml dialect and a reference page per unit. The tools here load the
sources, check them, write the outputs and prove the outputs build.

| Tool | Does |
|---|---|
| `defs-check [--build]` | loads the register maps, runs every check, confirms the generated tree is fresh and that no register is defined in two sibling repositories; `--build` also compiles and runs the outputs |
| `defs-gen [--check] [--profile NAME]` | writes the generated tree and the register tables; `--check` writes nothing and fails on a stale tree; `--profile` limits either to one export profile |
| `defs-import` | converts a repo's annotated headers (`*_DECODE.h`, census headers) or an hwr2perl register table to register-map sources |
| `defs-names dups REPO...` | fails when two QEMU headers, in one repository or several, define the same name |
| `defs-names unchecked [--count]` | lists every register, word, field and constant whose name is still `imported-unchecked`, for the identifier audit before a public release |
| `defs-overlap REPO...` | report only, for several repositories at once: where units that describe the same hardware (same unit name, or three shared register names) differ in a register's rating, name, width, reset value or access, or in a field's bits, name or rating; `--check` exits 1 on any difference |
| `defs-compare` | compares an old header with its replacement macro by macro with the C compiler |
| `address-map-check` | checks `devices/address-map*.toml`: keys, kinds, spaces, partial overlaps per platform and space, that each `unit` is a register-map unit with a `generated/json/<unit>.json` (in this repository, or in the sibling a region's `repo` names, found as the one-register-one-repository check finds it; `--sibling NAME=PATH`, `--skip-siblings`) and each `from` names an existing file and heading ; an optional `access_widths` lists the bus widths a window takes; a node-local region's `base_formula` is an evaluated expression over `base`, `nasid` and `widget` (`address_map.region_address`), with `base_note` for a rule it cannot express (format in `defslib/address_map.py`) |
| `ci-check` | the one command CI runs: `defs-check --build` when the repo has register maps, the older decode-header path otherwise; also `address-map-check` when a map exists |
| `forgejo-workflow.yml` | template for `.forgejo/workflows/re-check.yml` |
| `test_defslib_*.py`, `test_defs.py` | tests (`python3 -m unittest discover -s retools/tools/defs -p 'test_*.py'`) |

Needs Python 3.11 or newer (`tomllib`) and nothing else for loading, checking and
generating. Building the outputs needs a C compiler; the Rust crate builds with
`rustc` alone, with or without cargo. Run from the repo root:

```sh
retools/tools/defs/defs-check [--root DIR] [--unit U ...] [--no-fresh] [--build] [--sibling NAME=PATH ...] [--skip-siblings] [--verbose]
retools/tools/defs/defs-gen   [--root DIR] [--check] [--profile rust-regs|c-regfields|c-clean]
```

Exit status: 0 clean, 1 a check failed (each offending item printed), 2 a setup
problem (a source file does not load, a prose document or plugin is missing).

## Layout of a repo

```
devices/<unit>/
  registers.toml          one hardware block, word family or table of constants
  registers.<rev>.toml    optional revision overlay on <unit>
  registers-extra.toml    optional second unit kept beside it (its own `unit` name)
  helpers.h               optional hand-written C helpers the generated header includes
                          (helpers.<rev>.h and helpers-extra.h for the others)
  registers.md            generated reference table (registers.<rev>.md, registers-extra.md);
                          first line says it is generated
  README.md               hand-written: how the hardware works
formats/<name>/
  format.toml             a software data structure, the same schema (format.md is generated)
generated/              generated and committed; CI fails when it is stale
  c/<unit>.h              rust/ (Cargo.toml, src/)      python/<unit>.py
  json/<unit>.json        xml/<unit>.xml
tools/config/
  defs-check.toml         the repo's check settings
  defs-legacy-dropped.txt during a migration: old macros dropped on purpose (NAME, tab, reason)
<old header path>         a forwarding header, for each unit that still names one
```

The directory is named like the unit in `registers.toml` (hyphens read as underscores). The
repo's layout is decided by `tools/_layout.py`, which every tool uses. A repo that has not
moved keeps the older shape, which is read and written exactly as before:

```
defs/<unit>.toml, defs/<unit>.<rev>.toml, defs/<unit>_helpers.h, defs/check.toml, defs/legacy-dropped.txt
gen/c/<unit>.h, gen/rust/, gen/py/<unit>.py, gen/json/<unit>.json, gen/genxml/<unit>.xml, gen/docs/<unit>.md
```

Register maps under `devices/` or `formats/` win when both exist, and the tools then
ignore `defs/` and `gen/`. Everything below names the current paths; read `defs/<unit>.toml`
for `devices/<unit>/registers.toml`, `gen/py` for `generated/python` and `gen/genxml` for
`generated/xml` on a repo that has not moved.

Generated files carry a banner naming their source and are never edited. Output is
deterministic, so staleness is a byte comparison.

## A unit file

```toml
unit = "uart"                       # matches the file name
prefix = "UART"                     # macro prefix
# block = "UART"                    # register block name when it differs from the prefix
title = "made-up UART"
doc = "One or two sentences."
from = "vendor register guide"      # default source for every item in the file
public_from = ["vendor register guide"]   # sources that may appear in public output

[spaces.hq]                         # an address space; unit = "byte" (default) or "reg"
unit = "reg"                        # offsets are register indexes, one per 32-bit register

[enums.parity]                      # an enum several fields can share
values = { none = { value = 0, grade = "established" }, odd = { value = 1, grade = "inferred" } }

[registers.ctl]
offset = 0x10
access = "rw"                       # r, w, rw or unknown (no source gives the direction)
width = 32                          # 8, 16, 32 or 64
reset = 0x0                         # or "unknown" (default)
# reset_grade = "inferred"          # the reset value's own grade and source, when they differ from the register's;
# reset_from = "vendor guide p.14"  # only valid with a numeric reset, and required when the reset is established.
#                                   # Add a reset only where a source states it.
# ro = 0x1                          # bit masks in the QEMU RegisterAccessInfo sense; each defaults to 0 (see below)
# w1c = 0x0
# cor = 0x0
# rsvd = 0x0
count = 1                           # array of registers; stride defaults to the register size
space = "hq"                        # default: the unit's own default space
grade = "established"
from = "vendor register guide p.12" # only when it differs from the file's
# cite = "OS 1.0 drv.o 0x1f0"       # where a shipped binary shows it; only the reference page prints it,
#                                   # so it may name objects, releases and addresses the exports must not
doc = "Prose for the reference page and the C comment."

[registers.ctl.fields]
enable  = { bits = [0, 0],   grade = "established" }
parity  = { bits = [3, 1],   grade = "inferred", enum = "parity" }     # or enums = { ... } inline
divisor = { bits = [31, 16], grade = "established" }

[[registers.ctl.tests]]             # a vector: a value recorded from a source
value = 0x00040003
expect = { enable = 1, parity = 1, divisor = 4 }     # a value may be "@register" for that register's offset
# kind = "example" shows a layout only; it is decoded for consistency and never asserted elsewhere

[words.FRAME]                       # a non-register word: a command, descriptor or on-disk structure
width = 32
grade = "established"
[words.FRAME.fields]
payload = { bits = [8, 1], grade = "established" }

[constants]                         # opcodes, sizes, table entries
FIFO_DEPTH = { value = 16, grade = "established" }
# macro = "OTHER_NAME" names the C macro in full when the prefix rule does not fit
```

Every register, word, field, enum value and constant needs a grade: `established`,
`inferred` or `unknown`. A repository whose upstream grades differently names its own set under
`grades` in `tools/config/labels.json` ([_labels.py](../_labels.py)). A grade says how the item was derived from its source, not
that it was measured on silicon. Which source ranks highest, and when a reset value may be
`established`, is set by the evidence order in [../README-analysis.md](../README-analysis.md#evidence-order). `from` is free text naming the source; it defaults
from the file to the register or word, and an item sets its own only when it
differs. The loader is strict: an unknown key, a wrong type, a missing grade or a
misspelt grade is an error with the path of the key, and a duplicate key is a parse
error.

A register may carry `ro`, `w1c`, `cor` and `rsvd`: bit masks over the register's width, with the meanings of
the same-named members of QEMU's `RegisterAccessInfo`: read-only bits, write-1-to-clear bits, clear-on-read
bits and reserved bits. Omitted means no bit, and a mask is written only where a source states it. `read_effect`
says what else a read does, beyond the `cor` bits: `pop` (a FIFO or queue advances), `other`, or `none`; omitted
means no source says. It reaches the C comment and the JSON. The
`access` letter is a different thing and is not used for them: it records what a driver table says, not
what the bits do. The rust-regs export and the QEMU header carry the masks.

`access = "unknown"` says no source gives the direction, which is not the same as `rw`. The generators print the label
(Markdown, the C comment, JSON, Python, XML) and put no read-only or write-only restriction on the register.

### Name provenance

A unit, register or word may say where its name came from, which the identifier audit before a public
release needs:

```toml
name_source = "public"                        # public, ours or imported-unchecked
name_cite = "OpenBSD impact(4) register header"   # required for public: the document that uses the name
```

A register or word without its own `name_source` takes the unit's, and a constant always does; a unit without one is `imported-unchecked`,
so the default is the cautious answer. `ours` is our own coinage. `defs-names unchecked` lists what is still
`imported-unchecked`. The field does not change any name.

### Revision overlays

`devices/<unit>/registers.<rev>.toml` builds a second unit from the first without copying it.
The result is named `<unit>_<rev>` with prefix `<PREFIX>_<REV>` unless `override`
says otherwise, and it does not inherit the base's old header path or old names.

```toml
[override]                          # top-level keys: unit, prefix, block, title, doc, from, public_from, c
title = "UART, revision 2"
[patch."registers.ctl.fields.divisor"]   # change properties of an item
grade = "inferred"
[add.registers.ctl.fields.loop]     # a table holding only `fields` adds them to a base register or word
bits = [31, 31]
grade = "inferred"
[add.registers.irq_mask]            # add items (to change an existing one, patch it)
offset = 0x18
access = "rw"
width = 32
grade = "inferred"
# remove = ["registers.status"]     # delete items
# import = "other_unit"             # overlay a unit other than <unit> (a base from another file)
```

A base file stays untouched, so a layer of corrections (for example, what a driver
shows about a register a vendor guide documents) lives in its own file.

## tools/config/defs-check.toml

(`defs/check.toml` on a repo that has not moved.)

What `defs.toml` held, minus the header list. Everything is optional but `[project]`.

```toml
[project]
name = "odsy"
plugin = "scripts/odsy_checks.py"   # repo-specific checks, see Plugins
license = "BSD-3-Clause"            # SPDX id stamped on every generated file; this is the default

[gen]
profile = "public"                  # or "internal": see Profiles
forwarding = "on"                   # "off" stops writing forwarding headers
rust_crate = "<repo>-defs"          # required: the repo names its generated crate

[checks]
address_bits = 14                   # a register may not lie beyond this address space
max_reg_offset = 0xffff

[banned]                            # leak rules; see What the checks do
allow_includes = ["stdint.h"]
[[banned.extra]]
label = "driver routine prefix"
regex = '\b(?:gfP_|ody_)\w*'

[allowlists]                        # NAME<TAB>REASON per line
# source_names = "scripts/source-names-allow.txt"
# copy = "scripts/copy-check-allow.txt"
# leak = "scripts/leak-allow.txt"

# [docs_scan]
# paths = ["docs/*.md"]

[units.display]                     # per-unit settings
group = "display"                   # units sharing a group share a claims namespace (default: the unit name)
notes_corpus = ["docs/display.md"]  # every vector value must appear as a hex literal here
# no_addresses = true               # a descriptor that must carry no address value
# size_limit_macro = "DMA_ENTRY_MAX_BYTES"
# address_field_prefix = "addr"
# prose_offsets = false             # skip the "no register offset spelled out in prose" rule
# plugin_form = "legacy"            # give plugins vectors as the old {(value, word): {...}} dictionary

[[claims]]                          # a regular expression over a prose document, bound to the model
group = "display"
label = "colour map channels"
doc = "docs/display.md"
regex = 'R in bits (\d+):(\d+), G in (\d+):(\d+)'
binds = [["F", "DISPLAY.cmap.r", 1, 2], ["F", "DISPLAY.cmap.g", 3, 4]]
```

Claim binds are the ones in the older form below, over the same keys: a register is
`BLOCK.name`, a register field `BLOCK.name.field`, a plain word's field `WORD.field`,
an enum value `(field key, label)`, and a macro is a generated C macro name or an
old name from `[c.aliases]`.

## What the checks do

`defs-check` runs, in order, and reports every failure it finds:

1. Layout of each unit: field overlap and width, register overlap per address space
   (an array occupies `count` elements at its stride; a `reg` space counts in
   registers; a named space is shared by every unit that names it), enum values that
   fit their field, vectors that decode as stated, a grade on every item, a `from`
   that reaches every item, the `[checks]` address bounds.
2. Leaks. The built-in rules of the older form below (vendor paths, file and routine
   names, board tokens, binary offsets, tool names, ...) plus `[[banned.extra]]` are
   run over the public rendering of every generated file and over every
   `devices/<unit>/helpers.h`. Generated Rust must not name the project, except in the configured `rust_crate` name.
3. Prose: `[[claims]]`, vectors against `notes_corpus`, `no_addresses`, and (for a
   unit with registers) no register offset spelled out in `doc` text.
4. Plugins.
5. Freshness: `generated/`, the register tables and the forwarding headers are what
   `defs-gen` would write, with no file missing and none left over.
6. Siblings: the repositories named in `tools/config/inventory-siblings.json` are
   looked for at `--sibling NAME=PATH` (or `$RETOOLS_SIBLINGS`, which `re-run --sibling`
   sets for a checkout outside the workspace), the `siblings` map of the inventory config,
   `.cache/siblings/NAME` (the default: `setup-clone.sh` clones there, and it is inside the
   workspace a container sees) and `../NAME`. Each register with the same unit name, address
   space and offset in this repo and in a sibling fails, whatever its name: a register
   lives in one repository. A sibling that is not present, lacks its pinned commit or does not load is a note on
   stderr, naming where it looked, and does not fail; `--skip-siblings` turns the check off.

`--build` then builds what is committed: every C header and forwarding header
compiles with `-Wall -Wextra -Werror` and a generated program decodes each vector
with the header's own macros; each Python module runs its self-test; every genxml
export goes through the vendored upstream pack generator, and each vector unpacks and
repacks through the C it writes; the Rust crate builds with warnings denied and its
tests pass (skipped with a note when there is no `rustc`).

### Plugins

A repo plugin still works. It may define `CLAIMS`, `check_header(ctx, hdr)`,
`check_group(ctx, group, hdrs)` and `check_final(ctx)` as in the older form. `ctx` and
`hdr` have the old shapes, built from the model: `hdr.file` is the old header path
(or `generated/c/<unit>.h`), `hdr.text` is the generated C, then the unit's helpers, then the unit
regenerated in the old comment grammar (`/* REG: ... */`, `FIELD`, `ENUM`, `WORD`, and
` * TESTVEC:` lines), so a plugin that reads those lines keeps working,
`hdr.regs`, `hdr.fields`, `hdr.widths`, `hdr.enums`, `hdr.defs` (every generated
macro and every alias that evaluates) and `hdr.vecs` are the dictionaries the old
checker built, and `hdr.unit` is the loaded unit. `ctx.hdrs` maps a header's file path to its `hdr`, and also takes a unit name:
`ctx.hdrs["token"]` finds the header of unit `token` whatever layout the repository is on and
whether or not the unit names a legacy header, so a plugin should use it in place of a
hard-coded `generated/c/token.h` (which is `gen/c/token.h` before the move). A plugin that reads other annotations or the
layout of the old comments (a command table, say) needs them to survive the migration: the
importer keeps comment lines like ` * CALC: ...` verbatim in the helpers file, but it cannot
carry free-form comments, so such a plugin is ported to read the model (`hdr.regs`,
`hdr.fields`, `hdr.defs`, `hdr.vecs`) instead of the header text.

## Profiles

`[gen] profile` chooses what the committed outputs carry. `public` keeps a `from`
only when it starts with one of the unit's `public_from` prefixes and drops notes.
`internal` keeps every `from` and note, for a repo that is not published. The leak
check always runs on the public rendering, so switching profiles needs no new fixes.

## The generated outputs

| Output | Contents |
|---|---|
| `generated/c/<unit>.h` | `<BLOCK>_<REG>_OFFSET`, `_COUNT`, `_STRIDE`; `<BLOCK>_<REG>_<FIELD>_SHIFT`, `_MASK`, `_INPLACE`; `<PREFIX>_<WORD>_WIDTH` and word fields the same way; `<field macro>_<LABEL>` for a field's own enum values and `<PREFIX>_<ENUM>_<LABEL>` for shared ones; `<PREFIX>_<NAME>` for constants. Every macro carries its grade; comments wrap at 80 columns, and a grade that would push a `#define` past 80 moves to a comment above it. `[c] offset_macro = "bare"` drops `_OFFSET`. |
| `generated/rust/` | a `#![no_std]` crate with no dependencies (`Cargo.toml`, `src/lib.rs`, a module per unit): typed field accessors, an enum with an `Other` variant per field that has values, constants, a test per vector; each file starts `// @generated` and carries `#![cfg_attr(rustfmt, rustfmt_skip)]` |
| `generated/qemu/<unit>.h` | the QEMU form, see below: `REG` and `FIELD` macros with every name prefixed by its unit (and board, if set) |
| `generated/python/<unit>.py` | the layout as tables plus `decode`, `encode`, `describe` and `selftest`, no imports |
| `generated/json/<unit>.json` | one flat row per register, word, field, enum value and constant |
| `generated/xml/<unit>.xml` | the genxml dialect Asahi and Panfrost use: `<struct>` per word and register, `<field start size type>`, top-level `<enum>`; grade, source, offset, access, test vectors and constants ride in extra attributes and elements |
| `devices/<unit>/registers.md` | a reference page, generated comment on its first line: every register, word, field, enum value, constant and vector with its grade and source |

The genxml export is proved by `tools/defs/vendor/genxml/gen_pack.py`, an unmodified
copy of Mesa's Asahi pack generator (MIT; see `vendor/genxml/SOURCE` and `LICENSE`).
It is never edited: if the dialect needs the export to change, the export changes.
`genxml_prelude.h` stands in for Mesa's own prelude header.

### The stamp

Every generated file carries, after its first banner line, the licence (`SPDX-License-Identifier`, from
`[project] license` in `defs-check.toml`, BSD-3-Clause when unset), the generator version and the sha256 of the
unit's source TOML (a base then its overlay, concatenated; for a one-file unit it equals `sha256sum`).
A file generated before its commit cannot name that commit, so it names its input instead. JSON files
carry the same as `license`, `generator` and `input_sha256` keys. An export file (`rust-regs`,
`c-regfields`, `c-clean`) hashes the units it is built from, so editing one unit leaves the others' exports
untouched. The crate's `Cargo.toml` and `lib.rs` hash every unit. The version (`GENERATOR_VERSION` in `genutil.py`) changes when the form of any output does.

### Export profiles

Two smaller renderings of chosen units, for a program that wants registers, masks and field positions and
nothing else: no accessors, prose or test vectors. They are off until `defs-check.toml` names them. The
vocabulary is QEMU's: `registerfields.h` (`A_` offsets, field `SHIFT`, `LENGTH`, `MASK`) and
`RegisterAccessInfo` (`reset`, `ro`, `w1c`, `cor`, `rsvd`).

```toml
[gen.export]
profiles = ["rust-regs", "c-regfields", "c-clean"]     # any of them
source = "example.org/some/repo"            # what the rust-regs banner names; default: the project name

[gen.export.units.some_unit]
base = 0x780000                             # where the unit's registers start; default 0
constants = ["SOME_CONSTANT"]               # optional: constants of the unit to carry into rust-regs, by name
rust_file = "some_block"                    # optional: write the unit's rust-regs to rust-regs/some_block.rs
```

A unit is one block. `base` is the unit's start in the node's address space, and every offset is
relative to it, so `base` plus the offset is the full offset. A register below `base` is an error. The whole
unit is written, but only the constants it names, because a unit's constants are mostly masks and values that
are not registers; naming one the unit lacks is an error. Units that name the same `rust_file` share one
`regs!` invocation, in unit-name order. On one `base` they are merged flat under a `base` line, and a register or
constant name that two of them define is an error. On several bases each unit becomes a `unit NAME base N { }`
block, named like the unit without the file name as a prefix. The C header stays one per unit.

| Profile | File | Contents |
|---|---|---|
| `rust-regs` | `generated/rust-regs/<unit>.rs` | One `regs! { ... }` invocation, described below. |
| `c-regfields` | `generated/c-regfields/<unit>.h` | `<BLOCK>_BASE`, then `REG8`/`REG16`/`REG32`/`REG64 (PREFIX_NAME, offset)` and `FIELD (PREFIX_NAME, FIELD, shift, length)` per register, the unit's `prefix` in front of every register name so two units' headers can share one C file, in the style of the registerfields.h macros. The header defines neither macro: the includer supplies them. Arrays add `<PREFIX>_<NAME>_COUNT` and `<PREFIX>_<NAME>_STRIDE`. Every constant of the unit follows as a `#define` named as in the standard C header (an indexed one adds `_COUNT`). A constant named `BASE` stands in for the header's own `<BLOCK>_BASE` when the unit's export `base` is 0. |
| `c-clean` | `generated/c-clean/<unit>.h` | The same macros as `generated/c/<unit>.h`, with the same names and values. |

A unit gets `c-clean` only when its entry says `profiles = ["c-clean"]` (or lists it among others); a
unit without `profiles` gets the other enabled profiles. The `c-clean` header is for copying into another public project. It keeps every offset, shift, mask,
`_COUNT`, `_STRIDE`, enum value, constant and reset-value macro of the standard C header and omits all
prose: block and register documentation, grades, access and reset comments, source references, and the
unit's hand-written `helpers.h`. Each register or word gets a one-name comment. The banner names the
repository and commit (wrapped at 80 columns), and no line is longer than 90 columns (a longer `#define` wraps with a backslash).
`defs-check --build` compiles it standalone.

The `rust-regs` file is a banner line and one declarative-macro invocation, and nothing else. The consumer
holds the macro; this tool never writes one. Names are upper case.

```
// @generated by defs-gen from example.org/some/repo at <commit> - do not edit, change the source
regs! {
    base 0x780000;
    const SOME_CONSTANT = 0x30;
    CTL 0x0000 width 32 reset 0x0 ro 0xf0 w1c 0x100 { ENABLE: 0..0, PARITY: 1..3 { NONE = 0, ODD = 1 } };
    TABLE 0x0100 width 8 count 128 stride 0x8 end 0x500;
}
```

With several bases the registers sit in blocks instead, and `base` and the constants move inside them:

```
regs! {
    unit ii base 0x400000 {
        WIDGET_ID 0x0000 width 64 reset 0x1c110049;
    }
}
```

- A register line is `NAME OFFSET width N`, then in this order `reset V` (left out when the map has no
  reset), the masks `ro`, `w1c`, `cor` and `rsvd` (each left out when 0), `count N stride 0xS end 0xE` for an
  array (element `i` is at the offset plus `i` times the stride, and `end` is the offset plus count times
  stride) and a brace list of fields, then `;`. A register line longer than 100 characters puts each field on
  its own line, with a trailing comma, and the closing `};` on its own line.
- A field is `NAME: LO..HI`, inclusive bit numbers, low first; the consumer derives `SHIFT`, `LENGTH` and the
  in-place `MASK`. A brace list of `NAME = value` after it holds every value the map lists for the field,
  and the consumer makes a `Value` enum from it with `from_bits` and `bits`. The doc comment on `from_bits`
  says that `None` means "not a value this map lists", with no claim about the hardware. An array also gets
  `at(i)` and `index(off)` from the consumer; nothing is written for them. Values must be at most 255.
- Access letters, grades and prose are not written: the letters come from driver tables, not from what the
  bits do. A `const NAME = V;` is a plain value, not rebased. The generated file carries no comment but the
  banner.

The first line of each file is an `@generated by defs-gen from <repo> at <commit>` banner: the `source`
setting for rust-regs (else the project in `[project]`) and the commit the sources were read at. The commit
changes with every commit and the content it labels does not, so `defs-gen --check` and `defs-check`
ignore it when they compare, and `defs-gen` leaves a file alone when only the commit differs. `defs-check`
still requires the banner to be exactly that line, and the usual leak check runs over both profiles. The
project name may appear nowhere else in the Rust but the configured `rust_crate` name. `defs-check --build` compiles the C against a stand-in for
the two macros, with a static assertion for each register offset and array stride, and, when `rustc` is
present, parses each rust-regs file against a stand-in `regs!` that takes any tokens, which proves the file
lexes and is one macro call.

### QEMU headers

`[gen.qemu]` in `defs-check.toml` turns on `generated/qemu/<unit>.h` for the units it names, headers
that QEMU takes with a plain copy:

```toml
[gen.qemu]
# board = "MGRAS"                # optional: prefix of every name, in front of the unit name
# include = "hw/core/registerfields.h"   # what the header includes (this is the default)
[gen.qemu.units.re4]
name = "RE"                      # optional: the unit part of the prefix, else the unit name upper-cased
# board = "SGI"                  # optional: this unit's board prefix, in place of the repository's, or where the repository sets none
```

Names are `<UNIT>_<NAME>`, or `<BOARD>_<UNIT>_<NAME>` where a board is set; the guard is `HW_<UNIT>_REGS_H`
(with the board in front likewise). Chip names are enough to keep several repositories' headers in one translation
unit, and `defs-names dups` checks that they do.
Each register is `REG8/16/32/64(<P>_<REG>, byte offset)`, each field `FIELD(<P>_<REG>, <FIELD>, shift,
length)` and each constant a `#define`; a register array adds `_COUNT` and `_STRIDE`, and a word (a command
or descriptor, which has no offset) is its fields alone plus `_WIDTH`. The grade is a trailing comment, and
so is a name source that differs from the unit's.

A register with a known reset adds `#define <P>_<REG>_RESET <value>` (per element for an array, and left out
when the reset is `unknown`; the comment is the reset's own grade). A register's `ro`, `w1c`, `cor` and `rsvd`
masks become `<P>_<REG>_RO`, `_W1C`, `_COR` and `_RSVD`, only where the register has them. Each enum value of a
field, own or shared, is `#define <P>_<REG>_<FIELD>_<LABEL> <value>`, the same `<FIELD macro>_<LABEL>` form
the C header uses. A register in a register-indexed space has no byte offset: it is
`#define <P>_<REG>_INDEX <n>` in place of the `REG` line, and its `_STRIDE` counts indices. Its `FIELD` lines
are unchanged, as `FIELD` expands to `R_<reg>_<field>_*` and does not need the `REG` anchor.

The generator will not write a header for a unit while a name in it is still `imported-unchecked`; the error
lists the names (`defs-names unchecked` lists them all). Give the unit or register a `name_source` first.

Register offsets become enumerators, so they must fit 31 bits. A unit with registers further out names base
addresses; each register is emitted relative to the highest base at or below it, under a comment naming the
base, and the base is its own `#define <P>_<NAME>_BASE`:

```toml
[gen.qemu.units.hub]
bases = { MMR = 0x100000000 }   # optional: node offsets
```

The generator refuses a name defined twice in one header (`FIELD` expands to `R_<reg>_<field>_SHIFT`, so
register `a` with field `b_c` collides with register `a_b` with field `c`). `defs-names dups REPO...` makes
the same check across the generated headers of several repositories. `defs-check --build` compiles each
header against a stand-in for `registerfields.h`; the stand-in has the same meaning as QEMU's, and a
build against QEMU's own header and `FIELD_EX32`/`FIELD_DP32` is the check to repeat after changing the form.

### Forwarding headers and helpers

A unit that replaces an old header names it:

```toml
[c]
legacy_header = "BUZZ_DECODE.h"
legacy_guard = "BUZZ_DECODE_H"
[c.aliases]                         # old macro name = a C expression over the new names
BUZZ_HDR_W4_SIZEFLD_SHIFT = "BUZZ_HDR_W4_SIZE_FIELD_SHIFT"
```

`defs-gen` writes a header at that path that includes `generated/c/<unit>.h` and defines
the aliases, so downstream builds keep working unchanged for one transition period.
Remove `legacy_header` (and the file) when the consumers use the new path.

Helper macros and any C that is code rather than data (a table, a `static inline`
function) go in `devices/<unit>/helpers.h`; the generated header includes it last.
Hand-written code may use the generated names but not the old aliases, which are
defined after it.

## Migrating a repo

One repo at a time, in one change. From the repo root, with this repository checked
out as `retools/`:

```sh
retools/tools/defs/defs-import                      # writes devices/ and tools/config/, never edits a header; prints the report
# read the report (also in tools/config/import-report.txt) and settle each item in devices/*/registers.toml:
#   constants with no grade   -> give each a grade, or list it in tools/config/defs-legacy-dropped.txt
#   old macros with no counterpart -> add a field or constant, alias it under [c.aliases], or drop it
#   grades defaulted          -> confirm, or correct
#   set the real source in `from` (the importer wrote a placeholder, dropped from public output)
retools/tools/defs/defs-gen                         # writes generated/ and overwrites each old header with its forwarding header
retools/tools/defs/defs-compare                     # old headers from git HEAD against the forwarding headers: must report 0 different, 0 missing
retools/tools/defs/defs-check --build               # layout, leaks, claims, plugin, freshness, siblings, builds
git rm defs.toml generated/ ...                     # the old config and Rust output, once defs-check.toml and generated/ replace them
rm tools/config/import-report.txt
```

`defs-import` writes the current layout when the repo already shows it (any of
`tools/config`, `evidence`, `devices`, ...) and the old `defs/` shape otherwise;
`--layout current|old` forces one and `--out DIR` writes the old flat shape into DIR.

Commit the register maps, `generated/`, the forwarding headers and the removals
together, add the workflow (below), and move every consumer to the `generated/c/` paths
in its own change. Once the consumers have moved, delete `legacy_header` from each
unit and the forwarding headers with it.
`defs-compare --old-rev REV` compares against another revision; `defs-compare --old
FILE --new FILE` compares two files.

What the importer reads: REG, WORD, FIELD, ENUM and TESTVEC lines; the older
FIELD-only form with `macro_pairs` and `inplace`; census headers
(`#define PFX_NAME 0xOFF /* [E] width N byte(s), access rw; ... */`, where the label is
the grade and `through the <name> window` makes an address space); and tables of graded
`#define` constants. A header that names several register blocks without configuring one
becomes a block-less unit whose block-colliding registers get an address space each; a
constant that the register layout already generates (`<REG>_COUNT`) is dropped as
redundant, or reported when its value differs; a graded macro that does not start with the
unit's prefix keeps its full name (`macro =`). It carries function-like macros, C code
outside the `#define`s and unknown annotation comments to the helpers file. It never invents: a word's grade is
the weakest of its fields, enum values without a grade inherit their field's and say
so, and a bare numeric expression is never turned into an alias.

What `defs-compare` does not see: C code in the old header that is not a macro (a
table or inline function). The build step compiles the helpers that carry it, but
nothing compares their contents with the old text.

## hwr2perl tables

SGI's support tools carry register tables written by a generator called hwr2perl, one
Perl file per chip (`<chip>_mmrs.pm`). This turns one into a registers.toml without
running any Perl:

    defs-import --format hwr2perl chip_mmrs.pm --unit NAME --prefix PFX --macro-prefix MPFX \
                --base ADDR --only REGEX --output devices/NAME/registers.toml

`--prefix` is stripped from register names that start with it and `--macro-prefix` (default: the
unit name in capitals) is the unit's prefix for generated macros. `--base` turns table
addresses into offsets and `--only` picks one block out of a chip. Every register cites
the file, as its path from `--root` (default: the current directory), and its sha256. Raise `[checks] address_bits` and `max_reg_offset` if offsets
are large.

The table's register NOTE and field DESCRIPTION text belongs to SGI and must not be carried
into our repositories, so no `doc` is written. Do not copy it over by hand.

What the data does and does not say:

- Mode: the column's meaning is not defined by the tool that reads the tables, and the
  tables seen so far hold 0x00 in every field. Every register gets `access = "unknown"`;
  a mode other than 0x00 is copied into `notes`.
- F: read as "this field's reset value is stated". Inferred: no field with 0 has a
  nonzero reset. A register with no stated and no nonzero reset gets no `reset`; bits
  with 0 in a register that has one are listed in `notes`.
- A table with no nonzero reset anywhere has an unpopulated reset column, F flags or not:
  no resets are written or compared, and one line says so.
- Width is not in the table. It is the widest aligned access that holds the fields and
  stops short of the next register.
- Reserved fields become the `rsvd` mask.
- Impossible fields are left out, as is a field whose position or length disagrees with its
  mask and that overlaps one where they agree. Other overlapping fields are all kept, and
  defs-check reports them until the wrong one is removed. All are listed in `notes` and
  warned about. Two registers at one address are both kept and warned about; defs-check will report
  the overlap until one is removed or moved to its own space.

For a chip revision, write a [revision overlay](#revision-overlays) instead of a whole unit:

    defs-import --format hwr2perl chip_mmrs.pm --overlay devices/NAME/registers.toml \
                --base ADDR --only REGEX --output devices/NAME/registers.REV.toml

`--prefix` defaults to the base's, and the macro prefix always comes from the base. Registers are
matched by name, then by address. New ones are
added whole; matched ones get only what the table states differently: new or moved fields, reset
bits, offset, width. The base keeps its names, prose and access. A base field whose bits the
table gives to another field is removed; other fields and registers the table lacks are kept.
Each such choice is warned about, and a difference in one element of a register array is left
for a person.

To check maps a repo already has:

    defs-compare --format hwr2perl chip_mmrs.pm --prefix PFX --only REGEX \
                 --registers devices/a/registers.toml@ADDR --registers devices/b/registers.toml@ADDR

`@ADDR` is added to that file's offsets, and a
`registers.<rev>.toml` overlay is applied to the `registers.toml` beside it. Registers are matched by name, with or without
the prefix, then by address. The report lists registers missing on either side and
differences in address, field bits and reset value, comparing only reset bits the table
states. Exit status is 1 when something differs.

Both the overlay and the compare match a repo array (`count`, `stride`) element by element on
address alone, since tables often number from 1. An element's name counts as agreeing when it is
the array's name plus a number.

## Adopting it in CI

Copy `forgejo-workflow.yml` to `.forgejo/workflows/re-check.yml`. The job runs on
`ubuntu-latest` in a public Debian image, installs `python3`, `gcc` and `rustc` from
Debian (rustc 1.63 builds the crate; cargo is not needed), and initialises only the
retools submodule (`git submodule update --init --depth 1 retools`). Never use
`--recursive`: some workspaces carry vendor-source submodules that must not be
fetched. The workflow uses no secrets beyond the read-only retools token.

`ci-check` runs `defs-check --build` when the repo has register maps (`devices/` or `formats/`, or the old `defs/`). With only a
`defs.toml` it takes the older path below, so repos move one at a time. With neither
it prints `no decode headers`.

# Older form: decode headers and defs.toml

Repos that have not migrated keep their `*_DECODE.h` headers, `defs.toml`,
`check-publish-safe.py` and `gen_decode_rust.py`, described here. They go away when the
last repo has moved.

A decode header (`*_DECODE.h`) is a small C header that states a hardware
contract in a form a public project can consume: register offsets, bit ranges,
enum values and worked examples, with no vendor source, symbol or address. This
directory holds the two tools every workspace shares for them:

| Tool | Does |
|---|---|
| `check-publish-safe.py --config defs.toml` | refuses leaks, checks the header against itself, checks it against the workspace's prose notes |
| `gen_decode_rust.py --config defs.toml` | writes one plain Rust module per header; `--check` fails when the checked-in output is stale |
| `test_defs.py` | tests for both, over `testdata/mini/` |
| `ci-check` | the one command a workspace's CI runs: full check, staleness, C and Rust compile |
| `forgejo-workflow.yml` | template for the workspace's `.forgejo/workflows/re-check.yml` |

Needs Python 3.11 or newer (for `tomllib`) and nothing else. Run them from the
workspace:

```sh
retools/tools/defs/check-publish-safe.py --config defs.toml [--header FILE ...] [--rust] [--verbose]
retools/tools/defs/gen_decode_rust.py    --config defs.toml [--check] [--commit C] [-o OUTDIR]
python3 retools/tools/defs/test_defs.py
```

Exit status: 0 clean, 1 a check failed (each offending line printed), 2 a setup
problem (config, header or prose document missing).

### Header grammar

Annotations sit in C comments, one per line, and must not be reformatted. `<hi>:<lo>`
is an inclusive bit range, `n:n` is one bit. A grade is `established`,
`inferred` or `unknown`: it says how the layout was derived, not that silicon
was measured.

```
REG:   <BLOCK>.<name> <offset> <acc><width> [count=<n>] [space=<s>] reset=<v> <grade>
WORD:  <WORD> <32|64>                               width of a non-register word (default 32)
FIELD: <BLOCK>.<name>.<field> <hi>:<lo> <grade>     a field of a register
FIELD: <WORD>.<field> <hi>:<lo> <grade>             a field of a non-register word
ENUM:  <target> <value> <label> <grade>             target is a FIELD key
TESTVEC: <value> as <WORD or BLOCK.name> => field=val, ...
EXAMPLE (unverified): <value> as <...> => ...       layout only, never asserted
```

- `REG`: `<acc>` is `r`, `w`, `rw` or `unknown`; `<width>` 8, 16, 32 or 64; `reset=` is a
  number or `unknown`. The offset is 1 to 4 lowercase hex digits. An offset of
  0x100 or more (including every address of a `count=` block up to 64) may appear
  only inside its REG line; elsewhere write the register name. A TESTVEC names an
  address as `@BLOCK.name`. `count=n` marks n consecutive registers.
  `space=<s>` names the address space the offset belongs to (see below).
- Word width: a word is 32 bits wide, or 64 for a word declared with `WORD:`
  or a `rw64` register with a field above bit 31. Field ranges go up to bit 63 in a 64-bit word and the
  generated Rust uses `u64` for it. A `#define` value may carry a `u`, `ul` or `ull` suffix.
- `FIELD`: block names are upper case, register and field names lower case; a
  non-register word name is upper case (`FRAME`, `HDR_W7`). Fields of one word
  must not overlap; a field must fit the register width (32 for plain words).
- `ENUM`: the value must fit the field.
- `TESTVEC`: decoded with the header's own ranges and must come out as stated.
  Put it on a ` * ` line inside a block comment so the value list is not followed
  by `*/`. Values the notes record are TESTVECs; values invented to show a layout
  are `EXAMPLE (unverified)` lines (decoded for consistency, never compared with
  the notes, never emitted as Rust tests).
- Lines containing `<` are grammar illustrations in the header preamble and are skipped.
- Macros. Each FIELD needs `<PREFIX>_<REG>_<FIELD>_SHIFT` and `_MASK` defines
  (`PREFIX` is the `prefix` key, default the REG block; for a plain word the
  macro is `<PREFIX>_<WORD>_<FIELD>`); each ENUM needs `<field macro>_<LABEL>`
  with the same value. Plain numeric `#define`s with a trailing grade comment
  become Rust constants.

Address spaces. Register offsets collide only inside one space. A REG takes
its space from its own `space=` attribute, else from the header's `space` key,
else it is in the unnamed default space, so headers that declare none are
checked together as before. Use it where two register windows reuse offsets.

A second, older form (`form = "legacy"`) has `FIELD: WORD.name hi:lo grade` on
32-bit words and a hand-listed macro table; use it only for a header that
already has one. odsy's `BUZZ_DECODE.h` is the example.

### What the check does

1. Publish safety. Built-in rules refuse a vendor source path, an install path,
   a source or object file name, an include of any header but the repo's own and
   `stdint.h`, mixed-case calls, a vendor release cite, an `IPnn` board token,
   an RE tool name, N32 or kernel virtual addresses, a binary offset (`+0x...`,
   `at 0x...`), a record offset and a source-line cite. A repo adds its own
   rules under `[[banned.extra]]`. In `defs-check`, a number that
   `registers.toml` declares as a register offset is not taken for an address in the
   generated files.
2. Consistency. Field overlap and ranges, macros against FIELD lines, enum
   values against macros, TESTVEC decodes, register overlap (within one address space) across all REG
   headers, and the REG-offsets-only-in-REG-lines rule (with `[checks]`
   `address_bits`, default 14, bounding a 4-digit hex value as an address).
3. Prose. Each `[[claims]]` entry binds a regular expression over a notes file
   to header facts. If the passage no longer matches, the check fails, so drift
   in either direction is caught.
4. Optional per header: `notes_corpus` (every TESTVEC value must appear as a hex
   literal in those files), `no_addresses` (see below).
5. Generated Rust (when `[rust]` is set and no `--header` is given, or with
   `--rust`): every `.rs` file is one of the configured modules, has the
   generator banner naming a real commit (no `-dirty`), names the project
   nowhere else, points at no note file or URL, carries no 5-digit hex literal
   that is neither in its header nor a contiguous mask and no 7-digit decimal,
   and is not stale against the headers.
6. Optional `[docs_scan]`: the source-path and file-name rules over prose files.

`no_addresses = true` (for descriptors that must carry no address value): a
decimal literal of 7 or more digits fails; a hex literal of 5 or more digits is
allowed only as a contiguous mask in a `*_MASK` macro or in the one
`size_limit_macro`; a macro with `ADDR` in its name must be `_SHIFT`, `_MASK` or
`_BITS`; no vector may set bits in, or name, a field whose name starts with
`address_field_prefix` (default `addr`).

### defs.toml

Paths are relative to `[project] root` (default: the directory holding the
file). A minimal, working one is `testdata/mini/defs.toml`.

```toml
[project]
name = "odsy"                       # required; banner text and a leak word in the Rust
# root = "."
# plugin = "scripts/odsy_checks.py" # repo-specific checks, see below
# regenerate = "..."                # hint printed when generated Rust is stale

[rust]
out_dir = "generated/odyssey-regs"
# [[rust.banned_extra]] label = "..." regex = "..."

[checks]
# address_bits = 14                 # REG address space; a REG may not exceed it
# max_reg_offset = 0xffff

[banned]
# skip = ["source line cite"]       # drop a built-in rule by label
# allow_includes = ["stdint.h"]     # headers a decode header may include
[[banned.extra]]
label = "driver routine prefix"
regex = '\b(?:gfP_|ody_)\w*'

[allowlists]                        # optional; NAME<TAB>REASON per line, '#' comments
# source_names = "scripts/source-names-allow.txt"  # exempt these exact names from the file-name rules
# copy = "scripts/copy-check-allow.txt"            # same exemption
# leak = "scripts/leak-allow.txt"                  # exempt any match containing the term

# [docs_scan]
# paths = ["docs/*.md"]             # globs; rules = labels (default: path and file-name rules)

[[headers]]
file = "DISPLAY_DECODE.h"
block = "DISPLAY"                   # REG block; omit for a header with plain words only
# space = "cpu"                     # address space of this header's REGs; default none
# prefix = "DISPLAY"                # macro prefix for plain words; default the block
# group = "display"                 # headers sharing a group share one claims namespace
# form = "regs"                     # or "legacy"
# notes_corpus = ["docs/display.md"]
# no_addresses = true
# size_limit_macro = "DMA_ENTRY_MAX_BYTES"
# macro_pairs = [["HDR_W4.class", "BUZZ_HDR_W4_CLASS_SHIFT", "BUZZ_HDR_W4_CLASS_MASK"]]  # legacy
# inplace = [["HDR_W7.type", "BUZZ_HDR_W7_TYPE_INPLACE"]]                                 # legacy
# Rust generation (a header without `module` is checked but not generated):
module = "display"
rust_prefix = "DISPLAY_"            # stripped from #define names for the Rust constants
register_doc = "Display-space register"
description = ["Two lines of module", "documentation."]
# words = { HDR_W4 = ["ReadHeader", "Doc line."] }      # nicer type names for plain words
# [[headers.enum_families]]         # #define families standing in for ENUM lines
# prefix = "FMT"
# type = "WriteFormat"
# doc = "Write header format code (bits 4:0)."
# digit_prefix = "Format"           # added to a variant name that starts with a digit
# fields = ["HDR_W7.format"]

[[claims]]
group = "display"                   # a group name; default group of a header is its file name
label = "colour map channels"
doc = "docs/display.md"
regex = 'R in bits (\d+):(\d+), G in (\d+):(\d+)'
binds = [["F", "DISPLAY.cmap.r", 1, 2], ["F", "DISPLAY.cmap.g", 3, 4]]
```

Claim binds (the first element is the kind; the numbers are regex group
indexes; `re.S`, case-sensitive):

| Bind | Meaning |
|---|---|
| `["F", field, hi, lo]` | field range equals the prose; omit `lo` for one bit, omit both to require only that the field exists |
| `["O", reg, g]` / `["E", reg, g]` | register offset / last register equals the prose (hex or decimal) |
| `["C", reg, g, mult]` / `["CDEC", reg, g, add]` | register count times `mult` equals the prose / count equals the prose plus `add` |
| `["LO", field, g, add]` | field's low bit is the prose number plus `add` |
| `["WHEX", field, g]` | field is four bits wide per hex digit of the prose |
| `["IN", [fields], hi, lo]` / `["M", [fields], g]` | fields lie inside the prose range / single-bit fields make the prose mask |
| `["EN", field, label, g]` | enum value |
| `["DEF", macro, g]` / `["DEFN", macro, g]` / `["DEFL", macro, g]` | macro equals the prose (decimal / 32-bit hex or decimal / low 16 bits) |
| `["FW", field, hi, lo]` / `["FWD", field, g]` | field width from a range / from a number |
| `["WDEC", "", hi, lo, bits]`, `["EQ", value, g]` | prose range is `bits` wide; prose number equals a constant |

A claim whose group matches no header is a setup error (exit 2).

#### Plugins

Anything that does not fit a regular expression and a bind (odsy's texel format
table, its C-compile check of the helpers, claims that evaluate arithmetic)
goes in a Python file named by `plugin`. It may define any of:

```python
CLAIMS = [{"group": ..., "label": ..., "doc": ..., "regex": ..., "binds": [...]}]
def check_header(ctx, hdr): ...        # after the generic checks, for each selected header
def check_group(ctx, group, hdrs): ... # once per group with a selected header
def check_final(ctx): ...
```

`ctx.rep.fail(where, message)` records a failure, `ctx.read(path)` and
`ctx.read_doc(path)` read workspace files (the second exits 2 when missing),
`ctx.allregs` is every REG of every block header, `ctx.lib` is the
`publish_check` module (parsers, `check_banned`, `HEXLIT_RE`, ...). A `hdr`
has `file`, `name`, `text`, `regs`, `fields`, `defs`, `enums`, `vecs`, `cfg`.
Keep plugin code to what the declarative form cannot say.

### What the generator emits

Per header with a `module`: a typed accessor per FIELD (range and grade in the
doc comment), an enum with an `Other` variant per ENUM target, a constant per
REG line (`REG_<NAME>`, `_WIDTH`, `_COUNT`), a constant per plain numeric
`#define` (excluding `_SHIFT`/`_MASK`), `name(i)` functions for
`#define NAME(i) (0x... + (i))` opcodes, and one `#[test]` per TESTVEC. It
refuses a TESTVEC that disagrees with the header and any output that would carry
a note-file pointer or the project name. The first line is
`// generated from <project> <12-hex commit> <header> - do not edit, regenerate in <project>`;
the commit is the last one that touched the header, `-dirty` if it has
uncommitted edits (which the check refuses). `--check` compares everything but
that commit, and also fails on a missing or extra `.rs` file.

### Adopting it in a workspace

1. Write the decode headers (`*_DECODE.h`) at the workspace root following the
   grammar, with a derivation paragraph in each.
2. Add `defs.toml` with the `[[headers]]`, banned extras for the workspace's own
   identifiers, `notes_corpus` where TESTVECs must trace to notes, and the
   `[[claims]]` that tie header bits to the prose.
3. Run `retools/tools/defs/check-publish-safe.py --config defs.toml`, then the
   generator, commit the `.rs` output, and run the check again.
4. Wire the check into the workspace's pre-push or CI step beside its existing
   leak check (`retools/tools/defs/test_defs.py` covers the framework).

### Running it in CI

`ci-check` runs from the workspace root with this repository checked out as
`retools/`. With no `defs.toml` it prints `no decode headers` and exits 0.
Otherwise it runs, in order:

1. `check-publish-safe.py --config defs.toml` (every check: leaks, header self-consistency,
   prose claims, generated Rust)
2. `gen_decode_rust.py --config defs.toml --check` (never writes files)
3. `cc -fsyntax-only -Wall -Werror` over each header listed in `defs.toml`
4. `rustc --edition 2021 --crate-type lib --emit=metadata` over each generated
   module; if `rustc` is missing it says so on stderr and skips this step

Each failure prints one `FAIL <reason>` line and the exit status is 1. It needs
Python 3.11 or newer and a C compiler.

To adopt it, copy `forgejo-workflow.yml` to `.forgejo/workflows/re-check.yml`.
The job runs on `ubuntu-latest` in a public Debian image, installs `python3`,
`gcc` and `rustc` from Debian, and initialises only the retools submodule
(`git submodule update --init --depth 1 retools`). Never use `--recursive`:
some workspaces carry vendor-source submodules that must not be fetched.
The workflow uses no secrets.

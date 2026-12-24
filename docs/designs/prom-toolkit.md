# A toolkit for SGI PROM images: identify, unpack, facts, assets and Ghidra loading

Status: the decisions below are made; identify, unpack, facts, the O2 asset step and Ghidra loading are built
(`tools/prom/`, `ghidra/import/sgi-prom/`). `identify` is the same pipeline as `unpack` (`analyze`), reporting its result; the payload plug-in
kind is not yet generalised (`payloads/lzw.py` is a plain module). Names marked *(proposed name)* in the text were adopted as proposed.

## Decisions

- Python in sgi-retools. The Rust rule covers shipped code only, so shoji's build may run Python tools.
- Every name in [Proposed names](#proposed-names) is adopted as proposed.
- One JSON Schema, `sgi-prom` version 1, replaces the manifest, facts and assets schemas. promkit writes
  `<image>.prom.json` (identity, segments with true chunk file offsets, empty tables, strings and assets sections);
  the code analysis will write `<image>.code.json`, whose top-level shape and shared fields the schema also
  defines. Decompiled output has no schema and is never committed; specs stay in chips and run traces in shoji.
- Origami's own copies of the decoders are left alone.
- shoji regenerates its assets at build time from a PROM image the user supplies, and covers both O2 PROM 4.18 and 4.8.
- The catalogue gains no payload hashes: the committed golden manifests are enough.
- Boards come in the order the design gives. Container record layouts as defs units are out of scope for now.
  chips' `prom-images.md` stays a holdings view for now.
- The first step builds the package, `identify`, `unpack` and its plug-ins (`installer`, `ip32-flash`, `io4-flat`,
  `io4-segmented`, `promgen64`, `raw`, `swap16`) and the `sgi-prom` layout of `firmware_layout.py`. `installer` is
  included because the O2 image cannot be read without it. Nested-segment search in `promgen64`, banners, the
  ECOFF/ELF payload readers, facts, assets and Ghidra loading follow.

## What it is for

The reverse-engineering repositories read SGI boot PROMs constantly, and each reading starts the same way:
work out which image this is, cut it out of its container, find its load address, load it into Ghidra by
hand, then find the ARCS system parameter block, the firmware vector, the command table and the
environment table by searching for constants. The container formats are now written up in the chips
repository (the O2 flash segments, the Challenge and Onyx IO4 containers, the byte-order survey, the
per-board PROM pages), but each write-up ends in a "how to reproduce" paragraph rather than a tool.

A second consumer has arrived. shoji, the Windows NT for MIPS effort, is building its own O2 firmware in
Rust as a faithful clone of the SGI PROM. It must look and behave like SGI's down to the boot screen and
menus, and the owner has ruled that SGI's own logo, icons, fonts, palettes and sounds may be used for it.
shoji needs those assets and the PROM's tables (environment defaults, command list, menu layout) as data
it can build from.

The toolkit turns the written formats into one tool with five steps:

1. **Identify**: hash an image, look it up in the PROM catalogue, and report board, version, revision,
   byte order and container.
2. **Unpack**: cut out every segment, verify each against its own checksums, and write the `.prom.json` file of
   segments with load addresses.
3. **Facts**: find the PROM's tables and export them as structured data for the chips pages and shoji.
4. **Assets**: write the PROM's bitmaps, fonts, palettes, layout constants and sounds as PNG, a font
   description and WAV.
5. **Ghidra**: load an unpacked image with its memory map, and label the tables the facts step found.

## Summary of the recommendations

- Build it in **Python, inside sgi-retools**, as one package of per-format and per-family plug-ins, run
  through the existing container runner. Extend the existing Ghidra export rather than adding a second
  launcher. Absorb sgi-retools' own promgen64 unpacker into it. Do not grow it from iris's Rust PROM tool;
  the reasons are in [Language and home](#language-and-home).
- Keep **one catalogue of image identity: the provenance catalogue in the Origami repository**, read by
  every other repository through the JSON index that its publishing tool already writes beside the
  images. The four other lists become selections or views keyed by sha256. Details in
  [One catalogue](#one-catalogue).
- The toolkit's code and synthetic fixtures live in sgi-retools; the chips repository holds the format
  write-ups and the committed facts exports; shoji takes sgi-retools as a submodule and consumes files,
  not code.
- The O2 asset formats are written up in chips (`platforms/ip32/prom-assets.md`) and the asset step implements
  them for PROM 4.8 and 4.18; other families get a reader only once a chips page establishes their formats.

## What already exists

This audit read the current trunks of sgi-retools, chips, Origami, iris, the QEMU `sgi-origami` branch,
toolchest, sgi-emulator and shoji, and searched their tools for PROM, ARCS, ECOFF, promgen and segment-header
code. The result is that container decoding has been written several times and table discovery never has.

### Container decoders

| Code | Repository, language | Does | Disposition |
|---|---|---|---|
| `tools/chips/promgen64.py` | sgi-retools, Python | Unpacks the 64-bit promgen container (magic `JFKSWCSM` at 0x40, records from 0x80, gzip payloads, byte-sum check) to one file per segment; called by the census script `disasm.sh` | Becomes the toolkit's promgen64 plug-in; the script is removed once `disasm.sh` calls the toolkit |
| `tools/firmware_layout.py` | sgi-retools, Python | Cuts a controller container into `(member, body, load)` segments for the inventory and reading tools; knows `flat`, `sysco-l1`, `sysco-l2` | Extended: gains one layout that delegates to the toolkit, so inventory rows can be keyed by PROM segment |
| `ghidra/import/sn2-prom/` | sgi-retools, Java | Lays out an SN2 (Altix, Prism) flash: FIT components, PAL and SAL entries, dispatch tables; maps the gzip ELF components | Kept as is; it is the pattern the new MIPS import follows (Python finds, a Ghidra script applies, a Python `check.py` re-parses) |
| `tools/ghidra-export.py`, `tools/re-run --ghidra-export` | sgi-retools, Python and shell | Ghidra decompile export; `--flat --load --header --processor --window` for a raw image | Extended with one option that takes a toolkit manifest |
| `tools/hostfacts.py`, `tools/facts.py` | sgi-retools, Python | Capstone decode and register tracking for one MIPS routine, flat images included | Used by the facts step to resolve table addresses from code |
| `tools/envscan.py` | sgi-retools, Python | Lists environment variables an IRIX ELF reads, from `getenv` call sites | Not extended: PROM environment tables are data records, not calls; reusing its ELF-only walk would not fit |
| `tools/defs/` | sgi-retools, Python | One TOML per unit becomes C, Rust, Python, JSON; `formats/<name>/format.toml` holds software structures | Not used for parsing (it would make sgi-retools depend on chips); an optional later use is in [Open questions](#open-questions) |
| `tools/extract-irix` (`promgen_info`, `promgen_payload`, `describe`) | Origami, Python | Decodes the promgen64 header from IRIX media; recognises a four-byte `JKSW` magic, calls it "promgen32" and decodes no segments; identifies ECOFF by magic | Left alone. `JKSW` is the same magic as the IO4 segmented container the chips page decodes in full |
| `tools/promgen-unpack` | Origami, Python | Finds a promgen64 header part-way through a payload (the IP35 PROM's nested BaseIO segment) and checks it | Its search is folded into the promgen64 plug-in as nested-segment discovery |
| `tools/prom-banner` | Origami, Python | Finds version banners in plain, gzip, `compress` and 16-bit-pair-swapped bytes | Its banner rules are ported into identify |
| `tools/origami_lib/objects.py` | Origami, Python | Reads ELF and big-endian MIPS ECOFF objects with their symbol tables and ISA | Its ECOFF reader is the model for the toolkit's ECOFF plug-in |
| `src/dev/prom_image.rs`, `iris-prom` | iris, Rust | Emulator-side decoder (installer header, promgen64 container, nested records, banners); `iris-prom download`, `pack`, `show`, `extract --segment` | Left alone; an emulator needs its own runtime decoder. Hand-run agreement checks are described under [Tests](#tests) |
| `hw/mips/sgi/prom-image.c` | QEMU, C | The decoder iris's was ported from; its manual page is `docs/system/mips/sgi/prom-image.rst` | Left alone, same reason |
| `src/coffdump.rs` | iris, Rust | ECOFF header and symbolic-header dumper | Left alone |
| `ESTFBINR` readers (`tools/sysco/`, `objects.py est_layout`) | sgi-retools, Origami | System-controller firmware containers | Covered by the `estf` plug-in (below); `firmware_layout.py` and the sysco readers stay for the inventory |

So the 64-bit promgen container has four implementations (QEMU in C, iris in Rust, sgi-retools and
Origami in Python), banner scanning two, and ECOFF reading three. The O2 flash segments (`SHDR`), the IO4
flat (`JFK4`) and segmented (`JKSW`, `SEG2`, `_LZW`) containers, the IP32 firmware load map, and every
table-discovery method in the chips pages exist only as prose.

### ARCS clients and other related code

- iris's `cpu-tests/harness/arcs.c` and toolchest's ARCS network probe are original standalone programs
  that call a running PROM through the parameter block at physical `0x1000`. They confirm, on a live
  machine, the block layout the facts step reports. Neither is reusable code for reading an image.
- iris's `tools/gen-screen-font.py` reads SGI's Screen bitmap font from the X11 PCF files SGI shipped. If a
  PROM font turns out to match a shipped X11 font, that is a second source to compare against; it does not
  replace reading the PROM.
- Origami's `docs/analysis/<image>/` holds Ghidra, angr, capstone, radare2 and rizin passes over the IP27,
  IP35 and IO6 payloads and sashARCS, produced by its own disassembly tools. They are prior navigation
  output, not inputs this toolkit depends on.

### Five lists of images

| List | Repository | Rows | Holds | Role |
|---|---|---|---|---|
| `assets/prom-catalog.toml` | Origami | 170 | board, version, rev, part, banner, shipped or dumped, origin, size, sha256 of the published file, publish flag | Provenance and publication; checked nightly against the published checksums; its publishing tool writes a JSON copy beside the images |
| `references/prom-images.md` | chips | 36 | board, machine, part, version, size, sha256, whether a boot capture is held | Holdings view for readers |
| `data/proms/proms.toml` | iris | 8 | board, version, URL, size, sha256, unwrap flag | Which images iris embeds |
| `resources/proms.toml` | sgi-emulator | 3 | machine profiles, version, path, size, sha256 | Which image each profile boots |
| `hw/mips/sgi/models/references.yaml` | QEMU | (citation registry) | title, version, banner, distribution path, sha256 of the payload | Citation keys for manual pages |

Compared by sha256 on the current trunks: all 8 of iris's rows are catalogue rows. Four of chips' 36 are
not in the catalogue: the IP20 4.0.5G image, the IP30 Rev 4.9 dump, the 16-bit-swapped IP24 dump and the
raw O2 4.18 flash dump. sgi-emulator's IP27 and IP35 rows, and QEMU's registry entries for the same
images, hash the unpacked payload rather than the published file, so they match no catalogue row
directly (QEMU's IP35 entry also records the container's hash, which is a catalogue row). The IP30 row in
both is the published file and matches.

## Language and home

Three options were weighed.

**A. Grow iris's `iris-prom`.** It already reads the promgen64 container and the O2 installer header, and
shoji is Rust. Against it: `iris-prom` is an emulator packaging tool that links the whole `iris` crate; it is
part of a repository maintained with its upstream author, so every format and every Ghidra-facing change
would go through that project's review for a purpose it does not have; and the RE pipeline that must
consume the manifest (the inventory, the reading tools, `facts.py`, the Ghidra export) is Python. shoji
would take the emulator as a dependency to read a bitmap.

**B. A shared Rust crate**, split out of iris's `prom_image`, used by iris, shoji and a new tool. Against
it: a cross-repository code dependency between three projects that are each meant to stand alone, a
second build system inside sgi-retools for one tool, and Python callers still need a process boundary.
It would also not remove QEMU's C decoder, so the count of implementations does not fall.

**C. Python in sgi-retools** (recommended). It matches the repository: every tool is Python run through
`tools/re-run`, tests are standard-library `unittest`, and CI runs them with `python3` and the packages
its job already installs.
It plugs into `firmware_layout.py`, `hostfacts.py`, `facts.py` and `ghidra-export.py` directly. It replaces
sgi-retools' own promgen64 script rather than adding a fifth implementation, and the porting sources for
banners, nested segments and ECOFF are already Python.

The shoji rule that its code is written in Rust is about what shoji ships: the firmware, HALs and drivers.
shoji's own repository already builds with Python tools (`elf2coff.py` and `peinfo.py` in its toolchain).
The toolkit is a build-time input, consumed through files with a fixed schema, so shoji's Rust build reads
JSON, PNG and WAV and never runs toolkit code inside the firmware. If the owner reads the rule as covering
build tooling too, option B is the one to take, and [Open questions](#open-questions) asks.

The emulator decoders stay where they are. They decode at run time inside an emulator and must not
depend on an RE toolbox.

## One catalogue

The Origami catalogue is the single source of truth for image identity and provenance. It is the most
complete list, it already has a checker and a publisher, its rows are immutable and append-only, and its
publisher writes a JSON copy of it (the PROM index) beside the published images, which any repository can
read without depending on Origami's source.

- **Identity lives only in the catalogue.** Board, version, revision, part, banner, origin, size and file
  sha256 are written there and nowhere else.
- **Other lists hold selections, keyed by sha256.** iris (what it embeds and whether to unwrap) and
  sgi-emulator (which profile boots which image) keep their own small files, because they say what a
  product uses, not what an image is. Each row's hash must name a catalogue row or a payload the toolkit
  derives from one.
- **chips' `prom-images.md` becomes a holdings view**: the sha256 and the columns only chips knows (boot
  capture held, which page read the image). Identity columns are dropped or generated from the PROM index.
  The four uncatalogued images go to the catalogue as new rows; a dump whose public origin is unknown takes
  `publish = false`, as the catalogue's rules already require. Adding rows is a catalogue change with
  publication consequences, so it is listed as an open question.
- **QEMU's registry stays a citation registry.** Its entries cite the payload a manual page describes. The
  toolkit's manifests record both the file hash and each derived payload hash, so a payload hash resolves
  to its catalogue row by looking it up in the committed golden manifests.
- **The toolkit reads the PROM index**, cached under `.cache/`, or a local copy given with `--catalog`. It
  never reads the TOML from another repository's checkout.

If the Origami repository is retired, the catalogue and its publisher move together and the PROM index
keeps its address; no consumer changes. Where the catalogue should live in that case is an open question.

## Architecture

### Pipeline

```
image bytes
  -> transforms      (byte-pair swap, if detected)
  -> container       (installer header, O2 flash, IO4 flat or segmented, promgen64, ...)
  -> payloads        (ELF, ECOFF, gzip, compress, flat)
  -> manifest        (segments, load addresses, checks, hashes)
  -> family          (memory map, facts, assets, Ghidra program grouping)
```

Each arrow is a plug-in boundary. Every step after identify reads the manifest, so facts, assets and
Ghidra loading never re-derive the layout.

### Package layout

```
tools/prom/                  (proposed name)
  promkit                    entry point, argparse subcommands       (proposed name)
  model.py                   Segment, Check, Manifest, Fact dataclasses; JSON writers
  catalog.py                 PROM index lookup
  identify.py                hashing, banners, byte-order and container detection
  transforms/                swap16.py
  containers/                installer.py ip32_flash.py io4_flat.py io4_segmented.py promgen64.py visws_flash.py raw.py
  payloads/                  elf.py ecoff.py gzip.py lzw.py bpe.py
  families/                  ip32.py ip22.py ip20.py ip17.py everest.py ...
  facts/                     spb.py vectors.py commands.py environment.py config_tree.py strings.py
  assets/                    png.py wav.py font.py  (writers only; readers live in each family)
  tests/                     test_*.py, golden/, fixtures built at run time
ghidra/import/sgi-prom/      (proposed name)
  ghidra_scripts/SgiPromImport.java                                   (proposed name)
  tests/run-ghidra.sh, tests/check.py, README.md
```

Everything is standard-library Python 3.11. Capstone and pyelftools, already in the toolchain image, are
used only where `hostfacts.py` already uses them. PNG is written with `zlib`, WAV with `wave`; there is no
imaging dependency. `compress`-format LZW has no standard-library decoder, so `payloads/lzw.py` is a small
one.

### Plug-in boundary

There are four kinds of plug-in. Each is one module that registers itself in a list in its package's
`__init__.py`; adding a board family or format is a new module, a registry line, a fixture builder and its
tests, with no change elsewhere.

- **Transform**: `probe(data) -> Probe | None` and `apply(data) -> bytes`. A probe returns a confidence and
  its evidence. `swap16` probes the way the byte-order survey in chips did it: the count of big-endian
  `jr ra` words, read both straight and pair-swapped, and the reset-vector branch pattern.
- **Container**: `probe(data) -> Probe | None` and `unpack(data, ctx) -> list[Segment]`. A container yields
  segments with their stored bytes, decoded bytes, load and entry addresses and the result of every check
  the format defines. A container that recognises its magic but fails a structural check raises, as the
  QEMU and iris decoders do, rather than falling back to a raw reading.
- **Payload**: `probe(segment) -> bool` and `expand(segment, ctx) -> list[Segment]`. ELF and ECOFF payloads
  yield their loadable sections or program headers as regions and their symbol tables as names; gzip and
  `compress` yield one decoded child; a promgen64 payload may yield nested segments found by search.
- **Family**: chosen from the catalogue's board field, or from the container and banner when the image is
  uncatalogued. It supplies: the Ghidra language and address window; the memory map (which segment runs
  where, with any split such as the O2 firmware's text, read-only data, data and zero-initialised ranges);
  which segments form one Ghidra program; the facts finders that apply; and the asset readers.

A `Segment` is the unit everything passes around: name, id, parent, container offset, stored length,
compression, decoded length, decoded sha256, load, entry, format, regions, checks and an output file name.
`firmware_layout.firmware_segments` keeps returning `(member, body, load)` tuples, built from segments.

### Formats covered first

| Plug-in | Source of the format | Checks |
|---|---|---|
| `raw` | none | none |
| `swap16` | chips byte-order page | reported, not checked |
| `installer` (256-byte `PROM` header, the O2's `.image` files) | chips O2 PROM page; iris and QEMU decoders | header length equals the file |
| `ip32-flash` (five `SHDR` segments) | chips O2 PROM page | header words sum to zero; body ends in a balance word; firmware segment type 3 and its load map: the chunks tile the segment up to the closing record |
| `io4-flat` (`JFK4`) | chips IO4 payload page | halfword-sum checksum |
| `io4-segmented` (`JKSW`, `SEG2`, `_LZW`) | chips IO4 payload page | record halfword sums; decoded length and byte sum; the `0xce0` offset bias is applied and recorded, not hidden |
| `promgen64` | QEMU manual page; existing sgi-retools and Origami scripts | decoded length and additive byte sum; nested segments found by magic search |
| `visws-flash` (`SHDR` section table, byte-pair packed modules; the Visual Workstation 320/540) | chips Visual Workstation firmware page | each packed module expands to its table length and ends within three bytes of the next source; the table and module words sum to zero |
| `estf` (`ESTFBINR`, the L1 and L2 controller images) | sysco `software/firmware/l1/image-layout.md` and `l2/image-layout.md`; the bytes of the ten catalogued images | last address minus load plus one equals the body length; the L2 image record sums to zero |
| `elf`, `ecoff`, `gzip`, `lzw` | public formats | ELF and ECOFF header consistency; gzip CRC; decoded length |

### Controller firmware (L1 and L2)

Evidence for the `estf` plug-in, read from the five L1 and five L2 images the catalogue holds (IRIX 6.5.9 to 6.5.14
installs; boards `l1` and `l2`, unpublished) and from the 6.5.30 pair for the package directory. Grades follow the
chips pages: established is read from the bytes here and agrees with sysco's separate reading.

- **Container (established).** `ESTFBINR`, then big-endian words: load address at 0x08, last address at 0x0c (inclusive,
  so body length is last minus load plus one), `0xff000000`, zero, and load and last again. Where the body starts
  depends on the header form: a word other than `0xffffffff` at 0x20 means a 0x20-byte header (6.5.9); otherwise 0x24
  is a revision and a revision below 3 means a 0x28-byte header, 3 and above 0x2c bytes, plus a package directory
  (count at 0x2c, offset and length pairs from 0x30) when bit 1 of the flags at 0x28 is set. The rule puts every body
  where file size minus body length says it starts, in all ten images, and agrees with the updater's header test
  that sysco read.
- **L1 CPU (established).** Load address `0xffe00000`; the body opens with a stack pointer `0x301017fc` and a reset
  vector `0xffe00400` inside the body, the 68k-family vector table; the image carries the copyright string of the
  Nucleus PLUS real-time kernel for the `MCF5204/06` (ColdFire). Big-endian. The body is two copies of the program
  (banks 0x70000 apart), so every string and table appears twice.
- **L2 CPU (established).** Load address `0xfe000000`; the code at body+0x100 is big-endian PowerPC: it writes MSR and SRR1,
  then loads SPR 0x27e (the MPC8xx internal memory map base) with `0xfa200000`, and `blr` words follow. Two 256 KiB
  loader slots, then the kernel as a gzip stream that inflates (CRC checked) to a Linux 2.2.13 or 2.4.x kernel
  linked at 0, then a root file system (a gzip ext2 RAM disk in 6.5.9 to 6.5.12, ext2 magic checked on 6.5.9 and
  6.5.12; a cramfs from 6.5.13) and the image record. The record's address is the first word of the second slot; its eight words sum to zero in
  all five images, and its fifth and sixth words point at the build stamp and the release strings.
- **What promkit writes.** `identify` names the container `estf` and the CPU, and lists ARM segments it carves but
  does not decode. `unpack` writes one segment per package (`l1`, `l2`, or `pkg0`... for a directory) and, for the L2,
  the inflated `kernel` as a child. `facts` adds the banners (`SGI SN1 L1 Controller`, the Nucleus copyright, the L2
  ROM and boot loader banners, the kernel's `Linux version`), the build stamp with its release (`20010322143728 1.4.1`),
  and for the L1 the console command table: 284 to 326 records of 108 bytes (`l1.commands`, layout
  `layouts/l1.toml`), each with its first two pattern words, handler address, help text and hidden flag.
- **Not done.** The Linux packages of an L1 container (load address 0, little-endian cramfs) are carved, not decoded.
  The L2 root file system is not carved. The command table finder covers the 108-byte record of 6.5.9 to 6.5.15; the
  later 68-byte record (sysco `console-command-tables.md`) has no layout yet, so an image of that kind lists
  strings and no table. The L2 command interpreter lives in the root file system's user-space daemon, so the L2
  has no table. The `version` of the L1 is the string next to the build stamp, which differs from the release the
  IRIX notes name in one image (6.5.14: `1.8.1` beside the stamp, `1.8.0` elsewhere).
- **Families.** `l1` and `l2` publish into chips `software/firmware/l1-sysco/`. The IP6 PROM (4D/20) goes to `ip20/`: it
  shares 210 of its 833 long strings with the IP12 monitor and 188 with IP20, and the family's asset page already reads
  it with IP12. The IP5 PROM (Power Series, banner `IP5 OPT`, also naming IP7 and IP9) gets `ip5/`: it shares 25
  of its 313 such strings with IP12 and 20 with IP20 (99 with IP17), and the board is a different machine line.

The SN2 FIT is already handled by its own Ghidra import and is not repeated.

`visws-flash` packs its modules as byte pairs (`payloads/bpe.py`). A block holds a table of replaced pairs, a big-endian
16-bit size and that many packed bytes, expanded with a stack. In the table a count byte of 0 to 127 is followed by
count+1 entries; a count byte over 127 skips count-127 unused codes and is followed by one entry, unless the skip reaches
code 256. An entry is the left byte and, unless it equals its own code, a right byte. Blocks repeat until the module's
stated length is reached.

## Command-line interface

Run through the container, from a workspace, like every sgi-retools tool:

```sh
retools/tools/re-run python3 retools/tools/prom/promkit identify IMAGE... [--catalog FILE] [--json]
retools/tools/re-run python3 retools/tools/prom/promkit unpack IMAGE [--out DIR] [--catalog FILE]
retools/tools/re-run python3 retools/tools/prom/promkit facts IMAGE [--out DIR] [--catalog FILE]
retools/tools/re-run python3 retools/tools/prom/promkit layouts [--out DIR] [--check]
retools/tools/re-run python3 retools/tools/prom/promkit bounds IMAGE [--map CODE.json] [--segment S] [--corrections FILE] [--out FILE]
retools/tools/re-run python3 retools/tools/prom/promkit abi IMAGE [--map CODE.json] [--segment S] [--corrections FILE] [--abi o32|n32]
retools/tools/re-run python3 retools/tools/prom/promkit dossier IMAGE [--map CODE.json] [--facts FILE] [--disasm LISTING] [--like IMAGE --like-map CODE.json] [--only FILE]
retools/tools/re-run python3 retools/tools/prom/promkit protos IMAGE --map CODE.json [--facts FILE --types FILE] [--source TREE --draft FILE]
retools/tools/re-run python3 retools/tools/prom/promkit publish --target REPO --source TREE [--images DIR] [--held DIR] [--board B] [--image NAME]
retools/tools/re-run python3 retools/tools/prom/promkit build IMAGE [--source TREE ...] [--symbols ELF ...] [--board B] [--out DIR]
retools/tools/re-run python3 retools/tools/prom/promkit measure IMAGE CODE.json [--source TREE ...] [--symbols ELF ...] [--board B] [--json]
retools/tools/re-run python3 retools/tools/prom/promkit assets MANIFEST [--out DIR] [--only KIND,...]
retools/tools/re-run --ghidra-export IMAGE --sgi-prom MANIFEST [--program NAME] [--facts FILE] [OPTIONS]
```

- A promgen64 segment that holds a gzip stream inflating to one ELF file (IP35 from 6.142, IP27 6.156) unpacks it as a segment of its
  own, `<segment>-elf`, at the file's load address with its entry point, so its routines are found like those of the earlier
  images, which hold the file uncompressed.
- A flat image that opens with a vector table (a reset slot that jumps just past it, every slot a `j` and `nop` into the boot ROM:
  IP5, IP6, IP12, IP17, IP20, IP22/IP24 and IP30 PROMs) unpacks with load and entry `0xbfc00000` and two regions, the
  table and everything after it. The analysis of `publish` and `build` replaces those two with finer ones.
- `<family>/promkit.toml` in the published tree holds a family's settings. `prototypes = "derived"` gives an image of that family
  with no facts file what `build` gives it: text and tables apart from code, data rows, and prototypes from the instructions.
- `build` takes an image to the files `publish` writes (`.prom.json`, `.code.json`, `.heldout.json`, `.pointers.json`, `.types.h`) with
  no per-image input: routines found and their boundaries corrected with the checker's own findings until it has
  none, prototypes and data regions derived from the instructions, and a routine nobody names called `fn_<address>`.
  With `--source` (repeatable, a sibling platform's tree allowed) it also matches names. Prototypes always come from the
  instructions (argument slots, value or void); a source declaration is a hint only. Where it differs in slots, return
  or variadic-ness, build writes `<image>.prototype-findings.json`, a list of `{segment, address, name, derived,
  source}` for the checker to settle, and keeps the derived prototype. In a unit of 64-bit code (it saves `ra` with a
  doubleword store) an argument is `long` and so is the return value, unless the instructions show a 32-bit value: an
  argument is `int` when it is read by a word-size operation (addu, addiu, subu, a shift, mult, div, sw, sh, sb) and by
  no doubleword operation, no address use and no call that may take it; a return is `int` when every path sets v0 with
  an instruction that leaves a sign-extended 32-bit value (addiu, addu, a word or narrower load, a compare, andi, lui, a
  constant) or with a callee's result that is itself an int. Code of 32-bit units keeps `int`. `--symbols FILE` (repeatable) names the routines
  whose body equals a function of a shipped ELF file that carries symbols (method `symtab-match`).
  A code file that `build` or `publish` writes names every routine row (`name`, `method`, `confidence`, `name_kind`);
  the schema keeps them optional and `validate_routines` refuses a finished file that lacks one.
  Every function, object and data row of a code file carries `name_kind`: `working-label` for a name taken from
  the IRIX source or a shipped symbol table (an internal label keyed by address, not for shipped code), `placeholder`
  for `fn_<address>`, `str_<address>` or `var_<address>`, `own` for a name a facts file gives that is ours. A facts
  name that is a whole identifier of the `--source` tree, a symbol of a `--symbols` file (`publish` takes them too) or an
  identifier inside a string of the image is not ours: `publish` makes it a `working-label` and records `name_source`
  (`source-identifier`, `symbol` or `image-string`, in that order of preference). The match is made in memory and
  nothing of the source is written.
  A shared tail (code the routine before it runs on into) that some routine calls or a sure pointer aims at is entered
  like a routine, so it is listed as one (`kind` function, not `tail`) and the build prints how many. A tail that only
  jumps and branches enter stays a tail.
  `<image>.pointers.json` lists the pointers the image stores in its data, for a link step that moves code: a sorted
  list of `{segment, address, width, target, target_kind, target_row, sure, in_code, why}` (the `pointer` definition
  of the schema). A word is listed when it is not an instruction, is spelled as an address of its unit's kind and lands
  on a routine start (`routine`) or inside a data row of the code file (`data`). `sure` is true only for an entry of
  a table (three or more listed words of one kind a constant stride apart, at most 64 bytes), or one of three or more
  routine pointers outside any table that are each at most 64 bytes from the one before (records of mixed width), or a
  word that code loads from its constant address (or through a saved register that starts at a constant, also when the
  delay slot of the only branch into the loop sets it up, and only steps by a constant, as a loop over a table does: then
  the words from the first up to the first that is no pointer) and then calls or jumps through or reads or writes
  through, or a word that code loads from its constant address whose value is exactly a routine start; `why` says which, or what is missing. The build prints how many doubtful pointers aim at a routine
  start (a relink leaves those unrelocated) and whether each is alone or in a run of two. `in_code` marks a literal pool among a routine's instructions, listed only when code loads it. Not listed:
  values that land inside a routine rather than on its start (except as below), pointers into another segment, and
  strings no data row covers. A switch table is found from its dispatch (`symbols/jumptables.py`): an index is compared with
  a limit (`sltiu`, `sltu` against a constant or an `andi` mask), shifted by the entry width, added to a table address built
  from constants, loaded and jumped through. The limit bounds the table; it is refused unless every entry lands on an
  instruction of the same routine. Each entry is a sure row of kind `label` (`routine` when it is a routine start), `target_row`
  the routine that holds it, and the table is one `void *[n]` data row. A dispatch whose base is a register (a table built
  at run time) or whose index is scaled by a right shift is not recognised. `publish` writes the same file for each image. A pointer to code that runs at another
  address (below) is listed when the image builds that block's link address as a constant: `target` is the stored
  value and `target_row` the routine's address in the image.
  A word that aims at the unit's data (from the end of its last routine to the end of its bytes and the zero-filled data
  after them) outside every data row is a candidate too, with `target_row` the target itself. It is listed when it is
  sure (the same rules; a slot beside a sure slot of a table shares its evidence; entries of other kinds may sit between
  a table's entries) and then the code file gets a data row there, `data_<address>`, up to the next row, pointer target
  or built constant, at most 0x100 bytes; a doubtful one with no row is left out and counted as `at no data row`.
  The code file's data rows are completed from the bytes: a table that facts decodes is one row of its records
  (`void *[n]` when every field is a pointer, `unsigned int[n]` when they are words, else bytes), a NUL-terminated
  string of four or more characters in a gap is a `char[n]` row, and a byte array (a named table or a row above) is
  `char[n]` when it is text, `void *[n]` when its non-zero words are all sure pointers, and `unsigned short[n]`,
  `unsigned int[n]` or `unsigned long long[n]` when it is aligned and the code reads it at that width; with no such
  evidence it stays bytes. A 64-bit unit's words are doublewords. A row of 4-byte or narrower elements never holds
  a sure 8-byte pointer: it is split into `void *[n]` rows for the pointers (with the zero slots between them) and
  rows of the original element type for what lies between, the later pieces named `data_<address>` or the row's name
  and the piece's offset.
  Code the image copies to RAM and runs there is linked at the RAM address, so its calls land in no unit. The
  code file lists each such block under `linked` (`address` and `length` in the image, `link_address` where it
  runs) and gives each routine in it a `link_address` beside its `address`, which stays where the bytes are. Nothing
  is declared per image: the call targets that land in no unit and in none of the image's other units are voted
  for one offset that puts the most of them on routine starts, and the offset is accepted when it has at least sixteen
  such targets and three times the votes of any offset more than 0x100 bytes from it. A routine starts at each such target, and a call or
  jump inside the block resolves through the offset. The block's source, end and link address are the three constants
  of the copy call when the image builds them near each other (`link_exact`, `end` `copy-bound`); without them the
  block runs from the routine of its first call to the routine after its last, and `link_address` has only the 28 bits
  a jal holds, with the unit's own high bits when it is a 32-bit unit. The offset also takes a pointer to a routine in the block when `link_exact`.
  A big-endian ELF file inside a flat segment gives the block exactly instead: each executable loadable segment is a
  block (`link_exact`, `end` `program-header`) with the file's own address, offset and size, the file's entry point
  is a routine, and the file's headers before it hold no code. A call resolves through a block only when the call
  is inside it, and a call that lands in a branch's delay slot or among words that are not instructions starts no
  routine. A file that is already at its load address is the unit, not a block. A big-endian ELF file that is the whole
  segment gives the unit its entry point as a routine and its headers, and the non-loadable segments that follow them,
  as bytes that hold no code.
  A run of four or more 8-byte slots (a j or jal and its nop) at the head of a unit is its vector table: the code
  file lists each slot under `vectors` (`address`, `size` 0x8, `target` when the jump lands in the unit) and no routine
  holds the table, while each target is a routine. The manifest splits a segment the analysis found code in into
  `code` (the routines, and zero padding of up to 0x20 bytes between them), `vectors` (the slots) and `data` (the
  rest) regions, grade `inferred`, unless the container gave the segment regions of its own.
  The code file's `memory` lists what the instructions use beyond the unit's own bytes, each range with the window
  of its address (`kseg0`, `kseg1`, `xkphys-<cca>` and so on, with the window's cache attribute), up to six
  instruction addresses as `evidence`, and `sure`. A `stack` range ends at a constant given to `$sp` and reaches down
  the frames of the deepest chain of direct calls from the routine that sets it (a lower bound when that chain calls
  indirectly or recurses). A `written` range is where stores resolve to constant addresses, merged when within 0x100
  bytes of one another (not sure when a gap was bridged); it does not say whether the range is RAM or a device. A
  `copy-target` range is a block copied to RAM and run there. Ranges are what the instructions touch at constant
  addresses: the image may use more.
- `measure` runs `build` in memory and counts how its code file matches another code file of the same image,
  such as the one a corrections file made: routine starts and sizes, prototypes (a heldout file beside either is
  counted), names, and data regions with their writable flags, including the regions where one says read-only and
  the other writable.
- `identify` prints one line per image (or one JSON object with `--json`): sha256, catalogue row or
  `uncatalogued`, byte order and any transform, container, banners with where each was found. It reads
  only the image and the catalogue and writes nothing.
- `unpack` writes `DIR/<image>.prom.json` and one file per segment under `DIR/segments/`, then prints the
  path of the `.prom.json` file. `DIR` defaults to `.cache/prom/<sha256 prefix>/`. It exits 1 when any check fails, after
  writing everything it could, so a damaged image is still readable.
- `facts` does what `unpack` does and also fills the `tables` and `strings` sections, locating each table by its
  structure and recording the method. Tables are described by the definitions in `tools/prom/layouts/*.toml`;
  `layouts` generates `generated/prom/<unit>.{h,rs,json}` from them (`--check` fails when they are stale). The
  design's `MANIFEST` argument is not built. Not yet found: configuration-tree builder records, ARC alias tables,
  the IP12 and IP5 environment tables, and the ARCS tables in the IP35 base I/O payload.
- `assets IMAGE [--out DIR]` does what `unpack` does and also fills the `assets` section, writing the asset
  files under `DIR/assets/`. Built for the O2 (`ip32-flash`) family; any other image is refused with exit 2.
  The design's `MANIFEST` argument and `--only KIND` filter are not built, and no WAV is written (shoji owns the
  synthesiser).
- `--sgi-prom` joins the existing `--ghidra-export` options. It takes the layout from the
  manifest, so `--flat`, `--load`, `--header`, `--processor` and `--window` are refused beside it, as they
  are beside `--sn2-prom`. The OBJECT is the image the manifest describes. `--program` picks one of the manifest's Ghidra programs when there are several
  (each CPU payload of an IO4 container is its own program). `--facts` defaults to the `.prom.json` file's own tables and strings.

- `bounds IMAGE` checks a routine map against the image's instructions and exits 1 when entries need correcting. The
  map is `--map` (a code file of the same image) or what `symbols` would make, with `--corrections` applied first.
  It follows each entry's branches, jumps and jump tables (`sltiu`-bounded, 32- or 64-bit entries, the base built
  from constants or read from the image through `$gp`), and reports an entry that falls into or is branched to by
  other routines (`merge`, or `tail` when several share it), a branch into the middle of another entry (`split`
  and `tail`), and an entry nothing reaches that is not code (`remove`, or `trim` of the stack pops or text before
  its first real word; `merge` instead when the entry before it branches into it). A path that reaches a word no MIPS IV CPU decodes has left the code: the entry is cut
  there (`cut`), or removed when no code that runs calls it. An extent that runs into the next entry, as when a
  `jr`'s delay slot is that entry's first word, is cut too. `--out` writes the findings, with any given through
  `--corrections`, as a corrections file.
- Corrections live beside the generated files as `software/firmware/<family>/corrections/<image>.toml`, keyed by the
  image's sha256; `publish` and `symbols --corrections` apply them to the map before names are matched. The kinds
  and the refusal of one that no longer fits are in `tools/prom/symbols/corrections.py`. A shared tail is written
  as `"kind": "tail"` in the code file. `add` marks code the sweep missed (reached only through pointers or from
  another segment) as a routine.
- `abi IMAGE` prints, one JSON line per routine, what its instructions say about the calling convention (o32 or n32,
  found from how the code saves `ra`): the argument registers it reads before writing, stack arguments, home-slot
  stores that mark a variable argument list, whether `v0` leaves it written and whether callers read it.
- `protos IMAGE` checks the prototypes of a facts file against that evidence and exits 1 on a contradiction (it reads
  more argument registers than declared, or returns a value while declared void and no caller reads it). A routine counts as
  returning a value when a caller reads `v0` (or `v1`) after the call, when the caller hands it on to its own return, or when
  a jump to it stands in for a call; `publish` overrides a facts prototype that says void against that and records it in
  `<image>.prototype-findings.json`. With `--source` it drafts
  prototypes for the routines the map names, restated in plain types and kept only where they agree with the code. `--draft` writes the given facts file back with those prototypes added to the routines that have none, so names and
  settled prototypes already there are kept.
- `dossier IMAGE` prints one text block per routine for whoever names it: the calling-convention evidence, the strings
  it uses (those reached through the global pointer table too), its callers and callees by name, and with `--disasm`
  (an `objdump -D` listing) its instructions. With `--like` a routine whose instructions agree with exactly one named
  routine of another image, apart from addresses and large constants, says so. It reads only the image.
- Facts live beside the corrections as `<image>.facts.toml` (names, prototypes, data, keyed by the image's sha256)
  and `<image>.types.h`. `publish` applies them: a `name`, a `prototype` on each routine (a routine without a fact
  gets one derived from the evidence where that settles it, and none where it does not), a `data` list, the header
  and `<image>.heldout.json`, which lists a tenth of the source-settled routines (by a hash of the address) and
  withholds them from the code file so a recovered prototype can be scored against them.
- `publish --target REPO --source TREE` runs identify, unpack, facts and symbols for every image in the PROM index and
  writes `software/firmware/<family>/generated/<image>.prom.json` and `.code.json`, plus
  `software/firmware/generated-index.json` (image, family, sha256, version, which steps ran, tool commit), into REPO.
  Published images are fetched and cached under `.cache/prom/images/`; `--images` and `--held` name directories of
  local copies, matched by sha256, which is how an unpublished image is supplied (without one it is recorded as
  skipped, as is a board with no family directory in REPO). Files carry sorted keys and no timestamp or path, so a
  rerun on unchanged inputs changes nothing, and no segment bytes or assets are written (`assets` stays
  regenerate-only). Nothing is written for an image whose output would carry a path or a source file name.

Exit status follows the repository: 0 clean, 1 a check failed, 2 a usage or setup problem. Output is
deterministic: the same image and tool revision give byte-identical files.
`promkit validate FILE...` checks files against the schema and exits 1 on the first kind of problem it finds in each.

## Output schema

One JSON Schema, `sgi-prom`, version 1 (`tools/prom/sgi-prom.schema.json`), defines every file the toolkit
and the code analysis write about an image. It replaces the three separate manifest, facts and asset
schemas this design first proposed. Every file starts with `"schema": "sgi-prom"`, `"version": 1` and a `kind`.
A tool validates a file against the schema (`promkit validate FILE`; `tools/prom/schema.py` is a small stdlib
validator, as the repository has no JSON-schema dependency) and refuses a version it does not know before it reads
anything else. Addresses and sha256 values are strings (`"0x81000000"`), so 64-bit addresses survive any JSON reader.

Two files per image:

- **`<image>.prom.json`** (kind `prom`), written by promkit:
  - `identity`: file name, sha256, size, catalogue row, family, byte order, transforms, container.
  - `segments`: for each, container offset, stored and decoded length, compression, sha256, load and entry
    address, checks, and `regions`. A region is a run of the segment's bytes that loads at one address, with
    its true `offset` in the segment (the O2 firmware's chunks are each 8 bytes past their load-map record, so
    the offset is not the address minus a base). A block the segment's code copies to RAM and runs there (the code
    file's `linked` list, from the same detection) is a further region of its flat segment: `address` is where it runs,
    `offset` and `length` say where its bytes are, `link_exact` and `grade` how it was found, and a segment with
    no regions of its own is split by the analysis into `code`, `vectors` and `data` regions (see the code file's
    `vectors`) before the block is added. Segment names are unique in a file and a segment's `parent`, when set, names another segment. A
    segment's `offset` is where it starts in the image file; an address's `offset` is the byte offset within the segment.
  - `tables`, `strings`, `assets`: defined, and empty until promkit produces them. Table and string entries
    carry an address and a grade; asset entries add a kind and an output file.
- **`<image>.code.json`** (kind `code`), written by the Ghidra and m2c analysis, not by promkit. The schema fixes
  only its top-level shape and the shared fields: `image`, `functions`, `calls`, `device_accesses`, `matches`
  (against other revisions) and `modules`, each entry carrying an address and a grade.

Shared fields. An **address** names the segment (resolved against the `.prom.json` file for the same image sha256) and the address the segment runs at (`{"segment":
"firmware", "address": "0x81048e70"}`), with an optional byte offset in the segment, so an address is the same
in every file. A **grade** is one of the three labels of the RE repositories: established, inferred or unknown.
The tool grades only what the bytes show.

Not in the schema: decompiled output stays in Ghidra's and m2c's own formats in private storage and is never
committed; specs are chips Markdown pages; run traces live in shoji.

The example below is the O2 4.18 firmware segment from the chips O2 PROM page, to show the shape; the document
is what the tool computes, and the golden test for that image checks it against the chips figures.

```json
{
  "schema": "sgi-prom", "version": 1, "kind": "prom",
  "tool": {"name": "promkit", "revision": "b6db4a8"},
  "identity": {"file": "ip32prom.image", "sha256": "11230c35...", "size": 431872,
               "catalog": {"board": "ip32", "version": "4.18", "rev": "", "part": "", "kind": "shipped"},
               "family": "ip32", "byte_order": "big", "transforms": [], "container": "installer>ip32-flash"},
  "segments": [{
    "name": "firmware", "id": null, "parent": null, "offset": "0x9300", "stored_length": "0x5fffc",
    "compression": "none", "length": "0x5fffc", "sha256": "...", "format": "flat",
    "load": "0x81000000", "entry": "0x81000000",
    "regions": [
      {"name": "text", "address": "0x81000000", "offset": "0x0", "length": "0x48e70", "kind": "code"},
      {"name": "rodata", "address": "0x81048e70", "offset": "0x48e78", "length": "0xb290", "kind": "readonly"},
      {"name": "data", "address": "0x81054100", "offset": "0x54110", "length": "0xbee0", "kind": "data"}],
    "checks": [{"rule": "shdr-header-zero-sum", "ok": true}, {"rule": "shdr-body-balance", "ok": true},
               {"rule": "ip32-load-map-tiles", "ok": true}],
    "version": "4.18", "file": "segments/firmware.bin"}],
  "tables": [], "strings": [], "assets": []
}
```

A length the tool cannot determine is `null`, never a guess.

## Facts discovery

Discovery runs in Python on the unpacked segments, before Ghidra, so it is testable without Ghidra and
the Ghidra script only applies what it is given. Each finder states its rule beside its entry in the `tables` section.

- **System parameter block**: find the signature `0x53435241` built by `lui` and `ori` within a window of
  instructions (the chips survey found that adjacent-only matching misses the IP22, IP24 and IP30
  builders), or as a data word. From the builder, track the stores relative to the block's base with
  `facts.py` to read the length, version, vector lengths and vector addresses.
- **Firmware and private vectors**: find the copy into the vector address and its source table, using the
  register tracking to resolve the copy's arguments; then read the table. Patches applied later (the O2's
  five flash routines) are found as stores into the vector after the copy. Slot roles come from the
  published ARC 1.2 order and are graded `inferred`.
- **Command table**: candidate arrays of `{string pointer, code pointer, string pointer}` records in
  read-only data, accepted when the record stride is regular, every name pointer points at a printable
  string, every handler is the start of code, and the array is the argument of the interpreter call the
  family names. Hidden commands (a leading `.`) are reported as a flag, matching what the chips pages
  established of the `help` handler.
- **Environment**: the family plug-in names the record shape (the O2's `{name, default, flags}`, the
  Indigo2's 44-byte NVRAM record). The finder locates the table from a variable-name anchor, checks the
  shape across every record, and reads it.
- **Configuration tree builders**: the family plug-in names the walker's record table; the finder reads
  each `{install routine, parent tag, display hook}` record and lists the identifier strings each install
  routine refers to.
- **Menus**: on the O2, the menu records named in the chips O2 page, including each entry's image pointer,
  which is where the asset step starts.

What each finder may not do: it never names a routine from anything but the binary's own symbol tables,
the published ARC names, or a neutral name built from the address and the fact (`arcs_fv_23`,
`cmd_boot`). It never takes a name from vendor source.

## Ghidra loading

A new import component, `ghidra/import/sgi-prom/` (proposed name), follows the rule in
[ghidra/README.md](../../ghidra/README.md): its own README, a `tests/run-ghidra.sh` that runs it in the
Ghidra image, and a `tests/check.py` that checks the result with plain Python.

`SgiPromImport.java` (proposed name) runs as a pre-script on a raw import, as `SN2PromImport.java` does. It
reads the `.prom.json` file and:

- creates one memory block per region of each segment in the chosen program, at its load address and
  under the family's window; marks code regions executable and read-only data read-only; creates the
  zero-initialised range uninitialised;
- for the O2, maps the flash at `0xbfc00000` for the first-stage loader and `post1`, and the firmware
  segment's load-map chunks at their run-time addresses, in the same program;
- labels and types the parameter block, both vectors (each entry a pointer, each target a function), the
  command table (each handler a function named from its command), the environment tables, the walker
  records and the menu records, with a plate comment naming the rule and grade from its `tables` entry;
- applies any names the payload carries (ELF or ECOFF symbol tables).

Built: the memory blocks, and the labels, data and functions of every table the facts step reports (its
[README](../../ghidra/import/sgi-prom/README.md) has the naming). Not built: names from a payload's own symbol
table, and the configuration-tree and walker records, which the facts step does not find yet.

`re-run` already includes the SN2 import script in the Ghidra image's tag hash; the new component's
scripts join that list so a change rebuilds the image. The existing rule stands: decompiler output is
navigation, not evidence.

## Assets

The O2's formats are established in the chips page `platforms/ip32/prom-assets.md`, so the reader implements them
(`tools/prom/assets/`). It finds each table from the code that uses it, not by address, so PROM 4.18 and 4.8, whose
text differs in length, take the same path. Machine code is read with a small interpreter (`assets/mips.py`) that
runs a routine on the constants it loads and records its stores and calls; a finder that cannot tell which routine
it wants, or finds none, refuses the image rather than guessing.

| Output (under `assets/`) | Found from |
|---|---|
| `palette.json`, `palette.png` | the routine holding the three ramp increments, run to read its set-entry calls; the ramp's sums are recovered from the registers that hold them |
| `gradient.json` | the one routine with the `0xa00000` divide, `0x600000` base and shift by 16 |
| `layout.json` | the menu draw and background draw routines, by the 1051-pixel width test and their immediates |
| `font-N.json`, `font-N.bdf`, `font-N.png` (N = 0 to 3) | the routine storing four `{bitmap, table, height, descent}` records; entry counts from the table layout; the character lookup routine's rule is recorded as data; the PNG is an atlas of the drawable glyphs (white ink on transparent), each cell listed in the JSON's `atlas` |
| `tagline.json`, `tagline.bdf`, `tagline.png` | the routine that ends a byte list on `0xff`, and its three table pointers |
| `icons/icons.json`, `icons/*.png` | five-word icon objects in the data chunk; menu use from the menu builder's stores, dialog use from its table; a composite and one mask per layer |
| `logo.png` | the 494 by 237 run-length rows ending at the words 494 and 237; an alpha mask (ink opaque white) |
| `tunes.json` | the jump table the play routine bounds at 11, its stubs run to the shared path; 11 tunes and 64 voices with named fields |

Displayed strings are not exported; shoji keeps them in Rust. The sound synthesiser is shoji's: only the tune
and voice descriptors are data, with what the code does not settle (sample rate, ring format, start-offset unit, the
first noise seed) listed under `unknown`. Every output is listed in the manifest's `assets` section with its
file, sha256, source address and grade, and are moved into place only when every finder has succeeded. Within schema version 1 the asset object gained the optional fields
`name`, `sha256`, `format` and `details`; no existing field changed, so older readers still validate the file.

Tests build synthetic RLE, font, icon, tagline, tune and code in the same formats. Against the catalogued images
(found by sha256 under `RETOOLS_PROM_IMAGES`) they check the chips page's counts and addresses, and a golden
file per image holds only output hashes and structural numbers.

## Fitting the existing tools

- `firmware_layout.py` gains `layout = "sgi-prom"` (proposed name), which calls the toolkit's unpack and
  returns its segments. A chips inventory group with that layout keys its rows `ip32prom.image(firmware)`,
  so `inventory.py`, `reading_round.py` and `facts.py` read a PROM segment by key, as they read
  system-controller segments today.
- `tools/chips/promgen64.py` has one caller: the census disassembly script `tools/chips/disasm.sh`, for
  inventory items of kind `promgen64` (the IP27 PROM in the chips hub census config). Two other chips
  tools name its output files in their usage text. The promgen64 plug-in keeps that output naming
  (`LABEL.<segment>.bin`), `disasm.sh` calls the toolkit, and the script is then removed.
- `ghidra-export.py` gains `--sgi-prom`; its planner reads the manifest for language, base and window
  instead of taking them as options.
- CI's existing `re-check` job gains one step per test module; the `ghidra-check` job gains the import's
  synthetic check.
- Nothing in Origami, iris, QEMU or sgi-emulator changes as part of this design. Whether Origami's own
  Python copies are later replaced by calls into the toolkit is an open question.

## Tests

### Committed fixtures: generated, never SGI bytes

Every binary fixture is built by test code at run time, as `test_firmware_layout.py` builds its controller
containers today. No committed file holds bytes copied from SGI firmware.

- The O2 flash: five synthetic `SHDR` segments with invented names and versions and computed zero sums;
  a firmware segment with a type-3 load map of invented chunks; one case with a broken body sum and one
  with a broken load-map sum.
- IO4: a `JFK4` image with a computed halfword checksum; a `JKSW` image with a `SEG2` table of four records,
  biased offsets, and `_LZW` payloads produced by a small LZW encoder in the test helpers. The decoder is
  also compared with the host's `gzip -d` (which reads `compress` streams) when present.
- promgen64: the cases the current script handles, plus a nested header part-way through a payload,
  which is the IP35 shape.
- ELF and ECOFF: minimal headers built with `struct`; one ECOFF with a small symbolic header.
- Byte order: a synthetic flat image of `jr ra` words and a branch at offset 0, then the same pair-swapped.
- Facts: synthetic MIPS code built from hand-assembled words (as the existing tests do for ColdFire and
  PowerPC) that builds a parameter block with `lui`/`ori` split by other instructions, copies a vector
  table, and passes an invented command table to an invented interpreter.
- Assets: once a format is established, a synthetic bitmap, glyph set or sample in that format, with the
  expected PNG, BDF and WAV bytes computed by the test.
- Ghidra: a synthetic O2-shaped image whose `check.py` asserts every block and label the manifest and
  facts call for.

### Real images, when present

A second set of tests runs against catalogue images found by sha256, in the workspace's `root/firmware/`
or a directory named by `RETOOLS_PROM_IMAGES` (proposed name). An absent image prints a skip with its
sha256, as the SN2 import's check does. The expected results are committed **golden manifests and facts**
under `tools/prom/tests/golden/<sha256 prefix>.json`: offsets, lengths, load addresses, check results,
segment hashes and table addresses, all derived numbers, no image bytes. The first goldens come from what
chips has already established, so they test the pages as much as the tool:

- the 13 IO4 images: container kind, segment count, and the payload sha256 table in the chips IO4 page;
- the O2 4.8 and 4.18 images: the segment table, the load map, the parameter block and vector targets and
  the 28-entry command table in the chips O2 page;
- the IP20, IP22 and IP24 images: parameter block fields, vector lengths and the Indigo2 environment
  records;
- the swapped IP24 dump: swapping it back gives the catalogued image's sha256, as the chips holdings page
  records;
- the IP27 and IP35 payloads: their payload hashes equal the hashes sgi-emulator and QEMU cite.

These run by hand and on any runner that holds the images; CI runners hold none. Optional hand-run
agreement checks compare `identify` and `unpack` with `iris-prom show` on the eight images iris embeds.

## How shoji consumes it

shoji adds sgi-retools as its `retools/` submodule, pinned to a commit, as the RE repositories do. Its
build container runs:

```sh
retools/tools/re-run python3 retools/tools/prom/promkit unpack IMAGE --out build/prom
retools/tools/re-run python3 retools/tools/prom/promkit facts build/prom/ip32prom.image.prom.json
retools/tools/re-run python3 retools/tools/prom/promkit assets build/prom/ip32prom.image.prom.json --out build/prom/assets
```

- The image is fetched from the published distribution by the sha256 shoji pins, or given as a path.
- shoji commits a lock file, `prom-assets.lock.json` (proposed name), listing the image sha256, the
  toolkit commit and the sha256 of every output it uses. The build fails when an output changes, so a
  toolkit update that alters an asset is a visible change in shoji.
- shoji's Rust build step reads `facts.json` (environment defaults, command names, menu layout) and the
  PNG, BDF or JSON font and WAV files, and emits Rust tables for the firmware. The toolkit never writes Rust.
- Whether shoji commits the derived assets, or regenerates them on every build, is the owner's call (see
  below).

## Clean-room and publication constraints

- The toolkit reads only shipped binaries: catalogued PROM images and shipped standalone programs. Its
  inputs never include the IRIX source tree, restricted Library documents, or notes written by an author
  exposed to vendor source. Chips pages that mix readings of shipped binaries with facts graded from the
  public IRIX source are usable references for the formats, as the owner has ruled.
- Labels and names come from the binary's own tables and strings, the published ARC specification, public
  OS headers (Linux and NetBSD ARCS definitions), or neutral address-based names. No vendor-source
  identifier enters code, labels, fixtures or commits.
- sgi-retools is public. No SGI firmware bytes are committed: not in fixtures, not in goldens, not as
  extracted assets. Extracted segments and assets go to `.cache/` or a caller's `--out`, which RE
  workspaces ignore. Manifests and facts are derived data and may be committed, as chips commits its
  tables today.
- Extracted SGI assets are usable in shoji by the owner's ruling. That ruling covers shoji, not
  publication of the assets from sgi-retools or chips.
- Decompiler output stays navigation. A committed fact rests on the bytes and the disassembly.

## Which repository owns what

| Repository | Owns |
|---|---|
| Origami | The PROM catalogue (identity and provenance), its checker and publisher, the published PROM index |
| sgi-retools | The toolkit, its schemas, plug-ins, synthetic fixtures, golden manifests and facts, the Ghidra import |
| chips | The format write-ups and per-board PROM pages, the holdings view, committed facts exports under `generated/prom/` (proposed name) that the pages cite |
| shoji | Its pin of sgi-retools, its lock file, the conversion of toolkit outputs into Rust tables |
| iris, QEMU, sgi-emulator | Their runtime decoders and selection lists, unchanged; selection rows cite catalogue rows by sha256 |

## Proposed names

Every name below is a proposal. None is used until the owner picks.

| What | Proposal | Alternatives |
|---|---|---|
| The package directory | `tools/prom/` | `tools/sgiprom/` |
| The entry point | `promkit` | `prom-tool`, `sgiprom` |
| Subcommands | `identify`, `unpack`, `facts`, `assets` | `id`, `split`, `tables`, `media` |
| Container plug-ins | `installer`, `ip32-flash`, `io4-flat`, `io4-segmented`, `promgen64`, `raw` | `shdr`, `jfk4`, `jksw` (after the magics) |
| Transform plug-in | `swap16` | `pairswap` |
| Ghidra import directory and script | `ghidra/import/sgi-prom/`, `SgiPromImport.java` | `mips-prom`, `MipsPromImport.java` |
| Ghidra export option | `--sgi-prom MANIFEST` | `--prom-manifest` |
| `firmware_layout.py` layout | `sgi-prom` | `prom` |
| Schema | `sgi-prom`, version 1 (files `<image>.prom.json` and `<image>.code.json`) | |
| Image directory variable | `RETOOLS_PROM_IMAGES` | `PROM_IMAGES` |
| Golden directory | `tools/prom/tests/golden/` | |
| Chips facts directory | `generated/prom/<board>/` | `platforms/<board>/generated/` |
| shoji lock file | `prom-assets.lock.json` | `assets.lock` |
| This page's directory | `docs/designs/` (sgi-retools has no design directory yet) | `ghidra/` or `tools/` README sections |

## Open questions

1. **Names.** Every entry in the table above.
2. **Language.** Does shoji's Rust rule cover build tooling? The recommendation assumes it covers what
   shoji ships, which is how shoji's own Python toolchain scripts read. If it covers tooling, the toolkit
   becomes a shared Rust crate split from iris's decoder, with the costs listed under option B.
3. **Catalogue home.** The catalogue stays in Origami for now. If Origami is retired, should the catalogue
   and its publisher move to sgi-retools, chips, or a repository of their own?
4. **Holdings and missing rows.** Should chips' `prom-images.md` be cut to holdings-only columns or
   generated from the PROM index? Should the four images it lists that the catalogue lacks become catalogue
   rows, with `publish = false` for the dumps of unknown origin?
5. **Payload hashes.** Should the catalogue gain an optional payload sha256 per row so that sgi-emulator's
   and QEMU's payload hashes resolve without the golden manifests, or do the goldens suffice?
6. **shoji's copy of the assets.** Decided: regenerated at build time from a PROM image the user supplies; no asset
   byte is committed anywhere.
7. **Which O2 PROM shoji clones.** Decided: both 4.18 and 4.8.
8. **Origami's Python copies.** Replace `extract-irix`'s promgen code, `promgen-unpack` and `prom-banner`
   with calls into the toolkit, or leave them as they are while Origami winds down?
9. **Container record layouts as defs units.** Should chips also describe the `SHDR`, `SEG2`, `_LZW` and
   promgen64 records as `formats/<name>/format.toml` units, so the defs tooling generates Rust structures
   for shoji and the emulators from the same graded source? The toolkit would not depend on them.
10. **First families after the O2.** The order assumed is IP32, then IP22 and IP24, IP20, IP17, then the
    Challenge and Onyx IO4 payloads. The owner may reorder.

## Out of scope

- Writing, repacking or flashing images. The toolkit reads only.
- The SN2 FIT, already handled by its own import, and system-controller firmware, already handled by
  `firmware_layout.py`.
- Running a PROM. Emulators already do that, and their runs are model behaviour, not evidence of what an
  image contains.

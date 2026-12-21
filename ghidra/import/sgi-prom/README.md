# SGI PROM import

`ghidra_scripts/SgiPromImport.java` lays out one program of a PROM image that `tools/prom/promkit` has unpacked
and run the facts step on. The plan is made by `tools/prom/ghidra_plan.py`, which reads the image's `.prom.json`
file and writes `blocks.tsv` and `labels.tsv`; the script runs as a pre-script on a `BinaryLoader` import of the
first block and does the rest. The language is big-endian MIPS: `MIPS:BE:64:64-32addr` when every address is below
4 GiB, else `MIPS:BE:64:default`, with the manifest's addresses used as they are (no window).

## Reaching it

    retools/tools/re-run python3 retools/tools/prom/promkit facts IMAGE --out DIR
    retools/tools/re-run --ghidra-export IMAGE --sgi-prom DIR/IMAGE.prom.json --decompile-symbol @0xADDR
    retools/tools/re-run --ghidra-export IMAGE --sgi-prom DIR/IMAGE.prom.json --program ip19 --decompile-all
    retools/tools/re-run --ghidra-export IMAGE --sgi-prom MANIFEST --facts OTHER.prom.json ...

`IMAGE` is the file the manifest was made from (its sha256 must match). `--program` is a segment's name, or `all`:
the segments of an image that is one program (an O2 flash is its boot ROM, firmware and the rest, in one address
space). Each CPU payload of an IO4 image is its own program, so there `--program` is required. `--facts` takes the
tables and strings from another file for the same image.

## What it lays out

- One memory block for each region of each segment, at its run-time address: code is read-execute, read-only data
  read, data read-write, a zero range uninitialised, and a segment with no regions one block that is all three.
- Each table the facts step found: a label `prom_<table>` with a plate comment (method, grade, shape), and for a
  table that is in the image each entry's fields as pointer, integer or `char[N]` data named
  `prom_<table>_<index>_<field>`.
- The ARCS firmware and private vectors as pointer arrays. Each target is a function, `arcs_<Role>` for the
  published ARC slot names and `arcs_private_<n>` for the private vector; a slot a later store patches also names
  the patched target `arcs_<Role>_patched`.
- Each monitor command's handler as `cmd_<name>` and each menu handler as `menu_<label>`, with the command or label
  as its plate comment. A second command that shares a handler adds a label beside the first name.
- A table a routine builds in RAM (the system parameter block, the menu records) is a label `..._builder` on the
  code that fills it; the image has no table to type.
- Banner and version strings as strings.

A label or target whose address is another alias of a block (the cached form of an uncached ROM address, or a
sign-extended form) is placed at the block's own address; one outside every block of the program is left out and
counted in the plan's `skipped`. Only a table in one of the program's own segments counts, because two CPU payloads
can share addresses. Names come from the published ARC names, the monitor's own command and label text, and the
slot or entry number; the importer takes none from anywhere else. Global pointer and entry point are seeded by
`ReMipsGp.java` as for any flat MIPS image.

## Tests

`tools/prom/tests/test_ghidra_plan.py` checks the plan. `tests/check.sh` builds a synthetic image, plans it, loads
it in the Ghidra image and compares what Ghidra holds with the plan:

    ghidra/import/sgi-prom/tests/check.sh

`tests/run-ghidra.sh PLANDIR [OUTDIR]` and `tests/check.py SYMBOLS PLANDIR` do the same for any planned program;
the job directory of an export (`.cache/ghidra-export/<job>/prom`) is a plan directory.

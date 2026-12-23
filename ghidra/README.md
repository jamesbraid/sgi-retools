# Ghidra

Everything we add to Ghidra lives here: processor modules for SGI's microcode engines and for IA-64,
loaders for firmware images, and scripts for IRIX objects.

- `processors/<name>/` is one instruction set each.
- `import/<name>/` lays out one kind of firmware image.
- `types/<name>/` holds data types for one device family.
- `scripts/` holds the Ghidra scripts any repository can use. [scripts/README.md](scripts/README.md)
  says when Ghidra beats the assembly-to-C pipeline and when it doesn't.

Each component has its own README, a `tests/run-ghidra.sh` that runs it in the Ghidra image, and a
`tests/check.py` that checks the result with plain Python. Read the component's README before using it.

## Running it

From a repository that has this toolbox as `retools/`:

```sh
retools/tools/re-run --ghidra-export IMAGE [OPTIONS]      # decompile, list or export one image
retools/tools/re-run --ghidra -- COMMAND                   # anything else in the Ghidra image
```

`retools/tools/re-run python3 retools/tools/ghidra-export.py --help` lists the export options: address
ranges, symbols, flat PROM images, ELF and PE objects.

## The Ghidra build

`tools/Containerfile.ghidra` builds Ghidra itself from the `sgi-origami` branch of github.com/jamesbraid/ghidra, at the one
commit named by `GHIDRA_COMMIT` in that file. The branch is upstream Ghidra master plus our MIPS and IRIX fixes, kept as one
commit each so they can go upstream one at a time. A bug in Ghidra is fixed there, with a test, and then the pin moves.

The fork's GOT fix stops the loader walking past the end of the GOT, which is the crash `scripts/IrixGotPltFilter.java` and
`scripts/IrixGotPltRepair.java` work around. They stay until the fixed loader has imported the large IRIX executable that
motivated them and its thunks and external linkages have been compared with what the repair makes.

## Adding a component

Add it here, under the layout above, with its README and both test scripts, even when only one repository
uses it so far. Scripts that read IRIX objects and don't belong to one hardware family go in `scripts/`.

## PDB files for x86 PE images

Ghidra 12.1.3's PDB loader reads the PDB 2.0 files of VC6-era drivers ("Microsoft C/C++ program database
2.00") and applies their types, function names and parameters. Its analyzer skips them on a stripped image,
because the CodeView record is in the `.dbg`, not the PE ("missing PDB information in program metadata").
`scripts/RePdbImport.java` copies the PDB's own signature and age into the program, so
`re-run --ghidra-export IMAGE --pdb FILE.pdb` works. It runs inside auto-analysis, so it needs analysis on:
with `--no-analysis` nothing is applied. On a 32-bit driver the PDB gave the same function count as the
`.dbg` (`--dbg`, see `tools/README-analysis.md`), plus types. A few ST-form symbol kinds (register, constant,
frame-relative locals, compile flags) are reported unsupported.

Not every PDB 2.0 file parses. The Windows 2000 build of the SGI 320 drivers (`sgcodd.pdb`, "Microsoft
C/C++ program database 2.00") has a debug-info stream of version 19960307, and Ghidra 12.1.3 reads the
module records of any new-style debug-info header with the 6.00 layout, so it stops with

    PdbException: Needed data is not available.
        at ghidra.app.util.bin.format.pdb2.pdbreader.ModuleInformation600.parseAdditionals(ModuleInformation600.java:42)

The NT 4 build of the same driver (version 19970606) parses. Nothing in a script reaches this: the
module-information step has no skip option, the reader's options (`PdbReaderOptions`) only choose
character sets, and the PDB analyzer repeats the parse itself, so naming the file in the program (the
signature and age are readable with a package-private call) makes the analyzer skip it silently. So
`RePdbImport.java` stops with the message "Ghidra's PDB reader cannot parse this file" and analysis
goes on without the PDB. There is no fallback inside the tools: that `.dbg` holds only frame-pointer
data and the CodeView pointer to the PDB, no names. Name its functions from the NT 4 build of the same
driver by reading both disassemblies, or from the disassembly alone.

## Calling conventions the debug information gets wrong

A PDB or `.dbg` states one convention per function, usually `__cdecl`, and the decompiler trusts it. Code
that passes a hidden first argument in a register contradicts it: the SGI Visual Workstation OpenGL driver
(`sgcoicd.dll`) keeps its context in ECX, and its PDB gives 3,609 of 3,633 routines `__cdecl`. The decompile
then shows the context as `in_ECX + 0x24` and an unrelated stack argument, and no field name ever appears.

    tools/re-run --ghidra-export sgcoicd.dll --dbg sgcoicd.dbg --pdb sgcoicd.pdb \
        --callconv 'fastcall:__glCoIcd*' --param-type '__glCoIcd*:0:__GLCOcontextRec *' \
        --decompile-symbol __glCoIcdMakeCurrent

`--callconv CONV:GLOB[,GLOB]` (or `--callconv-file FILE`, one such rule per line) changes the convention
of every matching function; `--param-type GLOB:INDEX:TYPE` then types a parameter, INDEX counting from 0,
with a type already in the program (a PDB puts its structures there). For `__glCoIcdMakeCurrent` the
export changes from `iVar1 = *(int *)(in_ECX + 0x24);` to `pvVar1 = (param_1->gc).imports.other;`.
`scripts/ReFunctionTypes.java` applies the rules and has no driver name in it. The run exits 1 with a
"FAILED" line when a rule matches no function, names a convention or type the program lacks, or indexes
a parameter the function does not have. Which routines take the context in ECX is the reader's call: read
a few disassemblies, then match by the name prefix they share.

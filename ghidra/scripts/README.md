# Ghidra scripts for IRIX code, and when to use them

Two tools read the shipped IRIX binaries: the assembly-to-C pipeline in `retools/tools/` (`spimdisasm` objects and `m2c`, here "the pipeline") and Ghidra's headless analyzer with the decompiler. Nothing here is specific to one workspace: the method, the failure modes and the scripts in this directory apply to any IRIX MIPS binary (o32, N32, 64-bit, relocatable kernel objects). The `.java` files and this file are shared by every workspace. Anything that depends on one family belongs in that workspace's own notes.

## Recommendation

| Job | Use | Why |
|---|---|---|
| Read one named function as C, fast, in a build with symbols or DWARF | the pipeline | 0.1 to 0.7 s a function, structured output, floating-point and bit-field code is usually right, a one-struct context file turns offsets into field names |
| Read a function the pipeline cannot reach: static function in a stripped library, 64-bit or o32 library | Ghidra | it finds functions from code flow, needs no symbol, and loads o32, N32, N64 and relocatable objects natively |
| Switch statements through a table | Ghidra with `IrixJumpTables.java` | neither tool recovers an IRIX table unaided; with the script Ghidra gets the whole body and every case, the pipeline needs a hand-written table label per switch |
| Find every caller, every store into a register window, every data reference | Ghidra | constant folding follows an offset held in a register across calls; a text pattern on the assembly misses those |
| Call graph of an entry point | either | direct calls are identical in both; Ghidra adds callers and counts unresolved indirect calls |
| Name the fields of a state record | either | both take one struct definition and print the same field names |
| Float-heavy leaf code | the pipeline, then Ghidra as a check | the pipeline resolves float literals inline when it can; Ghidra shows them as data labels, not values |
| Bulk text for diffing or grepping | the pipeline | committed `asm/` and `decomp/` trees, deterministic, no project state |

Rules of thumb. Use the pipeline first for anything it can reach, and read its output against the assembly when the function has a jump table, a float literal or a call to a function in the same object. Use Ghidra when the pipeline fails or the question spans the whole binary. Always run both Ghidra scripts (`IrixGp.java`, `IrixJumpTables.java`) before trusting a Ghidra switch or a global reference in IRIX code. Neither tool names a static function in a stripped build; the name has to come from DWARF in a sibling build or from the documentation.

## What only Ghidra offers

Cross-references to a register window. A driver often stores every board register through one helper whose address argument is a per-pipe base word plus a constant. `FindWindowStores.java` lists each call of that helper with the decompiler's folded offset, across every object given to one headless run. It catches stores where the offset register is set earlier than the call, which a text pattern on the assembly misses, and it misses a store when a base held across a loop joins two values so the offset does not fold. Neither is complete alone; use Ghidra to find sites and a text pattern to cross-check.

Code that has no helper dereferences the base itself. Run the same script with helper `-` and it lists every load and store, each with its address folded into a base expression and a constant offset, and a tag: `field` (the base is one load from a record), `chain` (two or more nested loads, with a scaled index between them where an array of per-owner pointers is walked) or `window` (no base: a constant address, folded to its physical address when it is a kernel-segment or XKPHYS constant). A regular expression over the base expression picks one chain out of many, and the range arguments pick one window. The script's opening comment gives the arguments and the expression syntax. The base expression records which fields and indexes were followed, so two chains that look alike in the offsets can be told apart: a chain that ends in a different record than the register window, reached through another array's slot number, shows a different expression, and a site found only by shape is not a register until the expression is checked against the code that sets the base up.

Call graph. `DumpCallEdges.java` dumps caller and callee per function and the indirect calls it could not resolve. For direct calls Ghidra adds nothing over a `grep` of `jal` over the assembly; it adds callers, unresolved indirect-call counts per function and, with `IrixJumpTables.java`, the destinations of switch tables.

Structure type propagation. `ApplyStruct.java` gives functions a typed first parameter from a C header; the pipeline takes the same header as `--context`. Both print the same field names. The pipeline needs the N32 target (`-t mipsn32`) for 64-bit objects once a context file declares 8-byte fields: with `-t mips` a 64-bit pointer takes two argument slots and the output has "read from unset register" errors. Ghidra needs the parameter list set (it has no stored signature for these functions) and a calling convention warning appears; otherwise equal. Ghidra keeps the type in the project, so one definition applies to later functions; the pipeline takes the context on every call.

## Failures and limits of the tools

Pipeline (as shipped):

- A jump table is not usable: the extractors emit the table words but leave the load unreferenced unless a base address is passed (`JTBL_BASE`) for N32/64-bit libraries, and the kernel and X-module extractors have no such option. m2c stops with "unable to determine jump table".
- The o32 and 64-bit library extractions are one large file. A single branch the parser rejects (`bnel t7,$at,sym-0xa18`) fails the whole file, so every function in it fails.
- Static functions have no symbol in the stripped builds and are not extracted at all.
- Calls to a same-object function that has no symbol of its own take the nearest preceding symbol's name.
- X-module assembly keeps GOT loads raw, so global and call targets are unresolved.
- The generated library and module runner scripts use the N32 target for every build.

Ghidra (default import):

- The DWARF analyzer fails with an end-of-file error on these DWARF-2 objects, so no statics are named.
- For the shared objects the loader applies the REL32 relocations to jump-table entries that already hold final addresses, so every entry is wrong (a constant added to each) and switch analysis gives up with "could not emulate address calculation".
- Relocatable kernel objects have no global pointer value. The loader rewrites each gp-relative immediate for a pointer it does not keep, so `unaff_gp + off` stays unresolved and the table base of a kernel switch cannot be found.
- The decompiler infers call prototypes: a call to an external whose callee has no definition can lose its last argument.
- A pointer to a table in `.rodata` that has no symbol of its own is named after the nearest string.

## Seeing every store to a command window

The decompiler treats a store to a constant address as a write to a global variable, and a later store to the same address replaces the earlier one. A routine that sends ten words to a FIFO at a fixed process address decompiles to one assignment, or two. A store through a pointer is never merged, so a window reached through a pointer loaded from a record (or through the zero register plus a displacement) already decompiles in full.

`MarkVolatileWindows.java START-END[,START-END...]` fixes the constant-address case: it creates an uninitialized read/write block over each range (or marks an existing block) volatile, and the decompiler then keeps every access in order. Run it as a post-script before `DecompileFunctions.java`, with the window's process address range, for example `MarkVolatileWindows.java 10000-11000` for a FIFO at 0x10000. Ranges must lie outside the library's own blocks. Reads of the window are kept too. Check a routine by counting its non-stack `sw`/`sh`/`sb`/`swc1` instructions in the assembly against the assignments to the window in the decompile; they match. Measured on the IP30 N32 `__glOdysseySetProgram`: 31 stores in the assembly to the FIFO, 2 in the default decompile, 31 with the script. Measured on a pointer-based sender (Kona `konDrawSolidRects`, 14 stores through the FIFO pointer) and on Kona and CRIME libGLcore senders: the default decompile already matches the assembly, and the script changes nothing.

## Scripts

Each script has its use in the opening comment. Run inside an image that has Ghidra's `analyzeHeadless`; create the project directory first (`mkdir -p /tmp/gp`), pass `-deleteProject` to leave nothing behind, and give a script path with `-scriptPath 'dir1;dir2'` when scripts live in more than one directory.

| Script | Run as | Does |
|---|---|---|
| `DecompileFunctions.java` | post-script | decompiles named functions (or `@0xADDR` for static ones) to a file with size and time per function |
| `IrixGp.java` | pre-script for shared objects, pre- or post-script for relocatable objects | sets gp and marks `.got`, `.rodata` and small-data blocks read-only. Shared objects: gp from the function prologues (agrees with `.got + 0x7ff0`), with a function's own value running only to the next code symbol. Relocatable objects: gp from the R_MIPS_GPREL16 relocation records, which must all agree |
| `IrixJumpTables.java` | post-script, after `IrixGp.java` | finds the table base and case count behind each `jr`, reads the entries from the file's original bytes (shared objects) or the relocated image (relocatable objects), registers a jump-table override so the decompiler prints a `switch`, and re-flows the function body. Handles absolute entries and, for o32, entries that are offsets from gp |
| `FindWindowStores.java` | post-script | lists calls of a store helper with the folded base-plus-offset address, or with helper `-` every load and store with its base tag (`field`, `chain`, `window`), base expression and offset. Access rows end with `physical`, `op` (`load`, `store`, `rmw`), `addressing` (`absolute`, `base+offset`) and `load_site`, from `ReAccessWalk` |
| `MarkVolatileWindows.java` | post-script, before the decompile script | declares address ranges volatile so the decompiler prints every store to a command window at a fixed address |
| `DumpCallEdges.java` | post-script | dumps call edges and unresolved indirect calls. With a second argument `sites`, one row per call site instead, with `site`, `target` and `resolved_by` after the four columns, from `ReCallWalk` |
| `ReHandFunctions.java` | pre-script, and post-script with `restore` | creates functions with exactly the bodies in a JSON list, so analysis cannot merge or split them; after analysis it puts back any body that moved and drops an automatic function that overlaps one. `--ghidra-export --hand-functions FILE` runs both |
| `ReXrefExport.java` | post-script, `--ghidra-export --xref` | writes calls, strings and device accesses of the whole program. Accesses come from `ReAccessWalk.walkFlow`, which carries constants and window pointers across a routine's blocks; a row the block walk alone also finds is `established`, the rest `inferred`. `tools/regaccess.py` turns them into named register accesses |
| `ApplyStruct.java` | post-script, before the decompile script | gives functions a typed first parameter from a C header |

How the two IRIX scripts decide.

- Relocatable kernel objects. Ghidra rewrites each gp-relative immediate to `target - gp` for one gp it does not record, and the same gp holds for the whole object. For a GPREL16 record the target is the symbol's address plus the addend held in the original instruction, and a section symbol adds the object's gp0 (`gp_value` of the register-info option) as well. Solving `gp = target - immediate` gives the same value from every record; the script prints how many agree. Guessing from the smallest immediate, as an earlier version did, held only when some access was to word 0 of the small-data block.
- o32 switches. The dispatch loads a table page from a GOT slot, scales the biased index, loads the entry with the low half of the table address as the load's displacement, adds gp and jumps. The entries are offsets from gp, so the target is gp plus the entry.
- N32, N64 and kernel switches. Same dispatch with absolute entries and no gp add.

Limits of the scripts, found in use:

- Jump-table case labels print as the table entry (a target address), because the selector is the loaded entry rather than the index. Map labels to indices by the entry order in the script's log line.
- Tables are recognised by one dispatch shape: a bound check with `sltiu`, a base from a GOT or small-data slot (plus a low half or a load displacement), base plus scaled index, a load, `jr`. Other shapes are reported and left alone; most are tail calls through a register and some are real switches.
- In a relocatable object an access to an undefined (external) symbol shows as a reference into the start of the image, because the loader gives the symbol no address. Read it as that external; the relocation records name it.
- Float literals stay as data labels (`DAT_addr`): marking the literal blocks read-only did not make the decompiler fold them.
- Entries that are neither absolute addresses nor offsets from gp are not handled.

## Avoiding the Ghidra 12.1.3 IRIX GOT import crash

`IrixGotPltFilter.java` and `IrixGotPltRepair.java` are a two-pass workaround for
`MIPS_ElfExtension.fixupGot` dereferencing a null `Data`. They work on ordinary
IRIX/MIPS ELF files; no Ghidra core patch or raw-image import is involved.
Disable only the two dynamic tags that drive the broken pass, then restore the
markup from the original metadata after import.

Inside the Ghidra image, with this directory mounted at `/opt/re-scripts`:

```sh
mkdir -p /tmp/irix-got-classes /tmp/ghidra-projects
CP=$(find /opt/ghidra/Ghidra -name '*.jar' -printf '%p:')
javac -proc:none -cp "$CP" -d /tmp/irix-got-classes   /opt/re-scripts/IrixGotPltFilter.java /opt/re-scripts/IrixGotPltRepair.java
java -cp "/tmp/irix-got-classes:$CP" IrixGotPltFilter ORIGINAL.elf WORKING.elf
analyzeHeadless /tmp/ghidra-projects irix -import WORKING.elf   -loader-applyRelocations false -loader-applyUndefinedData false   -scriptPath /opt/re-scripts -postScript IrixGotPltRepair.java ORIGINAL.elf
```

The filter writes a new file and rejects in-place use. It handles ELF32/ELF64 and
both byte orders, follows `PT_DYNAMIC` program headers, changes only the tag words
of `DT_MIPS_GOTSYM` and `DT_MIPS_LOCAL_GOTNO` to `DT_NULL`, and retains their values
and every other byte. Each `PT_DYNAMIC` segment ends at its first `DT_NULL`;
lookalike tags in trailing padding are not entries and stay untouched. The repair
metadata lookup uses the same terminator bound. The filter does not overwrite an
existing output. Extended ELF
program-header counts are rejected explicitly.

The repair pass reads `ORIGINAL.elf`, never the other way around. It validates GOT
counts, file-backed symbol/string ranges and each pointer's initialized memory
range. A null result from `createData` is logged as `SKIP` and is never passed to
`getValue()`. External function thunks are made only at the pointer's recorded
address in initialized executable memory; invalid or missing targets are logged,
not guessed. An existing ordinary function is a collision and is never converted
into a thunk. Only a new thunk or an existing thunk already linked to the same
external is accepted. New thunk/external state is rolled back when linkage fails;
the focused tests force `setThunkedFunction` to fail and verify both removals.

With relocations disabled, unresolved external GOT slots can retain zero,
unrelocated or otherwise invalid values. One application regression's 1,557 rejected
targets are in that invalid/unresolved class because their values do not identify
initialized executable memory; they are not validated PLT entries that the repair
lost. Another 882 entries are ordinary-function collisions left unchanged, and
three GOT pointers lie outside initialized blocks. The final totals are 12,955
pointer data objects, 49 new external linkages, 2,442 logged skips and 12,958 GOT
entries, with no rollback failures. The summary reports pointers, linkages, skips
and total GOT entries. Keep the original and working files outside the repository when they contain
target-specific material.

Run the synthetic filter/null/import regressions with an existing image (the tag `tools/re-run --ghidra`
builds from these scripts; `run.py` names the current one as its default, `GHIDRA_IMAGE` overrides it):

```sh
python3 ghidra/scripts/tests/run.py
```

Add `--real-elf /path/to/original` for the full filtered-import/repair regression
and `--keep /tmp/opencode/irix-got-plt-results` to retain the exact logs. The test
checks ELF64-MSB and ELF32-LSB byte-for-byte (including post-`DT_NULL` canaries),
both original hashes, rejection of in-place filtering, safe null-`Data` behavior,
ordinary-function collisions, forced-failure rollback, exact real filtered byte
offsets and repair totals, and the absence of a `NullPointerException` during
filtered imports.

## The export helpers

`ReBSimAdd`, `ReDbgImport`, `ReDecompileExport`, `RePdbImport`, `ReMdebugImport`, `ReMipsGp`,
`ReObjectSymbols`, `ReReturning` and `ReFunctionTypes` are the scripts `tools/re-run --ghidra-export` drives:
global-pointer seeding, `.mdebug` names, `.dbg` and PDB symbols for x86 PE images, clearing a wrong
no-return flag (`--returning`), calling conventions and parameter types (`--callconv`, `--param-type`), decompile export as JSON and function-similarity records. For an IA-64 ELF, `IA64Elf` seeds r1 from
`__gp` (the processor ends a function at Linux's `BUG()`, an unpredicated `break 0`, so Ghidra's
own discovery of functions that do not return stays on), and `IA64Signatures` gives each function the
parameters and return its own body shows, callees first, so a call passes exactly its callee's
arguments, and a `void` return to a function that never writes r8. The Ghidra
image carries them under
`/opt/re-scripts`; `tools/README-analysis.md` describes their output.

## The walk classes

`ReCallWalk`, `ReAccessWalk`, `ReBlockEval` and `RePhysical` are plain Java classes, not scripts: other scripts in
this directory call them. Headless Ghidra builds a script directory as one bundle, so a script sees them only
from its own directory, and a script kept elsewhere has to be copied in beside them.

`ReCallWalk.walk` gives one record per call site (direct, constant, table or unresolved, with the image word a
constant or table index was read from, and whether a jump is a tail call). `ReAccessWalk.walk` gives one record
per load or store to a constant address outside the program's own memory, with its physical address, width,
`load`/`store`/`rmw`, and whether the address is absolute or a displacement from a base loaded out of the image.
A store in a branch delay slot is reported at the branch's address, not the slot's, because Ghidra gives it the branch's p-code. Both
read the instructions' p-code through `ReBlockEval`, which follows constants through copies, adds, shifts and
ors and through loads from read-only memory, within one basic block. A constant built in one block and used in
the next is not followed, and a modify that crosses a branch is a load and a store. An instruction under a
condition (a predicated IA-64 instruction, a MIPS branch-likely delay slot) leaves what it writes unknown, so a
walk loses an address rather than reporting a wrong one. Not found: a conditional or indirect tail call (only a
plain jump to another function's entry is a tail record), and a branch into a delay slot. `rmw` pairs a store
with the nearest earlier load of the same address and width whose value an operation changed; a pure copy is a
load and a store. They never run the decompiler, so a function it fails on still gives its records.

`ReAccessWalk` also gives a store its `value` (a constant, the loads in the block it came from, or `?`) and a load its
`uses`: the constants the loaded value, or a value derived from it, meets in the same block (`and 0xff`, `eq 0x3`,
`sub 0x7b2`, `ltu 0x10`, with the loaded value on the left; a word read through a loaded pointer is a new load, and an
addressing mode's own add is not an `add`). `ReXrefExport` writes those records, the call graph
and the references to defined strings as JSON lines, and `re-run --ghidra-export OBJECT --xref DIR` turns them into
`DIR/<install path>/functions.tsv`, `sites.tsv` and `strings.tsv`. It needs no decompile option and never runs the
decompiler. [docs/designs/access-complete.md](../../docs/designs/access-complete.md) defines the columns.

`tests/re-scripts-check.sh` runs both, and compares the default output of `DumpCallEdges` and `FindWindowStores` with the goldens in `tests/golden/` (taken from the scripts before the walks were added: the same rows, with the access rows' first ten columns unchanged), on a MIPS image from `tests/mips_synthetic.py` and an IA-64 one from
`ghidra/processors/ia64/tests/synthetic.py write-walk`, each built from hand-encoded words, and compares the
records with what the generators built.

## The decompile budget

`ReDecompBudget` applies the decompiler's three work limits (100,000 instructions, 50 MB, 1,024 jump-table entries, Ghidra's suggested ones) in `ReDecompileExport`, `FindWindowStores`, `DecompileFunctions` and `IA64Signatures`, and classifies each result as `complete`, `partial` or `failed` (reason `budget`, `ceiling` or `error`). The timeout the scripts pass is only a ceiling. `RE_DECOMPILE_BUDGET=INSTRUCTIONS,MB,ENTRIES` in the environment overrides the limits for a hand run; `--ghidra-export` sets it from its `--decompile-max-*` options. `FindWindowStores` appends the status, reason and message to its `decompile failed` row, `DecompileFunctions` appends `status=` to its `ok=` line, and `IA64Signatures` applies a parameter list only from a decompile that finished and reports how many functions hit the ceiling.

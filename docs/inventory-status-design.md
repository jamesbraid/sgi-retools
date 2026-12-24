# Inventory status in every RE repository

Each RE repository carries its own always-current status: how many of the functions, register offsets, tokens,
ioctls, microcode routines and binaries its binaries contain have a written, graded explanation. There is no
central overview job. sgi-retools stays a shared library; `tools/inventory.py` is the only tool.

## Why it changed

One inventory run took about ten minutes on crime and never finished on kona. A profile of crime (host load
near 150) put 67% of the serial time in parsing the sibling repositories' pages, 16% in parsing the repository's
own pages and 16% in the binaries. kona was killed by the 8 GiB container cap at both 16 and 6 workers, because
forked workers each grew to the size of a parent that had already parsed every page (about 1.9 GB each).

The binaries change a few times a year. The pages change on every commit. So the work is split along that line.

## Two halves

**Checklist.** The rows found in the binaries and the config: `binaries`, `functions`, `mmio`, `tokens`,
`ioctls`, `ucode`, `spec-registers`. It needs `root/` and the toolchain container. `inventory.py checklist`
builds it and does nothing when the committed key matches. `checklist --check` says whether the committed
checklist is current, needs no `root/`, and writes nothing.

**Status.** The checklist rows matched against the repository's pages and headers. It runs
`inventory.py status`, needs python3 only (no `root/`, no objdump, no pyelftools), and rewrites the status
files, `summary.json`, `roles.json`, and the generated blocks of `COVERAGE.md` and `README.md`. It refuses to run
if the committed checklist key is stale. `status --check` writes nothing and exits 1 if any committed output
differs.

A family block in a page (a byte pattern that credits many identical routines) needs function bytes. The
checklist therefore stores each family's byte-check result in `families-check.jsonl`, keyed by a hash of the
family's pattern, fields and globs. Rewording a family's role text costs no rebuild. Adding a family or editing
its pattern changes the key, and the status step says so.

## The key and when a rebuild happens

The key is a sha256 of these parts, which `checklist.json` records beside it so a mismatch can name the part:

| Part | What it covers |
|---|---|
| `manifest` | `tools/config/inventory-root.sha256`, the pinned hash of every binary read |
| `config` | `tools/config/inventory-config.json` without the settings only the status step reads: `docs`, `siblings`, `family`, `review_required`, the page lists and matching rules of `tokens` and `ioctls`, the page lists of windows and regions, and each base's `why`. `STATUS_ONLY_CONFIG` lists them, and a test checks the list against the code |
| `inputs` | repository files the config names outside `root/` (a header or table a token or microcode source reads) |
| `families` | the byte-check keys of the family blocks in the pages |
| `tool` | `inventory.py` and every file under `tools/` it imports, found from the import statements (including those inside functions), plus the config's prepare scripts, and the microcode modules it names. Not the grading code (`inventory_grade.py`) or `inventory_io.py`: a change to a file format bumps the key's schema number instead |
| `toolchain` | the first line of `objdump --version` and of `dwarfdump --version`, and the pyelftools version |

A rebuild is due when `inventory.py checklist --check` exits 1. In practice that means: a new IRIX file or a changed
binary (the manifest), an edit to the config or to a header a token source reads, a new or edited family block,
or a retools bump that touches `inventory.py`. Page edits never change the key. The status step cannot run
objdump, so it compares every part except `toolchain`; `checklist --check` on a machine with the toolchain compares all.

The build is deterministic: the same key gives the same files from any clone.

A function row carries `_touch: true` when the register replay found the routine reaching a register window (resolved
or not), a token or an ioctl, or when it is an ioctl handler. The flag is written only where true, so a rebuild
changes just those rows (kudzu: 2,461 of 358,499). It is a checklist format change, so `inventory_io.KEY_SCHEMA` is 2
and each repository rebuilds once when it takes this retools. Bulk families read it.

"Current" means the committed key matches, so `root/` is not compared with the manifest until the manifest moves: `checklist` skips on a matching key before it checks `root/`. The status step reads `checklist.json` and verifies each table against its recorded sha256, so a merge that mixed two checklists with equal row counts is refused.

## Code layout

`inventory.py` is the command line and the checklist (scope, ELF and objdump reading, the units, the key). The grading
rules, `DocIndex`, the summaries and the status commands are in `inventory_grade.py`, which `inventory.py` imports
only for `status`. What both halves use (the key, the config helpers, the small file
helpers) is in `inventory_common.py`, and the family blocks are scanned in `_families.py`. `inventory_grade.py` is
outside the key, so a grading change never forces a checklist rebuild. The common module is inside it, because the
checklist runs that code.

A microcode or table format only one repository has (gr2's images set the record length in a header) is read by a
prepare script in that repository's own `tools/`. It writes TSV tables to `{tmp}`, which the config's `table` ucode
sources read, and it is part of the `tool` key when the config's command passes it as a `.py` argument (hashed by
content). Formats several repositories share stay in retools.

`inventory_pe.py` reads 32-bit x86 PE images (Windows drivers, HALs, DLLs). A PE has no function table, so the
`functions` rows are its exports, its entry point, the targets of the direct calls found by walking code from those,
and relocated addresses at which code decodes (function pointers in dispatch tables, `push offset f`). `source` says
which found each row. A relocated address is not taken when its bytes read as text, as a table of addresses, or open
with a byte-sized add. A routine with no export name is `sub_<virtual address in hex>`. The walk uses capstone and the
headers pefile, both in the toolchain image. Imports have no table and are not rows. The register replay is MIPS only,
so a PE has no `mmio`, `tokens` or `ioctls` rows. A PE with no relocation table gets no pointer-found rows.

A flat firmware image is declared in the config's `binaries` list, in a group of its own that comes before any wider
glob over the same file (the first group to match a path claims it):

```json
{"group": "prom-ip30", "role": "prom", "arch": "mips", "layout": "flat", "load": "0x9fc00000", "paths": ["firmware/IP30prom.bin"]}
{"group": "prom-io6", "role": "prom", "arch": "mips", "layout": "sgi-prom", "segments": ["io6prom"], "paths": ["firmware/io6prom.img"]}
{"group": "prom-shub2", "role": "prom", "arch": "ia64", "layout": "flat", "load": "0xff400000", "paths": ["firmware/shub2snprom.bin"]}
```

`flat` maps the file at `load` from `offset` (default 0). `sgi-prom` unpacks the container with `tools/prom` and maps
each segment at its own load address; `segments` keeps only those named, and a list that matches no segment of an image
stops the checklist. An image no group declares stays one data row.
A declared `mips` (big-endian) or `ia64` image has no register replay: each routine found is a `functions` row named
`sub_<address>`, `source` saying how it was found. MIPS routines are the stack adjusts (`addiu` or `daddiu sp,sp,-N`) and the
targets of `jal`, `bal` and `bgezall $0` (a link on another register, or `bltzal`, is data in practice); a prologue within eight
instructions after a call target, with no jump or branch between, belongs to that routine. IA-64 routines are the bundles holding an `alloc` and the targets of IP-relative `br.call`
and `brl.call`. A routine reached only through a register, with no frame, is part of the one before it, and the last routine of
an image runs to its end, data included. Its binaries row carries `_load`, the segment's load address.

A routine with no symbol (a `sub_<address>` row, from a flat image or a stripped PE) is credited by address. The entry's
subject, which is a table row's first cell or the head of a list item (a bold wrapper is fine), writes the address
(`0x9fc39f68`, `name@0x9fc39f68`) or `image offset 0x39f68` with the image's `_load` known, within its first eight words. A
range credits its start. An address after "calls" or `->`, the end of a range, one in an entry about the image file, and one
deeper in a sentence are not subjects. When another image has a routine at the same address or offset, the entry has to
cite the image by its full label or a path that names one file (not the same path in several versions). A bare name such as "kernel" is prose and cites nothing.

Known limits: an address in a row's second column is not a subject. An entry that cites no image credits the one image
that has a routine there, even when its page is about another image that has none.

## Files, in `generated/inventory/`

Hand-written inputs stay JSON or TOML in `tools/config/`. Everything below is generated and committed.

| File | Written by | Content |
|---|---|---|
| `checklist.json` | checklist | key and its parts, row counts, the sha256 of each table and of `families-check.jsonl`, images in scope, register access sites, scope rules report |
| `<table>.jsonl` (7 tables) | checklist | one row per line: the table's columns, plus the `_` inputs the status step needs |
| `families-check.jsonl` | checklist | byte-check result of each family block against each candidate function |
| `status/<table>.jsonl` | status | `{row, state, grade, doc, section}` for each row the pages mention; a row absent here is To do and undocumented. `row` is the 0-based line in `<table>.jsonl` |
| `families.jsonl` | status | one row per family member; bulk entries add `grade`, `by` and the rows the guard refused |
| `summary.json` | status | per table: rows, out of scope, `to_do`, `partial`, `done`, percentages, and the finer `grades` behind the states. For `functions` the rows are distinct routines and `copies`, `copies_done` and `pct_done_copies` keep the per-row counts |
| `roles.json` | status | for siblings: function name to the masked role text of this repository's entries, one function per line |
| `audits.jsonl` | by hand | one object per independent audit: `table`, `date`, `sample`, `real`, `shallow`, `wrong` (counts), `note`. `real` is the sampled rows that held up, `shallow` true but not derived, `wrong` contradicted. The latest date per table is the one `summary.json` and `COVERAGE.md` show |

JSON is written with sorted keys and no spaces, one row per line, so a diff shows the rows that changed.

## States

| State | Today's grades | One line |
|---|---|---|
| To do | undocumented, named only | no entry explains it, or an entry only mentions it |
| Partial | located | an entry cites where it is but not what it does |
| Done | understood, no software dependency | an entry states a role and effect with a derivation of its own, or says no shipped software depends on it |

A table row is one entry and follows the same rules as prose, with differences that come from a row holding
a whole entry on one line. The line cap on items (a line that names more than three documents none of them) is
counted over the row's subject cell, not over every cell, so the values a row states about its subject do not
cost it the credit. The subject cell is a short label cell, or the row's first cell when the subject opens it. A
routine named deeper in a sentence is not the subject, and then the whole line is counted as before. The other cells
are bounded too: a row that lists three or more routines in a run outside its subject cell (the readers of a
register, say) earns nothing unless its words also say what the subject does, with a verb such as sets, stores or
clears, and one that lists more than six earns nothing. A run is routines in code spans joined by commas, "and",
"or", "then", slashes or semicolons; a trailing `()`, `+0xNN` or parenthesised address on a span is ignored.

A routine named in the row's grade or source cell counts as its citation, where the grade was read from. A register
or constant name (all capitals) is not a routine, and neither is a routine, or a run of routines, that follows
"like", "unlike", "cf.", "same as" or "not". A row whose cells name no routine, address or file still cites nothing.
A grade or source column is found by whole word, so "resources" or "sourcefile" is not one. A routine written
`name+0xNN` is an offset into the routine, not a register offset; a register such as `MBAR+0x41`, whose base is all
capitals, keeps its offset.

Known limits of these rules:

- The effect-verb list is a heuristic. A noun such as "mask" or "bits" passes it, and a role stated with a verb
  outside it ("acknowledges", "starts", "arms", "polled") does not.
- A list written without backticks, one separated only by spaces, and one split across cells are not counted.
- The `name+0xNN` skip tells a register from a routine by capitals alone: `name` all capitals is a register, any
  other base is a routine.
- A plain lowercase name such as `bcopy` is not routine-shaped (it has no underscore, digit or capital), so it is
  neither counted nor taken as a citation.

### Distinct routines

A routine shipped unchanged in several releases is one routine, so the headline counts it once. In a table whose
rows carry a code hash (`functions`, `code_sha`), rows with the same name and the same hash are copies of one
routine and count as one row in `rows`, the three states, `% Done` and the finer grades. The routine takes the
best state of its copies: it is Done when any copy is. Identical bytes under different names (stubs that return
0, thin wrappers) are different routines to a reader and stay separate. So do routines whose code differs between
releases, and a row with no name or no hash is its own routine. Grading is unchanged: it credits a copy by name
when its code matches the code an entry cites (`code_groups`, `header_keeps`).

`copies` is the number of function rows, `copies_done` the Done ones and `pct_done_copies` their share. They sit
beside the headline in `summary.json`, `COVERAGE.md` (Copies, Copies done) and the README block (Copies, with the
Done count in brackets), so the per-copy numbers stay visible. `Out of scope` and the ambiguity counts under the
coverage table (names in several units, shared addresses) count function rows, not routines. The per-binary
rows (`functions in <binary>`) and `functions (distinct names)` are unchanged.

The rules for each grade are unchanged. The finer grade stays in `status/*.jsonl` and `summary.json` because
audits and reading rounds still use it (a named-only row is a better next target than an undocumented one).

## Not hardware

Most functions in a userland binary never touch a device. `reach.py` decides which, from the binaries alone, with the
register windows, base pointers and ioctl numbers of the inventory config. Run it after `checklist` (it needs root/),
commit `generated/inventory/reach.jsonl`, then run `status`:

    retools/tools/re-run python3 retools/tools/reach.py

A repository without the file is graded as before. `status` refuses a file made from another checklist or another
version of the tool. Each row has a `verdict`, `depth` (calls to the evidence), `why` (the site) and `via` (the callees
on the way); the file is sorted with the most direct first.

| Verdict | Meaning |
|---|---|
| `direct` | the routine itself touches a device: a register window or device address, a device ioctl, a mapping call, a CP0 operation |
| `reaches` | it calls a routine that does |
| `indirect` | a call or jump through a pointer that could not be followed is on some path |
| `external` | a call that leaves the analysed file, or a system call, is on some path |
| `pointer` | it dereferences a pointer of unknown origin, which may be a mapped device |
| `not-hardware` | none of the above |

Only `not-hardware` changes a grade, and only for a row that is not already Done and that `checklist` did not see reach
a register, token or ioctl. A routine is left out of the functions counts, and counted in `not_hardware`, when every
copy of it is cleared. `indirect`, `external` and `pointer` mean unproven, not suspected: read the direct and reaching
routines first.

The verdict assumes that pointer arithmetic on a stack, global, constant-data or heap address stays in that object,
that an exported routine of a file is what a call to its name in that file runs, and that the standard library routines
listed in `reach.py` behave as the C standard says. Expect few rows to clear: C++ and GL code is full of calls through
pointers and of loads through pointers read from memory. Flat firmware images, x86 and ARM binaries get no verdict.

## Bulk families

Coverage counts distinct routines (name plus code hash): about 470,000 across the thirteen RE repositories, and
kudzu and stonewire hold most. A large share is generic code (libc and libm, compiler runtime, BSD networking, STREAMS,
filesystems) that reading one routine at a time will not finish. The existing family block credited routines
whose bytes match one pattern; a bulk family credits a named group from one written entry, admitted by evidence
(format in [README-analysis](../tools/README-analysis.md#bulk-family-entries)).

- **Membership.** Name glob AND (the row is in a binary or archive member the entry claims, OR its code hash equals a
  routine the entry read). The claim finds the group in a library; the hash finds the same code elsewhere (a kernel
  that carries its own copy, another release). Neither alone, and never the name alone.
- **Grade.** `understood` when the role is not hedged, `cite` names a published specification (a title or a
  document reference, not one bare word) and `read` has at least five distinct member names (fewer when the family has
  fewer): five builds of `strlen` are one member read. A role the grader would cap (a hedge such as "presumably", "not
  derived" or "unknown", a "Role (from name):" sentence, a closing "Unverified.") caps the entry at `located`. The
  spot-check is the entry's, not each member's, so the entry must say where a read member differs from the
  specification, and a reviewer sampling members is how a wrong family is caught.
- **Breadth.** Each `members` glob needs a literal prefix of three characters (two not underscores): `str*` and
  `vn_*` pass, `*_*` and `_*` do not. Each `binaries` glob needs a path component with four literal letters or digits:
  `*/libc.so.1` passes, `*/*` and `*.o` do not.
- **no-software-dependency.** Refused. Its definition is that no shipped software or published source uses the
  fact, found by trying named routes. Library and kernel routines are called by software by construction, so
  the grade would be false for every member.
- **Guard.** A row is never credited if the checklist found it reaching a register window, an unresolved window
  access, a token or an ioctl, or the hardware tables name it. The status step cannot see the binaries, so the
  checklist records the flag per function row (`_touch`, written only where true). The tables' own `functions`
  column is cut at six names and cannot carry the guard alone; it backs the flag up by name. Ambiguous rows (name in
  several units, shared address, no address) are refused for the same reason name-only grading refuses them. The flag and the guard are only as good as the repository's `windows`
  config, which says which addresses are registers: with none declared nothing is marked, and the status step warns
  when a repository with bulk families has no windows.
- **Rollout.** Bulk blocks are read by the status step only (`_family_bulk.py`, outside the checklist key), so
  writing or editing one needs no rebuild. The `_touch` flag is the one checklist change.

- **Ranking.** `inventory.py status --rank-families` (no new command) lists the largest groups of open routines by
  name stem and by binary from the committed files, so the first family entries go to the biggest groups. A routine is
  open when no entry makes it Done and the guard would not refuse it; the `hardware` and `ambiguous` columns count
  the routines the guard would refuse (ambiguous: every copy has a name in several units or a shared address). It
  exits with the reason instead of joining by row index when the checklist schema is below 2, a table is not the one
  `checklist.json` recorded, or `summary.json` names another checklist key or `status/functions.jsonl` has a row past
  the table. Genericity is a judgement it cannot make.

## Siblings through roles.json

The copied-description rule caps an entry at Partial when its role text is, or is at least 90% like, the text of
a same-named function in a sibling repository. Each repository's status step writes `roles.json`: for every
entry whose subject is a function name, the masked role clause (the same `role_signature` the check always
used). The status step reads each sibling's `roles.json` at the commit pinned in
`tools/config/inventory-siblings.json`, with `git show <commit>:generated/inventory/roles.json`. No sibling page
is read or parsed, and the result does not depend on the sibling's working tree. A pinned commit that is not in the
checkout, a git failure while listing its `roles.json`, and a `roles.json` that is not a roles file are errors, and so
is a sibling of the same family whose `roles.json` is readable. A pinned commit with no `roles.json` at all is skipped
for that run, before the family check, so repositories that pin each other can land in any order: the README and
COVERAGE name the sibling and the commit ("skipped odsy: no roles.json at 112a89bcd0ef") and the rows are
graded without it. `--skip-siblings` skips every sibling and says so in the outputs.

`roles.json` depends only on the repository's own pages, so the pins cannot form a cycle. A repository gets its
first one from `inventory.py status --skip-siblings`, which needs no sibling. Once a sibling has landed one,
`status --update-pins` moves the pin to it and the cross-check turns on.

## Page cache

A page's parse depends only on its text, its path, the grader's code, whether it is an index page and whether it
needs review. `status` keeps one pickled record per page under `.cache/inventory-pages/` (not committed): the
page's entries, family blocks and their problems, and every name, file, number and definition hit in the order
they were made. A record is named by a hash of the page's kind and path and holds the key it was made for: a hash of
the page text as the parser reads it (generated blocks blanked), the path, the two flags and the sources of
`inventory_grade.py`, `_families.py`, `inventory_common.py` and `inventory_io.py`. A changed page overwrites its
own record, so the directory holds at most one per page. Every page, cached or not, goes through the same replay
into the index, which numbers the hits as it appends them, so a warm run and a cold run write the same files. A record
that cannot be read, or a directory that cannot be written, is skipped and costs only time. The template cap and the
sibling role check read every page's entries and are not cached.

## Memory

Workers are spawned, not forked, and the checklist build does not parse pages, so no worker inherits page
state. Results are merged as each worker finishes instead of being held as a list. The status step holds one
page index and nothing else large.

## CI

`tools/templates/re-inventory.yml` is the template for each repository's `.forgejo/workflows/re-inventory.yml`.

- **status** runs on every push and pull request on any runner. It fetches retools and the siblings at their
  pins and runs `checklist --check` (fails if the checklist is stale). On a pull request it then runs
  `status --check` (fails if a committed output differs from what the pages give). On a push to the default
  branch it runs `status` instead and commits the result as `re-inventory bot` with the subject
  `generated/inventory: regenerate the status`, so the tables stay current without a hand-run. It commits only
  `generated/inventory/`, `README.md` and `COVERAGE.md`: if `status` leaves any other path dirty, or refuses to
  run, the job fails. The push uses the job's own token, which starts no further run, so the bot commit does not
  loop. If the branch moved during the job, it resets to the new tip, regenerates there and pushes once more, and
  the job fails if that is refused too. Replaying the first commit would conflict with a newer bot commit in
  the same generated files. The repository must let Actions write contents, and the default branch
  must accept a push from the job token.
- **plan** says whether the push moved `generated/inventory/checklist.json` against its base.
- **checklist** runs only when the key moved, on a runner labelled `re-inventory` with
  the repository's prepared root mounted read-only at `/re-roots/<repo>/`. It links `root`, runs
  `inventory.py checklist --force` and fails if `git status --porcelain` lists anything under `generated/inventory/` or the root manifest, which also catches a file the rebuild added. It verifies the committed rebuild; an
  author still rebuilds locally and commits.

That runner does not exist yet. No job container can mount a host path today; the route is a user-scoped
runner with `valid_volumes` and `job_options`.
The image behind the label needs the toolchain, git and python3, and no JavaScript actions, so the template
uses plain `git`. Until the runner exists the `checklist` job queues forever, so enable it only after.

## Measured

Pinned toolchain image, host load average about 115, so times are indicative.

| | Old tool | New |
|---|---|---|
| crime, checklist (16 workers, includes container start) | 577 s, one command | 18 s |
| crime, status, no `root/`, siblings from `roles.json` | included above | 95 s, peak 0.83 GB |
| crime, status with the page cache: cold, then warm (host load 125 to 330) | | 106 to 120 s, then 24 to 34 s |
| kona, checklist (16 workers, 8 GiB cap) | killed at 8 GiB, exit 137 | 18 s, peak 2.9 GB, no OOM |
| kona, status, no `root/` | never finished | 226 s, peak 2.0 GB |

Parity, crime: rebuilding from the pinned binaries and pages gives the seven tables, `families-check.jsonl`,
`status/`, `families.jsonl` and `roles.json` byte-identical to the committed ones. Only the key, and the files that
print it, differ. kona: all 108 summary rows agree with the old tool's.

Status time is now the repository's own page parse, serial and pure Python; the page cache above is what removes it on a second run.

## Migration from the TSV tables

For each RE repository, in order:

1. Bump retools to a commit with this change. Run `inventory.py checklist` (needs `root/`; add
   `--update-root-manifest` only if the manifest is stale), then `inventory.py status --skip-siblings`, and land
   the result. Siblings can land in any order: a pin at a commit without `roles.json` is skipped until step 2.
2. Run `inventory.py status --update-pins` to move the pins to those commits, then `status`.
3. `git rm` the old TSV tables and run `retools/tools/audits_to_jsonl.py` to turn `audits.tsv` into `audits.jsonl`
   (delete the script once every repository has). Change `.gitattributes` to mark `*.jsonl` and `*.json` in
   `generated/inventory/` `-merge`.
4. Copy the CI template, add the AGENTS.md text below, update `generated/inventory/README.md` to the three
   states and the new file list.

A script of the repository's own that reads `functions.tsv`, `binaries.tsv`, `mmio.tsv`, `ioctls.tsv` or
`tokens.tsv` moves to `inventory_io.read_table(path)` on the `.jsonl` file. It returns string cells with `status`,
`doc` and `section` joined in. The scripts under `tools/` in retools already do.

`kudzu/os_tables.py` writes its kernel tables (`syscalls`, `structs`, `panics`, `selectors`, `formats`, `scope`,
`summary-os`) as JSONL too. `scope` and `status` are columns of each row, with no `status/` file beside it, so
read them with `inventory_io.read_jsonl`: `read_table` would replace `status` with `undocumented`.
`sysco/sysco_tables.py` does the same for `images`, `packages`, `firmware-functions`, `arm-linux-files`,
`request-codes`, `io-registers`, `protocols` and `firmware-summary`.

## AGENTS.md changes

Add this to each RE repository's AGENTS.md, under its workflow section:

```
## Inventory status

- Never edit anything under `generated/inventory/`, nor the `inventory:` and `re-status:` blocks of
  `COVERAGE.md` and `README.md`. They are generated. Fix the page or header, then regenerate.
- Before pushing a change to a page or header, run `retools/tools/re-run python3 retools/tools/inventory.py
  status` (no `root/` needed) and commit what it changes in the same commit as the page.
- Rebuild the checklist with `retools/tools/re-run python3 retools/tools/inventory.py checklist` (needs
  `root/`) only when `inventory.py checklist --check` says it is stale: you changed the binaries, the inventory
  config, a header or table the config names, a family block's pattern, or retools' `inventory.py`.
  Commit the rebuilt files with that change.
- To do: no entry explains the row, or an entry only names it. Partial: an entry says where it is but not
  what it does. Done: an entry states its role and effect with a derivation of its own, or says no shipped
  software depends on it.
- The README block is produced by `inventory.py status` from `generated/inventory/summary.json`, between
  `<!-- re-status:begin -->` and `<!-- re-status:end -->`. If a README has no markers, status inserts them after
  the first paragraph.
- When CI fails the status check: run `inventory.py status` locally and commit the result. If it says the
  checklist is stale, run `inventory.py checklist --check` to see which part changed and rebuild the checklist.
  A sibling pinned at a commit with no `roles.json` is skipped and named in the README; once that sibling has
  landed one, run `inventory.py status --update-pins` to turn the cross-check on. Never rebase around a
  generated file: take either side and regenerate.
```

## Open

- Whether `roles.json` should hold every entry with a function subject (it does now, as the old check did) or
  only entries that reach Done.

## Not done

- Only crime was migrated (as a spike branch, not for merge). kona's status was run without committing.
- The `re-inventory` runner, its image and the binaries store are not created.

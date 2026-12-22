# Rebuilding SGI PROMs as Rust: decompile, translate, check

Status: decisions made by James on 2026-12-22. Nothing below is built yet, apart from the m2c fork and promkit.

## The goal

Every SGI PROM we emulate gets rebuilt as Rust source that builds, from our own tooling, into a standalone
image of the same behaviour in both byte orders. Big-endian it boots IRIX as the stock PROM does.
Little-endian it boots Windows NT. Behaviour is the contract, not bytes. The rebuilt source contains no SGI
instruction sequences and no code copied from a disassembly. SGI data (fonts, logos, sound samples, tables)
is an allowed input, extracted unchanged.

The pipeline is a toolchain, not a loop of agents. It rebuilds any PROM, or other image, from the image
alone: no per-image file is written by hand or by a model. A source tree or symbol table, where one exists,
is an optional input that a command reads. Where a language model helps (naming, for instance), it is a
bounded API call inside a tool, it comes after the code is structured, and nothing depends on it.

## Decisions

- Build on general tools and make them better: Ghidra, the IRIX m2c fork, c2rust, Unicorn. Don't write a new
  decompiler. Our own code is the Rust rewrite layer and the per-routine checker.
- shoji's instruction-level translator (`tools/recomp` tier 0 and its `restructure.py`) is not used or
  extended. It retires once this pipeline produces a passing image. Until then the tech-preview PROMs it
  built ship labelled as a preview.
- New tools are written in Rust. No new Python pipelines. Existing Ghidra scripts stay in the language they
  are in.
- Forks live on the forge with a GitHub mirror managed in `infra/tofu`: `jamesb/m2c` exists, and
  `jamesb/unicorn` and `jamesb/c2rust` follow when we first patch them. Generic fixes go upstream once
  proven, after James has seen each pull request.
- The O2 PROM and the IP27 CPU PROM with its IO6 base-I/O PROM go through together. IP35's CPU and I/O PROMs
  follow, then Indy and Octane.
- Procedural generation of data (demoscene-style synthesis of fonts, logos, sound and tables, with output
  that has to match exactly) is on the roadmap, not in this pipeline's first version.

## The pipeline, SGI image to our image

| Stage | What it produces | Tool | Home |
|---|---|---|---|
| 1. Facts | routine boundaries, prototypes, data regions; names where a source or symbols give them | promkit, from the image | sgi-retools; outputs recorded in chips |
| 2. Decompile | typed C per routine | Ghidra headless with sgi-retools scripts and the stage 1 type archive | sgi-retools |
| 3. Second look | m2c's C per routine, plus a disassembly count check | the IRIX m2c fork | sgi-retools |
| 4. Translate | Rust per routine | c2rust on Ghidra's C | sgi-retools, forked c2rust if needed |
| 5. Rewrite | idiomatic Rust using shoji's accessors | a `syn`-based rewrite engine driven by a rules file | engine in sgi-retools, rules in shoji |
| 6. Check | each routine's behaviour against the original | a differential checker on a Unicorn fork | sgi-retools |
| 7. Build | big- and little-endian images | shoji's runtime, generated crates and packer | shoji |
| 8. Boot | IRIX and NT on the rebuilt image | QEMU and iris boot checks | shoji |

### Stage 1: facts

One command takes an image to the facts the later stages read. Nothing in it needs a person or a model:

- unpack the container, and mark each compressed or stored payload as not code;
- find routines, and apply the boundary checker's own findings until none are left;
- derive prototypes (argument counts, return or void) from the instructions, and data regions from the
  references to them, each marked writable if something stores to it;
- when given a source tree or an image with symbols, match names and take their prototypes, dropping any the
  instructions contradict. The tree may be a sibling platform's (IP35 is named from the IP27 source). A
  hash-selected tenth of the source prototypes is held out, so the derived ones can be scored;
- write any types the derived prototypes use. Stage 2 imports only that, and Ghidra keeps its defaults for
  the rest.

A routine without a name is `fn_<address>`. That costs readability, not the ability to rebuild. A fact the
tool gets wrong is fixed in the tool, with a test, not in a file for one image. `promkit dossier` and the
curated `corrections/<image>.toml`, `.facts.toml` and `.types.h` files in chips are retired once the command
matches or beats them on the four images above, and not before. graphics-arch owns the command, in
`tools/prom`. It does not exist yet. Data that sits between routines and decodes as instructions is the
hardest case it has to solve.

The one measurement so far fed stages 2 to 4 boundaries made this way and nothing else. Between 95% and
100% of routine starts and sizes matched chips' maps (which were largely made by the same checker), and the
share of routines whose Rust type-checks was close to the share with chips' facts. No routine has been
compared with the original for behaviour.

### Stages 2 and 3: decompile and second look

The 2026-12 spikes compared Ghidra 12.1.3, the IRIX m2c fork, RetDec, rev.ng, r2dec, Binary Ninja and
others on the O2 and IP27 images. Ghidra gave the best C on both 32- and 64-bit code. Its failures were
almost all wrong prototypes: argument counts, void against a returned value, merged volatile accesses,
dropped arguments, IP27 switch tables and strings reached through the global pointer. Stage 1's prototypes
and types target exactly those failures. Ghidra runs headless per image, with the chips names, the IRIX
jump-table script, the device-register script and the image's own calling convention.

m2c is the second opinion. After nine fixes on the fork's `irix-prom-robust` branch, it decompiles 92% of
the IP27 and IP35 routines cleanly. Where Ghidra and m2c disagree on a prototype, the routine goes back to
stage 1. A count of loads, stores and calls in the disassembly flags C that has dropped one. That count is a
screen, not a gate.

Not adopted: ReOxide (unmaintained, pinned to an old Ghidra, replaces Ghidra's decompiler binary), Binary
Ninja (no headless use without the commercial licence, and MIPS64 lifter bugs), r2dec (register-level
output, unusable on 64-bit code), rev.ng (marks 738 of the O2's 1,275 routines as never returning) and Reko
(register-level C with no signatures). RetDec and angr remain possible extra cross-checks. Both lose loads in
routines with branch-likely instructions, and 40% of the O2's routines have them.

### Stages 4 and 5: translate and rewrite

In the spikes, c2rust added no behavioural errors to Ghidra's C. Every failure was already in the C. It does
drop `volatile` on loads, and that is fixed in the c2rust fork. Its output is correct but C-shaped: C integer
types, raw pointer casts, and goto state machines in a few routines.

The rewrite engine turns that into Rust a maintainer would write. It is built on `syn` and
`prettyplease`, and it takes a rules file. The engine is generic and lives in sgi-retools. shoji's rules
file maps memory accesses to shoji's register accessors and device windows, and names its runtime types.
`cargo clippy --fix` and rust-analyzer's assists do the mechanical clean-up around it.

### Stage 6: per-routine check

Each rewritten routine runs against the original routine in Unicorn, from the same inputs, in both byte
orders. The check compares the return value, memory writes and device accesses. Inputs come from two
sources: argument and memory values recorded at routine entry during real IRIX and NT boots on QEMU, and
random inputs shaped by the stage 1 prototype. shoji's `scengen` and `autocheck` retire with the translator.

Upstream Unicorn lacks what IP27 and IP35 need: 59-bit physical addresses and some extra coprocessor
registers. Those are generic MIPS64 gaps. The Unicorn fork carries the fix and sends it upstream.

### Stages 7 and 8: build and boot

shoji's runtime holds the only machine-level code: small primitives, one privileged instruction each, written
from the MIPS manuals (coprocessor 0 moves, cache and TLB operations), and one exception-entry trampoline.
Generated code calls those primitives. A check fails the build on any `asm!` outside the runtime module.

## Done, per image

- Every routine passes stage 6 in both byte orders, or is on a short reviewed list of hand-written
  machine-level routines.
- The image boots IRIX big-endian and NT little-endian on QEMU or iris.
- Readability is checked by rules: no raw call addresses, no register names, no state machines, clean clippy.

## Where the code lives

sgi-retools holds all the tooling: unpacking and facts, the Ghidra headless runs, the m2c glue, the rewrite
engine, the rules generator and the per-routine checker. It is reusable on any MIPS image. shoji holds what
is specific to our PROMs: the runtime, the generated crates, the image packer and the few settings the rules
generator takes. chips records what the tools wrote and holds no hand-curated input about any one image. Its
cited hardware facts, the register and address maps under `devices/`, stay hand-maintained: they describe the
machines, and the rules generator reads them.

## First fixes, before stage 2 runs at scale

- The retools matcher calls `vprintf` where the routine is `printf`.
- shoji's translator gives IP27's vector read and write routines (`0x5a7a0`, `0x5a854`) three arguments, not
  four. Its harness built its test inputs from the same guess, so it could not notice. The new checker takes
  argument counts from the stage 1 prototypes, never from the code under test.
- The IP27 6.156 map lists `0x34e70`, the middle of the routine at `0x33600`, as a routine of its own. The
  IP27 map has many such boundary errors (`promkit bounds` reports them). They need 64-bit jump-table
  decoding first.
- On the O2 4.18 map (corrected at chips `68eca807`), m2c's 41 reads of unset registers are not boundary
  errors. 35 are m2c reading a prologue's store of a temporary as a read, which is fixed in the m2c fork.
  One is setjmp, which really stores `$t9`. Five are not yet explained.

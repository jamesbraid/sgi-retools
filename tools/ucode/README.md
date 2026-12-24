# ucode: a decoder driven by an instruction set description

`ucodedis.py` lists fixed-width instruction words from a TOML description of the instruction set. A new
microcode format is a file in `isa/` and a few test words, not a new program.

```sh
retools/tools/ucode/ucodedis.py --isa vice djpeg.mex djpeg.bex       # listing; .mex and .bex pick the part
retools/tools/ucode/ucodedis.py --isa gr4-hq --jsonl hq3.bin         # one JSON object per instruction
retools/tools/ucode/ucodedis.py --isa vice --check *.mex             # count the words that do not decode
retools/tools/re-run retools/tools/ucode/ucodedis.py --isa X --section .text object.o
```

`--offset`, `--length` and `--base` select part of a raw file and give it an address. `--labels` takes
`ADDRESS NAME` lines, `--auto-labels` names every branch target, and `--notes` appends `ADDRESS TEXT`
lines to the instructions. Addresses in both files are hex. `--section` needs pyelftools, which the
`re-run` container has.

## What the format has to cover

The design comes from the decoders that were written by hand before it.

- Words of 16, 32 and 96 bits, either byte order, sometimes with only the low bits used, and addresses
  that count bytes or words.
- One processor's opcode picking which fields exist: MIPS-like VICE, its bitstream processor with four
  formats, the four word types of the InfiniteReality distributor. So fields can be redefined per layout,
  and an instruction is a list of field values to match, tried in order.
- Mnemonics and operands that come from tables indexed by a field, some with more than a name: VICE's
  vector load type also gives the scale of the offset.
- Fields split over several bit ranges, signed, scaled, biased by one, or relative to the address.
- Operands printed only when their field is not zero.
- A value with no name in its table, which must leave the word undecoded and not print a guess.
- A short file header that gives the load address and the length of the code.

Containers with their own tables (line numbers, symbol values, relocations) stay with the family's
script, which calls `ucodedis.load(...)` and `Isa.decode(word, address)`.

## The description

Top level:

| Key | Meaning | Default |
|---|---|---|
| `word_bits` | bits per instruction, a multiple of 8 | required |
| `used_bits` | low bits that mean anything; the rest are dropped | `word_bits` |
| `endian` | `big` or `little` | `big` |
| `step` | address units per instruction | bytes per word |
| `address_bits` | width that relative targets wrap at | 32 |
| `listing` | line format of `{address}`, `{word}`, `{text}` | `{address:04x}: {word}  {text}` |
| `syntax` | instruction format of `{name}`, `{operands}` | `{name} {operands}` |
| `unknown` | text of a word that does not decode | `.word` |
| `hex_group` | hex digits between spaces in the word column | none |
| `header` | `bytes`, then `base`, `count`, `skip`, each `{ at, bytes = 4, scale = 1 }` | none |

`[tables]` holds lists indexed by value, or maps from value to a name or to a table of attributes with a
`name`.

`[fields]` maps a name to `[hi, lo]`, or to `{ bits, names, signed, scale, bias, pcrel, address }`.
`bits` may be a list of ranges, most significant first. `names` is a table. `scale` is a number or
`"field.attribute"`, read from the other field's table entry. The value is the sign-extended bits times
`scale` plus `bias`. With `pcrel = N` it is that plus the address plus `N`. `address = true` marks an
absolute target. `[layout.NAME]` adds or replaces fields for the instructions that name the layout.
The field `word` is always the whole word.

`[[insn]]` entries are tried in order:

- `match`: field name to a number, a list of numbers or `{ min, max }`, compared with the raw bits.
- `name`: the mnemonic. `operands`: a string, or a list of strings and `[field, string]` pairs, the
  latter printed only when the field is not zero.
- `layout`: which layout's fields to use.

`{field}` prints a table name, or a number; `{field:x}` formats the number; `{field.attr}` prints an
attribute of the table entry. An entry whose table lacks the value does not match.

A file that describes several processors puts each under `[variant.NAME]`, with its own keys and a
`suffix`; the tables are shared. `--variant` or the file's suffix picks one.

## The hand-written decoders

| Decoder | Here? |
|---|---|
| crime `software/ucode/vice_dis.py` | `isa/vice.toml`. Its JPEG table check is not a disassembler and stays there |
| `gr4/hq_ucode_disasm.py` | `isa/gr4-hq.toml`; the script keeps the `.u` container |
| `odsy/buzz_ucode_disasm.py` | `isa/odsy-buzz.toml`; the script keeps entry labels and section comments |
| `kona/ged_disasm.py` | `isa/kona-ged.toml`; the script keeps the container, line table and relocations |
| `kona/ge_disasm.py` | no: it derives the field wiring by comparing two files and prints what differs from a no-op |
| `kona/ucode_decode.py` | no: it decodes data records and follows pointers between symbols |
| `kona/arm1_disasm.py` | no: a full ARMv4 processor with literal pools and symbol tables |
| `hdsp/dsp56300dis.py`, `hdsp/i960dis.py` | no: full processors with variable-length instructions |
| `crime/crm_exec/crmdis.py` | no: MIPS code through capstone, with names for call targets |

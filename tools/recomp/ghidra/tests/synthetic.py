"""Indirect calls and format calls with GP-relative formats, unreadable formats or missing fixed parameters.

    python3 synthetic.py DIR      writes calls.bin, calls.tsv and variadics.tsv there
"""
import pathlib
import struct
import sys

ZERO, AT, V0, A0, A1, A2, A3, A4, S0, S2, T8, GP, SP, RA = 0, 1, 2, 4, 5, 6, 7, 8, 16, 18, 24, 28, 29, 31


def itype(op):
    return lambda rs, rt, imm: op << 26 | rs << 21 | rt << 16 | imm & 0xFFFF


ld, sd, addiu, daddiu, bne = map(itype, (55, 63, 9, 25, 5))


def move(rd, rs):
    return rs << 21 | rd << 11 | 45


def jalr(rs):
    return rs << 21 | RA << 11 | 9


words = [daddiu(SP, SP, -48), sd(SP, RA, 40), move(S2, A0), addiu(ZERO, A2, 6)]
loop = len(words)
words += [ld(GP, AT, -0x7A40), move(A0, ZERO), jalr(AT), move(A1, S2)]
words += [ld(GP, T8, -0x7A38), move(A0, ZERO), move(A1, S2), jalr(T8), daddiu(SP, A2, 0)]
words += [bne(V0, ZERO, loop - len(words) - 1), 0, ld(SP, RA, 40), RA << 21 | 8, daddiu(SP, SP, 48)]

out = pathlib.Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
(out / "calls.bin").write_bytes(struct.pack(f">{len(words)}I", *words))
calls = [f"{0x88000000 + 4 * n:x}\t3\n" for n, w in enumerate(words) if w >> 26 == 0 and w & 63 == 9]
(out / "calls.tsv").write_text("".join(calls))
(out / "variadics.tsv").write_text("")

signed = out / "signed"
signed.mkdir(exist_ok=True)
words = [daddiu(SP, SP, -32), sd(SP, RA, 24), sd(SP, S0, 16), move(S0, A1), jalr(A0), move(A0, ZERO)]
# dsll32 and dsra32 by 16 preserve the sign of the low halfword.
words += [0x00022c3c, jalr(S0), 0x0005243f, ld(SP, S0, 16), ld(SP, RA, 24), RA << 21 | 8, daddiu(SP, SP, 32)]
(signed / "calls.bin").write_bytes(struct.pack(f">{len(words)}I", *words))
(signed / "calls.tsv").write_text("88000010\t0\n8800001c\t1\n")
(signed / "variadics.tsv").write_text("")

# print(a0, "%d", 5) where print, at 0x88000040, has no parameters in the program; its fixed ones are a0 and the format
variadic = out / "variadic"
variadic.mkdir(exist_ok=True)
ori = itype(13)
dsll16 = A1 << 16 | A1 << 11 | 16 << 6 | 56
words = [daddiu(SP, SP, -16), sd(SP, RA, 8), ori(ZERO, A1, 0x8800), dsll16, ori(A1, A1, 0x50), 0x0E000010, addiu(ZERO, A2, 5)]
words += [ld(SP, RA, 8), RA << 21 | 8, daddiu(SP, SP, 16)]
words += [0] * (16 - len(words)) + [RA << 21 | 8, 0, 0, 0, 0x25640000]
(variadic / "calls.bin").write_bytes(struct.pack(f">{len(words)}I", *words))
(variadic / "calls.tsv").write_text("")
(variadic / "variadics.tsv").write_text("88000040\t2\n")

format_call = out / "format"
format_call.mkdir(exist_ok=True)
words = [daddiu(SP, SP, -32), sd(SP, RA, 24), 0x0e000024, 0, ld(GP, AT, -0x8000), daddiu(AT, A1, 0x30)]
words += [addiu(ZERO, A2, 42), addiu(ZERO, A3, 7), addiu(ZERO, A4, 8), 0x0e000020,
          daddiu(AT, A0, 8), ld(SP, RA, 24), RA << 21 | 8, daddiu(SP, SP, 32)]
image = bytearray(0x8008)
struct.pack_into(f">{len(words)}I", image, 0, *words)
struct.pack_into(">II", image, 0x80, RA << 21 | 8, 0)
struct.pack_into(">II", image, 0x90, RA << 21 | 8, 0)
format_text = b"CPU %C: %s in %M, code %y (%P)\n\0"
image[0x108:0x108 + len(format_text)] = format_text
image[0x130:0x137] = b"worker\0"
struct.pack_into(">Q", image, 0x8000, 0x88000100)
(format_call / "calls.bin").write_bytes(image)
(format_call / "calls.tsv").write_text("")
(format_call / "variadics.tsv").write_text("88000080\t1\n")

branch_format = out / "branch-format"
branch_format.mkdir(exist_ok=True)
# Only one branch calls prepare, so the GP slot's memory version differs at the merge.
words[2:4] = [bne(A0, ZERO, 3), 0, 0x0e000024, 0]
struct.pack_into(f">{len(words)}I", image, 0, *words)
(branch_format / "calls.bin").write_bytes(image)
(branch_format / "calls.tsv").write_text("")
(branch_format / "variadics.tsv").write_text("88000080\t1\n")

# print(*a0, *(short *)a1), where the format cannot be read and print is at 0x88000040
unread = out / "unread-format"
unread.mkdir(exist_ok=True)
lh = itype(33)
words = [daddiu(SP, SP, -16), sd(SP, RA, 8), lh(A1, A1, 0), 0x0E000010, ld(A0, A0, 0)]
words += [ld(SP, RA, 8), RA << 21 | 8, daddiu(SP, SP, 16)]
words += [0] * (16 - len(words)) + [RA << 21 | 8, 0]
(unread / "calls.bin").write_bytes(struct.pack(f">{len(words)}I", *words))
(unread / "calls.tsv").write_text("")
(unread / "variadics.tsv").write_text("88000040\t1\n")

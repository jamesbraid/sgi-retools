#!/bin/sh
# Ghidra keeps every CP0 access of 64-bit code, as tools/recomp/ghidra/tests/o32.sh checks for o32,
# and knows a call clobbers the argument registers, unless the callee is __keepargs.
#
#   tools/recomp/ghidra/tests/n64.sh DIR        DIR is scratch, outside the source tree
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
cd "$1"
sed 's/ *#.*//' <<'EOF2' | while read -r w; do
40034800 # ticks(void): mfc0 v1,Count
40024800 # mfc0 v0,Count
03e00008 # jr ra
0043102f # dsubu v0,v0,v1
40036000 # write_entry(void): mfc0 v1,Status
40806000 # mtc0 zero,Status
42000002 # tlbwi
03e00008 # jr ra
40836000 # mtc0 v1,Status
40235000 # probe(void): dmfc0 v1,EntryHi
40a05000 # dmtc0 zero,EntryHi
42000008 # tlbp
03e00008 # jr ra
40a35000 # dmtc0 v1,EntryHi
40809000 # watch(void): mtc0 zero,WatchLo
03e00008 # jr ra
40a09800 # dmtc0 zero,WatchHi
27bdfff0 # twice(void): daddiu sp,sp,-16
ffbf0000 # sd ra,0(sp)
24040007 # li a0,7
0c40001b # jal g
24050005 # li a1,5
0c40001b # jal g
00000000 # nop
dfbf0000 # ld ra,0(sp)
03e00008 # jr ra
67bd0010 # daddiu sp,sp,16
03e00008 # g(long, long): jr ra
00000000 # nop
27bdfff0 # keep(long, long): daddiu sp,sp,-16
ffbf0000 # sd ra,0(sp)
0c400026 # jal leaf
00000000 # nop
0c40001b # jal g
00000000 # nop
dfbf0000 # ld ra,0(sp)
03e00008 # jr ra
67bd0010 # daddiu sp,sp,16
03e00008 # leaf(void): jr ra
24020001 # li v0,1
EOF2
    for byte in $(echo "$w" | sed 's/../0x& /g'); do printf "\\$(printf %03o "$byte")"; done
done > n64.bin
cat > functions.json <<'EOF2'
[{"entry": "0x81000000", "end": "0x81000010", "name": "ticks"}, {"entry": "0x81000010", "end": "0x81000024", "name": "write_entry"},
 {"entry": "0x81000024", "end": "0x81000038", "name": "probe"}, {"entry": "0x81000038", "end": "0x81000044", "name": "watch"},
 {"entry": "0x81000044", "end": "0x8100006c", "name": "twice"}, {"entry": "0x8100006c", "end": "0x81000074", "name": "g"},
 {"entry": "0x81000074", "end": "0x81000098", "name": "keep"}, {"entry": "0x81000098", "end": "0x810000a0", "name": "leaf"}]
EOF2
cat > types.json <<'EOF2'
{"prototypes": [{"address": "0x81000000", "prototype": "long ticks(void)"}, {"address": "0x81000010", "prototype": "void write_entry(void)"},
 {"address": "0x81000024", "prototype": "void probe(void)"},
 {"address": "0x81000038", "prototype": "void watch(void)"},
 {"address": "0xc000000081000044", "prototype": "void twice(void)"}, {"address": "0xc00000008100006c", "prototype": "void g(long a0, long a1)"},
 {"address": "0xc000000081000074", "prototype": "void keep(long a0, long a1)"}, {"address": "0xc000000081000098", "prototype": "long leaf(void)"}],
 "conventions": [{"address": "0xc000000081000098", "calling_convention": "__keepargs"}]}
EOF2
"$here/../../../re-run" --no-prune-images --workspace "$PWD" --ghidra-export n64.bin --flat --load 0x81000000 \
    --processor MIPS:BE:64:default --hand-functions functions.json --types types.json --decompile-all > log.txt 2>&1 ||
    { tail -40 log.txt >&2; exit 1; }
c() { python3 -c 'import json, sys; print("\n".join(f.get("c") or "" for f in json.load(open(sys.argv[1]))["functions"] if f["name"] == sys.argv[2] or sys.argv[2] == "other" and f["name"] not in ("twice", "keep")))' "$(sed -n 's/.* functions to //p' log.txt)" "$1"; }
other=$(c other) twice=$(c twice) keep=$(c keep)
for want in '(long)iVar2 - (long)iVar1' 'iVar1 = Status;' 'setCopReg(0,0xc,(long)iVar1);' 'EntryHi = uVar1;' 'setCopReg(0,0x12,0);' 'WatchHi = 0;'; do
    case $other in *"$want"*) ;; *) printf 'no %s in:\n%s\n' "$want" "$other" >&2; exit 1 ;; esac
done
case $other in *in_* | *extraout_*) printf 'a register nothing sets:\n%s\n' "$other" >&2; exit 1 ;; esac
# the second call gets whatever the first left in a0 and a1, not the 7 and 5 it was given
case $twice in *'g(7,5);'*) ;; *) printf 'no first call in:\n%s\n' "$twice" >&2; exit 1 ;; esac
case $twice in *'a1 = 5;'*) printf 'a1 outlives a call in:\n%s\n' "$twice" >&2; exit 1 ;; esac
# leaf writes only v0, so keep passes g its own arguments
case $keep in *'g(a0,a1);'*) ;; *) printf 'no g(a0,a1) in:\n%s\n' "$keep" >&2; exit 1 ;; esac
echo ok

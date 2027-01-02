#!/bin/sh
# CallArguments keeps every argument of each pointer call, also those lost by pinning another call.
#
#   python3 tools/recomp/ghidra/tests/synthetic.py DIR
#   tools/recomp/ghidra/tests/run-ghidra.sh DIR        (inside an image with analyzeHeadless)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d "${TMPDIR:-/tmp}/calls.XXXXXX")
trap 'rm -rf "$dir"' EXIT
mkdir "$dir/scripts"
cp "$here/PointerCalls.java" "$here/GotFormat.java" "$here/../CallArguments.java" "$dir/scripts/"
check_calls() {
    fixture=$1
    expected=$2
    script=$3
    shift 3
    cp "$fixture/calls.bin" "$fixture/calls.tsv" "$fixture/variadics.tsv" "$dir/scripts/"
    analyzeHeadless "$dir" p -import "$dir/scripts/calls.bin" -loader BinaryLoader -loader-baseAddr 0x88000000 \
        -processor MIPS:BE:64:default -noanalysis -scriptPath "$dir/scripts" -preScript "$script.java" "$@" \
        -postScript CallArguments.java -postScript "$script.java" check -deleteProject > "$dir/headless.txt" 2>&1 ||
        { tail -40 "$dir/headless.txt" >&2; exit 1; }
    if ! grep -Fq "$expected" "$dir/headless.txt"; then
        tail -80 "$dir/headless.txt" >&2
        exit 1
    fi
}
check_calls "$1" 'param_1,auStack_30)' PointerCalls
check_calls "$1/signed" '((long)sVar1)' PointerCalls
check_calls "$1/format" 'GOT printf has five arguments' GotFormat
grep -Fq 'CallArguments: 1 calls given the arguments their format names' "$dir/headless.txt"
test "$(awk '$1 == "0x88000024" {print $2}' "$dir/scripts/format-calls.tsv")" = 5
check_calls "$1/variadic" 'CallArguments: 1 calls given the arguments their format names' PointerCalls print
check_calls "$1/unread-format" 'print((char *)*param_1,(long)*param_2)' PointerCalls print-varargs
check_calls "$1/branch-format" 'GOT printf has five arguments' GotFormat
grep -Fq 'CallArguments: 1 calls given the arguments their format names' "$dir/headless.txt"
echo ok

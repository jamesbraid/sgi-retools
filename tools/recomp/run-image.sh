#!/bin/sh
# Take one image from its chips facts to checked Rust: decompile, c2rust, rewrite, check.
#   tools/recomp/run-image.sh NAME WORK      NAME is a tools/recomp/images/*.toml; WORK is outside any git tree
# CHIPS      a chips checkout holding the pinned commit
# IMAGES     the directory with the image files
# REGISTERS  REPO@REV of register definitions for the rules
# PROJECT    the consuming project's project.toml
# RUNTIME    its runtime lib.rs, which the rewritten units call
# CALLS      optional recorded calls; JOBS optional parallelism (16)
set -eu
[ $# = 2 ] || { echo "usage: $0 NAME WORK" >&2; exit 2; }
: "${CHIPS:?}" "${IMAGES:?}" "${REGISTERS:?}" "${PROJECT:?}" "${RUNTIME:?}"
here=$(dirname "$(readlink -f "$0")")
config=$here/images/$1.toml
work=$(readlink -m "$2")
jobs=${JOBS:-16}
bin=${RECOMP_CACHE:-/scratch/origami/rerecomp/cargo}/target/release
base=$work/base rules=$work/rules out=$work/out
map=$(sed -n 's/^code_map = "\(.*\)"/\1/p' "$config")
platform=$(echo "$map" | cut -d/ -f3)
pin=$(cat "$here/chips.pin")
# the output is rebuilt whole, so a unit that no longer translates leaves nothing behind
rm -rf "$out"
mkdir -p "$base" "$out/rust" "$out/check"

"$here/cargo" build -q --release -p sgi-recomp -p sgi-rulesgen -p sgi-engine

for stage in ghidra translate; do
    "$bin/sgi-recomp" $stage --image-config "$config" --chips "$CHIPS" --work "$base" \
        --retools "$here/../.." --images "$IMAGES" --cpus "$jobs"
done

"$bin/sgi-rulesgen" --chips "$CHIPS@$pin" --registers "$REGISTERS" --platform "$platform" \
    --image-config "$config" --project "$PROJECT" --out "$rules"
# a unit that failed to translate may have lost statements, so it gets no rewritten form
set --
for marker in "$base"/rust/*.rs.typed; do set -- "$@" "${marker%.typed}"; done
"$bin/sgi-engine" --rules "$rules/rules.toml" --rules "$base/symbols.toml" --out "$out/rust" "$@"
for marker in "$base"/rust/*.rs.typed; do cp "$marker" "$out/rust/"; done
"$bin/sgi-recomp" accessors --image-config "$config" --chips "$CHIPS" --work "$base" --retools "$here/../.." --out "$out/rust"

git -C "$CHIPS" show "$pin:$map.code.json" >"$out/check/code.json"
cp "$base/in/calls.tsv" "$out/check/calls.tsv"
# jumps through uncached space that the units lack
cp "$base/uncached.tsv" "$out/uncached.tsv"
abi=$(sed -n 's/^abi = "\(.*\)"/\1/p' "$config")
set -- --abi "$abi" --work "$out" --code-map "$out/check/code.json" --prom "$(echo "$base"/unpack/*.prom.json)" \
    --runtime "$RUNTIME" --registers "$rules/registers.rs" --jobs "$jobs" --cache "/cache/verdicts/$1"
cpu=$(sed -n 's/^cpu = "\(.*\)"/\1/p' "$config")
[ -z "$cpu" ] || set -- "$@" --cpu "$cpu"
[ -z "${CALLS:-}" ] || set -- "$@" --calls "$CALLS"
"$here/check/run.sh" run -q --release -- "$@"

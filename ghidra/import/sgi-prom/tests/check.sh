#!/bin/sh
# Check the SGI PROM import on a synthetic image: Python plans and checks, the Ghidra image loads.
#
#   ghidra/import/sgi-prom/tests/check.sh [OUTDIR]
#
# Needs python3 and a container engine (ENGINE=podman or docker) with the Ghidra image named by IMAGE (default
# re-ghidra:ci, as built by ghidra/processors/ia64/tests/ci.sh). OUTDIR defaults to .cache/sgi-prom-check. The
# script under test is copied into the container from this checkout, and files are copied in and out, so it works
# inside a CI container.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../../../.." && pwd)
cd "$top"
engine=${ENGINE:-podman}
tag=${IMAGE:-re-ghidra:ci}
out=${1:-.cache/sgi-prom-check}
T=ghidra/import/sgi-prom
rm -rf "$out"
mkdir -p "$out"
python3 $T/tests/synthetic.py "$out"
# The container sees /work/ghidra/import/sgi-prom (the script under test) and /work/prom (the plan).
mkdir -p "$out/stage/ghidra/import"
cp -r $T "$out/stage/ghidra/import/sgi-prom"
cp -r "$out/prom" "$out/stage/prom"
cid=$($engine create -w /work -e HOME=/tmp "$tag" sh /work/$T/tests/run-ghidra.sh /work/prom /work/result)
trap '$engine rm -f "$cid" >/dev/null 2>&1' EXIT
$engine cp "$out/stage/." "$cid:/work"
$engine start -a "$cid" > "$out/last.txt" 2>&1 || { tail -20 "$out/last.txt"; echo "FAIL: Ghidra import"; exit 1; }
mkdir -p "$out/result"
$engine cp "$cid:/work/result/." "$out/result"
python3 $T/tests/check.py "$out/result/symbols.tsv" "$out/prom"

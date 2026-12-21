#!/bin/sh
# Import one planned PROM program with SgiPromImport.java and dump what it laid out.
#
#   retools/ghidra/import/sgi-prom/tests/run-ghidra.sh PLANDIR [OUTDIR]   (default .cache/sgi-prom)
#
# PLANDIR is the job's prom/ directory from tools/prom/ghidra_plan.py, with a plan.sh beside blocks.tsv that sets
# LANGUAGE, BASE and PRIMARY (the first block's file). Run inside the Ghidra image (tools/re-run --ghidra --).
# Writes OUTDIR/symbols.tsv for tests/check.py.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
PLAN=$(cd "$1" && pwd)
OUT=${2:-.cache/sgi-prom}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
. "$PLAN/plan.sh"
proj=$(mktemp -d "${TMPDIR:-/tmp}/sgi-prom.XXXXXX")
trap 'rm -rf "$proj"' EXIT
analyzeHeadless "$proj" p -import "$PLAN/$PRIMARY" -loader BinaryLoader -loader-baseAddr "$BASE" -processor "$LANGUAGE" \
    -noanalysis -scriptPath "$HERE/../ghidra_scripts;$HERE" -preScript SgiPromImport.java "$PLAN" \
    -postScript DumpProgram.java "$OUT/symbols.tsv" -deleteProject > "$OUT/headless.txt" 2>&1 || {
    tail -40 "$OUT/headless.txt" >&2
    exit 1
}
grep 'SgiPromImport' "$OUT/headless.txt" | grep -v '^INFO  SCRIPT' || true

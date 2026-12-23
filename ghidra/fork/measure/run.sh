#!/bin/sh
# Import every file in BINS into headless Ghidra (default analysis) and run MeasureDecomp.java.
#
#   run.sh GHIDRA_DIR BINS OUT [JOBS]
#
# GHIDRA_DIR is an unpacked Ghidra (the directory holding support/analyzeHeadless), BINS a directory
# of files to import, OUT where the NAME.json, NAME.c and NAME.log files go. Run it in a container
# with the JDK the Ghidra needs. One Ghidra project per file, JOBS files at once (default 6).
set -eu
ghidra=$1; bins=$2; out=$3; jobs=${4:-6}
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out"
work=$(mktemp -d "${TMPDIR:-/tmp}/measure.XXXXXX")
trap 'rm -rf "$work"' EXIT
export ghidra out here work
export JAVA_TOOL_OPTIONS=-DUSER_AGREEMENT=ACCEPT
# Ghidra makes its user cache directory on first start, and JVMs that start together can fail
# there ("Failed to init global cache"). A failed import of a junk file makes it first.
mkdir -p "$work/warm"; printf x > "$work/junk"
"$ghidra/support/analyzeHeadless" "$work/warm" p -import "$work/junk" -deleteProject > /dev/null 2>&1 || true
ls "$bins" | xargs -P "$jobs" -I{} sh -c '
    f={}; mkdir -p "$work/$f"
    "$ghidra/support/analyzeHeadless" "$work/$f" p -import "'"$bins"'/$f" -scriptPath "$here" \
        -postScript MeasureDecomp.java "$out" -deleteProject > "$out/$f.log" 2>&1
    echo "$f rc=$?"'

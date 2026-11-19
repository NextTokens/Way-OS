#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Judges the failed units of a SAK guest from its results directory (failed-units.log, written
# by the payload's own EXIT trap in test.sh and runtime.sh: the instance's service writes one only
# after a judged shutdown, which this suite does not use). A missing, empty or cut-short list
# fails: it means the list was never taken, not that nothing failed. The suite makes units of the
# project's own (way-*, wayllm-*) fail on purpose (the agent's way-sak-* runs, the prompt's
# kiosk) and judges those itself, so only units of the base system are judged here. One of
# those failing (multipathd, colord, upower on a kernel without the instance fragment) is a
# fault of the kernel variant that no other verdict of the suite would see.
# Usage: sh tests/way-sak/units.sh <results directory>
set -eu
log=${1:?usage: units.sh <results directory>}/failed-units.log
[ -e "$log" ] || { echo "way-sak units: FAIL (no $log; the payload's EXIT trap writes it)" >&2; exit 1; }
[ -s "$log" ] || { echo "way-sak units: FAIL ($log is empty)" >&2; exit 1; }
listed=$(sed -n 's/^\([0-9][0-9]*\) loaded units listed\..*/\1/p' "$log")
case "$listed" in
''|*[!0-9]*) echo "way-sak units: FAIL ($log is cut short or not one list)" >&2; exit 1 ;;
esac
# Every row of the table is a failed unit, whatever its load state (a failed unit that is
# not-found or masked counts too); the rows must be as many as the list's own count says.
failed=$(awk '/^ *UNIT +LOAD +ACTIVE +SUB/ { table = 1; next }
    table && /^ *$/ { exit }
    table { for (i = 1; i <= NF; i++) if ($i ~ /^[-A-Za-z0-9@_.:\\]+\.[a-z]+$/) { print $i; break } }' "$log")
rows=$(printf '%s\n' $failed | grep -c . || :)
[ "$rows" -eq "$listed" ] || {
    echo "way-sak units: FAIL ($log lists $listed units, $rows of them read)" >&2; exit 1; }
base=$(printf '%s\n' $failed | grep -v -E '^way(llm)?-' || :)
if [ -n "$base" ]; then
    echo "way-sak units: FAIL (base units failed: $(echo $base))" >&2
    exit 1
fi
echo "way-sak units: PASS (failed units of the project's own: $(echo $failed | wc -w))"

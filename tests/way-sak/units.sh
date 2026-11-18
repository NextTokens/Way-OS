#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Judges the failed units of a SAK guest from its results directory (failed-units.log, saved by
# tools/instance/guest/way-payload at the end of the run). The suite makes units of the
# project's own (way-*, wayllm-*) fail on purpose (the agent's way-sak-* runs, the prompt's
# kiosk) and judges those itself, so only units of the base system are judged here. One of
# those failing (multipathd, colord, upower on a kernel without the instance fragment) is a
# fault of the kernel variant that no other verdict of the suite would see.
# Usage: sh tests/way-sak/units.sh <results directory>
set -eu
log=${1:?usage: units.sh <results directory>}/failed-units.log
[ -s "$log" ] || { echo "way-sak units: FAIL (no $log)" >&2; exit 1; }
grep -q 'loaded units listed\.' "$log" || { echo "way-sak units: FAIL ($log is cut short)" >&2; exit 1; }
failed=$(awk '/ loaded +failed +failed / {
    for (i = 1; i <= NF; i++) if ($i ~ /^[-A-Za-z0-9@_.:]+\.[a-z]+$/) { print $i; break } }' "$log")
base=$(printf '%s\n' $failed | grep -v -E '^way(llm)?-' || :)
if [ -n "$base" ]; then
    echo "way-sak units: FAIL (base units failed: $(echo $base))" >&2
    exit 1
fi
echo "way-sak units: PASS (failed units of the project's own: $(echo $failed | wc -w))"

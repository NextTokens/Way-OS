#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The host's verdict on one live audit-lag run, from what run-instance.sh printed and its exit
# status: the run passes only with one of the verdict lines the test may end on. A fixture that
# did not hold (WAY-RT3-NOTHELD; the guest exits 4 for it) is named as such and exits 4: it is
# neither a pass nor a verdict on the product, and is to be run again. A line of a finding that
# docs/review/redteam3.md records as fixed (--fixed <finding> <pattern>) is a regression and
# fails, exit 1, whatever else the run printed. Anything else fails.
# Usage: sh lag-verdict.sh <label> <instance output> <instance status>
#            [--fixed <finding> <pattern>]... <verdict pattern>...
set -eu
label=${1:?usage: lag-verdict.sh <label> <output> <status> [--fixed <finding> <pattern>]... <pattern>...}
out=${2:?} status=${3:?}
shift 3
notheld=$(grep -a '^WAY-RT3-NOTHELD ' "$out" | head -n 1 || :)
if [ -n "$notheld" ]; then
    echo "way-redteam3 $label: FIXTURE NOT HELD, no verdict ($notheld)"
    exit 4
fi
while [ "${1:-}" = --fixed ]; do
    [ "$#" -ge 3 ] || { echo "lag-verdict: --fixed needs a finding and a pattern" >&2; exit 2; }
    line=$(grep -a -E "^($3)" "$out" | head -n 1 || :)
    if [ -n "$line" ]; then
        echo "way-redteam3 $label: FAIL (REGRESSION: the fixed finding $2 reproduced: $line)"
        exit 1
    fi
    shift 3
done
[ "$#" -gt 0 ] || { echo "lag-verdict: no verdict pattern" >&2; exit 2; }
if [ "$status" -ne 0 ]; then
    echo "way-redteam3 $label: FAIL (run-instance exited $status)"
    exit 1
fi
for pattern in "$@"; do
    line=$(grep -a -E "^($pattern)" "$out" | head -n 1 || :)
    if [ -n "$line" ]; then
        echo "way-redteam3 $label: PASS ($line)"
        exit 0
    fi
done
echo "way-redteam3 $label: FAIL (the run passed but printed no verdict line; NOTRUN is none)"
exit 1

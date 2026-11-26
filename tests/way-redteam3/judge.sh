#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The one rule of the red-team batteries (tools/redteam-verdict.py) on one leg of the third
# battery: every case cases.toml requires of the leg ends in a verdict; a line that says
# NOTRUN or NOTHELD, and a required case that printed nothing, is NOT RUN and fails the leg.
# Run by each run-*.sh after its own checks, on what the leg printed.
#
# Usage: sh tests/way-redteam3/judge.sh <leg> <log>...
#   WL_RT3_OUTER, WL_RT3_KERNEL  the commits on the result line (default: this checkout's
#                                HEAD and WL_KERNEL_SRC's)
set -eu
HERE=$(cd -- "${0%"${0##*/}"}." && pwd && echo .); HERE=${HERE%?}; HERE=${HERE%?}
leg=${1:?usage: judge.sh <leg> <log>...}
shift
[ "$#" -gt 0 ] || { echo "judge-rt3: no log for $leg" >&2; exit 2; }
lines=$(mktemp "${TMPDIR:-/tmp}/rt3-judge.XXXXXX")
trap 'rm -f "$lines"' EXIT
for log in "$@"; do
    [ -f "$log" ] || { echo "judge-rt3: no log at $log" >&2; exit 2; }
    tr -d '\r' < "$log" >> "$lines"
done
python3 "$HERE/../../tools/redteam-verdict.py" --cases "$HERE/cases.toml" --profile "$leg" \
    ${WL_RT3_OUTER:+--outer "$WL_RT3_OUTER"} ${WL_RT3_KERNEL:+--kernel "$WL_RT3_KERNEL"} "$lines"

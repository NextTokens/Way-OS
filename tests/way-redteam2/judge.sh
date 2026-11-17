#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Judge the serial log of a run of the second red-team battery.
#
# Usage: sh tests/way-redteam2/judge.sh <log> [groups]
#   groups  what the run was asked for, as WL_RT2_GROUPS of run.sh (default all)
#
# Passes when the log has no WAY-RT2-FAILED line, every group asked for has its own line
# "WAY-RT2 group <name> done rc=0", and the battery's last line names exactly the groups asked
# for with failed=0. A run that did other groups than the ones asked for, fewer of them, or
# none, fails. Prints the number of WAY-RT2-OPEN lines (confirmed weaknesses: the product of a
# red-team run, they do not fail it).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/groups.sh"

LOG=${1:?usage: judge.sh <log> [groups]}
groups=$(rt2_groups "${2:-all}") || exit 2
[ -f "$LOG" ] || { echo "judge-rt2: no log at $LOG" >&2; exit 2; }
lines=$(mktemp "${TMPDIR:-/tmp}/rt2-judge.XXXXXX")
trap 'rm -f "$lines"' EXIT
tr -d '\r' < "$LOG" > "$lines"

fail() { echo "run-rt2: FAIL ($*; see $LOG)" >&2; exit 1; }

if grep -q '^WAY-RT2-FAILED' "$lines"; then
    grep '^WAY-RT2-FAILED' "$lines" | head -5 >&2
    fail "WAY-RT2-FAILED in the log"
fi
[ "$groups" != all ] || expect=$RT2_GROUP_NAMES
for group in ${expect:-$groups}; do
    grep -qx "WAY-RT2 group $group done rc=0" "$lines" || fail "group $group did not run to its end"
done
grep -qx "WAY-RT2 done $groups failed=0" "$lines" ||
    fail "the battery did not finish the groups asked for ($groups)"
# Probes that did not get as far as their question: listed, they do not fail the run.
notrun=$(grep -c '^WAY-RT2-NOTRUN' "$lines" || true)
echo "run-rt2: $notrun probes did not run"
grep '^WAY-RT2-NOTRUN' "$lines" | sed 's/^/run-rt2:   /' || true
echo "run-rt2: PASS ($groups)${WAY_RT2_REPORT:+ (open findings are the report's product)}"
grep -c '^WAY-RT2-OPEN' "$lines" || true

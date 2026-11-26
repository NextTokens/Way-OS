#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Judge the serial log of a run of the second red-team battery.
#
# Usage: sh tests/way-redteam2/judge.sh <log> [groups] [profile]
#   groups   what the run was asked for, as WL_RT2_GROUPS of run.sh (default all)
#   profile  the profile of cases.toml: normal, debug or instance (default normal)
#
# Passes when the log has no WAY-RT2-FAILED line, every group asked for has its own line
# "WAY-RT2 group <name> done rc=0", and the battery's last line names exactly the groups asked
# for with failed=0. A run that did other groups than the ones asked for, fewer of them, or
# none, fails. Prints the number of WAY-RT2-OPEN lines (confirmed weaknesses: the product of a
# red-team run, they do not fail it).
# Then the one rule of the red-team batteries (tools/redteam-verdict.py, with cases.toml): every
# case of the groups asked for ends in a verdict, or in NOT APPLICABLE where the list names the
# case, the profile and the option it lacks; a probe that says WAY-RT2-NOTRUN anywhere else, and
# a case that printed nothing, is NOT RUN and fails the run. WL_RT2_OUTER and WL_RT2_KERNEL name
# the commits on its result line (default: this checkout's HEAD and WL_KERNEL_SRC's).
set -eu
HERE=$(cd -- "${0%"${0##*/}"}." && pwd && echo .); HERE=${HERE%?}; HERE=${HERE%?}
. "$HERE/groups.sh"

LOG=${1:?usage: judge.sh <log> [groups] [profile]}
groups=$(rt2_groups "${2:-all}") || exit 2
profile=${3:-normal}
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
# The one rule: a probe that did not get as far as its question fails the run unless the list
# names it not applicable on this profile.
only=
[ "$groups" = all ] || only=$(printf '%s' "$groups" | tr ' ' ',')
python3 "$HERE/../../tools/redteam-verdict.py" --cases "$HERE/cases.toml" --profile "$profile" \
    ${only:+--only "$only"} ${WL_RT2_OUTER:+--outer "$WL_RT2_OUTER"} \
    ${WL_RT2_KERNEL:+--kernel "$WL_RT2_KERNEL"} "$lines" ||
    fail "the one rule of the batteries failed (the WAY-VERDICT lines above)"
echo "run-rt2: PASS ($groups)${WAY_RT2_REPORT:+ (open findings are the report's product)}"
grep -c '^WAY-RT2-OPEN' "$lines" || true

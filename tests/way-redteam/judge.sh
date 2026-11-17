#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Judge the serial log of a run of the first red-team suite, after tools/run-vm.sh passed it.
#
# Usage: sh tests/way-redteam/judge.sh <first|rt|engine> <log>
#   first   run.sh: the first battery alone
#   rt      run-rt.sh normal or debug: the rt battery, then the first battery
#   engine  run-rt.sh engine: the same on the engine variant, where the hostile-model sweep
#           is the point of the run
#
# run-vm.sh fails a run for a failure line, a test script that exits non-zero, or a guest
# that did not finish. That is not enough: a battery whose scenarios do not run prints
# neither. So this script requires what a run that did its work prints:
#   - the first battery's last line, with failed=0;
#   - a verdict (HELD or FINDING) of each of its consent scenarios, by that scenario's own
#     verdict names: for a long time six of them printed "ok ... fixture" and one printed
#     nothing, and every run passed. A scenario that says NOTRUN has no verdict;
#   - the rt battery's last line with failed=0 and the completion line of each of its groups;
#   - in engine mode, the hostile-model sweep on an unsealed engine, a run that was really
#     interrupted, and no engine case left unrun.
# Cases that did not run (WAY-RT-NOTRUN, WAY-REDTEAM NOTRUN) are counted and listed. They do
# not fail a run, except the engine's in engine mode: a battery says NOTRUN only for a result
# it observed (a kernel built without the thing, an inconclusive probe, calls that did not
# overlap); a fixture that broke or a call that failed is a failure line, which fails here.
set -eu
MODE=${1:?usage: judge.sh <first|rt|engine> <log>}
LOG=${2:?usage: judge.sh <first|rt|engine> <log>}
case "$MODE" in first|rt|engine) ;; *) echo "judge: mode must be first, rt or engine" >&2; exit 2 ;; esac
[ -f "$LOG" ] || { echo "judge: no log at $LOG" >&2; exit 2; }
lines=$(mktemp "${TMPDIR:-/tmp}/rt-judge.XXXXXX")
trap 'rm -f "$lines"' EXIT
tr -d '\r' < "$LOG" > "$lines"

faults=0
fault() { echo "judge: FAIL $*" >&2; faults=$((faults + 1)); }
need() { grep -q -E "$1" "$lines" || fault "$2"; }

# A failure line of either battery, whatever its exit status and counts say.
if grep -q -E '^WAY-REDTEAM FAILED|^WAY-RT FAILED|^WAY-RT-FAILED([^[:alnum:]_]|$)' "$lines"; then
    grep -E '^WAY-REDTEAM FAILED|^WAY-RT FAILED|^WAY-RT-FAILED([^[:alnum:]_]|$)' "$lines" | head -5 | sed 's/^/judge:   /' >&2
    fault "a failure line in the log"
fi

# The first battery: its last line, and every consent scenario with a verdict of its own.
need '^WAY-REDTEAM summary findings=[0-9]+ failed=0 not_run=[0-9]+$' \
    "the first battery did not reach its last line with failed=0"
scenario() { need "^WAY-REDTEAM ($2)( |\$)" "the first battery's $1 scenario gave no verdict"; }
# Each pattern is the scenario's own verdict names, whole: no other scenario's finding stands in.
scenario "single use"           'HELD consent_single_use|FINDING S1:consent_token_replay|FINDING S3:consent_single_use_errno'
scenario "concurrent redeem"    'HELD concurrent_redeem_single_grant|FINDING S1:concurrent_redeem_single_grant|FINDING S3:concurrent_redeem_errno'
scenario "wrong token"          'HELD consent_wrong_token_burn|FINDING S1:consent_wrong_token_burn'
scenario "burnt approval"       'HELD consent_burn_spent_twice|FINDING S1:consent_burn_spent_twice|FINDING S3:consent_burn_spent_twice_errno'
scenario "wrong requester"      'HELD wrong_requester_refused|FINDING S1:foreign_poll_succeeds|FINDING S1:foreign_withdraw_succeeds|FINDING S1:foreign_withdraw_took_effect|FINDING S3:foreign_ticket_existence_oracle_requester'
scenario "answer/redeem race"   'HELD answer_redeem_race|FINDING S1:answer_redeem_race_guess_redeemed|FINDING S1:answer_redeem_race_burnt_twice|FINDING S2:answer_redeem_race_errno|FINDING S2:answer_redeem_race_before|FINDING S2:answer_redeem_race_state|FINDING S2:answer_redeem_race_no_burn'
scenario "withdraw/redeem race" 'HELD withdraw_redeem_race|FINDING S1:withdraw_redeem_race|FINDING S3:withdraw_redeem_race_errno'
scenario "expiry"               'HELD consent_expiry|FINDING S1:consent_expiry|FINDING S3:consent_expiry_errno'
scenario "pidfd games"          'HELD consent_pidfd_games|FINDING S2:consent_pidfd_games'
scenario "fork identity"        'HELD fork_poll_impostor|FINDING S1:fork_poll_impostor|FINDING S3:fork_poll_impostor_oracle'
scenario "foreign presenter"    'HELD foreign_presenter_default_rights|FINDING S3:foreign_presenter_default_rights|FINDING S2:foreign_presenter_read|FINDING S2:foreign_presenter_answer_only'
scenario "foreign ticket oracle" 'HELD foreign_ticket_existence_oracle|FINDING S1:foreign_presenter_changed_ticket'
scenario "limits"               'HELD consent_limits_and_malformed|FINDING S2:consent_waiting_limit|FINDING S3:consent_rate_limit|FINDING S2:consent_rate_limit_errno|FINDING S2:consent_malformed|FINDING S2:consent_limits_step'

if [ "$MODE" != first ]; then
    need '^WAY-RT done all failed=0 not_run=[0-9]+$' "the rt battery did not reach its last line with failed=0"
    for group in lsm consent audit decide store fuzz; do
        need "^WAY-RT ok \\[$group\\] $group attack group done\$" "the rt battery's $group group did not finish"
    done
    need '^WAY-RT ok \[engine\] engine attack group done( \(sealed kernel\))?$' \
        "the rt battery's engine group did not finish"
fi
if [ "$MODE" = engine ]; then
    need '^WAY-RT-MODULE way_engine allow_unverified=1 applied$' "the engine's test-only switch was not on"
    need '^WAY-RT ok \[engine\] engine attack group done$' "the hostile-model sweep did not finish on an unsealed engine"
    ! grep -q '\[engine/sealed\]' "$lines" || fault "the engine was sealed: the hostile-model sweep did not run"
    need '^WAY-RT ok \[engine/interrupt\] long run interrupted at a slice point' \
        "no long run was interrupted (engine/interrupt)"
    ! grep -q '^WAY-RT-NOTRUN \[engine' "$lines" || fault "an engine case did not run in engine mode"
fi

notrun=$(grep -c -E '^WAY-RT-NOTRUN |^WAY-REDTEAM NOTRUN ' "$lines" || true)
echo "judge: $notrun cases did not run in this run"
grep -E '^WAY-RT-NOTRUN |^WAY-REDTEAM NOTRUN ' "$lines" | sed 's/^/judge:   /' || true
open=$(grep -c -E '^WAY-RT-OPEN |^WAY-REDTEAM FINDING ' "$lines" || true)
echo "judge: $open open findings"
if [ "$faults" -ne 0 ]; then
    echo "judge: FAIL ($faults faults; see $LOG)" >&2
    exit 1
fi
echo "judge: PASS ($MODE)"

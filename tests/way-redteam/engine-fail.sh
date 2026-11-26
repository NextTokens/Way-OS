#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The engine sweep must fail when one of its hostile groups fails. Runs run-rt.sh engine with
# one group's child made to fail (WL_RT_ENGINE_FAIL) and requires: the run fails, with run-vm.sh's
# own FAIL on that group's failure line and for no other reason (tools/run-vm-verdict.sh), the
# battery names the group, and the completion line the outside judge accepts is absent.
# Takes the variables of run-rt.sh; uses scratch and a guest name of its own.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
SCRATCH=${WL_RT_ENGINE_FAIL_SCRATCH:-$WL/local/tmp/way-redteam-engine-fail}
mkdir -p "$SCRATCH"
group=${WL_RT_ENGINE_FAIL:-engine/run-edges}
log=$SCRATCH/run.log
# The run's record of reasons, named here; run-rt.sh passes it on to run-vm.sh.
WL_VM_RECORD=$SCRATCH/record
export WL_VM_RECORD
rm -f "$WL_VM_RECORD"
status=0
WL_RT_ENGINE_FAIL=$group WL_RT_NAME=way-redteam-engine-fail \
    WL_RT_SCRATCH=$SCRATCH/first WL_RT_RT_SCRATCH=$SCRATCH/rt \
    sh "$WL/tests/way-redteam/run-rt.sh" engine > "$log" 2>&1 || status=$?
tr -d '\r' < "$log" > "$log.lines"
fail() { echo "engine-fail: FAIL $*" >&2; exit 1; }
[ "$status" -ne 0 ] || fail "the sweep passed with $group failing"
# run-vm.sh's own FAIL (run-rt.sh ends with its output), for this reason and no other: a failing
# status alone, or a failed console copy beside the reason, is no failure as expected.
. "$WL/tools/run-reasons.sh"
. "$WL/tools/run-vm-verdict.sh"
run_vm_failed_for "$log" "$status" judge.log.marker judge.test-status ||
    fail "run-vm.sh did not fail the run on the battery's failure markers and the test's status alone: $run_vm_why"
grep -q "^WAY-RT-FAILED \[$group\] .*failure injected by RT_ENGINE_FAIL" "$log.lines" ||
    fail "the injected failure of $group was not reported"
grep -q "^WAY-RT-FAILED \[$group\] .*child ended with status" "$log.lines" ||
    fail "the parent did not report $group's child status"
grep -q '^WAY-RT-FAILED \[engine\] .*engine attack group failed' "$log.lines" ||
    fail 'the group failure was not reported'
! grep -q '^WAY-RT ok \[engine\] engine attack group done$' "$log.lines" ||
    fail 'the completion line was printed after a failed group'
echo "engine-fail: PASS (a failing $group fails the sweep and withholds its completion line)"

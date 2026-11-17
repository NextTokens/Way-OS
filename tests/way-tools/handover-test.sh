#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host-side test of the hand-over program's own printing (tools/guest/handover.c built with
# -DWAY_HANDOVER_SELFTEST): the kernel log is a pipe that gives one record a read, as
# /dev/kmsg does, and the console is a file. No guest.
#
# What it shows: every record is printed once and in order, also when many more arrive while
# the log is being printed (a healthy burst of late kernel records must never fail a run or
# go unjudged); the end line names the last record, the test's exit status and what follows;
# and the program writes nothing into the kernel log, whose writes the kernel rate-limits.
#
# Usage: sh tests/way-tools/handover-test.sh
#   WL_TOOLS_TEST_SCRATCH  scratch folder (default local/tmp/way-tools-test)
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
SCRATCH=${WL_TOOLS_TEST_SCRATCH:-$WL/local/tmp/way-tools-test}/handover
mkdir -p "$SCRATCH"
export TMPDIR="$SCRATCH"
fail() { echo "handover-test: FAIL $*" >&2; exit 1; }
cc -O2 -Wall -Wextra -Werror -DWAY_HANDOVER_SELFTEST -o "$SCRATCH/selftest" "$WL/tools/guest/handover.c" ||
    fail "tools/guest/handover.c does not build for the host"
cc -static -O2 -Wall -Wextra -Werror -o "$SCRATCH/handover" "$WL/tools/guest/handover.c" ||
    fail "tools/guest/handover.c does not build as the guest's static program"
# The rate limit of /dev/kmsg cannot lose what is never written there.
if grep -n 'write(kmsg' "$WL/tools/guest/handover.c"; then
    fail "the hand-over writes into the kernel log"
fi
checks=0
# run <name> <records> <late> <status> <none|console>: the console of one hand-over.
run() {
    "$SCRATCH/selftest" "$2" "$3" "$4" "$5" > "$SCRATCH/$1.console" || fail "$1: the program failed"
    if [ "$5" = console ] && [ "$1" != endless ]; then
        # What the kernel says on its way down, which this test has no kernel to say.
        printf '%s\n' "[    9.000000] ACPI: PM: Preparing to enter system sleep state S5" "[    9.000001] reboot: Power down" >> "$SCRATCH/$1.console"
    fi
}
# printed <name> <at least>: the records on that console are 0 to the one the end line names,
# each once and in order, and at least that many. (Records that arrive after the end line are
# not this program's to print: on a real console the kernel shows them itself.)
printed() {
    sed -n 's/^[0-9]*,\([0-9]*\),[0-9]*,-;.*/\1/p' "$SCRATCH/$1.console" > "$SCRATCH/$1.seen"
    named=$(sed -n 's/^WAY-KMSG-END [0-9a-f]\{64\} last=\([0-9]*\) .*/\1/p' "$SCRATCH/$1.console")
    [ -n "$named" ] || fail "$1: no end line that names a last record"
    seq 0 "$named" > "$SCRATCH/$1.want"
    cmp -s "$SCRATCH/$1.seen" "$SCRATCH/$1.want" ||
        fail "$1: the records printed are not 0 to $named, each once and in order ($(wc -l < "$SCRATCH/$1.seen") lines)"
    [ "$named" -ge $(($2 - 1)) ] || fail "$1: only records up to $named were handed over, of at least $2 that the log held"
}
# judged <pass|fail> <name> <console|none>
judged() {
    got=pass
    sh "$WL/tools/judge-boot.sh" --name "$2" --console "$SCRATCH/$2.console" --handover "$3" > "$SCRATCH/$2.judge" 2>&1 || got=fail
    [ "$got" = "$1" ] || fail "$2: judged $got, expected $1: $(head -n 3 "$SCRATCH/$2.judge")"
    checks=$((checks + 1))
}
run plain 200 0 0 console
printed plain 200
judged pass plain console
# Ten late records made the end line vanish once; here come many times that, one every 200
# microseconds while the log is printed, and three times over to meet different moments.
for burst in 1 2 3; do
    run burst$burst 50 250 0 console
    printed burst$burst 51
    late=$(($(wc -l < "$SCRATCH/burst$burst.seen") - 50))
    [ "$late" -gt 0 ] || fail "burst$burst: no late record met the hand-over"
    judged pass burst$burst console
done
run failed 20 5 5 console
grep -q ' status=5 tail=console$' "$SCRATCH/failed.console" || fail "the end line does not carry the test's exit status"
judged fail failed console
grep -q "exit status, as the hand-over saw it, was 5" "$SCRATCH/failed.judge" || fail "a failed test was failed for another reason"
run trusted 20 5 0 shutdown
grep -q ' status=0 tail=shutdown$' "$SCRATCH/trusted.console" || fail "the end line does not say that the normal shutdown follows"
printf '%s\n' "[    9.000000] ACPI: PM: Preparing to enter system sleep state S5" "[    9.000001] reboot: Power down" >> "$SCRATCH/trusted.console"
judged pass trusted shutdown
judged fail trusted console
# A record's text cannot be taken for the console's structure: every tenth record of the log
# is a program's with a kernel-shaped time stamp in it, and none is printed with a "[".
grep -q '^13,3,3000,-;\\x5b    1.000000\] data that a program wrote, record 3$' "$SCRATCH/plain.console" ||
    fail "a record with a \"[\" is not printed with it escaped"
! sed -n '/^WAY-KMSG-BEGIN$/,/^WAY-KMSG-END /p' "$SCRATCH/plain.console" | grep -v '^WAY-' | grep -q '\[' ||
    fail "a printed record holds a \"[\""
# A log that never stops growing: the hand-over gives up after its bound and says so; the
# judge fails the run on that line. (The bound is small here; a guest's is 100000 rounds.)
cc -O2 -Wall -Wextra -Werror -DWAY_HANDOVER_SELFTEST -DWAY_HANDOVER_ROUNDS=40 -o "$SCRATCH/selftest-bounded" "$WL/tools/guest/handover.c"
"$SCRATCH/selftest-bounded" 10 -1 0 console > "$SCRATCH/endless.console" 2> /dev/null || true
grep -q '^WAY-INIT FAILED the kernel log never stopped growing' "$SCRATCH/endless.console" || fail "a log that never stopped growing was handed over without a word"
printf '%s\n' "[    9.000000] ACPI: PM: Preparing to enter system sleep state S5" "[    9.000001] reboot: Power down" >> "$SCRATCH/endless.console"
judged fail endless console
# The instance's wrapper passes the payload's output on itself: a failure line that a payload
# prints last, just before it exits 0, is on the console when the wrapper goes on, whatever
# else is slow. (A separate forwarder, frozen before it had drained its pipe, lost it.)
"$SCRATCH/selftest" forward 'echo first; i=0; while [ $i -lt 2000 ]; do echo "line $i of a payload that prints much"; i=$((i + 1)); done; echo "WAY-PAYLOAD FAILED the last line of a payload that exits 0"; exit 0' > "$SCRATCH/forward.console"
[ "$(tail -n 2 "$SCRATCH/forward.console" | head -n 1)" = "WAY-PAYLOAD FAILED the last line of a payload that exits 0" ] ||
    fail "a payload's last line was not passed on before its exit status was reported"
[ "$(grep -c '^line ' "$SCRATCH/forward.console")" = 2000 ] || fail "lines of the payload's output were lost"
"$SCRATCH/selftest" forward '(sleep 0.3; echo "WAY-PAYLOAD FAILED said by what the payload left running") & echo "the payload ends"; exit 3' > "$SCRATCH/leftover.console"
grep -q '^WAY-TEST exit=3$' "$SCRATCH/leftover.console" || fail "the payload's exit status was not reported"
checks=$((checks + 2))
# The check that everything else is stopped, on control group trees made of plain files
# (no process is signalled here). Anything that cannot be read is a failure, never "empty".
tree() {
    rm -rf "$SCRATCH/tree"
    mkdir -p "$SCRATCH/tree/mine" "$SCRATCH/tree/init.scope" "$SCRATCH/tree/system.slice"
    : > "$SCRATCH/tree/cgroup.procs"
    for group in init.scope system.slice; do
        printf 'populated 1\nfrozen %s\n' "${1:-1}" > "$SCRATCH/tree/$group/cgroup.events"
        : > "$SCRATCH/tree/$group/cgroup.freeze"
    done
}
stopped() { "$SCRATCH/selftest" stopped "$SCRATCH/tree" "${1:-any}"; }
tree
[ "$(stopped)" = stopped ] || fail "a tree whose groups are all frozen is not taken for stopped"
[ "$(stopped real)" = "not opened" ] || fail "a directory that is not the control group file system was taken for it"
tree 0
[ "$(stopped)" = "not stopped" ] || fail "a group that is not frozen was taken for stopped"
tree
rm "$SCRATCH/tree/system.slice/cgroup.events"
[ "$(stopped)" = "not stopped" ] || fail "a group whose state cannot be read was taken for stopped"
tree
rm "$SCRATCH/tree/cgroup.procs"
[ "$(stopped)" = "not stopped" ] || fail "a tree whose own process list cannot be read was taken for empty"
tree
sleep 30 &
runner=$!
echo "$runner" > "$SCRATCH/tree/cgroup.procs"
[ "$(stopped)" = "not stopped" ] || { kill "$runner"; fail "a running process in the tree's root was taken for stopped"; }
kill -STOP "$runner"
sleep 0.2
[ "$(stopped)" = stopped ] || { kill -KILL "$runner"; fail "a stopped process in the tree's root was not taken for stopped"; }
kill -KILL "$runner"
# The wait for the freeze takes as long as it takes, and says how long: here the groups say
# "frozen" only after a second and a half (a busy guest), which a wait of a fixed five seconds
# in fifty-millisecond steps would have met too, and a guest slower than that would not.
tree 0
rmdir "$SCRATCH/tree/mine"
(sleep 1.5; for group in init.scope system.slice; do printf 'populated 1\nfrozen 1\n' > "$SCRATCH/tree/$group/cgroup.events"; done) &
"$SCRATCH/selftest" stop "$SCRATCH/tree" > "$SCRATCH/stop.console" || fail "the wait gave up on groups that froze after a while: $(cat "$SCRATCH/stop.console")"
grep -q '^WAY-HANDOVER everything else stopped after [0-9]* ms$' "$SCRATCH/stop.console" || fail "the time the stop took is not said"
grep -q '^1$' "$SCRATCH/tree/init.scope/cgroup.freeze" || fail "the system manager's group was not asked to freeze"
checks=$((checks + 8))
echo "handover-test: PASS ($checks checks; late records that arrive while the log is printed are printed with it: $late of the last burst)"

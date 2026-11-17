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
# printed <name> <count>: the records on that console are 0 to count-1, each once, in order.
printed() {
    sed -n 's/^[0-9]*,\([0-9]*\),[0-9]*,-;.*/\1/p' "$SCRATCH/$1.console" > "$SCRATCH/$1.seen"
    seq 0 $(($2 - 1)) > "$SCRATCH/$1.want"
    cmp -s "$SCRATCH/$1.seen" "$SCRATCH/$1.want" ||
        fail "$1: the records printed are not 0 to $(($2 - 1)), each once and in order ($(wc -l < "$SCRATCH/$1.seen") lines)"
    grep -q "^WAY-KMSG-END [0-9a-f]\{64\} last=$(($2 - 1)) " "$SCRATCH/$1.console" || fail "$1: the end line does not name record $(($2 - 1)) as the last"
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
    printed burst$burst 300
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
echo "handover-test: PASS ($checks hand-overs judged; bursts of 250 late records printed whole)"

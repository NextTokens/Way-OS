#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host-side test of the hand-over program's own printing (tools/guest/handover.c built with
# -DWAY_HANDOVER_SELFTEST): the kernel log is a sequenced-packet Unix socket that gives one
# record a read, as /dev/kmsg does, and the console is a file. No guest.
#
# What it shows: every record is printed once and in order, also when many more arrive while
# the log is being printed (a healthy burst of late kernel records must never fail a run or
# go unjudged); the end line names the last record, the test's exit status and what follows;
# the program writes one record into the kernel log and no more (the kernel rate-limits such
# writes); a payload's output is passed on byte for byte, whatever the bytes and however the
# writes fall, and output that cannot be written is not a pass.
#
# Usage: sh tests/way-tools/handover-test.sh
#   WL_TOOLS_TEST_SCRATCH  scratch folder (default: a new folder under local/tmp)
set -eu
reported_fail=0
on_exit() {
    if [ "$1" -ne 0 ] && [ "$reported_fail" -eq 0 ]; then
        printf 'handover-test: FAIL stopped at an unchecked step (scratch: %s)\n' "${SCRATCH:-not-created}" >&2
    fi
}
trap 'on_exit $?' EXIT
trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
if [ -n "${WL_TOOLS_TEST_SCRATCH:-}" ]; then
    SCRATCH=$WL_TOOLS_TEST_SCRATCH/handover
    mkdir -p "$SCRATCH"
    OWN_SCRATCH=0
else
    mkdir -p "$WL/local/tmp"
    SCRATCH=$(mktemp -d "$WL/local/tmp/handover-test.XXXXXX")
    OWN_SCRATCH=1
fi
export TMPDIR="$SCRATCH"
# Generous limit against hanging (~14x the slowest 2 s quiesce that waits out its tries).
SELFTEST_TIMEOUT=30
# Above the program's 60 s stop bound, so its give-up line is reported.
STOP_TIMEOUT=90
runner=""
fail() {
    if [ -n "${runner:-}" ]; then
        kill -KILL "$runner" 2>/dev/null || true
    fi
    reported_fail=1
    echo "handover-test: FAIL $* (scratch: $SCRATCH)" >&2
    exit 1
}
# selftest_fail <case> <status> <stderr file> [limit s]: report a self-test failure with its
# exit status and error stream; status 2 is the self-test's own setup failure, never a verdict
# on the program; status 124 is the time limit against hanging.
selftest_fail() {
    err=$(tr '\n' ' ' < "$3" | sed 's/ *$//')
    if [ "$2" -eq 124 ] && [ -n "${4:-}" ]; then
        fail "$1: did not end within $4 s (exit $2${err:+; stderr: $err})"
    fi
    if [ "$2" -eq 2 ]; then
        fail "$1: self-test setup failed (exit $2${err:+; stderr: $err})"
    fi
    fail "$1: self-test failed (exit $2${err:+; stderr: $err})"
}
# WL_HANDOVER_SOURCE: another copy of the program to test (a case shown to fail with its guard
# taken out of a copy); the checks of the program's own text read tools/guest/handover.c.
SOURCE=${WL_HANDOVER_SOURCE:-$WL/tools/guest/handover.c}
cc -O2 -Wall -Wextra -Werror -DWAY_HANDOVER_SELFTEST -o "$SCRATCH/selftest" "$SOURCE" ||
    fail "tools/guest/handover.c does not build for the host"
cc -static -O2 -Wall -Wextra -Werror -o "$SCRATCH/handover" "$SOURCE" ||
    fail "tools/guest/handover.c does not build as the guest's static program"
# The kernel limits writes into /dev/kmsg to ten in five seconds a descriptor: the hand-over
# writes one record, its proof that the console is open, and nothing else.
[ "$(grep -c 'write(kmsg' "$WL/tools/guest/handover.c")" = 1 ] && grep -q 'write(kmsg_out, record, (size_t)length) != length' "$WL/tools/guest/handover.c" ||
    fail "the hand-over writes into the kernel log elsewhere than its one record"
checks=0
# run <name> <records> <late> <status> <none|console>: the console of one hand-over.
run() {
    rc=0
    timeout "$SELFTEST_TIMEOUT" "$SCRATCH/selftest" "$2" "$3" "$4" "$5" > "$SCRATCH/$1.console" 2> "$SCRATCH/$1.stderr" || rc=$?
    [ "$rc" -eq 0 ] || selftest_fail "$1" "$rc" "$SCRATCH/$1.stderr" "$SELFTEST_TIMEOUT"
    if [ "$5" = console ] && [ "$1" != endless ]; then
        # What the kernel says on its way down, which this test has no kernel to say.
        printf '%s\n' "[    9.000001] reboot: Power down" >> "$SCRATCH/$1.console"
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
    if grep -q 'stand-in full' "$SCRATCH/burst$burst.stderr"; then
        fail "burst$burst: $(tr '\n' ' ' < "$SCRATCH/burst$burst.stderr")"
    fi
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
printf '%s\n' "[    9.000001] reboot: Power down" >> "$SCRATCH/trusted.console"
judged pass trusted shutdown
judged fail trusted console
# A record's text cannot be taken for the console's structure: every tenth record of the log
# is a program's with a kernel-shaped time stamp in it, and none is printed with a "[".
grep -q '^13,3,3000,-;\\x5b    1.000000\] data that a program wrote, record 3$' "$SCRATCH/plain.console" ||
    fail "a record with a \"[\" is not printed with it escaped"
! sed -n '/^WAY-KMSG-BEGIN$/,/^WAY-KMSG-END /p' "$SCRATCH/plain.console" | grep -v '^WAY-' | grep -v 'WAY-HANDOVER console open' | grep -q '\[' ||
    fail "a printed record holds a \"[\""
# A log that never stops growing: the hand-over gives up after its bound and says so; the
# judge fails the run on that line. (The bound is small here; a guest's is 100000 rounds.)
cc -O2 -Wall -Wextra -Werror -DWAY_HANDOVER_SELFTEST -DWAY_HANDOVER_ROUNDS=40 -o "$SCRATCH/selftest-bounded" "$SOURCE" ||
    fail "tools/guest/handover.c does not build for the host (bounded)"
rc=0
timeout "$SELFTEST_TIMEOUT" "$SCRATCH/selftest-bounded" 10 -1 0 console > "$SCRATCH/endless.console" 2> "$SCRATCH/endless.stderr" || rc=$?
[ "$rc" -eq 0 ] || selftest_fail endless "$rc" "$SCRATCH/endless.stderr" "$SELFTEST_TIMEOUT"
grep -q '^WAY-INIT FAILED the kernel log never stopped growing' "$SCRATCH/endless.console" || fail "a log that never stopped growing was handed over without a word"
printf '%s\n' "[    9.000001] reboot: Power down" >> "$SCRATCH/endless.console"
judged fail endless console
# The instance's wrapper passes the payload's output on itself: a failure line that a payload
# prints last, just before it exits 0, is on the console when the wrapper goes on, whatever
# else is slow. (A separate forwarder, frozen before it had drained its pipe, lost it.)
run_forward() {
    rc=0
    timeout "$SELFTEST_TIMEOUT" "$SCRATCH/selftest" forward "$2" > "$SCRATCH/$1.console" 2> "$SCRATCH/$1.stderr" || rc=$?
    [ "$rc" -eq 0 ] || selftest_fail "forward $1" "$rc" "$SCRATCH/$1.stderr" "$SELFTEST_TIMEOUT"
}
run_forward forward 'echo first; i=0; while [ $i -lt 2000 ]; do echo "line $i of a payload that prints much"; i=$((i + 1)); done; echo "WAY-PAYLOAD FAILED the last line of a payload that exits 0"; exit 0'
[ "$(tail -n 2 "$SCRATCH/forward.console" | head -n 1)" = "WAY-PAYLOAD FAILED the last line of a payload that exits 0" ] ||
    fail "a payload's last line was not passed on before its exit status was reported"
[ "$(grep -c '^line ' "$SCRATCH/forward.console")" = 2000 ] || fail "lines of the payload's output were lost"
run_forward leftover '(sleep 0.3; echo "WAY-PAYLOAD FAILED said by what the payload left running") & echo "the payload ends"; exit 3'
grep -q '^WAY-TEST exit=3$' "$SCRATCH/leftover.console" || fail "the payload's exit status was not reported"
checks=$((checks + 2))
# The payload's output is passed on byte for byte. (It was once handed on as a C string: a
# NUL byte in it hid everything up to the end of that read, a failure line included.)
#   A failure line after a NUL byte: the bytes are the payload's, and the judge finds the line.
printf 'ok\n\000WAY-SUITE FAILED after a NUL\nWAY-TEST exit=0\n' > "$SCRATCH/nul.want"
run_forward nul "printf 'ok\\n\\000WAY-SUITE FAILED after a NUL\\n'"
cmp -s "$SCRATCH/nul.console" "$SCRATCH/nul.want" || fail "a NUL byte and what followed it were not passed on as they came ($(wc -c < "$SCRATCH/nul.console") bytes of $(wc -c < "$SCRATCH/nul.want"))"
sh "$WL/tools/judge-log.sh" --console "$SCRATCH/nul.console" > "$SCRATCH/nul.judge" 2>&1 && fail "the judge did not find a failure line that follows a NUL byte"
grep -q -x 'marker: WAY-SUITE FAILED after a NUL' "$SCRATCH/nul.judge" || fail "the failure line after a NUL was not named as a marker"
#   A failure line in the middle of a megabyte, on a console that takes it slowly and would
#   block: every write is continued until all of it is written.
burst='head -c 524288 /dev/zero | tr "\000" x; printf "\nWAY-SUITE FAILED in the middle of a burst\n"; head -c 524288 /dev/zero | tr "\000" y; echo'
{ sh -c "$burst"; echo "WAY-TEST exit=0"; } > "$SCRATCH/burst.want"
{
    rc=0
    WAY_SELFTEST_NONBLOCK=1 WAY_SELFTEST_COPY="$SCRATCH/burst.copy" timeout "$SELFTEST_TIMEOUT" "$SCRATCH/selftest" forward "$burst" 2> "$SCRATCH/burst.stderr" || rc=$?
    echo "$rc" > "$SCRATCH/burst.rc"
} | { sleep 0.4; cat; } > "$SCRATCH/burst.console"
rc=$(cat "$SCRATCH/burst.rc")
[ "$rc" -eq 0 ] || selftest_fail "forward burst" "$rc" "$SCRATCH/burst.stderr" "$SELFTEST_TIMEOUT"
cmp -s "$SCRATCH/burst.console" "$SCRATCH/burst.want" || fail "a megabyte of output was not passed on whole ($(wc -c < "$SCRATCH/burst.console") bytes of $(wc -c < "$SCRATCH/burst.want"))"
grep -a -q -x 'WAY-SUITE FAILED in the middle of a burst' "$SCRATCH/burst.console" || fail "a failure line in the middle of a burst was lost"
sh -c "$burst" | cmp -s - "$SCRATCH/burst.copy" || fail "the results' copy of the output is not what the payload wrote"
#   A failure line that the payload wrote in two writes.
run_forward split 'printf "WAY-SUI"; sleep 0.3; printf "TE FAILED split across two writes\n"'
grep -q -x 'WAY-SUITE FAILED split across two writes' "$SCRATCH/split.console" || fail "a failure line split across two writes was not passed on whole"
#   Output that cannot be written is no pass: the status is 125 where it was 0.
rc=0; out=$(WAY_SELFTEST_CONSOLE=/dev/full timeout "$SELFTEST_TIMEOUT" "$SCRATCH/selftest" forward 'echo a line nobody will see' 2> "$SCRATCH/full-ok.stderr") || rc=$?
[ "$rc" -eq 0 ] || selftest_fail "forward full-ok" "$rc" "$SCRATCH/full-ok.stderr" "$SELFTEST_TIMEOUT"
[ "$out" = "WAY-TEST exit=125" ] ||
    fail "a console that cannot be written to left the payload's status at 0"
rc=0; out=$(WAY_SELFTEST_CONSOLE=/dev/full timeout "$SELFTEST_TIMEOUT" "$SCRATCH/selftest" forward 'echo a line nobody will see; exit 3' 2> "$SCRATCH/full-err.stderr") || rc=$?
[ "$rc" -eq 0 ] || selftest_fail "forward full-err" "$rc" "$SCRATCH/full-err.stderr" "$SELFTEST_TIMEOUT"
[ "$out" = "WAY-TEST exit=3" ] ||
    fail "a console that cannot be written to changed a status that was not 0"
rc=0; out=$(WAY_SELFTEST_COPY=/dev/full timeout "$SELFTEST_TIMEOUT" "$SCRATCH/selftest" forward 'echo a line' 2> "$SCRATCH/full-copy.stderr") || rc=$?
[ "$rc" -eq 0 ] || selftest_fail "forward full-copy" "$rc" "$SCRATCH/full-copy.stderr" "$SELFTEST_TIMEOUT"
[ "$(printf '%s\n' "$out" | tail -n 1)" = "WAY-TEST exit=125" ] ||
    fail "a copy of the output that cannot be written left the payload's status at 0"
rc=0
WAY_SELFTEST_LOST=1 timeout "$SELFTEST_TIMEOUT" "$SCRATCH/selftest" 20 0 0 console > "$SCRATCH/lost.console" 2> "$SCRATCH/lost.stderr" || rc=$?
[ "$rc" -eq 0 ] || selftest_fail lost "$rc" "$SCRATCH/lost.stderr" "$SELFTEST_TIMEOUT"
printf '%s\n' "[    9.000001] reboot: Power down" >> "$SCRATCH/lost.console"
grep -q ' status=125 tail=console$' "$SCRATCH/lost.console" && grep -q '^WAY-INIT FAILED output could not be written' "$SCRATCH/lost.console" ||
    fail "lost output is not in the end line's status and in a failure line"
judged fail lost console
checks=$((checks + 7))
# The console is opened for the kernel's warnings, and the hand-over's own record shows it.
grep -q '^\[    9.000000\] WAY-HANDOVER console open [0-9a-f]\{16\}$' "$SCRATCH/plain.console" || fail "the hand-over's own record is not on the console"
grep -v 'WAY-HANDOVER console open' "$SCRATCH/plain.console" > "$SCRATCH/closed.console"
judged fail closed console
grep -q "not shown open for the kernel's warnings" "$SCRATCH/closed.judge" || fail "a console without the hand-over's record was failed for another reason"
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
stopped() {
    rc=0
    stopped_got=$(timeout "$SELFTEST_TIMEOUT" "$SCRATCH/selftest" stopped "$SCRATCH/tree" "${1:-any}" 2> "$SCRATCH/stopped.stderr") || rc=$?
    [ "$rc" -eq 0 ] || selftest_fail "stopped ${1:-any}" "$rc" "$SCRATCH/stopped.stderr" "$SELFTEST_TIMEOUT"
}
tree
stopped; [ "$stopped_got" = stopped ] || fail "a tree whose groups are all frozen is not taken for stopped"
stopped real; [ "$stopped_got" = "not opened" ] || fail "a directory that is not the control group file system was taken for it"
tree 0
stopped; [ "$stopped_got" = "not stopped" ] || fail "a group that is not frozen was taken for stopped"
tree
rm "$SCRATCH/tree/system.slice/cgroup.events"
stopped; [ "$stopped_got" = "not stopped" ] || fail "a group whose state cannot be read was taken for stopped"
tree
rm "$SCRATCH/tree/cgroup.procs"
stopped; [ "$stopped_got" = "not stopped" ] || fail "a tree whose own process list cannot be read was taken for empty"
tree
sleep 30 &
runner=$!
echo "$runner" > "$SCRATCH/tree/cgroup.procs"
stopped; [ "$stopped_got" = "not stopped" ] || fail "a running process in the tree's root was taken for stopped"
kill -STOP "$runner"
sleep 0.2
stopped; [ "$stopped_got" = stopped ] || fail "a stopped process in the tree's root was not taken for stopped"
kill -KILL "$runner" 2>/dev/null || true
wait "$runner" 2>/dev/null || true
runner=""
# The wait for the freeze takes as long as it takes, and says how long: here the groups say
# "frozen" only after a second and a half (a busy guest), which a wait of a fixed five seconds
# in fifty-millisecond steps would have met too, and a guest slower than that would not.
tree 0
rmdir "$SCRATCH/tree/mine"
(sleep 1.5; for group in init.scope system.slice; do printf 'populated 1\nfrozen 1\n' > "$SCRATCH/tree/$group/cgroup.events"; done) &
freezer=$!
rc=0
timeout "$STOP_TIMEOUT" "$SCRATCH/selftest" stop "$SCRATCH/tree" > "$SCRATCH/stop.console" 2> "$SCRATCH/stop.stderr" || rc=$?
if [ "$rc" -ne 0 ]; then
    [ "$rc" -ne 2 ] && [ "$rc" -ne 124 ] || selftest_fail stop "$rc" "$SCRATCH/stop.stderr" "$STOP_TIMEOUT"
    err=$(tr '\n' ' ' < "$SCRATCH/stop.stderr" | sed 's/ *$//')
    fail "the wait gave up on groups that froze after a while (exit $rc${err:+; stderr: $err}): $(cat "$SCRATCH/stop.console")"
fi
wait "$freezer" 2>/dev/null || true
grep -q '^WAY-HANDOVER everything else stopped after [0-9]* ms$' "$SCRATCH/stop.console" || fail "the time the stop took is not said"
grep -q '^1$' "$SCRATCH/tree/init.scope/cgroup.freeze" || fail "the system manager's group was not asked to freeze"
checks=$((checks + 8))

# The quiesce before the power-off (quiesce_in): every file system on a disk is frozen, the
# newest mount first, and then every disk must be idle. Here on a mounts list and a folder of
# disks planted in scratch; the self-test's freeze says "WAY-FREEZE <target>" and fails with the
# errno WAY_SELFTEST_FREEZE names for that target's last part.
Q="$SCRATCH/quiesce fixture"
Q_MOUNTS=$(printf '%s' "$Q" | sed 's/ /\\040/g')
rm -rf "$Q"
mkdir -p "$Q/m/root" "$Q/m/with space" "$Q/m/efi" "$Q/m/results" "$Q/disks/vda" "$Q/disks/vdb"
: > "$Q/m/hosts"
printf '0 0\n' > "$Q/disks/vda/inflight"
printf '       0        0\n' > "$Q/disks/vdb/inflight"
printf '%s\n' "/dev/vda1 $Q_MOUNTS/m/root ext4 rw 0 0" "proc /proc proc rw 0 0" "/dev/vda15 $Q_MOUNTS/m/efi vfat rw 0 0" \
    "tmpfs $Q_MOUNTS/m/tmp tmpfs rw 0 0" "/dev/vdb $Q_MOUNTS/m/with\040space ext4 rw 0 0" "/dev/vda1 $Q_MOUNTS/m/hosts ext4 rw 0 0" \
    "/dev/vdc $Q_MOUNTS/m/results ext4 rw 0 0" > "$Q/mounts"
# quiesce <name> <tries> [mounts] [disks]: the console of one quiesce, in $Q/<name>.console.
quiesce() {
    rc=0
    timeout "$SELFTEST_TIMEOUT" "$SCRATCH/selftest" quiesce "${3:-$Q/mounts}" "${4:-$Q/disks}" "$2" > "$Q/$1.console" 2> "$Q/$1.stderr" || rc=$?
    [ "$rc" -eq 0 ] || selftest_fail "quiesce $1" "$rc" "$Q/$1.stderr" "$SELFTEST_TIMEOUT"
}
quiet() { ! grep -q '^WAY-INIT FAILED' "$Q/$1.console" || fail "$2: $(grep '^WAY-INIT FAILED' "$Q/$1.console" | head -n 1)"; }
said() { grep -q -F -- "$2" "$Q/$1.console" || fail "$3 (it said: $(grep -v '^WAY-FREEZE' "$Q/$1.console" | tr '\n' ' '))"; }
quiesce plain 200
quiet plain "a quiesce of healthy disks failed"
# Newest mount first (as an unmount goes), octal escapes undone, only sources on a disk, and a
# single file bind-mounted from a disk's file system skipped (it cannot be opened as a folder;
# its file system is frozen through its own mount).
printf 'WAY-FREEZE %s\n' "$Q/m/results" "$Q/m/with space" "$Q/m/efi" "$Q/m/root" > "$Q/plain.want"
grep '^WAY-FREEZE ' "$Q/plain.console" | cmp -s - "$Q/plain.want" ||
    fail "the file systems were not frozen newest first, by their unescaped names, those on disks alone: $(grep '^WAY-FREEZE ' "$Q/plain.console" | tr '\n' '|')"
# Refusals: EBUSY (frozen already through another mount) and EOPNOTSUPP (no freeze in the type)
# are accepted; any other is a failure line naming the file system.
WAY_SELFTEST_FREEZE="root=EBUSY efi=EOPNOTSUPP" quiesce accepted 200
quiet accepted "a file system frozen already, or one whose type has no freeze, failed the quiesce"
WAY_SELFTEST_FREEZE="results=EPERM" quiesce refused 200
said refused "WAY-INIT FAILED the file system at $Q/m/results could not be frozen before the power-off: Operation not permitted" \
    "a freeze refused for another reason than the two accepted ones was not a failure line"
[ "$(grep -c '^WAY-INIT FAILED' "$Q/refused.console")" = 1 ] || fail "a refused freeze failed more than its own file system"
printf '%s\n' "/dev/vdd $Q_MOUNTS/m/gone ext4 rw 0 0" > "$Q/mounts-gone"
quiesce gone 200 "$Q/mounts-gone"
said gone "WAY-INIT FAILED the file system at $Q/m/gone could not be frozen" "a mount point that cannot be opened (no such folder) was not a failure line"
# The mounts list unreadable, or longer than the quiesce can hold.
quiesce unread 200 "$Q/no-such-mounts"
said unread "WAY-INIT FAILED the mounts of the instance could not be read" "a mounts list that cannot be read was not a failure line"
i=0
while [ $i -lt 513 ]; do echo "/dev/vda1 $Q_MOUNTS/m/root ext4 rw 0 0"; i=$((i + 1)); done > "$Q/mounts-long"
quiesce long 200 "$Q/mounts-long"
said long "WAY-INIT FAILED not every file system of the instance could be listed" "a mounts list longer than the quiesce holds was not a failure line"
# The counts in flight: a disk gone away (no count) is skipped; a count that cannot be read, or
# does not read as two numbers, and a folder of disks that cannot be read are failure lines.
mkdir -p "$Q/disks/vdz"
quiesce away 200
quiet away "a disk that went away failed the quiesce"
rmdir "$Q/disks/vdz"
printf 'x\n' > "$Q/disks/vdb/inflight"
quiesce malformed 200
said malformed "WAY-INIT FAILED the disks' requests in flight could not be read" "a count in flight that is not two numbers was taken for an idle disk"
printf '0 0\n' > "$Q/disks/vdb/inflight"
if [ "$(id -u)" != 0 ]; then
    chmod 000 "$Q/disks/vdb/inflight"
    quiesce unreadable 200
    chmod 644 "$Q/disks/vdb/inflight"
    said unreadable "WAY-INIT FAILED the disks' requests in flight could not be read" "a count in flight that cannot be opened was taken for an idle disk"
    checks=$((checks + 1))
fi
quiesce nodisks 200 "$Q/mounts" "$Q/no-such-disks"
said nodisks "WAY-INIT FAILED the disks' requests in flight could not be read" "a folder of disks that cannot be read was taken for idle disks"
# A busy disk: waited for, within the bound; and one that stays busy fails at the bound.
printf '1 0\n' > "$Q/disks/vda/inflight"
(sleep 0.3; printf '0 0\n' > "$Q/disks/vda/inflight") &
quiesce settles 200
wait
quiet settles "a disk that went idle within the bound failed the quiesce"
printf '0 1\n' > "$Q/disks/vda/inflight"
started=$(date +%s%N)
quiesce busy 50
took=$(( ($(date +%s%N) - started) / 1000000 ))
said busy "WAY-INIT FAILED a disk still had requests in flight 0.50 seconds after the file systems were frozen" \
    "a disk still busy at the bound was not a failure line"
[ "$took" -ge 450 ] && [ "$took" -lt 3000 ] || fail "the wait for a busy disk took $took ms, not about the bound of 500"
checks=$((checks + 13))

# The search for the flush record (flush_record_seen), on files opened as the kernel log is:
# a file that ends is a failure line at once, not a wait without end; a log whose name was taken
# away or given to another file is still read, through the descriptor opened before the test.
F=$SCRATCH/flush
rm -rf "$F"
mkdir -p "$F"
MARK=way-handover-flush-0123456789abcdef
printf '5,0,0,-;one\n6,1,0,-;two\n' > "$F/ends"
started=$(date +%s%N)
rc=0
timeout 20 "$SCRATCH/selftest" flushsearch "$F/ends" "$MARK" keep > "$F/ends.console" 2> "$F/ends.stderr" || rc=$?
[ "$rc" -eq 0 ] || selftest_fail "flushsearch ends" "$rc" "$F/ends.stderr" 20
took=$(( ($(date +%s%N) - started) / 1000000 ))
grep -q "^WAY-INIT FAILED the hand-over's audit record that flushes the rate limiter did not reach the kernel log" "$F/ends.console" ||
    fail "a kernel log that is a file which ends was not a failure line: $(tr '\n' ' ' < "$F/ends.console")"
[ "$took" -lt 1000 ] || fail "the search in a file that ends took $took ms: it waited instead of ending"
for how in replace unlink; do
    printf '5,0,0,-;one\n13,1,0,-;audit: type=1107 msg=%s\n' "$MARK" > "$F/$how"
    rc=0
    timeout 20 "$SCRATCH/selftest" flushsearch "$F/$how" "$MARK" "$how" > "$F/$how.console" 2> "$F/$how.stderr" || rc=$?
    [ "$rc" -eq 0 ] || selftest_fail "flushsearch $how" "$rc" "$F/$how.stderr" 20
    grep -q '^WAY-HANDOVER flush record seen$' "$F/$how.console" ||
        fail "the flush record was not found through the descriptor once the log's name was ${how%e}ed: $(tr '\n' ' ' < "$F/$how.console")"
done
checks=$((checks + 3))
if [ "$OWN_SCRATCH" -eq 1 ]; then
    case $SCRATCH in
        "$WL"/local/tmp/handover-test.??????)
            tag=${SCRATCH#"$WL"/local/tmp/handover-test.}
            case $tag in
                */*|""|*..*) ;;
                *)
                    if [ -d "$WL/local/tmp/handover-test.$tag" ] && [ ! -L "$WL/local/tmp/handover-test.$tag" ]; then
                        rm -rf -- "$WL/local/tmp/handover-test.$tag"
                    fi
                    ;;
            esac
            ;;
    esac
fi
echo "handover-test: PASS ($checks checks; late records that arrive while the log is printed are printed with it: $late of the last burst)"

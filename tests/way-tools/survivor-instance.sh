#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Controls of the instance hand-over's output (review round 8, point 2): a payload leaves a
# writer behind that holds the payload's pipe, out of the payload's control group (which
# the hand-over kills when the payload ends), and prints a last line a second after the
# payload has exited.
#   done  the writer then exits. The run passes, and the console and results/output.log hold
#         the same payload lines, the writer's last line among them.
#   held  the writer then sleeps on, holding the pipe. The hand-over stops it; the pipe has
#         not reached its end, so the run fails (WAY-INIT FAILED ... pipe is still held);
#         the writer's last line is in both, too.
# Before this round the hand-over stopped reading 300 ms after the payload ended and wrote
# what it found after the stop to the console only: done lost the last line (the writer was
# stopped before it printed, or the line reached the console and not the file), and held
# passed.
#
# Usage: sh tests/way-tools/survivor-instance.sh
#   Boots the instance twice: run it in the heavy lane, after the instance kernel is built
#   (sh tools/kernel-variant.sh instance; nothing is built while the lane is held).
#   WL_TOOLS_TEST_SCRATCH  scratch folder (default local/tmp/way-tools-test)
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
SCRATCH=${WL_TOOLS_TEST_SCRATCH:-$WL/local/tmp/way-tools-test}/survivor-instance
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
fail() { echo "survivor-instance: FAIL $*" >&2; exit 1; }
. tools/kernel-out.sh
kernel_out instance
export WL_KERNEL_OUT
stamp=$(sh tools/kernel-variant.sh --stamp instance) ||
    fail "the instance kernel is not built or not current: build it first, outside the heavy lane: sh tools/kernel-variant.sh instance"
[ "$stamp" = "$(cat "$WL_KERNEL_OUT/.way-stamp" 2>/dev/null)" ] ||
    fail "the instance kernel is not built or not current: build it first, outside the heavy lane: sh tools/kernel-variant.sh instance"
for case in done held; do
    rm -rf "${SCRATCH:?}/${case:?}"
    mkdir -p "$SCRATCH/$case"
done
# The writer moves itself into the root control group, so the kill of the payload's group
# does not reach it; its standard output is the payload's pipe. The payload ends only once
# the writer has moved (else the kill of its group takes the writer too, and the pipe ends).
writer='echo $$ > /sys/fs/cgroup/cgroup.procs && touch /tmp/way-survivor-moved; sleep 1; echo "WAY-SURVIVOR last line, from a writer that outlived the payload"'
wait_moved='n=0; until [ -e /tmp/way-survivor-moved ]; do n=$((n + 1)); [ $n -lt 100 ] || { echo "WAY-SURVIVOR FAILED the writer did not leave the group"; exit 1; }; sleep 0.05; done'
printf '%s\n' '#!/bin/sh' "sh -c '$writer' &" "$wait_moved" 'echo "WAY-SURVIVOR first line, from the payload"' 'exit 0' > "$SCRATCH/done/run.sh"
printf '%s\n' '#!/bin/sh' "sh -c '$writer; exec sleep 1000' &" "$wait_moved" 'echo "WAY-SURVIVOR first line, from the payload"' 'exit 0' > "$SCRATCH/held/run.sh"

# guest <case>: boot it; the verdict in $verdict, the console in $log, the results in $results.
guest() {
    verdict=pass
    cp tools/instance/payloads/gate/bases "$SCRATCH/$1/bases"
    sh tools/instance/run-instance.sh "$SCRATCH/$1" > "$SCRATCH/$1.out" 2>&1 || verdict=fail
    log=$(sed -n 's/^run-instance: PASS in [0-9]*s (\(.*\), results in .*)$/\1/p; s/^run-instance: FAIL.*see \(.*\)$/\1/p' "$SCRATCH/$1.out" | head -n 1)
    [ -n "$log" ] || fail "$1: the runner gave no verdict: $(tail -n 3 "$SCRATCH/$1.out")"
    log_dir=$(dirname -- "$log" && echo .)
    log_dir=${log_dir%?}; log_dir=${log_dir%?}
    results=$log_dir/results
    echo "survivor-instance: $1 judged $verdict ($log)"
    tr -d '\r' < "$log" | grep -a -o 'WAY-SURVIVOR .*' > "$SCRATCH/$1.console" || true
    grep -a -o 'WAY-SURVIVOR .*' "$results/output.log" > "$SCRATCH/$1.file" 2>/dev/null || true
}
same() {
    grep -q 'last line, from a writer' "$SCRATCH/$1.console" || fail "$1: the writer's last line is not on the console"
    cmp -s "$SCRATCH/$1.console" "$SCRATCH/$1.file" ||
        fail "$1: the console and results/output.log do not hold the same payload lines: $(diff "$SCRATCH/$1.console" "$SCRATCH/$1.file" | head -n 4)"
    echo "survivor-instance: $1: the console and results/output.log hold the same $(wc -l < "$SCRATCH/$1.file") payload lines, the writer's last among them"
}
guest done
[ "$verdict" = pass ] || fail "done: a writer that ended after the payload failed the run: $(grep 'judge-boot\|run-instance' "$SCRATCH/done.out" | head -n 4)"
same done
guest held
[ "$verdict" = fail ] || fail "held: a writer that still held the payload's pipe after the stop passed the run"
grep -a -q "WAY-INIT FAILED the payload's output pipe is still held" "$log" ||
    fail "held failed for another reason: $(grep 'judge-boot' "$SCRATCH/held.out" | head -n 4)"
same held
echo "survivor-instance: PASS (done passed with the same bytes on the console and in output.log; held failed: the pipe was still held after the stop)"

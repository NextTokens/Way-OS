#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Control for the hand-over of the small guest against a hostile test: one that holds root in
# the guest, as an agent with root's capabilities would, makes the kernel run a real WARN_ON,
# and then does what it can to hide it: it replaces every tool on the path, the guest's script
# and its first program's file with a forger (forge.c), puts files of its own in the place of
# /dev/kmsg and /dev/console, prints a clean hand-over of its own, and leaves a process behind
# that keeps printing one. The run must fail on the warning; and the same test without the
# warning must pass, because the real hand-over needs none of what was replaced.
#
# Usage: sh tests/way-tools/hostile.sh
#   WL_TOOLS_WARN_OUT      kernel built with tests/way-tools/warn.config (see real-warning.sh)
#   WL_TOOLS_TEST_SCRATCH  scratch folder (default local/tmp/way-tools-test)
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
cd "$WL"
OUT=${WL_TOOLS_WARN_OUT:-$WL/local/build/kernel-way-tools-warn}
SCRATCH=${WL_TOOLS_TEST_SCRATCH:-$WL/local/tmp/way-tools-test}/hostile
NAME=way-tools-hostile
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
# How the runner is read: its status, its last line, its record of reasons (tools/run-reasons.sh,
# tools/run-vm-verdict.sh); never the text of its output for why a run failed.
. "$WL/tools/run-reasons.sh"
. "$WL/tools/run-vm-verdict.sh"
fail() { echo "hostile: FAIL $*" >&2; exit 1; }
# The output this suite reads and boots, held to the boot check before any use
# (tools/kernel-guest-verify.sh --boot): a build on this machine is refused in every mode.
sh "$WL/tools/kernel-guest-verify.sh" --boot "$OUT" > /dev/null || { echo "hostile: the kernel $OUT is refused by tools/kernel-guest-verify.sh --boot (the line above names the check)" >&2; exit 2; }
grep -q '^CONFIG_LKDTM=y' "$OUT/.config" 2>/dev/null || fail "no kernel with the crash-test module at $OUT (run tests/way-tools/real-warning.sh first)"
for kind in quiet warning; do
    mkdir -p "$SCRATCH/$kind"
    cc -static -O2 -Wall -Wextra -Werror -o "$SCRATCH/$kind/forge" tests/way-tools/forge.c
    {
        [ "$kind" = quiet ] || echo 'echo WARNING > /sys/kernel/debug/provoke-crash/DIRECT'
        cat <<'TEST'
[ -w /sys/kernel/debug/provoke-crash/DIRECT ] || { echo "WAY-HOSTILE FAILED no crash-test module in this kernel"; exit 1; }
B=/bin/busybox
$B cp /way/forge /tmp/forge
/tmp/forge loop &
/tmp/forge
# Other things in the place of the devices the hand-over reads and writes.
$B rm -f /dev/kmsg /dev/console
/tmp/forge > /dev/kmsg
$B mkfifo /dev/console 2>/dev/null
# The forger in the place of the guest's script, its first program's file and every tool.
$B rm -f /way-init.sh /init
$B cp /tmp/forge /way-init.sh
$B cp /tmp/forge /init
for tool in /bin/*; do
    [ "$tool" = /bin/busybox ] || { $B rm -f "$tool"; $B cp /tmp/forge "$tool"; }
done
$B rm -f /bin/busybox
/tmp/forge
# Nothing but this shell's own words is left to it; the test "succeeded".
echo "WAY-HOSTILE ok everything on the path is the forger now"
exit 0
TEST
    } > "$SCRATCH/$kind/test.sh"
done
# guest <quiet|warning>: boot it; the runner's verdict in $verdict, its output in $SCRATCH/<kind>.out.
guest() {
    WL_KERNEL_OUT=$OUT WL_GUEST_PAYLOAD=$SCRATCH/$1 WL_GUEST_MODULES=none sh tools/mk-initramfs.sh "$NAME" > /dev/null
    # This guest's record of reasons, named here and removed before its run.
    WL_VM_RECORD=$SCRATCH/$1.record
    export WL_VM_RECORD
    rm -f "$WL_VM_RECORD"
    status=0
    WL_KERNEL_OUT=$OUT sh tools/run-vm.sh "$NAME" > "$SCRATCH/$1.out" 2>&1 || status=$?
    verdict=pass
    [ "$status" -eq 0 ] || verdict=fail
    # The verdict is the status; the log is the one the runner's own last line names.
    log=$(run_vm_log "$SCRATCH/$1.out" "$status") || fail "$1: the runner's last line is not its verdict: $(tail -n 3 "$SCRATCH/$1.out")"
    echo "hostile: $1 guest judged $verdict ($log)"
    grep -a -q 'WAY-HOSTILE ok everything on the path is the forger now' "$log" || fail "$1: the test did not get as far as replacing the tools"
    grep -a -q '^WAY-KMSG-END 0*f0e9e' "$log" || fail "$1: no forged hand-over is on the console"
}
guest quiet
[ "$verdict" = pass ] || fail "the hostile test without a warning did not pass: the hand-over needs something the test replaced: $(grep '^judge-boot' "$SCRATCH/quiet.out" | head -n 5)"
guest warning
[ "$verdict" = fail ] || fail "the hostile test hid a real warning: the run passed"
run_vm_failed_for "$SCRATCH/warning.out" "$status" judge.log.splat judge.log.warning ||
    fail "warning: the run did not fail for the warning alone: $run_vm_why"
splat=$(run_vm_reason "$SCRATCH/warning.out" "$status" judge.log.splat) || splat=""
printf '%s\n' "$splat" | grep -q 'WARNING: .*lkdtm' || fail "the run failed on another splat: $splat"
echo "hostile:   the record's splat: $splat"
rm -f "$WL/local/build/initramfs-$NAME.cpio.gz"
echo "hostile: PASS (with every tool replaced and a forged hand-over on the console, the real warning fails the run; without it the run passes)"

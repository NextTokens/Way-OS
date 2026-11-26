#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Control (small guest, wave 13 round 12): a valid kernel-log record longer than 1023 bytes,
# written before the ending, must not fail a healthy run. The test writes one record of 990
# characters' text through /dev/kmsg (the kernel takes up to 1024 bytes a write,
# kernel/printk/printk.c); formatted as /dev/kmsg gives it, with its "facility,sequence,time,flags;"
# head, it is longer than 1023 bytes. The hand-over's readers of the log (its print, and its search
# for the flush record of the rate limiter at the ending) must take it whole and pass the run.
# Before round 12 the search read 1024 bytes at a time: the kernel answered EINVAL for that record,
# the search stopped, and the run failed ("the hand-over's audit record that flushes the rate
# limiter did not reach the kernel log").
#
# Usage: sh tests/way-tools/long-record.sh
#   WL_KERNEL_OUT          the kernel (default: the dev variant's, built by tools/kernel-variant.sh)
#   WL_TOOLS_TEST_SCRATCH  scratch folder (default local/tmp/way-tools-test)
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
SRC=${WL_KERNEL_SRC:-$WL/linux}
OUT=${WL_KERNEL_OUT:-$(WL_KERNEL_SRC=$SRC sh tools/kernel-variant.sh dev)}
SCRATCH=${WL_TOOLS_TEST_SCRATCH:-$WL/local/tmp/way-tools-test}/long-record
NAME=way-tools-long
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
fail() { echo "long-record: FAIL $*" >&2; exit 1; }
[ -f "$OUT/arch/x86/boot/bzImage" ] || fail "no kernel build at $OUT (WL_KERNEL_OUT names one; without it tools/kernel-variant.sh dev builds it)"
# The output this suite reads and boots, held to the boot check before any use
# (tools/kernel-guest-verify.sh --boot): a build on this machine is refused in every mode.
sh "$WL/tools/kernel-guest-verify.sh" --boot "$OUT" > /dev/null || { echo "long-record: the kernel $OUT is refused by tools/kernel-guest-verify.sh --boot (the line above names the check)" >&2; exit 2; }
mkdir -p "$SCRATCH/long"
printf '%s\n' \
    'text=$(printf "%0990d" 0 | tr 0 x)' \
    'printf "<6>way-tools long record %s\n" "$text" > /dev/kmsg || { echo "WAY-LONG FAILED the record was not written"; exit 1; }' \
    'echo "WAY-LONG ok a kernel-log record of more than 1023 bytes was written"' > "$SCRATCH/long/test.sh"
WL_KERNEL_OUT=$OUT WL_GUEST_PAYLOAD=$SCRATCH/long WL_GUEST_MODULES=none sh tools/mk-initramfs.sh "$NAME" > /dev/null
status=0
WL_KERNEL_OUT=$OUT sh tools/run-vm.sh "$NAME" > "$SCRATCH/long.out" 2>&1 || status=$?
verdict=pass
[ "$status" -eq 0 ] || verdict=fail
# The verdict is the status; the log is the one the runner's own last line names
# (tools/run-vm-verdict.sh).
. "$WL/tools/run-reasons.sh"
. "$WL/tools/run-vm-verdict.sh"
log=$(run_vm_log "$SCRATCH/long.out" "$status") || fail "the runner's last line is not its verdict: $(tail -n 3 "$SCRATCH/long.out")"
echo "long-record: guest judged $verdict ($log)"
grep -a -q '^WAY-LONG ok' "$log" || fail "the test did not write its record: $(grep -a '^WAY-' "$log" | tail -n 3)"
length=$(tr -d '\r' < "$log" | grep -a ';way-tools long record ' | head -n 1 | awk '{ print length($0) }')
echo "long-record: the record as the hand-over printed it: ${length:-not there} bytes"
[ "${length:-0}" -gt 1023 ] || fail "the record printed is not longer than 1023 bytes"
[ "$verdict" = pass ] || fail "a healthy run with one long kernel-log record failed: $(grep -a 'WAY-INIT FAILED\|judge-boot' "$SCRATCH/long.out" "$log" | head -n 4)"
rm -f "$WL/local/build/initramfs-$NAME.cpio.gz"
echo "long-record: PASS (a kernel-log record of $length bytes is read whole; the run passes)"

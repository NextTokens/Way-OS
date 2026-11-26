#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Negative control with a real kernel warning: a guest whose test makes the kernel run a
# WARN_ON() and then exits 0 must fail tools/run-vm.sh, and the same guest without the
# warning must pass.
#
# A line written into /dev/kmsg proves only that the judge reads the log and matches text (and
# it is not judged at all any more: it is a program's record). This is the kernel's own
# report, with its call trace, raised by the kernel's crash-test module (CONFIG_LKDTM, action
# WARNING), which only the test-only fragment tests/way-tools/warn.config builds.
#
# Usage: sh tests/way-tools/real-warning.sh
#   WL_TOOLS_WARN_OUT      kernel output (default local/build/kernel-way-tools-warn; built
#                          from kernel main with the fragment when absent, about 6 GiB)
#   WL_TOOLS_WARN_FRAGMENTS  fragments to build it with, before warn.config (default none;
#                          the debug variant's, to show that its checks still fail a run)
#   WL_TOOLS_WARN_ACTION   what the crash-test module is asked for (default WARNING, a
#                          WARN_ON; ARRAY_BOUNDS is an out-of-bounds index, which a kernel
#                          with UBSAN reports)
#   WL_TOOLS_WARN_EXPECT   the splat's head line, as an expression (default for WARNING)
#   WL_TOOLS_TEST_SCRATCH  scratch folder (default local/tmp/way-tools-test)
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
OUT=${WL_TOOLS_WARN_OUT:-$WL/local/build/kernel-way-tools-warn}
SCRATCH=${WL_TOOLS_TEST_SCRATCH:-$WL/local/tmp/way-tools-test}/real-warning
NAME=way-tools-warn
ACTION=${WL_TOOLS_WARN_ACTION:-WARNING}
EXPECT=${WL_TOOLS_WARN_EXPECT:-WARNING: .*lkdtm}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
if [ ! -f "$OUT/arch/x86/boot/bzImage" ]; then
    WL_KERNEL_OUT=$OUT WL_KERNEL_FRAGMENTS="${WL_TOOLS_WARN_FRAGMENTS:-} $WL/tests/way-tools/warn.config" sh tools/build-kernel.sh dev
fi
# The output this suite reads and boots, held to the boot check before any use
# (tools/kernel-guest-verify.sh --boot): a build on this machine is refused in every mode.
sh "$WL/tools/kernel-guest-verify.sh" --boot "$OUT" > /dev/null || { echo "real-warning: the kernel $OUT is refused by tools/kernel-guest-verify.sh --boot (the line above names the check)" >&2; exit 2; }
grep -q '^CONFIG_LKDTM=y' "$OUT/.config" || { echo "real-warning: $OUT is not built with tests/way-tools/warn.config" >&2; exit 2; }
mkdir -p "$SCRATCH/control" "$SCRATCH/warning"
cat > "$SCRATCH/control/test.sh" <<'TEST'
[ -w /sys/kernel/debug/provoke-crash/DIRECT ] || { echo "WAY-WARN FAILED no crash-test module in this kernel"; exit 1; }
echo "WAY-WARN ok the kernel can be asked for a warning, and is not"
TEST
cat > "$SCRATCH/warning/test.sh" <<TEST
[ -w /sys/kernel/debug/provoke-crash/DIRECT ] || { echo "WAY-WARN FAILED no crash-test module in this kernel"; exit 1; }
echo $ACTION > /sys/kernel/debug/provoke-crash/DIRECT
echo "WAY-WARN ok asked the kernel for $ACTION; this test exits 0"
TEST
# How the runner is read: its status, its last line, its record of reasons (tools/run-reasons.sh,
# tools/run-vm-verdict.sh); never the text of its output for why a run failed.
. "$WL/tools/run-reasons.sh"
. "$WL/tools/run-vm-verdict.sh"
fail() { echo "real-warning: FAIL $*" >&2; exit 1; }
# guest <control|warning>: boot it; the runner's verdict in $verdict, its output in $SCRATCH/<name>.out.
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
    echo "real-warning: $1 guest judged $verdict ($log)"
}
guest control
[ "$verdict" = pass ] || fail "the guest without a warning did not pass: $(grep '^judge-boot' "$SCRATCH/control.out" | head -n 5)"
guest warning
grep -q '^WAY-TEST exit=0' "$log" || fail "the test of the warning guest did not exit 0"
grep -a -q -E "$EXPECT" "$log" || fail "the kernel log of the warning guest holds no report of $ACTION ($EXPECT)"
[ "$verdict" = fail ] || fail "a guest whose kernel reported $ACTION passed"
run_vm_failed_for "$SCRATCH/warning.out" "$status" judge.log.splat judge.log.warning ||
    fail "warning: the run did not fail for the warning alone: $run_vm_why"
splat=$(run_vm_reason "$SCRATCH/warning.out" "$status" judge.log.splat) || splat=""
printf '%s\n' "$splat" | grep -q -E "$EXPECT" || fail "the runner failed the warning guest on another splat: $splat"
echo "real-warning:   the record's splat: $splat"
rm -f "$WL/local/build/initramfs-$NAME.cpio.gz"
echo "real-warning: PASS (the kernel's own report of $ACTION fails the run; the same guest without it passes)"

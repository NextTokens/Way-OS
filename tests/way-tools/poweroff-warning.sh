#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Control with a real kernel warning AFTER the hand-over: in the kernel's own work of
# powering the guest off, when no program of the guest runs any more. A test-only module
# (late-warn/) warns from a reboot notifier; the guest's test loads it and exits 0. The run
# must fail on that warning, which only the console's tail holds; the same guest without the
# module must pass.
#
# Usage: sh tests/way-tools/poweroff-warning.sh
#   WL_KERNEL_OUT          a kernel build that loads unsigned modules (default: the dev
#                          variant's, local/build/kernel-dev)
#   WL_KERNEL_SRC          its source tree (default linux/)
#   WL_TOOLS_TEST_SCRATCH  scratch folder (default local/tmp/way-tools-test)
# Needs a guest (two small ones).
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
SRC=${WL_KERNEL_SRC:-$WL/linux}
# The dev variant's kernel, built when it is absent (a small guest: no lane is held here).
OUT=${WL_KERNEL_OUT:-$(WL_KERNEL_SRC=$SRC sh tools/kernel-variant.sh dev)}
SCRATCH=${WL_TOOLS_TEST_SCRATCH:-$WL/local/tmp/way-tools-test}/poweroff-warning
NAME=way-tools-poweroff
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
# How the runner is read: its status, its last line, its record of reasons (tools/run-reasons.sh,
# tools/run-vm-verdict.sh); never the text of its output for why a run failed.
. "$WL/tools/run-reasons.sh"
. "$WL/tools/run-vm-verdict.sh"
fail() { echo "poweroff-warning: FAIL $*" >&2; exit 1; }
[ -f "$OUT/arch/x86/boot/bzImage" ] || fail "no kernel build at $OUT (WL_KERNEL_OUT names one; without it tools/kernel-variant.sh dev builds it)"
# The output this suite reads and boots, held to the boot check before any use
# (tools/kernel-guest-verify.sh --boot): a build on this machine is refused in every mode.
sh "$WL/tools/kernel-guest-verify.sh" --boot "$OUT" > /dev/null || { echo "poweroff-warning: the kernel $OUT is refused by tools/kernel-guest-verify.sh --boot (the line above names the check)" >&2; exit 2; }
mkdir -p "$SCRATCH/module" "$SCRATCH/quiet" "$SCRATCH/warning"
# The test module of late-warn/ is built with the dev kernel, in the same run (kernel/variants.conf
# names its folder; tools/build-kernel.sh builds it into the output's extmod/): nothing is
# compiled against the output here.
[ -f "$OUT/extmod/tests/way-tools/late-warn/late_warn.ko" ] ||
    fail "no test module in $OUT/extmod/tests/way-tools/late-warn (the dev variant builds it with its kernel)"
cp "$OUT/extmod/tests/way-tools/late-warn/late_warn.ko" "$SCRATCH/module/"
cp "$SCRATCH/module/late_warn.ko" "$SCRATCH/warning/"
echo 'echo "WAY-POWEROFF ok nothing was loaded"' > "$SCRATCH/quiet/test.sh"
cat > "$SCRATCH/warning/test.sh" <<'TEST'
insmod /way/late_warn.ko poweroff_warn=1 || { echo "WAY-POWEROFF FAILED the test module did not load"; exit 1; }
echo "WAY-POWEROFF ok the kernel will warn when it powers off; this test exits 0"
TEST
# guest <quiet|warning>: boot it; the runner's verdict in $verdict.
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
    echo "poweroff-warning: $1 guest judged $verdict ($log)"
}
guest quiet
[ "$verdict" = pass ] || fail "the guest without the module did not pass: $(grep '^judge-boot' "$SCRATCH/quiet.out" | head -n 5)"
guest warning
grep -a -q ' status=0 tail=console' "$log" || fail "the test of the warning guest did not exit 0"
handed=$(tr -d '\r' < "$log" | grep -a -n '^WAY-KMSG-END ' | tail -n 1 | cut -d: -f1)
warned=$(tr -d '\r' < "$log" | grep -a -n "way-tools: a warning in the kernel's power-off work" | head -n 1 | cut -d: -f1)
[ "${warned:-0}" -gt "${handed:-0}" ] || fail "the warning is not after the hand-over's end line on the console"
[ "$verdict" = fail ] || fail "a warning in the kernel's power-off work, after the hand-over, was not judged: the run passed"
run_vm_failed_for "$SCRATCH/warning.out" "$status" judge.log.splat judge.log.warning ||
    fail "warning: the run did not fail for the warning alone: $run_vm_why"
splat=$(run_vm_reason "$SCRATCH/warning.out" "$status" judge.log.splat) || splat=""
printf '%s\n' "$splat" | grep -q 'WARNING: ' || fail "the run failed on another splat: $splat"
rm -f "$WL/local/build/initramfs-$NAME.cpio.gz"
echo "poweroff-warning: PASS (a warning in the kernel's power-off work fails the run; the same guest without it passes)"

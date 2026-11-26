#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Everything that loads BPF is packed, then executed by tools/run-vm.sh in QEMU (vm_boot).
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
export TMPDIR="$WL/local/tmp/way-sched"
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
mkdir -p "$TMPDIR"
WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out dev
WL_SCHED_MODE=${1:-test}
case "$WL_SCHED_MODE" in test|measure) ;; *) exit 2 ;; esac
export WL_KERNEL_SRC WL_KERNEL_OUT WL_SCHED_MODE
PAYLOAD=$(sh "$WL/tests/way-sched/build.sh")
NAME=way-sched-$WL_SCHED_MODE
WL_GUEST_PAYLOAD="$PAYLOAD" WL_GUEST_MODULES=none sh "$WL/tools/mk-initramfs.sh" "$NAME"
# The guest's own lines (tests/way-sched/test.sh), each as often as it prints them and in its
# order, through tools/instance/guest-lines.sh: this boot's run folder and hand-over, never the
# runner's status or the console its PASS line names alone. Then the kernel log it handed over.
. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE=way-sched INSTANCE_FAILED='WAY-SCHED FAILED' GUEST_LINES_OUT="$TMPDIR/$NAME.out"
on='WAY-TASK ext.enabled=1'
off='WAY-TASK ext.enabled=0'
back='WAY-SWITCH state=disabled fair=restored'
want="$on
WAY-SWITCH ops=simple state=enabled
$off
$back"
if [ "$WL_SCHED_MODE" = test ]; then
    want="$want
WAY-WEIGHTS invalid inputs refused"
    for mode in shadow active rank reverse tied; do
        want="$want
$on
WAY-SWITCH ops=way state=enabled
$off
$back"
    done
    want="$want
$on
WAY-SWITCH ops=way_broken state=enabled
WAY-CONTAIN mode=error kind=1024
$off
WAY-SWITCH mode=error state=disabled fair=restored
$on
WAY-SWITCH ops=way_broken state=enabled
WAY-CONTAIN mode=stall kind=1026
WAY-STALL caught=[0-9]+\.[0-9]+s watchdog=1000ms
$off
WAY-SWITCH mode=stall state=disabled fair=restored"
else
    # measure: every pass loads scx_way twice (shadow and active); its default runs load nothing.
    passes=$(cat "$PAYLOAD/passes")
    pass=1
    while [ "$pass" -le "$passes" ]; do
        for mode in 1 2; do
            want="$want
$on
WAY-SWITCH ops=way state=enabled
$off
$back"
        done
        pass=$((pass + 1))
    done
fi
want="$want
WAY-SCHED all checks passed"
vm_boot "$NAME" "$NAME" "$want" WL_VM_APPEND="way.sched_guest=1 ${WL_VM_APPEND:-}" \
    WL_VM_CPU_QUOTA="${WL_VM_CPU_QUOTA:-600}" WL_VM_CPUS=4 WL_VM_SECONDS="${WL_VM_SECONDS:-240}"
sh "$WL/tests/way-sched/check-log.sh" "$vm_console"
printf 'way-sched: PASS %s (%s)\n' "$WL_SCHED_MODE" "$vm_console"

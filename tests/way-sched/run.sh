#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Everything that loads BPF is packed, then executed by run-vm.sh in QEMU.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR="$WL/local/tmp/way-sched"
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
mkdir -p "$TMPDIR"
WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
WL_KERNEL_OUT=${WL_KERNEL_OUT:-$(sh "$WL/tools/kernel-variant.sh" dev)}
WL_SCHED_MODE=${1:-test}
case "$WL_SCHED_MODE" in test|measure) ;; *) exit 2 ;; esac
export WL_KERNEL_SRC WL_KERNEL_OUT WL_SCHED_MODE
PAYLOAD=$(sh "$WL/tests/way-sched/build.sh")
NAME=way-sched-$WL_SCHED_MODE
WL_GUEST_PAYLOAD="$PAYLOAD" WL_GUEST_MODULES=none sh "$WL/tools/mk-initramfs.sh" "$NAME"
WL_VM_APPEND="way.sched_guest=1 ${WL_VM_APPEND:-}" \
WL_VM_CPU_QUOTA=${WL_VM_CPU_QUOTA:-600} WL_VM_CPUS=4 WL_VM_SECONDS=${WL_VM_SECONDS:-240} \
    sh "$WL/tools/run-vm.sh" "$NAME"

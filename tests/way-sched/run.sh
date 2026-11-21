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
. "$WL/tools/kernel-out.sh"
kernel_out dev
WL_SCHED_MODE=${1:-test}
case "$WL_SCHED_MODE" in test|measure) ;; *) exit 2 ;; esac
export WL_KERNEL_SRC WL_KERNEL_OUT WL_SCHED_MODE
PAYLOAD=$(sh "$WL/tests/way-sched/build.sh")
NAME=way-sched-$WL_SCHED_MODE
WL_GUEST_PAYLOAD="$PAYLOAD" WL_GUEST_MODULES=none sh "$WL/tools/mk-initramfs.sh" "$NAME"
OUTPUT="$TMPDIR/$NAME.out"
# run-vm.sh's own status, not that of the copy that shows and keeps its output.
{ status=0
  WL_VM_APPEND="way.sched_guest=1 ${WL_VM_APPEND:-}" \
  WL_VM_CPU_QUOTA=${WL_VM_CPU_QUOTA:-600} WL_VM_CPUS=4 WL_VM_SECONDS=${WL_VM_SECONDS:-240} \
      sh "$WL/tools/run-vm.sh" "$NAME" 2>&1 || status=$?
  echo "$status" > "$OUTPUT.status"; } | sh "$WL/tools/copy-stream.sh" "$OUTPUT"
status=255
read -r status < "$OUTPUT.status" || true
rm -f "$OUTPUT.status"
[ "$status" -eq 0 ] || exit "$status"
# The log the runner's own (last) line names (tools/run-vm-verdict.sh).
. "$WL/tools/run-vm-verdict.sh"
LOG=$(run_vm_log "$OUTPUT" 0)
sh "$WL/tests/way-sched/check-log.sh" "$LOG"

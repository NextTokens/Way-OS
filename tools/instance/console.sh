#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Boot the instance with its serial console on this terminal.
#
# For looking around by hand: root is logged in on the serial console without
# a password. The disk is a throwaway overlay of a prepared disk, removed when
# the instance stops, so nothing done in the session is kept. Leave with
# `poweroff` inside, or Ctrl-a x to stop the virtual machine at once.
#
# Usage: sh tools/instance/console.sh
#   WL_INSTANCE_DIST   the base (tools/instance/base.sh; default debian)
#   WL_INSTANCE_BASE   prepared disk to start from, in the base's folder (default base: the disk
#                      tools/instance/base.sh names, INSTANCE_BASE_DISK)
#   WL_VM_SECONDS      time limit for the session (default 3600)
#   and what tools/instance/boot.sh reads
set -eu

WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/tools/instance/base.sh"
OUT="$INSTANCE_OUT"
BASE="$OUT/$(instance_prepared "${WL_INSTANCE_BASE:-base}")"
ID="console-$(date +%Y%m%d-%H%M%S)-$$"
RUN="$INSTANCE_SCRATCH/$ID"

[ -f "$BASE" ] || { echo "console: no prepared disk at $BASE (run tools/instance/prepare.sh)" >&2; exit 2; }
instance_disk_base "$BASE" || exit 2
# The kernel boot.sh will boot, held to the boot check before any folder or disk is made: a kernel
# built on this machine is refused in every mode, the development mode too.
if [ "${WL_INSTANCE_DISK_BOOT:-0}" != 1 ]; then
    . "$WL/tools/kernel-builder.sh"
    console_kernel=${WL_KERNEL_OUT:-$(kernel_default_out instance)} || exit 2
    TMPDIR=${TMPDIR:-$WL/local/tmp} sh "$WL/tools/kernel-guest-verify.sh" --boot "$console_kernel" > /dev/null || {
        echo "console: the kernel output $console_kernel is not booted: it does not pass tools/kernel-guest-verify.sh --boot" >&2; exit 2; }
fi
mkdir -p "$OUT/$ID" "$RUN"
trap 'rm -rf "$OUT/$ID"' EXIT
qemu-img create -q -f qcow2 -F qcow2 -b "$BASE" "$OUT/$ID/disk.qcow2"

status=0
WL_INSTANCE_CONSOLE=1 WL_VM_SECONDS="${WL_VM_SECONDS:-3600}" \
    sh "$WL/tools/instance/boot.sh" "$ID" "$OUT/$ID/disk.qcow2" "$RUN/serial.log" || status=$?
echo "console: the instance stopped (QEMU status $status); log in $RUN/serial.log"

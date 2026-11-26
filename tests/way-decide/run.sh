#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
export TMPDIR="$WL/local/tmp/way-decide"
mkdir -p "$TMPDIR"   # the kernel build below writes its temporary files there
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out engine
export WL_KERNEL_OUT
PAYLOAD=$(sh "$WL/tests/way-decide/build.sh")
WL_GUEST_PAYLOAD="$PAYLOAD" WL_GUEST_MODULES=none sh "$WL/tools/mk-initramfs.sh" way-decide
. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE=way-decide INSTANCE_FAILED='WAY-DECIDE FAILED'
# tests/way-decide/guest/decide.c: its first and last cases, and its summary.
vm_boot way-decide way-decide 'WAY-DECIDE ok default_shadow_no_model
WAY-DECIDE ok audit_backpressure
WAY-DECIDE PASS [1-9][0-9]* cases'
printf 'way-decide: PASS (%s)\n' "$vm_console"

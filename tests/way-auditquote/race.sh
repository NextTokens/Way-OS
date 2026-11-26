#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build and run only the test-fragment kernel with a delayed anchor publication.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
# The scratch is a folder named way-auditquote under any TMPDIR: the runner takes an instance
# boot's suite word from the name of the folder its payload is built in (tools/instance/run-instance.sh;
# build.sh builds it in $TMPDIR/payload), and the records this suite provokes on purpose are
# excused under suite:way-auditquote alone (tools/kernel-log.allow).
TMPDIR=${TMPDIR:-$WL/local/tmp}
export TMPDIR="${TMPDIR%/}/way-auditquote"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
export WL_AUDITQUOTE_OUT=${WL_AUDITQUOTE_OUT:-$WL/local/build/way-auditquote}
mkdir -p "$TMPDIR"
# The auditquote-delay variant of kernel/variants.conf: WL_RACE_KERNEL_OUT when given
# (it must exist, or WL_KERNEL_BUILD=1 builds the variant there), else its own output.
# Its usual WL_KERNEL_OUT is another variant's, so it is not used here.
. "$WL/tools/kernel-out.sh"
WL_KERNEL_OUT=${WL_RACE_KERNEL_OUT:-}
kernel_out auditquote-delay
export WL_KERNEL_OUT
payload=$(sh tests/way-auditquote/build.sh)
printf 'race\n' > "$payload/mode"
# tests/way-auditquote/test.sh, its race mode: its one PASS line (tools/instance/guest-lines.sh).
. "$WL/tools/instance/base.sh"
. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE=way-auditquote-race INSTANCE_FAILED='WAY-AUDITQUOTE FAILED'
instance_boot way-auditquote-race "$payload" 'WAY-AUDITQUOTE PASS delayed kernel anchor remained fully quoted'
printf 'way-auditquote-race: PASS (%s)\n' "$instance_console"

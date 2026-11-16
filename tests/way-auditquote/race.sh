#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build and run only the test-fragment kernel with a delayed anchor publication.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
export TMPDIR=${TMPDIR:-$WL/local/tmp/way-auditquote}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
export WL_AUDITQUOTE_OUT=${WL_AUDITQUOTE_OUT:-$WL/local/build/way-auditquote}
mkdir -p "$TMPDIR"
# The auditquote-delay variant of kernel/variants.conf, into WL_RACE_KERNEL_OUT
# when given, else its own output (both brought up to date first).
if [ -n "${WL_RACE_KERNEL_OUT:-}" ]; then
    WL_KERNEL_OUT=$WL_RACE_KERNEL_OUT
    WL_KERNEL_FRAGMENTS=$(sh tools/kernel-variant.sh --fragments auditquote-delay)
    WL_KERNEL_OUT=$WL_KERNEL_OUT WL_KERNEL_FRAGMENTS=$WL_KERNEL_FRAGMENTS WL_JOBS=8 \
        sh tools/build-kernel.sh dev
else
    WL_KERNEL_OUT=$(sh tools/kernel-variant.sh auditquote-delay)
fi
export WL_KERNEL_OUT
payload=$(sh tests/way-auditquote/build.sh)
printf 'race\n' > "$payload/mode"
sh tools/instance/run-instance.sh "$payload"

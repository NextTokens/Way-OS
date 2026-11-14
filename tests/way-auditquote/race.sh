#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build and run only the test-fragment kernel with a delayed anchor publication.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
export TMPDIR=${TMPDIR:-$WL/local/tmp/way-auditquote}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
export WL_KERNEL_OUT=${WL_RACE_KERNEL_OUT:-$WL/local/build/kernel-way-auditquote-delay}
export WL_AUDITQUOTE_OUT=${WL_AUDITQUOTE_OUT:-$WL/local/build/way-auditharden/auditquote}
export WL_KERNEL_FRAGMENTS="$WL/kernel/configs/instance.config $WL/kernel/configs/way-w1.config $WL/kernel/configs/way-auditquote-delay.config"
export WL_JOBS=8
mkdir -p "$TMPDIR"
sh tools/build-kernel.sh dev
payload=$(sh tests/way-auditquote/build.sh)
printf 'race\n' > "$payload/mode"
sh tools/instance/run-instance.sh "$payload"

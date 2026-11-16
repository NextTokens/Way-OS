#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR=${WL_W1_SCRATCH:-$WL/local/tmp/way-w1}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
WL_KERNEL_OUT=${WL_KERNEL_OUT:-$(sh "$WL/tools/kernel-variant.sh" instance)}
export WL_KERNEL_OUT
payload=$(sh "$WL/tests/way-w1/build.sh")
sh "$WL/tools/instance/run-instance.sh" "$payload"

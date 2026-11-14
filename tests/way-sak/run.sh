#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR=$WL/local/tmp/way-sak PYTHONDONTWRITEBYTECODE=1
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/.worktrees/way-sak}
export WL_KERNEL_OUT=${WL_KERNEL_OUT:-$WL/local/build/kernel-way-sak}
mkdir -p "$TMPDIR"
payload=$(sh "$WL/tests/way-sak/build.sh")
python3 "$WL/tests/way-sak/drive.py" "$payload"

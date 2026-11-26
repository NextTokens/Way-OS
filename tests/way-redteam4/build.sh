#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Invoke as a detached, logged job and wait for it, per the project rules.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
: "${WL_KERNEL_SRC:?set the read-only kernel source}"
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$WL/local/tmp/way-coverage
export WL_KERNEL_OUT=$WL/local/build/kernel-way-coverage
export WL_KERNEL_FRAGMENTS=$WL/tests/way-redteam4/kernel.config
export WL_JOBS=4
mkdir -p "$TMPDIR"
used=$(df -P "$WL" | awk 'NR==2 {gsub(/%/,"",$5); print $5}')
[ "$used" -le 85 ] || { echo 'disk above 85%, stopping' >&2; exit 85; }
df -h "$WL"
exec nice -n 10 sh tools/build-kernel.sh dev

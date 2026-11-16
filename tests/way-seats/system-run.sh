#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export TMPDIR=$WL/local/tmp/way-seats
export WL_KERNEL_SRC=$WL/linux
WL_KERNEL_OUT=${WL_KERNEL_OUT:-$(sh "$WL/tools/kernel-variant.sh" image)}
export WL_KERNEL_OUT
source_payload=$(sh tests/way-agentic/build.sh)
payload=$TMPDIR/system-payload
rm -rf "$payload"
cp -R "$source_payload" "$payload"
cp tests/way-seats/system-test.sh "$payload/test.sh"
WL_INSTANCE_BASE=base WL_VM_SECONDS=180 sh tools/instance/run-instance.sh "$payload"

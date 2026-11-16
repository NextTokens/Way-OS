#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR=${TMPDIR:-$WL/local/tmp/way-sak} PYTHONDONTWRITEBYTECODE=1
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
WL_KERNEL_OUT=${WL_KERNEL_OUT:-$(sh "$WL/tools/kernel-variant.sh" sak)}
export WL_KERNEL_OUT
mkdir -p "$TMPDIR"
payload=$(sh "$WL/tests/way-sak/build.sh")
python3 "$WL/tests/way-sak/drive.py" "$payload"
# Runtime expiry needs a fresh consent-plane rate window. Run its guest after
# the outside QMP judge has completed and the first guest has stopped.
runtime_payload=$(mktemp -d "$TMPDIR/runtime-payload-XXXXXX")
cp -R "$payload/." "$runtime_payload/"
cp "$WL/tests/way-sak/runtime.sh" "$runtime_payload/test.sh"
WL_INSTANCE_BASE=way-prompt WL_INSTANCE_DISPLAY=1 WL_VM_MEMORY=2048 WL_VM_SECONDS=180 \
    sh "$WL/tools/instance/run-instance.sh" "$runtime_payload"
rm -rf "$runtime_payload"

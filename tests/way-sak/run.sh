#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR=${TMPDIR:-$WL/local/tmp/way-sak} PYTHONDONTWRITEBYTECODE=1
mkdir -p "$TMPDIR"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out sak
export WL_KERNEL_OUT
payload=$(sh "$WL/tests/way-sak/build.sh")
python3 "$WL/tests/way-sak/drive.py" "$payload"
# Runtime expiry needs a fresh consent-plane rate window. Run its guest after
# the outside QMP judge has completed and the first guest has stopped.
runtime_payload=$(mktemp -d "$TMPDIR/runtime-payload-XXXXXX")
cp -R "$payload/." "$runtime_payload/"
cp "$WL/tests/way-sak/runtime.sh" "$runtime_payload/test.sh"
# Its output is kept to find the run's results, whose failed units are judged as above.
runtime_log=$TMPDIR/runtime-instance.log
{
    status=0
    WL_INSTANCE_BASE=way-prompt WL_INSTANCE_DISPLAY=1 WL_VM_MEMORY=2048 WL_VM_SECONDS=180 \
        sh "$WL/tools/instance/run-instance.sh" "$runtime_payload" 2>&1 || status=$?
    echo "$status" > "$runtime_log.status"
} | sh "$WL/tools/copy-stream.sh" "$runtime_log"
rm -rf "$runtime_payload"
read -r status < "$runtime_log.status"
[ "$status" -eq 0 ] || exit "$status"
results=$(sed -n 's/^run-instance: PASS in .*, results in \(.*\))$/\1/p' "$runtime_log" | tail -n 1)
[ -n "$results" ] || { echo "way-sak: no results directory in $runtime_log" >&2; exit 1; }
sh "$WL/tests/way-sak/units.sh" "$results"

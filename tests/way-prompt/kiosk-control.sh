#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Negative control of tests/way-prompt/kiosk_isolation.py's X check, on the kiosk layer
# (docs/interfaces/way-prompt.md): the attention kiosk without, then with, the no-Xwayland
# interposer (tools/instance/payloads/way-prompt/kiosk-control-test.sh). A heavy command.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export PYTHONDONTWRITEBYTECODE=1
export TMPDIR=${WL_PROMPT_SCRATCH:-$WL/local/tmp/way-prompt}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
mkdir -p "$TMPDIR"
payload=$(sh "$WL/tests/way-prompt/build.sh")
control=$(mktemp -d "$TMPDIR/kiosk-control-XXXXXX")
cp -R "$payload/." "$control/"
cp "$WL/tools/instance/payloads/way-prompt/kiosk-control-test.sh" "$control/test.sh"
# Optional: a folder with earlier versions of kiosk-session, kiosk_isolation.py and wayland-only.sh;
# each control then also records what that code said of the same state (that a fix is needed).
if [ -n "${WL_KIOSK_CONTROL_BEFORE:-}" ]; then
    mkdir -p "$control/before"
    cp "$WL_KIOSK_CONTROL_BEFORE/kiosk-session" "$WL_KIOSK_CONTROL_BEFORE/kiosk_isolation.py" \
        "$WL_KIOSK_CONTROL_BEFORE/wayland-only.sh" "$control/before/"
fi
status=0
WL_INSTANCE_BASE=way-prompt WL_INSTANCE_DISPLAY=1 WL_VM_MEMORY=2048 WL_VM_SECONDS=240 \
    sh "$WL/tools/instance/run-instance.sh" "$control" || status=$?
rm -rf "${control:?}"
[ "$status" -eq 0 ] || { echo "kiosk control: FAIL"; exit 1; }
echo 'kiosk control: PASS (the probe fails without the interposer and passes with it)'

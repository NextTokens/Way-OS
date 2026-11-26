#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Negative control of tests/way-prompt/kiosk_isolation.py's X check, on the kiosk layer
# (docs/interfaces/way-prompt.md): the attention kiosk without, then with, the no-Xwayland
# interposer (tools/instance/payloads/way-prompt/kiosk-control-test.sh). A heavy command. Passes
# on that test's own lines: each control it runs whatever the base's session class, in order,
# the last the probe failing with a user manager for the kiosk account
# (tools/instance/guest-lines.sh).
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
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
. "$WL/tools/instance/base.sh"
. "$WL/tools/instance/guest-lines.sh"
INSTANCE_SUITE='kiosk control' INSTANCE_FAILED='WAY-KIOSK-CONTROL FAILED'
trap 'rm -rf "${control:?}"' EXIT
instance_boot way-prompt-kiosk-control "$control" "WAY-KIOSK-CONTROL PASS check refused lingering: .*
WAY-KIOSK-CONTROL PASS check refused a drop-in name with a backslash: .*
WAY-KIOSK-CONTROL PASS check refused a drop-in name with a space: .*
WAY-KIOSK-CONTROL PASS check refused a malformed desktop record: .*
WAY-KIOSK-CONTROL PASS check refused [^ ]+ in video: .*
WAY-KIOSK-CONTROL PASS session-control refused the card: .*
WAY-KIOSK-CONTROL PASS wayland-only refused an installed X server package: .*
WAY-KIOSK-CONTROL PASS wayland-only refused a held X server package: .*
WAY-KIOSK-CONTROL PASS wayland-only refused a package providing xserver: .*
WAY-KIOSK-CONTROL PASS wayland-only refused an X server program: .*
WAY-KIOSK-CONTROL PASS wayland-only refused a later line that turns Xorg on: .*
WAY-KIOSK-CONTROL PASS wayland-only refused no login manager file: .*
WAY-KIOSK-CONTROL PASS the control-group reader refused '/'
WAY-KIOSK-CONTROL PASS the control-group reader refused ''
WAY-KIOSK-CONTROL PASS without the interposer the probe sees an X server and fails
WAY-KIOSK-CONTROL PASS with the interposer: no X display, socket or process
WAY-KIOSK-CONTROL PASS check refused a drop-in written while the kiosk runs: .*
WAY-KIOSK-CONTROL PASS the probe refused an effective-uid process outside the kiosk: .*
WAY-KIOSK-CONTROL PASS the probe refused a second session running a program named cage: .*
WAY-KIOSK-CONTROL PASS the probe refused a program inside the kiosk scope that is neither cage nor the card: .*
WAY-KIOSK-CONTROL PASS with a user manager for the kiosk account the probe fails" \
    WL_INSTANCE_BASE=way-prompt WL_INSTANCE_DISPLAY=1 WL_VM_MEMORY=2048 WL_VM_SECONDS=240
echo "kiosk control: PASS (the probe fails without the interposer and passes with it; $instance_console)"

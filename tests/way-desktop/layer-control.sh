#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Negative control of the desktop layer's Wayland-only check (tools/instance/payloads/desktop/
# wayland-only.sh): the layer's own payload, copied, with one package more on the base's list
# (default: Debian's gnome-session-xsession, which adds "GNOME on Xorg" to GDM 48). The build must
# fail on the check, naming the package and what it would offer; it is asked to keep its disk
# (as desktop-control) and must not have kept one. A heavy command
# with the network (the base's snapshot archives, from inside the guest):
#   WL_INSTANCE_DIST=debian sh tests/way-desktop/layer-control.sh [package ...]
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
export TMPDIR=$WL/local/tmp/way-desktop
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
dist=${WL_INSTANCE_DIST:-debian}
[ $# -gt 0 ] || set -- gnome-session-xsession
. "$WL/tools/instance/base.sh"
keep=desktop-control
[ ! -e "$INSTANCE_OUT/$keep.qcow2" ] || { echo "layer control: $INSTANCE_OUT/$keep.qcow2 exists" >&2; exit 1; }
mkdir -p "$TMPDIR"
payload=$(mktemp -d "$TMPDIR/layer-control-XXXXXX")
log=$payload.log
cp -R "$WL/tools/instance/payloads/desktop/." "$payload/"
printf '%s\n' "$@" >> "$payload/packages.$dist"
status=0
WL_INSTANCE_NET=1 WL_INSTANCE_COMMIT=$keep WL_VM_SECONDS=1200 sh "$WL/tools/instance/run-instance.sh" "$payload" > "$log" 2>&1 || status=$?
cat "$log"
rm -rf "${payload:?}"
[ "$status" -ne 0 ] || { echo "layer control: FAIL (the layer built with $*)"; exit 1; }
grep -q '^WAY-DESKTOP FAILED wayland-only: ' "$log" ||
    { echo "layer control: FAIL (the run failed, but not on the Wayland-only check)"; exit 1; }
[ ! -e "$INSTANCE_OUT/$keep.qcow2" ] || { echo "layer control: FAIL (a disk was kept)"; exit 1; }
for package in "$@"; do
    grep -q "^WAY-DESKTOP wayland-only: NO X server or X session packages installed: .*$package" "$log" ||
        { echo "layer control: FAIL (the check did not name $package)"; exit 1; }
done
echo "layer control: PASS (the $dist layer with $* failed its build on: $(grep -c '^WAY-DESKTOP wayland-only: NO ' "$log") reasons, no disk kept; $log)"

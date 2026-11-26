#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The kiosk layer in two steps, for a base whose logind has no session class user-light: the
# kiosk is provisioned (desktop/prompt/install-guest.sh, with the mask of the kiosk account's user
# manager) in a boot of its own whose disk is kept after a judged normal shutdown, so every walk
# runs after a reboot on what provisioning laid down. A heavy command:
#   WL_INSTANCE_DIST=debian WL_INSTANCE_BASE=desktop WL_INSTANCE_COMMIT=way-prompt-cage WL_INSTANCE_NET=1 \
#       sh tools/instance/run-instance.sh tools/instance/payloads/way-prompt-prepare
#   WL_INSTANCE_DIST=debian sh tests/way-prompt/provision-layer.sh          # way-prompt-cage -> way-prompt
#   WL_INSTANCE_DIST=debian sh tests/way-prompt/provision-layer.sh control  # must fail, keeps nothing
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
export PYTHONDONTWRITEBYTECODE=1
export TMPDIR=${WL_PROMPT_SCRATCH:-$WL/local/tmp/way-prompt}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
. "$WL/tools/instance/base.sh"
mkdir -p "$TMPDIR"
payload=$(sh "$WL/tests/way-prompt/build.sh")
layer=$(mktemp -d "$TMPDIR/provision-layer-XXXXXX")
cp -R "$payload/." "$layer/"
cp "$WL/tools/instance/payloads/way-prompt/provision-layer-test.sh" "$layer/test.sh"
keep=way-prompt
if [ "${1:-}" = control ]; then
    touch "$layer/control-unmask"
    keep=way-prompt-control
    [ ! -e "$INSTANCE_OUT/$keep.qcow2" ] || { echo "provision-layer: $INSTANCE_OUT/$keep.qcow2 exists" >&2; exit 1; }
fi
log=$layer.log
if [ "${1:-}" != control ]; then
    # The layer passes on its test's own line (tools/instance/payloads/way-prompt/
    # provision-layer-test.sh: the class, the mask and systemd's version), its disk kept by the
    # runner after a judged shutdown (tools/instance/guest-lines.sh).
    . "$WL/tools/instance/guest-lines.sh"
    INSTANCE_SUITE=provision-layer INSTANCE_FAILED='WAY-KIOSK-LAYER FAILED' GUEST_LINES_OUT=$log
    trap 'rm -rf "${layer:?}"' EXIT
    instance_boot way-prompt-provision-layer "$layer" 'WAY-KIOSK-LAYER PASS class=[a-z-]+ mask=[^ ]+ systemd [0-9]+ .*' \
        WL_INSTANCE_BASE="${WL_PROMPT_LAYER_FROM:-way-prompt-cage}" WL_INSTANCE_COMMIT="$keep" WL_INSTANCE_DISPLAY=1 \
        WL_VM_MEMORY=2048 WL_VM_SECONDS=300
    [ -f "$INSTANCE_OUT/$keep.qcow2" ] || { echo "provision-layer: FAIL (no kept disk $INSTANCE_OUT/$keep.qcow2)" >&2; exit 1; }
    echo "provision-layer: PASS ($INSTANCE_OUT/$keep.qcow2, $instance_console)"
    exit 0
fi
# The control must fail, on the check: its own reading of the runner's output and of the disks.
status=0
WL_INSTANCE_BASE=${WL_PROMPT_LAYER_FROM:-way-prompt-cage} WL_INSTANCE_COMMIT=$keep WL_INSTANCE_DISPLAY=1 \
    WL_VM_MEMORY=2048 WL_VM_SECONDS=300 sh "$WL/tools/instance/run-instance.sh" "$layer" > "$log" 2>&1 || status=$?
cat "$log"
rm -rf "${layer:?}"
if [ "${1:-}" = control ]; then
    [ "$status" -ne 0 ] || { echo "provision-layer control: FAIL (the layer was built without the mask)"; exit 1; }
    grep -q '^WAY-KIOSK-LAYER FAILED .*kiosk-session: FAIL user@[0-9]*\.service is .*, not masked' "$log" ||
        { echo "provision-layer control: FAIL (the build failed, but not on the check)"; exit 1; }
    [ ! -e "$INSTANCE_OUT/$keep.qcow2" ] || { echo "provision-layer control: FAIL (a disk was kept)"; exit 1; }
    echo "provision-layer control: PASS (with the mask removed the kiosk layer's build failed on the check; no disk kept)"
fi

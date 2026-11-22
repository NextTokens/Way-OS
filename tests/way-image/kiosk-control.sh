#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Negative control of the kiosk check on an IMAGE's own provisioning (docs/interfaces/way-image.md,
# "The Debian base"): on the Debian base the trusted screens' account runs in the session class
# user with its user service manager masked (desktop/prompt/kiosk-session). The image builder's
# provisioning (image/guest/provision-prompt.sh) lays the mask down and checks it at once; this
# control stages the Debian image's builder, removes the mask right after it is laid down, and
# requires the build to fail at that check, before the image is made. The ordinary build is the
# positive half (its log carries the check's PASS). A heavy command (one builder guest).
#     WL_INSTANCE_DIST=debian sh tests/way-image/kiosk-control.sh
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
[ "${WL_INSTANCE_DIST:-debian}" = debian ] || {
    echo 'kiosk control: the mask exists on the Debian base only (WL_INSTANCE_DIST=debian)' >&2; exit 2;
}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
scratch=${WL_IMAGE_SCRATCH:-$WL/local/tmp/way-image-kiosk-control}
mkdir -p "$scratch"
WL_IMAGE_SCRATCH=$scratch WL_IMAGE_OUT=$scratch/out sh image/build.sh --stage-only > "$scratch/stage.log" 2>&1 || {
    tail -n 20 "$scratch/stage.log"; echo 'kiosk control: ERROR the builder could not be staged'; exit 2;
}
provision=$scratch/builder/guest/provision-prompt.sh
step='/usr/lib/way-prompt/kiosk-session install /etc/systemd/system'
[ "$(grep -cx "$step" "$provision")" = 1 ] || { echo "kiosk control: ERROR $provision has no single install step"; exit 2; }
# The fault: the mask that install has just laid down is taken away again before the check.
sed -i "\\|^$step\$|a unlink \"/etc/systemd/system/user@\$(id -u way-prompt).service\"; systemctl daemon-reload" "$provision"
log=$scratch/control-instance.log
status=0
WL_INSTANCE_NO_SCHEDULER=1 WL_INSTANCE_BASE=desktop WL_INSTANCE_RESULTS_SIZE=1024M \
    WL_INSTANCE_NET=1 WL_VM_MEMORY=3072 WL_VM_SECONDS=900 \
    sh tools/instance/run-instance.sh "$scratch/builder" > "$log" 2>&1 || status=$?
# The guest's own lines are in the run's serial log (the runner prints only its WAY- lines).
serial=$(sed -n 's/^run-instance: .*see \(.*serial\.log\)$/\1/p; s/^run-instance: PASS .*(\(.*serial\.log\),.*/\1/p' "$log" | tail -n 1)
[ -n "$serial" ] && [ -f "$serial" ] || { echo "kiosk control: ERROR no serial log of the run in $log"; exit 2; }
grep -aE '^kiosk-session|^WAY-IMAGE|^run-instance:' "$log" "$serial" | sed 's/^[^:]*://; s/^/kiosk control: /'
if [ "$status" -ne 0 ] && grep -aq '^kiosk-session: FAIL .*not masked' "$serial" && ! grep -aq '^WAY-IMAGE installed' "$serial"; then
    echo 'kiosk control: PASS (the Debian image build fails at provisioning when the kiosk account can get a user manager)'
    exit 0
fi
echo "kiosk control: FAIL (status $status; the build did not fail at the kiosk check; see $log)"
exit 1

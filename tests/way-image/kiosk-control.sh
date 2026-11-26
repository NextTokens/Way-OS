#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Negative control of the kiosk check on an IMAGE's own provisioning (docs/interfaces/way-image.md,
# "The Debian base"): on the Debian base the trusted screens' account runs in the session class
# user with its user service manager masked (desktop/prompt/kiosk-session). The image builder's
# provisioning (image/guest/provision-prompt.sh) lays the mask down and checks it at once; this
# control stages the Debian image's builder, removes the mask right after it is laid down, and
# requires the build to fail at that check, before the image is made. Provisioning runs in the
# target root, which is not running, where the check reads the unit files (kiosk-session
# offline-check: "... is not a mask"); on a running system it asks the service manager ("...
# not masked"). Either line is the check's. The ordinary build is the positive half (its log
# carries the check's PASS). A heavy command (one builder guest, started as image/build.sh
# starts it: tests/way-image/control-start.sh).
#     WL_INSTANCE_DIST=debian sh tests/way-image/kiosk-control.sh [--plant <staged builder>]
#   --plant: the fault put into that staged builder (a copy), its place and the expected line
#   printed; nothing is staged and nothing boots (tests/way-image/control_plant_test.py).
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
. "$WL/tests/way-image/control-start.sh"
[ "${WL_INSTANCE_DIST:-debian}" = debian ] || {
    echo 'kiosk control: the mask exists on the Debian base only (WL_INSTANCE_DIST=debian)' >&2; exit 2;
}
plant=
case "${1:-}" in
'') ;;
--plant) [ $# -eq 2 ] || { echo 'usage: kiosk-control.sh [--plant <staged builder>]' >&2; exit 2; }; plant=$2 ;;
*) echo 'usage: kiosk-control.sh [--plant <staged builder>]' >&2; exit 2 ;;
esac
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
scratch=${WL_IMAGE_SCRATCH:-$WL/local/tmp/way-image-kiosk-control}
control_stage 'kiosk control' "$scratch" "$plant"
provision=$payload/guest/provision-prompt.sh
step='/usr/lib/way-prompt/kiosk-session install /etc/systemd/system'
[ "$(grep -cxF "$step" "$provision")" = 1 ] || { echo "kiosk control: ERROR $provision has no single install step"; exit 2; }
# The fault: the mask that install has just laid down is taken away again before the check (and
# the service manager told, where one runs).
fault='unlink "/etc/systemd/system/user@$(id -u way-prompt).service"; [ ! -d /run/systemd/system ] || systemctl daemon-reload  # kiosk control fault'
awk -v step="$step" -v fault="$fault" '{ print } $0 == step { print fault }' "$provision" > "$provision.new"
cat "$provision.new" > "$provision"
rm "$provision.new"
expect='^kiosk-session: FAIL .*(not masked|is not a mask)'
control_planted 'kiosk control' "$plant" "$provision" '# kiosk control fault$' "$expect"
control_boot 'kiosk control' "$scratch"
# The guest's own lines are in the run's serial log (the runner prints only its WAY- lines).
grep -aE '^kiosk-session|^WAY-IMAGE|^run-instance:' "$log" "$serial" | sed 's/^[^:]*://; s/^/kiosk control: /'
if [ "$status" -ne 0 ] && grep -aEq "$expect" "$serial" && ! grep -aq '^WAY-IMAGE installed' "$serial"; then
    echo 'kiosk control: PASS (the Debian image build fails at provisioning when the kiosk account can get a user manager)'
    exit 0
fi
echo "kiosk control: FAIL (status $status; the build did not fail at the kiosk check of provisioning; it stopped at: $(control_stopped "$log" "$serial"); see $log and $serial)"
exit 1

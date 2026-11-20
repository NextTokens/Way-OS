#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY (tests/way-prompt/provision-layer.sh). Provisions the kiosk on the kiosk layer with
# the real provisioning script (desktop/prompt/install-guest.sh), so that what it lays down
# persistently (the kiosk account, and on a logind without user-light the mask of its user
# manager) is on the kept disk and every walk boots it after a reboot. The layer's build fails
# on kiosk-session's check. Control: a payload file control-unmask removes the mask after
# provisioning; the check must then fail the build.
set -eu
[ "$PWD" = /way/payload ] && [ -c /dev/way-consent ] || exit 2
fail() { echo "WAY-KIOSK-LAYER FAILED $*"; exit 1; }
. /way/payload/account.sh
mkdir -p /usr/lib/way-w1 /run/way-w1 /run/way-prompt
cp /way/payload/bin/* /usr/lib/way-w1/
chmod 755 /usr/lib/way-w1/*
n=0
until pgrep -u "$WAY_USER" -x gnome-shell >/dev/null; do n=$((n+1)); [ "$n" -lt 120 ] || fail 'desktop startup'; sleep .25; done
session=$(loginctl list-sessions --no-legend | awk -v uid="$WAY_UID" '$2 == uid && $4 == "seat0" { print $1; exit }')
[ -n "$session" ] || fail 'desktop session'
sh /way/payload/prompt/install-guest.sh "$session" || fail 'provisioning'
kiosk=/usr/lib/way-prompt/kiosk-session
mask=/etc/systemd/system/user@$(id -u way-prompt).service
if [ -f /way/payload/control-unmask ]; then
    rm -f "$mask"
    systemctl daemon-reload
    echo "WAY-KIOSK-LAYER control: $mask removed after provisioning"
fi
# The layer's gate: its build fails here if the kiosk account could get a user manager.
reason=$("$kiosk" check 2>&1) || fail "the kiosk account could get a user manager: $reason"
echo "WAY-KIOSK-LAYER PASS class=$("$kiosk" class) mask=$(readlink "$mask" || echo none) $(systemctl --version | head -n 1)"

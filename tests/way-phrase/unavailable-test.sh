#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs only in the disposable, displayed instance guest.
set -eu
[ "$PWD" = /way/payload ] && [ -c /dev/way-consent ] && [ -c /dev/way-sak ] || exit 2
fail() { echo "WAY-PHRASE UNAVAILABLE FAILED $*"; exit 1; }
wait_for() {
    n=0
    until eval "$1"; do
        n=$((n+1)); [ "$n" -lt 200 ] || fail "$2"
        sleep .05
    done
}
mkdir -p /usr/lib/way-w1 /run/way-prompt /run/way-w1
cp /way/payload/bin/* /usr/lib/way-w1/
chmod 755 /usr/lib/way-w1/*
cp /way/payload/systemd/* /run/systemd/system/
. /way/payload/account.sh
wait_for 'pgrep -u "$WAY_USER" -x gnome-shell >/dev/null' 'desktop startup'
session=$(loginctl list-sessions --no-legend | awk -v uid="$WAY_UID" '$2 == uid && $4 == "seat0" { print $1; exit }')
[ -n "$session" ] || fail 'desktop session'
sh /way/payload/prompt/install-guest.sh "$session"
# A directory at this uid is present but cannot be copied as a phrase.
mkdir -p "/etc/way-prompt/indicators/$WAY_UID"
systemctl stop gdm3
loginctl terminate-user "$WAY_USER" || :
sleep 2
systemctl start gdm3
sleep 5
session=$(loginctl list-sessions --no-legend | awk -v uid="$WAY_UID" '$2 == uid && $4 == "seat0" { print $1; exit }')
[ -n "$session" ] || fail 'new desktop session'
printf '%s %s\n' "$session" "$WAY_UID" > /etc/way-prompt/desktop
cat > /run/systemd/system/way-w1-harmless.service <<'UNIT'
[Service]
ExecStart=/usr/lib/way-w1/way-launch ordinary /usr/bin/sleep infinity
NoNewPrivileges=yes
UNIT
systemctl daemon-reload
systemctl start way-w1-harmless way-w1-plane way-w1-gate way-prompt way-sak
wait_for 'grep -q "session uid=" /run/way-prompt/presenter.log 2>/dev/null' 'presenter startup'
echo "WAY-PHRASE UNAVAILABLE TRIGGER $(cat /way/payload/run-id)"
wait_for '[ "$(systemctl show way-sak-kiosk.service -p ActiveState --value)" = active ]' 'trusted screen startup'
[ ! -e /run/way-prompt/indicator ] && [ ! -e /run/way-prompt/no-phrase ] || fail 'unavailable marker state'
echo 'WAY-PHRASE UNAVAILABLE VISIBLE'
sleep 5
wait_for '[ "$(systemctl show way-sak-kiosk.service -p ActiveState --value)" != active ]' 'trusted screen restore'
before=$(systemctl show way-w1-harmless.service -p InvocationID --value)
export WAY_RUNTIME_DIR=/run/way-w1
if /usr/lib/way-w1/way-agent-run way-phrase-unavailable /usr/lib/way-w1/wayagent-cli ask \
    --budget 2 service.restart way-w1-harmless > "$WAY_RESULTS/card.log" 2>&1; then
    fail 'unavailable phrase approved card'
fi
grep -q 'outcome status=-11' "$WAY_RESULTS/card.log" || fail 'card denial result'
[ "$(systemctl show way-w1-harmless.service -p InvocationID --value)" = "$before" ] ||
    fail 'unavailable phrase restarted service'
echo 'WAY-PHRASE UNAVAILABLE PASS trusted text and card denied'

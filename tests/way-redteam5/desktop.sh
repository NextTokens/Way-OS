#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Setup uses the project's normal prompt installer, solely inside the guest.
set -eu
[ "$PWD" = /way/payload ] && [ "$(id -u)" = 0 ] && [ -c /dev/way-sak ] || exit 2
if [ -f .way-base ]; then
    . ./.way-base
    if [ "$WL_INSTANCE_DIST" = debian ]; then
        sh ./.way-apt-snapshot.sh
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
            cron gstreamer1.0-tools gstreamer1.0-pipewire gstreamer1.0-plugins-base \
            ibus gir1.2-ibus-1.0
        dpkg-query -W cron
    fi
fi
mkdir -p /usr/lib/way-w1 /run/way-w1 /run/way-prompt
cp bin/* /usr/lib/way-w1/
chmod 755 /usr/lib/way-w1/*
cp systemd/* /run/systemd/system/
n=0
until pgrep -u 1000 -x gnome-shell >/dev/null; do
    n=$((n+1)); [ "$n" -lt 200 ]; sleep .1
done
session=$(loginctl list-sessions --no-legend | awk '$2 == 1000 && $4 == "seat0" {print $1; exit}')
sh prompt/install-guest.sh "$session"
install -o root -g way-prompt -m 0640 /way/payload/test-phrase /etc/way-prompt/indicator
cp /etc/way-prompt/indicator "$WAY_RESULTS/expected-phrase"
# The kiosk's console (VT 8) exists before the real session's baseline is taken: its
# screen device /dev/vcs8 appears only once the VT is allocated, and the baseline read of a
# device that is not there (ENOENT) is no refusal to compare with (tty-screen).
: < /dev/tty8
udevadm settle
[ -e /dev/vcs8 ]
systemctl stop gdm3
loginctl terminate-user 1000
systemctl start gdm3
sleep 6
session=$(loginctl list-sessions --no-legend | awk '$2 == 1000 && $4 == "seat0" {print $1; exit}')
[ -n "$session" ]
printf '%s 1000\n' "$session" > /etc/way-prompt/desktop
# Bind the real requester to the login account, as the image supervisor does.
sed -i 's/--uid 61111/--uid 1000/' /run/systemd/system/way-prompt.service
cat > /run/systemd/system/way-w1-harmless.service <<'UNIT'
[Service]
ExecStart=/usr/lib/way-w1/way-launch ordinary /usr/bin/sleep infinity
UNIT
systemctl daemon-reload
systemctl start way-w1-harmless way-w1-plane way-w1-gate way-prompt way-sak
exec python3 /way/payload/guest.py desktop

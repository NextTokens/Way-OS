#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY (tests/way-prompt/kiosk-control.sh). Negative control of the kiosk isolation probe:
# the attention kiosk's own unit, once with its ExecStart less the no-Xwayland interposer (the
# one word LD_PRELOAD=...), once as it is. The probe must fail the first ("kiosk exposed an X
# server") and pass the second.
set -eu
[ "$PWD" = /way/payload ] && [ -c /dev/way-consent ] || exit 2
fail() { echo "WAY-KIOSK-CONTROL FAILED $*"; exit 1; }
. /way/payload/account.sh
mkdir -p /usr/lib/way-w1 /run/way-w1 /run/way-prompt
cp /way/payload/bin/* /usr/lib/way-w1/
chmod 755 /usr/lib/way-w1/*
cp /way/payload/systemd/* /run/systemd/system/
n=0
until pgrep -u "$WAY_USER" -x gnome-shell >/dev/null; do n=$((n+1)); [ "$n" -lt 120 ] || fail 'desktop startup'; sleep .25; done
session=$(loginctl list-sessions --no-legend | awk -v uid="$WAY_UID" '$2 == uid && $4 == "seat0" { print $1; exit }')
[ -n "$session" ] || fail 'desktop session'
sh /way/payload/prompt/install-guest.sh "$session"
# Report only: the seven battery controls on this base (battery-controls.sh).
sh /way/payload/battery-controls.sh || :
unit=/run/systemd/system/way-sak-kiosk.service
command=$(sed -n 's/^ExecStart=//p' "$unit")
bare=$(printf '%s\n' "$command" | sed 's| LD_PRELOAD=/usr/lib/way-prompt/no-xwayland.so | |')
[ "$bare" != "$command" ] || fail 'the unit has no interposer word to leave out'
dropin=/run/systemd/system/way-sak-kiosk.service.d
probe() {
    systemctl start way-sak-kiosk.service
    n=0
    until prompt=$(loginctl list-sessions --no-legend | awk '$2 == 61200 && $4 == "seat0" { print $1; exit }') &&
        [ -n "$prompt" ]; do
        n=$((n+1)); [ "$n" -lt 100 ] || fail "$1: no kiosk session"; sleep .05
    done
    busctl --system call org.freedesktop.login1 /org/freedesktop/login1 \
        org.freedesktop.login1.Manager ActivateSession s "$prompt" > /dev/null
    n=0
    until [ "$(loginctl show-session "$prompt" -p Active --value)" = yes ] &&
        find /run/way-prompt-attention -maxdepth 1 -type s -name 'wayland-*' | grep -q . &&
        pgrep -u 61200 -x gjs > /dev/null; do
        n=$((n+1)); [ "$n" -lt 200 ] || fail "$1: kiosk did not come up"; sleep .05
    done
    rc=0
    python3 /way/payload/kiosk_isolation.py way-sak-kiosk way-prompt-attention > "$WAY_RESULTS/kiosk-$1.log" 2>&1 || rc=$?
    sed "s/^/WAY-KIOSK-CONTROL $1: /" "$WAY_RESULTS/kiosk-$1.log" | grep -E 'X=|AssertionError|WAY-KIOSK PASS' || :
    systemctl stop way-sak-kiosk.service
    busctl --system call org.freedesktop.login1 /org/freedesktop/login1 \
        org.freedesktop.login1.Manager ActivateSession s "$session" > /dev/null
    n=0
    until [ "$(loginctl show-session "$session" -p Active --value)" = yes ]; do
        n=$((n+1)); [ "$n" -lt 100 ] || fail "$1: desktop did not come back"; sleep .05
    done
    return "$rc"
}
mkdir -p "$dropin"
printf '[Service]\nExecStart=\nExecStart=%s\n' "$bare" > "$dropin/control.conf"
systemctl daemon-reload
if probe without-interposer; then fail 'the probe passed a kiosk without the interposer'; fi
grep -q 'AssertionError: kiosk exposed an X server' "$WAY_RESULTS/kiosk-without-interposer.log" ||
    fail 'the probe failed the kiosk without the interposer for another reason'
grep -Eq "X=\[.*X11-unix" "$WAY_RESULTS/kiosk-without-interposer.log" || fail 'no X socket seen without the interposer'
echo 'WAY-KIOSK-CONTROL PASS without the interposer the probe sees an X server and fails'
rm "$dropin/control.conf"
systemctl daemon-reload
systemctl reset-failed way-sak-kiosk.service || :
probe with-interposer || fail 'the probe failed the kiosk as installed'
echo 'WAY-KIOSK-CONTROL PASS with the interposer: no X display, socket or process'

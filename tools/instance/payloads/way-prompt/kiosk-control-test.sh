#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY (tests/way-prompt/kiosk-control.sh). Negative controls of the kiosk checks:
# - the provisioning check (desktop/prompt/kiosk-session check) must fail when the kiosk account
#   could get a user service manager: lingering on; on a logind without user-light the mask
#   removed, or a later drop-in that drops the check from ExecStartPre; with user-light a drop-in
#   that changes the class. Without user-light both kiosk units must refuse to start with the
#   mask removed, before any session of the account exists;
# - the live probe (tests/way-prompt/kiosk_isolation.py) on the attention kiosk's own unit: once
#   with its ExecStart less the no-Xwayland interposer (must fail: "kiosk exposed an X server"),
#   once as installed (must pass), once in a session of class user whose user service manager
#   may start (must fail on the kiosk account).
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
kiosk=/usr/lib/way-prompt/kiosk-session
class=$("$kiosk" class)
kuid=$(id -u way-prompt)
mask=/etc/systemd/system/user@$kuid.service
echo "WAY-KIOSK-CONTROL base logind: $(systemctl --version | head -n 1); kiosk class $class"
for u in way-prompt-kiosk way-sak-kiosk; do
    if [ -f "/run/systemd/system/$u.service.d/session-class.conf" ]; then
        echo "WAY-KIOSK-CONTROL $u drop-in: $(grep -v '^#' "/run/systemd/system/$u.service.d/session-class.conf" | tr '\n' '|')"
    else
        echo "WAY-KIOSK-CONTROL $u: no session-class drop-in; unit sha256 $(sha256sum < "/run/systemd/system/$u.service" | cut -c1-16) (repository $(sha256sum < "/way/payload/prompt/$u.service" | cut -c1-16))"
    fi
done
"$kiosk" check || fail 'the provisioning check failed as installed'
refused() {  # <what> : the provisioning check must fail now
    if "$kiosk" check > "$WAY_RESULTS/check-$1.log" 2>&1; then fail "the check passed with $1"; fi
    echo "WAY-KIOSK-CONTROL PASS check refused $1: $(tail -n 1 "$WAY_RESULTS/check-$1.log")"
}
mkdir -p /var/lib/systemd/linger
touch /var/lib/systemd/linger/way-prompt
refused lingering
rm /var/lib/systemd/linger/way-prompt
if [ "$class" = user ]; then
    rm "$mask"
    systemctl daemon-reload
    refused unmasked
    for u in way-prompt-kiosk way-sak-kiosk; do
        if systemctl start "$u.service" > /dev/null 2>&1; then fail "$u started with the user manager unmasked"; fi
        [ "$(systemctl show "user@$kuid.service" -p ActiveState --value)" = inactive ] &&
            ! loginctl list-sessions --no-legend | awk '$2 == 61200' | grep -q . ||
            fail "$u: a session or manager of the kiosk account appeared"
        journalctl -b -o cat --no-pager -u "$u.service" | grep -m 1 'kiosk-session: FAIL' | sed "s/^/WAY-KIOSK-CONTROL PASS $u refused to start: /"
        systemctl reset-failed "$u.service" 2>/dev/null || :
    done
    ln -s /dev/null "$mask"
    printf '[Service]\nExecStartPre=\nExecStartPre=/bin/true\n' > /run/systemd/system/way-sak-kiosk.service.d/zz-control.conf
    systemctl daemon-reload
    refused 'a drop-in without the check'
else
    printf '[Service]\nEnvironment=XDG_SESSION_CLASS=user\n' > /run/systemd/system/way-sak-kiosk.service.d/zz-control.conf
    systemctl daemon-reload
    refused 'a drop-in with the class user'
fi
rm /run/systemd/system/way-sak-kiosk.service.d/zz-control.conf
systemctl daemon-reload
"$kiosk" check > /dev/null || fail 'the provisioning check did not pass again'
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
    sed "s/^/WAY-KIOSK-CONTROL $1: /" "$WAY_RESULTS/kiosk-$1.log" | grep -E 'X=|AssertionError|WAY-KIOSK PASS|WAY-KIOSK account|WAY-KIOSK session|WAY-KIOSK environment' || :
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
# The kiosk account with a user service manager allowed: class user, the mask gone, the check
# and the symbol test dropped from ExecStartPre. The live probe must fail on the account.
[ ! -e "$mask" ] || rm "$mask"
printf '[Service]\nEnvironment=XDG_SESSION_CLASS=user\nExecStartPre=\nExecStartPre=/bin/true\n' > "$dropin/zz-control.conf"
systemctl daemon-reload
if probe with-user-manager; then fail 'the probe passed a kiosk account with a user manager'; fi
grep -q 'AssertionError: kiosk account' "$WAY_RESULTS/kiosk-with-user-manager.log" ||
    fail 'the probe failed the kiosk with a user manager for another reason'
grep 'WAY-KIOSK account' "$WAY_RESULTS/kiosk-with-user-manager.log" | sed 's/^/WAY-KIOSK-CONTROL with-user-manager: /'
echo 'WAY-KIOSK-CONTROL PASS with a user manager for the kiosk account the probe fails'
rm "$dropin/zz-control.conf"
systemctl stop "user@$kuid.service" 2>/dev/null || :
[ "$class" != user ] || ln -s /dev/null "$mask"
systemctl daemon-reload
"$kiosk" check > /dev/null || fail 'the provisioning check did not pass after the control'

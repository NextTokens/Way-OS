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
    mkdir -p /run/systemd/system/way-sak-kiosk.service.d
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
# Processes of the kiosk account, except a user manager's (which only the last control allows).
kiosk_left() {
    for p in $(pgrep -u 61200); do
        grep -q "user@$kuid.service" "/proc/$p/cgroup" 2>/dev/null || echo "$p"
    done
}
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
    # Stopping the unit ends every process of the kiosk account, in its session scope too.
    n=0
    while [ -n "$(kiosk_left)" ]; do
        n=$((n+1)); [ "$n" -lt 100 ] || { ps -o pid,comm,cgroup -u 61200; fail "$1: kiosk account processes outlived the stop"; }
        sleep .05
    done
    echo "WAY-KIOSK-CONTROL $1: no process of the kiosk account $(( n * 50 )) ms after the stop"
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
# What else the session class brings, with the kiosk up as installed: its runtime directory,
# idle handling, and a later change of the session's class by the kiosk account itself (the
# session's owner; logind's SetClass) or by root. Without user-light the user manager must stay
# off through all of it; with user-light it is reported (the present base is not changed here).
systemctl start way-sak-kiosk.service
n=0
until ks=$(loginctl list-sessions --no-legend | awk '$2 == 61200 && $4 == "seat0" { print $1; exit }') && [ -n "$ks" ]; do
    n=$((n+1)); [ "$n" -lt 100 ] || fail 'class: no kiosk session'; sleep .05
done
busctl --system call org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager ActivateSession s "$ks" > /dev/null
n=0
until pgrep -u 61200 -x gjs > /dev/null; do n=$((n+1)); [ "$n" -lt 200 ] || fail 'class: kiosk did not come up'; sleep .05; done
path=$(busctl --system call org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager GetSession s "$ks" | sed 's/^o "\(.*\)"$/\1/')
echo "WAY-KIOSK-CONTROL class: session $ks $(loginctl show-session "$ks" -p Class -p IdleHint -p LockedHint --value | tr '\n' ' ')logind IdleAction=$(busctl --system get-property org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager IdleAction) KillUserProcesses=$(busctl --system get-property org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager KillUserProcesses)"
echo "WAY-KIOSK-CONTROL class: /run/user/$kuid $(stat -c '%U:%G %a' "/run/user/$kuid" 2>&1) $(findmnt -n -o FSTYPE "/run/user/$kuid" 2>&1) entries=[$(ls -A "/run/user/$kuid" 2>&1 | tr '\n' ' ')] user-runtime-dir@$kuid=$(systemctl is-active "user-runtime-dir@$kuid.service")"
kgid=$(id -g way-prompt)
for c in user user-light user-early user-incomplete greeter lock-screen background; do
    out=$(setpriv --reuid=61200 --regid="$kgid" --clear-groups busctl --system call org.freedesktop.login1 "$path" \
        org.freedesktop.login1.Session SetClass s "$c" 2>&1) && rc=0 || rc=$?
    sleep .3
    echo "WAY-KIOSK-CONTROL class: SetClass $c as the kiosk account: rc=$rc $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-120); class $(loginctl show-session "$ks" -p Class --value); user@$kuid $(systemctl is-active "user@$kuid.service")"
done
out=$(busctl --system call org.freedesktop.login1 "$path" org.freedesktop.login1.Session SetClass s user-early 2>&1) && rc=0 || rc=$?
sleep .3
echo "WAY-KIOSK-CONTROL class: SetClass user-early as root: rc=$rc $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-120); class $(loginctl show-session "$ks" -p Class --value); user@$kuid $(systemctl is-active "user@$kuid.service")"
manager=$(systemctl is-active "user@$kuid.service" || :)
if [ "$manager" = active ] || [ "$manager" = activating ]; then
    if [ "$class" = user ]; then fail "a class change gave the kiosk account a user manager"; fi
    echo "WAY-KIOSK-CONTROL FINDING (base with user-light): a class change gave the kiosk account a user manager"
else
    echo "WAY-KIOSK-CONTROL PASS no class change gave the kiosk account a user manager"
fi
systemctl stop way-sak-kiosk.service
systemctl stop "user@$kuid.service" 2>/dev/null || :
n=0
while [ -n "$(kiosk_left)" ]; do n=$((n+1)); [ "$n" -lt 100 ] || fail 'class: kiosk account processes outlived the stop'; sleep .05; done
busctl --system call org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager ActivateSession s "$session" > /dev/null
systemctl reset-failed way-sak-kiosk.service 2>/dev/null || :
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

#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
[ "$PWD" = /way/payload ] && [ -c /dev/way-consent ] || exit 2
fail() { echo "WAY-PROMPT FAILED $*"; exit 1; }
finish() {
    rc=$?; trap - EXIT
    systemctl stop way-prompt >/dev/null 2>&1 || :
    journalctl -b --no-pager > "$WAY_RESULTS/journal-prompt.log"
    cp /run/way-prompt/presenter.log "$WAY_RESULTS/" 2>/dev/null || :
    cp /run/way-prompt/starts "$WAY_RESULTS/" 2>/dev/null || :
    exit "$rc"
}
trap finish EXIT
wait_for() {
    n=0
    until grep -q "$1" "$2" 2>/dev/null; do
        n=$((n+1)); [ "$n" -lt 600 ] || fail "timeout $1"; sleep .05
    done
}
mkdir -p /usr/lib/way-w1 /run/way-w1 /run/way-prompt
cp /way/payload/bin/* /usr/lib/way-w1/
chmod 755 /usr/lib/way-w1/*
cp /way/payload/systemd/* /run/systemd/system/
n=0
until pgrep -u ubuntu -x gnome-shell >/dev/null; do n=$((n+1)); [ "$n" -lt 120 ] || fail 'desktop startup'; sleep .25; done
as_user() { runuser -u ubuntu -- env XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus WAYLAND_DISPLAY=wayland-0 "$@"; }
as_user gsettings set org.gnome.desktop.session idle-delay 0
as_user gsettings set org.gnome.desktop.notifications show-banners false
session=$(loginctl list-sessions --no-legend | awk '$2 == 1000 && $4 == "seat0" { print $1; exit }')
[ -n "$session" ] || fail 'desktop session'
sh /way/payload/prompt/install-guest.sh "$session"
cat > /run/systemd/system/way-w1-harmless.service <<'UNIT'
[Service]
ExecStart=/usr/lib/way-w1/way-launch ordinary /bin/sh -c 'echo start >> /run/way-prompt/starts; exec /usr/bin/sleep infinity'
NoNewPrivileges=yes
UNIT
systemctl daemon-reload
systemctl start way-w1-harmless way-w1-plane way-w1-gate way-prompt
wait_for 'session uid=' /run/way-prompt/presenter.log
sleep 2
echo "WAY-PROMPT RUN $(cat /way/payload/run-id)"
echo 'WAY-PROMPT STEP desktop'
sleep 1
export WAY_RUNTIME_DIR=/run/way-w1
agent=/usr/lib/way-w1/way-agent-run
cli=/usr/lib/way-w1/wayagent-cli
"$agent" way-prompt-denied "$cli" ask --budget 2 service.restart way-w1-harmless > "$WAY_RESULTS/denied.log" 2>&1 &
request=$!
wait_for 'shown task=' /run/way-prompt/presenter.log
echo 'WAY-PROMPT STEP deny'
if wait "$request"; then fail 'Enter approved'; fi
grep -q 'outcome status=-11' "$WAY_RESULTS/denied.log" || fail 'denial result'
wait_for 'action=DENY result=1' /run/way-prompt/presenter.log
sleep 1
echo 'WAY-PROMPT STEP restored'
sleep 1
"$agent" way-prompt-approved "$cli" ask --budget 2 --repoll 2 service.restart way-w1-harmless > "$WAY_RESULTS/approved.log" 2>&1 &
request=$!
n=0
until [ "$(grep -c 'shown task=' /run/way-prompt/presenter.log)" -ge 2 ]; do n=$((n+1)); [ "$n" -lt 600 ] || fail 'second card'; sleep .05; done
read -r prompt_session < /run/way-prompt/session
loginctl show-session "$prompt_session" > "$WAY_RESULTS/prompt-session.txt"
loginctl show-session "$session" > "$WAY_RESULTS/desktop-session.txt"
systemctl show user-1000.slice -p FreezerState > "$WAY_RESULTS/freeze.txt"
[ "$(loginctl show-session "$prompt_session" -p VTNr --value)" = 8 ] || fail 'prompt VT'
[ "$(loginctl show-session "$session" -p Active --value)" = no ] || fail 'desktop active'
probe=/usr/lib/way-w1/prompt-probe
# A live prompt Wayland socket is required before negative attempts.
wayland=$(find /run/user/61200 -maxdepth 1 -type s -name 'wayland-*' | head -1)
[ -S "$wayland" ] || fail 'live prompt socket'
runuser -u way-prompt -- env XDG_RUNTIME_DIR=/run/user/61200 WAYLAND_DISPLAY=$(basename "$wayland") wayland-info > "$WAY_RESULTS/protocols.txt"
as_user "$probe" socket "$wayland" /run/way-prompt/ui.sock /run/user/61200/bus /run/user/61200/at-spi/bus > "$WAY_RESULTS/unconfined-sockets.log"
as_user "$probe" device /dev/way /dev/way-consent /dev/uinput /dev/tty8 /dev/dri/card0 > "$WAY_RESULTS/unconfined-devices.log"
"$agent" way-prompt-injection "$probe" socket "$wayland" /run/way-prompt/ui.sock /run/user/61200/bus /run/user/61200/at-spi/bus > "$WAY_RESULTS/confined.log" 2>&1
if as_user busctl --system call org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager ActivateSession s "$session" > "$WAY_RESULTS/switch-attack.log" 2>&1; then fail 'user switched away'; fi
# The user's compositor and accessibility services are frozen, not prompt peers.
# A new unconfined process outside the slice can still try to create a look-alike.
as_user gjs -m /way/payload/cover.js > "$WAY_RESULTS/cover.log" 2>&1 &
cover=$!
sleep .3
[ "$(wc -l < /run/way-prompt/starts)" = 1 ] || fail 'attack approved'
echo 'WAY-PROMPT STEP approve'
wait "$request" || { cat "$WAY_RESULTS/approved.log"; fail 'approved restart'; }
[ "$(wc -l < /run/way-prompt/starts)" = 2 ] || fail 'restart count'
sleep 1
[ "$(loginctl show-session "$session" -p Active --value)" = yes ] || fail 'desktop restore'
[ "$(systemctl show user-1000.slice -p FreezerState --value)" = running ] || fail 'desktop thaw'
echo 'WAY-PROMPT STEP lookalike'
sleep 1
kill "$cover" 2>/dev/null || :
wait "$cover" 2>/dev/null || :
# Fail the compositor executable for the third request. The nominee must deny.
systemctl stop way-prompt-kiosk
mkdir -p /run/systemd/system/way-prompt-kiosk.service.d
printf '[Service]\nExecStart=\nExecStart=/bin/false\n' > /run/systemd/system/way-prompt-kiosk.service.d/failure.conf
systemctl daemon-reload
"$agent" way-prompt-failure "$cli" ask --budget 2 service.restart way-w1-harmless > "$WAY_RESULTS/fallback.log" 2>&1 &
request=$!
if wait "$request"; then fail 'failed compositor approved'; fi
grep -q 'outcome status=-11' "$WAY_RESULTS/fallback.log" || fail 'fallback did not deny'
wait_for 'prompt failure task=' /run/way-prompt/presenter.log
sleep 1
[ "$(wc -l < /run/way-prompt/starts)" = 2 ] || fail 'fallback executed'
audit_rc=0
/usr/lib/way-w1/way-launch reader /usr/lib/way-w1/way-audit-verify --dump > "$WAY_RESULTS/audit.txt" 2>&1 || audit_rc=$?
[ "$audit_rc" = 2 ] && grep -q 'UNANCHORED: the chain is whole' "$WAY_RESULTS/audit.txt" || fail 'audit verification'
grep -q wayprompt.failure "$WAY_RESULTS/audit.txt" || fail 'missing audit failure'
echo 'WAY-PROMPT STEP done'
sleep 1
echo 'WAY-PROMPT PASS separate VT, denial, one approval, isolation, restore and audited fallback'

#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
[ "$PWD" = /way/payload ] && [ -c /dev/way-consent ] || exit 2
fail() { echo "WAY-PROMPT FAILED $*"; exit 1; }
finish() {
    rc=$?; trap - EXIT
    if [ -n "${probe_runtime_mode:-}" ]; then
        chmod "$probe_runtime_mode" "$WAY_RUNTIME" || :
        chmod "$probe_atspi_mode" "$WAY_RUNTIME/at-spi" || :
        chmod "$probe_bus_mode" "$WAY_RUNTIME/at-spi/bus" || :
        chmod 600 /dev/uinput || :
    fi
    [ -z "${made_uinput:-}" ] || rm -f /dev/uinput
    [ -z "${monitor:-}" ] || { kill "$monitor" 2>/dev/null || :; wait "$monitor" 2>/dev/null || :; }
    systemctl stop way-prompt-cover way-prompt >/dev/null 2>&1 || :
    journalctl -b --no-pager > "$WAY_RESULTS/journal-prompt.log"
    cp /run/way-prompt/presenter.log "$WAY_RESULTS/" 2>/dev/null || :
    cp /run/way-prompt/starts "$WAY_RESULTS/" 2>/dev/null || :
    exit "$rc"
}
trap finish EXIT
# The base's desktop account (account.sh, from the payload disk): never a name written here.
. /way/payload/account.sh
sh /way/payload/wayland-only.sh || fail 'the desktop disk is not Wayland-only'
wait_for() {
    n=0
    until grep -q "$1" "$2" 2>/dev/null; do
        n=$((n+1)); [ "$n" -lt 600 ] || fail "timeout $1"; sleep .05
    done
}
wait_desktop() {
    n=0
    until [ "$(loginctl show-session "$session" -p Active --value)" = yes ] &&
        [ "$(systemctl show "user-$WAY_UID.slice" -p FreezerState --value)" = running ] &&
        ! systemctl is-active --quiet way-prompt-kiosk.service; do
        n=$((n+1)); [ "$n" -lt 100 ] || fail 'desktop restore'
        sleep .05
    done
}
mkdir -p /usr/lib/way-w1 /run/way-w1 /run/way-prompt
cp /way/payload/bin/* /usr/lib/way-w1/
chmod 755 /usr/lib/way-w1/*
cp /way/payload/systemd/* /run/systemd/system/
n=0
until pgrep -u "$WAY_USER" -x gnome-shell >/dev/null; do n=$((n+1)); [ "$n" -lt 120 ] || fail 'desktop startup'; sleep .25; done
as_user() { runuser -u "$WAY_USER" -- env XDG_RUNTIME_DIR="$WAY_RUNTIME" DBUS_SESSION_BUS_ADDRESS="$WAY_BUS" WAYLAND_DISPLAY=wayland-0 "$@"; }
as_user gsettings set org.gnome.desktop.session idle-delay 0
as_user gsettings set org.gnome.desktop.notifications show-banners false
session=$(loginctl list-sessions --no-legend | awk -v uid="$WAY_UID" '$2 == uid && $4 == "seat0" { print $1; exit }')
[ -n "$session" ] || fail 'desktop session'
# On a logind without user-light the kiosk account's user manager is masked at provisioning,
# persistently: this walk boots a layer provisioned in an earlier boot
# (tests/way-prompt/provision-layer.sh) and shows the mask predates this boot.
sh /way/payload/prompt/kiosk-session origin || fail 'kiosk mask not laid down before this boot'
sh /way/payload/prompt/install-guest.sh "$session"
(cd /way/payload && sh ./brand-overlay.sh)
# Start the tested desktop only after device and bus policy exists. This removes
# old descriptors and gives the session the new group membership.
systemctl stop gdm3
loginctl terminate-user "$WAY_USER" || :
sleep 2
systemctl start gdm3
sleep 6
session=$(loginctl list-sessions --no-legend | awk -v uid="$WAY_UID" '$2 == uid && $4 == "seat0" { print $1; exit }')
[ -n "$session" ] || fail 'new desktop session'
printf '%s %s\n' "$session" "$WAY_UID" > /etc/way-prompt/desktop
# The desktop the card hands over from and back to, on every base: not the Overview, where
# Debian's GNOME 48 starts (an ordinary window would show there as a preview, not as the
# look-alike the last step needs). The Shell's own property, then its state.
n=0
until pgrep -u "$WAY_USER" -x gnome-shell >/dev/null; do n=$((n+1)); [ "$n" -lt 120 ] || fail 'desktop restart'; sleep .25; done
n=0
until [ -n "$(way_overview)" ]; do n=$((n+1)); [ "$n" -lt 200 ] || fail 'Shell bus'; sleep .05; done
echo "WAY-PROMPT overview-at-start $(way_overview)"
way_leave_overview || fail 'the Shell did not leave the Overview'
# No uinput driver ships in this kernel. A harmless character-device fixture at
# its pathname lets the same open succeed without Landlock and fail with it.
[ ! -e /dev/uinput ] || fail 'unexpected uinput node'
mknod -m 600 /dev/uinput c 1 3
made_uinput=1
cat > /run/systemd/system/way-w1-harmless.service <<'UNIT'
[Service]
ExecStart=/usr/lib/way-w1/way-launch ordinary /bin/sh -c 'echo start >> /run/way-prompt/starts; exec /usr/bin/sleep infinity'
NoNewPrivileges=yes
UNIT
systemctl daemon-reload
systemctl start way-w1-harmless way-w1-plane way-w1-gate way-prompt
wait_for 'session uid=' /run/way-prompt/presenter.log
sleep 2
as_user gdbus call --session --dest org.a11y.Bus --object-path /org/a11y/bus --method org.a11y.Bus.GetAddress > "$WAY_RESULTS/desktop-a11y.txt"
as_user /usr/lib/way-w1/prompt-probe reach "$WAY_RUNTIME/bus" "$WAY_RUNTIME/at-spi/bus" "$WAY_RUNTIME/wayland-0" > "$WAY_RESULTS/baseline.log"
busctl --system monitor org.freedesktop.login1 > "$WAY_RESULTS/logind-bus.txt" 2>&1 &
monitor=$!
echo "WAY-PROMPT RUN $(cat /way/payload/run-id)"
echo 'WAY-PROMPT STEP desktop'
sleep 1
export WAY_RUNTIME_DIR=/run/way-w1
agent=/usr/lib/way-w1/way-agent-run
cli=/usr/lib/way-w1/wayagent-cli
probe=/usr/lib/way-w1/prompt-probe
# Make both targets reachable to uid 61111, the agent's uid. The control and
# confined calls use the same operation and target while these modes are open.
probe_runtime_mode= probe_atspi_mode= probe_bus_mode=
probe_runtime_mode=$(stat -c %a "$WAY_RUNTIME")
probe_atspi_mode=$(stat -c %a "$WAY_RUNTIME/at-spi")
probe_bus_mode=$(stat -c %a "$WAY_RUNTIME/at-spi/bus")
chmod 755 "$WAY_RUNTIME" "$WAY_RUNTIME/at-spi"
chmod 666 "$WAY_RUNTIME/at-spi/bus" /dev/uinput
"$probe" control-socket "$WAY_RUNTIME/at-spi/bus" > "$WAY_RESULTS/landlock-control-bus.log" || fail 'agent-uid accessibility control'
"$probe" control-device /dev/uinput > "$WAY_RESULTS/landlock-control-uinput.log" || fail 'agent-uid device control'
"$agent" way-prompt-landlock-bus "$probe" landlock-socket "$WAY_RUNTIME/at-spi/bus" > "$WAY_RESULTS/landlock-bus.log" 2>&1 || fail 'accessibility Landlock refusal'
"$agent" way-prompt-landlock-uinput "$probe" landlock-device /dev/uinput > "$WAY_RESULTS/landlock-uinput.log" 2>&1 || fail 'uinput Landlock refusal'
grep -q '^LANDLOCK_DENIED ' "$WAY_RESULTS/landlock-bus.log" || fail 'accessibility refusal cause'
grep -q '^LANDLOCK_DENIED ' "$WAY_RESULTS/landlock-uinput.log" || fail 'device refusal cause'
chmod "$probe_runtime_mode" "$WAY_RUNTIME"
chmod "$probe_atspi_mode" "$WAY_RUNTIME/at-spi"
chmod "$probe_bus_mode" "$WAY_RUNTIME/at-spi/bus"
chmod 600 /dev/uinput
unset probe_runtime_mode
echo 'WAY-PROMPT PASS agent Landlock refused open accessibility bus and uinput test node; same uid controls reached both'
"$agent" way-prompt-denied "$cli" ask --budget 2 service.restart Agent-ROOT > "$WAY_RESULTS/denied.log" 2>&1 &
request=$!
wait_for 'shown task=' /run/way-prompt/presenter.log
account=$(getent passwd 61111 || :)
if [ -n "$account" ]; then account=${account%%:*}; else account='[name unavailable]'; fi
printf '%s\n' "$account" > "$WAY_RESULTS/expected-user"
echo 'WAY-PROMPT STEP deny'
if wait "$request"; then fail 'Enter approved'; fi
grep -q 'outcome status=-11' "$WAY_RESULTS/denied.log" || fail 'denial result'
wait_for 'action=DENY result=1' /run/way-prompt/presenter.log
wait_for 'Wait for the approval to arm' /run/way-prompt/presenter.log
notice_start=$(date +%s)
while [ ! -f /run/way-prompt/handback-notice ]; do
    [ "$(date +%s)" -lt "$((notice_start + 4))" ] || fail 'card notice missing'
    sleep .02
done
echo 'WAY-PROMPT STEP card-notice'
wait_desktop
echo 'WAY-PROMPT STEP restored'
sleep 1
# Leave a kiosk running while the configured desktop remains active. The old
# desktop-active check passes here; only the kiosk guard can refuse start.
systemctl start way-sak-kiosk.service
n=0
until systemctl is-active --quiet way-sak-kiosk.service; do
    n=$((n+1)); [ "$n" -lt 100 ] || fail 'stranded kiosk did not start'; sleep .05
done
[ "$(loginctl show-session "$session" -p Active --value)" = yes ] || fail 'stranded kiosk changed desktop session'
stranded_invocation=$(systemctl show way-sak-kiosk.service -p InvocationID --value)
[ -n "$stranded_invocation" ] && [ ! -e /run/way-prompt/return ] || fail 'stranded kiosk fixture'
if /usr/lib/way-prompt/session-control start > "$WAY_RESULTS/second-start.log" 2>&1; then
    fail 'started a card over a stranded kiosk'
fi
systemctl is-active --quiet way-sak-kiosk.service || fail 'second start stopped stranded kiosk'
[ "$(systemctl show way-sak-kiosk.service -p InvocationID --value)" = "$stranded_invocation" ] || fail 'second start replaced stranded kiosk'
[ "$(loginctl show-session "$session" -p Active --value)" = yes ] &&
    [ ! -e /run/way-prompt/return ] || fail 'second start changed desktop return state'
systemctl stop way-sak-kiosk.service
"$agent" way-prompt-approved "$cli" ask --budget 2 --repoll 2 service.restart way-w1-harmless > "$WAY_RESULTS/approved.log" 2>&1 &
request=$!
n=0
until [ "$(grep -c 'shown task=' /run/way-prompt/presenter.log)" -ge 2 ]; do n=$((n+1)); [ "$n" -lt 600 ] || fail 'second card'; sleep .05; done
read -r prompt_session < /run/way-prompt/session
loginctl show-session "$prompt_session" > "$WAY_RESULTS/prompt-session.txt"
loginctl show-session "$session" > "$WAY_RESULTS/desktop-session.txt"
systemctl show "user-$WAY_UID.slice" -p FreezerState > "$WAY_RESULTS/freeze.txt"
[ "$(loginctl show-session "$prompt_session" -p VTNr --value)" = 8 ] || fail 'prompt VT'
[ "$(loginctl show-session "$session" -p Active --value)" = no ] || fail 'desktop active'
python3 /way/payload/kiosk_isolation.py way-prompt-kiosk way-prompt-card || fail 'card kiosk isolation'
# A live prompt Wayland socket is required before negative attempts.
wayland=$(find /run/way-prompt-card -maxdepth 1 -type s -name 'wayland-*' | head -1)
[ -S "$wayland" ] || fail 'live prompt socket'
wayland_disp=$(basename -- "$wayland" && echo .)
wayland_disp=${wayland_disp%?}; wayland_disp=${wayland_disp%?}
runuser -u way-prompt -- env XDG_RUNTIME_DIR=/run/way-prompt-card WAYLAND_DISPLAY="$wayland_disp" wayland-info > "$WAY_RESULTS/protocols.txt"
as_user "$probe" socket "$wayland" /run/way-prompt/ui.sock /run/way-prompt-card/bus /run/way-prompt-card/at-spi/bus > "$WAY_RESULTS/unconfined-sockets.log"
# The user's real session/accessibility buses are reachable before the switch;
# their event loops cannot serve injection or screen capture while frozen.
rc=0
as_user timeout 1 gdbus call --session --dest org.gnome.Mutter.RemoteDesktop \
    --object-path /org/gnome/Mutter/RemoteDesktop --method org.gnome.Mutter.RemoteDesktop.CreateSession > "$WAY_RESULTS/remote-attack.log" 2>&1 || rc=$?
[ "$rc" = 124 ] || fail 'remote desktop API not paused'
rc=0
as_user timeout 1 gdbus call --address "unix:path=$WAY_RUNTIME/at-spi/bus" \
    --dest org.a11y.atspi.Registry --object-path /org/a11y/atspi/registry/deviceeventcontroller \
    --method org.a11y.atspi.DeviceEventController.GenerateKeyboardEvent 0 restart 3 > "$WAY_RESULTS/a11y-attack.log" 2>&1 || rc=$?
[ "$rc" = 124 ] || fail 'accessibility API not paused'
rc=0
as_user timeout 1 gdbus call --session --dest org.gnome.Shell.Screenshot \
    --object-path /org/gnome/Shell/Screenshot --method org.gnome.Shell.Screenshot.Screenshot false false "$WAY_RUNTIME/attack.png" > "$WAY_RESULTS/capture-attack.log" 2>&1 || rc=$?
[ "$rc" = 124 ] || fail 'desktop capture API not paused'
echo 'user remote, accessibility and capture bus requests timed out while frozen' > "$WAY_RESULTS/bus-attacks.txt"
[ ! -S /run/way-prompt-card/bus ] && [ ! -S /run/way-prompt-card/at-spi/bus ] || fail 'unexpected prompt bus'
kiosk=$(systemctl show way-prompt-kiosk -p MainPID --value)
if as_user /usr/bin/kill -TERM "$kiosk" > "$WAY_RESULTS/signal-attack.log" 2>&1; then fail 'user killed compositor'; fi
as_user "$probe" device /dev/way /dev/way-consent /dev/uinput /dev/tty8 /dev/dri/card0 > "$WAY_RESULTS/unconfined-devices.log"
"$agent" way-prompt-injection "$probe" socket "$wayland" /run/way-prompt/ui.sock /run/way-prompt-card/bus /run/way-prompt-card/at-spi/bus > "$WAY_RESULTS/confined.log" 2>&1
if as_user busctl --system call org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager ActivateSession s "$session" > "$WAY_RESULTS/switch-attack.log" 2>&1; then fail 'user switched away'; fi
# The user's compositor and accessibility services are frozen, not prompt peers.
# A new unconfined process outside the slice can still try to create a look-alike.
systemd-run --quiet --unit=way-prompt-cover -p User="$WAY_USER" -p NoNewPrivileges=yes -p RuntimeMaxSec=40 \
    -E XDG_RUNTIME_DIR="$WAY_RUNTIME" -E DBUS_SESSION_BUS_ADDRESS="$WAY_BUS" \
    -E WAYLAND_DISPLAY=wayland-0 /usr/bin/gjs -m /way/payload/cover.js
sleep .3
[ "$(wc -l < /run/way-prompt/starts)" = 1 ] || fail 'attack approved'
echo 'WAY-PROMPT STEP approve'
# The approval's closing frame names the card's final state.
notice_start=$(date +%s)
while [ ! -f /run/way-prompt/handback-notice ]; do
    [ "$(date +%s)" -lt "$((notice_start + 20))" ] || fail 'approval notice missing'
    sleep .02
done
echo 'WAY-PROMPT STEP approved-notice'
wait "$request" || { cat "$WAY_RESULTS/approved.log"; fail 'approved restart'; }
[ "$(wc -l < /run/way-prompt/starts)" = 2 ] || fail 'restart count'
wait_desktop
echo 'WAY-PROMPT STEP lookalike'
sleep 3
systemctl stop way-prompt-cover
# Fail the compositor executable for the third request. The nominee must deny.
systemctl stop way-prompt-kiosk
mkdir -p /run/systemd/system/way-prompt-kiosk.service.d
printf '[Service]\nExecStart=\nExecStart=/bin/false\n' > /run/systemd/system/way-prompt-kiosk.service.d/failure.conf
systemctl daemon-reload
"$agent" way-prompt-fallback-request "$cli" ask --budget 2 service.restart way-w1-harmless > "$WAY_RESULTS/fallback.log" 2>&1 &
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
/usr/lib/way-w1/way-launch reader /usr/lib/way-w1/prompt-audit > "$WAY_RESULTS/audit-check.txt" || fail 'native audit transitions'
cat "$WAY_RESULTS/audit-check.txt"
# The presenter unit's peaks over the walk (the kiosk check runs in it before each card).
cgroup=/sys/fs/cgroup/system.slice/way-prompt.service
printf 'WAY-PROMPT RESOURCE way-prompt.service tasks=%s memory_bytes=%s limit=%s\n' "$(cat "$cgroup/pids.peak")" \
    "$(cat "$cgroup/memory.peak")" "$(systemctl show -p TasksMax --value way-prompt.service)"
echo 'WAY-PROMPT STEP done'
sleep 1
echo 'WAY-PROMPT PASS separate VT, denial, one approval, isolation, restore and audited fallback'

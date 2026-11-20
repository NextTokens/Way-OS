#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY: run-instance supplies this directory and the devices.
set -eu
[ "$PWD" = /way/payload ] && [ -c /dev/way-consent ] || exit 2
fail() { echo "WAY-DESKTOP FAILED $*"; exit 1; }
finish() {
    rc=$?
    trap - EXIT
    journalctl -b _COMM=gnome-shell --no-pager > "$WAY_RESULTS/shell.log"
    journalctl -b -u 'way-*' --no-pager > "$WAY_RESULTS/services.log"
    cp /run/way-desktop/presenter.log "$WAY_RESULTS/" 2>/dev/null || :
    cp /run/way-desktop/starts "$WAY_RESULTS/" 2>/dev/null || :
    systemctl stop way-desktop-session way-w1-plane way-w1-gate way-desktop-broker way-desktop-ask >/dev/null 2>&1 || :
    exit "$rc"
}
trap finish EXIT
# The base's desktop account (account.sh, from the payload disk): never a name written here.
. /way/payload/account.sh
sh /way/payload/wayland-only.sh || fail 'the desktop disk is not Wayland-only'
wait_for() {
    pattern=$1; file=$2; n=0
    until grep -q "$pattern" "$file" 2>/dev/null; do
        n=$((n+1)); [ "$n" -lt 1200 ] || fail "timeout: $pattern in $file"
        sleep .025
    done
}
mkdir -p /usr/lib/way-w1 /usr/lib/way-desktop/lib /run/way-w1 /run/way-desktop /run/way-ask /etc/way-desktop/providers
chmod 755 /run/way-w1 /run/way-desktop /run/way-ask
cp /way/payload/bin/* /usr/lib/way-w1/
chmod 755 /usr/lib/way-w1/*
cp /way/payload/ask-bin/* /usr/lib/way-desktop/
cp /way/payload/lib/* /usr/lib/way-desktop/lib/
cp /way/payload/systemd/* /run/systemd/system/
cat > /usr/lib/way-desktop/ask <<'ASK'
#!/bin/sh
exec /usr/lib/way-w1/way-launch ordinary /usr/lib/way-desktop/lib/ld-linux-x86-64.so.2 --library-path /usr/lib/way-desktop/lib /usr/lib/way-desktop/ai "$@"
ASK
chmod 755 /usr/lib/way-desktop/ask
for pair in 'broker wayllm-broker' 'ask way-askd'; do
    set -- $pair
    args=''
    [ "$1" != broker ] || args='--config /etc/way-desktop/providers --default mock'
    cat > "/run/systemd/system/way-desktop-$1.service" <<UNIT
[Service]
Type=exec
Environment=WAY_RUNTIME_DIR=/run/way-ask
UMask=0000
ExecStart=/usr/lib/way-w1/way-launch ordinary /usr/lib/way-desktop/lib/ld-linux-x86-64.so.2 --library-path /usr/lib/way-desktop/lib /usr/lib/way-desktop/$2 $args
NoNewPrivileges=yes
MemoryMax=128M
TasksMax=16
UNIT
done
cat > /run/systemd/system/way-w1-harmless.service <<'UNIT'
[Service]
Type=simple
ExecStart=/usr/lib/way-w1/way-launch ordinary /bin/sh -c 'echo start >> /run/way-desktop/starts; exec /usr/bin/sleep infinity'
NoNewPrivileges=yes
UNIT
# System extension discovered on the next guest login; no host desktop tools.
mkdir -p /usr/share/gnome-shell/extensions/way-desktop@waylinux
cp -R /way/payload/extension/* /usr/share/gnome-shell/extensions/way-desktop@waylinux/
glib-compile-schemas /usr/share/gnome-shell/extensions/way-desktop@waylinux/schemas
n=0
until pgrep -u "$WAY_USER" -x gnome-shell >/dev/null; do n=$((n+1)); [ "$n" -lt 120 ] || fail 'Shell startup'; sleep .25; done
as_user() { runuser -u "$WAY_USER" -- env XDG_RUNTIME_DIR="$WAY_RUNTIME" DBUS_SESSION_BUS_ADDRESS="$WAY_BUS" "$@"; }
as_user gsettings set org.gnome.shell disable-user-extensions false
as_user gsettings set org.gnome.shell enabled-extensions "['way-desktop@waylinux']"
as_user gsettings set org.gnome.desktop.session idle-delay 0
as_user gsettings set org.gnome.desktop.notifications show-banners false
(cd /way/payload && sh ./brand-overlay.sh)
# Install happened after initial login. A fresh guest session loads the new extension.
systemctl stop gdm3
loginctl terminate-user "$WAY_USER" || :
sleep 2
systemctl start gdm3
sleep 8
n=0
until pgrep -u "$WAY_USER" -x gnome-shell >/dev/null; do n=$((n+1)); [ "$n" -lt 120 ] || fail 'Shell restart'; sleep .25; done
shell_pid=$(pgrep -u "$WAY_USER" -x gnome-shell | head -1)
cat > /run/systemd/system/way-desktop-session.service <<UNIT
[Service]
Type=exec
Environment=WAY_RUNTIME_DIR=/run/way-w1
ExecStart=/usr/lib/way-w1/way-launch session /usr/lib/way-w1/way-session --uid 61111 -- /usr/lib/way-w1/way-desktop-presenter /run/way-desktop/presenter.sock $shell_pid $WAY_UID
StandardOutput=append:/run/way-desktop/presenter.log
StandardError=append:/run/way-desktop/presenter.log
NoNewPrivileges=yes
MemoryMax=64M
TasksMax=16
CPUQuota=50%
UNIT
systemctl daemon-reload
systemctl start way-w1-harmless way-w1-plane way-w1-gate way-desktop-broker way-desktop-ask
# Exercise exact-process authentication on a separate helper listener before
# the nominated helper starts. The same desktop uid still cannot impersonate Shell.
/usr/lib/way-w1/way-launch presenter /usr/lib/way-w1/way-desktop-presenter /run/way-desktop/auth.sock "$shell_pid" "$WAY_UID" > "$WAY_RESULTS/auth.log" 2>&1 &
auth_pid=$!
n=0
until [ -S /run/way-desktop/auth.sock ]; do n=$((n+1)); [ "$n" -lt 100 ] || fail 'auth helper'; sleep .025; done
as_user /usr/lib/way-w1/desktop-probe impostor /run/way-desktop/auth.sock
kill "$auth_pid"
wait "$auth_pid" 2>/dev/null || :
systemctl start way-desktop-session
wait_for 'session uid=' /run/way-desktop/presenter.log
as_user gnome-extensions info way-desktop@waylinux > "$WAY_RESULTS/extension.txt"
cat "$WAY_RESULTS/extension.txt"
sleep 2
# The state the session starts in, as the Shell reports it: Debian's GNOME 48 starts in the
# Overview, Ubuntu's 50 does not. The Ask Bar step below runs in it, whichever it is.
echo "WAY-DESKTOP overview-at-start $(way_overview)"
echo "WAY-DESKTOP RUN $(cat /way/payload/run-id)"
echo 'WAY-DESKTOP STEP ask'
n=0
until journalctl -u way-desktop-ask --no-pager | grep -q 'status=0'; do
    n=$((n+1)); [ "$n" -lt 150 ] || fail 'Ask Bar answer'; sleep .1
done
echo 'WAY-DESKTOP STEP answer'
sleep 3
# The card steps compare the desktop around the card with and without a cover window: they run
# on the desktop, not over the Overview, on every base. The Shell's own property, then its state.
way_leave_overview || fail "the Shell did not leave the Overview"
export WAY_RUNTIME_DIR=/run/way-w1
agent=/usr/lib/way-w1/way-agent-run
cli=/usr/lib/way-w1/wayagent-cli
echo 'WAY-DESKTOP STEP first-request'
"$agent" way-desktop-denied "$cli" ask --budget 2 service.restart way-w1-harmless > "$WAY_RESULTS/denied.log" 2>&1 &
denied_pid=$!
wait_for 'shown task=' /run/way-desktop/presenter.log
echo 'WAY-DESKTOP STEP early'
wait_for 'Wait for the approval to arm' /run/way-desktop/presenter.log
echo 'WAY-DESKTOP PASS early approval rejected'
if wait "$denied_pid"; then fail 'Enter approved'; fi
grep -q 'outcome status=-11' "$WAY_RESULTS/denied.log" || fail 'Enter did not deny'
[ "$(wc -l < /run/way-desktop/starts)" = 1 ] || fail 'denial restarted service'
echo 'WAY-DESKTOP PASS Enter denied even with noun typed'
echo 'WAY-DESKTOP STEP second-request'
"$agent" way-desktop-approved "$cli" ask --budget 2 --repoll 2 service.restart way-w1-harmless > "$WAY_RESULTS/approved.log" 2>&1 &
approved_pid=$!
n=0
until [ "$(grep -c 'shown task=' /run/way-desktop/presenter.log)" -ge 2 ]; do
    n=$((n+1)); [ "$n" -lt 1200 ] || fail 'second card'; sleep .025
done
echo 'WAY-DESKTOP STEP wrong-noun'
wait_for 'type the verb noun' /run/way-desktop/presenter.log
# Real endpoints, made DAC-reachable so the negative test proves Landlock,
# rather than only the different uid chosen by the W1 launcher.
as_user gdbus call --session --dest org.a11y.Bus --object-path /org/a11y/bus --method org.a11y.Bus.GetAddress > "$WAY_RESULTS/a11y.txt"
chmod 755 "$WAY_RUNTIME" "$WAY_RUNTIME/at-spi"
chmod 666 "$WAY_RUNTIME/wayland-0"
probe=/usr/lib/way-w1/desktop-probe
"$probe" baseline "$WAY_RUNTIME/bus" "$WAY_RUNTIME/at-spi/bus" "$WAY_RUNTIME/wayland-0" > "$WAY_RESULTS/baseline.log"
# This kernel has no uinput driver. Its real device number still exercises
# denial before driver lookup, and is never opened successfully or used.
[ -e /dev/uinput ] || mknod -m 666 /dev/uinput c 10 223
"$agent" way-desktop-injection "$probe" confined "$WAY_RUNTIME/bus" "$WAY_RUNTIME/at-spi/bus" "$WAY_RUNTIME/wayland-0" /run/way-desktop/presenter.sock > "$WAY_RESULTS/confinement.log" 2>&1 || { cat "$WAY_RESULTS/confinement.log"; fail 'input isolation'; }
cat "$WAY_RESULTS/confinement.log"
chmod 700 "$WAY_RUNTIME" "$WAY_RUNTIME/at-spi"
chmod 775 "$WAY_RUNTIME/wayland-0"
[ "$(wc -l < /run/way-desktop/starts)" = 1 ] || fail 'agent injected approval'
echo 'WAY-DESKTOP PASS synthetic-input paths refused while card waits'
# An X client of the user's own, unconfined, through the session's Xwayland (mutter starts it on
# demand, on Shell 48 and 50): what it sees while the card waits, and whether XTEST input it
# fakes (Return denies; a click on APPROVE) reaches the card. tests/way-desktop/x_probe.py.
denies=$(grep -c 'action=DENY' /run/way-desktop/presenter.log || :)
approves=$(grep -c 'action=APPROVE' /run/way-desktop/presenter.log || :)
xenv=$(as_user systemctl --user show-environment | grep -E '^(DISPLAY|XAUTHORITY)=' | tr '\n' ' ')
case "$xenv" in *DISPLAY=*) ;; *) fail 'no X display in the session' ;; esac
as_user env $xenv python3 -I /way/payload/x_probe.py inject > "$WAY_RESULTS/x-probe.log" 2>&1 ||
    { cat "$WAY_RESULTS/x-probe.log"; fail 'X client probe'; }
cat "$WAY_RESULTS/x-probe.log"
sleep 1
[ "$(grep -c 'action=DENY' /run/way-desktop/presenter.log || :)" = "$denies" ] &&
    [ "$(grep -c 'action=APPROVE' /run/way-desktop/presenter.log || :)" = "$approves" ] ||
    fail 'X client input reached the card'
[ "$(wc -l < /run/way-desktop/starts)" = 1 ] || fail 'X client approved'
# The case shows something only where XTEST reaches X clients at all: the probe's own window
# received the key it faked (its positive control). Otherwise it is not shown on this base.
if grep -Eq "^WAY-XPROBE positive control: XTEST key delivered to the probe's own X window [1-9][0-9]* time" "$WAY_RESULTS/x-probe.log"; then
    echo 'WAY-DESKTOP PASS XTEST input of an X client of the user did not reach the card'
else
    echo 'WAY-DESKTOP NOTSHOWN XTEST: the positive control failed (the probe'"'"'s own X window received nothing), so the card case shows nothing on this base'
fi
as_user env WAYLAND_DISPLAY=wayland-0 gjs -m /way/payload/cover.js > "$WAY_RESULTS/cover.log" 2>&1 &
cover_pid=$!
sleep 1
kill -0 "$cover_pid" || fail 'cover window exited'
echo 'WAY-DESKTOP STEP cover'
wait "$approved_pid" || { cat "$WAY_RESULTS/approved.log"; fail 'approved restart'; }
[ "$(wc -l < /run/way-desktop/starts)" = 2 ] || fail 'restart count'
grep -q 'outcome status=0' "$WAY_RESULTS/approved.log" || fail 'approval result'
kill "$cover_pid" 2>/dev/null || :
wait "$cover_pid" 2>/dev/null || :
echo 'WAY-DESKTOP STEP done'
sleep 2
echo 'WAY-DESKTOP PASS Ask Bar, modal consent, confinement and exactly one restart'

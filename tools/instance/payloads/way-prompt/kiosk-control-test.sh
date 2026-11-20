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
# The code before the review's fixes, when the run carries it (tests/way-prompt/kiosk-control.sh,
# WL_KIOSK_CONTROL_BEFORE): each control also records what that code said of the same state.
before=/way/payload/before
before_check() {
    [ -f "$before/kiosk-session" ] || return 0
    if sh "$before/kiosk-session" check > "$WAY_RESULTS/before-check-$1.log" 2>&1; then
        echo "WAY-KIOSK-CONTROL before the fix, the check passed with $1"
    else
        echo "WAY-KIOSK-CONTROL before the fix, the check also failed with $1: $(tail -n 1 "$WAY_RESULTS/before-check-$1.log")"
    fi
}
refused() {  # <what> : the provisioning check must fail now
    if "$kiosk" check > "$WAY_RESULTS/check-$1.log" 2>&1; then fail "the check passed with $1"; fi
    echo "WAY-KIOSK-CONTROL PASS check refused $1: $(tail -n 1 "$WAY_RESULTS/check-$1.log")"
    before_check "$1"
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
# Ways around the check through the kiosk unit's own configuration: each drop-in must make the
# check fail (review r1, finding 1).
variant() {  # <what> <drop-in lines>
    mkdir -p /run/systemd/system/way-sak-kiosk.service.d
    printf '[Service]\n%s\n' "$2" > /run/systemd/system/way-sak-kiosk.service.d/zz-control.conf
    systemctl daemon-reload
    refused "$1"
    rm /run/systemd/system/way-sak-kiosk.service.d/zz-control.conf
    systemctl daemon-reload
}
printf 'XDG_SESSION_CLASS=%s\n' "$class" > /run/kiosk-control.env
variant 'a condition step' 'ExecCondition=/bin/true'
variant 'an environment file' 'EnvironmentFile=/run/kiosk-control.env'
variant 'an unset of the class' 'UnsetEnvironment=XDG_SESSION_CLASS'
variant 'a passed-through class' 'PassEnvironment=XDG_SESSION_CLASS'
variant 'an environment entry with a space' 'Environment="WAY_CONTROL=a b"'
if [ "$class" = user ]; then
    variant 'the check with its failure ignored' "ExecStartPre=
ExecStartPre=-+$kiosk check"
    variant 'the class command first' "ExecStartPre=
ExecStartPre=+$kiosk class"
    variant 'the check unprivileged' "ExecStartPre=
ExecStartPre=$kiosk check"
fi
rm /run/kiosk-control.env
# Review r2, note 1: a crafted argument that carries the separators of a second argv, a later
# privileged start step, another PAM service, another user, a dynamic user, a drop-in written
# without a reload.
if [ "$class" = user ]; then
    variant 'a crafted argument that names the check' "ExecStartPre=
ExecStartPre=+$kiosk class \" ; argv[]=$kiosk check ;\""
fi
variant 'a later privileged start step' 'ExecStartPre=+/bin/true'
variant 'another PAM service' 'PAMName=login'
variant 'another user' 'User=nobody'
variant 'a dynamic user' 'DynamicUser=yes'
# Review r3, note 1: a newline inside an argument (systemd reads \n in a quoted argument as one),
# which splits the step where systemctl show prints it: a later privileged step whose flags are
# pushed onto a line posing as another property, and (without user-light) the first step's
# ignored failure hidden the same way. The check reads the steps from the bus, one line.
variant 'a later privileged step behind a newline' 'ExecStartPre=+/bin/sh -c "true\nId="'
if [ "$class" = user ]; then
    variant 'the first step with its failure ignored behind a newline' "ExecStartPre=
ExecStartPre=-+$kiosk check \"; flags=privileged ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\\nId=\""
fi
# Review r3, note 2: a drop-in whose name holds a backslash (an echo of the list would stop at
# \c) is refused, as is one with a space.
mkdir -p /run/systemd/system/way-sak-kiosk.service.d
printf '[Service]\n' > '/run/systemd/system/way-sak-kiosk.service.d/zz-control\c.conf'
systemctl daemon-reload
refused 'a drop-in name with a backslash'
rm '/run/systemd/system/way-sak-kiosk.service.d/zz-control\c.conf'
printf '[Service]\n' > '/run/systemd/system/way-sak-kiosk.service.d/zz control.conf'
systemctl daemon-reload
refused 'a drop-in name with a space'
rm '/run/systemd/system/way-sak-kiosk.service.d/zz control.conf'
systemctl daemon-reload
# (A new drop-in of an inactive unit: systemd 257 loads it at once, without a reload, so the check
# judges it as in effect; the variants above are that case. A running unit's below.)
"$kiosk" check > /dev/null || fail 'the provisioning check did not pass after the drop-in controls'
cp /etc/way-prompt/desktop /run/kiosk-control-desktop
printf 'one\n' > /etc/way-prompt/desktop
refused 'a malformed desktop record'
cp /run/kiosk-control-desktop /etc/way-prompt/desktop
rm /run/kiosk-control-desktop
"$kiosk" check > /dev/null || fail 'the provisioning check did not pass after the record control'
# Review r2, note 2: the cost of one check (processes started, from the kernel's count of forks
# since boot, read by the shell itself; and the most tasks at once, from the cgroup of a scope that
# runs it), now and before the fix. The fewest of three runs (other activity only adds).
forks() {
    while read -r key value rest; do
        [ "$key" != processes ] || { echo "$value"; return; }
    done < /proc/stat
}
cost() {  # <label> <script>
    best=
    for i in 1 2 3; do
        forks > /run/kiosk-cost.a
        sh "$2" check > /dev/null 2>&1 || :
        forks > /run/kiosk-cost.b
        read -r a < /run/kiosk-cost.a
        read -r b < /run/kiosk-cost.b
        n=$((b - a))
        [ -n "$best" ] && [ "$best" -le "$n" ] || best=$n
    done
    peak=$(systemd-run --quiet --scope --unit="kiosk-cost-$1-$$" sh -c \
        'sh "$1" check > /dev/null 2>&1; cat "/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)/pids.peak"' sh "$2")
    echo "WAY-KIOSK-CONTROL cost of one check, $1: programs started=$best, most tasks at once=$((peak - 1)) (the scope's peak $peak less its own shell)"
}
cost now "$kiosk"
[ ! -f "$before/kiosk-session" ] || cost before-the-fix "$before/kiosk-session"
# A desktop account in a static device group (review r1, finding 5): the check fails, the card is
# refused before anything is shown, and without user-light the kiosk unit refuses to start.
usermod -a -G video "$WAY_USER"
refused "$WAY_USER in video"
if /usr/lib/way-prompt/session-control start > "$WAY_RESULTS/start-video.log" 2>&1; then fail 'a card was shown with the desktop account in video'; fi
grep -q 'static device group' "$WAY_RESULTS/start-video.log" || fail 'the card was refused for another reason'
[ "$(systemctl show -p ActiveState --value way-prompt-kiosk.service)" != active ] || fail 'the card kiosk started'
echo "WAY-KIOSK-CONTROL PASS session-control refused the card: $(grep -m 1 'static device group' "$WAY_RESULTS/start-video.log")"
if [ "$class" = user ]; then
    if systemctl start way-sak-kiosk.service > /dev/null 2>&1; then fail 'the attention kiosk started with the desktop account in video'; fi
    echo 'WAY-KIOSK-CONTROL PASS the attention kiosk refused to start with the desktop account in video'
    systemctl reset-failed way-sak-kiosk.service 2>/dev/null || :
fi
gpasswd -d "$WAY_USER" video > /dev/null
rm -f /run/way-prompt/session /run/way-prompt/return
"$kiosk" check > /dev/null || fail 'the provisioning check did not pass after the group control'
# The Wayland-only check's branches, offline (review r1, finding 6): stand-in packages built here,
# an X server program, and the login manager's file.
wl=/way/payload/wayland-only.sh
wl_refused() {  # <what> <reason text>
    if sh "$wl" > "$WAY_RESULTS/wayland-only-$1.log" 2>&1; then fail "wayland-only passed with $1"; fi
    grep -q -- "$2" "$WAY_RESULTS/wayland-only-$1.log" || fail "wayland-only failed $1 for another reason"
    echo "WAY-KIOSK-CONTROL PASS wayland-only refused $1: $(grep -m 1 -- "$2" "$WAY_RESULTS/wayland-only-$1.log")"
    if [ -f "$before/wayland-only.sh" ]; then
        if sh "$before/wayland-only.sh" > "$WAY_RESULTS/before-wayland-only-$1.log" 2>&1; then
            echo "WAY-KIOSK-CONTROL before the fix, wayland-only passed with $1"
        else
            echo "WAY-KIOSK-CONTROL before the fix, wayland-only also failed with $1"
        fi
    fi
}
sh "$wl" > /dev/null || fail 'wayland-only failed on the disk as it is'
stand_in() {  # <package> [<provides>]
    d=/var/tmp/kiosk-control-deb/$1
    mkdir -p "$d/DEBIAN"
    { echo "Package: $1"; echo "Version: 99:0"; echo "Architecture: all"; echo "Maintainer: control <none>"
      [ -z "${2:-}" ] || echo "Provides: $2"; echo "Description: stand-in for a control"; } > "$d/DEBIAN/control"
    dpkg-deb --build "$d" "$d.deb" > /dev/null
    dpkg -i "$d.deb" > /dev/null
}
stand_in xserver-xorg-core
wl_refused 'an installed X server package' 'X server or X session packages installed: xserver-xorg-core'
echo 'xserver-xorg-core hold' | dpkg --set-selections
wl_refused 'a held X server package' 'X server or X session packages installed: xserver-xorg-core'
echo 'xserver-xorg-core install' | dpkg --set-selections
dpkg --purge xserver-xorg-core > /dev/null
stand_in way-control-x xserver
wl_refused 'a package providing xserver' 'packages providing an X server: way-control-x'
dpkg --purge way-control-x > /dev/null
rm -r /var/tmp/kiosk-control-deb
install -m 755 /dev/null /usr/bin/Xorg
wl_refused 'an X server program' 'X server program /usr/bin/Xorg'
rm /usr/bin/Xorg
cp "$WAY_GDM_CONF" /run/kiosk-control-gdm.conf
printf 'XorgEnable=true\n' >> "$WAY_GDM_CONF"
wl_refused 'a later line that turns Xorg on' 'sets XorgEnable to something but false'
cp /run/kiosk-control-gdm.conf "$WAY_GDM_CONF"
mv "$WAY_GDM_CONF" /run/kiosk-control-gdm.moved
wl_refused 'no login manager file' 'cannot be read'
mv /run/kiosk-control-gdm.moved "$WAY_GDM_CONF"
rm /run/kiosk-control-gdm.conf
sh "$wl" > /dev/null || fail 'wayland-only failed after its controls'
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
    if [ -f "$before/kiosk_isolation.py" ]; then
        python3 "$before/kiosk_isolation.py" way-sak-kiosk way-prompt-attention > "$WAY_RESULTS/kiosk-$1-before.log" 2>&1 || :
        grep -m 1 'X-displays=' "$WAY_RESULTS/kiosk-$1-before.log" | sed "s/^/WAY-KIOSK-CONTROL $1, the probe before the fix: /"
    fi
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
# The card program is inspected too (review r1, finding 2): it holds the X display cage gave it.
# Review r2, note 3: the control-group reader refuses the root group and an empty name.
for group in / ''; do
    if python3 -c 'import sys; sys.path.insert(0, "/way/payload"); import kiosk_isolation as k; print(len(k.cgroup_processes(sys.argv[1])))' "$group" \
        > "$WAY_RESULTS/cgroup-guard.log" 2>&1; then
        fail "the control-group reader accepted '$group'"
    fi
    grep -q 'not a control group of its own' "$WAY_RESULTS/cgroup-guard.log" || fail "the reader failed '$group' for another reason"
    echo "WAY-KIOSK-CONTROL PASS the control-group reader refused '$group'"
    if [ -f "$before/kiosk_isolation.py" ]; then
        got=$(cd "$before" && python3 -c 'import sys; import kiosk_isolation as k; print(len(k.cgroup_processes(sys.argv[1])))' "$group" 2>&1 | tail -n 1)
        echo "WAY-KIOSK-CONTROL before the fix, the reader of '$group' returned: $got"
    fi
done
grep -Eq "X-displays=\['DISPLAY=:" "$WAY_RESULTS/kiosk-without-interposer.log" || fail 'no X display seen without the interposer'
echo 'WAY-KIOSK-CONTROL PASS without the interposer the probe sees an X server and fails'
rm "$dropin/control.conf"
systemctl daemon-reload
systemctl reset-failed way-sak-kiosk.service || :
probe with-interposer || fail 'the probe failed the kiosk as installed'
echo 'WAY-KIOSK-CONTROL PASS with the interposer: no X display, socket or process'
# The live probe's account rules (review r1, finding 2), with the kiosk up as installed: a process
# with the kiosk uid as its effective uid only, a second session of the account running a program
# named like the compositor, and (without user-light) the manager unit not masked though not
# running. The probe must fail each; the probe before the fix is recorded beside it.
live_refused() {  # <what> <assertion text>
    if python3 /way/payload/kiosk_isolation.py way-sak-kiosk way-prompt-attention > "$WAY_RESULTS/live-$1.log" 2>&1; then
        fail "the probe passed $1"
    fi
    grep -q -- "$2" "$WAY_RESULTS/live-$1.log" || { tail -n 3 "$WAY_RESULTS/live-$1.log"; fail "the probe failed $1 for another reason"; }
    echo "WAY-KIOSK-CONTROL PASS the probe refused $1: $(grep -m 1 'AssertionError' "$WAY_RESULTS/live-$1.log")"
    if [ -f "$before/kiosk_isolation.py" ]; then
        if python3 "$before/kiosk_isolation.py" way-sak-kiosk way-prompt-attention > "$WAY_RESULTS/live-$1-before.log" 2>&1; then
            echo "WAY-KIOSK-CONTROL before the fix, the probe passed $1"
        else
            echo "WAY-KIOSK-CONTROL before the fix, the probe also failed $1: $(grep -m 1 'AssertionError' "$WAY_RESULTS/live-$1-before.log")"
        fi
    fi
}
systemctl start way-sak-kiosk.service
n=0
until ks=$(loginctl list-sessions --no-legend | awk '$2 == 61200 && $4 == "seat0" { print $1; exit }') && [ -n "$ks" ]; do
    n=$((n+1)); [ "$n" -lt 100 ] || fail 'live: no kiosk session'; sleep .05
done
busctl --system call org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager ActivateSession s "$ks" > /dev/null
# The window the image watcher waited through before the fix (review r1, finding 3): cage's
# socket is there before its client has started.
n=0
until find /run/way-prompt-attention -maxdepth 1 -type s -name 'wayland-*' 2>/dev/null | grep -q .; do
    n=$((n+1)); [ "$n" -lt 1000 ] || fail 'live: no kiosk socket'; sleep .01
done
socket_at=$(date +%s%N)
gjs_then=$(pgrep -u 61200 -x gjs > /dev/null && echo yes || echo no)
n=0
until pgrep -u 61200 -x gjs > /dev/null; do n=$((n+1)); [ "$n" -lt 1000 ] || fail 'live: kiosk did not come up'; sleep .01; done
echo "WAY-KIOSK-CONTROL watcher window: card program running when the socket appeared: $gjs_then; started $(( ($(date +%s%N) - socket_at) / 1000000 )) ms after it"
python3 /way/payload/kiosk_isolation.py way-sak-kiosk way-prompt-attention > "$WAY_RESULTS/live-baseline.log" 2>&1 ||
    { tail -n 3 "$WAY_RESULTS/live-baseline.log"; fail 'live: the probe failed the kiosk as installed'; }
# A drop-in written while the kiosk runs is not loaded until a reload: the check must refuse the
# drift (on disk against loaded, or a reload pending).
mkdir -p /run/systemd/system/way-sak-kiosk.service.d
printf '[Service]\nEnvironment=WAY_CONTROL=1\n' > /run/systemd/system/way-sak-kiosk.service.d/zz-running.conf
echo "WAY-KIOSK-CONTROL running kiosk with a new drop-in: $(systemctl show way-sak-kiosk.service -p NeedDaemonReload -p DropInPaths | tr '\n' ' ')"
refused 'a drop-in written while the kiosk runs'
rm /run/systemd/system/way-sak-kiosk.service.d/zz-running.conf
kgid=$(id -g way-prompt)
setpriv --euid=61200 --egid="$kgid" --clear-groups sleep 60 &
euid=$!
sleep .3
live_refused 'an effective-uid process outside the kiosk' 'kiosk account process outside the unit and its session scope'
kill "$euid"; wait "$euid" 2>/dev/null || :
# A script named cage (its process keeps that name) that blocks on a pipe without a child: the
# probe before the fix judged by that name. A copy of sleep would not do: where sleep is a
# multi-call binary it dispatches on its own name and exits.
mkdir -p /var/tmp/kiosk-control-bin
mkfifo -m 600 /var/tmp/kiosk-control-bin/pipe
chown way-prompt /var/tmp/kiosk-control-bin/pipe
printf '#!/bin/sh\nexec 3<> /var/tmp/kiosk-control-bin/pipe\nread -r _ <&3\n' > /var/tmp/kiosk-control-bin/cage
chmod 755 /var/tmp/kiosk-control-bin /var/tmp/kiosk-control-bin/cage
systemd-run --quiet --unit=kiosk-control-second -p User=way-prompt -p PAMName=way-prompt \
    -E XDG_SESSION_CLASS="$class" /var/tmp/kiosk-control-bin/cage
n=0
until [ "$(loginctl list-sessions --no-legend | awk '$2 == 61200' | wc -l)" -ge 2 ]; do
    n=$((n+1)); [ "$n" -lt 100 ] || fail 'live: no second session of the kiosk account'; sleep .05
done
live_refused 'a second session running a program named cage' 'not exactly one'
systemctl stop kiosk-control-second.service
n=0
until [ "$(loginctl list-sessions --no-legend | awk '$2 == 61200' | wc -l)" = 1 ]; do
    n=$((n+1)); [ "$n" -lt 100 ] || fail 'live: the second session did not end'; sleep .05
done
# Review r2, note 3: the same script, run as the kiosk account and moved into the kiosk's own
# session scope: one session, nothing outside, so only the program assertion can refuse it.
scope=$(loginctl show-session "$ks" -p Scope --value)
[ -n "$scope" ] || fail 'live: the kiosk session has no scope'
setpriv --reuid=61200 --regid="$kgid" --clear-groups /var/tmp/kiosk-control-bin/cage &
inside=$!
sleep .2
echo "$inside" > "/sys/fs/cgroup/user.slice/user-61200.slice/$scope/cgroup.procs"
live_refused 'a program inside the kiosk scope that is neither cage nor the card' 'kiosk account programs'
kill "$inside"; wait "$inside" 2>/dev/null || :
rm -r /var/tmp/kiosk-control-bin
if [ "$class" = user ]; then
    rm "$mask"
    systemctl daemon-reload
    live_refused 'the manager unit not masked (and not running)' 'not masked'
    ln -s /dev/null "$mask"
    systemctl daemon-reload
fi
systemctl stop way-sak-kiosk.service
systemctl daemon-reload
n=0
while [ -n "$(kiosk_left)" ]; do n=$((n+1)); [ "$n" -lt 100 ] || fail 'live: kiosk account processes outlived the stop'; sleep .05; done
busctl --system call org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager ActivateSession s "$session" > /dev/null
systemctl reset-failed way-sak-kiosk.service 2>/dev/null || :
"$kiosk" check > /dev/null || fail 'the provisioning check did not pass after the live controls'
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

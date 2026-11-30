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
    systemctl stop way-w1-plane way-w1-gate way-desktop-broker way-desktop-ask >/dev/null 2>&1 || :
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
mkdir -p /usr/lib/way-w1 /usr/lib/way-desktop/lib /run/way-w1 /run/way-ask /etc/way-desktop/providers
chmod 755 /run/way-w1 /run/way-ask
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

# The Ask Bar is present; no desktop-window approval endpoint is provisioned.
test ! -e /usr/lib/way-w1/way-desktop-presenter || fail 'old presenter installed'
test ! -S /run/way-desktop/presenter.sock || fail 'old consent socket served'
! grep -q -e 'presenter.sock' -e 'ModalDialog' /usr/share/gnome-shell/extensions/way-desktop@waylinux/extension.js || fail 'old dialog in extension'
systemctl daemon-reload
systemctl start way-w1-plane way-w1-gate way-desktop-broker way-desktop-ask
as_user gnome-extensions info way-desktop@waylinux > "$WAY_RESULTS/extension.txt"
echo "WAY-DESKTOP RUN $(cat /way/payload/run-id)"
echo 'WAY-DESKTOP STEP ask'
n=0
until journalctl -u way-desktop-ask --no-pager | grep -q 'status=0'; do
    n=$((n+1)); [ "$n" -lt 150 ] || fail 'Ask Bar answer'; sleep .1
done
echo 'WAY-DESKTOP STEP answer'
sleep 2
echo 'WAY-DESKTOP PASS Ask Bar and old approval dialog absent'

#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Makes the desktop disk: installs the distribution's GNOME desktop in the
# instance and logs the base's default user in automatically. It needs the
# network and its result is kept as a prepared disk of its own:
#
#   WL_INSTANCE_NET=1 WL_INSTANCE_COMMIT=desktop WL_VM_SECONDS=1800 \
#       sh tools/instance/run-instance.sh tools/instance/payloads/desktop
#
# (with WL_INSTANCE_DIST=debian for the Debian base). The set is the
# distribution's minimal desktop without its recommended extras (no browser, no
# office or printing tools, no snap packages), plus the network service the
# desktop expects in place of the server image's: packages.<base> in this
# folder. The layer is Wayland-only and its build fails otherwise
# (wayland-only.sh, after the install). A profile the kernel refused to load
# during the install fails the layer (apparmor-loads.sh), on both bases.
DEBIAN_FRONTEND=noninteractive
export DEBIAN_FRONTEND
. /way/payload/account.sh

n=0
until ip route | grep -q '^default' || [ $n -ge 30 ]; do sleep 1; n=$((n + 1)); done
ip route | grep -q '^default' || { echo "WAY-DESKTOP FAILED no network (run with WL_INSTANCE_NET=1)"; exit 1; }

packages=$(grep -v '^#' "/way/payload/packages.$WAY_DIST") ||
    { echo "WAY-DESKTOP FAILED no package list for the base $WAY_DIST"; exit 1; }
start=$(date +%s)
# The archive snapshot of the base's environment file is the only source (and fetched).
sh /way/payload/.way-apt-snapshot.sh || { echo "WAY-DESKTOP FAILED archive snapshot"; exit 1; }
# On the base whose indexes are pinned, immediately before the one transaction: the indexes in
# use are still the proven ones (nothing is fetched after the proof).
if [ "$WAY_DIST" = debian ]; then
    sh /way/payload/.way-apt-snapshot.sh --recheck desktop-install ||
        { echo "WAY-DESKTOP FAILED the package indexes in use are not the pinned ones"; exit 1; }
fi
# A profile the kernel refuses during the install fails the layer (apparmor-loads.sh).
mark=$(mktemp)
sh /way/payload/apparmor-loads.sh mark "$mark" || { echo "WAY-DESKTOP FAILED apparmor guard: no journal mark"; exit 1; }
# One package name a word.
apt-get install -y --no-install-recommends $packages > "$WAY_RESULTS/apt-install.log" 2>&1
status=$?
echo "WAY-DESKTOP install exit=$status seconds=$(( $(date +%s) - start ))"
grep -E '^Need to get|^After this operation|newly installed' "$WAY_RESULTS/apt-install.log" | sed 's/^/WAY-DESKTOP apt: /'
sh /way/payload/apparmor-loads.sh check "$mark" WAY-DESKTOP "$WAY_RESULTS/apt-install.log" || status=1
rm -f "$mark"
if [ $status -ne 0 ]; then
    tail -25 "$WAY_RESULTS/apt-install.log"
    exit 1
fi
apt-get clean

# The desktop hands the network to NetworkManager. The server image's own
# network service would then manage nothing and hold every boot for two
# minutes waiting for a link.
systemctl disable systemd-networkd.service systemd-networkd.socket \
    systemd-networkd-wait-online.service > /dev/null 2>&1
# Debian's cloud image boots to the console target; GDM is started by the graphical one.
[ "$WAY_DIST" = ubuntu ] || systemctl set-default graphical.target > /dev/null 2>&1

# The default user has no password; the display manager logs it in. Each base's GDM reads its
# own file (account.sh). XorgEnable=false: GDM 48 starts an Xorg greeter or session when an X
# server is installed and Wayland fails or is not chosen; none is installed (wayland-only.sh),
# and the key keeps GDM to Wayland if one came in later. GDM 50 has no Xorg support to disable.
mkdir -p /etc/gdm3
printf '[daemon]\nAutomaticLoginEnable=true\nAutomaticLogin=%s\nWaylandEnable=true\nXorgEnable=false\n' \
    "$WAY_USER" > "$WAY_GDM_CONF"

sh /way/payload/wayland-only.sh layer || exit 1
dpkg-query -W -f '${Package} ${Version}\n' > "$WAY_RESULTS/packages.txt"
for p in gnome-shell mutter gdm3 gnome-session xwayland libgtk-4-1 gjs; do
    echo "WAY-DESKTOP version $p $(dpkg-query -W -f '${Version}' "$p" 2>/dev/null || echo none)"
done
df -BM --output=size,used,avail / | awk 'NR == 2 { print "WAY-DESKTOP root-disk size=" $1 " used=" $2 " available=" $3 }'
exit 0

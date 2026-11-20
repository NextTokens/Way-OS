#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Makes the desktop disk: installs the distribution's GNOME desktop in the
# instance and logs the default user in automatically. It needs the network
# and its result is kept as a prepared disk of its own:
#
#   WL_INSTANCE_NET=1 WL_INSTANCE_COMMIT=desktop WL_VM_SECONDS=1800 \
#       sh tools/instance/run-instance.sh tools/instance/payloads/desktop
#
# The set is the distribution's minimal desktop without its recommended extras
# (no browser, no office or printing tools, no snap packages), plus the
# network service the desktop expects in place of the server image's.
DEBIAN_FRONTEND=noninteractive
export DEBIAN_FRONTEND

n=0
until ip route | grep -q '^default' || [ $n -ge 30 ]; do sleep 1; n=$((n + 1)); done
ip route | grep -q '^default' || { echo "WAY-DESKTOP FAILED no network (run with WL_INSTANCE_NET=1)"; exit 1; }

start=$(date +%s)
# The archive snapshot of tools/instance/image.env is the only source (and fetched).
sh /way/payload/.way-apt-snapshot.sh || { echo "WAY-DESKTOP FAILED archive snapshot"; exit 1; }
apt-get install -y --no-install-recommends ubuntu-desktop-minimal network-manager polkitd \
    > "$WAY_RESULTS/apt-install.log" 2>&1
status=$?
echo "WAY-DESKTOP install exit=$status seconds=$(( $(date +%s) - start ))"
grep -E '^Need to get|^After this operation|newly installed' "$WAY_RESULTS/apt-install.log" | sed 's/^/WAY-DESKTOP apt: /'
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

# The default user has no password; the display manager logs it in.
mkdir -p /etc/gdm3
printf '[daemon]\nAutomaticLoginEnable=true\nAutomaticLogin=ubuntu\n' > /etc/gdm3/custom.conf

df -BM --output=size,used,avail / | awk 'NR == 2 { print "WAY-DESKTOP root-disk size=" $1 " used=" $2 " available=" $3 }'
exit 0

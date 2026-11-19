#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Is the GNOME session of the default user up on this project's kernel? For
# the desktop disk, with a display:
#
#   WL_INSTANCE_BASE=desktop WL_INSTANCE_DISPLAY=1 WL_VM_MEMORY=4096 \
#       sh tools/instance/run-instance.sh tools/instance/payloads/desktop-check
#
# The picture of the screen is taken from outside, by the judge.
n=0
until pgrep -u ubuntu -x gnome-shell > /dev/null || [ $n -ge 90 ]; do sleep 1; n=$((n + 1)); done
read -r uptime _ < /proc/uptime
if ! pgrep -u ubuntu -x gnome-shell > /dev/null; then
    echo "WAY-DESKTOP FAILED no gnome-shell for the default user after ${n}s"
    systemctl status display-manager.service --no-pager 2>&1 | tail -15
    loginctl list-sessions --no-pager
    exit 1
fi
echo "WAY-DESKTOP gnome-shell waited=${n}s uptime=$uptime"

kind=""
for session in $(loginctl list-sessions --no-legend | awk '{ print $1 }'); do
    facts=$(loginctl show-session "$session" -p Name -p Type -p Class -p State --value | tr '\n' ' ')
    echo "WAY-DESKTOP session $facts"
    case "$facts" in "ubuntu wayland user active "*) kind=wayland ;; esac
done
[ "$kind" = wayland ] || { echo "WAY-DESKTOP FAILED no active Wayland session of the default user"; exit 1; }

# Give the shell time to draw, then ask the outside for a picture.
sleep 15
echo "WAY-SCREENSHOT desktop"
sleep 5

free -m | awk '$1 == "Mem:" { print "WAY-DESKTOP memory-mib total=" $2 " used=" $3 " available=" $7 }'
ps -eo rss,comm --sort=-rss | awk 'NR > 1 && NR < 5 { printf "WAY-DESKTOP rss-mib %d %s\n", $1 / 1024, $2 }'
system=$(systemctl list-units --failed --plain --no-legend | cut -d' ' -f1)
user=$(sudo -u ubuntu XDG_RUNTIME_DIR=/run/user/1000 systemctl --user list-units --failed --plain --no-legend | cut -d' ' -f1)
echo "WAY-DESKTOP failed-units system=$(echo $system | wc -w) user=$(echo $user | wc -w) $system $user"
sudo -u ubuntu XDG_RUNTIME_DIR=/run/user/1000 systemctl --user is-system-running | sed 's/^/WAY-DESKTOP user-manager /'
journalctl -b --no-pager -p warning _COMM=gnome-shell > "$WAY_RESULTS/gnome-shell-warnings.log" 2>&1
exit 0

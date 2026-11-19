#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The instance's gate, run inside it as root by tools/instance/run-instance.sh:
# the distribution's user space is up on this project's kernel, and the ways in
# and out (payload disk, modules disk, results disk) work.
bad=0
check() {
    name="$1"; shift
    if "$@" >/dev/null 2>&1; then
        echo "WAY-GATE ok $name"
    else
        echo "WAY-GATE FAILED $name"
        bad=1
    fi
}

. /etc/os-release
echo "WAY-GATE os=$PRETTY_NAME kernel=$(uname -r)"
check "kernel release ends in -way+" expr "$(uname -r)" : '.*-way+$'
check "payload runs as root" test "$(id -u)" = 0
check "multi-user.target is active" systemctl is-active multi-user.target
check "the default target is active" systemctl is-active default.target
check "AppArmor is enabled" aa-enabled --quiet
# The module disk must be what answers the load: the gate's module (xt_mark, a netfilter match
# nothing in this user space asks for) has to be absent before it and present after it, and
# --first-time makes modprobe fail rather than succeed if something else loads it in between.
if grep -q '^xt_mark ' /proc/modules; then
    echo "WAY-GATE FAILED xt_mark was already loaded before the gate loaded it: something in the guest's user space loaded it, so modprobe would prove nothing"
    bad=1
elif ! loaded=$(modprobe --first-time xt_mark 2>&1); then
    case "$loaded" in
    *already*) echo "WAY-GATE FAILED xt_mark was loaded by something else after the gate saw it absent and before the gate's own load, so that load proves nothing" ;;
    *) echo "WAY-GATE FAILED a module of this kernel loads by name: $loaded" ;;
    esac
    bad=1
else
    echo "WAY-GATE ok a module of this kernel loads by name"
    check "the module is in /proc/modules after the load" grep -q '^xt_mark ' /proc/modules
fi
check "a built-in is known as such" modprobe --dry-run ext4
check "the results disk is writable" touch "$WAY_RESULTS/gate"

echo "WAY-GATE profiles=$(wc -l < /sys/kernel/security/apparmor/profiles)"
free -m | awk '$1 == "Mem:" { print "WAY-GATE memory-mib total=" $2 " used=" $3 " available=" $7 }'
df -BM --output=size,used,avail / | awk 'NR == 2 { print "WAY-GATE root-disk size=" $1 " used=" $2 " available=" $3 }'
systemd-analyze 2>/dev/null | sed -n '1s/^/WAY-GATE /p'

# Kept on the results disk for whoever reads the run from outside.
systemctl list-units --type=service --state=running --no-pager --plain --no-legend > "$WAY_RESULTS/running-services.txt"
dpkg-query -W -f '${Installed-Size}\t${Package}\n' | sort -rn | head -40 > "$WAY_RESULTS/largest-packages.txt"
exit $bad

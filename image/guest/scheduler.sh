#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, in an image builder guest (image/builder.sh and image/debian/builder.sh first, and
# their archive steps last). No scheduled job may write into the root while it is built: on the
# default base, anacron's daily job ran in one of two builder guests and not in the other, and
# its stamp (/var/spool/anacron/cron.daily) was the one difference between two builds of the same
# commits. A daily or weekly job writes state into the root (stamps, a backup of dpkg's status,
# the manual pages' index, rotated logs, a trimmed file system), at a time no build controls.
#
# The builder guest boots with the timers' target, cron, anacron and atd masked on its command
# line (tools/instance/boot.sh, WL_INSTANCE_NO_SCHEDULER=1, which the image builders set), so none
# of them starts. This script makes it hold for the whole build and shows that it did:
#   sh guest/scheduler.sh stop <results>    every timer the system knows (loaded or only installed),
#                                           the unit each one starts, and the scheduler daemons are
#                                           stopped and masked for this boot only (in /run, not in
#                                           the root), so that no package's maintainer script can
#                                           start one during the build; then the check below
#   sh guest/scheduler.sh check <results>   none of those units has been active at any moment of
#                                           this boot, each is still masked, and the daemons' journal
#                                           holds no job; the list goes to <results>/scheduler.txt
# Each fault fails the build ("WAY-IMAGE FAILED scheduler: ...").
set -eu
mode=${1:?stop or check}
results=${2:?results directory}
fail() { echo "WAY-IMAGE FAILED scheduler: $*"; exit 1; }
grep -qw 'systemd.mask=timers.target' /proc/cmdline ||
    fail 'the builder guest was booted with its timers (tools/instance/boot.sh, WL_INSTANCE_NO_SCHEDULER=1)'
daemons='cron.service anacron.service atd.service'
timers=$({
    systemctl list-units --all --type=timer --plain --no-legend --no-pager | awk '{print $1}'
    systemctl list-unit-files --type=timer --no-legend --no-pager | awk '{print $1}'
} | grep -v '@\.timer$' | LC_ALL=C sort -u)
# The unit each timer starts: its unit file's Unit=, or the service of the same name (read from the
# file: a masked timer is not loaded, and systemd names no unit it would trigger).
jobs=''
for timer in $timers; do
    job=''
    for dir in /etc/systemd/system /run/systemd/system /usr/local/lib/systemd/system /usr/lib/systemd/system /lib/systemd/system; do
        if [ -f "$dir/$timer" ]; then
            job=$(sed -n 's/^[[:space:]]*Unit[[:space:]]*=[[:space:]]*\([^[:space:]]*\).*/\1/p' "$dir/$timer" | tail -n 1)
            break
        fi
    done
    jobs="$jobs ${job:-${timer%.timer}.service}"
done
units=$(printf '%s\n' $timers $jobs $daemons | grep . | LC_ALL=C sort -u)
if [ "$mode" = stop ]; then
    for unit in $units; do
        [ "$(systemctl show -P LoadState "$unit")" = masked ] || systemctl mask --runtime --quiet "$unit"
        systemctl stop "$unit" 2> /dev/null || :
    done
elif [ "$mode" != check ]; then
    fail "usage: scheduler.sh stop|check <results>"
fi
: > "$results/scheduler.txt"
ran=''
for unit in $units; do
    load=$(systemctl show -P LoadState "$unit")
    active=$(systemctl show -P ActiveState "$unit")
    entered=$(systemctl show -P ActiveEnterTimestampMonotonic "$unit")
    printf '%s load=%s active=%s entered=%s\n' "$unit" "$load" "$active" "${entered:-0}" >> "$results/scheduler.txt"
    set -- "$load" "$active" "${entered:-0}"
    # Not found is a unit no package of the guest has (a daemon of the list absent): nothing runs.
    [ "$1" = masked ] || [ "$1" = not-found ] || fail "$unit is $1, not masked"
    [ "$2" = inactive ] && [ "${3:-0}" = 0 ] || ran="$ran $unit"
done
[ -z "$ran" ] || fail "active in this boot:$ran"
for daemon in $daemons; do
    if journalctl -b -q -o cat -u "$daemon" 2>/dev/null | grep -Eq 'Job .* started|CMD \('; then
        fail "$daemon ran a job in this boot"
    fi
done
echo "WAY-IMAGE scheduler $mode: $(printf '%s\n' $timers | grep -c .) timers, their jobs and $daemons masked; none active in this boot"

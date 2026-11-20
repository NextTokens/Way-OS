#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, in an image builder guest (image/builder.sh and image/debian/builder.sh first, and
# their archive steps last). No scheduled job may write into the root while it is built: on the
# default base, anacron's daily job ran in one of two builder guests and not in the other, and
# its stamp (/var/spool/anacron/cron.daily) was the one difference between two builds of the same
# commits. A daily or weekly job writes state into the root (stamps, a backup of dpkg's status,
# the manual pages' index, rotated logs, a trimmed file system), at a time no build controls.
#
# The builder guest boots with the timers' target, cron, anacron, atd and sysstat (which starts
# its own timers) masked on its command line (tools/instance/boot.sh, WL_INSTANCE_NO_SCHEDULER=1, which the image builders set), so none
# of them starts. This script makes it hold for the whole build and shows that it did:
#   sh guest/scheduler.sh stop <results>    every timer the system knows (loaded or only installed),
#                                           the unit each one starts, and the scheduler daemons are
#                                           stopped and masked for this boot only (in /run, not in
#                                           the root), so that no package's maintainer script can
#                                           start one during the build; then the check below
#   sh guest/scheduler.sh check <results>   no job of a timer and no daemon has been active at any
#                                           moment of this boot (a timer another unit started at boot
#                                           is named; it is stopped before any package moves), each
#                                           is still masked, and the daemons' journal holds no job;
#                                           the list goes to <results>/scheduler.txt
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
ran='' armed=''
for unit in $units; do
    load=$(systemctl show -P LoadState "$unit")
    active=$(systemctl show -P ActiveState "$unit")
    entered=$(systemctl show -P ActiveEnterTimestampMonotonic "$unit")
    printf '%s load=%s active=%s entered=%s\n' "$unit" "$load" "$active" "${entered:-0}" >> "$results/scheduler.txt"
    set -- "$load" "$active" "${entered:-0}"
    # Not found is a unit no package of the guest has (a daemon of the list absent): nothing runs.
    [ "$1" = masked ] || [ "$1" = not-found ] || fail "$unit is $1, not masked"
    case "$unit" in
    *.timer)
        # A timer another unit starts at boot (the default base's sysstat.service starts its own
        # three) is stopped and masked here before any package moves; a timer writes nothing
        # itself, its job does, and no job may have been active at any moment of the boot.
        [ "$2" = inactive ] || ran="$ran $unit"
        [ "${3:-0}" = 0 ] || armed="$armed $unit" ;;
    *)
        [ "$2" = inactive ] && [ "${3:-0}" = 0 ] || ran="$ran $unit" ;;
    esac
done
[ -z "$ran" ] || fail "active in this boot:$ran"
for daemon in $daemons; do
    if journalctl -b -q -o cat -u "$daemon" 2>/dev/null | grep -Eq 'Job .* started|CMD \('; then
        fail "$daemon ran a job in this boot"
    fi
done
echo "WAY-IMAGE scheduler $mode: $(printf '%s\n' $timers | grep -c .) timers, their jobs and $daemons masked; no job active in this boot${armed:+; timers another unit started at boot, stopped before the build:$armed}"

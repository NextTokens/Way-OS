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
#   sh guest/scheduler.sh stop <results>    first, no job of a timer and no daemon has run in this
#                                           boot: none's journal names a start or a job (the record
#                                           that holds: a one-shot job never enters "active", and
#                                           systemd unloads a finished unit nothing refers to, which
#                                           drops its timestamps; a mask drops them too), and none
#                                           still loaded ever left the inactive state or started its
#                                           main process; then every timer the system knows (loaded
#                                           or only installed), the unit each one starts, and the
#                                           scheduler daemons are stopped and masked for this boot
#                                           only (in /run, not in the root), so that no package's
#                                           maintainer script can start one during the build
#   sh guest/scheduler.sh masks <results>   at the archive, after the builder removed the boot's
#                                           journal: each is still masked and inactive (a masked unit
#                                           cannot start, so none ran since the check)
#   sh guest/scheduler.sh check <results>   late in the builder, while the boot's journal is still
#                                           there: each is still masked and inactive
#                                           (a masked unit cannot start, so none ran since the stop),
#                                           and the journal names no start of a job or a daemon; a
#                                           timer another unit started at boot is named (stop and
#                                           check); each step's list goes to <results>/scheduler-<step>.txt.
# The journal is read only once it is proven readable: the query succeeds and shows journald's own
# start in this boot; a timer's job is the service manager's (its trigger, after every drop-in),
# looked up under its real name (systemctl show -P Id).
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
# The unit each timer starts, as the service manager has it: a loaded timer's trigger (its
# Unit= after every drop-in, or the service of its name), exactly one, resolved by the first step
# before it masks anything and kept for the later steps of this boot in /run (a masked timer is
# not loaded, and systemd names no unit it would trigger). A timer masked already when the stop
# reads it (the instance's command line masks the package tool's) cannot start in this boot; its
# jobs are read as a conservative union of every file that could name one, plus its default.
dirs='/etc/systemd/system /run/systemd/system /usr/local/lib/systemd/system /usr/lib/systemd/system /lib/systemd/system'
resolved=/run/way-scheduler-jobs
file_fail() { echo "WAY-IMAGE FAILED scheduler: $*" >&2; return 1; }
files_job() {
    timer=$1
    instance=''
    case "$timer" in
    *@*.timer)
        template=${timer%@*}@.timer
        instance=${timer#*@}
        instance=${instance%.timer}
        case "$instance" in ''|*[!A-Za-z0-9_.-]*) file_fail "$timer: its template instance cannot be expanded"; return 1 ;; esac
        names="$timer $template" ;;
    *) names=$timer ;;
    esac
    printf '%s\n' "${timer%.timer}.service"
    for name in $names; do
        for dir in $dirs; do
            for file in "$dir/$name" "$dir/$name.d"/*.conf; do
                [ -e "$file" ] || [ -L "$file" ] || continue
                if [ -L "$file" ]; then
                    target=$(readlink "$file") || { file_fail "$file: its link cannot be read"; return 1; }
                    [ "$target" = /dev/null ] && continue
                    file_fail "$file: a link other than /dev/null cannot be read exactly"; return 1
                fi
                [ -f "$file" ] || { file_fail "$file: not a regular file"; return 1; }
                values=$(awk -v instance="$instance" '
                    /^[[:space:]]*#/ { next }
                    /^[[:space:]]*Unit[[:space:]]*=/ {
                        value = $0
                        sub(/^[[:space:]]*Unit[[:space:]]*=[[:space:]]*/, "", value)
                        sub(/[[:space:]]*$/, "", value)
                        if (value ~ /%i/ && instance == "") exit 2
                        gsub(/%i/, instance, value)
                        if (value ~ /%/ || value !~ /^[A-Za-z0-9_.@:+-]+\.[A-Za-z0-9_-]+$/) exit 2
                        print value
                    }
                ' "$file") || { file_fail "$file: a Unit job cannot be read exactly"; return 1; }
                [ -z "$values" ] || printf '%s\n' "$values"
            done
        done
    done
}
job_of() {
    job=''
    if [ -f "$resolved" ]; then
        job=$(awk -v t="$1" '$1 == t { for (i = 2; i <= NF; i++) print $i }' "$resolved") || return 1
    fi
    [ -z "$job" ] || { printf '%s\n' "$job"; return 0; }
    load=$(systemctl show -P LoadState "$1") || return 1
    case "$load" in
    loaded)
        job=$(systemctl show -P Triggers "$1") || return 1
        case "$job" in ""|*" "*) return 1 ;; esac ;;
    masked)
        job=$(files_job "$1") || return 1 ;;
    *) return 1 ;;
    esac
    # The manager's real names are the journal's names; an error cannot fall back to an alias.
    canonical=''
    for candidate in $job; do
        id=$(systemctl show -P Id "$candidate" 2>/dev/null) || return 1
        [ -n "$id" ] || return 1
        canonical="$canonical $id"
    done
    printf '%s\n' $canonical | LC_ALL=C sort -u
}
[ "${1:-}" != stop ] || rm -f /run/way-scheduler-jobs
[ "${1:-}" = stop ] || [ -s "$resolved" ] || fail "no record of the timers' jobs from the first step ($resolved)"
jobs=''
pairs=''
for timer in $timers; do
    job=$(job_of "$timer") || fail "the job of $timer cannot be resolved (load state $(systemctl show -P LoadState "$timer"), triggers '$(systemctl show -P Triggers "$timer")')"
    for one in $job; do
        jobs="$jobs $one"
        pairs=$(printf '%s\n%s %s' "$pairs" "$timer" "$one")
    done
done
[ "${1:-}" != stop ] || printf '%s\n' "$pairs" | grep . > "$resolved" || [ -z "$timers" ]
units=$(printf '%s\n' $timers $jobs $daemons | grep . | LC_ALL=C sort -u)
case "$mode" in stop|check|masks) ;; *) fail "usage: scheduler.sh stop|check|masks <results>" ;; esac
if [ "$mode" = masks ]; then
    for unit in $units; do
        load=$(systemctl show -P LoadState "$unit")
        [ "$load" = masked ] || [ "$load" = not-found ] || fail "$unit is $load, not masked"
        [ "$(systemctl show -P ActiveState "$unit")" = inactive ] || fail "$unit is still $(systemctl show -P ActiveState "$unit")"
    done
    echo "WAY-IMAGE scheduler masks: $(printf '%s\n' $timers | grep -c .) timers, their jobs and $daemons still masked and inactive"
    exit 0
fi
# Each step keeps its own record (scheduler-stop.txt, scheduler-check.txt).
record=$results/scheduler-$mode.txt
: > "$record"
ran='' armed=''
# Each unit's history in this boot, read BEFORE this step masks any: masking replaces a unit by a
# masked stub and drops its timestamps, and so does systemd's unloading of a finished unit that
# nothing refers to (a one-shot job that ran and finished reads as never started then: the
# journal below is the record that holds). At the archive, after the stop, the masks themselves and
# the journal show that nothing ran since: a masked unit cannot start.
for unit in $units; do
    load=$(systemctl show -P LoadState "$unit")
    active=$(systemctl show -P ActiveState "$unit")
    entered=$(systemctl show -P ActiveEnterTimestampMonotonic "$unit")
    # A one-shot job (most daily jobs are) goes from inactive to activating and back, and never
    # enters "active": that it LEFT the inactive state, or that its main process started, shows it ran.
    left=$(systemctl show -P InactiveExitTimestampMonotonic "$unit")
    started=$(systemctl show -P ExecMainStartTimestampMonotonic "$unit")
    printf '%s %s load=%s active=%s entered=%s left-inactive=%s main-started=%s\n' "$mode" "$unit" "$load" \
        "$active" "${entered:-0}" "${left:-0}" "${started:-0}" >> "$record"
    case "$unit" in
    *.timer)
        # A timer another unit starts at boot (the default base's sysstat.service starts its own
        # three) is stopped and masked here before any package moves; a timer writes nothing
        # itself, its job does, and no job may have run at any moment of the boot.
        [ "$active" = inactive ] || [ "$mode" = stop ] || ran="$ran $unit"
        [ "${entered:-0}" = 0 ] || armed="$armed $unit" ;;
    *)
        [ "$active" = inactive ] && [ "${entered:-0}" = 0 ] && [ "${left:-0}" = 0 ] &&
            [ "${started:-0}" = 0 ] || ran="$ran $unit" ;;
    esac
done
[ -z "$ran" ] || fail "ran in this boot:$ran"
# The journal of this boot names no start of a job or a daemon, and no job a daemon ran. It is the
# record that holds, so its read is proven first: the query must succeed, and it must show the
# journal daemon's own start in this boot, which every boot has (on the query's standard output,
# its own record "Journal started" or the service manager's "Started systemd-journald.service");
# an empty answer is trusted only then. Each unit's query must succeed too. A query's error stream is kept apart: it is
# never taken for the record, only shown when the query fails.
errors=/run/way-scheduler-journal.err
proof=$(journalctl -b -q -o cat -u systemd-journald.service 2> "$errors") ||
    fail "the journal of this boot cannot be read ($(tail -n 1 "$errors")): no job that ran could be seen"
printf '%s\n' "$proof" | grep -Eq '^(Journal started|Started systemd-journald\.service( .*)?)$' ||
    fail "the journal of this boot shows no start of its own daemon: no job that ran could be seen"
for unit in $jobs $daemons; do
    lines=$(journalctl -b -q -o cat -u "$unit" 2> "$errors") || fail "the journal query for $unit failed: $(tail -n 1 "$errors")"
    if printf '%s\n' "$lines" |
            grep -Eq '^(Starting|Started|Finished|Stopping|Stopped) |Deactivated successfully|Job .* started|CMD \('; then
        fail "$unit ran in this boot (its journal)"
    fi
done
if [ "$mode" = stop ]; then
    for unit in $units; do
        [ "$(systemctl show -P LoadState "$unit")" = masked ] || systemctl mask --runtime --quiet "$unit"
        systemctl stop "$unit" 2> /dev/null || :
    done
fi
for unit in $units; do
    load=$(systemctl show -P LoadState "$unit")
    # Not found is a unit no package of the guest has (a daemon of the list absent): nothing runs.
    [ "$load" = masked ] || [ "$load" = not-found ] || fail "$unit is $load, not masked"
    [ "$(systemctl show -P ActiveState "$unit")" = inactive ] || fail "$unit is still $(systemctl show -P ActiveState "$unit")"
done
echo "WAY-IMAGE scheduler $mode: $(printf '%s\n' $timers | grep -c .) timers, their jobs and $daemons masked; no job ran in this boot${armed:+; timers another unit started at boot, stopped before the build:$armed}"

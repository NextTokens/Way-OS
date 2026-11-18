#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Read the kernel's records of the last boot out of the journal on a disk that
# an installed system has just powered off from, for tools/judge-boot.sh.
#
# A walk of an installed image has no test code in the guest and logs in as an
# ordinary user, so it cannot have the guest hand its kernel log over as the
# small guest does. But the installed system keeps its journal on its disk, and
# the journal takes the kernel's messages from the boot's first record until
# the journal itself stops during the shutdown. So the walk reads it from
# outside, after the power-off: the whole boot, the shutdown included, and
# nothing in the guest has a say in how it is read.
#
# Usage: sh tools/boot-journal.sh <disk.qcow2> <output file> [priority 0..4 output]
# Writes what tools/judge-boot.sh --journal takes: the records of the last boot
# with the kernel's transport and facility 0, priority by priority (a line
# "WAY-JOURNAL-PRIORITY <p>" before those of priority p, 0 to 7: the short
# output form does not show a record's priority, so the journal is asked for
# each), then
#   WAY-JOURNAL-END status=<s> missed=<n> total=<t> stopped=<n>
# s being 0 when every journalctl ended with 0, missed how often the journal of
# that boot says it missed kernel messages, total how many kernel records it
# holds for the boot when asked without a priority, stopped how often it
# recorded its own stop. No mount, no root: the
# disk is copied to a raw file beside the output and read with debugfs.
# Exit status: 0 when the journal was found and read, 1 otherwise.
set -eu
PATH="$PATH:/usr/sbin:/sbin"
[ $# -eq 2 ] || [ $# -eq 3 ] || {
    echo "usage: boot-journal.sh <disk.qcow2> <output file> [priority output]" >&2
    exit 2
}
disk=$1 out=$2
severe=${3:-}
work=$(mktemp -d "$(dirname "$out")/boot-journal.XXXXXX")
trap 'rm -rf "$work"' EXIT
fail() { echo "boot-journal: $*" >&2; exit 1; }
qemu-img convert -O raw "$disk" "$work/disk.raw" || fail "cannot read $disk"
# The file system that holds /var/log/journal, by trying each partition.
found=""
for start in $(sfdisk -d "$work/disk.raw" 2>/dev/null | sed -n 's/.*start= *\([0-9]*\),.*/\1/p'); do
    rm -rf "$work/journal"
    mkdir "$work/journal"
    debugfs -R "rdump /var/log/journal $work/journal" "$work/disk.raw?offset=$((start * 512))" > /dev/null 2>&1 || true
    if [ -n "$(find "$work/journal" -name '*.journal' 2>/dev/null | head -n 1)" ]; then
        found=$start
        break
    fi
done
rm -f "$work/disk.raw"
[ -n "$found" ] || fail "no journal on $disk (/var/log/journal on none of its partitions)"
# The journal directory is the one named after the machine.
dir=$(dirname "$(find "$work/journal" -name '*.journal' | head -n 1)")
status=0
: > "$work/records"
total=$(journalctl -D "$dir" -b -q --no-pager -o short-monotonic _TRANSPORT=kernel SYSLOG_FACILITY=0 2> "$work/errors" | grep -c '^\[') || true
for priority in 0 1 2 3 4 5 6 7; do
    echo "WAY-JOURNAL-PRIORITY $priority" >> "$work/records"
    journalctl -D "$dir" -b -q --no-pager -o short-monotonic _TRANSPORT=kernel SYSLOG_FACILITY=0 \
        PRIORITY=$priority >> "$work/records" 2>> "$work/errors" || status=1
done
driver=$(journalctl -D "$dir" -b --no-pager -o cat _TRANSPORT=driver 2>/dev/null || true)
missed=$(printf '%s\n' "$driver" | grep -c 'Missed [0-9]* kernel messages' || true)
stopped=$(printf '%s\n' "$driver" | grep -c '^Journal stopped' || true)
{
    cat "$work/records"
    echo "WAY-JOURNAL-END status=$status missed=$missed total=${total:-0} stopped=$stopped"
} > "$out"
[ "$status" -eq 0 ] || fail "journalctl ended with status $status: $(head -n 2 "$work/errors")"

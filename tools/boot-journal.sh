#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Read the kernel's records of the last boot out of the journal on a disk that
# an installed system has just powered off from, for tools/judge-boot.sh.
#
# A walk of an installed image runs no test code in the guest but the two test-only units
# of its private disk, from the combined installer (tests/way-image/walk.py,
# install_with_kiosk_probe: the kiosk probe and the shutdown flush unit), and logs in as an
# ordinary user, so it cannot have the guest hand its kernel log over as the
# small guest does. But the installed system keeps its journal on its disk, and
# the journal takes the kernel's messages from the boot's first record until
# the journal itself stops during the shutdown. So the walk reads it from
# outside, after the power-off: the whole boot, the shutdown included, and
# nothing in the guest has a say in how it is read.
#
# Usage: sh tools/boot-journal.sh <disk.qcow2> <output file> [priority 0..4 output]
# (the third: the export's records of priority 0 to 4, copied from it for the run's log)
# Writes what tools/judge-boot.sh --journal takes: the records of the last boot
# with the kernel's transport and facility 0, from ONE journal query with each
# record's priority, put in form by tools/journal-export.py, its end line
#   WAY-JOURNAL-END status=<s> missed=<n> total=<t> stopped=<n>
# s being the query's exit status, missed how often the journal of that boot
# says it missed kernel messages, total how many records the export holds,
# stopped how often the journal recorded its own stop. No mount, no root: the
# disk is copied to a raw file beside the output and its journal folder read
# with tools/readback.py --strict, regular files and folders only, within
# bounds, or nothing (a partition that is not ext4, or has no /var/log/journal,
# is passed over; any other refusal fails the read with the reader's line).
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
# The file system that holds /var/log/journal, by trying each partition. The
# bounds: journald keeps at most 4 GiB by default, in files of an eighth of that;
# a walked image's journal of record holds 2 files of 8 MiB in one folder.
found=""
for start in $(sfdisk -d "$work/disk.raw" 2>/dev/null | sed -n 's/.*start= *\([0-9]*\),.*/\1/p'); do
    rm -rf "$work/journal"
    status=0
    refusal=$(python3 -I "$(dirname "$0")/readback.py" --strict --offset "$((start * 512))" \
        --entries 10000 --depth 8 --file-bytes 536870912 --bytes 4294967296 \
        "$work/disk.raw" "$work/journal" /var/log/journal journal 2>&1 >/dev/null) || status=$?
    case $status in
    0) ;;
    3) continue ;;
    *) fail "the journal of $disk was not read back: $(printf '%s\n' "${refusal#readback: }" | tail -n 1)" ;;
    esac
    if [ -n "$(find "$work/journal" -type f -name '*.journal' 2>/dev/null | head -n 1)" ]; then
        found=$start
        break
    fi
done
rm -f "$work/disk.raw"
[ -n "$found" ] || fail "no journal on $disk (/var/log/journal on none of its partitions)"
# The journal directory is the one named after the machine.
dir=$(dirname "$(find "$work/journal" -type f -name '*.journal' | head -n 1)")
status=0
echo WAY-JOURNAL-BEGIN > "$work/records"
journalctl -D "$dir" -b -q --no-pager -o json --output-fields=PRIORITY,MESSAGE,_SOURCE_MONOTONIC_TIMESTAMP \
    _TRANSPORT=kernel SYSLOG_FACILITY=0 >> "$work/records" 2> "$work/errors" || status=$?
driver=$(journalctl -D "$dir" -b --no-pager -o cat _TRANSPORT=driver 2>/dev/null || true)
missed=$(printf '%s\n' "$driver" | grep -c 'Missed [0-9]* kernel messages' || true)
stopped=$(printf '%s\n' "$driver" | grep -c '^Journal stopped' || true)
echo "WAY-JOURNAL-TAIL status=$status missed=$missed stopped=$stopped" >> "$work/records"
python3 -I "$(dirname "$0")/journal-export.py" < "$work/records" > "$out" || fail "the journal's export has no end"
# The optional third file: the export's records of priority 0 to 4, for the run's log. Taken
# from the export (the one query), not asked of the journal again; tools/judge-boot.sh judges
# them, this file only shows them.
if [ -n "$severe" ]; then
    grep -a -E '^<[0-4]>' "$out" > "${severe:?}" || true
fi
[ "$status" -eq 0 ] || fail "journalctl ended with status $status: $(head -n 2 "$work/errors")"

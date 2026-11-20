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
# disk is copied to a raw file beside the output, its partitions listed from its
# GUID partition table by tools/readback.py --partitions, and its journal folder
# read with tools/readback.py --strict, regular files and folders only, within
# bounds, or nothing (a partition that is not ext4, or has no /var/log/journal,
# is passed over; any other refusal fails the read with the reader's line). The
# two journal queries run within bounds of memory, output and time; a query that
# hits one fails the read, and the line names the bound.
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
offsets=$(python3 -I "$(dirname "$0")/readback.py" --partitions "$work/disk.raw" 2> "$work/partitions") ||
    fail "the partitions of $disk were not read: $(tail -n 1 "$work/partitions" | sed 's/^readback: //')"
for offset in $offsets; do
    rm -rf "$work/journal"
    status=0
    refusal=$(python3 -I "$(dirname "$0")/readback.py" --strict --offset "$offset" \
        --entries 10000 --depth 8 --file-bytes 536870912 --bytes 4294967296 \
        "$work/disk.raw" "$work/journal" /var/log/journal journal 2>&1 >/dev/null) || status=$?
    case $status in
    0) ;;
    3) continue ;;
    *) fail "the journal of $disk was not read back: $(printf '%s\n' "${refusal#readback: }" | tail -n 1)" ;;
    esac
    if [ -n "$(find "$work/journal" -type f -name '*.journal' 2>/dev/null | head -n 1)" ]; then
        found=$offset
        break
    fi
done
rm -f "$work/disk.raw"
[ -n "$found" ] || fail "no journal on $disk (/var/log/journal on none of its partitions)"
# The journal directory is the one named after the machine.
dir=$(dirname "$(find "$work/journal" -type f -name '*.journal' | head -n 1)")
# The two queries, each within the shell's own bounds: 1 GiB of memory, 64 MiB written to each
# of its output and its errors (a write past it fails: the signal is ignored, and no core is
# kept), 300 seconds. On the walked image of record they take 311 KB (the kernel's records)
# and 456 bytes (the journal's own), 12 MB of memory, under a second.
# (WL_BOOT_JOURNAL_MEMORY_KIB, _OUTPUT_BLOCKS of 512 bytes, _SECONDS: smaller ones for host cases.)
QUERY_MEMORY_KIB=${WL_BOOT_JOURNAL_MEMORY_KIB:-1048576}
QUERY_OUTPUT_BLOCKS=${WL_BOOT_JOURNAL_OUTPUT_BLOCKS:-131072}
QUERY_SECONDS=${WL_BOOT_JOURNAL_SECONDS:-300}
query() { # <output> <errors> <journalctl arguments...>: the query's status
    output=$1 errors=$2
    shift 2
    ( trap '' XFSZ && ulimit -c 0 && ulimit -v "$QUERY_MEMORY_KIB" && ulimit -f "$QUERY_OUTPUT_BLOCKS" &&
        exec timeout --kill-after=5 "$QUERY_SECONDS" journalctl -D "$dir" "$@" ) > "$output" 2> "$errors"
}
why() { # <status> <output> <errors>: what ended a query that failed
    if [ "$1" -eq 124 ] || [ "$1" -eq 137 ]; then
        echo "it passed its time bound of $QUERY_SECONDS seconds"
    elif [ "$(wc -c < "$2")" -ge $((QUERY_OUTPUT_BLOCKS * 512)) ] || [ "$(wc -c < "$3")" -ge $((QUERY_OUTPUT_BLOCKS * 512)) ]; then
        echo "it passed its output bound of $((QUERY_OUTPUT_BLOCKS * 512)) bytes"
    else
        echo "it ended with status $1: $(tail -n 2 "$3" | cut -c 1-200 | tr '\n' ' ')"
    fi
}
status=0
query "$work/kernel" "$work/errors" -b -q --no-pager -o json --output-fields=PRIORITY,MESSAGE,_SOURCE_MONOTONIC_TIMESTAMP \
    _TRANSPORT=kernel SYSLOG_FACILITY=0 || status=$?
[ "$status" -eq 0 ] || fail "the kernel's records of $disk were not read: $(why "$status" "$work/kernel" "$work/errors")"
own=0
query "$work/driver" "$work/driver-errors" -b --no-pager -o cat _TRANSPORT=driver || own=$?
[ "$own" -eq 0 ] || fail "the journal's own records of $disk were not read: $(why "$own" "$work/driver" "$work/driver-errors")"
missed=$(grep -c 'Missed [0-9]* kernel messages' "$work/driver" || true)
stopped=$(grep -c '^Journal stopped' "$work/driver" || true)
{
    echo WAY-JOURNAL-BEGIN
    cat "$work/kernel"
    echo "WAY-JOURNAL-TAIL status=$status missed=$missed stopped=$stopped"
} > "$work/records"
python3 -I "$(dirname "$0")/journal-export.py" < "$work/records" > "$out" || fail "the journal's export has no end"
# The optional third file: the export's records of priority 0 to 4, for the run's log. Taken
# from the export (the one query), not asked of the journal again; tools/judge-boot.sh judges
# them, this file only shows them.
if [ -n "$severe" ]; then
    grep -a -E '^<[0-4]>' "$out" > "${severe:?}" || true
fi

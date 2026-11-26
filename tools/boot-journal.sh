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
# hits one fails the read, and the line names the bound. The whole read is held to
# 1800 seconds; nothing it runs can hand a core to the host's crash handler.
# Exit status: 0 when the journal was found and read, 1 otherwise.
set -eu
# The tool root's qemu-img (and the rest of tools/toolroot-bin) by name.
WL=$(cd -- "${0%"${0##*/}"}.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/tools/toolroot-path.sh"
PATH="$PATH:/usr/sbin:/sbin"
[ $# -eq 2 ] || [ $# -eq 3 ] || {
    echo "usage: boot-journal.sh <disk.qcow2> <output file> [priority output]" >&2
    exit 2
}
# Before anything reads the disk: a core limit of exactly 1 byte, soft and hard, for this shell
# and all it runs. It is the one value at which the kernel hands no core to a crash handler that
# cores are piped to (fs/coredump.c, coredump_pipe()); any other, 0 among them, does not keep
# the handler out. Nothing is read when it cannot be set.
{ prlimit --pid $$ --core=1:1 &&
    [ "$(prlimit --pid $$ --core --noheadings --output SOFT,HARD | tr -s ' ')" = "1 1" ]; } 2>/dev/null ||
    { echo "boot-journal: the core limit of 1 byte could not be set: nothing is read" >&2; exit 1; }
# The whole read within a time bound of its own (WL_BOOT_JOURNAL_WHOLE_SECONDS: a smaller one for
# host cases): the script runs again under it, and everything it starts is ended with it. On the
# walked images of record a read takes 0.7 to 2.3 seconds. The run's error output is kept beside
# the output until it ends: past the bound the caller gets the bound's one line and nothing else,
# whichever timeout ended it (GNU's ends the run's whole process group, and the shell inside then
# reports the program it was waiting for as "Terminated"; uutils' ends the script alone); within
# it, that output is passed on as it was.
WHOLE_SECONDS=${WL_BOOT_JOURNAL_WHOLE_SECONDS:-1800}
if [ -z "${WL_BOOT_JOURNAL_BOUNDED:-}" ]; then
    errors_dir=$(dirname -- "$2" && echo .)
    errors_dir=${errors_dir%?}; errors_dir=${errors_dir%?}
    errors=$(mktemp "$errors_dir/boot-journal.XXXXXX") ||
        { echo "boot-journal: no file for the read's error output beside $2: nothing is read" >&2; exit 1; }
    trap 'rm -f "$errors"' EXIT
    whole=0
    WL_BOOT_JOURNAL_BOUNDED=1 timeout --kill-after=10 "$WHOLE_SECONDS" sh "$0" "$@" 2> "$errors" || whole=$?
    if [ "$whole" -eq 124 ] || [ "$whole" -eq 137 ]; then
        echo "boot-journal: the read of $1 passed its time bound of $WHOLE_SECONDS seconds" >&2
        exit 1
    fi
    cat "$errors" >&2
    exit "$whole"
fi
disk=$1 out=$2
severe=${3:-}
script_dir=$(dirname -- "$0" && echo .)
script_dir=${script_dir%?}; script_dir=${script_dir%?}
out_dir=$(dirname -- "$out" && echo .)
out_dir=${out_dir%?}; out_dir=${out_dir%?}
work=$(mktemp -d "$out_dir/boot-journal.XXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 143' TERM
fail() { echo "boot-journal: $*" >&2; exit 1; }
qemu-img convert -O raw "$disk" "$work/disk.raw" || fail "cannot read $disk"
# The file system that holds /var/log/journal, by trying each partition in the table's order:
# each offset once, at most 16, and the first that holds the folder is the one (the images and
# both bases have it on their first partition). The bounds: journald keeps at most 4 GiB by
# default, in files of an eighth of that; a walked image's journal of record holds 2 files of
# 8 MiB in one folder.
found=""
offsets=$(python3 -I "$script_dir/readback.py" --partitions "$work/disk.raw" 2> "$work/partitions") ||
    fail "the partitions of $disk were not read: $(tail -n 1 "$work/partitions" | sed 's/^readback: //')"
tried=" " tries=0
for offset in $offsets; do
    case $tried in *" $offset "*) continue ;; esac
    tried="$tried$offset "
    tries=$((tries + 1))
    [ "$tries" -le 16 ] || break
    rm -rf "$work/journal"
    status=0
    refusal=$(python3 -I "$script_dir/readback.py" --strict --offset "$offset" \
        --entries 10000 --depth 8 --file-bytes 536870912 --bytes 4294967296 \
        "$work/disk.raw" "$work/journal" /var/log/journal journal 2>&1 >/dev/null) || status=$?
    case $status in
    0) found=$offset; break ;;
    3) continue ;;
    *) fail "the journal of $disk was not read back: $(printf '%s\n' "${refusal#readback: }" | tail -n 1)" ;;
    esac
done
rm -f "$work/disk.raw"
[ -n "$found" ] || fail "no journal on $disk (/var/log/journal on none of its first 16 partitions)"
journal_file=$(find "$work/journal" -type f -name '*.journal' | head -n 1)
[ -n "$journal_file" ] ||
    fail "no journal on $disk (its /var/log/journal holds no journal file)"
# The journal directory is the one named after the machine.
dir=$(dirname -- "$journal_file" && echo .)
dir=${dir%?}; dir=${dir%?}
# The two queries (in the whole read's process group, so that its bound ends them too), each
# within the shell's own bounds: 1 GiB of memory, 64 MiB written to each
# of its output and its errors (a write past it fails: the signal is ignored), 300 seconds; the
# core limit of 1 byte above holds for them. On the walked image of record they take 311 KB (the kernel's records)
# and 456 bytes (the journal's own), 12 MB of memory, under a second.
# (WL_BOOT_JOURNAL_MEMORY_KIB, _OUTPUT_BLOCKS of 512 bytes, _SECONDS: smaller ones for host cases.)
QUERY_MEMORY_KIB=${WL_BOOT_JOURNAL_MEMORY_KIB:-1048576}
QUERY_OUTPUT_BLOCKS=${WL_BOOT_JOURNAL_OUTPUT_BLOCKS:-131072}
QUERY_SECONDS=${WL_BOOT_JOURNAL_SECONDS:-300}
OUTPUT_BYTES=$((QUERY_OUTPUT_BLOCKS * 512))
query() { # <output> <errors> <journalctl arguments...>: the query's status; its start in $began
    output=$1 errors=$2
    shift 2
    began=$(date +%s)
    ( trap '' XFSZ && ulimit -v "$QUERY_MEMORY_KIB" && ulimit -f "$QUERY_OUTPUT_BLOCKS" &&
        exec timeout --foreground --kill-after=5 "$QUERY_SECONDS" journalctl -D "$dir" "$@" ) > "$output" 2> "$errors"
}
checked() { # <what> <status> <output> <errors>: fail when a bound was reached, whatever the status, or the query failed
    if [ "$(wc -c < "$3")" -ge "$OUTPUT_BYTES" ] || [ "$(wc -c < "$4")" -ge "$OUTPUT_BYTES" ]; then
        fail "$1 of $disk were not read: it passed its output bound of $OUTPUT_BYTES bytes"
    fi
    [ "$2" -ne 0 ] || return 0
    took=$(( $(date +%s) - began ))
    if [ "$2" -eq 124 ] || { [ "$2" -eq 137 ] && [ "$took" -ge "$QUERY_SECONDS" ]; }; then
        fail "$1 of $disk were not read: it passed its time bound of $QUERY_SECONDS seconds"
    elif grep -q -e 'Cannot allocate memory' -e 'Out of memory' -e 'MemoryError' "$4"; then
        fail "$1 of $disk were not read: it ran out of memory within its bound of $QUERY_MEMORY_KIB KiB"
    fi
    fail "$1 of $disk were not read: it ended with status $2: $(tail -n 2 "$4" | cut -c 1-200 | tr '\n' ' ')"
}
status=0
query "$work/kernel" "$work/errors" -b -q --no-pager -o json --output-fields=PRIORITY,MESSAGE,_SOURCE_MONOTONIC_TIMESTAMP \
    _TRANSPORT=kernel SYSLOG_FACILITY=0 || status=$?
checked "the kernel's records" "$status" "$work/kernel" "$work/errors"
own=0
query "$work/driver" "$work/driver-errors" -b --no-pager -o cat _TRANSPORT=driver || own=$?
checked "the journal's own records" "$own" "$work/driver" "$work/driver-errors"
missed=$(grep -c 'Missed [0-9]* kernel messages' "$work/driver" || true)
stopped=$(grep -c '^Journal stopped' "$work/driver" || true)
{
    echo WAY-JOURNAL-BEGIN
    cat "$work/kernel"
    echo "WAY-JOURNAL-TAIL status=$status missed=$missed stopped=$stopped"
} > "$work/records"
python3 -I "$script_dir/journal-export.py" < "$work/records" > "$out" || fail "the journal's export has no end"
# The optional third file: the export's records of priority 0 to 4, for the run's log. Taken
# from the export (the one query), not asked of the journal again; tools/judge-boot.sh judges
# them, this file only shows them.
if [ -n "$severe" ]; then
    grep -a -E '^<[0-4]>' "$out" > "${severe:?}" || true
fi

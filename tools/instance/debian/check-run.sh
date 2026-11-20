#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# HOST. The Debian base's package indexes of one instance run, checked from the run's record
# against the tracked pins (tools/instance/debian/archive-pins), so that a guest that says its
# indexes matched while it used others is caught by what it brought back.
# tools/instance/run-instance.sh calls it for every run on this base that had the network
# (WL_INSTANCE_NET=1), whose console shows a WAY-ARCHIVE line or whose results hold the record or
# the mark of an unpinned snapshot; its failure fails the run.
#
# What the guest brought back is data from a machine that may be hostile: a file there is read
# only when it is a regular file and no symbolic link, within a bound of its size, and nothing
# of it is split into words or globbed.
#
# Usage: sh tools/instance/debian/check-run.sh <run folder> [<pin file>]
#   The run folder is the one run-instance.sh prints (serial.txt, results/). Checks:
#   - no mark of an unpinned snapshot ("WAY-ARCHIVE unpinned" anywhere on the console, the
#     kernel log's dump included, or results/.way-archive-unpinned): such a run never passes;
#   - the record (results/archive-indexes.txt) is there, and the indexes the console names
#     (WAY-ARCHIVE index ...) are exactly its lines;
#   - each index was fetched for the pinned time (APT's file name holds the time asked for),
#     and the copy the run brought back (results/archive-indexes/<file>) has the recorded SHA-256;
#   - the record against the pins, with the step's own comparison
#     (tools/instance/debian/apt-snapshot.sh --check-pins): every pinned index there with its
#     SHA-256 and import, nothing else.
#   Each fault is a line "archive-pins: ..." naming the index. Writes <run>/archive-pin
#   ("snapshot=<time> age-days=<days> pins-sha256=<hash of the pin file>") and prints the age.
# Exit status: 0 when every check holds, 1 otherwise, 2 when called wrongly.
set -eu
WL=$(cd "$(dirname "$0")/../../.." && pwd)
WL_INSTANCE_DIST=debian
. "$WL/tools/instance/base.sh"
[ $# -ge 1 ] && [ -d "$1" ] || { echo "usage: check-run.sh <run folder> [<pin file>]" >&2; exit 2; }
run=$(cd "$1" && pwd)
pins=${2:-$INSTANCE_ARCHIVE_PINS}
record=$run/results/archive-indexes.txt
faults=0
fault() { echo "archive-pins: $*"; faults=$((faults + 1)); }
# regular <path> <most bytes>: a regular file, not a symbolic link, of at most that size.
regular() {
    [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -c %s "$1")" -le "$2" ]
}

work=$run/archive-check
rm -rf "${run:?}/archive-check"
mkdir -p "$work"
if [ -f "$run/serial.txt" ]; then
    cp "$run/serial.txt" "$work/console"
else
    tr -d '\r' < "$run/serial.log" > "$work/console" 2>/dev/null || : > "$work/console"
fi

# The snapshot the pins are for, and how old it is: nothing else warns of a stale pin, as the
# expiry check is off for a snapshot.
snapshot=$(sed -n 's/^snapshot //p' "$pins" 2>/dev/null | head -n 1)
age=unknown
case "$snapshot" in
[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z)
    when=$(printf '%s' "$snapshot" | sed 's/^\(....\)\(..\)\(..\)T\(..\)\(..\)\(..\)Z$/\1-\2-\3 \4:\5:\6 UTC/')
    age=$(( ($(date -u +%s) - $(date -u -d "$when" +%s)) / 86400 )) ;;
*) fault "the pin file $pins names no snapshot time" ;;
esac
pinsum=$(sha256sum < "$pins" 2>/dev/null | cut -d' ' -f1) || pinsum=none
printf 'snapshot=%s age-days=%s pins-sha256=%s\n' "${snapshot:-none}" "$age" "${pinsum:-none}" > "$run/archive-pin"
echo "archive-pins: pinned snapshot ${snapshot:-none}, $age days old (a published image needs a pin no older than the bound the release sets)"

if grep -a -q 'WAY-ARCHIVE unpinned' "$work/console"; then
    fault "the run used an unpinned snapshot ($(grep -a -o 'WAY-ARCHIVE unpinned snapshot=[0-9TZ]*' "$work/console" | head -n 1 | sed 's/.* //')): such a run never passes"
fi
if [ -e "$run/results/.way-archive-unpinned" ] || [ -L "$run/results/.way-archive-unpinned" ]; then
    fault "the run left the mark of an unpinned snapshot (results/.way-archive-unpinned): such a run never passes"
fi
for folder in "$run/results" "$run/results/archive-indexes"; do
    if [ -L "$folder" ] || { [ -e "$folder" ] && [ ! -d "$folder" ]; }; then
        fault "${folder#"$run"/} is not a folder of the run's own (a link or another kind of file)"
    fi
done
: > "$work/record"
if [ ! -e "$record" ] && [ ! -L "$record" ]; then
    fault "the run brought back no record of its indexes (results/archive-indexes.txt): on this base a run with the network on, or one that shows the package-source step, must have run the step to its end"
elif ! regular "$record" 65536; then
    fault "the record of the indexes (results/archive-indexes.txt) is not a regular file of at most 64 KiB (a link, a device, a pipe or too large)"
elif [ "$(wc -l < "$record")" -gt 64 ]; then
    fault "the record of the indexes holds more than 64 lines"
else
    cp "$record" "$work/record"
fi

# What the console says against what the record says, index by index.
sed -n 's/^WAY-ARCHIVE index \([^ ]*\) import=\([^ ]*\) sha256=\([^ ]*\) date=\([^ ]*\) signer=\([^ ]*\)$/\1 \2 \3 \4 \5/p' \
    "$work/console" | sort -u > "$work/said"
cut -d' ' -f1-5 "$work/record" | sort -u > "$work/kept"
if ! cmp -s "$work/said" "$work/kept"; then
    # Names read line by line: never split into words, never globbed.
    cut -d' ' -f1 "$work/said" "$work/kept" | sort -u > "$work/names"
    while IFS= read -r index; do
        said=$(awk -v i="$index" '$1 == i' "$work/said" | cut -d' ' -f2- | tr '\n' ';')
        kept=$(awk -v i="$index" '$1 == i' "$work/kept" | cut -d' ' -f2- | tr '\n' ';')
        [ "$said" = "$kept" ] || fault "index $index: the console says '${said:-nothing}', the record says '${kept:-nothing}'"
    done < "$work/names"
fi

# Each index for the pinned time, and the bytes brought back are the recorded ones.
while read -r index import sum date signer file rest; do
    [ -n "$index" ] || continue
    archive=${index%%/*} suite=${index#*/}
    case "$archive" in
    "${WL_ARCHIVE_URL##*/}") address=$WL_ARCHIVE_URL ;;
    "${WL_ARCHIVE_SECURITY_URL##*/}") address=$WL_ARCHIVE_SECURITY_URL ;;
    *) fault "index $index: not an archive of this base"; continue ;;
    esac
    want=$(printf '%s' "${address#https://}/$snapshot/dists/$suite/InRelease" | tr / _)
    [ "${file:-}" = "$want" ] || fault "index $index: fetched as ${file:-nothing}, not as $want (the time the pins are for)"
    copy=$run/results/archive-indexes/${file:-none}
    case "${file:-}" in */*|""|.*) fault "index $index: no file name in the record"; continue ;; esac
    if [ ! -e "$copy" ] && [ ! -L "$copy" ]; then
        fault "index $index: the run brought back no copy of it"
        continue
    fi
    if ! regular "$copy" 16777216; then
        fault "index $index: the copy the run brought back is not a regular file of at most 16 MiB (a link, a device, a pipe or too large)"
        continue
    fi
    have=$(sha256sum < "$copy" | cut -d' ' -f1)
    [ "$have" = "$sum" ] || fault "index $index: the copy the run brought back has sha256 $have, the record says $sum"
done < "$work/record"

# The record against the pins, by the step's own comparison.
if ! sh "$WL/tools/instance/debian/apt-snapshot.sh" --check-pins "$pins" "$work/record" "$work" > "$work/compared" 2>&1; then
    sed 's/^WAY-ARCHIVE FAILED /archive-pins: /' "$work/compared"
    faults=$((faults + 1))
fi
count=$(wc -l < "$work/record")
rm -rf "${run:?}/archive-check"
if [ "$faults" -ne 0 ]; then
    echo "archive-pins: FAIL: the indexes of this run are not the pinned ones"
    exit 1
fi
echo "archive-pins: $count indexes as pinned"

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
# only when it is a regular file and no symbolic link, within a bound of its size, in a folder
# that is the run's own (once results/ or results/archive-indexes/ is a link or another kind of
# file, nothing below it is opened); the record is read once, line by line (an unterminated last
# line too), into lines of the one form that every later reading takes; nothing of it is split
# into words or globbed, and no value from the guest reaches awk as a program variable.
#
# Usage: sh tools/instance/debian/check-run.sh <run folder> [<pin file>]
#   The run folder is the one run-instance.sh prints (serial.txt, results/). Checks:
#   - no mark of an unpinned snapshot ("WAY-ARCHIVE unpinned" anywhere on the console, the
#     kernel log's dump included, or results/.way-archive-unpinned): such a run never passes;
#   - the record (results/archive-indexes.txt) is there, and the indexes the console names
#     (WAY-ARCHIVE index ...) are exactly its lines;
#   - every check of the indexes before a later package transaction that the console shows
#     (WAY-ARCHIVE recheck <step>: ...: <archive>/<suite>=<sha256> ...) names exactly the
#     record's indexes with the record's digests (the indexes did not change after the proof);
#   - each index was fetched for the pinned time (APT's file name holds the time asked for),
#     and the copy the run brought back (results/archive-indexes/<file>) has the recorded SHA-256;
#   - the record against the pins, with the step's own comparison
#     (tools/instance/debian/apt-snapshot.sh --check-pins): every pinned index there with its
#     SHA-256 and import, nothing else.
#   Each fault is a line "archive-pins: ..." naming the index. Writes <run>/archive-pin
#   ("snapshot=<time> age-days=<days> pins-sha256=<hash of the pin file>") and prints the age.
#     sh tools/instance/debian/check-run.sh --record <record> <output>
#   The reading of a record alone (tools/instance/debian/pin-update.sh takes its new record so):
#   <output> gets its lines in the one form, each fault is a line "archive-pins: ...".
# Exit status: 0 when every check holds, 1 otherwise, 2 when called wrongly.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
faults=0
fault() { echo "archive-pins: $*"; faults=$((faults + 1)); }
# regular <path> <most bytes>: a regular file, not a symbolic link, of at most that size.
regular() {
    [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -c %s "$1")" -le "$2" ]
}
# shown <text>: a value from the guest as it may be printed here (no control byte reaches the
# host's terminal or log).
shown() { printf '%s' "$1" | LC_ALL=C tr -c 'A-Za-z0-9 ._+:,/=;()*-' '?'; }
is_time() {
    case "$1" in [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z) return 0 ;; esac
    return 1
}
is_hex() { case "$1" in *[!0-9a-f]*|"") return 1 ;; esac; [ ${#1} -eq "$2" ]; }
is_key() { case "$1" in *[!0-9A-F]*|"") return 1 ;; esac; [ ${#1} -eq 40 ] || [ ${#1} -eq 64 ]; }
is_name() { case "$1" in ""|-*|.*|*..*|*[!a-z0-9.+-]*) return 1 ;; esac; }
is_word() { case "$1" in ""|-*|.*|*..*|*[!A-Za-z0-9._+:,-]*) return 1 ;; esac; }
# read_record <record> <output>: the one reading of a record. Its bytes are letters, digits,
# spaces, newlines and . _ + : , / - only (no tab, backslash or control byte); it has at most 64
# lines, the last one read whether or not it ends with a newline; each line is
# "<archive>/<suite> <import> <sha256> <date> <key> <file>", one space between the fields. The
# lines of that form go to <output>, each ended by a newline; every other one is a fault.
read_record() {
    from=$1 into=$2
    : > "$into"
    if [ "$(LC_ALL=C tr -d 'A-Za-z0-9 ._+:,/\n-' < "$from" | wc -c)" -ne 0 ]; then
        fault "the record of the indexes holds bytes other than letters, digits, spaces and . _ + : , / - (a tab, a backslash or a control byte)"
        return 0
    fi
    n=0
    while IFS= read -r line || [ -n "$line" ]; do
        n=$((n + 1))
        if [ "$n" -gt 64 ]; then
            fault "the record of the indexes holds more than 64 lines"
            : > "$into"
            return 0
        fi
        set -f
        # shellcheck disable=SC2086  # the words of the line
        set -- $line
        set +f
        if [ $# -ne 6 ] || [ "$line" != "$1 $2 $3 $4 $5 $6" ] || [ "${1%%/*}/${1#*/}" != "$1" ] ||
            ! is_name "${1%%/*}" || ! is_name "${1#*/}" || ! is_time "$2" || ! is_hex "$3" 64 ||
            ! is_word "$4" || ! is_key "$5" || ! is_word "$6"; then
            fault "the record's line $n is not '<archive>/<suite> <import> <sha256> <date> <key> <file>': $(shown "$line")"
            continue
        fi
        printf '%s\n' "$line" >> "$into"
    done < "$from"
}
if [ "${1:-}" = --record ]; then
    [ $# -eq 3 ] && regular "$2" 65536 || { echo "usage: check-run.sh --record <record of at most 64 KiB> <output>" >&2; exit 2; }
    read_record "$2" "$3"
    [ "$faults" -eq 0 ] || exit 1
    exit 0
fi
WL_INSTANCE_DIST=debian
. "$WL/tools/instance/base.sh"
[ $# -ge 1 ] && [ -d "$1" ] || { echo "usage: check-run.sh <run folder> [<pin file>]" >&2; exit 2; }
run=$(CDPATH= cd -- "$1" && pwd && echo .)
run=${run%?}; run=${run%?}
pins=${2:-$INSTANCE_ARCHIVE_PINS}
record=$run/results/archive-indexes.txt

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
    if seconds=$(date -u -d "$when" +%s 2>/dev/null); then
        age=$(( ($(date -u +%s) - seconds) / 86400 ))
    else
        fault "the pin file's snapshot time $snapshot is no date"
    fi ;;
*) fault "the pin file $pins names no snapshot time" ;;
esac
pinsum=$(sha256sum < "$pins" 2>/dev/null | cut -d' ' -f1) || pinsum=none
printf 'snapshot=%s age-days=%s pins-sha256=%s\n' "${snapshot:-none}" "$age" "${pinsum:-none}" > "$run/archive-pin"
echo "archive-pins: pinned snapshot ${snapshot:-none}, $age days old (a published image needs a pin no older than the bound the release sets)"

if grep -a -q 'WAY-ARCHIVE unpinned' "$work/console"; then
    fault "the run used an unpinned snapshot ($(grep -a -o 'WAY-ARCHIVE unpinned snapshot=[0-9TZ]*' "$work/console" | head -n 1 | sed 's/.* //')): such a run never passes"
fi
# The folders first: below a link or another kind of file nothing is opened (a link the guest
# made would lead to the host's own files).
results_ok=1 copies_ok=1
for folder in "$run/results" "$run/results/archive-indexes"; do
    [ "$results_ok" = 1 ] || break
    if [ -L "$folder" ] || { [ -e "$folder" ] && [ ! -d "$folder" ]; }; then
        fault "${folder#"$run"/} is not a folder of the run's own (a link or another kind of file)"
        copies_ok=0
        [ "$folder" != "$run/results" ] || results_ok=0
    fi
done
[ -d "$run/results" ] || results_ok=0
if [ "$results_ok" = 1 ] && { [ -e "$run/results/.way-archive-unpinned" ] || [ -L "$run/results/.way-archive-unpinned" ]; }; then
    fault "the run left the mark of an unpinned snapshot (results/.way-archive-unpinned): such a run never passes"
fi
: > "$work/record"
if [ "$results_ok" != 1 ]; then
    [ -L "$run/results" ] || [ -e "$run/results" ] ||
        fault "the run brought back no results folder, so no record of its indexes (results/archive-indexes.txt)"
elif [ ! -e "$record" ] && [ ! -L "$record" ]; then
    fault "the run brought back no record of its indexes (results/archive-indexes.txt): on this base a run with the network on, or one that shows the package-source step, must have run the step to its end"
elif ! regular "$record" 65536; then
    fault "the record of the indexes (results/archive-indexes.txt) is not a regular file of at most 64 KiB (a link, a device, a pipe or too large)"
else
    read_record "$record" "$work/record"
fi

# What the console says against what the record says, index by index.
sed -n 's/^WAY-ARCHIVE index \([^ ]*\) import=\([^ ]*\) sha256=\([^ ]*\) date=\([^ ]*\) signer=\([^ ]*\)$/\1 \2 \3 \4 \5/p' \
    "$work/console" | sort -u > "$work/said"
cut -d' ' -f1-5 "$work/record" | sort -u > "$work/kept"
if ! cmp -s "$work/said" "$work/kept"; then
    # Names read line by line: never split into words, never globbed; to awk a name is data
    # (ENVIRON, no escapes), and a field ends at a space only.
    before=$faults
    cut -d' ' -f1 "$work/said" "$work/kept" | sort -u > "$work/names"
    while IFS= read -r index || [ -n "$index" ]; do
        said=$(i=$index awk -F'[ ]' '$1 == ENVIRON["i"]' "$work/said" | cut -d' ' -f2- | tr '\n' ';')
        kept=$(i=$index awk -F'[ ]' '$1 == ENVIRON["i"]' "$work/kept" | cut -d' ' -f2- | tr '\n' ';')
        [ "$said" = "$kept" ] ||
            fault "index $(shown "$index"): the console says '$(shown "${said:-nothing}")', the record says '$(shown "${kept:-nothing}")'"
    done < "$work/names"
    [ "$faults" -gt "$before" ] || fault "the console's index lines are not the record's lines (the files differ, no index told apart)"
fi
# Each recheck the console shows names the record's indexes and digests, no other (awk reads the
# record and the console as data; a step's name is printed only through shown).
awk -v record="$work/record" '
    BEGIN {
        while ((getline line < record) > 0) { split(line, f, " "); want[f[1] "=" f[3]] = 1; n++ }
    }
    /^WAY-ARCHIVE recheck / {
        rest = $0; sub(/^WAY-ARCHIVE recheck /, "", rest)
        step = rest; sub(/:.*/, "", step)
        if (!sub(/^[^:]*: [0-9]+ indexes as pinned, [0-9]+ lists as they name them:/, "", rest)) {
            print "bad\t" step; next
        }
        m = split(rest, pair, " "); delete got; good = (m == n)
        for (k = 1; k <= m; k++) { if (!(pair[k] in want) || (pair[k] in got)) good = 0; got[pair[k]] = 1 }
        print (good ? "same" : "other") "\t" step
    }' "$work/console" > "$work/rechecks"
while IFS='	' read -r verdict step || [ -n "$verdict" ]; do
    case "$verdict" in
    same) ;;
    bad) fault "the console's recheck line of the step '$(shown "$step")' is not of the form the step prints" ;;
    *) fault "the recheck before the step '$(shown "$step")' names other indexes or digests than the record (the indexes changed after the proof)" ;;
    esac
done < "$work/rechecks"

# Each index for the pinned time, and the bytes brought back are the recorded ones.
# The record is in the one form (read_record): six fields, each line ended by a newline.
while IFS=' ' read -r index import sum date signer file || [ -n "$index" ]; do
    archive=${index%%/*} suite=${index#*/}
    case "$archive" in
    "${WL_ARCHIVE_URL##*/}") address=$WL_ARCHIVE_URL ;;
    "${WL_ARCHIVE_SECURITY_URL##*/}") address=$WL_ARCHIVE_SECURITY_URL ;;
    *) fault "index $index: not an archive of this base"; continue ;;
    esac
    want=$(printf '%s' "${address#https://}/$snapshot/dists/$suite/InRelease" | tr / _)
    if [ "$file" != "$want" ]; then
        fault "index $index: fetched as $file, not as $want (the time the pins are for)"
        continue
    fi
    [ "$copies_ok" = 1 ] || continue
    copy=$run/results/archive-indexes/$file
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

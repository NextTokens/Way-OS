#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# HOST. The one way the Debian base's index pins (tools/instance/debian/archive-pins) change:
# fetch the indexes for a new snapshot time in an instance, print the old and new digests and
# the package versions that change for an installed set, and write the new pin file for review.
# Nothing is committed: the change is reviewed (git diff) and committed by hand, and the next
# run compares against it. No build calls this, and nothing else writes the pin file.
#
# Usage: flock local/locks/lane-heavy.lock sh tools/instance/debian/pin-update.sh <time> [package...]
#   <time>      the new snapshot time, as the service names it: YYYYMMDDTHHMMSSZ, at least two
#               days old. The service resolves a time to the latest import at or before it and
#               caches its answers for up to a day, so its answer for a recent time can still
#               change, and can differ between two requests of one run (the step then fails:
#               an import that does not serve what APT accepted). Two days leaves the imports of
#               both archives after the time a day to reach every cache.
#   package...  names whose versions to compare besides what the base disk has installed (with
#               what they would pull in; the base's own set is always compared)
#   WL_PIN_OUT  where to write the new pin file (default: the tracked file, so that git diff
#               shows the proposal)
#   and what tools/instance/run-instance.sh reads (WL_INSTANCE_BASE and so on; WL_INSTANCE_NET
#   is set here)
# The instance first checks the CURRENT pins as every run does, then fetches the new time with
# the step's --unpinned mode, which the host's check refuses as it refuses every unpinned use:
# the run's verdict is FAIL by design, and this script reads its results all the same, after
# checking that nothing else failed (the kernel log's judge, QEMU, the current pins).
# Exit status: 0 when the proposal was written, 1 when the run could not give one, 2 when called
# wrongly.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
WL_INSTANCE_DIST=debian
export WL_INSTANCE_DIST
. "$WL/tools/instance/base.sh"
usage() { echo "usage: pin-update.sh <time YYYYMMDDTHHMMSSZ> [package...]" >&2; exit 2; }
[ $# -ge 1 ] || usage
new=$1
shift
case "$new" in
[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z) ;;
*) usage ;;
esac
for name in "$@"; do
    case "$name" in ""|-*|.*|*[!a-z0-9.+-]*) echo "pin-update: $name is not a package name" >&2; exit 2 ;; esac
done
when=$(printf '%s' "$new" | sed 's/^\(....\)\(..\)\(..\)T\(..\)\(..\)\(..\)Z$/\1-\2-\3 \4:\5:\6 UTC/')
then=$(date -u -d "$when" +%s 2>/dev/null) || usage
if [ $(( $(date -u +%s) - then )) -lt $((2 * 86400)) ]; then
    echo "pin-update: $new is less than two days old: the service's answer for it may still change" \
        "(it resolves a time to the latest import at or before it and caches answers for up to a day); choose an older time" >&2
    exit 2
fi
old=$INSTANCE_ARCHIVE_PINS
out=${WL_PIN_OUT:-$old}
fail() { echo "pin-update: $*" >&2; exit 1; }

scratch=$INSTANCE_SCRATCH/pin-update-$(date +%Y%m%d-%H%M%S)-$$
mkdir -p "$scratch"
cp -R "$WL/tools/instance/debian/pin-update" "$scratch/pin-update"
printf '%s\n' "$new" > "$scratch/pin-update/new-snapshot"
printf '%s\n' "$*" > "$scratch/pin-update/packages"
echo "pin-update: the current pins are for $WL_ARCHIVE_SNAPSHOT; fetching $new in an instance"
status=0
WL_INSTANCE_NET=1 sh "$WL/tools/instance/run-instance.sh" "$scratch/pin-update" > "$scratch/run.out" 2>&1 || status=$?
run=$(sed -n 's/^run-instance: FAIL (QEMU status [0-9]*), see \(.*\)\/serial\.log$/\1/p; s/^run-instance: PASS in [0-9]*s (\(.*\)\/serial\.log, results in .*)$/\1/p' "$scratch/run.out" | tail -n 1)
[ -n "$run" ] && [ -d "$run/results" ] || { tail -n 20 "$scratch/run.out" >&2; fail "the instance gave no run folder (see $scratch/run.out)"; }
results=$run/results
echo "pin-update: run $run"
# What the instance brought back is read only as regular files, no links, of a bounded size,
# in folders of the run's own: the folders first, before any file below them is looked at.
regular() { [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -c %s "$1")" -le "$2" ]; }
for folder in "$results" "$results/new" "$results/new/archive-indexes"; do
    [ -d "$folder" ] && [ ! -L "$folder" ] || fail "${folder#"$run"/} is not a folder of the run's own (a link, another kind of file or missing)"
done
for file in output.log old-versions.txt new-versions.txt new/archive-indexes.txt; do
    regular "$results/$file" 16777216 || fail "results/$file is not a regular file of at most 16 MiB"
done
# The run fails by design (an unpinned snapshot was used); nothing else may have failed.
! grep -q -e 'QEMU ended with status' -e 'did not pass tools/judge-boot.sh' "$scratch/run.out" ||
    fail "the run failed for another reason than the unpinned snapshot (see $scratch/run.out)"
grep -q '^WAY-ARCHIVE snapshot=' "$results/output.log" 2>/dev/null ||
    fail "the current pins did not hold in the instance: fix that first (see $results/output.log)"
grep -q '^WAY-PINUPDATE done' "$results/output.log" || fail "the instance did not finish (see $results/output.log)"
[ "$status" -ne 0 ] || fail "the run passed, which a run that used an unpinned snapshot must not: the host's check did not run"
# The new record, read once as the host's check reads every record (check-run.sh --record: an
# unterminated last line too, one form of line); everything below reads that reading alone.
record=$scratch/new-record
sh "$WL/tools/instance/debian/check-run.sh" --record "$results/new/archive-indexes.txt" "$record" >&2 ||
    fail "the new record is not a record of indexes (see the lines above)"
[ -s "$record" ] || fail "no record of the new indexes"
# Every index the base asks for is in the new record, once, in the order of the current pins.
wanted=$(sed -n 's/^index \([^ ]*\) .*/\1/p' "$old")
for index in $wanted; do
    [ "$(awk -v i="$index" '$1 == i' "$record" | wc -l)" -eq 1 ] ||
        fail "the new record does not hold the index $index once"
done
[ "$(wc -l < "$record")" -eq "$(printf '%s\n' $wanted | wc -l)" ] ||
    fail "the new record holds indexes the current pins do not name"
# The copies of the new indexes, hashed here: the proposal pins what was brought back, not what
# the guest's record says of it.
while IFS=' ' read -r index import sum date signer file || [ -n "$index" ]; do
    regular "$results/new/archive-indexes/$file" 16777216 || fail "no regular copy of the new index $index"
    have=$(sha256sum < "$results/new/archive-indexes/$file" | cut -d' ' -f1)
    [ "$have" = "$sum" ] || fail "the copy of the new index $index has sha256 $have, the record says $sum"
done < "$record"

echo
echo "Index digests, $WL_ARCHIVE_SNAPSHOT -> $new:"
for index in $wanted; do
    awk -v i="$index" '$1 == "index" && $2 == i { print "  " i; print "    old import " $3 " sha256 " $4 }' "$old"
    awk -v i="$index" '$1 == i { print "    new import " $2 " sha256 " $3 " (signed text dated " $4 ")" }' "$record"
done
echo
echo "Versions that change for the installed set ($(wc -l < "$results/old-versions.txt") packages before, $(wc -l < "$results/new-versions.txt") after;"
echo "(none): the sources offer none; (not-in-the-set): only the other side's sources pull it in):"
LC_ALL=C join -a 1 -a 2 -e '(not-in-the-set)' -o 0,1.2,2.2 "$results/old-versions.txt" "$results/new-versions.txt" |
    awk '$2 != $3 { print "  " $1 " " $2 " -> " $3; n++ } END { if (!n) print "  none" }' | sh "$WL/tools/copy-stream.sh" "$scratch/changes.txt"

{
    sed -n '/^#/p; /^[^#]/q' "$old"
    printf 'snapshot %s\n' "$new"
    for index in $wanted; do
        awk -v i="$index" '$1 == i { print "index " $1 " " $2 " " $3 }' "$record"
    done
} > "$scratch/archive-pins"
# The proposal must pass the step's own reading of a pin file before it is written.
sh "$WL/tools/instance/debian/apt-snapshot.sh" --check-pins "$scratch/archive-pins" "$record" "$scratch" > /dev/null ||
    fail "the proposal does not read back as pins of the new record (see $scratch/archive-pins)"
cp "$scratch/archive-pins" "$out"
echo
echo "pin-update: wrote $out for review (git diff $out); commit it by hand. Version changes: $scratch/changes.txt"

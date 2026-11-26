#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Negative control of the Debian image's pinned package indexes (docs/interfaces/way-image.md,
# "The Debian base"): the package-source step proves the signed indexes once, and immediately
# before each package transaction of the build they are checked against the pins again
# (.way-apt-snapshot.sh --recheck). This control stages the Debian image's builder and puts
# another validly formed signed index of the same archive under the name of a pinned one (the
# trixie-updates index, signed by the same key, as the trixie one):
#   default: right after the proof, in the builder's own list folder. The build must stop at the
#   builder's next check (the one before its tools), naming the index.
#   --late: directly before the builder's package step (its first line that runs
#   packages/debian.py, read from the staged builder: tests/way-image/control-start.sh), in the
#   list folder of the root the step runs in (through in_root: the target root). That is after
#   the builder's own check for the step, so the package step's own first check must stop it,
#   naming the index.
# Either way no check of the indexes passes after the fault, and nothing is installed. The
# ordinary build is the positive half (its log carries a recheck line before each transaction).
# A heavy command (one builder guest, started as image/build.sh starts it).
#     WL_INSTANCE_DIST=debian sh tests/way-image/index-control.sh [--late] [--plant <staged builder>]
#   --plant: the fault put into that staged builder (a copy), its place and the expected line
#   printed; nothing is staged and nothing boots (tests/way-image/control_plant_test.py).
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
cd "$WL"
. "$WL/tests/way-image/control-start.sh"
[ "${WL_INSTANCE_DIST:-debian}" = debian ] || {
    echo 'index control: the indexes are pinned on the Debian base only (WL_INSTANCE_DIST=debian)' >&2; exit 2;
}
usage() { echo 'usage: index-control.sh [--late] [--plant <staged builder>]' >&2; exit 2; }
mode=early plant=
while [ $# -gt 0 ]; do
    case "$1" in
    --late) mode=late ;;
    --plant) [ $# -ge 2 ] || usage; plant=$2; shift ;;
    *) usage ;;
    esac
    shift
done
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
scratch=${WL_IMAGE_SCRATCH:-$WL/local/tmp/way-image-index-control}
control_stage 'index control' "$scratch" "$plant"
builder=$payload/test.sh
if [ "$mode" = early ]; then
    proof="sh /way/payload/.way-apt-snapshot.sh || fail 'the archive snapshot could not be used'"
    [ "$(grep -cxF "$proof" "$builder")" = 1 ] || { echo "index control: ERROR $builder has no single step: $proof"; exit 2; }
    at=$(grep -nxF "$proof" "$builder" | cut -d: -f1)
    at=$((at + 1)) lists=/var/lib/apt/lists
    expect='^WAY-IMAGE FAILED the package indexes in use are not the pinned ones \(before [^)]+\)'
    what="the builder's next check"
else
    control_package_step 'index control' "$builder"
    at=$step_at lists=/var/lib/apt/lists
    [ -z "$step_root" ] || lists="\"\$$step_root\"/var/lib/apt/lists"
    expect='^WAY-PACKAGES FAILED the package indexes in use are not the pinned ones \(before [^)]+\)'
    what="the package step's own first check"
fi
# The fault, in that list folder: the trixie-updates index under the trixie index's name.
fault="cp $lists/snapshot.debian.org_archive_debian_*_dists_trixie-updates_InRelease /run/way-other-index && for f in $lists/snapshot.debian.org_archive_debian_*_dists_trixie_InRelease; do [ -f \"\$f\" ] || fail 'index control: no trixie index'; cat /run/way-other-index > \"\$f\"; done && echo 'index control: a pinned index replaced'"
awk -v at="$at" -v fault="$fault" 'NR == at { print fault } { print }' "$builder" > "$builder.new"
mv "$builder.new" "$builder"
control_planted 'index control' "$plant" "$builder" 'index control: a pinned index replaced' "$expect"
control_boot 'index control' "$scratch"
grep -aE '^WAY-ARCHIVE (FAILED|recheck|withdrawn)|^WAY-(IMAGE|PACKAGES) FAILED|^index control|^run-instance:' "$log" "$serial" |
    sed 's/^[^:]*://; s/^/index control: /'
if [ "$status" -ne 0 ] && grep -aq '^index control: a pinned index replaced' "$serial" &&
    grep -aq '^WAY-ARCHIVE FAILED index debian/trixie: the list in use has sha256 [0-9a-f]*, the pin of debian/trixie-updates, not its pin ' "$serial" &&
    grep -aEq "$expect" "$serial" && ! control_after "$serial" 'index control: a pinned index replaced' '^WAY-ARCHIVE recheck ' &&
    ! grep -aq '^WAY-IMAGE installed' "$serial"; then
    echo "index control: PASS ($mode: a signed index replaced after the proof stops the Debian image build at $what, naming the index)"
    exit 0
fi
echo "index control: FAIL ($mode; status $status; the build did not stop at $what naming the replaced index; it stopped at: $(control_stopped "$log" "$serial"); see $log and $serial)"
exit 1

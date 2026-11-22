#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Negative control of the Debian image's pinned package indexes (docs/interfaces/way-image.md,
# "The Debian base"): the package-source step proves the signed indexes once, and immediately
# before each package transaction of the build they are checked against the pins again
# (.way-apt-snapshot.sh --recheck). This control stages the Debian image's builder and, right
# after the proof, puts another validly formed signed index of the same archive under the name
# of a pinned one (the trixie-updates index, signed by the same key, as the trixie one). The
# build must stop at the next package step with the line that names the index, before any
# package moved. The ordinary build is the positive half (its log carries a recheck line before
# each transaction). A heavy command (one builder guest).
#     WL_INSTANCE_DIST=debian sh tests/way-image/index-control.sh [--late]
#   --late: the index is replaced after the boot purge instead, just before the package step
#   (packages/debian.py sync), which must stop at its first transaction.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
[ "${WL_INSTANCE_DIST:-debian}" = debian ] || {
    echo 'index control: the indexes are pinned on the Debian base only (WL_INSTANCE_DIST=debian)' >&2; exit 2;
}
mode=early
case "${1:-}" in '') ;; --late) mode=late ;; *) echo 'usage: index-control.sh [--late]' >&2; exit 2 ;; esac
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
scratch=${WL_IMAGE_SCRATCH:-$WL/local/tmp/way-image-index-control}
mkdir -p "$scratch"
WL_IMAGE_SCRATCH=$scratch WL_IMAGE_OUT=$scratch/out sh image/build.sh --stage-only > "$scratch/stage.log" 2>&1 || {
    tail -n 20 "$scratch/stage.log"; echo 'index control: ERROR the builder could not be staged'; exit 2;
}
builder=$scratch/builder/test.sh
if [ "$mode" = early ]; then
    step="sh /way/payload/.way-apt-snapshot.sh || fail 'the archive snapshot could not be used'"
    expect='^WAY-IMAGE FAILED the package indexes in use are not the pinned ones \(before the boot purge\)'
else
    step='python3 -I packages/debian.py sync make gcc libc6-dev libcurl4-openssl-dev'
    expect='^WAY-PACKAGES FAILED the package indexes in use are not the pinned ones'
fi
[ "$(grep -cxF "$step" "$builder")" = 1 ] || { echo "index control: ERROR $builder has no single step: $step"; exit 2; }
# The fault, in the guest's list folder: the trixie-updates index under the trixie index's name.
lists=/var/lib/apt/lists
fault="cp $lists/snapshot.debian.org_archive_debian_*_dists_trixie-updates_InRelease /run/way-other-index && for f in $lists/snapshot.debian.org_archive_debian_*_dists_trixie_InRelease; do cat /run/way-other-index > \"\$f\"; done && echo 'index control: a pinned index replaced'"
if [ "$mode" = early ]; then
    awk -v step="$step" -v fault="$fault" '{ print } $0 == step { print fault }' "$builder" > "$builder.new"
else
    awk -v step="$step" -v fault="$fault" '$0 == step { print fault } { print }' "$builder" > "$builder.new"
fi
mv "$builder.new" "$builder"
[ "$(grep -c 'index control: a pinned index replaced' "$builder")" = 1 ] || { echo 'index control: ERROR the fault was not placed'; exit 2; }
log=$scratch/control-instance.log
status=0
WL_INSTANCE_NO_SCHEDULER=1 WL_INSTANCE_BASE=desktop WL_INSTANCE_RESULTS_SIZE=1024M \
    WL_INSTANCE_NET=1 WL_VM_MEMORY=3072 WL_VM_SECONDS=900 \
    sh tools/instance/run-instance.sh "$scratch/builder" > "$log" 2>&1 || status=$?
serial=$(sed -n 's/^run-instance: .*see \(.*serial\.log\)$/\1/p; s/^run-instance: PASS .*(\(.*serial\.log\),.*/\1/p' "$log" | tail -n 1)
[ -n "$serial" ] && [ -f "$serial" ] || { echo "index control: ERROR no serial log of the run in $log"; exit 2; }
grep -aE '^WAY-ARCHIVE (FAILED|recheck|withdrawn)|^WAY-(IMAGE|PACKAGES) FAILED|^index control|^WAY-IMAGE boot purge|^run-instance:' "$log" "$serial" |
    sed 's/^[^:]*://; s/^/index control: /'
# No package moved after the fault: the boot purge did not run (early), or the package step's
# first transaction did not (late).
case "$mode" in
early) moved='^WAY-IMAGE boot purge' ;;
late) moved='^WAY-PACKAGES synced' ;;
esac
if [ "$status" -ne 0 ] && grep -aq '^index control: a pinned index replaced' "$serial" &&
    grep -aq '^WAY-ARCHIVE FAILED index debian/trixie: the list in use has sha256 [0-9a-f]*, the pin of debian/trixie-updates, not its pin ' "$serial" &&
    grep -aEq "$expect" "$serial" && ! grep -aEq "$moved" "$serial" && ! grep -aq '^WAY-IMAGE installed' "$serial"; then
    echo "index control: PASS ($mode: a signed index replaced after the proof stops the Debian image build at the next package step, naming the index)"
    exit 0
fi
echo "index control: FAIL ($mode; status $status; the build did not stop at the recheck; see $log and $serial)"
exit 1

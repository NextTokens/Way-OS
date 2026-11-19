#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Make the prepared instance disk: the first boot of the distribution image.
#
# Creates local/build/instance/base.qcow2 as a copy-on-write overlay of the
# pinned cloud image (which is never written), boots it once with the seed
# disk under this project's kernel, and lets cloud-init do its first-boot work
# and install the payload runner. The instance powers itself off; the disk is
# kept only if it reported WAY-PREPARED. Every later run starts from a
# throwaway overlay of this disk, so no run changes it either.
# Usage: sh tools/instance/prepare.sh
#   WL_INSTANCE_DISK_SIZE   size of the instance's disk (default 12G; the
#                           overlay only takes the space that is written)
#   and what tools/instance/boot.sh reads
set -eu

WL=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$WL/tools/instance"
. "$HERE/image.env"
IMAGE="$WL/local/downloads/instance-$WL_INSTANCE_SERIAL/$WL_INSTANCE_IMAGE"
OUT="$WL/local/build/instance"
BASE="$OUT/base.qcow2"
RUN="$WL/local/tmp/way-instance/prepare-$(date +%Y%m%d-%H%M%S)-$$"
LOG="$RUN/serial.log"

fail() { echo "prepare: $*" >&2; exit 1; }
[ -f "$IMAGE" ] || fail "no image at $IMAGE (run tools/instance/fetch-image.sh)"
mkdir -p "$OUT" "$RUN"

sh "$HERE/mk-seed.sh"
sh "$HERE/mk-modules.sh"

# The backing file is named relative to the overlay, so the folder can move.
rm -f "$BASE.new"
(cd "$OUT" && qemu-img create -q -f qcow2 -F qcow2 \
    -b "../../downloads/instance-$WL_INSTANCE_SERIAL/$WL_INSTANCE_IMAGE" \
    "$(basename "$BASE").new" "${WL_INSTANCE_DISK_SIZE:-12G}")

status=0
sh "$HERE/boot.sh" prepare "$BASE.new" "$LOG" \
    -drive "file=$OUT/seed.img,if=virtio,format=raw,readonly=on" > "$RUN/qemu.log" 2>&1 || status=$?

tr -d '\r' < "$LOG" > "$RUN/serial.txt"
grep '^WAY-' "$RUN/serial.txt" || true
# The console is all this boot leaves (the first boot of the distribution's own
# image saves nothing outside its disk, and its console is shared with every
# program of that boot): the failure markers of the shared list are judged
# there (tools/judge-log.sh), and a panic. Its kernel log is not judged.
if [ "$status" -eq 0 ] && grep -q '^WAY-PREPARED' "$RUN/serial.txt" &&
    ! grep -q 'Kernel panic' "$RUN/serial.txt" &&
    TMPDIR="$RUN" sh "$WL/tools/judge-log.sh" --console "$RUN/serial.txt" >&2; then
    mv "$BASE.new" "$BASE"
    # A disk made on top of the previous base does not fit the new one.
    for layer in "$OUT"/*.qcow2; do
        [ "$layer" = "$BASE" ] || echo "prepare: note: $(basename "$layer") was made from the previous base; make it again" >&2
    done
    echo "prepare: PASS, $BASE ($LOG)"
    exit 0
fi
rm -f "$BASE.new"
echo "prepare: FAIL (QEMU status $status), see $LOG" >&2
exit 1

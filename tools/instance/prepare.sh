#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Make the prepared instance disk: the first boot of the distribution image.
#
# Creates the base disk, <WL_INSTANCE_BASE_DISK>.qcow2 (tools/instance/debian/image.env), in the
# base's folder of prepared disks (tools/instance/base.sh) as a copy-on-write overlay of the
# pinned cloud image (which is never written), boots it once with the seed
# disk under this project's kernel, and lets cloud-init do its first-boot work
# and install the payload runner. The instance powers itself off; the disk is
# kept only if it reported WAY-PREPARED. Every later run starts from a
# throwaway overlay of this disk, so no run changes it either.
# The disk's SHA-256 is written beside it, with the image pin it was made on (base.qcow2.record),
# when it is made, and the kernel the first boot ran under (a line "made-under boot-kernel ...",
# named as tools/build-kernel-guest.sh --boot-identity names a builder's boot kernel). A base
# disk named base-debian-image-<12 hex> is made only under the pinned image's own kernel whose
# SHA-256 begins so (tools/instance/debian/image-kernel.sh); an existing disk of that name is
# never made again (a new name is a new disk). tools/build-kernel-guest.sh refuses a builder disk on a base without that
# record or whose bytes differ from it. The record DETECTS a later change of the disk; it does
# not authenticate it (whoever can write both can make them agree).
# Usage: sh tools/instance/prepare.sh
#        sh tools/instance/prepare.sh --record   record an existing base.qcow2 once, after the
#            fact (its image checked against the pins and its chain against the image); the
#            record says so ("made before-record")
#   WL_INSTANCE_DISK_SIZE   size of the instance's disk (default 12G; the
#                           overlay only takes the space that is written)
#   WL_INSTANCE_DIST        the base (tools/instance/base.sh)
#   WL_KERNEL_OUT           the kernel of the first boot; unset, the pinned image's own kernel
#                           (tools/instance/debian/image-kernel.sh)
#   WL_KERNEL_REQUIRE_GUEST_BOOT  1 (the default here): that kernel must pass the allowlist of
#                           tools/kernel-guest-verify.sh --chain (the image's own kernel, or a
#                           guest build whose chain ends in it); 0 allows another
#   and what tools/instance/boot.sh reads
set -eu

WL=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$WL/tools/instance"
. "$HERE/base.sh"
IMAGE="$INSTANCE_IMAGE"
OUT="$INSTANCE_OUT"
BASE="$OUT/$INSTANCE_BASE_DISK.qcow2"
RUN="$INSTANCE_SCRATCH/prepare-$(date +%Y%m%d-%H%M%S)-$$"
LOG="$RUN/serial.log"

fail() { echo "prepare: $*" >&2; exit 1; }
[ -f "$IMAGE" ] || fail "no image at $IMAGE (run tools/instance/fetch-image.sh)"
# The image is checked against its pins on every prepare, not only when it was fetched: a disk
# is never made on a file that only has the image's name.
instance_image_verified "$IMAGE" || fail "$IMAGE is not the image $INSTANCE_ENV pins"
# base_record <how>: the record of base.qcow2 as it is now.
base_record() {
    { printf 'base %s\nimage %s\nmade %s\n' "$(sha256sum < "$BASE" | cut -d ' ' -f 1)" "$WL_INSTANCE_SHA256" "$1"
      [ -z "${made_under:-}" ] || printf 'made-under %s\n' "$made_under"; } > "$BASE.record.new"
    mv "$BASE.record.new" "$BASE.record"
}
if [ "${1:-}" = --record ]; then
    [ -f "$BASE" ] || fail "no $BASE to record"
    [ ! -e "$BASE.record" ] || fail "$BASE.record exists: a record is written once, when the disk is made"
    instance_disk_base "$BASE" || fail "$BASE is not made from the pinned image"
    base_record before-record
    echo "prepare: recorded $BASE after the fact: $(head -n 1 "$BASE.record")"
    exit 0
fi
# kernel_tmpdir: a suite's TMPDIR that does not exist yet (a clean checkout's local/tmp/<suite>) is
# made before the shared check (tools/kernel-guest-verify.sh) makes its scratch in it, when the
# path, resolved physically from its nearest existing folder, lies inside the checkout's
# local/tmp; any other TMPDIR is left as it is (and the check fails as before).
kernel_tmpdir() {
    _kt_dir=${TMPDIR:-}
    case "$_kt_dir" in /*) ;; *) return 0 ;; esac
    case "/$_kt_dir/" in */../*|*/./*) return 0 ;; esac
    [ ! -e "$_kt_dir" ] && [ ! -L "$_kt_dir" ] || return 0
    _kt_wl=$(CDPATH= cd -P -- "${WL:?}" 2> /dev/null && pwd -P) || return 0
    _kt_base=$_kt_wl/local/tmp
    # The checkout's own local/tmp only: one that is a link, or resolves anywhere but there, is not.
    [ ! -L "$WL/local/tmp" ] || return 0
    if [ -d "$WL/local/tmp" ]; then _kt_base=$(CDPATH= cd -P -- "$WL/local/tmp" && pwd -P) || return 0; fi
    [ "$_kt_base" = "$_kt_wl/local/tmp" ] || return 0
    _kt_up=${_kt_dir%/} _kt_rest=
    while [ ! -e "$_kt_up" ] && [ ! -L "$_kt_up" ]; do
        _kt_rest=/${_kt_up##*/}$_kt_rest
        _kt_up=${_kt_up%/*}
        [ -n "$_kt_up" ] || return 0
    done
    _kt_real=$(CDPATH= cd -P -- "$_kt_up" 2> /dev/null && pwd -P)$_kt_rest || return 0
    case "$_kt_real" in "$_kt_base"/?*) mkdir -p -- "$_kt_real" 2> /dev/null || : ;; esac
}
kernel_tmpdir
if [ -z "${WL_KERNEL_OUT:-}" ] && [ "${1:-}" != --record ]; then
    WL_KERNEL_OUT=$(sh "$WL/tools/instance/debian/image-kernel.sh") || fail "the pinned image's own kernel could not be taken out of the image"
fi
export WL_KERNEL_OUT
WL_KERNEL_REQUIRE_GUEST_BOOT=${WL_KERNEL_REQUIRE_GUEST_BOOT:-1}
export WL_KERNEL_REQUIRE_GUEST_BOOT
# The kernel it boots (tools/instance/boot.sh, WL_KERNEL_OUT): a guest build's output only when
# it passes the shared check (a host build's passes), before its modules disk is made from it.
sh "$WL/tools/kernel-guest-verify.sh" "${WL_KERNEL_OUT:-$WL/local/build/kernel-instance}" ||
    fail "the kernel output ${WL_KERNEL_OUT:-$WL/local/build/kernel-instance} does not pass the shared check of a guest build"
# The kernel this first boot runs under, named as a builder's boot kernel is; a base named for
# the image's own kernel is made under that kernel alone; an existing base disk is never replaced.
KOUT=${WL_KERNEL_OUT:-$WL/local/build/kernel-instance}
made_under=$(WL_KERNEL_GUEST_BOOT="$KOUT" sh "$WL/tools/build-kernel-guest.sh" --boot-identity) ||
    fail "cannot name the kernel $KOUT"
case "$INSTANCE_BASE_DISK" in
base-debian-image-*)
    case "$made_under" in
    "boot-kernel debian-image image=$WL_INSTANCE_SHA256 "*" bzImage=${INSTANCE_BASE_DISK#base-debian-image-}"*) ;;
    *) fail "the base disk $INSTANCE_BASE_DISK is made under the pinned image's own kernel whose SHA-256 begins ${INSTANCE_BASE_DISK#base-debian-image-} (WL_KERNEL_OUT=\$(sh tools/instance/debian/image-kernel.sh)), not under $KOUT ($made_under)" ;;
    esac ;;
esac
[ ! -e "$BASE" ] && [ ! -L "$BASE" ] ||
    fail "$BASE exists: a base disk is made once under its name (a new one takes a new name in $INSTANCE_ENV)"
mkdir -p "$OUT" "$RUN"

sh "$HERE/mk-seed.sh"
# The pinned image's own kernel (tools/instance/debian/image-kernel.sh) needs no modules disk.
[ -e "${WL_KERNEL_OUT:-$WL/local/build/kernel-instance}/.way-image-kernel" ] || sh "$HERE/mk-modules.sh"

# The backing file is named relative to the overlay, so the folder can move.
rm -f "$BASE.new"
(cd "$OUT" && qemu-img create -q -f qcow2 -F qcow2 \
    -b "$INSTANCE_IMAGE_REL" \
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
    base_record prepare
    # The other disks of the folder, by what each stands on (its chain of backing files): an
    # earlier base disk stays for any run that holds it and is never reached by the name "base"
    # again; a layer keeps its own base, so a runner that wants the new base needs it made again.
    for disk in "$OUT"/*.qcow2; do
        [ "$disk" != "$BASE" ] || continue
        chain=$(qemu-img info -U --backing-chain "$disk" 2>/dev/null | sed -n 's/^image: //p')
        count=$(printf '%s\n' "$chain" | grep -c .)
        if [ "$count" -lt 2 ]; then
            echo "prepare: note: $(basename "$disk") cannot be read as a disk of this base" >&2
        elif [ "$count" -eq 2 ]; then
            echo "prepare: note: $(basename "$disk") is an earlier base disk; it is kept for any run that holds it, and the name base is now $(basename "$BASE")" >&2
        else
            stands=$(printf '%s\n' "$chain" | sed -n "$((count - 1))p")
            echo "prepare: note: $(basename "$disk") stands on the base disk $(basename "$stands"), not on $(basename "$BASE"); make it again to have it on the new base" >&2
        fi
    done
    echo "prepare: PASS, $BASE ($LOG), base $INSTANCE_DIST $WL_INSTANCE_RELEASE $WL_INSTANCE_SERIAL"
    exit 0
fi
rm -f "$BASE.new"
echo "prepare: FAIL (QEMU status $status), see $LOG" >&2
exit 1

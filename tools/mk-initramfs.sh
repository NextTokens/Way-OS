#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Pack the development guest's initramfs: the first process (tools/guest/handover.c,
# built here as a static program), a static BusyBox, the script that process runs
# (tools/guest/init), the modules to load, and an optional test payload.
#
# Usage: sh tools/mk-initramfs.sh [name]
#   WL_GUEST_MODULES   module paths or globs relative to the kernel build
#                      directory (default: samples/rust/*.ko)
#   WL_GUEST_PAYLOAD   directory copied into the guest as /way; an executable
#                      /way/test.sh is run by the guest's init
set -eu

WL=$(cd "$(dirname "$0")/.." && pwd)
NAME="${1:-dev}"
OUT="${WL_KERNEL_OUT:-$WL/local/build/kernel-$NAME}"
STAGE="$WL/local/tmp/initramfs-$NAME"
IMAGE="$WL/local/build/initramfs-$NAME.cpio.gz"

fail() { echo "mk-initramfs: $*" >&2; exit 1; }
# A guest build's output is read only when it passes the shared check (a host build's passes),
# before anything of it is copied into the initramfs.
if [ -d "$OUT" ]; then
    sh "$WL/tools/kernel-guest-verify.sh" "$OUT" || fail "the kernel output $OUT does not pass the shared check of a guest build"
fi

# The BusyBox, in this order: WL_BUSYBOX when set; else the selected tool root's
# (WL_TOOLROOT resolved as env.sh resolves it); else the machine's. The Debian
# tool root never falls back to the machine's file.
TOOLROOT="${WL_TOOLROOT:-$WL/local/toolroot}"
case "$TOOLROOT" in
    /*) ;;
    *) TOOLROOT="$WL/$TOOLROOT" ;;
esac
while [ "$TOOLROOT" != / ] && [ "${TOOLROOT%/}" != "$TOOLROOT" ]; do TOOLROOT=${TOOLROOT%/}; done
if [ -n "${WL_BUSYBOX:-}" ]; then
    BUSYBOX=$WL_BUSYBOX
elif [ -f "$TOOLROOT/usr/bin/busybox" ]; then
    BUSYBOX=$TOOLROOT/usr/bin/busybox
elif [ "${TOOLROOT##*/}" = toolroot-debian ]; then
    fail "the Debian tool root $TOOLROOT has no BusyBox: run sh tools/fetch-toolroot.sh"
else
    BUSYBOX=/usr/bin/busybox
fi
file -L "$BUSYBOX" | grep -q "statically linked" || fail "$BUSYBOX is not a static binary"
echo "mk-initramfs: busybox $BUSYBOX sha256 $(sha256sum < "$BUSYBOX" | cut -d' ' -f1)"

rm -rf "$STAGE"
mkdir -p "$STAGE/bin" "$STAGE/lib/modules" "$STAGE/way" "$STAGE/etc"
cp "$BUSYBOX" "$STAGE/bin/busybox"
cc -static -O2 -Wall -Wextra -Werror -o "$STAGE/init" "$WL/tools/guest/handover.c" ||
    fail "tools/guest/handover.c did not build as a static program"
cp "$WL/tools/guest/init" "$STAGE/way-init.sh"
chmod 755 "$STAGE/init" "$STAGE/way-init.sh" "$STAGE/bin/busybox"

for pattern in ${WL_GUEST_MODULES:-samples/rust/*.ko}; do
    for module in "$OUT"/$pattern; do
        [ -f "$module" ] && cp "$module" "$STAGE/lib/modules/"
    done
done

if [ -n "${WL_GUEST_PAYLOAD:-}" ]; then
    [ -d "$WL_GUEST_PAYLOAD" ] || fail "payload directory $WL_GUEST_PAYLOAD does not exist"
    cp -R "$WL_GUEST_PAYLOAD"/. "$STAGE/way/"
fi

mkdir -p "$(dirname "$IMAGE")"
(cd "$STAGE" && find . | LC_ALL=C sort | cpio -o -H newc -R 0:0 --quiet | gzip -1) > "$IMAGE"
echo "mk-initramfs: $IMAGE ($(ls "$STAGE/lib/modules" | wc -l) modules)"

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

# The selected tool root (WL_TOOLROOT resolved as env.sh resolves it) is the DEFAULT one
# when WL_TOOLROOT is unset or empty, or names the same folder as local/toolroot by
# physical path (links and '.' components followed). Only the default tool root may fall
# back to the machine's BusyBox and C compiler; any other supplies its own or the script
# fails, whatever the folder is called. A selected tool root that is not a folder fails.
DEFAULT_TOOLROOT="$WL/local/toolroot"
TOOLROOT="${WL_TOOLROOT:-$DEFAULT_TOOLROOT}"
case "$TOOLROOT" in
    /*) ;;
    *) TOOLROOT="$WL/$TOOLROOT" ;;
esac
default_physical=$(cd "$DEFAULT_TOOLROOT" 2>/dev/null && pwd -P) || default_physical=
if [ -z "${WL_TOOLROOT:-}" ]; then
    selected_physical=$(cd "$TOOLROOT" 2>/dev/null && pwd -P) || selected_physical=
    toolroot_default=1
else
    selected_physical=$(cd "$TOOLROOT" 2>/dev/null && pwd -P) ||
        fail "the selected tool root $TOOLROOT is not a folder: run sh tools/fetch-toolroot.sh"
    toolroot_default=0
    [ -z "$default_physical" ] || [ "$selected_physical" != "$default_physical" ] || toolroot_default=1
fi

# The BusyBox, in this order: WL_BUSYBOX when set; else the selected tool root's;
# else, under the default tool root only, the machine's.
if [ -n "${WL_BUSYBOX:-}" ]; then
    BUSYBOX=$WL_BUSYBOX
elif [ -n "$selected_physical" ] && [ -f "$selected_physical/usr/bin/busybox" ]; then
    BUSYBOX=$selected_physical/usr/bin/busybox
elif [ "$toolroot_default" = 1 ]; then
    BUSYBOX=/usr/bin/busybox
else
    fail "the selected tool root $TOOLROOT has no BusyBox: run sh tools/fetch-toolroot.sh"
fi
file -L "$BUSYBOX" | grep -q "statically linked" || fail "$BUSYBOX is not a static binary"
echo "mk-initramfs: busybox $BUSYBOX sha256 $(sha256sum < "$BUSYBOX" | cut -d' ' -f1)"

# The C compiler of the first process: tools/toolroot-cc/cc, which follows the selected
# tool root (the machine's cc under the default one, the tool root's GCC under any other).
# A staged copy of this script without that folder may only use the default tool root.
CC_WRAPPER="$WL/tools/toolroot-cc/cc"
if [ -f "$CC_WRAPPER" ]; then
    CC_FILE=$(sh "$CC_WRAPPER" --way-resolve) || fail "no C compiler for the selected tool root $TOOLROOT"
    set -- sh "$CC_WRAPPER"
elif [ "$toolroot_default" = 1 ]; then
    CC_FILE=$(readlink -f -- "$(command -v cc)") || fail "no cc in PATH"
    set -- cc
else
    fail "tools/toolroot-cc/cc is missing: the selected tool root $TOOLROOT needs it"
fi
echo "mk-initramfs: cc $CC_FILE sha256 $(sha256sum < "$CC_FILE" | cut -d' ' -f1)"

rm -rf "$STAGE"
mkdir -p "$STAGE/bin" "$STAGE/lib/modules" "$STAGE/way" "$STAGE/etc"
cp "$BUSYBOX" "$STAGE/bin/busybox"
"$@" -static -O2 -Wall -Wextra -Werror -o "$STAGE/init" "$WL/tools/guest/handover.c" ||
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

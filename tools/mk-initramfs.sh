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
# A guest build's output is read only when it passes the shared check (a host build's passes),
# before anything of it is copied into the initramfs.
if [ -d "$OUT" ]; then
    sh "$WL/tools/kernel-guest-verify.sh" "$OUT" || fail "the kernel output $OUT does not pass the shared check of a guest build"
fi

# The selected tool root and whether it is the default one: tools/toolroot-select.sh
# (toolroot_select). Only the default tool root may fall back to the machine's BusyBox and
# C compiler; any other supplies its own or the script fails, whatever it is called. A
# staged copy of this script without that file may only run with WL_TOOLROOT unset or empty.
if [ -f "$WL/tools/toolroot-select.sh" ]; then
    . "$WL/tools/toolroot-select.sh"
    toolroot_select || fail "no tool root"
else
    [ -z "${WL_TOOLROOT:-}" ] ||
        fail "tools/toolroot-select.sh is missing: the selected tool root $WL_TOOLROOT needs it"
    WL_TOOLROOT_SELECTED=$(cd "$WL/local/toolroot" 2>/dev/null && pwd -P) || WL_TOOLROOT_SELECTED=
    WL_TOOLROOT_DEFAULT=1
fi

# The BusyBox, in this order: WL_BUSYBOX when set; else the selected tool root's;
# else, under the default tool root only, the machine's.
if [ -n "${WL_BUSYBOX:-}" ]; then
    BUSYBOX=$WL_BUSYBOX
elif [ -n "$WL_TOOLROOT_SELECTED" ] && [ -f "$WL_TOOLROOT_SELECTED/usr/bin/busybox" ]; then
    BUSYBOX=$WL_TOOLROOT_SELECTED/usr/bin/busybox
elif [ "$WL_TOOLROOT_DEFAULT" = 1 ]; then
    BUSYBOX=/usr/bin/busybox
else
    fail "the selected tool root $WL_TOOLROOT_SELECTED has no BusyBox: run sh tools/fetch-toolroot.sh"
fi
file -L "$BUSYBOX" | grep -q "statically linked" || fail "$BUSYBOX is not a static binary"
echo "mk-initramfs: busybox $BUSYBOX sha256 $(sha256sum < "$BUSYBOX" | cut -d' ' -f1)"

# The C compiler of the first process, chosen here by the same rule, not by PATH: under
# the default tool root the machine's cc (tools/toolroot-bin/cc finds it, or PATH in a
# staged copy without that folder); under any other the tool root's GCC through
# tools/toolroot-bin/cc, or a failure.
CC_WRAPPER="$WL/tools/toolroot-bin/cc"
if [ -f "$CC_WRAPPER" ]; then
    CC_FILE=$(sh "$CC_WRAPPER" --way-resolve) || fail "no C compiler for the selected tool root"
    set -- sh "$CC_WRAPPER"
elif [ "$WL_TOOLROOT_DEFAULT" = 1 ]; then
    CC_FILE=$(readlink -f -- "$(command -v cc)") || fail "no cc in PATH"
    set -- cc
else
    fail "tools/toolroot-bin/cc is missing: the selected tool root $WL_TOOLROOT_SELECTED needs it"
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

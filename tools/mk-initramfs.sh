#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Pack the development guest's initramfs: the first process (tools/guest/handover.c,
# built here as a static program), a static BusyBox, the script that process runs
# (tools/guest/init), the modules to load, and an optional test payload.
#
# Usage: sh tools/mk-initramfs.sh [name]
#   WL_GUEST_MODULES   module paths or globs relative to the kernel build
#                      directory (default: the Rust samples rust_minimal and
#                      rust_misc_device; not rust_print, a demo that prints at
#                      every priority from 0, emergency, to 7, which the boot
#                      judge rightly refuses)
#   WL_GUEST_PAYLOAD   directory copied into the guest as /way; an executable
#                      /way/test.sh is run by the guest's init
set -eu

WL=$(cd -- "${0%"${0##*/}"}.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
NAME="${1:-dev}"
. "$WL/tools/kernel-builder.sh"
OUT=${WL_KERNEL_OUT:-$(kernel_default_out "$NAME")} || exit 1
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
    _kt_wl=$(CDPATH= cd -P -- "${WL:?}" 2> /dev/null && pwd -P && echo .) || return 0
    _kt_wl=${_kt_wl%?}; _kt_wl=${_kt_wl%?}
    _kt_base=$_kt_wl/local/tmp
    # The checkout's own local/tmp only: one that is a link, or resolves anywhere but there, is not.
    [ ! -L "$WL/local/tmp" ] || return 0
    if [ -d "$WL/local/tmp" ]; then
        _kt_base=$(CDPATH= cd -P -- "$WL/local/tmp" && pwd -P && echo .) || return 0
        _kt_base=${_kt_base%?}; _kt_base=${_kt_base%?}
    fi
    [ "$_kt_base" = "$_kt_wl/local/tmp" ] || return 0
    _kt_up=${_kt_dir%/} _kt_rest=
    while [ ! -e "$_kt_up" ] && [ ! -L "$_kt_up" ]; do
        _kt_rest=/${_kt_up##*/}$_kt_rest
        _kt_up=${_kt_up%/*}
        [ -n "$_kt_up" ] || return 0
    done
    _kt_real=$(CDPATH= cd -P -- "$_kt_up" 2> /dev/null && pwd -P && echo .) || return 0
    _kt_real=${_kt_real%?}; _kt_real=${_kt_real%?}
    _kt_real=$_kt_real$_kt_rest
    case "$_kt_real" in "$_kt_base"/?*) mkdir -p -- "$_kt_real" 2> /dev/null || : ;; esac
}
kernel_tmpdir
# The kernel output is read only when it passes the boot check (tools/kernel-guest-verify.sh
# --boot: the pinned image's own kernel or a guest build whose chain passes the allowlist; a build
# here is refused in every mode), before anything of it is copied into the initramfs.
if [ -d "$OUT" ]; then
    sh "$WL/tools/kernel-guest-verify.sh" --boot "$OUT" > /dev/null || fail "the kernel output $OUT is not packed for a boot: it does not pass tools/kernel-guest-verify.sh --boot"
fi

# The selected tool root supplies BusyBox and the C compiler even when WL_TOOLROOT is unset.
[ -f "$WL/tools/toolroot-select.sh" ] ||
    fail "tools/toolroot-select.sh is missing: the selected tool root needs it"
. "$WL/tools/toolroot-select.sh"
toolroot_select || fail "no tool root"

# The BusyBox: an explicit WL_BUSYBOX when set, else the selected tool root's.
if [ -n "${WL_BUSYBOX:-}" ]; then
    BUSYBOX=$WL_BUSYBOX
elif [ -n "$WL_TOOLROOT_SELECTED" ] && [ -f "$WL_TOOLROOT_SELECTED/usr/bin/busybox" ]; then
    BUSYBOX=$WL_TOOLROOT_SELECTED/usr/bin/busybox
else
    fail "the selected tool root $WL_TOOLROOT_SELECTED has no BusyBox: run sh tools/fetch-toolroot.sh"
fi
# Static by the selected tool root's own readelf (toolroot_static_program; the guest's own system in
# a builder guest), never the machine's file: a clean Debian machine has no file.
toolroot_static_program "$BUSYBOX" || fail "$BUSYBOX is not a static binary"
echo "mk-initramfs: busybox $BUSYBOX sha256 $(sha256sum < "$BUSYBOX" | cut -d' ' -f1)"

# The C compiler of the first process is the selected tool root's GCC through
# tools/toolroot-bin/cc, or a failure.
CC_WRAPPER="$WL/tools/toolroot-bin/cc"
if [ -f "$CC_WRAPPER" ]; then
    CC_FILE=$(sh "$CC_WRAPPER" --way-resolve && echo .) || fail "no C compiler for the selected tool root"
    CC_FILE=${CC_FILE%?}; CC_FILE=${CC_FILE%?}
    set -- sh "$CC_WRAPPER"
else
    fail "tools/toolroot-bin/cc is missing: the selected tool root $WL_TOOLROOT_SELECTED needs it"
fi
echo "mk-initramfs: cc $CC_FILE sha256 $(sha256sum < "$CC_FILE" | cut -d' ' -f1)"

# The staging tree and the image are this user's alone on the host, whatever the caller's umask;
# every entry the guest reads gets its mode explicitly below (the cpio carries them as staged).
umask 077
rm -rf "$STAGE"
mkdir -p "$STAGE/bin" "$STAGE/lib/modules" "$STAGE/way" "$STAGE/etc"
chmod 755 "$STAGE" "$STAGE/bin" "$STAGE/lib" "$STAGE/lib/modules" "$STAGE/way" "$STAGE/etc"
cp "$BUSYBOX" "$STAGE/bin/busybox"
"$@" -static -O2 -Wall -Wextra -Werror -o "$STAGE/init" "$WL/tools/guest/handover.c" ||
    fail "tools/guest/handover.c did not build as a static program"
cp "$WL/tools/guest/init" "$STAGE/way-init.sh"
chmod 755 "$STAGE/init" "$STAGE/way-init.sh" "$STAGE/bin/busybox"

DEFAULT_GUEST_MODULES='samples/rust/rust_minimal.ko samples/rust/rust_misc_device.ko'
for pattern in ${WL_GUEST_MODULES:-$DEFAULT_GUEST_MODULES}; do
    for module in "$OUT"/$pattern; do
        [ -f "$module" ] && install -m 644 "$module" "$STAGE/lib/modules/"
    done
done

if [ -n "${WL_GUEST_PAYLOAD:-}" ]; then
    [ -d "$WL_GUEST_PAYLOAD" ] || fail "payload directory $WL_GUEST_PAYLOAD does not exist"
    # The payload with its own modes (a secret staged 0600 stays the guest root's alone), never
    # writable by others; the folder the guest walks into is 0755.
    cp -R --preserve=mode "$WL_GUEST_PAYLOAD"/. "$STAGE/way/"
    chmod -R go-w "$STAGE/way"
    chmod 755 "$STAGE/way"
fi

image_dir=$(dirname -- "$IMAGE" && echo .)
image_dir=${image_dir%?}; image_dir=${image_dir%?}
mkdir -p "$image_dir"
(cd "$STAGE" && find . | LC_ALL=C sort | cpio -o -H newc -R 0:0 --quiet | gzip -1) > "$IMAGE"
echo "mk-initramfs: $IMAGE ($(ls "$STAGE/lib/modules" | wc -l) modules)"

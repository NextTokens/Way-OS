#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Put the built kernel's modules on a disk image for the instance.
#
# The distribution image carries modules for its own kernel only. This packs
# the modules of our build, with the lists that tell modprobe what is built
# in, into an ext4 image that the instance mounts read-only as this kernel's
# directory under /lib/modules (way-modules.service). Nothing is installed on
# this machine: the tree is staged under local/tmp and depmod is pointed at
# that directory.
# Usage: sh tools/instance/mk-modules.sh
#   WL_KERNEL_OUT   kernel output (default: the instance variant's for the builder, tools/kernel-builder.sh)
set -eu

WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/tools/kernel-builder.sh"
OUT=${WL_KERNEL_OUT:-$(kernel_default_out instance)} || exit 1
NAME=$(basename -- "$OUT" && echo .)
NAME=${NAME%?}; NAME=${NAME%?}
STAGE="$WL/local/tmp/way-instance/modules-$NAME"
IMAGE="$WL/local/build/instance/modules-$NAME.img"

fail() { echo "mk-modules: $*" >&2; exit 1; }
PATH="$PATH:/usr/sbin:/sbin"
[ -f "$OUT/modules.order" ] || fail "no built modules in $OUT (run tools/build-kernel.sh)"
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
# A guest build's output is read only when it passes the shared check (a host build's passes).
sh "$WL/tools/kernel-guest-verify.sh" --boot "$OUT" > /dev/null || fail "the kernel output $OUT is not packed for a boot: it does not pass tools/kernel-guest-verify.sh --boot"
RELEASE=$(cat "$OUT/include/config/kernel.release")
TREE="$STAGE/lib/modules/$RELEASE"

rm -rf "$STAGE"
image_dir=$(dirname -- "$IMAGE" && echo .)
image_dir=${image_dir%?}; image_dir=${image_dir%?}
mkdir -p "$TREE/kernel" "$image_dir"
count=0
while read -r object; do
    module="${object%.o}.ko"
    mod_dir=$(dirname -- "$module" && echo .)
    mod_dir=${mod_dir%?}; mod_dir=${mod_dir%?}
    mkdir -p "$TREE/kernel/$mod_dir"
    cp "$OUT/$module" "$TREE/kernel/$module"
    echo "kernel/$module" >> "$TREE/modules.order"
    count=$((count + 1))
done < "$OUT/modules.order"
cp "$OUT/modules.builtin" "$OUT/modules.builtin.modinfo" "$TREE/"
depmod -b "$STAGE" "$RELEASE"

size=$(( $(du -sm "$TREE" | cut -f1) * 5 / 4 + 8 ))
rm -f "$IMAGE"
# Packed with normalised modes, whatever umask staged the tree (the runner's is 077): folders and
# executables 0755, other files 0644, owned by root, as the guest's /lib/modules/<release> is read
# by its module loader and its unprivileged tools. mkfs.ext4 is the tool root's, with the tree's
# pinned configuration (tools/toolroot-bin/mke2fs), by path: this script does not put that folder
# in PATH. It reads the archive through libarchive, the tool root's (tools/instance/run-instance.sh).
tar --owner=0 --group=0 --numeric-owner --mode='u+rwX,go+rX,go-w' -cf - -C "$TREE" . |
    "$WL/tools/toolroot-bin/mkfs.ext4" -q -F -d - -L way-modules -O ^has_journal "$IMAGE" "${size}M"
echo "mk-modules: $IMAGE ($count modules for $RELEASE)"

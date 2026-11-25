#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The pinned Debian image's own kernel as a kernel output: the bootstrap of the guest build chain.
#
# The first builder guest (tools/build-kernel-guest.sh, WL_KERNEL_GUEST_BOOT) must boot some
# kernel before any kernel has been built in a guest. This script gives it the kernel Debian ships
# in the pinned cloud image (tools/instance/debian/image.env): Debian's signed kernel package
# (linux-image-<release>, from linux-signed-amd64) and the initramfs the image carries for it,
# taken out of the image's root partition, never built here. So no kernel built on this machine
# is a link of the chain: the image's kernel boots the first builder, which builds every later
# kernel with Debian's tools from the pinned snapshot.
#
# How it is taken: the image is checked against both pins (base.sh, instance_image_verified), made
# into a raw copy in a scratch folder (qemu-img), its root partition found by the pinned type and
# identifier (sfdisk), and the two files read out of that ext4 file system without mounting it
# (debugfs, read-only, at the partition's offset). /boot must hold exactly one vmlinuz-<release>
# with its initrd.img-<release>, both regular files; the kernel's MD5 must be the one the
# package's own list (/var/lib/dpkg/info/linux-image-<release>.md5sums) names, a check of the
# extraction against the image's package database, not an authentication: the image's pinned
# hashes are what fix these bytes (image.env says what those rest on). The initramfs was made in
# the image by Debian's cloud build; no package lists it.
#
# The output, local/build/kernel-debian-image-<first 16 of the image's SHA-256>, holds:
#   arch/x86/boot/bzImage   the kernel (where tools/instance/boot.sh looks for one)
#   initrd.img              its initramfs (boot.sh gives it to QEMU with -initrd)
#   .way-image-kernel       the record: the image pins, the partition, the release, the package,
#                           each file's SHA-256 and where in the image it came from
# and nothing else. It carries no modules disk: the kernel's modules are the image's own, on the
# instance's root disk. tools/kernel-guest-verify.sh hands every such output to --verify below
# before any use (boot.sh, prepare.sh, run-instance.sh through tools/kernel-out.sh, the guest
# build's boot identity), as it checks a guest build's output.
#
# Usage:
#   sh tools/instance/debian/image-kernel.sh             make the output if it is not there, check
#                                                        it, print its path
#   sh tools/instance/debian/image-kernel.sh --verify <output>
#       exit 0, or 1 with one line: the record is this script's, each of its lines once, names the
#       pinned image (both hashes), the pinned release and the pinned digests of the kernel and
#       its initramfs (WL_INSTANCE_KERNEL_* and WL_INSTANCE_INITRD_SHA256 of image.env), and the
#       folder holds exactly those two files with those digests
#   sh tools/instance/debian/image-kernel.sh --identity <output>
#       after --verify, the words the guest build's record gives its boot kernel:
#       debian-image image=<sha256> release=<release> bzImage=<sha256> initrd=<sha256>
# What the record does: it DETECTS a change made after it was written; it does not authenticate
# (whoever can write the folder can write its record too), as with every record of this kind here.
set -eu
unset CDPATH
WL=$(CDPATH= cd -P -- "$(dirname -- "$0")/../../.." && pwd -P && echo .)
WL=${WL%?}; WL=${WL%?}
WL_INSTANCE_DIST=debian
. "$WL/tools/instance/base.sh"
PATH="$PATH:/usr/sbin:/sbin"
fail() { echo "image-kernel: $*" >&2; exit 1; }
RECORD=.way-image-kernel

# verify <output>: as the usage says; sets $v_image $v_release $v_kernel $v_initrd.
verify() {
    _out=$1
    vfail() { echo "image-kernel: $_out: $*" >&2; exit 1; }
    [ -d "$_out" ] || vfail 'no such folder'
    _out=$(CDPATH= cd -P -- "$_out" && pwd -P && echo .) || vfail 'cannot resolve it'
    _out=${_out%?}; _out=${_out%?}
    [ -f "$_out/$RECORD" ] && [ ! -L "$_out/$RECORD" ] || vfail "no record ($RECORD), or one that is a link"
    [ "$(sed -n 1p "$_out/$RECORD")" = 'image-kernel 1' ] || vfail 'its record is not one this script wrote'
    # Its lines: the seven this script writes, each once, in its order, and no other.
    _keys=$(awk '{ k = $1; if (k == "file") k = k " " $2; print k }' "$_out/$RECORD" | tr '\n' '|')
    [ "$_keys" = 'image-kernel|image|partition|release|package|file arch/x86/boot/bzImage|file initrd.img|' ] ||
        vfail "its record does not hold each of its lines once, and no other ($_keys)"
    v_image=$(sed -n 's/^image sha256=\([0-9a-f]\{64\}\) sha512=[0-9a-f]\{128\} name=.*$/\1/p' "$_out/$RECORD")
    _sha512=$(sed -n 's/^image sha256=[0-9a-f]\{64\} sha512=\([0-9a-f]\{128\}\) name=.*$/\1/p' "$_out/$RECORD")
    [ -n "$v_image" ] || vfail 'its record names no image'
    [ "$v_image" = "$WL_INSTANCE_SHA256" ] ||
        vfail "its record names the image $v_image, not the one $INSTANCE_ENV pins ($WL_INSTANCE_SHA256)"
    [ "$_sha512" = "$WL_INSTANCE_SHA512" ] || vfail "its record names an image SHA-512 that is not the one $INSTANCE_ENV pins"
    v_release=$(sed -n 's/^release \([A-Za-z0-9.+_-]\{1,\}\)$/\1/p' "$_out/$RECORD")
    [ -n "$v_release" ] || vfail 'its record names no release'
    [ "$v_release" = "$WL_INSTANCE_KERNEL_RELEASE" ] ||
        vfail "its record names the release $v_release, not the one $INSTANCE_ENV pins ($WL_INSTANCE_KERNEL_RELEASE)"
    v_kernel=$(sed -n 's@^file arch/x86/boot/bzImage sha256=\([0-9a-f]\{64\}\) .*$@\1@p' "$_out/$RECORD")
    v_initrd=$(sed -n 's@^file initrd.img sha256=\([0-9a-f]\{64\}\) .*$@\1@p' "$_out/$RECORD")
    [ -n "$v_kernel" ] && [ -n "$v_initrd" ] || vfail 'its record does not name both files'
    [ "$v_kernel" = "$WL_INSTANCE_KERNEL_SHA256" ] ||
        vfail "its record names the kernel $v_kernel, not the one $INSTANCE_ENV pins ($WL_INSTANCE_KERNEL_SHA256)"
    [ "$v_initrd" = "$WL_INSTANCE_INITRD_SHA256" ] ||
        vfail "its record names the initramfs $v_initrd, not the one $INSTANCE_ENV pins ($WL_INSTANCE_INITRD_SHA256)"
    _found=$(cd "$_out" && find . ! -type d | sed 's@^\./@@' | LC_ALL=C sort | tr '\n' ' ')
    [ "$_found" = ".way-image-kernel arch/x86/boot/bzImage initrd.img " ] ||
        vfail "it holds other files than the record names: $_found"
    for _rel in arch/x86/boot/bzImage initrd.img; do
        [ -f "$_out/$_rel" ] && [ ! -L "$_out/$_rel" ] || vfail "$_rel is not a regular file"
    done
    [ "$(sha256sum < "$_out/arch/x86/boot/bzImage" | cut -d ' ' -f 1)" = "$v_kernel" ] ||
        vfail 'its kernel is not the one its record names'
    [ "$(sha256sum < "$_out/initrd.img" | cut -d ' ' -f 1)" = "$v_initrd" ] ||
        vfail 'its initramfs is not the one its record names'
}

case "${1:-}" in
--verify)
    [ $# -eq 2 ] || fail 'usage: image-kernel.sh --verify <output>'
    verify "$2"
    exit 0 ;;
--identity)
    [ $# -eq 2 ] || fail 'usage: image-kernel.sh --identity <output>'
    verify "$2"
    printf 'debian-image image=%s release=%s bzImage=%s initrd=%s\n' "$v_image" "$v_release" "$v_kernel" "$v_initrd"
    exit 0 ;;
'') ;;
*) fail 'usage: image-kernel.sh [--verify <output> | --identity <output>]' ;;
esac

[ -n "${WL_INSTANCE_SHA256:-}" ] && [ -n "${WL_INSTANCE_SHA512:-}" ] || fail "$INSTANCE_ENV does not pin both hashes of its image"
[ -n "${WL_INSTANCE_KERNEL_RELEASE:-}" ] && [ -n "${WL_INSTANCE_KERNEL_SHA256:-}" ] && [ -n "${WL_INSTANCE_INITRD_SHA256:-}" ] ||
    fail "$INSTANCE_ENV does not pin the image's own kernel (WL_INSTANCE_KERNEL_RELEASE, _KERNEL_SHA256, _INITRD_SHA256)"
OUT=$WL/local/build/kernel-debian-image-$(printf %s "$WL_INSTANCE_SHA256" | cut -c1-16)
mkdir -p "$WL/local/locks" "$WL/local/build"
exec 8>"$WL/local/locks/image-kernel.lock"
flock 8
if [ -e "$OUT" ] || [ -L "$OUT" ]; then
    verify "$OUT"
    printf '%s\n' "$OUT"
    exit 0
fi

[ -f "$INSTANCE_IMAGE" ] || fail "no image at $INSTANCE_IMAGE (sh tools/instance/fetch-image.sh)"
instance_image_verified "$INSTANCE_IMAGE" || fail "$INSTANCE_IMAGE is not the image $INSTANCE_ENV pins"
mkdir -p "$WL/local/tmp/image-kernel"
work=$(mktemp -d "$WL/local/tmp/image-kernel/take.XXXXXXXX")
new=$OUT.new.$$
trap 'rm -rf "${work:?}" "${new:?}"' EXIT
# A raw copy of the image (sparse), read from here on; the image itself is only read, by qemu-img.
prlimit --core=1:1 -- qemu-img convert -U -f qcow2 -O raw "$INSTANCE_IMAGE" "$work/disk.raw" ||
    fail 'qemu-img could not read the image'
# The root partition, by the pinned type and identifier: its first sector and the sector size.
table=$(prlimit --core=1:1 -- sfdisk -d "$work/disk.raw" 2>/dev/null) || fail 'no partition table in the image'
[ "$(printf '%s\n' "$table" | sed -n 's/^label: //p')" = gpt ] || fail 'the image has no GPT partition table'
sector=$(printf '%s\n' "$table" | sed -n 's/^sector-size: \([0-9]\{1,\}\)$/\1/p')
[ -n "$sector" ] || sector=512
want_uuid=$(printf %s "$WL_INSTANCE_ROOT_PARTUUID" | tr a-z A-Z)
want_type=$(printf %s "$WL_INSTANCE_ROOT_TYPE" | tr a-z A-Z)
start=$(printf '%s\n' "$table" | tr a-z A-Z | awk -v u="UUID=$want_uuid" -v t="TYPE=$want_type" '
    $0 ~ /START=/ { s = ""; ty = ""; id = ""
        n = split($0, f, ",")
        for (i = 1; i <= n; i++) { gsub(/^[^:]*: */, "", f[i]); gsub(/ /, "", f[i])
            if (f[i] ~ /^START=/) s = substr(f[i], 7)
            if (f[i] ~ /^TYPE=/) ty = f[i]
            if (f[i] ~ /^UUID=/) id = f[i] }
        if (ty == t && id == u) print s }')
case "$start" in ''|*[!0-9]*) fail "no single partition of the pinned type and identifier ($WL_INSTANCE_ROOT_PARTUUID) in the image" ;; esac
fs="$work/disk.raw?offset=$((start * sector))"
# debugfs <request>: one read-only request on the root file system; its banner goes to stderr.
dfs() { prlimit --core=1:1 -- debugfs -R "$1" "$fs" 2> "$work/debugfs.err"; }
listing=$(dfs 'ls -p /boot') || fail "the image's root file system could not be read ($(tail -n 1 "$work/debugfs.err"))"
# ls -p: /inode/mode/uid/gid/name/size/ per entry.
names=$(printf '%s\n' "$listing" | awk -F / 'NF >= 7 { print $6 }')
releases=$(printf '%s\n' "$names" | sed -n 's/^vmlinuz-\(.*\)$/\1/p')
[ "$releases" = "$WL_INSTANCE_KERNEL_RELEASE" ] ||
    fail "/boot of the image holds the kernel $releases, not the release $INSTANCE_ENV pins ($WL_INSTANCE_KERNEL_RELEASE)"
[ "$(printf '%s\n' "$releases" | grep -c .)" = 1 ] ||
    fail "/boot of the image holds not exactly one vmlinuz-<release>: $(printf '%s\n' "$releases" | tr '\n' ' ')"
release=$releases
case "$release" in *[!A-Za-z0-9.+_-]*) fail "the release $release has an unexpected character" ;; esac
printf '%s\n' "$names" | grep -qx "initrd.img-$release" || fail "/boot of the image holds no initrd.img-$release"
mkdir -p "$new/arch/x86/boot"
# take <path in the image> <file here>: a regular file of the image, read whole.
take() {
    st=$(dfs "stat $1") || fail "cannot read $1 in the image"
    printf '%s\n' "$st" | grep -q 'Type: regular' || fail "$1 is not a regular file in the image"
    size=$(printf '%s\n' "$st" | sed -n 's/^User: .*Size: \([0-9]\{1,\}\)$/\1/p')
    dfs "dump $1 $2" > /dev/null || fail "cannot take $1 out of the image"
    [ -n "$size" ] && [ "$(stat -c %s "$2")" = "$size" ] || fail "$1 was not read whole (size ${size:-unknown})"
}
take "/boot/vmlinuz-$release" "$new/arch/x86/boot/bzImage"
take "/boot/initrd.img-$release" "$new/initrd.img"
# The package's own list of its files, and its entry in the package database.
package=linux-image-$release
dfs "cat /var/lib/dpkg/info/$package.md5sums" > "$work/md5sums" || fail "no file list of $package in the image"
listed=$(awk -v p="boot/vmlinuz-$release" '$2 == p { print $1 }' "$work/md5sums")
[ -n "$listed" ] || fail "the file list of $package names no boot/vmlinuz-$release"
[ "$(md5sum < "$new/arch/x86/boot/bzImage" | cut -d ' ' -f 1)" = "$listed" ] ||
    fail "the kernel taken out of the image is not the one its package lists"
dfs 'cat /var/lib/dpkg/status' > "$work/status" || fail 'no package database in the image'
entry=$(awk -v p="Package: $package" '$0 == p { e = 1 } e && /^$/ { exit } e' "$work/status")
printf '%s\n' "$entry" | grep -qx 'Status: install ok installed' || fail "$package is not installed in the image"
version=$(printf '%s\n' "$entry" | sed -n 's/^Version: //p')
source=$(printf '%s\n' "$entry" | sed -n 's/^Source: //p')
[ -n "$version" ] || fail "no version of $package in the image's package database"
{
    echo 'image-kernel 1'
    echo "image sha256=$WL_INSTANCE_SHA256 sha512=$WL_INSTANCE_SHA512 name=$WL_INSTANCE_IMAGE"
    echo "partition uuid=$WL_INSTANCE_ROOT_PARTUUID type=$WL_INSTANCE_ROOT_TYPE start=$start sector=$sector"
    echo "release $release"
    echo "package $package version=$version source=${source:-none}"
    echo "file arch/x86/boot/bzImage sha256=$(sha256sum < "$new/arch/x86/boot/bzImage" | cut -d ' ' -f 1) from=/boot/vmlinuz-$release package-md5=$listed"
    echo "file initrd.img sha256=$(sha256sum < "$new/initrd.img" | cut -d ' ' -f 1) from=/boot/initrd.img-$release"
} > "$new/$RECORD"
chmod 644 "$new/arch/x86/boot/bzImage" "$new/initrd.img" "$new/$RECORD"
verify "$new"
mv -T "$new" "$OUT"
echo "image-kernel: $OUT: $package $version from the pinned image" >&2
printf '%s\n' "$OUT"

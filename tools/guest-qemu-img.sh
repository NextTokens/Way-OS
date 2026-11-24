#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, on the Debian base: the final conversion that writes a shipped qcow2, in the builder
# guest, with Debian's qemu-utils of the pinned snapshot (owner's decision: no shipped qcow2 is
# written on the build machine).
#   sh guest-qemu-img.sh check <version-file>
#       the installed qemu-utils is exactly the version the file names (tools/guest-qemu-utils.sh,
#       staged by the host: the tool root's [host-run] version)
#   sh guest-qemu-img.sh ship <record> <version-file> <qemu-img convert arguments...>
#       runs /usr/bin/qemu-img convert with the arguments (the last one the new qcow2), checks the
#       result (qemu-img check) and writes <record>: one line
#       "sha256 <64 hex> size <bytes> qemu-utils <version>". The host takes the qcow2 as it is,
#       checks it against <record> (image/reproducible.py guest-qcow2) and never writes it.
set -eu
fail() { echo "WAY-QCOW2 FAILED $*"; exit 1; }
# The builder guest's own test (tools/builder-guest.sh, which this copy repeats: the image builder
# stages this file alone): root, a real procfs, the payload's exact token, /dev/vda1 a block device
# and the root, the payload read-only from a block device with its .way-base record.
inside() {
    [ "$(id -u)" = 0 ] && [ "$(stat -f -c %t /proc 2>/dev/null)" = 9fa0 ] &&
        tr ' ' '\n' < /proc/cmdline 2>/dev/null | grep -Eqx 'way\.payload(=[0-9]+)?' &&
        [ -b /dev/vda1 ] && [ "$(findmnt -n -o SOURCE / 2>/dev/null)" = /dev/vda1 ] &&
        [ -b "$(findmnt -n -o SOURCE /way/payload 2>/dev/null)" ] &&
        findmnt -n -o OPTIONS /way/payload 2>/dev/null | tr , '\n' | grep -qx ro &&
        [ -f /way/payload/.way-base ] && [ ! -L /way/payload/.way-base ]
}
inside || { echo 'WAY-QCOW2 FAILED refusing to write a shipped qcow2 outside the builder guest'; exit 2; }
pinned() {
    [ -f "$1" ] && [ ! -L "$1" ] || fail "no qemu-utils version file $1"
    want=$(cat "$1")
    case "$want" in '' | *[!0-9A-Za-z.+:~-]*) fail "an invalid qemu-utils version in $1" ;; esac
    have=$(dpkg-query -W -f='${Version}' qemu-utils 2>/dev/null) || fail 'qemu-utils is not installed'
    [ "$have" = "$want" ] || fail "qemu-utils is $have, not the pinned $want"
}
case "${1:-}" in
check)
    [ $# -eq 2 ] || fail 'usage: guest-qemu-img.sh check <version-file>'
    pinned "$2"
    echo "WAY-QCOW2 qemu-utils in the guest: $want" ;;
ship)
    [ $# -ge 5 ] || fail 'usage: guest-qemu-img.sh ship <record> <version-file> <convert arguments...>'
    record=$2
    pinned "$3"
    shift 3
    for out do :; done
    [ ! -e "$out" ] && [ ! -L "$out" ] || fail "$out exists already"
    started=$(date +%s)
    # The output written with direct I/O (-t none): a whole image through the page cache of a small
    # guest leaves the kernel short of memory at writeback (an allocation failure its judge refuses);
    # the bytes are the same either way.
    /usr/bin/qemu-img convert -t none "$@" || fail "qemu-img convert to $out"
    /usr/bin/qemu-img check -q "$out" || fail "the converted $out does not pass qemu-img check"
    sync "$out"
    digest=$(sha256sum "$out" | cut -d' ' -f1)
    printf 'sha256 %s size %s qemu-utils %s\n' "$digest" "$(stat -c %s "$out")" "$want" > "$record"
    sync "$record"
    echo "WAY-QCOW2 shipped qcow2 made in the guest: ${out##*/} sha256 $digest qemu-utils $want seconds=$(( $(date +%s) - started ))" ;;
*) fail 'usage: guest-qemu-img.sh check <version-file> | ship <record> <version-file> <convert arguments...>' ;;
esac

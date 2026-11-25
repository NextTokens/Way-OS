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
refuse() { echo "WAY-QCOW2 FAILED refusing to write a shipped qcow2 $*"; exit 2; }
# The builder guest's own test, tools/builder-guest.sh (which runs builder_guest.py), taken from
# beside this file's REAL path, in the tree and in the image builder's payload (image/build.sh stages
# all three). Before anything beside it is read: the process is root, and this file is run by a
# path to itself (not from standard input, not through a link). This file, the folder and the test
# are owned by root and writable by no one else, the files regular with one name each; otherwise
# nothing is sourced and nothing is written (on the build machine it refuses at the first rule).
[ "$(/usr/bin/id -u)" = 0 ] && [ "$(/usr/bin/id -ru)" = 0 ] || refuse 'outside the builder guest (not root)'
[ -f "$0" ] && [ ! -L "$0" ] || refuse "outside the builder guest: run by a path to this file itself, not $0"
self=$(/usr/bin/realpath -e -- "$0" && echo .) || refuse "outside the builder guest: no real path for $0"
self=${self%?}; self=${self%?}
here=${self%/*}
guest_test=$here/builder-guest.sh
[ -f "$guest_test" ] && [ ! -L "$guest_test" ] || refuse 'outside the builder guest: no builder guest test beside this file'
for held in "$here" "$self" "$guest_test"; do
    [ "$(/usr/bin/stat -c %u -- "$held")" = 0 ] || refuse "outside the builder guest: $held is not root's"
    mode=$(/usr/bin/stat -c %a -- "$held")
    case "$mode" in '' | *[!0-7]*) refuse "outside the builder guest: no mode for $held" ;; esac
    [ $(( 0$mode & 022 )) -eq 0 ] || refuse "outside the builder guest: $held is writable by others"
done
[ "$(/usr/bin/stat -c %h -- "$self")" = 1 ] && [ "$(/usr/bin/stat -c %h -- "$guest_test")" = 1 ] ||
    refuse 'outside the builder guest: a file with more than one name'
. "$guest_test"
builder_guest_inside "$here" || refuse 'outside the builder guest'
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

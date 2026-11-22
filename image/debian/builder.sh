#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, on the Debian base (image/build.sh with WL_INSTANCE_DIST=debian): the fresh-root
# builder (unit B3b, slice F3; local/tmp/lead/EXPLORE-freshroot.md). The image's root is NOT this
# builder's own disk: it is installed fresh, from the pinned package list, onto the empty target
# drive the runner attaches (WL_INSTANCE_TARGET: /dev/disk/by-id/virtio-way-target), whose
# partition table and file systems are this project's from the start (image/debian/layout:
# root, an XBOOTLDR boot partition, BIOS boot, an EFI system partition for two unified kernel
# images and the boot manager). Only that drive and the root's archives leave the guest; the
# builder (the hash-pinned Debian cloud instance) is thrown away.
#
# The steps, in order; each a function below. Three are the marked places of other units:
#   builder_tools     the builder's own tools from the pinned snapshot (mmdebstrap, the build
#                     tools); never installed into the root
#   target_disk       the layout's table (image/disklayout.py), the file systems made with their
#                     final labels and identities (kernel/repro-ids), the root mounted at $TARGET
#   bootstrap_root    mmdebstrap of the list into $TARGET, from the lists the snapshot step
#                     verified; the boot partition mounted at $TARGET/boot
#   PLACE guest-build (unit way-guestbld): the general guest build, its destination root $TARGET
#   root_packages     the package step's verify and seal, run in the target root
#   PLACE brand       (unit way-debbrand1): one call of its own script, after the package steps
#   root_configure    this project's files, accounts, units, desktop, in the target root
#   root_kernel       our kernel, its modules and the initrd, in the target root
#   PLACE loader      (unit way-bootnames): the loader onto the target's boot and EFI partitions;
#                     one replaceable step (today Debian's unsigned BIOS GRUB)
#   root_finish       identity, accounts, the shipped state; nothing of the builder left
#   archive_target    the root's and the boot partition's archives to the results disk
set -eu
fail() { echo "WAY-IMAGE FAILED $*"; exit 1; }
# The target drive is the runner's, by its serial; the builder's own disk stays /dev/vda.
TARGET_DRIVE=/dev/disk/by-id/virtio-way-target
TARGET=/mnt/way-target
[ "$(id -u)" = 0 ] && [ "$PWD" = /way/payload ] &&
    [ -c /dev/way-consent ] && grep -q 'way.payload' /proc/cmdline &&
    [ "$(findmnt -n -o SOURCE /)" = /dev/vda1 ] && [ -b "$TARGET_DRIVE" ] &&
    [ "$(readlink -f "$TARGET_DRIVE")" != /dev/vda ] || {
    echo 'WAY-IMAGE FAILED refusing installation outside the builder guest, or without its target drive'; exit 2;
}
started=$(date +%s)
release=$(cat kernel/kernel.release)
export SOURCE_DATE_EPOCH=$(cat kernel/source-date-epoch)
case "$SOURCE_DATE_EPOCH" in ''|*[!0-9]*) fail 'invalid source date epoch';; esac
not_yet() { fail "step $1 is not written yet (unit B3b, slice F3)"; }

builder_tools() { not_yet builder_tools; }
target_disk() { not_yet target_disk; }
bootstrap_root() { not_yet bootstrap_root; }
root_packages() { not_yet root_packages; }
root_configure() { not_yet root_configure; }
root_kernel() { not_yet root_kernel; }
root_finish() { not_yet root_finish; }
archive_target() { not_yet archive_target; }

# PLACE guest-build (unit way-guestbld). The general guest build of this project's programs, with
# its destination root: compiled here, on the builder, with the builder's tools (builder_tools),
# against the libraries the root has at the same versions from the same snapshot, and installed
# into "$TARGET" (its record $TARGET/etc/way/guest-built). Called once, after bootstrap_root and
# before root_packages; nothing else of this script compiles.
guest_build() {
    sh ./ask-build.sh
}

# PLACE brand (unit way-debbrand1). One call of the brand's own script: its packages built here and
# installed into "$TARGET", after the package steps (root_packages) and before root_configure.
brand() {
    echo 'WAY-IMAGE no brand on the Debian base yet (unit way-debbrand1)'
}

# PLACE loader (unit way-bootnames). The loader, onto the target's boot partition ($TARGET/boot,
# XBOOTLDR) and EFI system partition (for two unified kernel images and the boot manager), and
# the BIOS boot partition. One replaceable step; the Secure Boot image builds on this layout.
loader() { not_yet loader; }

sh guest/scheduler.sh stop "$WAY_RESULTS"
sh /way/payload/.way-apt-snapshot.sh || fail 'the archive snapshot could not be used'
builder_tools
target_disk
bootstrap_root
guest_build
root_packages
brand
root_configure
root_kernel
loader
root_finish
sh guest/scheduler.sh check "$WAY_RESULTS"
echo "WAY-IMAGE installed kernel=$release seconds=$(( $(date +%s) - started ))"
archive_target

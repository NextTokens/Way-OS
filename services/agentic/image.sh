#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Add this unit's package to the existing image recipe, in private staging.
# No edits to another unit's recipe or installed development host.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
. "$WL/env.sh"
. "$WL/tools/toolroot-path.sh"  # the tool root's qemu-img (and the rest of tools/toolroot-bin) by name
# The Debian base (tools/instance/base.sh, "Bases" in docs/interfaces/way-instance.md), as
# image/build.sh, whose staged payload this extends. Nothing is compiled
# here and the builder's steps are not changed: the payload's agentic/ folder makes the fresh-root
# builder's guest build (image/guest-build.sh) compile way-agentic and console-drain beside the
# standard image's programs and record them in /etc/way/guest-built, and its agentic step
# (image/debian/builder.sh) install this package into the target root, which the guest then makes
# into the final disk. The earlier base's agentic image (programs built here, the package step
# appended to that base's builder) has left the tree.
DIST=${WL_INSTANCE_DIST:-debian}
case "$DIST" in
debian) ;;
*) echo "services/agentic/image.sh: WL_INSTANCE_DIST is debian, not $DIST: the earlier base's agentic image has left the tree" >&2; exit 2 ;;
esac
cd "$WL"
export TMPDIR=${WL_AGENTIC_IMAGE_SCRATCH:-$WL/local/tmp/way-agentic/image}
export WL_IMAGE_SCRATCH=$TMPDIR WL_IMAGE_OUT=${WL_AGENTIC_IMAGE_OUT:-$WL/local/build/way-agentic/image}
export WL_AGENTIC_SCRATCH=${WL_AGENTIC_SCRATCH:-$TMPDIR/agentic-build}
export WL_AGENTIC_OUT=${WL_AGENTIC_OUT:-$WL/local/build/way-agentic/kernel}
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
# An image, on either base, takes only a guest-built kernel: a builder other than the guest is
# refused here, before any kernel is built or chosen (decision 10; tools/kernel-builder.sh). No
# base defaults to a build on this machine.
if [ "${WL_KERNEL_BUILDER:-guest}" != guest ]; then
    echo "services/agentic/image.sh: WL_KERNEL_BUILDER=$WL_KERNEL_BUILDER is refused: an image takes only a kernel built in the Debian builder guest" >&2; exit 2
fi
# Fail-closed source-input guard before toolroot selection, kernel builds, scratch creation or
# locks: shipped bytes must match the recorded Git commits.
. "$WL/image/source-inputs.sh"
image_source_inputs_check "services/agentic/image.sh" "$WL" "$WL_KERNEL_SRC" || exit 1
# The list of runtime files staged into the image (image/packages/check.py --agentic-members)
# decides what the image carries, so it is read by the tool root's pinned Debian Python, never by
# this machine's (docs/DECISIONS.md, decision 23; tools/toolroot-select.sh, toolroot_python:
# -B -I -S). A root without it stops the build here, before a kernel is chosen.
. "$WL/tools/toolroot-select.sh"
toolroot_select && toolroot_python_prepare || {
    echo "services/agentic/image.sh: the tool root's Python (host-run python3.13) is not usable: the staged runtime files are listed by no other Python (decision 23)" >&2; exit 1; }
. "$WL/tools/kernel-out.sh"
kernel_out image
export WL_KERNEL_OUT
# The kernel: built in the builder guest (tools/kernel-builder.sh: the default), and taken only as
# a guest build whose boot kernel chain passes the allowlist (decision 10: no kernel built on this
# machine in an image).
WL_KERNEL_REQUIRE_GUEST_BOOT=1 sh "$WL/tools/kernel-guest-verify.sh" --guest "$WL_KERNEL_OUT" || {
    echo "services/agentic/image.sh: the kernel $WL_KERNEL_OUT is not a guest build whose boot kernel chain passes the allowlist: an image takes no other (decision 10)" >&2; exit 1; }
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
mkdir -p "$TMPDIR"
export WL_PEAK_OVERLAY_MARKER=$TMPDIR/active-instance-disks
if [ "${WL_PEAK_MONITOR:-0}" != 1 ]; then
    export WL_PEAK_MONITOR=1
    exec python3 image/disk_peak.py "$TMPDIR/disk-peak.log" -- sh services/agentic/image.sh "$@"
fi
sh image/build.sh --stage-only
payload=$TMPDIR/builder
mkdir -p "$payload/agentic/examples"
# The runtime files and examples: the tracked ones only, as the staging check names them
# (image/packages/check.py --agentic-members), never the folders as they lie.
members=$(toolroot_python image/packages/check.py --agentic-members) || {
    echo "way-agentic: the runtime files could not be listed by the tool root's Python" >&2; exit 1; }
# On Debian each file's bytes are the commit's the manifest names (outer_commit), never the working
# tree's: `git show <commit>:<path>`, as the kernel's external module folders are staged
# (tools/build-kernel-guest.sh); a name the commit does not hold as a file is refused. The image
# check compares the installed text with the same commit's bytes (image/packages/check.py).
staged_commit=$(sed -n 's/^outer_commit=\([0-9a-f]\{40\}\)$/\1/p' "$payload/manifest")
[ "$(printf '%s\n' "$staged_commit" | grep -c .)" = 1 ] || {
    echo 'way-agentic: the staged manifest names no one outer commit' >&2; exit 1; }
printf '%s\n' "$members" | while IFS= read -r member; do
    case "$(git ls-tree "$staged_commit" -- "services/agentic/$member" | cut -d ' ' -f 1,2)" in
    '100644 blob'|'100755 blob') ;;
    *) echo "way-agentic: services/agentic/$member is not a file of the commit $staged_commit: refused" >&2; exit 1 ;;
    esac
    mkdir -p "$(dirname "$payload/agentic/$member")"
    git show "$staged_commit:services/agentic/$member" > "$payload/agentic/$member" || {
        echo "way-agentic: the commit's bytes of services/agentic/$member cannot be read: refused" >&2; exit 1; }
done
# Every staged file of agentic/, the installer and the polkit rule included: the builder's agentic
# step checks each against this record before the installer runs (image/debian/builder.sh).
(cd "$payload" && find agentic -type f | LC_ALL=C sort | xargs -d '\n' sha256sum) >"$payload/agentic.manifest"
# On Debian the staging check runs again with agentic/ staged (image/packages/check.py --payload):
# agentic/ must hold exactly the listed runtime files.
toolroot_python image/packages/check.py --payload "$payload"
# The builder is the standard image's, unchanged; the package's own record joins the manifest.
(cd "$payload" && sha256sum agentic.manifest agentic/install-guest.sh) >>"$payload/manifest"
name=way-agentic-image-$(date +%Y%m%d-%H%M%S)-$$
builder_dir=$WL/local/build/instance-debian
printf '%s\n' "$builder_dir/$name.qcow2" > "$TMPDIR/active-builder-disk"
# No timer or daily job runs in the builder guest (image/guest/scheduler.sh says why).
# The Debian base: the fresh root (image/build.sh's run, image/debian/builder.sh). The builder
# installs the root onto an empty target drive, builds the policy's programs and this package's
# two in the guest, installs the package (its agentic step), makes the disk final and is thrown
# away; from here this machine only copies the disk the guest left (its record, checked) and
# reads it. The time limit is the Secure Boot image's: the agentic recipe adds a Rust program.
WL_INSTANCE_NO_SCHEDULER=1 WL_INSTANCE_BASE=base WL_INSTANCE_TARGET="$name" WL_INSTANCE_TARGET_SIZE=12G \
    WL_INSTANCE_RESULTS_SIZE=16384M WL_INSTANCE_NET=1 WL_VM_MEMORY=3072 WL_VM_SECONDS=2400 \
    sh tools/instance/run-instance.sh "$payload" >"$TMPDIR/build-instance.log" 2>&1 || { cat "$TMPDIR/build-instance.log"; exit 1; }
grep '^WAY-\|^run-instance:' "$TMPDIR/build-instance.log"
grep -q '^run-instance: PASS ' "$TMPDIR/build-instance.log"
results_dir=$(sed -n 's@^run-instance: PASS .*results in \(.*\))$@\1@p' "$TMPDIR/build-instance.log" | tail -1)
case "$results_dir" in "$WL"/local/tmp/*) ;; *) echo 'way-agentic: invalid builder results folder' >&2; exit 1 ;; esac
# The fresh root's required console lines and this package's (image/build-console.py debian-agentic).
python3 image/build-console.py debian-agentic "$TMPDIR/build-instance.log" "$results_dir/archive-rechecks.txt"
rm "${WL:?}/local/build/instance-debian/${name:?}.target.qcow2"
rm -f "$TMPDIR/active-builder-disk"
# The shipped qcow2 is the guest's (tools/guest-qemu-img.sh; its record checked, moved into place);
# the raw copy the readers take is read from it and is the disk the guest left.
rm -f "$WL_IMAGE_OUT/way-agentic.new.qcow2"
toolroot_python image/reproducible.py guest-qcow2 "$results_dir/way-image.qcow2" "$results_dir/way-image.qcow2.sha256" \
    "$payload/qemu-utils.version" "$WL_IMAGE_OUT/way-agentic.new.qcow2" "$TMPDIR/build-instance.log"
toolroot_python image/reproducible.py convert-raw "$WL_IMAGE_OUT/way-agentic.new.qcow2" "$TMPDIR/canonical.raw"
toolroot_python image/reproducible.py guest-disk "$TMPDIR/canonical.raw" "$results_dir/target-disk.sha256"
old_root_uuid=$(prlimit --core=1:1 -- sed -n 's/^root_uuid=\([0-9a-f-]\{36\}\)$/\1/p' "$results_dir/builder-ids")
[ -n "$old_root_uuid" ] || { echo 'way-agentic: the builder did not record its identifiers' >&2; exit 1; }
old_boot_uuid=-
# The strict brand check, as on the standard image this one extends, with the base's rules: only
# a pass is accepted.
brand_status=0
toolroot_python --site image/brand-check.py --base "$DIST" --json "$TMPDIR/brand-check.json" "$TMPDIR/canonical.raw" || brand_status=$?
case "$DIST:$brand_status" in
debian:0) ;;
*) echo "way-agentic: the brand check exited $brand_status on the $DIST image" >&2; exit 1 ;;
esac
rm "$TMPDIR/canonical.raw"
qemu-img check "$WL_IMAGE_OUT/way-agentic.new.qcow2"
# The root's package and file rules of image/packages/check.py, on this image too: its own
# two programs are built in the guest and judged against their policy rows, which the image's
# agentic manifest requires.
toolroot_python image/packages/check.py --base debian --agentic "$WL_IMAGE_OUT/way-agentic.new.qcow2" standard "$payload/manifest" "$payload/agentic.manifest"
toolroot_python image/reproducible.py scan-expanded "$WL_IMAGE_OUT/way-agentic.new.qcow2" "$old_root_uuid" "$old_boot_uuid"
# Owner decision 9, judged on the built disk: only our kernel can boot (tools/preview-kernels.py).
toolroot_python --site tools/preview-kernels.py "$WL_IMAGE_OUT/way-agentic.new.qcow2" --kind grub --pin image/debian/way-boot.pref \
    --release "$(cat "$payload/kernel/kernel.release")" --kernel "$payload/kernel/bzImage"
mv "$WL_IMAGE_OUT/way-agentic.new.qcow2" "$WL_IMAGE_OUT/way-agentic.qcow2"
sha256sum "$WL_IMAGE_OUT/way-agentic.qcow2" >"$WL_IMAGE_OUT/SHA256SUMS"
echo "way-agentic image: $WL_IMAGE_OUT/way-agentic.qcow2"

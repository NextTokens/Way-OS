#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Add this unit's package to the existing image recipe, in private staging.
# No edits to another unit's recipe or installed development host.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
. "$WL/env.sh"
[ "${WL_INSTANCE_DIST:-debian}" = ubuntu ] || . "$WL/tools/toolroot-path.sh"  # the tool root's qemu-img (and the rest of tools/toolroot-bin) by name, on the Debian base
# Either base (tools/instance/base.sh, "Bases" in docs/interfaces/way-instance.md), as
# image/build.sh, whose staged payload this extends. On the Debian base nothing is compiled
# here and the builder's steps are not changed: the payload's agentic/ folder makes the fresh-root
# builder's guest build (image/guest-build.sh) compile way-agentic and console-drain beside the
# standard image's programs and record them in /etc/way/guest-built, and its agentic step
# (image/debian/builder.sh) install this package into the target root, which the guest then makes
# into the final disk; on the earlier base (until it leaves the tree) the programs are built here
# and staged, and the package step is appended to that base's builder.
DIST=${WL_INSTANCE_DIST:-debian}
case "$DIST" in
ubuntu|debian) ;;
*) echo "services/agentic/image.sh: WL_INSTANCE_DIST is ubuntu or debian, not $DIST" >&2; exit 2 ;;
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
built_here=
if [ "$DIST" = ubuntu ]; then
sh services/agentic/build.sh kernel
home_map=
if [ -n "${HOME:-}" ] && [ "$HOME" != / ]; then
    home_map="-ffile-prefix-map=$HOME=/home/build"
fi
# shellcheck disable=SC2086
cc -static -O2 -Wall -Wextra -Werror $home_map -ffile-prefix-map="$WL=/waylinux" \
    services/agentic/console-drain.c -o "$payload/agentic/console-drain"
cp "$WL_AGENTIC_OUT/bin/way-agentic" "$payload/agentic/"
built_here='agentic/way-agentic agentic/console-drain'
fi
# The runtime files and examples: the tracked ones only, as the staging check names them
# (image/packages/check.py --agentic-members), never the folders as they lie.
members=$(python3 -I image/packages/check.py --agentic-members)
if [ "$DIST" = ubuntu ]; then
(cd services/agentic && printf '%s\n' "$members" | xargs -d '\n' cp --parents -t "$payload/agentic")
else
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
fi
if [ "$DIST" = ubuntu ]; then
# The base builder captures its deterministic archives at the end. Move that
# capture after this package's installation in the private staged payload.
grep -qx 'bash ./archive.sh' "$payload/test.sh" || {
    echo 'way-agentic: base archive hook missing' >&2; exit 1;
}
sed -i '/^bash \.\/archive\.sh$/d' "$payload/test.sh"
cat >> "$payload/test.sh" <<'GUEST'
sh /way/payload/agentic/install-guest.sh
# Use the already reviewed target's OnFailure event; there is no event socket
# reachable from the confined requester and no way to skip the isolated card.
mkdir -p /etc/systemd/system/way-w1-harmless.service.d
printf '[Unit]\nOnFailure=way-agentic-failed@way-w1-harmless.service\n' > /etc/systemd/system/way-w1-harmless.service.d/agentic.conf
systemctl enable way-loop.service way-agentic-watch.service
cp /way/payload/agentic.manifest /etc/way/agentic-manifest
sync
echo 'WAY-AGENTIC image package installed'
bash ./archive.sh
GUEST
fi
if [ "$DIST" = ubuntu ]; then
# shellcheck disable=SC2086  # the two staged programs of the earlier base
(cd "$payload" && sha256sum agentic/*service $built_here agentic/way-action agentic/user-start agentic/user-runtime-clean agentic/user-failed agentic/examples/*) >"$payload/agentic.manifest"
else
# Every staged file of agentic/, the installer and the polkit rule included: the builder's agentic
# step checks each against this record before the installer runs (image/debian/builder.sh).
(cd "$payload" && find agentic -type f | LC_ALL=C sort | xargs -d '\n' sha256sum) >"$payload/agentic.manifest"
fi
# On Debian the staging check runs again with agentic/ staged (image/packages/check.py --payload):
# agentic/ must hold exactly the listed runtime files.
[ "$DIST" = ubuntu ] || python3 -I image/packages/check.py --payload "$payload"
if [ "$DIST" = ubuntu ]; then
# Include the modified builder in the original image's exact binary manifest.
sed -i '/  test.sh$/d' "$payload/manifest"
(cd "$payload" && sha256sum test.sh agentic.manifest) >>"$payload/manifest"
else
# The builder is the standard image's, unchanged; the package's own record joins the manifest.
(cd "$payload" && sha256sum agentic.manifest agentic/install-guest.sh) >>"$payload/manifest"
fi
name=way-agentic-image-$(date +%Y%m%d-%H%M%S)-$$
builder_dir=$WL/local/build/instance
[ "$DIST" = ubuntu ] || builder_dir=$WL/local/build/instance-debian
printf '%s\n' "$builder_dir/$name.qcow2" > "$TMPDIR/active-builder-disk"
# No timer or daily job runs in the builder guest (image/guest/scheduler.sh, which image/builder.sh
# runs, requires it).
if [ "$DIST" = ubuntu ]; then
WL_INSTANCE_NO_SCHEDULER=1 WL_INSTANCE_BASE=desktop WL_INSTANCE_COMMIT="$name" WL_INSTANCE_RESULTS_SIZE=4096M WL_INSTANCE_NET=1 WL_VM_MEMORY=3072 WL_VM_SECONDS=900 \
 sh tools/instance/run-instance.sh "$payload" >"$TMPDIR/build-instance.log" 2>&1 || { cat "$TMPDIR/build-instance.log"; exit 1; }
grep '^WAY-\|^run-instance:' "$TMPDIR/build-instance.log"
results_dir=$(sed -n 's@^run-instance: PASS .*results in \(.*\))$@\1@p' "$TMPDIR/build-instance.log" | tail -1)
boot_archive=$results_dir/boot.tar.gz
[ -f "$results_dir/root.tar.gz" ] && [ -f "$boot_archive" ] || {
    echo 'way-agentic: deterministic archives missing' >&2; exit 1;
}
outer_commit=$(sed -n 's/^outer_commit=//p' "$payload/manifest")
kernel_commit=$(sed -n 's/^kernel_commit=//p' "$payload/manifest")
python3 image/reproducible.py convert-raw "$builder_dir/$name.qcow2" "$TMPDIR/image.raw"
rm "${WL:?}/local/build/instance/${name:?}.qcow2"
set -- $(python3 image/reproducible.py uuids "$TMPDIR/image.raw")
rm -f "$TMPDIR/active-builder-disk"
old_root_uuid=$1 old_boot_uuid=$2
python3 image/reproducible.py normalize "$TMPDIR/image.raw" \
    "$results_dir/root.tar.gz" "$boot_archive" \
    "$TMPDIR/canonical.raw" "$(cat "$payload/kernel/source-date-epoch")" "$outer_commit" "$kernel_commit" \
    "$payload/archive-excludes"
else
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
python3 image/reproducible.py guest-qcow2 "$results_dir/way-image.qcow2" "$results_dir/way-image.qcow2.sha256" \
    "$payload/qemu-utils.version" "$WL_IMAGE_OUT/way-agentic.new.qcow2" "$TMPDIR/build-instance.log"
python3 image/reproducible.py convert-raw "$WL_IMAGE_OUT/way-agentic.new.qcow2" "$TMPDIR/canonical.raw"
python3 image/reproducible.py guest-disk "$TMPDIR/canonical.raw" "$results_dir/target-disk.sha256"
old_root_uuid=$(prlimit --core=1:1 -- sed -n 's/^root_uuid=\([0-9a-f-]\{36\}\)$/\1/p' "$results_dir/builder-ids")
[ -n "$old_root_uuid" ] || { echo 'way-agentic: the builder did not record its identifiers' >&2; exit 1; }
old_boot_uuid=-
fi
rm -f "$TMPDIR/image.raw"
# The strict brand check, as on the standard image this one extends, with the base's rules: only
# a pass is accepted.
brand_status=0
python3 image/brand-check.py --base "$DIST" --json "$TMPDIR/brand-check.json" "$TMPDIR/canonical.raw" || brand_status=$?
case "$DIST:$brand_status" in
ubuntu:0|debian:0) ;;
*) echo "way-agentic: the brand check exited $brand_status on the $DIST image" >&2; exit 1 ;;
esac
# The earlier base's image is converted here (unit B10 removes that base); the Debian one is the guest's.
[ "$DIST" != ubuntu ] || qemu-img convert -O qcow2 -S 4k "$TMPDIR/canonical.raw" "$WL_IMAGE_OUT/way-agentic.new.qcow2"
rm "$TMPDIR/canonical.raw"
qemu-img check "$WL_IMAGE_OUT/way-agentic.new.qcow2"
# The root's package and file rules of image/packages/check.py, on this image too: its own
# files are ours by the agentic manifest's hashes (on Debian its two programs are built in the
# guest and judged against their policy rows, which the image's agentic manifest requires).
if [ "$DIST" = ubuntu ]; then
python3 image/packages/check.py "$WL_IMAGE_OUT/way-agentic.new.qcow2" standard "$payload/manifest" "$payload/agentic.manifest"
else
python3 image/packages/check.py --base debian --agentic "$WL_IMAGE_OUT/way-agentic.new.qcow2" standard "$payload/manifest" "$payload/agentic.manifest"
fi
python3 image/reproducible.py scan-expanded "$WL_IMAGE_OUT/way-agentic.new.qcow2" "$old_root_uuid" "$old_boot_uuid"
# Owner decision 9, judged on the built disk: only our kernel can boot (tools/preview-kernels.py).
if [ "$DIST" = ubuntu ]; then
python3 tools/preview-kernels.py "$WL_IMAGE_OUT/way-agentic.new.qcow2" --kind grub --pin image/guest/way-boot.pref \
    --release "$(cat "$payload/kernel/kernel.release")" --kernel "$payload/kernel/bzImage"
else
python3 tools/preview-kernels.py "$WL_IMAGE_OUT/way-agentic.new.qcow2" --kind grub --pin image/debian/way-boot.pref \
    --release "$(cat "$payload/kernel/kernel.release")" --kernel "$payload/kernel/bzImage"
fi
mv "$WL_IMAGE_OUT/way-agentic.new.qcow2" "$WL_IMAGE_OUT/way-agentic.qcow2"
sha256sum "$WL_IMAGE_OUT/way-agentic.qcow2" >"$WL_IMAGE_OUT/SHA256SUMS"
echo "way-agentic image: $WL_IMAGE_OUT/way-agentic.qcow2"

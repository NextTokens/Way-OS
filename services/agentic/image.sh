#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Add this unit's package to the existing image recipe, in private staging.
# No edits to another unit's recipe or installed development host.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
# The default base only (tools/instance/base.sh, "Bases" in docs/interfaces/way-instance.md):
# its builder disk, package lists (image/packages/), sources file and keyring are that base's.
# The standard image builds on Debian too (image/build.sh); the agentic image's agent set on
# Debian is a later unit's.
[ "${WL_INSTANCE_DIST:-ubuntu}" = ubuntu ] || {
    echo "services/agentic/image.sh: builds on the default base only, not WL_INSTANCE_DIST=$WL_INSTANCE_DIST: the agent set on Debian is a later unit's; image/build.sh builds the standard image on Debian" >&2
    exit 2
}
cd "$WL"
export TMPDIR=${WL_AGENTIC_IMAGE_SCRATCH:-$WL/local/tmp/way-agentic/image}
export WL_IMAGE_SCRATCH=$TMPDIR WL_IMAGE_OUT=${WL_AGENTIC_IMAGE_OUT:-$WL/local/build/way-agentic/image}
export WL_AGENTIC_SCRATCH=${WL_AGENTIC_SCRATCH:-$TMPDIR/agentic-build}
export WL_AGENTIC_OUT=${WL_AGENTIC_OUT:-$WL/local/build/way-agentic/kernel}
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out image
export WL_KERNEL_OUT
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
mkdir -p "$TMPDIR"
export WL_PEAK_OVERLAY_MARKER=$TMPDIR/active-instance-disks
if [ "${WL_PEAK_MONITOR:-0}" != 1 ]; then
    export WL_PEAK_MONITOR=1
    exec python3 image/disk_peak.py "$TMPDIR/disk-peak.log" -- sh services/agentic/image.sh "$@"
fi
sh image/build.sh --stage-only
sh services/agentic/build.sh kernel
payload=$TMPDIR/builder
mkdir -p "$payload/agentic/examples"
home_map=
if [ -n "${HOME:-}" ] && [ "$HOME" != / ]; then
    home_map="-ffile-prefix-map=$HOME=/home/build"
fi
# shellcheck disable=SC2086
cc -static -O2 -Wall -Wextra -Werror $home_map -ffile-prefix-map="$WL=/waylinux" \
    services/agentic/console-drain.c -o "$payload/agentic/console-drain"
cp "$WL_AGENTIC_OUT/bin/way-agentic" "$payload/agentic/"
cp services/agentic/way-action services/agentic/user-start services/agentic/user-runtime-clean services/agentic/user-failed services/agentic/*.service services/agentic/50-way-agentic.rules services/agentic/install-guest.sh "$payload/agentic/"
cp services/agentic/examples/* "$payload/agentic/examples/"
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
(cd "$payload" && sha256sum agentic/*service agentic/way-agentic agentic/way-action agentic/user-start agentic/user-runtime-clean agentic/user-failed agentic/console-drain agentic/examples/*) >"$payload/agentic.manifest"
# Include the modified builder in the original image's exact binary manifest.
sed -i '/  test.sh$/d' "$payload/manifest"
(cd "$payload" && sha256sum test.sh agentic.manifest) >>"$payload/manifest"
name=way-agentic-image-$(date +%Y%m%d-%H%M%S)-$$
printf '%s\n' "$WL/local/build/instance/$name.qcow2" > "$TMPDIR/active-builder-disk"
# No timer or daily job runs in the builder guest (image/guest/scheduler.sh, which image/builder.sh
# runs, requires it).
WL_INSTANCE_NO_SCHEDULER=1 WL_INSTANCE_BASE=desktop WL_INSTANCE_COMMIT="$name" WL_INSTANCE_RESULTS_SIZE=4096M WL_INSTANCE_NET=1 WL_VM_MEMORY=3072 WL_VM_SECONDS=900 \
 sh tools/instance/run-instance.sh "$payload" >"$TMPDIR/build-instance.log" 2>&1 || { cat "$TMPDIR/build-instance.log"; exit 1; }
grep '^WAY-\|^run-instance:' "$TMPDIR/build-instance.log"
results_dir=$(sed -n 's@^run-instance: PASS .*results in \(.*\))$@\1@p' "$TMPDIR/build-instance.log" | tail -1)
[ -f "$results_dir/root.tar.gz" ] && [ -f "$results_dir/boot.tar.gz" ] || {
    echo 'way-agentic: deterministic archives missing' >&2; exit 1;
}
outer_commit=$(sed -n 's/^outer_commit=//p' "$payload/manifest")
kernel_commit=$(sed -n 's/^kernel_commit=//p' "$payload/manifest")
python3 image/reproducible.py convert-raw "$WL/local/build/instance/$name.qcow2" "$TMPDIR/image.raw"
rm "$WL/local/build/instance/$name.qcow2"
rm -f "$TMPDIR/active-builder-disk"
set -- $(python3 image/reproducible.py uuids "$TMPDIR/image.raw")
old_root_uuid=$1 old_boot_uuid=$2
python3 image/reproducible.py normalize "$TMPDIR/image.raw" \
    "$results_dir/root.tar.gz" "$results_dir/boot.tar.gz" \
    "$TMPDIR/canonical.raw" "$(cat "$payload/kernel/source-date-epoch")" "$outer_commit" "$kernel_commit" \
    "$payload/archive-excludes"
rm -f "$TMPDIR/image.raw"
# The strict brand check, as on the standard image this one extends.
python3 image/brand-check.py --json "$TMPDIR/brand-check.json" "$TMPDIR/canonical.raw"
qemu-img convert -O qcow2 -S 4k "$TMPDIR/canonical.raw" "$WL_IMAGE_OUT/way-agentic.new.qcow2"
rm "$TMPDIR/canonical.raw"
qemu-img check "$WL_IMAGE_OUT/way-agentic.new.qcow2"
# The root's package and file rules of image/packages/check.py, on this image too: its own
# files are ours by the agentic manifest's hashes.
python3 image/packages/check.py "$WL_IMAGE_OUT/way-agentic.new.qcow2" standard "$payload/manifest" "$payload/agentic.manifest"
python3 image/reproducible.py scan-expanded "$WL_IMAGE_OUT/way-agentic.new.qcow2" "$old_root_uuid" "$old_boot_uuid"
# Owner decision 9, judged on the built disk: only our kernel can boot (tools/preview-kernels.py).
python3 tools/preview-kernels.py "$WL_IMAGE_OUT/way-agentic.new.qcow2" --kind grub \
    --release "$(cat "$payload/kernel/kernel.release")" --kernel "$payload/kernel/bzImage"
mv "$WL_IMAGE_OUT/way-agentic.new.qcow2" "$WL_IMAGE_OUT/way-agentic.qcow2"
sha256sum "$WL_IMAGE_OUT/way-agentic.qcow2" >"$WL_IMAGE_OUT/SHA256SUMS"
echo "way-agentic image: $WL_IMAGE_OUT/way-agentic.qcow2"

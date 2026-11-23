#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
[ "${WL_INSTANCE_DIST:-debian}" = ubuntu ] || . "$WL/tools/toolroot-path.sh"  # the tool root's qemu-img (and the rest of tools/toolroot-bin) by name, on the Debian base
# The base (WL_INSTANCE_DIST; unset selects Debian, the default): Debian builds on the fresh-root
# builder, its boot chain made and signed in the guest (image/secureboot/build-debian.sh, unit
# B7.2); the earlier base is what follows; any other base is refused before anything is done.
case "${WL_INSTANCE_DIST:-debian}" in
debian) exec sh "$WL/image/secureboot/build-debian.sh" "$@" ;;
ubuntu) ;;
*) echo "image/secureboot/build.sh: no Secure Boot image for the base WL_INSTANCE_DIST=$WL_INSTANCE_DIST (ubuntu or debian)" >&2
   exit 2 ;;
esac
cd "$WL"
export TMPDIR=${WL_SECUREBOOT_SCRATCH:-$WL/local/tmp/way-secureboot} PYTHONDONTWRITEBYTECODE=1
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
# The kernel, then the scratch's keys (made when incomplete): that order everywhere. Both stay
# as they are while this run uses them.
. "$WL/tools/kernel-out.sh"
kernel_out secureboot
. "$WL/image/secureboot/keys.sh"
secureboot_keys
export WL_KERNEL_OUT
export WL_IMAGE_SCRATCH=$TMPDIR WL_IMAGE_OUT=${WL_SECUREBOOT_OUT:-$WL/local/build/way-secureboot}
mkdir -p "$TMPDIR" "$WL_IMAGE_OUT"
export WL_PEAK_OVERLAY_MARKER=$TMPDIR/active-instance-disks
if [ "${WL_PEAK_MONITOR:-0}" != 1 ]; then
    export WL_PEAK_MONITOR=1
    exec python3 image/disk_peak.py "$TMPDIR/disk-peak.log" -- sh image/secureboot/build.sh "$@"
fi
exec 7>"$TMPDIR/image.lock"
flock -n 7
sh image/build.sh --stage-only
payload=$TMPDIR/builder
outer_commit=$(sed -n 's/^outer_commit=//p' "$payload/manifest")
kernel_commit=$(sed -n 's/^kernel_commit=//p' "$payload/manifest")
export SOURCE_DATE_EPOCH=$(cat "$payload/kernel/source-date-epoch")
sh image/secureboot/sign.sh --key "$TMPDIR/keys/project.key" --cert "$TMPDIR/keys/project.crt" \
    --output "$payload/kernel/signed" "$payload/kernel/bzImage"
mv "$payload/kernel/signed" "$payload/kernel/bzImage"
python3 tools/product-kernel.py "$payload/kernel/bzImage" 'signed Secure Boot kernel' >&2 ||
    { echo 'way-secureboot: refusing a signed kernel without the product hardening' >&2; exit 1; }
mv "$payload/test.sh" "$payload/base-builder.sh"
cp image/secureboot/builder.sh "$payload/secureboot-builder.sh"
grep -qx 'bash ./archive.sh' "$payload/base-builder.sh" || {
    echo 'way-secureboot: base archive hook missing' >&2; exit 1;
}
sed -i '/^bash \.\/archive\.sh$/d' "$payload/base-builder.sh"
printf '#!/bin/sh\nset -eu\nsh ./base-builder.sh\nsh ./secureboot-builder.sh\n' > "$payload/test.sh"
# This image's package list (image/packages/preview.list, kind uefi).
printf 'uefi\n' > "$payload/packages/kind"
snapshot=$(sed -n 's/^archive_snapshot=//p' "$payload/manifest")
{
    printf 'format=1\nouter_commit=%s\nkernel_commit=%s\n' "$outer_commit" "$kernel_commit"
    printf 'kernel_release=%s\nbase=desktop\n' "$(cat "$payload/kernel/kernel.release")"
    printf 'archive_snapshot=%s\n' "$snapshot"
    (cd "$payload" && sha256sum kernel/bzImage kernel/config kernel/source-date-epoch kernel/repro-ids bin/* guest/* prompt/* brand/* archive.sh archive-excludes *builder.sh test.sh)
    (cd "$payload" && find packages ask-src ask-build.sh -type f | LC_ALL=C sort | xargs sha256sum)
} > "$payload/manifest"
name=way-secureboot-builder-$(date +%Y%m%d-%H%M%S)-$$
printf '%s\n' "$WL/local/build/instance/$name.qcow2" > "$TMPDIR/active-builder-disk"
# No timer or daily job runs in the builder guest (image/guest/scheduler.sh, which image/builder.sh
# runs, requires it).
WL_INSTANCE_NO_SCHEDULER=1 WL_INSTANCE_BASE=desktop WL_INSTANCE_COMMIT="$name" WL_INSTANCE_RESULTS_SIZE=4096M WL_INSTANCE_NET=1 WL_VM_MEMORY=3072 WL_VM_SECONDS=900 \
    sh tools/instance/run-instance.sh "$payload" > "$TMPDIR/build-instance.log" 2>&1 || {
        cat "$TMPDIR/build-instance.log"; exit 1;
    }
cat "$TMPDIR/build-instance.log"
python3 image/reproducible.py convert-raw "$WL/local/build/instance/$name.qcow2" "$TMPDIR/image.raw"
rm "$WL/local/build/instance/$name.qcow2"
rm -f "$TMPDIR/active-builder-disk"
set -- $(python3 image/reproducible.py uuids "$TMPDIR/image.raw")
old_root_uuid=$1 old_boot_uuid=$2
results_dir=$(sed -n 's@^run-instance: PASS .*results in \(.*\))$@\1@p' "$TMPDIR/build-instance.log" | tail -1)
epoch=$(cat "$payload/kernel/source-date-epoch")
[ -f "$results_dir/root.tar.gz" ] && [ -f "$results_dir/boot.tar.gz" ] || {
    echo 'way-secureboot: deterministic archives missing' >&2; exit 1;
}
python3 image/reproducible.py normalize "$TMPDIR/image.raw" \
    "$results_dir/root.tar.gz" "$results_dir/boot.tar.gz" \
    "$TMPDIR/canonical.raw" "$epoch" "$outer_commit" "$kernel_commit" \
    "$payload/archive-excludes"
rm -f "$TMPDIR/image.raw"
python3 image/secureboot/sign-disk.py "$TMPDIR/canonical.raw"
python3 image/reproducible.py fat "$TMPDIR/canonical.raw" "$epoch" "$outer_commit" "$kernel_commit"
python3 image/brand-check.py --base ubuntu --json "$TMPDIR/brand-check.json" "$TMPDIR/canonical.raw"
python3 image/reproducible.py scan "$TMPDIR/canonical.raw" "$old_root_uuid" "$old_boot_uuid" "$outer_commit" "$kernel_commit"
qemu-img convert -O qcow2 -S 4k "$TMPDIR/canonical.raw" "$WL_IMAGE_OUT/way-test.new.qcow2"
rm "$TMPDIR/canonical.raw"
qemu-img check "$WL_IMAGE_OUT/way-test.new.qcow2"
python3 image/packages/check.py "$WL_IMAGE_OUT/way-test.new.qcow2" uefi "$payload/manifest"
python3 image/reproducible.py scan-expanded "$WL_IMAGE_OUT/way-test.new.qcow2" "$old_root_uuid" "$old_boot_uuid"
# Owner decision 9, judged on the built disk: only our kernel can boot (tools/preview-kernels.py).
python3 tools/preview-kernels.py "$WL_IMAGE_OUT/way-test.new.qcow2" --kind uki --pin image/guest/way-boot.pref \
    --release "$(cat "$payload/kernel/kernel.release")" --kernel "$payload/kernel/bzImage"
mv "$WL_IMAGE_OUT/way-test.new.qcow2" "$WL_IMAGE_OUT/way-test.qcow2"
cp "$payload/manifest" "$WL_IMAGE_OUT/manifest"
for name in pk kek project; do
    openssl x509 -in "$TMPDIR/keys/$name.crt" -noout -subject -fingerprint -sha256
done > "$WL_IMAGE_OUT/public-key-fingerprints"
(cd "$WL_IMAGE_OUT" && sha256sum way-test.qcow2 > way-test.qcow2.sha256)
echo "way-secureboot: built $WL_IMAGE_OUT/way-test.qcow2"

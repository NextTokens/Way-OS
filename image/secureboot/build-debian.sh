#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The Secure Boot image on the Debian base (unit B7, slice B7.2), on the fresh-root builder
# (image/debian/builder.sh): image/secureboot/build.sh hands WL_INSTANCE_DIST=debian here.
#
# Everything of the boot chain is made IN the builder guest with Debian's tools from the pinned
# snapshot (image/secureboot/debian-loader.sh, called by builder.sh's loader()): the kernel signed,
# systemd-boot signed, the UKI assembled by ukify with Debian's stub and signed, its PCR 11
# predicted by the same systemd, and the firmware files made from Debian's OVMF with
# python3-virt-firmware. The guest makes the disk final itself (finalise_target) and records its
# digest; this script then only copies bytes and checks them (the steps after the run below, each
# a reader or a container conversion), and the image check fails when the disk is not the one the
# guest left, when a signed file on it is not the one the guest signed, when the finished UKI's
# .linux section is not byte for byte the checked signed kernel (tools/product-kernel.py --uki), or
# when the test key's private bytes are on it (image/secureboot/guest-signed.py).
#
# The test keys are this scratch's (image/secureboot/keys.sh, prepare.sh: made here as today, the
# one thing the build machine still makes): the project key and certificate, the PK and KEK
# certificates travel to the guest on its read-only payload disk, which the runner deletes when
# the run ends; the staged copy of the key is removed when this script ends.
#
# The kernel: a guest-built output (WL_KERNEL_BUILDER=guest; its modules signed in that guest,
# tools/build-kernel-guest.sh) is checked here by the shared check and its record of the guest's
# signing pass, and named; a host-built output is refused (image/secureboot/guest-signed.py checks
# the same of the output the image was built from).
# The helper programs this script and its callers compile on this machine are compiled by the
# selected tool root's compiler (tools/toolroot-bin first in PATH; WL_TOOLROOT by absolute path).
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
. "$WL/tools/toolroot-path.sh"  # the tool root's qemu-img (and the rest of tools/toolroot-bin) by name
cd "$WL"
export WL_INSTANCE_DIST=debian
export WL_SECUREBOOT_SCRATCH=${WL_SECUREBOOT_SCRATCH:-$WL/local/tmp/way-secureboot-debian}
export TMPDIR=$WL_SECUREBOOT_SCRATCH PYTHONDONTWRITEBYTECODE=1
# The readers of the build machine take their tools from the Debian tool root (unit way-toolroot).
export WL_TOOLROOT=${WL_TOOLROOT:-$WL/local/toolroot-debian}
case "$WL_TOOLROOT" in /*) ;; *) WL_TOOLROOT=$WL/$WL_TOOLROOT ;; esac
export PATH="$WL/tools/toolroot-bin:$PATH"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
# A Secure Boot image on Debian takes only a guest-built kernel: another builder is refused here,
# before any kernel is built or chosen (decision 10; tools/kernel-builder.sh).
[ "${WL_KERNEL_BUILDER:-guest}" = guest ] || {
    echo "way-secureboot: WL_KERNEL_BUILDER=$WL_KERNEL_BUILDER is refused: the Debian Secure Boot image takes only a kernel built in the Debian builder guest" >&2; exit 2; }
# Fail-closed source-input guard before toolroot selection, scratch creation, kernel builds,
# key generation or locks: shipped bytes must match the recorded Git commits.
. "$WL/image/source-inputs.sh"
image_source_inputs_check "image/secureboot/build-debian.sh" "$WL" "$WL_KERNEL_SRC" || exit 1
. "$WL/tools/toolroot-select.sh"
toolroot_select && toolroot_python_prepare || exit 1
mkdir -p "$TMPDIR"
# The kernel, then the scratch's keys (made when incomplete): that order everywhere.
. "$WL/tools/kernel-out.sh"
kernel_out secureboot
if [ -f "$WL_KERNEL_OUT/.way-guest-built" ]; then
    WL_KERNEL_REQUIRE_GUEST_BOOT=1 sh "$WL/tools/kernel-guest-verify.sh" --guest "$WL_KERNEL_OUT" || {
        echo "way-secureboot: the kernel output $WL_KERNEL_OUT does not pass the shared check (its boot kernel chain held to the allowlist)" >&2; exit 1; }
    signing=$(sed -n 's/^\(module-signing guest modules=[0-9]* cert=[0-9a-f]\{64\} sign-file=[0-9a-f]\{64\}\)$/\1/p' "$WL_KERNEL_OUT/.way-guest-built")
    [ -n "$signing" ] || {
        echo "way-secureboot: the guest-built kernel $WL_KERNEL_OUT has no record of its modules signed in the guest" >&2; exit 1; }
    echo "way-secureboot: kernel built and its modules signed in the builder guest: $WL_KERNEL_OUT ($signing)"
else
    echo "way-secureboot: the kernel output $WL_KERNEL_OUT is not a guest build: the Debian Secure Boot image takes a guest-built kernel whose modules were signed in its guest (WL_KERNEL_BUILDER=guest); refused" >&2
    exit 1
fi
. "$WL/image/secureboot/keys.sh"
secureboot_keys
export WL_KERNEL_OUT
OUT=${WL_SECUREBOOT_OUT:-$WL/local/build/way-secureboot-debian}
export WL_IMAGE_SCRATCH=$TMPDIR WL_IMAGE_OUT=$OUT
mkdir -p "$OUT"
exec 7>"$TMPDIR/image.lock"
flock -n 7 || { echo 'way-secureboot: another Debian Secure Boot build is active' >&2; exit 1; }
sh image/build.sh --stage-only
payload=$TMPDIR/builder
# --- The lines after the staging step (this unit's). ---
outer_commit=$(sed -n 's/^outer_commit=//p' "$payload/manifest")
kernel_commit=$(sed -n 's/^kernel_commit=//p' "$payload/manifest")
release=$(cat "$payload/kernel/kernel.release")
mkdir "$payload/secureboot"
trap 'rm -f -- "$payload/secureboot/project.key"' EXIT
cp image/secureboot/debian-loader.sh "$payload/secureboot/loader.sh"
cp image/secureboot/fixed-time.c "$payload/secureboot/fixed-time.c"
install -m 600 "$TMPDIR/keys/project.key" "$payload/secureboot/project.key"
for name in project pk kek; do
    cp "$TMPDIR/keys/$name.crt" "$payload/secureboot/$name.crt"
done
sh image/secureboot/boot-entries.sh > "$payload/secureboot/boot-entries.args"
sh image/secureboot/boot-entries.sh --stamp > "$payload/secureboot/boot-entries.stamp"
{
    printf 'image=secureboot\n'
    (cd "$payload" && sha256sum secureboot/loader.sh secureboot/fixed-time.c secureboot/*.crt secureboot/boot-entries.*)
} >> "$payload/manifest"
name=way-secureboot-builder-$(date +%Y%m%d-%H%M%S)-$$
builder_dir=$WL/local/build/instance-debian
printf '%s\n' "$builder_dir/$name.qcow2" > "$TMPDIR/active-builder-disk"
# The fresh root's run (image/build.sh, the Debian base), with the boot chain in loader().
WL_INSTANCE_NO_SCHEDULER=1 WL_INSTANCE_BASE=base WL_INSTANCE_TARGET="$name" WL_INSTANCE_TARGET_SIZE=12G \
    WL_INSTANCE_RESULTS_SIZE=16384M WL_INSTANCE_NET=1 WL_VM_MEMORY=3072 WL_VM_SECONDS=2400 \
    sh tools/instance/run-instance.sh "$payload" | tee "$TMPDIR/build-instance.log"
grep -q '^run-instance: PASS ' "$TMPDIR/build-instance.log"
rm -f "$payload/secureboot/project.key" "$TMPDIR/active-builder-disk"
results_dir=$(sed -n 's@^run-instance: PASS .*results in \(.*\))$@\1@p' "$TMPDIR/build-instance.log" | tail -1)
case "$results_dir" in "$WL"/local/tmp/*) ;; *) echo 'way-secureboot: invalid builder results folder' >&2; exit 1 ;; esac
# The console proof of this mode (image/build-console.py debian-secureboot): the fresh root's lines,
# the recheck before the boot chain's package transaction and the guest's boot chain lines.
python3 image/build-console.py debian-secureboot "$TMPDIR/build-instance.log" "$results_dir/archive-rechecks.txt"
# --- From here the build machine only copies bytes and reads them. ---
rm "${WL:?}/local/build/instance-debian/${name:?}.target.qcow2"
# The shipped qcow2 is the guest's (tools/guest-qemu-img.sh; its record checked, moved into place);
# the raw copy the readers take is read from it and is the disk the guest left.
rm -f "$OUT/way-test.new.qcow2"
toolroot_python image/reproducible.py guest-qcow2 "$results_dir/way-image.qcow2" "$results_dir/way-image.qcow2.sha256" \
    "$payload/qemu-utils.version" "$OUT/way-test.new.qcow2" "$TMPDIR/build-instance.log"
toolroot_python image/reproducible.py convert-raw "$OUT/way-test.new.qcow2" "$TMPDIR/canonical.raw"
toolroot_python image/reproducible.py guest-disk "$TMPDIR/canonical.raw" "$results_dir/target-disk.sha256"
results=$results_dir/secureboot
# The firmware files the guest made (B7.1), into the scratch the walks boot with.
mkdir -p "$TMPDIR/firmware"
(cd "$results/firmware" && prlimit --core=1:1 -- sha256sum -c --quiet "$results/firmware.sha256")
for file in code.fd blank.fd enrolled.fd enrolled.json boot-entries; do
    cp "$results/firmware/$file" "$TMPDIR/firmware/$file.new"
    mv "$TMPDIR/firmware/$file.new" "$TMPDIR/firmware/$file"
done
cp "$results/vmlinuz.signed" "$payload/kernel/vmlinuz.signed"
prlimit --core=1:1 -- python3 tools/product-kernel.py "$payload/kernel/vmlinuz.signed" 'signed Secure Boot kernel (signed in the guest)' >&2
toolroot_python_core --site image/secureboot/guest-signed.py "$TMPDIR/canonical.raw" "$results/signed.sha256" "$TMPDIR/keys/project.key" \
    "$payload/kernel/vmlinuz.signed" "$WL_KERNEL_OUT"
old_root_uuid=$(prlimit --core=1:1 -- sed -n 's/^root_uuid=\([0-9a-f-]\{36\}\)$/\1/p' "$results_dir/builder-ids")
[ -n "$old_root_uuid" ] || { echo 'way-secureboot: the builder did not record its identifiers' >&2; exit 1; }
# The strict brand check with the Debian base's rules, as image/build.sh calls it: only a pass
# builds the image ("not run", a failure or a refusal stops it; tests/way-brand/gate_test.py).
brand_status=0
toolroot_python --site image/brand-check.py --base debian --json "$TMPDIR/brand-check.json" "$TMPDIR/canonical.raw" || brand_status=$?
case "$brand_status" in
0) ;;
*) echo "way-secureboot: the brand check exited $brand_status on the Debian image" >&2; exit 1 ;;
esac
rm "${TMPDIR:?}/canonical.raw"
qemu-img check "$OUT/way-test.new.qcow2"
toolroot_python image/reproducible.py scan-expanded "$OUT/way-test.new.qcow2" "$old_root_uuid" -
# Owner decision 9, judged on the built disk: only our kernel can boot, the guest-signed one.
toolroot_python --site tools/preview-kernels.py "$OUT/way-test.new.qcow2" --kind uki --pin image/debian/way-boot.pref \
    --release "$release" --kernel "$payload/kernel/vmlinuz.signed"
# The finished disk's packages, as image/build.sh checks the standard Debian image's: the boot chain
# tools are installed in the builder, not on the target, so the root's package set is the standard one.
toolroot_python image/packages/check.py --base debian "$OUT/way-test.new.qcow2" standard "$payload/manifest"
mv "$OUT/way-test.new.qcow2" "$OUT/way-test.qcow2"
cp "$payload/manifest" "$OUT/manifest"
cp "$results/tools.tsv" "$results/pcr11.txt" "$results/signed.sha256" "$OUT/"
for name in pk kek project; do
    openssl x509 -in "$TMPDIR/keys/$name.crt" -noout -subject -fingerprint -sha256
done > "$OUT/public-key-fingerprints"
(cd "$OUT" && sha256sum way-test.qcow2 > way-test.qcow2.sha256)
echo "way-secureboot: built $OUT/way-test.qcow2 (base debian; boot chain made and signed in the guest)"

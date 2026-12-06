#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Rootless staging; installation and bootloader work happen in the builder guest.
set -eu
WL=$(cd "$(dirname "$0")/.." && pwd)
. "$WL/env.sh"
. "$WL/tools/toolroot-path.sh"  # the tool root's qemu-img (and the rest of tools/toolroot-bin) by name
DIST=${WL_INSTANCE_DIST:-debian}
[ "$DIST" = debian ] || { echo "image/build.sh: WL_INSTANCE_DIST is debian, not $DIST" >&2; exit 2; }
scratch_default=$WL/local/tmp/way-image-debian
out_default=$WL/local/build/way-image-debian
cd "$WL"
export TMPDIR=${WL_IMAGE_SCRATCH:-$scratch_default}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
# An image takes only a guest-built kernel: a builder other than the guest is refused here,
# before any kernel is built or chosen (decision 10; tools/kernel-builder.sh).
if [ "${WL_KERNEL_BUILDER:-guest}" != guest ]; then
    echo "image/build.sh: WL_KERNEL_BUILDER=$WL_KERNEL_BUILDER is refused: an image on Debian takes only a kernel built in the Debian builder guest" >&2; exit 2
fi
# Fail-closed source-input guard before toolroot selection, kernel builds, output directories or
# locks: the build record names Git commits, so every shipped input must be clean Git bytes.
. "$WL/image/source-inputs.sh"
image_source_inputs_check "image/build.sh" "$WL" "$WL_KERNEL_SRC" || exit 1
# The two staged builder inputs that decide the image's bytes (the file systems' identities,
# kernel/repro-ids, and their ext4 features, mke2fs.features) are made by the tool root's pinned
# Debian Python, never by this machine's (docs/DECISIONS.md, decision 23): the selected root's
# [host-run] python3.13 through its own loader, isolated (tools/toolroot-select.sh,
# toolroot_python: -B -I -S). A root without it stops the build here, before a kernel is chosen
# or anything is staged.
. "$WL/tools/toolroot-select.sh"
toolroot_select && toolroot_python_prepare || {
    echo "image/build.sh: the tool root's Python (host-run python3.13) is not usable: the staged identities and ext4 features are made by no other Python (decision 23)" >&2; exit 1; }
. "$WL/tools/kernel-out.sh"
kernel_out image
export WL_KERNEL_OUT
OUT=${WL_IMAGE_OUT:-$out_default}
export WL_IMAGE_OUT=$OUT WL_PEAK_OVERLAY_MARKER=$TMPDIR/active-instance-disks
PAYLOAD=$TMPDIR/builder
mkdir -p "$TMPDIR" "$OUT"
if [ "${WL_PEAK_MONITOR:-0}" != 1 ] && [ "${1:-}" != --stage-only ]; then
    export WL_PEAK_MONITOR=1
    exec python3 image/disk_peak.py "$TMPDIR/disk-peak.log" -- sh image/build.sh "$@"
fi
exec 8>"$TMPDIR/build.lock"
flock -n 8 || { echo 'way-image: another image build is active' >&2; exit 1; }
if ! grep -qx 'CONFIG_WAY_SAK=y' "$WL_KERNEL_OUT/.config"; then
    echo 'way-image: kernel lacks built-in secure attention' >&2; exit 1
fi
if ! python3 tools/product-kernel.py --check-config "$WL_KERNEL_OUT/.config" 'image build kernel' >&2; then
    exit 1
fi
rm -rf "${PAYLOAD:?}"
mkdir -p "$PAYLOAD/bin" "$PAYLOAD/packages" "$PAYLOAD/kernel"
# The kernel, after its configuration checks above and before anything of it is staged: built in
# the builder guest (tools/kernel-builder.sh: the default), and taken only as a guest build whose
# boot kernel chain passes the allowlist (decision 10: no kernel built on this machine in an image).
WL_KERNEL_REQUIRE_GUEST_BOOT=1 sh "$WL/tools/kernel-guest-verify.sh" --guest "$WL_KERNEL_OUT" || {
    echo "image/build.sh: the kernel $WL_KERNEL_OUT is not a guest build whose boot kernel chain passes the allowlist: an image takes no other (decision 10)" >&2; exit 1; }
cp "$WL_KERNEL_OUT/arch/x86/boot/bzImage" "$PAYLOAD/kernel/"
cp "$WL_KERNEL_OUT/.config" "$PAYLOAD/kernel/config"
cp "$WL_KERNEL_OUT/System.map" "$PAYLOAD/kernel/"
cp "$WL_KERNEL_OUT/include/config/kernel.release" "$PAYLOAD/kernel/"
image_source_inputs_check --require-kernel-src "image/build.sh" "$WL" "$WL_KERNEL_SRC" || exit 1
git -C "$WL_KERNEL_SRC" show -s --format=%ct HEAD > "$PAYLOAD/kernel/source-date-epoch"
outer_commit=$(git rev-parse HEAD)
kernel_commit=$(git -C "$WL_KERNEL_SRC" rev-parse HEAD)
toolroot_python image/reproducible.py identities "$outer_commit" "$kernel_commit" > "$PAYLOAD/kernel/repro-ids" || {
    echo "image/build.sh: the file systems' identities could not be made by the tool root's Python" >&2; exit 1; }
packed_config=$TMPDIR/packed-kernel.config
# The one configuration block in the decompressed kernel, verified (tools/product-kernel.py; the
# kernel tree's extract-ikconfig would write temporary files into the host's /tmp).
if ! python3 tools/product-kernel.py --extract "$PAYLOAD/kernel/bzImage" 'packed kernel' > "$packed_config"; then
    echo 'way-image: cannot read packed kernel configuration' >&2; exit 1
fi
if ! grep -qx 'CONFIG_WAY_SAK=y' "$packed_config"; then
    echo 'way-image: packed kernel lacks built-in secure attention' >&2; exit 1
fi
if ! python3 tools/product-kernel.py --check-config "$packed_config" 'packed kernel' >&2; then
    exit 1
fi
# The check on the artifact (kernel/README.md): every option way-hardening.config and
# way-product.config name, with its value, in the configuration embedded in the kernel packed.
if ! python3 tools/product-kernel.py "$PAYLOAD/kernel/bzImage" 'packed kernel' >&2; then
    echo 'way-image: refusing a packed kernel without the product hardening' >&2; exit 1
fi
if ! cmp -s "$PAYLOAD/kernel/config" "$packed_config"; then
    echo 'way-image: packed kernel configuration differs from build output' >&2; exit 1
fi
cp services/tools/way-agent-run "$PAYLOAD/bin/"
mkdir -p "$PAYLOAD/prompt"
# Debian: no program is staged built. Every program of image/programs.policy the image carries
# is compiled in the builder guest by image/guest-build.sh, with Debian's compilers from the
# pinned snapshot, from the tracked sources its recipes read (git ls-files: no untracked or
# built file) and the kernel's interface headers; the policy and the product check travel with
# them. None of it enters the image. The kernel, its modules and its boot files are not built
# here: they come from the kernel build (kernel/README.md) and are checked above and by
# tools/preview-kernels.py below.
mkdir -p "$PAYLOAD/src/linux/include/uapi/linux"
git ls-files -z services desktop/helper desktop/prompt image/programs.sh \
    image/programs.policy image/product_ai_check.py image/firstboot.rs image/ai_setup.rs \
    image/ai_setup_peer.c image/ai_setup_client.c tests/way-audit/verify |
    xargs -0 cp --parents -t "$PAYLOAD/src"
for h in way way_consent lsm landlock; do
    cp "$WL_KERNEL_SRC/include/uapi/linux/$h.h" "$PAYLOAD/src/linux/include/uapi/linux/"
done
cp image/guest-build.sh "$PAYLOAD/guest-build.sh"
build_files='src guest-build.sh'
cp desktop/prompt/card.js desktop/prompt/no-card.js desktop/prompt/session-control \
    desktop/prompt/restore-session desktop/prompt/kiosk-session \
    desktop/prompt/way-prompt-kiosk.service desktop/prompt/way-sak-kiosk.service \
    desktop/prompt/way-sak.service desktop/prompt/way-phrase.service "$PAYLOAD/prompt/"
# The Debian base: its own lists (image/packages/debian/), the common package step with the
# base's sources (packages/debian.py over packages/guest.py), its two archives at the pinned
# snapshot (tools/instance/debian/archive-pins, read by tools/instance/base.sh).
. tools/instance/base.sh
cp image/packages/guest.py image/packages/debian/debian.py image/packages/debian/preview.list \
    image/packages/debian/refused.list image/packages/debian/held.list image/packages/debian/own.list \
    "$PAYLOAD/packages/"
printf 'standard\n' > "$PAYLOAD/packages/kind"
printf 'WL_ARCHIVE_URL="%s"\nWL_ARCHIVE_SNAPSHOT="%s"\nWL_ARCHIVE_SUITES="%s"\nWL_ARCHIVE_COMPONENTS="%s"\nWL_ARCHIVE_SECURITY_URL="%s"\nWL_ARCHIVE_SECURITY_SUITES="%s"\n' \
    "$WL_ARCHIVE_URL" "$WL_ARCHIVE_SNAPSHOT" "$WL_ARCHIVE_SUITES" "$WL_ARCHIVE_COMPONENTS" \
    "$WL_ARCHIVE_SECURITY_URL" "$WL_ARCHIVE_SECURITY_SUITES" > "$PAYLOAD/packages/archive.env"
# The desktop extension: its tracked files only (git ls-files), never the folder as it lies, which
# may hold files of this machine; on Debian the staging check refuses any other member.
(cd desktop && git ls-files -z extension | xargs -0 cp --parents -t "$PAYLOAD")
(cd image && git ls-files -z guest | xargs -0 cp --parents -t "$PAYLOAD")
cp image/debian/THIRD-PARTY-NOTICES.tsv "$PAYLOAD/guest/"
# The Debian base's own boot purge and APT pin (Debian's kernel and loader package names).
cp image/debian/boot-purge.sh image/debian/way-boot.pref \
    image/debian/ratelimit-window image/debian/way-ratelimit-window.service "$PAYLOAD/guest/"
cp image/49-way-ai-setup.rules image/org.waylinux.ai-setup.policy "$PAYLOAD/guest/"
cp services/auditlog/way-auditlog.service services/auditlog/way-auditlog.sysusers \
    services/auditlog/70-way-auditlog.rules "$PAYLOAD/guest/"
cp services/systemd/way-w1-plane.service services/systemd/way-w1-gate.service "$PAYLOAD/guest/"
cp tools/instance/payloads/way-ask/wayllm-broker.service tools/instance/payloads/way-ask/way-ask.service "$PAYLOAD/guest/"
cp image/debian/builder.sh "$PAYLOAD/test.sh"
cp image/debian/archive.sh "$PAYLOAD/archive.sh"
cp image/archive-excludes "$PAYLOAD/archive-excludes"
# The fresh root (unit B3b): the target disk's layout and its writer, the target-root steps, and
# the file systems' settings as the host's normaliser rebuilds them (image/reproducible.py).
cp image/debian/root.sh image/debian/layout image/disklayout.py image/mke2fs.conf "$PAYLOAD/"
# The normaliser itself, run by the builder on the target disk (the final disk is made in the guest).
mkdir -p "$PAYLOAD/normalise"
cp image/reproducible.py image/compare_ext4.py image/disklayout.py tools/bounded.py "$PAYLOAD/normalise/"
# The file systems' ext4 features (the normaliser's own), by the tool root's Python as above.
toolroot_python image/reproducible.py features > "$PAYLOAD/mke2fs.features" || {
    echo "image/build.sh: the ext4 features could not be read by the tool root's Python" >&2; exit 1; }
printf 'outer_commit=%s\nkernel_commit=%s\n' "$outer_commit" "$kernel_commit" > "$PAYLOAD/kernel/commits"
# The brand: its tracked sources, built into the two packages in the builder guest
# (image/debian/brand.sh, before the package step), at the source date, with this commit as
# their build id; the builder takes the host name from brand/brand.conf.
mkdir "$PAYLOAD/brand" "$PAYLOAD/brand-src"
cp brand/brand.conf "$PAYLOAD/brand/"
git ls-files -z brand | (cd "$WL" && xargs -0 cp --parents -t "$PAYLOAD/brand-src")
(cd "$PAYLOAD/brand-src" && mv brand/* . && rmdir brand)
printf '%s\n' "$outer_commit" > "$PAYLOAD/brand-src/build-id"
cp image/debian/brand.sh "$PAYLOAD/debian-brand.sh"
printf 'debian\n' > "$PAYLOAD/bases"
# The desktop layer's Wayland-only check (and the account file it reads), run on the image.
cp tools/instance/payloads/desktop/wayland-only.sh tools/instance/payloads/desktop/account.sh "$PAYLOAD/"
# The shipped qcow2 is written in the guest (tools/guest-qemu-img.sh), with exactly the tool root's
# [host-run] qemu-utils (tools/guest-qemu-utils.sh).
cp tools/guest-qemu-img.sh "$PAYLOAD/guest-qemu-img.sh"
cp tools/builder-guest.sh tools/builder_guest.py "$PAYLOAD/"
sh tools/guest-qemu-utils.sh > "$PAYLOAD/qemu-utils.version"
printf '#!/bin/sh\nset -eu\ncd /way/payload\nexec sh ./test.sh\n' > "$PAYLOAD/run.sh"
{
    printf 'format=1\n'
    printf 'outer_commit=%s\n' "$outer_commit"
    printf 'kernel_commit=%s\n' "$kernel_commit"
    printf 'kernel_release=%s\n' "$(cat "$PAYLOAD/kernel/kernel.release")"
    printf 'base=desktop\n'
    printf 'dist=debian\n'
    printf 'archive_snapshot=%s\n' "$WL_ARCHIVE_SNAPSHOT"
    (cd "$PAYLOAD" && sha256sum kernel/bzImage kernel/config kernel/source-date-epoch kernel/repro-ids bin/* guest/* prompt/* brand/* archive.sh archive-excludes test.sh)
    # shellcheck disable=SC2086  # two names
    (cd "$PAYLOAD" && find packages $build_files -type f | LC_ALL=C sort | xargs sha256sum)
    (cd "$PAYLOAD" && sha256sum wayland-only.sh account.sh root.sh layout disklayout.py mke2fs.conf mke2fs.features kernel/commits normalise/* guest-qemu-img.sh builder-guest.sh builder_guest.py qemu-utils.version)
    (cd "$PAYLOAD" && find brand-src debian-brand.sh -type f | LC_ALL=C sort | xargs sha256sum)
} > "$PAYLOAD/manifest"
python3 image/product_ai_check.py "$PAYLOAD"
# The staging check on Debian (image/packages/check.py --payload): no staged file begins as an ELF
# object or an object archive (the kernel image is neither; it does not look inside a tar, a
# compressed file or a script), no link or special file is staged, and the extension folder holds
# exactly its tracked files.
toolroot_python image/packages/check.py --payload "$PAYLOAD"
[ "${1:-}" != --stage-only ] || { echo "way-image: staged $PAYLOAD"; exit 0; }
name=way-image-builder-$(date +%Y%m%d-%H%M%S)-$$
# The kept builder disk is in the base's folder of prepared disks (tools/instance/base.sh).
builder_dir=$WL/local/build/instance-debian
printf '%s\n' "$builder_dir/$name.qcow2" > "$TMPDIR/active-builder-disk"
# No timer or daily job runs in the builder guest (image/guest/scheduler.sh says why).
# The Debian base: the fresh root (unit B3b). The builder installs the root onto an empty target
# drive of the layout (WL_INSTANCE_TARGET), makes that disk final itself (image/debian/builder.sh,
# finalise_target) and is thrown away; only the target drive is kept. Its results disk holds the
# normaliser's scratch for a while (16 GiB, sparse); its time limit, 1800 s: the in-place builder
# used 65 s of 900, one bootstrap of the list takes 112-183 s (F2), the normaliser's programs at
# most 36.5 s each (round 2's measurements), and the fresh root adds the list's installation.
WL_INSTANCE_NO_SCHEDULER=1 WL_INSTANCE_BASE=base WL_INSTANCE_TARGET="$name" WL_INSTANCE_TARGET_SIZE=12G \
    WL_INSTANCE_RESULTS_SIZE=16384M WL_INSTANCE_NET=1 WL_VM_MEMORY=3072 WL_VM_SECONDS=1800 \
    sh tools/instance/run-instance.sh "$PAYLOAD" | tee "$TMPDIR/build-instance.log"
grep -q '^run-instance: PASS ' "$TMPDIR/build-instance.log"
rm -f "${TMPDIR:?}/active-builder-disk"
results_dir=$(sed -n 's@^run-instance: PASS .*results in \(.*\))$@\1@p' "$TMPDIR/build-instance.log" | tail -1)
case "$results_dir" in "$WL"/local/tmp/*) ;; *) echo 'way-image: invalid builder results folder' >&2; exit 1 ;; esac
# The package step's console proof, the fresh root's own set of required lines (debian-fresh: the
# rechecks of the builder's tools, the bootstrap, and the package step's; no sync, no boot purge,
# which the fresh root does not run).
python3 image/build-console.py debian-fresh "$TMPDIR/build-instance.log" "$results_dir/archive-rechecks.txt"
rm "${WL:?}/local/build/instance-debian/${name:?}.target.qcow2"
# Nothing of the image is written here: the shipped qcow2 is the one the guest wrote (its record,
# checked, and moved into place), and the raw copy the readers below take is read from it and is,
# byte for byte, the disk the guest left (its record, checked).
rm -f "$OUT/way-test.new.qcow2"
toolroot_python image/reproducible.py guest-qcow2 "$results_dir/way-image.qcow2" "$results_dir/way-image.qcow2.sha256" \
    "$PAYLOAD/qemu-utils.version" "$OUT/way-test.new.qcow2" "$TMPDIR/build-instance.log"
toolroot_python image/reproducible.py convert-raw "$OUT/way-test.new.qcow2" "$TMPDIR/canonical.raw"
toolroot_python image/reproducible.py guest-disk "$TMPDIR/canonical.raw" "$results_dir/target-disk.sha256"
old_root_uuid=$(prlimit --core=1:1 -- sed -n 's/^root_uuid=\([0-9a-f-]\{36\}\)$/\1/p' "$results_dir/builder-ids")
[ -n "$old_root_uuid" ] || { echo 'way-image: the builder did not record its identifiers' >&2; exit 1; }
old_boot_uuid=-
# The strict brand check, with the base's rules: only a pass is accepted.
brand_status=0
toolroot_python --site image/brand-check.py --base "$DIST" --json "$TMPDIR/brand-check.json" "$TMPDIR/canonical.raw" || brand_status=$?
case "$DIST:$brand_status" in
debian:0) ;;
*) echo "way-image: the brand check exited $brand_status on the $DIST image" >&2; exit 1 ;;
esac
rm "${TMPDIR:?}/canonical.raw"
qemu-img check "$OUT/way-test.new.qcow2"
toolroot_python image/packages/check.py --base debian "$OUT/way-test.new.qcow2" standard "$PAYLOAD/manifest"
toolroot_python image/reproducible.py scan-expanded "$OUT/way-test.new.qcow2" "$old_root_uuid" "$old_boot_uuid"
# Owner decision 9, judged on the built disk: only our kernel can boot (tools/preview-kernels.py).
toolroot_python --site tools/preview-kernels.py "$OUT/way-test.new.qcow2" --kind grub --pin image/debian/way-boot.pref \
    --release "$(cat "$PAYLOAD/kernel/kernel.release")" --kernel "$PAYLOAD/kernel/bzImage"
mv "${OUT:?}/way-test.new.qcow2" "${OUT:?}/way-test.qcow2"
cp "$PAYLOAD/manifest" "$OUT/manifest"
(cd "$OUT" && sha256sum way-test.qcow2 > way-test.qcow2.sha256)
echo "way-image: built $OUT/way-test.qcow2 (base debian; brand check passed)"

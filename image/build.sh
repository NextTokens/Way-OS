#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Rootless staging; installation and bootloader work happen in the builder guest.
set -eu
WL=$(cd "$(dirname "$0")/.." && pwd)
. "$WL/env.sh"
[ "${WL_INSTANCE_DIST:-debian}" = ubuntu ] || . "$WL/tools/toolroot-path.sh"  # the tool root's qemu-img (and the rest of tools/toolroot-bin) by name, on the Debian base
# The base (tools/instance/base.sh, "Bases" in docs/interfaces/way-instance.md): ubuntu, the
# default, or debian ("The Debian base" in docs/interfaces/way-image.md). Each base has its own
# builder disk, package lists, builder steps, scratch and output; on the default base every
# file this script stages is what it was before the Debian base was added.
DIST=${WL_INSTANCE_DIST:-debian}
case "$DIST" in
ubuntu) scratch_default=$WL/local/tmp/way-image out_default=$WL/local/build/way-image ;;
debian) scratch_default=$WL/local/tmp/way-image-debian out_default=$WL/local/build/way-image-debian ;;
*)
    echo "image/build.sh: WL_INSTANCE_DIST is ubuntu or debian, not $DIST" >&2
    exit 2
    ;;
esac
cd "$WL"
export TMPDIR=${WL_IMAGE_SCRATCH:-$scratch_default}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out image
export WL_KERNEL_OUT
OUT=${WL_IMAGE_OUT:-$out_default}
export WL_IMAGE_OUT=$OUT WL_PEAK_OVERLAY_MARKER=$TMPDIR/active-instance-disks
PAYLOAD=$TMPDIR/builder
repro_cflags=
repro_rustflags=
if [ -n "${HOME:-}" ] && [ "$HOME" != / ]; then
    repro_cflags="-ffile-prefix-map=$HOME=/home/build"
    repro_rustflags="--remap-path-prefix=$HOME=/home/build"
fi
repro_cflags="$repro_cflags -ffile-prefix-map=$WL=/waylinux"
repro_rustflags="$repro_rustflags --remap-path-prefix=$WL=/waylinux"
repro_cflags="$repro_cflags -ffile-prefix-map=$OUT=/build/image"
repro_rustflags="$repro_rustflags --remap-path-prefix=$OUT=/build/image"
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
mkdir -p "$PAYLOAD/bin" "$PAYLOAD/packages" "$OUT/helper" "$PAYLOAD/kernel"
cp "$WL_KERNEL_OUT/arch/x86/boot/bzImage" "$PAYLOAD/kernel/"
cp "$WL_KERNEL_OUT/.config" "$PAYLOAD/kernel/config"
cp "$WL_KERNEL_OUT/System.map" "$PAYLOAD/kernel/"
cp "$WL_KERNEL_OUT/include/config/kernel.release" "$PAYLOAD/kernel/"
git -C "$WL_KERNEL_SRC" show -s --format=%ct HEAD > "$PAYLOAD/kernel/source-date-epoch"
outer_commit=$(git rev-parse HEAD)
kernel_commit=$(git -C "$WL_KERNEL_SRC" rev-parse HEAD)
python3 image/reproducible.py identities "$outer_commit" "$kernel_commit" > "$PAYLOAD/kernel/repro-ids"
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
mkdir -p "$OUT/prompt" "$PAYLOAD/prompt"
if [ "$DIST" = ubuntu ]; then
# The earlier base (it leaves the tree with unit B10): the programs are compiled here and staged.
make -C services BACKEND=kernel OUT="$OUT/w1" KERNEL_SRC="$WL_KERNEL_SRC"
make -C services/auditlog OUT="$OUT/auditlog" KERNEL_SRC="$WL_KERNEL_SRC"
cp "$OUT/auditlog/way-auditlog" "$PAYLOAD/bin/"
cp "$OUT/w1/bin/"* "$PAYLOAD/bin/"
objects=''
for src in desktop/helper/adapter.c services/consent/prompt_rules.c services/compat/way_ipc.c services/compat/way_proc.c services/compat/way_rights_kernel.c; do
    obj=$OUT/helper/$(basename "$src" .c).o
    cc -std=gnu11 -O2 -Wall -Wextra -Werror $repro_cflags -DWAY_KERNEL -I "$OUT/w1/include" -c "$src" -o "$obj"
    objects="$objects $obj"
done
ar rcs "$OUT/helper/libdesktop.a" $objects
rustc --edition=2024 -D warnings -C opt-level=2 -C target-feature=+crt-static $repro_rustflags \
    -L "$OUT/helper" -l static=desktop desktop/helper/main.rs -o "$PAYLOAD/bin/way-desktop-presenter"
cc -shared -fPIC -std=gnu11 -O2 -Wall -Wextra -Werror $repro_cflags \
    -I "$WL/local/toolroot/usr/include" -I "$OUT/w1/include" \
    desktop/prompt/pam_way_rights.c -o "$PAYLOAD/prompt/pam_way_rights.so" \
    -L "$WL/local/toolroot/usr/lib/x86_64-linux-gnu" -Wl,-z,defs -lpam
objects=''
for src in desktop/prompt/adapter.c services/consent/prompt_rules.c services/compat/way_ipc.c services/compat/way_proc.c services/compat/way_rights_kernel.c; do
    obj=$OUT/prompt/$(basename "$src" .c).o
    cc -std=gnu11 -O2 -Wall -Wextra -Werror $repro_cflags -DWAY_KERNEL -I "$OUT/w1/include" -c "$src" -o "$obj"
    objects="$objects $obj"
done
ar rcs "$OUT/prompt/libprompt.a" $objects
rustc --edition=2024 -D warnings -C opt-level=2 -C target-feature=+crt-static $repro_rustflags \
    -L "$OUT/prompt" -l static=prompt desktop/prompt/main.rs -o "$PAYLOAD/bin/way-prompt"
cc -static -std=gnu11 -O2 -Wall -Wextra -Werror $repro_cflags -I "$OUT/w1/include" \
    desktop/prompt/failure.c services/compat/way_audit_kernel.c -o "$PAYLOAD/bin/way-prompt-failure"
cc -std=gnu11 -O2 -fPIC -shared -nostdlib -Wall -Wextra -Werror $repro_cflags \
    -Wl,-z,defs -Wl,-z,relro,-z,now desktop/prompt/no_xwayland.c -o "$PAYLOAD/bin/no-xwayland.so"
rustc --edition=2024 -D warnings -C opt-level=2 -C target-feature=+crt-static $repro_rustflags \
    desktop/prompt/attention.rs -o "$PAYLOAD/bin/way-sak-listener"
cc -std=gnu11 -O2 -Wall -Wextra -Werror $repro_cflags -I "$WL/local/toolroot/usr/include" \
    desktop/prompt/phrase.c -Wl,-l:libpam.so.0 -o "$PAYLOAD/bin/way-phrase"
rustc --edition=2024 -D warnings -C opt-level=2 -C target-feature=+crt-static $repro_rustflags \
    image/firstboot.rs -o "$PAYLOAD/bin/way-firstboot"
cc -std=gnu11 -O2 -Wall -Wextra -Werror $repro_cflags -I "$OUT/w1/include" \
    -c services/compat/way_audit_kernel.c -o "$OUT/helper/ai_setup_audit.o"
cc -std=gnu11 -O2 -Wall -Wextra -Werror $repro_cflags -I "$OUT/w1/include" \
    -c image/ai_setup_peer.c -o "$OUT/helper/ai_setup_peer.o"
rustc --edition=2024 -D warnings -C opt-level=2 -C target-feature=+crt-static $repro_rustflags \
    -C link-arg="$OUT/helper/ai_setup_audit.o" -C link-arg="$OUT/helper/ai_setup_peer.o" \
    image/ai_setup.rs -o "$PAYLOAD/bin/way-ai-setup"
cc -static -std=gnu11 -O2 -Wall -Wextra -Werror $repro_cflags \
    image/ai_setup_client.c -o "$PAYLOAD/bin/way-ai-setup-client"
cc -static -O2 -D_GNU_SOURCE -Wall -Wextra -Werror $repro_cflags -I "$OUT/w1/include" \
    -o "$PAYLOAD/bin/way-audit-verify" tests/way-audit/verify/*.c
# Nothing of the build machine's own system goes into an image. The Ask programs link
# libcurl, so their sources are staged and the builder guest compiles and links them
# against the image's libraries (image/ask-build.sh); image/packages/check.py fails the
# build if any program file of the image is neither a package's nor this project's.
mkdir "$PAYLOAD/ask-src"
git ls-files -z services/broker services/ask services/compat | xargs -0 cp --parents -t "$PAYLOAD/ask-src"
cp image/ask-build.sh "$PAYLOAD/ask-build.sh"
# The product check of the built Ask programs runs in the guest (image/ask-build.sh); it carries
# the markers it refuses, so it travels with the sources, which never enter the image.
cp image/product_ai_check.py "$PAYLOAD/ask-src/product_ai_check.py"
build_files='ask-src ask-build.sh'
else
# Debian: no program is staged built. Every program of image/programs.policy the image carries
# is compiled in the builder guest by image/guest-build.sh, with Debian's compilers from the
# pinned snapshot, from the tracked sources its recipes read (git ls-files: no untracked or
# built file) and the kernel's interface headers; the policy and the product check travel with
# them. None of it enters the image. The kernel, its modules and its boot files are not built
# here: they come from the kernel build (kernel/README.md) and are checked above and by
# tools/preview-kernels.py below.
mkdir -p "$PAYLOAD/src/linux/include/uapi/linux"
git ls-files -z services desktop/build.sh desktop/helper desktop/prompt image/programs.sh \
    image/programs.policy image/product_ai_check.py image/firstboot.rs image/ai_setup.rs \
    image/ai_setup_peer.c image/ai_setup_client.c tests/way-audit/verify |
    xargs -0 cp --parents -t "$PAYLOAD/src"
for h in way way_consent lsm landlock; do
    cp "$WL_KERNEL_SRC/include/uapi/linux/$h.h" "$PAYLOAD/src/linux/include/uapi/linux/"
done
cp image/guest-build.sh "$PAYLOAD/guest-build.sh"
build_files='src guest-build.sh'
fi
cp desktop/prompt/card.js desktop/prompt/no-card.js desktop/prompt/session-control \
    desktop/prompt/restore-session desktop/prompt/kiosk-session \
    desktop/prompt/way-prompt-kiosk.service desktop/prompt/way-sak-kiosk.service \
    desktop/prompt/way-sak.service desktop/prompt/way-phrase.service "$PAYLOAD/prompt/"
if [ "$DIST" = ubuntu ]; then
. tools/instance/image.env
cp image/packages/guest.py image/packages/preview.list image/packages/refused.list \
    image/packages/held.list image/packages/own.list "$PAYLOAD/packages/"
# The Secure Boot build writes uefi here (image/secureboot/build.sh).
printf 'standard\n' > "$PAYLOAD/packages/kind"
printf 'WL_ARCHIVE_URL="%s"\nWL_ARCHIVE_SNAPSHOT="%s"\nWL_ARCHIVE_SUITES="%s"\nWL_ARCHIVE_COMPONENTS="%s"\n' \
    "$WL_ARCHIVE_URL" "$WL_ARCHIVE_SNAPSHOT" "$WL_ARCHIVE_SUITES" "$WL_ARCHIVE_COMPONENTS" \
    > "$PAYLOAD/packages/archive.env"
else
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
fi
# The desktop extension: its tracked files only (git ls-files), never the folder as it lies, which
# may hold files of this machine; on Debian the staging check refuses any other member.
(cd desktop && git ls-files -z extension | xargs -0 cp --parents -t "$PAYLOAD")
cp -R image/guest "$PAYLOAD/"
# The Debian base's own boot purge and APT pin (Debian's kernel and loader package names).
[ "$DIST" = ubuntu ] || cp image/debian/boot-purge.sh image/debian/way-boot.pref \
    image/debian/ratelimit-window image/debian/way-ratelimit-window.service "$PAYLOAD/guest/"
cp image/49-way-ai-setup.rules image/org.waylinux.ai-setup.policy "$PAYLOAD/guest/"
cp services/auditlog/way-auditlog.service services/auditlog/way-auditlog.sysusers \
    services/auditlog/70-way-auditlog.rules "$PAYLOAD/guest/"
cp services/systemd/way-w1-plane.service services/systemd/way-w1-gate.service "$PAYLOAD/guest/"
cp tools/instance/payloads/way-ask/wayllm-broker.service tools/instance/payloads/way-ask/way-ask.service "$PAYLOAD/guest/"
if [ "$DIST" = ubuntu ]; then
cp image/builder.sh "$PAYLOAD/test.sh"
cp image/archive.sh "$PAYLOAD/archive.sh"
cp image/archive-excludes "$PAYLOAD/archive-excludes"
sh image/brand-stage.sh "$PAYLOAD"
else
cp image/debian/builder.sh "$PAYLOAD/test.sh"
cp image/debian/archive.sh "$PAYLOAD/archive.sh"
cp image/archive-excludes "$PAYLOAD/archive-excludes"
# The fresh root (unit B3b): the target disk's layout and its writer, the target-root steps, and
# the file systems' settings as the host's normaliser rebuilds them (image/reproducible.py).
cp image/debian/root.sh image/debian/layout image/disklayout.py image/mke2fs.conf "$PAYLOAD/"
# The normaliser itself, run by the builder on the target disk (the final disk is made in the guest).
mkdir -p "$PAYLOAD/normalise"
cp image/reproducible.py image/compare_ext4.py image/disklayout.py tools/bounded.py "$PAYLOAD/normalise/"
python3 -c 'import sys; sys.path.insert(0, "image"); import reproducible; print(reproducible.FEATURES)' > "$PAYLOAD/mke2fs.features"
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
fi
printf '#!/bin/sh\nset -eu\ncd /way/payload\nexec sh ./test.sh\n' > "$PAYLOAD/run.sh"
{
    printf 'format=1\n'
    printf 'outer_commit=%s\n' "$outer_commit"
    printf 'kernel_commit=%s\n' "$kernel_commit"
    printf 'kernel_release=%s\n' "$(cat "$PAYLOAD/kernel/kernel.release")"
    printf 'base=desktop\n'
    [ "$DIST" = ubuntu ] || printf 'dist=%s\n' "$DIST"
    printf 'archive_snapshot=%s\n' "$WL_ARCHIVE_SNAPSHOT"
    (cd "$PAYLOAD" && sha256sum kernel/bzImage kernel/config kernel/source-date-epoch kernel/repro-ids bin/* guest/* prompt/* brand/* archive.sh archive-excludes test.sh)
    # shellcheck disable=SC2086  # two names
    (cd "$PAYLOAD" && find packages $build_files -type f | LC_ALL=C sort | xargs sha256sum)
    [ "$DIST" = ubuntu ] || (cd "$PAYLOAD" && sha256sum wayland-only.sh account.sh root.sh layout disklayout.py mke2fs.conf mke2fs.features kernel/commits normalise/*)
    [ "$DIST" = ubuntu ] || (cd "$PAYLOAD" && find brand-src debian-brand.sh -type f | LC_ALL=C sort | xargs sha256sum)
} > "$PAYLOAD/manifest"
python3 image/product_ai_check.py "$PAYLOAD"
# The staging check on Debian (image/packages/check.py --payload): no staged file begins as an ELF
# object or an object archive (the kernel image is neither; it does not look inside a tar, a
# compressed file or a script), no link or special file is staged, and the extension folder holds
# exactly its tracked files.
[ "$DIST" = ubuntu ] || python3 -I image/packages/check.py --payload "$PAYLOAD"
[ "${1:-}" != --stage-only ] || { echo "way-image: staged $PAYLOAD"; exit 0; }
name=way-image-builder-$(date +%Y%m%d-%H%M%S)-$$
# The kept builder disk is in the base's folder of prepared disks (tools/instance/base.sh).
builder_dir=$WL/local/build/instance
[ "$DIST" = ubuntu ] || builder_dir=$WL/local/build/instance-debian
printf '%s\n' "$builder_dir/$name.qcow2" > "$TMPDIR/active-builder-disk"
# No timer or daily job runs in the builder guest (image/guest/scheduler.sh says why).
if [ "$DIST" = ubuntu ]; then
WL_INSTANCE_NO_SCHEDULER=1 WL_INSTANCE_BASE=desktop WL_INSTANCE_COMMIT="$name" WL_INSTANCE_RESULTS_SIZE=4096M WL_INSTANCE_NET=1 WL_VM_MEMORY=3072 WL_VM_SECONDS=900 \
    sh tools/instance/run-instance.sh "$PAYLOAD" | sh tools/copy-stream.sh "$TMPDIR/build-instance.log"
# run-instance is the authority; a pipeline alone must not hide its failure.
grep -q '^run-instance: PASS ' "$TMPDIR/build-instance.log"
results_dir=$(sed -n 's@^run-instance: PASS .*results in \(.*\))$@\1@p' "$TMPDIR/build-instance.log" | tail -1)
case "$results_dir" in "$WL"/local/tmp/*) ;; *) echo 'way-image: invalid builder results folder' >&2; exit 1 ;; esac
python3 image/build-console.py "$DIST" "$TMPDIR/build-instance.log" "$results_dir/archive-rechecks.txt"
python3 image/reproducible.py convert-raw "$builder_dir/$name.qcow2" "$TMPDIR/image.raw"
if [ "$DIST" = ubuntu ]; then
    rm "${WL:?}/local/build/instance/${name:?}.qcow2"
else
    rm "${WL:?}/local/build/instance-debian/${name:?}.qcow2"
fi
rm -f "${TMPDIR:?}/active-builder-disk"
# The Debian base's disk has no boot partition: /boot is in its root file system.
if [ "$DIST" = ubuntu ]; then
    set -- $(python3 image/reproducible.py uuids "$TMPDIR/image.raw")
else
    set -- $(python3 image/reproducible.py uuids "$TMPDIR/image.raw" --no-boot)
fi
old_root_uuid=$1 old_boot_uuid=$2
boot_archive=$results_dir/boot.tar.gz
[ "$DIST" = ubuntu ] || boot_archive=-
[ -f "$results_dir/root.tar.gz" ] && { [ "$boot_archive" = - ] || [ -f "$boot_archive" ]; } || {
    echo 'way-image: deterministic archives missing' >&2; exit 1;
}
python3 image/reproducible.py normalize "$TMPDIR/image.raw" \
    "$results_dir/root.tar.gz" "$boot_archive" \
    "$TMPDIR/canonical.raw" "$(cat "$PAYLOAD/kernel/source-date-epoch")" "$outer_commit" "$kernel_commit" \
    "$PAYLOAD/archive-excludes"
rm -f "${TMPDIR:?}/image.raw"
else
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
python3 image/reproducible.py convert-raw "$builder_dir/$name.target.qcow2" "$TMPDIR/canonical.raw"
rm "${WL:?}/local/build/instance-debian/${name:?}.target.qcow2"
# Nothing of the disk is written here: it is the one the guest left (its record, checked), and
# only its container changes (qcow2 to raw for the readers, raw to qcow2 for the image).
python3 image/reproducible.py guest-disk "$TMPDIR/canonical.raw" "$results_dir/target-disk.sha256"
old_root_uuid=$(prlimit --core=1:1 -- sed -n 's/^root_uuid=\([0-9a-f-]\{36\}\)$/\1/p' "$results_dir/builder-ids")
[ -n "$old_root_uuid" ] || { echo 'way-image: the builder did not record its identifiers' >&2; exit 1; }
old_boot_uuid=-
fi
# The strict brand check, with the base's rules: only a pass is accepted.
brand_status=0
python3 image/brand-check.py --base "$DIST" --json "$TMPDIR/brand-check.json" "$TMPDIR/canonical.raw" || brand_status=$?
case "$DIST:$brand_status" in
ubuntu:0|debian:0) ;;
*) echo "way-image: the brand check exited $brand_status on the $DIST image" >&2; exit 1 ;;
esac
qemu-img convert -O qcow2 -S 4k "$TMPDIR/canonical.raw" "$OUT/way-test.new.qcow2"
rm "${TMPDIR:?}/canonical.raw"
qemu-img check "$OUT/way-test.new.qcow2"
if [ "$DIST" = ubuntu ]; then
python3 image/packages/check.py "$OUT/way-test.new.qcow2" standard "$PAYLOAD/manifest"
else
python3 image/packages/check.py --base debian "$OUT/way-test.new.qcow2" standard "$PAYLOAD/manifest"
fi
python3 image/reproducible.py scan-expanded "$OUT/way-test.new.qcow2" "$old_root_uuid" "$old_boot_uuid"
# Owner decision 9, judged on the built disk: only our kernel can boot (tools/preview-kernels.py).
if [ "$DIST" = ubuntu ]; then
python3 tools/preview-kernels.py "$OUT/way-test.new.qcow2" --kind grub --pin image/guest/way-boot.pref \
    --release "$(cat "$PAYLOAD/kernel/kernel.release")" --kernel "$PAYLOAD/kernel/bzImage"
else
python3 tools/preview-kernels.py "$OUT/way-test.new.qcow2" --kind grub --pin image/debian/way-boot.pref \
    --release "$(cat "$PAYLOAD/kernel/kernel.release")" --kernel "$PAYLOAD/kernel/bzImage"
fi
mv "${OUT:?}/way-test.new.qcow2" "${OUT:?}/way-test.qcow2"
cp "$PAYLOAD/manifest" "$OUT/manifest"
(cd "$OUT" && sha256sum way-test.qcow2 > way-test.qcow2.sha256)
if [ "$DIST" = ubuntu ]; then
    echo "way-image: built $OUT/way-test.qcow2"
else
    echo "way-image: built $OUT/way-test.qcow2 (base debian; brand check passed)"
fi

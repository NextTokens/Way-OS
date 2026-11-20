#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Rootless staging; installation and bootloader work happen in the builder guest.
set -eu
WL=$(cd "$(dirname "$0")/.." && pwd)
# The default base only (tools/instance/base.sh, "Bases" in docs/interfaces/way-instance.md):
# its builder disk, package lists (image/packages/), sources file and keyring are that base's.
[ "${WL_INSTANCE_DIST:-ubuntu}" = ubuntu ] || {
    echo "image/build.sh: builds on the default base only, not WL_INSTANCE_DIST=$WL_INSTANCE_DIST" >&2
    exit 2
}
cd "$WL"
export TMPDIR=${WL_IMAGE_SCRATCH:-$WL/local/tmp/way-image}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out image
export WL_KERNEL_OUT
OUT=${WL_IMAGE_OUT:-$WL/local/build/way-image}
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
if grep -Eq '^CONFIG_INPUT_UINPUT=[ym]$' "$WL_KERNEL_OUT/.config"; then
    echo 'way-image: refusing test-only uinput driver' >&2; exit 1
fi
if grep -Eq '^CONFIG_(WAY_|SECURITY_WAY).*TEST.*=[ym]$' "$WL_KERNEL_OUT/.config"; then
    echo 'way-image: refusing a test kernel' >&2; exit 1
fi
# Sample modules and KUnit are test code: kernel/configs/way-product.config leaves them out.
if grep -Eq '^CONFIG_(SAMPLES|KUNIT)=[ym]$' "$WL_KERNEL_OUT/.config"; then
    echo 'way-image: refusing a kernel with sample or KUnit code' >&2; exit 1
fi
rm -rf "${PAYLOAD:?}"
mkdir -p "$PAYLOAD/bin" "$PAYLOAD/packages" "$PAYLOAD/ask-src" "$OUT/helper" "$PAYLOAD/kernel"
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
if grep -Eq '^CONFIG_INPUT_UINPUT=[ym]$' "$packed_config"; then
    echo 'way-image: refusing packed test-only uinput driver' >&2; exit 1
fi
if grep -Eq '^CONFIG_(WAY_|SECURITY_WAY).*TEST.*=[ym]$' "$packed_config"; then
    echo 'way-image: refusing a packed test kernel' >&2; exit 1
fi
if grep -Eq '^CONFIG_(SAMPLES|KUNIT)=[ym]$' "$packed_config"; then
    echo 'way-image: refusing a packed kernel with sample or KUnit code' >&2; exit 1
fi
# The check on the artifact (kernel/README.md): every option way-hardening.config and
# way-product.config name, with its value, in the configuration embedded in the kernel packed.
if ! python3 tools/product-kernel.py "$PAYLOAD/kernel/bzImage" 'packed kernel' >&2; then
    echo 'way-image: refusing a packed kernel without the product hardening' >&2; exit 1
fi
if ! cmp -s "$PAYLOAD/kernel/config" "$packed_config"; then
    echo 'way-image: packed kernel configuration differs from build output' >&2; exit 1
fi
make -C services BACKEND=kernel OUT="$OUT/w1" KERNEL_SRC="$WL_KERNEL_SRC"
make -C services/auditlog OUT="$OUT/auditlog" KERNEL_SRC="$WL_KERNEL_SRC"
cp "$OUT/auditlog/way-auditlog" "$PAYLOAD/bin/"
cp "$OUT/w1/bin/"* "$PAYLOAD/bin/"
cp services/tools/way-agent-run "$PAYLOAD/bin/"
objects=''
for src in desktop/helper/adapter.c services/consent/prompt_rules.c services/compat/way_ipc.c services/compat/way_proc.c services/compat/way_rights_kernel.c; do
    obj=$OUT/helper/$(basename "$src" .c).o
    cc -std=gnu11 -O2 -Wall -Wextra -Werror $repro_cflags -DWAY_KERNEL -I "$OUT/w1/include" -c "$src" -o "$obj"
    objects="$objects $obj"
done
ar rcs "$OUT/helper/libdesktop.a" $objects
rustc --edition=2024 -D warnings -C opt-level=2 -C target-feature=+crt-static $repro_rustflags \
    -L "$OUT/helper" -l static=desktop desktop/helper/main.rs -o "$PAYLOAD/bin/way-desktop-presenter"
mkdir -p "$OUT/prompt" "$PAYLOAD/prompt"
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
cp desktop/prompt/card.js desktop/prompt/no-card.js desktop/prompt/session-control \
    desktop/prompt/restore-session desktop/prompt/kiosk-session \
    desktop/prompt/way-prompt-kiosk.service desktop/prompt/way-sak-kiosk.service \
    desktop/prompt/way-sak.service desktop/prompt/way-phrase.service "$PAYLOAD/prompt/"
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
git ls-files -z services/broker services/ask services/compat | xargs -0 cp --parents -t "$PAYLOAD/ask-src"
cp image/ask-build.sh "$PAYLOAD/ask-build.sh"
# The product check of the built Ask programs runs in the guest (image/ask-build.sh); it carries
# the markers it refuses, so it travels with the sources, which never enter the image.
cp image/product_ai_check.py "$PAYLOAD/ask-src/product_ai_check.py"
. tools/instance/image.env
cp image/packages/guest.py image/packages/preview.list image/packages/refused.list \
    image/packages/held.list image/packages/own.list "$PAYLOAD/packages/"
# The Secure Boot build writes uefi here (image/secureboot/build.sh).
printf 'standard\n' > "$PAYLOAD/packages/kind"
printf 'WL_ARCHIVE_URL="%s"\nWL_ARCHIVE_SNAPSHOT="%s"\nWL_ARCHIVE_SUITES="%s"\nWL_ARCHIVE_COMPONENTS="%s"\n' \
    "$WL_ARCHIVE_URL" "$WL_ARCHIVE_SNAPSHOT" "$WL_ARCHIVE_SUITES" "$WL_ARCHIVE_COMPONENTS" \
    > "$PAYLOAD/packages/archive.env"
cp -R desktop/extension "$PAYLOAD/"
cp -R image/guest "$PAYLOAD/"
cp image/49-way-ai-setup.rules image/org.waylinux.ai-setup.policy "$PAYLOAD/guest/"
cp services/auditlog/way-auditlog.service services/auditlog/way-auditlog.sysusers \
    services/auditlog/70-way-auditlog.rules "$PAYLOAD/guest/"
cp services/systemd/way-w1-plane.service services/systemd/way-w1-gate.service "$PAYLOAD/guest/"
cp tools/instance/payloads/way-ask/wayllm-broker.service tools/instance/payloads/way-ask/way-ask.service "$PAYLOAD/guest/"
cp image/builder.sh "$PAYLOAD/test.sh"
cp image/archive.sh "$PAYLOAD/archive.sh"
cp image/archive-excludes "$PAYLOAD/archive-excludes"
sh image/brand-stage.sh "$PAYLOAD"
printf '#!/bin/sh\nset -eu\ncd /way/payload\nexec sh ./test.sh\n' > "$PAYLOAD/run.sh"
{
    printf 'format=1\n'
    printf 'outer_commit=%s\n' "$outer_commit"
    printf 'kernel_commit=%s\n' "$kernel_commit"
    printf 'kernel_release=%s\n' "$(cat "$PAYLOAD/kernel/kernel.release")"
    printf 'base=desktop\n'
    printf 'archive_snapshot=%s\n' "$WL_ARCHIVE_SNAPSHOT"
    (cd "$PAYLOAD" && sha256sum kernel/bzImage kernel/config kernel/source-date-epoch kernel/repro-ids bin/* guest/* prompt/* brand/* archive.sh archive-excludes test.sh)
    (cd "$PAYLOAD" && find packages ask-src ask-build.sh -type f | LC_ALL=C sort | xargs sha256sum)
} > "$PAYLOAD/manifest"
python3 image/product_ai_check.py "$PAYLOAD"
[ "${1:-}" != --stage-only ] || { echo "way-image: staged $PAYLOAD"; exit 0; }
name=way-image-builder-$(date +%Y%m%d-%H%M%S)-$$
printf '%s\n' "$WL/local/build/instance/$name.qcow2" > "$TMPDIR/active-builder-disk"
WL_INSTANCE_BASE=desktop WL_INSTANCE_COMMIT="$name" WL_INSTANCE_RESULTS_SIZE=4096M WL_INSTANCE_NET=1 WL_VM_MEMORY=3072 WL_VM_SECONDS=900 \
    sh tools/instance/run-instance.sh "$PAYLOAD" | tee "$TMPDIR/build-instance.log"
# run-instance is the authority; a pipeline alone must not hide its failure.
grep -q '^run-instance: PASS ' "$TMPDIR/build-instance.log"
python3 image/reproducible.py convert-raw "$WL/local/build/instance/$name.qcow2" "$TMPDIR/image.raw"
rm "${WL:?}/local/build/instance/${name:?}.qcow2"
rm -f "${TMPDIR:?}/active-builder-disk"
set -- $(python3 image/reproducible.py uuids "$TMPDIR/image.raw")
old_root_uuid=$1 old_boot_uuid=$2
results_dir=$(sed -n 's@^run-instance: PASS .*results in \(.*\))$@\1@p' "$TMPDIR/build-instance.log" | tail -1)
[ -f "$results_dir/root.tar.gz" ] && [ -f "$results_dir/boot.tar.gz" ] || {
    echo 'way-image: deterministic archives missing' >&2; exit 1;
}
python3 image/reproducible.py normalize "$TMPDIR/image.raw" \
    "$results_dir/root.tar.gz" "$results_dir/boot.tar.gz" \
    "$TMPDIR/canonical.raw" "$(cat "$PAYLOAD/kernel/source-date-epoch")" "$outer_commit" "$kernel_commit" \
    "$PAYLOAD/archive-excludes"
rm -f "${TMPDIR:?}/image.raw"
python3 image/brand-check.py --json "$TMPDIR/brand-check.json" "$TMPDIR/canonical.raw"
qemu-img convert -O qcow2 -S 4k "$TMPDIR/canonical.raw" "$OUT/way-test.new.qcow2"
rm "${TMPDIR:?}/canonical.raw"
qemu-img check "$OUT/way-test.new.qcow2"
python3 image/packages/check.py "$OUT/way-test.new.qcow2" standard "$PAYLOAD/manifest"
python3 image/reproducible.py scan-expanded "$OUT/way-test.new.qcow2" "$old_root_uuid" "$old_boot_uuid"
# Owner decision 9, judged on the built disk: only our kernel can boot (tools/preview-kernels.py).
python3 tools/preview-kernels.py "$OUT/way-test.new.qcow2" --kind grub \
    --release "$(cat "$PAYLOAD/kernel/kernel.release")" --kernel "$PAYLOAD/kernel/bzImage"
mv "${OUT:?}/way-test.new.qcow2" "${OUT:?}/way-test.qcow2"
cp "$PAYLOAD/manifest" "$OUT/manifest"
(cd "$OUT" && sha256sum way-test.qcow2 > way-test.qcow2.sha256)
echo "way-image: built $OUT/way-test.qcow2"

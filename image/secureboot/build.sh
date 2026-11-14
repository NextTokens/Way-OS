#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
export TMPDIR=${WL_SECUREBOOT_SCRATCH:-$WL/local/tmp/way-secureboot} PYTHONDONTWRITEBYTECODE=1
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/.worktrees/way-secureboot}
export WL_KERNEL_OUT=${WL_KERNEL_OUT:-$WL/local/build/kernel-way-secureboot}
export WL_IMAGE_SCRATCH=$TMPDIR WL_IMAGE_OUT=${WL_SECUREBOOT_OUT:-$WL/local/build/way-secureboot}
mkdir -p "$TMPDIR" "$WL_IMAGE_OUT"
exec 7>"$TMPDIR/image.lock"
flock -n 7
sh image/build.sh --stage-only
payload=$TMPDIR/builder
sbsign --key "$TMPDIR/keys/project.key" --cert "$TMPDIR/keys/project.crt" \
    --output "$payload/kernel/signed" "$payload/kernel/bzImage"
mv "$payload/kernel/signed" "$payload/kernel/bzImage"
mv "$payload/test.sh" "$payload/base-builder.sh"
cp image/secureboot/builder.sh "$payload/secureboot-builder.sh"
printf '#!/bin/sh\nset -eu\nsh ./base-builder.sh\nsh ./secureboot-builder.sh\n' > "$payload/test.sh"
{
    printf 'format=1\nouter_commit=%s\nkernel_commit=%s\n' "$(git rev-parse HEAD)" "$(git -C "$WL_KERNEL_SRC" rev-parse HEAD)"
    printf 'kernel_release=%s\nbase=desktop\n' "$(cat "$payload/kernel/kernel.release")"
    (cd "$payload" && sha256sum kernel/bzImage kernel/config bin/* ask/bin/* guest/* prompt/* *builder.sh test.sh)
} > "$payload/manifest"
name=way-secureboot-builder-$(date +%Y%m%d-%H%M%S)-$$
WL_INSTANCE_BASE=desktop WL_INSTANCE_COMMIT="$name" WL_INSTANCE_NET=1 WL_VM_MEMORY=3072 WL_VM_SECONDS=900 \
    sh tools/instance/run-instance.sh "$payload" > "$TMPDIR/build-instance.log" 2>&1 || {
        cat "$TMPDIR/build-instance.log"; exit 1;
    }
cat "$TMPDIR/build-instance.log"
qemu-img convert -O raw "$WL/local/build/instance/$name.qcow2" "$TMPDIR/image.raw"
python3 image/secureboot/sign-disk.py "$TMPDIR/image.raw"
qemu-img convert -O qcow2 "$TMPDIR/image.raw" "$WL_IMAGE_OUT/way-test.new.qcow2"
qemu-img check "$WL_IMAGE_OUT/way-test.new.qcow2"
mv "$WL_IMAGE_OUT/way-test.new.qcow2" "$WL_IMAGE_OUT/way-test.qcow2"
rm "$TMPDIR/image.raw"
cp "$payload/manifest" "$WL_IMAGE_OUT/manifest"
for name in pk kek project; do
    openssl x509 -in "$TMPDIR/keys/$name.crt" -noout -subject -fingerprint -sha256
done > "$WL_IMAGE_OUT/public-key-fingerprints"
(cd "$WL_IMAGE_OUT" && sha256sum way-test.qcow2 > way-test.qcow2.sha256)
echo "way-secureboot: built $WL_IMAGE_OUT/way-test.qcow2"

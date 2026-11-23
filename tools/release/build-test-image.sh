#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build only against private test keys and private virtual firmware files.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
. tools/release/common.sh
export WL_INSTANCE_RESULTS_SIZE=4096M
export WL_JOBS=${WL_JOBS:-8}
release=$WL_SECUREBOOT_SCRATCH/release
gate=$WL_SECUREBOOT_SCRATCH/gate
tool="python3 tools/release/release.py"
# The base the image is built on (image/secureboot/build.sh dispatches by it; unset is Debian): the
# brand check judges with that base's rules and the kernel check takes that base's pin.
DIST=${WL_INSTANCE_DIST:-debian}
case "$DIST" in
debian)
    pin=image/debian/way-boot.pref
    # Owner decision 10: the release kernel is built in the builder guest and its modules signed
    # there (tools/release/build-kernel.sh's guest branch); a host build would sign them here.
    case "${WL_KERNEL_BUILDER:-guest}" in
    guest) export WL_KERNEL_BUILDER=guest ;;
    *) echo "way-release: on Debian the release kernel is built and its modules signed in the builder guest; WL_KERNEL_BUILDER=$WL_KERNEL_BUILDER is refused" >&2
       exit 2 ;;
    esac
    # The release test hierarchy is issued in a builder guest too (tools/release/guest-issue.sh).
    issuer="sh tools/release/guest-issue.sh" ;;
# The earlier base keeps its explicit path: its kernel is built on this machine, by name.
ubuntu) pin=image/guest/way-boot.pref; issuer=$tool
    WL_KERNEL_BUILDER=${WL_KERNEL_BUILDER:-host-development}
    export WL_KERNEL_BUILDER ;;
*) echo "way-release: no release test image for the base WL_INSTANCE_DIST=$DIST (ubuntu or debian)" >&2; exit 2 ;;
esac
release_space
mkdir -p "$WL_SECUREBOOT_SCRATCH" "$WL_SECUREBOOT_OUT" "$WL_KERNEL_OUT" "$gate"
release_key_lifetime
# Lock order: the kernel output, then the Secure Boot keys of the scratch. The release kernel
# is owned (held exclusively) for the whole run, because its modules are signed in it below.
. tools/kernel-out.sh
kernel_own
# A guest build boots the builder guest with WL_KERNEL_GUEST_BOOT, a kernel output the runner
# holds; kernel outputs are held before the keys. Unset, it is the pinned Debian image's own
# kernel (tools/instance/debian/image-kernel.sh), as tools/build-kernel-guest.sh takes it.
if [ "${WL_KERNEL_BUILDER:-guest}" = guest ] && [ -z "${WL_KERNEL_GUEST_BOOT:-}" ]; then
    WL_KERNEL_GUEST_BOOT=$(sh tools/instance/debian/image-kernel.sh)
    export WL_KERNEL_GUEST_BOOT
fi
[ "${WL_KERNEL_BUILDER:-guest}" != guest ] || kernel_hold "${WL_KERNEL_GUEST_BOOT:?WL_KERNEL_GUEST_BOOT names the kernel the builder guest boots}"
. image/secureboot/keys.sh
secureboot_keys
# Made under keys.lock held exclusively, keys-complete last: no step enters a half-made hierarchy.
# A scratch whose keys were retired is not resumed: its hierarchy is removed there, under the
# same lock, a new one starts, and everything the old one signed is rebuilt and signed again below.
# shellcheck disable=SC2086
release_create_keys $issuer
# The keys of prepare.sh are still this scratch's (nothing retired them while the lock changed).
secureboot_keys_complete "$WL_SECUREBOOT_SCRATCH" || {
    echo 'way-release: the Secure Boot keys of the scratch changed while its hierarchy was made' >&2
    exit 1
}
# The release variant (kernel/variants.conf): its build script gives Kbuild the module
# certificate only and has the gate sign every module (tools/release/build-kernel.sh).
release_space
WL_KERNEL_OUT=$(sh tools/kernel-variant.sh --into "$WL_KERNEL_OUT" release)
export WL_KERNEL_OUT
# The image builder signs only with its own disposable staging identity. Its
# signatures are replaced after the release signer checks each input manifest.
$tool check-project-key "$release" "$WL_SECUREBOOT_SCRATCH/keys/project.key"
release_space
sh image/secureboot/build.sh
SOURCE_DATE_EPOCH=$(cat "$WL_SECUREBOOT_SCRATCH/builder/kernel/source-date-epoch")
export SOURCE_DATE_EPOCH
release_space
rm -f "$WL_SECUREBOOT_OUT/way-release.qcow2"
if [ "$DIST" = debian ]; then
    # Owner decision 10: no signing or finalising step on this machine. The gate's approval of the
    # guest-signed modules, the release image re-signed through the gate and the release firmware
    # variables are made in a builder guest (tools/release/guest-release-run.sh); this machine
    # stages, checks and copies.
    sh tools/release/guest-release-run.sh
else
    python3 "$WL_SECUREBOOT_SCRATCH/tools/usr/bin/virt-fw-vars" \
        -i "$WL_SECUREBOOT_SCRATCH/firmware/blank.fd" \
        --set-pk 9ee20b23-c64d-4cdb-a0b1-6db8c8510aad "$WL_SECUREBOOT_SCRATCH/keys/pk.crt" \
        --add-kek 9ee20b23-c64d-4cdb-a0b1-6db8c8510aad "$WL_SECUREBOOT_SCRATCH/keys/kek.crt" \
        --add-db 9ee20b23-c64d-4cdb-a0b1-6db8c8510aad "$release/boot.crt" \
        --add-db 9ee20b23-c64d-4cdb-a0b1-6db8c8510aad "$release/kernel.crt" \
        --add-db 9ee20b23-c64d-4cdb-a0b1-6db8c8510aad "$release/kernel-next.crt" \
        $(sh image/secureboot/boot-entries.sh) \
        --sb -o "$WL_SECUREBOOT_SCRATCH/firmware/enrolled.fd.new"
    # Moved into place: the keys of this scratch are held shared, and a reader sees one or the other.
    mv "$WL_SECUREBOOT_SCRATCH/firmware/enrolled.fd.new" "$WL_SECUREBOOT_SCRATCH/firmware/enrolled.fd"
    python3 tools/release/resign-image.py "$WL_SECUREBOOT_OUT/way-test.qcow2" \
        "$release" "$WL_SECUREBOOT_OUT/way-release.qcow2"
fi
# The preview profile: no vendor anchor, no variable file that enrols a vendor is read.
sh tools/release/audit.sh
# Owner decision 9 on the release disk: only the release kernel, in the gate-signed form, can boot.
python3 tools/preview-kernels.py "$WL_SECUREBOOT_OUT/way-release.qcow2" --kind uki --pin "$pin" \
    --release "$(cat "$WL_SECUREBOOT_SCRATCH/builder/kernel/kernel.release")" \
    --kernel "$WL_SECUREBOOT_SCRATCH/gate/vmlinuz.signed.efi"
TMPDIR=$WL_SECUREBOOT_SCRATCH python3 image/brand-check.py --base "$DIST" "$WL_SECUREBOOT_OUT/way-release.qcow2"
# The output folder describes the release image only: the staging image, its
# hash, its manifest of staging-signed inputs and its key fingerprints go.
{
    grep -E '^(format|outer_commit|kernel_commit|kernel_release|base|archive_snapshot)=' "$WL_SECUREBOOT_OUT/manifest"
    printf 'source_date_epoch=%s\nimage=way-release.qcow2\n' "$SOURCE_DATE_EPOCH"
} > "$WL_SECUREBOOT_SCRATCH/release.manifest"
rm -f "$WL_SECUREBOOT_OUT/way-test.qcow2" "$WL_SECUREBOOT_OUT/way-test.qcow2.sha256" \
    "$WL_SECUREBOOT_OUT/manifest" "$WL_SECUREBOOT_OUT/public-key-fingerprints"
mv "$WL_SECUREBOOT_SCRATCH/release.manifest" "$WL_SECUREBOOT_OUT/manifest"
for name in root approval boot kernel kernel-next module model; do
    openssl x509 -in "$release/$name.crt" -noout -subject -fingerprint -sha256
done > "$WL_SECUREBOOT_OUT/public-key-fingerprints"
(cd "$WL_SECUREBOOT_OUT" && sha256sum way-release.qcow2 > way-release.qcow2.sha256)
echo 'way-releasekeys: test image signed with separate boot and kernel subkeys'

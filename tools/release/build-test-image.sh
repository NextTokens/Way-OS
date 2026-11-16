#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build only against private test keys and private virtual firmware files.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
. tools/release/common.sh
export WL_INSTANCE_RESULTS_SIZE=4096M
export WL_JOBS=8
release=$WL_SECUREBOOT_SCRATCH/release
gate=$WL_SECUREBOOT_SCRATCH/gate
tool="python3 tools/release/release.py"
release_space
mkdir -p "$WL_SECUREBOOT_SCRATCH" "$WL_SECUREBOOT_OUT" "$WL_KERNEL_OUT" "$gate"
release_key_lifetime
# A scratch whose keys were retired is not resumed: a new hierarchy starts in it,
# and everything the old one signed is rebuilt and signed again below.
if [ -d "$release" ] && [ ! -e "$release/root.key" ]; then
    echo 'way-release: the test keys of this scratch were retired; starting a new hierarchy in it' >&2
    rm -f "$release"/*.crt
    rmdir "$release"
fi
sh image/secureboot/prepare.sh
[ -e "$release/root.key" ] || $tool init "$release"
[ -e "$release/kernel-next.key" ] || $tool issue "$release" kernel-next
# Kbuild is given the module certificate and nothing else: it builds the public
# half into the kernel and could not sign a module if it were asked to. Modules
# are signed below, by the gate. The file is replaced only when it differs, so
# an unchanged certificate does not relink the kernel.
rm -f "$WL_KERNEL_OUT/certs/signing_key.pem"
if [ -L "$WL_KERNEL_OUT/way-module-signing.pem" ] ||
   ! cmp -s "$release/module.crt" "$WL_KERNEL_OUT/way-module-signing.pem"; then
    rm -f "$WL_KERNEL_OUT/way-module-signing.pem"
    cp "$release/module.crt" "$WL_KERNEL_OUT/way-module-signing.pem"
fi
printf 'CONFIG_MODULE_SIG_KEY="way-module-signing.pem"\n' > "$WL_SECUREBOOT_SCRATCH/signing.config"
WL_KERNEL_FRAGMENTS="$(sh tools/kernel-variant.sh --fragments secureboot) $WL_SECUREBOOT_SCRATCH/signing.config"
export WL_KERNEL_FRAGMENTS
release_space
sh tools/build-kernel.sh dev
if grep -q 'PRIVATE KEY' "$WL_KERNEL_OUT/way-module-signing.pem" ||
   [ -e "$WL_KERNEL_OUT/certs/signing_key.pem" ]; then
    echo 'way-release: a private key reached the kernel build folder' >&2; exit 1
fi
# A reused build folder still has the modules an earlier run signed, and a
# resumed scratch the records of an earlier image.
rm -f "$gate"/*.manifest "$gate"/*.manifest.sig "$gate"/*.manifest.signed "$gate"/*.efi
modules=
while read -r obj; do
    ko=$WL_KERNEL_OUT/${obj%.o}.ko
    $tool module-unsign "$ko"
    modules="$modules $ko"
done < "$WL_KERNEL_OUT/modules.order"
# One reviewed manifest names every module; each is then signed against it.
# shellcheck disable=SC2086
$tool manifest-create "$release" "$gate/modules.manifest" $modules
for ko in $modules; do
    $tool sign-module "$release" "$WL_KERNEL_OUT/scripts/sign-file" "$ko" \
        --manifest "$gate/modules.manifest"
done
rm -f "$WL/local/build/instance/modules-$(basename "$WL_KERNEL_OUT").img"
# The image builder signs only with its own disposable staging identity. Its
# signatures are replaced after the release signer checks each input manifest.
$tool check-project-key "$release" "$WL_SECUREBOOT_SCRATCH/keys/project.key"
release_space
sh image/secureboot/build.sh
python3 "$WL_SECUREBOOT_SCRATCH/tools/usr/bin/virt-fw-vars" \
    -i "$WL_SECUREBOOT_SCRATCH/firmware/blank.fd" \
    --set-pk 9ee20b23-c64d-4cdb-a0b1-6db8c8510aad "$WL_SECUREBOOT_SCRATCH/keys/pk.crt" \
    --add-kek 9ee20b23-c64d-4cdb-a0b1-6db8c8510aad "$WL_SECUREBOOT_SCRATCH/keys/kek.crt" \
    --add-db 9ee20b23-c64d-4cdb-a0b1-6db8c8510aad "$release/boot.crt" \
    --add-db 9ee20b23-c64d-4cdb-a0b1-6db8c8510aad "$release/kernel.crt" \
    --add-db 9ee20b23-c64d-4cdb-a0b1-6db8c8510aad "$release/kernel-next.crt" \
    --sb -o "$WL_SECUREBOOT_SCRATCH/firmware/enrolled.fd"
# Vendor anchors for the audit, from a private copy of the distribution's
# firmware template that carries Microsoft's certificates.
cp /usr/share/OVMF/OVMF_VARS_4M.ms.fd "$WL_SECUREBOOT_SCRATCH/firmware/vendor.fd"
python3 tools/release/vendor-db.py "$WL_SECUREBOOT_SCRATCH/firmware/vendor.fd" \
    "$WL_SECUREBOOT_SCRATCH/vendor-db.pem"
SOURCE_DATE_EPOCH=$(cat "$WL_SECUREBOOT_SCRATCH/builder/kernel/source-date-epoch")
export SOURCE_DATE_EPOCH
release_space
rm -f "$WL_SECUREBOOT_OUT/way-release.qcow2"
python3 tools/release/resign-image.py "$WL_SECUREBOOT_OUT/way-test.qcow2" \
    "$release" "$WL_SECUREBOOT_OUT/way-release.qcow2"
sh tools/release/audit.sh
# The output folder describes the release image only: the staging image, its
# hash, its manifest of staging-signed inputs and its key fingerprints go.
{
    grep -E '^(format|outer_commit|kernel_commit|kernel_release|base)=' "$WL_SECUREBOOT_OUT/manifest"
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

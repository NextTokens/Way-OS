#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build a signed test-only UKI and boot it under private OVMF and swtpm.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
export TMPDIR=$WL/local/tmp/way-auditquote
export WL_SECUREBOOT_SCRATCH=$TMPDIR/secureboot
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export WL_KERNEL_OUT=$WL/local/build/kernel-way-secureboot
mkdir -p "$WL_SECUREBOOT_SCRATCH/test"
sh image/secureboot/prepare.sh
TOOLS=$WL/local/toolroot
if [ ! -f "$TOOLS/usr/lib/systemd/ukify" ]; then
    # Existing private unpacked packages are safe to reuse during another
    # unit's build; fresh environments use the shared download-only toolroot.
    if [ -f "$WL_SECUREBOOT_SCRATCH/tools/usr/lib/systemd/ukify" ]; then
        TOOLS=$WL_SECUREBOOT_SCRATCH/tools
    else
        sh tools/fetch-toolroot.sh
    fi
fi
payload=$(sh tests/way-auditquote/build.sh)
cp "$payload/bin/way-auditlog" "$payload/bin/probe" "$payload/bin/tpm-fault" "$WL_SECUREBOOT_SCRATCH/test/"
cp tests/way-auditquote/secureboot-test.sh "$WL_SECUREBOOT_SCRATCH/test/test.sh"
mkdir -p "$WL_SECUREBOOT_SCRATCH/test/payload"
ln -sfn ../test.sh "$WL_SECUREBOOT_SCRATCH/test/payload/test.sh"
name=way-auditquote-secureboot
WL_GUEST_PAYLOAD=$WL_SECUREBOOT_SCRATCH/test WL_GUEST_MODULES=none sh tools/mk-initramfs.sh "$name"
export PYTHONPATH=$TOOLS/usr/lib/python3/dist-packages:$WL_SECUREBOOT_SCRATCH/tools/usr/lib/python3/dist-packages
python3 "$TOOLS/usr/lib/systemd/ukify" build \
    --stub="$TOOLS/usr/lib/systemd/boot/efi/linuxx64.efi.stub" \
    --linux="$WL_KERNEL_OUT/arch/x86/boot/bzImage" \
    --initrd="$WL/local/build/initramfs-$name.cpio.gz" \
    --cmdline='console=ttyS0,115200 panic=-1' \
    --uname="$(cat "$WL_KERNEL_OUT/include/config/kernel.release")" \
    --os-release='ID=way-auditquote-test' \
    --output="$WL_SECUREBOOT_SCRATCH/test.unsigned.efi"
sbsign --key "$WL_SECUREBOOT_SCRATCH/keys/project.key" \
    --cert "$WL_SECUREBOOT_SCRATCH/keys/project.crt" \
    --output "$WL_SECUREBOOT_SCRATCH/test.signed.efi" "$WL_SECUREBOOT_SCRATCH/test.unsigned.efi"
python3 tests/way-auditquote/secureboot.py

#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build a signed test-only UKI and boot it under private OVMF and swtpm.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
export TMPDIR=${TMPDIR:-$WL/local/tmp/way-auditquote}
export WL_SECUREBOOT_SCRATCH=${WL_SECUREBOOT_SCRATCH:-$TMPDIR/secureboot}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
# The kernel, then the scratch's keys (made when incomplete): that order everywhere. Both stay
# as they are while this run uses them.
. "$WL/tools/kernel-out.sh"
kernel_out secureboot
. "$WL/image/secureboot/keys.sh"
secureboot_keys
export WL_KERNEL_OUT
export WL_AUDITQUOTE_OUT=${WL_AUDITQUOTE_OUT:-$WL/local/build/way-auditquote}
mkdir -p "$WL_SECUREBOOT_SCRATCH/test"
TOOLS=${WL_TOOLROOT:-$WL/local/toolroot-debian}
case "$TOOLS" in /*) ;; *) TOOLS=$WL/$TOOLS ;; esac
TOOLROOT=$TOOLS
if [ ! -f "$TOOLS/usr/lib/systemd/ukify" ]; then
    # Only the UKI tools are needed here; leave the shared toolroot to its owner.
    TOOLS=$WL_SECUREBOOT_SCRATCH/tools
    mkdir -p "$TOOLS/debs"
    for package in systemd-ukify systemd-boot-efi; do
        set -- "$TOOLS/debs/$package"_*.deb
        if [ ! -f "$1" ]; then
            (cd "$TOOLS/debs" && apt-get download "$package")
        fi
        for deb in "$TOOLS/debs/$package"_*.deb; do dpkg-deb -x "$deb" "$TOOLS"; done
    done
fi
export WL_AUDITQUOTE_UKIFY_TOOLS=$TOOLS
payload=$(sh tests/way-auditquote/build.sh)
cp "$payload/bin/way-auditlog" "$payload/bin/probe" "$payload/bin/tpm-fault" "$WL_SECUREBOOT_SCRATCH/test/"
cp tests/way-auditquote/secureboot-test.sh "$WL_SECUREBOOT_SCRATCH/test/test.sh"
cp tests/way-auditquote/secureboot-replay-test.sh tests/way-auditquote/measured.sh "$WL_SECUREBOOT_SCRATCH/test/"
jitter_lib=
[ -f "$TOOLROOT/usr/lib/x86_64-linux-gnu/libjitterentropy.a" ] && jitter_lib=-ljitterentropy
cc -static -O2 -Wall -Wextra -Werror -Wno-deprecated-declarations \
    -I "$WL/tests/way-audit/verify" -I "$TOOLROOT/usr/include" \
    -I "$TOOLROOT/usr/include/x86_64-linux-gnu" \
    -o "$WL_SECUREBOOT_SCRATCH/test/secureboot-replay" \
    tests/way-auditquote/secureboot-replay.c tests/way-audit/verify/wa_tpm.c \
    "$WL_AUDITQUOTE_OUT/libauditlog.a" \
    -L "$TOOLROOT/usr/lib/x86_64-linux-gnu" -lcrypto -lz -lzstd $jitter_lib
mkdir -p "$WL_SECUREBOOT_SCRATCH/test/payload"
ln -sfn ../test.sh "$WL_SECUREBOOT_SCRATCH/test/payload/test.sh"
name=${WL_AUDITQUOTE_SECUREBOOT_NAME:-way-auditquote-secureboot}
export WL_AUDITQUOTE_SECUREBOOT_NAME=$name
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
python3 tools/product-kernel.py --uki "$WL_SECUREBOOT_SCRATCH/test.signed.efi" \
    "$WL_KERNEL_OUT/arch/x86/boot/bzImage" 'Secure Boot audit test UKI' >&2
# Every software TPM of this suite keeps a log of its commands beside the console log.
export WL_SECUREBOOT_TPM_LOG_LEVEL=20
if [ "${WAY_AUDITQUOTE_CONTROL:-}" = unmeasured ]; then
    # Negative control only (secureboot-unmeasured.sh): a source boot whose firmware cannot
    # reach its TPM must be refused as not measured, by the test and by enrol-boot.
    exec python3 tests/way-auditquote/secureboot-replay.py
fi
python3 tests/way-auditquote/secureboot.py
df -h .
WAY_SECUREBOOT_MODE=uefi python3 tests/way-auditquote/secureboot.py
python3 tests/way-auditquote/secureboot-replay.py

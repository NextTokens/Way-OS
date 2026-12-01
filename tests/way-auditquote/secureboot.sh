#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build a signed test-only UKI and boot it under private OVMF and swtpm.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
cd "$WL"
# The Secure Boot image every boot of this suite starts from (image/secureboot/build-debian.sh
# makes it): refused first, before a kernel, keys or a payload are made, with the line
# tests/way-auditquote/sbimage.py gives the two walks (once a bare '[Errno 2]' of its conversion).
medium=${WL_SECUREBOOT_OUT:-$WL/local/build/way-secureboot-debian}/way-test.qcow2
[ -f "$medium" ] || {
    echo "way-auditquote Secure Boot: FAIL; the Secure Boot image $medium is missing: make it with ${WL_SECUREBOOT_OUT:+WL_SECUREBOOT_OUT=$WL_SECUREBOOT_OUT }sh image/secureboot/build-debian.sh" >&2
    exit 1
}
. "$WL/tools/toolroot-select.sh"
toolroot_select && toolroot_python_prepare || exit 1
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
TOOLROOT=${WL_TOOLROOT:-$WL/local/toolroot-debian}
case "$TOOLROOT" in /*) ;; *) TOOLROOT=$WL/$TOOLROOT ;; esac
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
# Owner decision 10: every UKI of this suite, and the image's loader, is assembled and signed with
# the project test key in a Debian builder guest (tests/way-auditquote/guest-ukis.sh), with
# Debian's ukify, stub and sbsigntool from the pinned snapshot; this machine stages, checks what
# comes back (digests, signer, no private key byte) and copies it. secureboot.py and
# secureboot-replay.py boot these files and sign nothing.
ukis=$WL_SECUREBOOT_SCRATCH/ukis
stage=$(mktemp -d "$WL_SECUREBOOT_SCRATCH/ukis-stage.XXXXXXXX")
mkdir "$stage/sign"
cp "$WL/local/build/initramfs-$name.cpio.gz" "$stage/initramfs.cpio.gz"
cp "$WL_KERNEL_OUT/arch/x86/boot/bzImage" "$stage/bzImage"
cp "$WL_KERNEL_OUT/include/config/kernel.release" "$stage/kernel.release"
toolroot_python image/reproducible.py convert-raw "$medium" "$stage/disk.raw"
toolroot_python - "$stage/disk.raw" "$stage/sign/shim.efi" <<'PY'
import sys
sys.path.insert(0, 'image/secureboot')
from disk import copy_out
copy_out(sys.argv[1], '/EFI/BOOT/BOOTX64.EFI', sys.argv[2])
PY
rm -f "$stage/disk.raw"
base='console=ttyS0,115200 panic=-1'
{
    printf 'test\tinitramfs.cpio.gz\tway-auditquote-test\tsigned\t%s\n' "$base"
    for mode in source middle control; do
        extra=
        [ "$mode" = middle ] && extra=' lsm=capability,landlock,yama,ipe,apparmor,bpf,ima'
        printf 'replay-%s\tinitramfs.cpio.gz\tway-auditquote-test\tsigned\t%s way.audit-replay=%s%s\n' \
            "$mode" "$base" "$mode" "$extra"
    done
} > "$stage/ukis.tsv"
sh tests/way-auditquote/guest-ukis-run.sh "$stage" "$ukis" \
    "$WL_SECUREBOOT_SCRATCH/keys/project.key" "$WL_SECUREBOOT_SCRATCH/keys/project.crt"
# The loader as the image carries it: the walks refuse an image whose loader is not this one.
cp "$stage/sign/shim.efi" "$ukis/shim.efi"
rm -rf -- "$stage"
for uki in test replay-source replay-middle replay-control; do
    python3 tools/product-kernel.py --uki "$ukis/$uki.efi" \
        "$WL_KERNEL_OUT/arch/x86/boot/bzImage" "Secure Boot audit test UKI $uki" >&2
done
# Every software TPM of this suite keeps a log of its commands beside the console log.
export WL_SECUREBOOT_TPM_LOG_LEVEL=20
if [ "${WAY_AUDITQUOTE_CONTROL:-}" = unmeasured ]; then
    # Negative control only (secureboot-unmeasured.sh): a source boot whose firmware cannot
    # reach its TPM must be refused as not measured, by the test and by enrol-boot.
    toolroot_python_exec tests/way-auditquote/secureboot-replay.py
fi
toolroot_python tests/way-auditquote/secureboot.py
df -h .
WAY_SECUREBOOT_MODE=uefi toolroot_python tests/way-auditquote/secureboot.py
toolroot_python tests/way-auditquote/secureboot-replay.py

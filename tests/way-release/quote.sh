#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Event-log replay, offline enrolment and the permissive-boot replay, each in
# QEMU. Signs diagnostic UKIs, so it needs the private test keys of the build:
# they are retired here on any failure, and on success unless
# WL_RELEASE_KEEP_TEST_KEYS=1 leaves them for tests/way-release/run.sh.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
. tools/release/common.sh
export WL_AUDITQUOTE_OUT="$WL/local/build/way-releasekeys-audit"
release_key_lifetime
release_space
release_need_keys
release_socket_room
# The release kernel the build made, held while its UKIs are made and booted; then the keys,
# held shared until this step ends so retirement cannot remove them under it.
. tools/kernel-out.sh
kernel_out release
release_hold_keys
payload=$(sh tests/way-auditquote/build.sh)
test_payload=$TMPDIR/quote-payload
mkdir -p "$test_payload"
cp "$payload/bin/way-auditlog" "$payload/bin/probe" "$payload/bin/tpm-fault" "$test_payload/"
cp tests/way-release/quote-test.sh "$test_payload/test.sh"
cp tests/way-release/permissive-test.sh tests/way-auditquote/measured.sh "$test_payload/"
tools_root=${WL_TOOLROOT:-$WL/local/toolroot-debian}
case "$tools_root" in /*) ;; *) tools_root=$WL/$tools_root ;; esac
jitter_lib=
[ -f "$tools_root/usr/lib/x86_64-linux-gnu/libjitterentropy.a" ] && jitter_lib=-ljitterentropy
cc -static -O2 -Wall -Wextra -Werror -Wno-deprecated-declarations \
    -I "$WL/tests/way-audit/verify" -I "$tools_root/usr/include" \
    -I "$tools_root/usr/include/x86_64-linux-gnu" \
    -o "$test_payload/secureboot-replay" \
    tests/way-auditquote/secureboot-replay.c tests/way-audit/verify/wa_tpm.c \
    "$WL_AUDITQUOTE_OUT/libauditlog.a" \
    -L "$tools_root/usr/lib/x86_64-linux-gnu" -lcrypto -lz -lzstd $jitter_lib
WL_GUEST_PAYLOAD=$test_payload WL_GUEST_MODULES=none sh tools/mk-initramfs.sh way-releasekeys-quote
if [ -d "$tools_root/usr/lib/python3/dist-packages" ]; then
    export PYTHONPATH="$tools_root/usr/lib/python3/dist-packages${PYTHONPATH:+:$PYTHONPATH}"
fi
python3 "$tools_root/usr/lib/systemd/ukify" build \
    --stub="$tools_root/usr/lib/systemd/boot/efi/linuxx64.efi.stub" \
    --linux="$WL_KERNEL_OUT/arch/x86/boot/bzImage" \
    --initrd="$WL/local/build/initramfs-way-releasekeys-quote.cpio.gz" \
    --cmdline='console=ttyS0,115200 panic=-1' \
    --uname="$(cat "$WL_KERNEL_OUT/include/config/kernel.release")" \
    --os-release='ID=way-release-test' \
    --output="$TMPDIR/quote.unsigned.efi"
# As in the image, the UKI carries a kernel the gate signed, which is larger than
# the one the UKI was built around: this boot covers a kernel section that grew.
rm -f "$TMPDIR"/quote.manifest* "$TMPDIR"/quote-kernel.*
cp "$WL_KERNEL_OUT/arch/x86/boot/bzImage" "$TMPDIR/quote-kernel.unsigned.efi"
python3 tools/release/release.py manifest-create "$TMPDIR/release" \
    "$TMPDIR/quote-kernel.manifest" "$TMPDIR/quote-kernel.unsigned.efi"
python3 tools/release/release.py sign-efi "$TMPDIR/release" kernel \
    "$TMPDIR/quote-kernel.unsigned.efi" "$TMPDIR/quote-kernel.signed.efi" \
    --manifest "$TMPDIR/quote-kernel.manifest"
python3 tools/release/release.py embed-kernel "$TMPDIR/quote.unsigned.efi" \
    "$TMPDIR/quote-kernel.signed.efi"
python3 tools/release/release.py sbat-set "$TMPDIR/quote.unsigned.efi" \
    "$TMPDIR/quote.unsigned.efi" --generation 1
python3 tools/release/release.py manifest-create "$TMPDIR/release" \
    "$TMPDIR/quote.manifest" "$TMPDIR/quote.unsigned.efi"
python3 tools/release/release.py sign-efi "$TMPDIR/release" kernel \
    "$TMPDIR/quote.unsigned.efi" "$TMPDIR/quote.signed.efi" --manifest "$TMPDIR/quote.manifest"
python3 tools/product-kernel.py --uki "$TMPDIR/quote.signed.efi" "$TMPDIR/quote-kernel.signed.efi" \
    'release test UKI' >&2
python3 tests/way-release/quote.py
python3 tests/way-release/permissive.py

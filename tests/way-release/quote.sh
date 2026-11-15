#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
XDG_RUNTIME_DIR=/run/user/"$(id -u)"
export XDG_RUNTIME_DIR
export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"
export WL_SECUREBOOT_SCRATCH="${WL_SECUREBOOT_SCRATCH:-$WL/local/tmp/way-releasekeys/build}"
export WL_SECUREBOOT_OUT="$WL/local/build/way-releasekeys"
export WL_KERNEL_SRC="$WL/.worktrees/way-releasekeys"
export WL_KERNEL_OUT="$WL/local/build/kernel-way-releasekeys"
export WL_AUDITQUOTE_OUT="$WL/local/build/way-releasekeys-audit"
export TMPDIR="$WL_SECUREBOOT_SCRATCH"
export PYTHONPATH="$WL_SECUREBOOT_SCRATCH/tools/usr/lib/python3/dist-packages"
df -h .
[ "$(df -P . | awk 'NR == 2 {gsub(/%/, "", $5); print $5}')" -le 85 ] || exit 1
payload=$(sh tests/way-auditquote/build.sh)
test_payload=$TMPDIR/quote-payload
mkdir -p "$test_payload"
cp "$payload/bin/way-auditlog" "$payload/bin/probe" "$payload/bin/tpm-fault" "$test_payload/"
cp tests/way-release/quote-test.sh "$test_payload/test.sh"
cp tests/way-release/permissive-test.sh "$test_payload/"
cc -static -O2 -Wall -Wextra -Werror -Wno-deprecated-declarations \
    -I "$WL/tests/way-audit/verify" -I "$WL/local/toolroot/usr/include" \
    -I "$WL/local/toolroot/usr/include/x86_64-linux-gnu" \
    -o "$test_payload/secureboot-replay" \
    tests/way-auditquote/secureboot-replay.c tests/way-audit/verify/wa_tpm.c \
    "$WL_AUDITQUOTE_OUT/libauditlog.a" \
    -L "$WL/local/toolroot/usr/lib/x86_64-linux-gnu" -lcrypto -lz -lzstd -ljitterentropy
WL_GUEST_PAYLOAD=$test_payload WL_GUEST_MODULES=none sh tools/mk-initramfs.sh way-releasekeys-quote
tools_root=$WL/local/toolroot
python3 "$tools_root/usr/lib/systemd/ukify" build \
    --stub="$tools_root/usr/lib/systemd/boot/efi/linuxx64.efi.stub" \
    --linux="$WL_KERNEL_OUT/arch/x86/boot/bzImage" \
    --initrd="$WL/local/build/initramfs-way-releasekeys-quote.cpio.gz" \
    --cmdline='console=ttyS0,115200 panic=-1' \
    --uname="$(cat "$WL_KERNEL_OUT/include/config/kernel.release")" \
    --os-release='ID=way-release-test' \
    --output="$TMPDIR/quote.unsigned.efi"
python3 tools/release/release.py sbat-set "$TMPDIR/quote.unsigned.efi" \
    "$TMPDIR/quote.unsigned.efi" --generation 1
rm -f "$TMPDIR/quote.manifest" "$TMPDIR/quote.manifest.sig"
python3 tools/release/release.py manifest-create "$TMPDIR/release" \
    "$TMPDIR/quote.manifest" "$TMPDIR/quote.unsigned.efi"
python3 tools/release/release.py sign-efi "$TMPDIR/release" kernel \
    "$TMPDIR/quote.unsigned.efi" "$TMPDIR/quote.signed.efi" --manifest "$TMPDIR/quote.manifest"
python3 tests/way-release/quote.py
exec python3 tests/way-release/permissive.py

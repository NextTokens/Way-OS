#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY: signed diagnostic initramfs, never installed in the product image.
set -eu
cd /way
[ -d /sys/firmware/efi ]
mkdir -p /sys/firmware/efi/efivars
mount -t efivarfs efivarfs /sys/firmware/efi/efivars
# Read the complete efivar value: seeking with BusyBox od on efivarfs does not
# skip the four attribute bytes on this kernel.
state=$(od -An -tu1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c | awk 'NF == 5 {print $5}')
[ "$state" = 1 ]
grep -q '\[integrity\]' /sys/kernel/security/lockdown
echo "WAY-SECUREBOOT SecureBoot=$state lockdown=$(cat /sys/kernel/security/lockdown)"
sh ./store-test.sh
./probe
./way-audit-verify --dump --wait 5000
echo WAY-EVENTLOG-BEGIN
base64 /sys/kernel/security/tpm0/binary_bios_measurements
echo WAY-EVENTLOG-END
echo 'WAY-SECUREBOOT PASS modules, sealed model trust, audit and measured boot'

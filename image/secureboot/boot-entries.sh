#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The firmware boot entries of the preview's variable store, as virt-fw-vars arguments (owner
# decision 9; docs/preview-recovery.md). The firmware tries them in this order and starts the
# first it can load and verify: the current UKI, then the previous one. A store without them
# (or with both refused) falls to the removable path, \EFI\BOOT\BOOTX64.EFI, systemd-boot
# signed by this project. The entries carry no product name; their titles are the file names.
#   (no argument)  the arguments
#   --stamp        a line naming what the template carries, for image/secureboot/keys.sh
set -eu
case "${1:-}" in
'') printf '%s\n' --append-boot-filepath '\EFI\Linux\way.efi' \
        --append-boot-filepath '\EFI\Linux\way-previous.efi' ;;
--stamp) echo 'boot-entries=1 current=\EFI\Linux\way.efi previous=\EFI\Linux\way-previous.efi' ;;
*) echo 'usage: boot-entries.sh [--stamp]' >&2; exit 2 ;;
esac

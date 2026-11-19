#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, after the ordinary image installer on the private builder disk.
set -eu
[ "$(id -u)" = 0 ] && [ "$PWD" = /way/payload ] &&
    grep -q 'way.payload' /proc/cmdline && [ -c /dev/way-store ] &&
    [ "$(findmnt -n -o SOURCE /)" = /dev/vda1 ] || exit 2
export DEBIAN_FRONTEND=noninteractive
export SOURCE_DATE_EPOCH=$(cat kernel/source-date-epoch)
apt-get update > "$WAY_RESULTS/secureboot-apt-update.log" 2>&1
apt-get install -y --no-install-recommends \
    systemd-ukify systemd-boot-efi tpm2-tools > "$WAY_RESULTS/secureboot-apt.log" 2>&1
release=$(cat kernel/kernel.release)
# The pinned cloud disk is already GPT, with a BIOS boot partition and an ESP.
[ "$(blkid -s PTTYPE -o value /dev/vda)" = gpt ]
esp=$(lsblk -nrpo NAME,PARTTYPE /dev/vda | awk 'tolower($2)=="c12a7328-f81f-11d2-ba4b-00a0c93ec93b" {print $1}')
[ -b "$esp" ]
mkdir -p /boot/efi
mountpoint -q /boot/efi || mount "$esp" /boot/efi
# Owner decision 9: no shim, no distributor GRUB, no MOK manager (guest/boot-purge.sh removed
# them and the cloud image's copies). The firmware starts this project's signed UKI itself:
# the preview's variable store names the current UKI and then the previous one
# (image/secureboot/boot-entries.py), so a current UKI the firmware refuses falls back to the
# previous. A store without those entries starts the removable path, systemd-boot signed by
# this project, which offers both UKIs.
[ ! -e /boot/efi/EFI/ubuntu ] && [ ! -e /boot/efi/EFI/BOOT ] || {
    echo 'WAY-SECUREBOOT FAILED distributor loaders remain on the EFI partition'; exit 1;
}
mkdir -p /boot/efi/EFI/BOOT /boot/efi/EFI/Linux /boot/efi/loader
cp /usr/lib/systemd/boot/efi/systemd-bootx64.efi /boot/efi/EFI/BOOT/BOOTX64.EFI
printf 'default way.efi\ntimeout 0\neditor no\nauto-entries no\nauto-firmware no\n' > /boot/efi/loader/loader.conf
. kernel/repro-ids
printf 'root=UUID=%s ro console=tty0 console=ttyS0,115200 security=apparmor panic=-1 sysctl.kernel.printk_ratelimit=1 sysctl.kernel.printk_ratelimit_burst=400 quiet splash plymouth.ignore-serial-consoles\n' "$root_uuid" > /var/tmp/way-cmdline
/usr/lib/systemd/ukify build --linux="/boot/vmlinuz-$release" \
    --initrd="/boot/initrd.img-$release" --cmdline=@/var/tmp/way-cmdline \
    --uname="$release" --os-release=@/etc/os-release \
    --output=/boot/efi/EFI/Linux/way.efi > "$WAY_RESULTS/ukify.log" 2>&1
# The first preview has no earlier release: its previous slot holds the same UKI (signed again on
# the host), which recovers a damaged current file, not a faulty kernel.
cp /boot/efi/EFI/Linux/way.efi /boot/efi/EFI/Linux/way-previous.efi
# BIOS boots keep GRUB's ordinary menu, now with our kernel and initrd only.
# The external virtual TPM is visible to firmware and the kernel from boot.
# A second in-guest emulator would hide the measured chain and confuse tpm0.
systemctl disable way-image-tpm.service
rm /etc/systemd/system/way-image-tpm.service
systemctl mask way-image-tpm.service
rm -rf /usr/lib/way-image/tpm
printf 'chain=uki,previous-uki\nloader=systemd-boot\nmodule_policy=enforced\nlockdown=integrity\n' > /etc/way/secureboot
dpkg-query -W -f='${Package}\t${Version}\n' > /etc/way/distribution-packages
rm -f /var/tmp/way-cmdline
apt-get clean
sync
echo 'WAY-SECUREBOOT unsigned EFI staging complete; host signing still required'
bash ./archive.sh

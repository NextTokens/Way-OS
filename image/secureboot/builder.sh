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
apt-get install -y --no-install-recommends shim-signed grub-efi-amd64-signed \
    systemd-ukify systemd-boot-efi tpm2-tools > "$WAY_RESULTS/secureboot-apt.log" 2>&1
release=$(cat kernel/kernel.release)
# The pinned cloud disk is already GPT, with a BIOS boot partition and an ESP.
[ "$(blkid -s PTTYPE -o value /dev/vda)" = gpt ]
esp=$(lsblk -nrpo NAME,PARTTYPE /dev/vda | awk 'tolower($2)=="c12a7328-f81f-11d2-ba4b-00a0c93ec93b" {print $1}')
[ -b "$esp" ]
mkdir -p /boot/efi
mountpoint -q /boot/efi || mount "$esp" /boot/efi
mkdir -p /boot/efi/EFI/BOOT /boot/efi/EFI/ubuntu /boot/efi/EFI/Linux
# The cloud ESP carries fallback.efi, which enrolls its vendor Boot#### entry
# and resets on a blank variable store. Use the explicit removable-media chain.
rm -f /boot/efi/EFI/BOOT/fbx64.efi /boot/efi/EFI/ubuntu/BOOTX64.CSV
cp /usr/lib/shim/shimx64.efi.signed /boot/efi/EFI/BOOT/BOOTX64.EFI
cp /usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed /boot/efi/EFI/BOOT/grubx64.efi
cp /usr/lib/shim/mmx64.efi /boot/efi/EFI/BOOT/mmx64.efi
. kernel/repro-ids
boot_path=$(grub-mkrelpath /boot/grub)
printf 'search --no-floppy --fs-uuid --set=root %s\nset prefix=($root)%s\nconfigfile $prefix/grub.cfg\n' "$boot_uuid" "$boot_path" > /boot/efi/EFI/ubuntu/grub.cfg
cp /boot/efi/EFI/ubuntu/grub.cfg /boot/efi/EFI/BOOT/grub.cfg
printf 'root=UUID=%s ro console=tty0 console=ttyS0,115200 security=apparmor panic=-1 sysctl.kernel.printk_ratelimit=1 sysctl.kernel.printk_ratelimit_burst=400 quiet\n' "$root_uuid" > /var/tmp/way-cmdline
/usr/lib/systemd/ukify build --linux="/boot/vmlinuz-$release" \
    --initrd="/boot/initrd.img-$release" --cmdline=@/var/tmp/way-cmdline \
    --uname="$release" --os-release=@/etc/os-release \
    --output=/boot/efi/EFI/Linux/way.efi > "$WAY_RESULTS/ukify.log" 2>&1
# Distribution GRUB remains the loader. UEFI always uses the signed envelope;
# BIOS keeps the existing image's kernel/initrd entry for its regression walk.
cp /boot/grub/grub.cfg /boot/grub/way-bios.cfg
cat > /boot/grub/grub.cfg <<'GRUB'
serial --unit=0 --speed=115200
terminal_input console serial
terminal_output console serial
set timeout=1
if [ "$grub_platform" = efi ]; then
    menuentry 'Way signed system' {
        search --no-floppy --file --set=root /EFI/Linux/way.efi
        chainloader /EFI/Linux/way.efi
        boot
    }
else
    configfile $prefix/way-bios.cfg
fi
GRUB
# The external virtual TPM is visible to firmware and the kernel from boot.
# A second in-guest emulator would hide the measured chain and confuse tpm0.
systemctl disable way-image-tpm.service
rm /etc/systemd/system/way-image-tpm.service
systemctl mask way-image-tpm.service
rm -rf /usr/lib/way-image/tpm
printf 'chain=shim,grub,uki\nmodule_policy=enforced\nlockdown=integrity\n' > /etc/way/secureboot
dpkg-query -W -f='${Package}\t${Version}\n' > /etc/way/distribution-packages
rm -f /var/tmp/way-cmdline
apt-get clean
sync
echo 'WAY-SECUREBOOT unsigned EFI staging complete; host signing still required'
bash ./archive.sh

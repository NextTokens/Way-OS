#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, on the Debian base: the Secure Boot image's boot chain, made and signed in the
# fresh-root builder guest with Debian's own tools from the pinned snapshot (owner decision 10: no
# boot file is made or signed on the build machine). Called by image/debian/builder.sh's loader()
# when the payload carries secureboot/ (image/secureboot/build-debian.sh stages it), after the BIOS GRUB
# of that step, with the target's root mounted at $1 and its boot partition at $1/boot:
#     sh secureboot/loader.sh <target root> <EFI partition device> <kernel release> <root UUID>
# It:
#   - installs, into the BUILDER only (never the image's root), systemd-ukify, systemd-boot-efi
#     (the boot manager and the UKI stub), systemd-boot-tools (systemd-measure, for the PCR 11
#     prediction), sbsigntool, ovmf and python3-virt-firmware, and prints
#     their versions;
#   - signs this project's kernel (/boot/vmlinuz-<release> of the target) with the run's test key,
#     at the source date (image/secureboot/fixed-time.c, compiled here with Debian's compiler);
#   - writes the EFI partition: systemd-boot signed at the removable path, loader.conf, the UKI
#     (ukify, Debian's stub) signed at /EFI/Linux/way.efi and the same file at way-previous.efi;
#     predicts the UKI's PCR 11 with the same ukify and systemd (the stub's own version);
#   - makes the firmware files from Debian's OVMF (B7.1): the code, the blank store, and the store
#     enrolled with this run's PK, KEK and db (the project certificate only) and the boot entries;
#   - records every signed file's SHA-256 and the kernel's as it was before signing, taken before it
#     signs and written after (secureboot/signed.sha256), the tools' versions and the
#     measurement in the results, beside the firmware files, for the host to copy and check.
# The test key arrives on the read-only payload disk, which the runner deletes when the run ends;
# it is copied to a tmpfs of the builder for sbsign and removed there; nothing of it is written
# into the target. The host checks the finished disk for the key's private bytes.
set -eu
target=${1:?target root} esp=${2:?EFI partition} release=${3:?release} root_uuid=${4:?root UUID}
fail() { echo "WAY-SECUREBOOT FAILED $*"; exit 1; }
here=/way/payload/secureboot
out=$WAY_RESULTS/secureboot
mkdir -p "$out/firmware"
: "${SOURCE_DATE_EPOCH:?source date}"
export DEBIAN_FRONTEND=noninteractive
# The pinned indexes, proved again immediately before this package transaction (the package-source
# step's --recheck), as image/debian/builder.sh does before each of its own.
sh /way/payload/.way-apt-snapshot.sh --recheck secureboot-tools ||
    fail 'the package indexes in use are not the pinned ones (before secureboot-tools)'
apt-get install -y --no-install-recommends systemd-ukify systemd-boot-efi systemd-boot-tools \
    sbsigntool ovmf python3-virt-firmware > "$out/tools-install.log" 2>&1 || { tail -20 "$out/tools-install.log"; fail 'the boot chain tools'; }
dpkg-query -W -f='${Package}\t${Version}\n' systemd systemd-ukify systemd-boot-efi systemd-boot-tools sbsigntool ovmf \
    python3-virt-firmware gcc > "$out/tools.tsv"
echo "WAY-SECUREBOOT tools in the guest: $(tr '\t\n' '= ' < "$out/tools.tsv")"
# The key on a tmpfs of the builder only, for this step.
[ "$(findmnt -n -o FSTYPE /run)" = tmpfs ] || fail '/run is not a tmpfs: the test key goes on no disk'
keys=$(mktemp -d /run/way-secureboot-keys.XXXXXX)
trap 'rm -rf -- "$keys"' EXIT
install -m 600 "$here/project.key" "$keys/project.key"
cert=$here/project.crt
clock=$keys/fixed-time.so
cc -std=gnu11 -O2 -Wall -Wextra -Werror -shared -fPIC "$here/fixed-time.c" -o "$clock"
sign() {
    LD_PRELOAD=$clock sbsign --key "$keys/project.key" --cert "$cert" --output "$2" "$1" \
        > "$out/sbsign.log" 2>&1 || { cat "$out/sbsign.log"; fail "sbsign $1"; }
    sbverify --cert "$cert" "$2" > /dev/null 2>&1 || fail "sbverify $2"
    echo "WAY-SECUREBOOT signed in the guest: $3 (sbsign $(dpkg-query -W -f='${Version}' sbsigntool))"
}
work=$(mktemp -d /var/tmp/way-secureboot.XXXXXX)
# The kernel: signed in place on the target's boot partition (GRUB's BIOS entry starts it too).
kernel=$target/boot/vmlinuz-$release
# The kernel's digest as this guest was given it, computed before it signs it and written to the
# record (the 'unsigned' row) after: the host binds it to the kernel output's manifest
# (image/secureboot/guest-signed.py).
[ -f "$kernel" ] || fail "no kernel $kernel"
unsigned_kernel=$(sha256sum "$kernel" | cut -d' ' -f1)
sign "$kernel" "$work/vmlinuz.signed" "/boot/vmlinuz-$release"
cp "$work/vmlinuz.signed" "$kernel"
cp "$work/vmlinuz.signed" "$out/vmlinuz.signed"
# The EFI partition, made empty by the fresh root (image/debian/builder.sh, target_disk).
# Its mount point a private mount of its own first, so that the builder's sandboxed services (mount
# namespaces of their own) never receive the partition's mount and keep it after the unmount below,
# which would leave the FAT not written out when the normaliser reads the partition.
mkdir -p /var/tmp/way-esp
mount --bind /var/tmp/way-esp /var/tmp/way-esp
mount --make-private /var/tmp/way-esp
mount "$esp" /var/tmp/way-esp
[ -z "$(find /var/tmp/way-esp -mindepth 1 -print -quit)" ] || fail 'the EFI partition is not empty before the boot chain'
mkdir -p /var/tmp/way-esp/EFI/BOOT /var/tmp/way-esp/EFI/Linux /var/tmp/way-esp/loader
sign /usr/lib/systemd/boot/efi/systemd-bootx64.efi /var/tmp/way-esp/EFI/BOOT/BOOTX64.EFI '\EFI\BOOT\BOOTX64.EFI (systemd-boot)'
printf 'default way.efi\ntimeout 0\neditor no\nauto-entries no\nauto-firmware no\n' > /var/tmp/way-esp/loader/loader.conf
printf 'root=UUID=%s ro console=tty0 console=ttyS0,115200 security=apparmor panic=-1 sysctl.kernel.printk_ratelimit=1 sysctl.kernel.printk_ratelimit_burst=400 quiet splash plymouth.ignore-serial-consoles\n' \
    "$root_uuid" > "$work/cmdline"
# The UKI with Debian's stub; --measure prints the PCR 11 the stub will extend, by the same
# systemd as the stub.
/usr/lib/systemd/ukify build --linux="$work/vmlinuz.signed" --initrd="$target/boot/initrd.img-$release" \
    --cmdline=@"$work/cmdline" --uname="$release" --os-release=@"$target/etc/os-release" \
    --stub=/usr/lib/systemd/boot/efi/linuxx64.efi.stub --measure \
    --output="$work/way.unsigned.efi" > "$out/ukify.log" 2>&1 || { cat "$out/ukify.log"; fail 'ukify'; }
grep -E '^11:sha256=[0-9a-f]{64}$' "$out/ukify.log" > "$out/pcr11.txt" || fail 'ukify gave no PCR 11 prediction'
echo "WAY-SECUREBOOT UKI assembled in the guest: ukify $(dpkg-query -W -f='${Version}' systemd-ukify), stub of systemd-boot-efi $(dpkg-query -W -f='${Version}' systemd-boot-efi); predicted $(cat "$out/pcr11.txt")"
sign "$work/way.unsigned.efi" /var/tmp/way-esp/EFI/Linux/way.efi '\EFI\Linux\way.efi (the UKI)'
# The first preview has no earlier release: its previous slot holds the same signed UKI.
cp /var/tmp/way-esp/EFI/Linux/way.efi /var/tmp/way-esp/EFI/Linux/way-previous.efi
{
    for file in EFI/BOOT/BOOTX64.EFI EFI/Linux/way.efi EFI/Linux/way-previous.efi; do
        printf 'esp %s %s\n' "$file" "$(sha256sum "/var/tmp/way-esp/$file" | cut -d' ' -f1)"
    done
    printf 'boot vmlinuz-%s %s\n' "$release" "$(sha256sum "$kernel" | cut -d' ' -f1)"
    printf 'unsigned vmlinuz-%s %s\n' "$release" "$unsigned_kernel"
} > "$out/signed.sha256"
umount /var/tmp/way-esp
umount /var/tmp/way-esp
sync
# Released everywhere: no process of the builder has the EFI partition mounted any more.
majmin=$(lsblk -dno MAJ:MIN "$(readlink -f "$esp")" | tr -d ' ')
case "$majmin" in *[!0-9:]*|'') fail "no device numbers for $esp";; esac
! grep -l " $majmin " /proc/[0-9]*/mountinfo > /dev/null 2>&1 || fail "the EFI partition is still mounted somewhere: $(grep -l " $majmin " /proc/[0-9]*/mountinfo | head -3)"
echo 'WAY-SECUREBOOT EFI partition released'
# The firmware (B7.1): Debian's OVMF; the store enrolled with this run's certificates and the
# preview's boot entries (image/secureboot/boot-entries.sh, staged as boot-entries.args).
cp /usr/share/OVMF/OVMF_CODE_4M.secboot.fd "$out/firmware/code.fd"
cp /usr/share/OVMF/OVMF_VARS_4M.fd "$out/firmware/blank.fd"
guid=9ee20b23-c64d-4cdb-a0b1-6db8c8510aad
# shellcheck disable=SC2046  # one argument per line of boot-entries.args
virt-fw-vars -i "$out/firmware/blank.fd" --set-pk "$guid" "$here/pk.crt" --add-kek "$guid" "$here/kek.crt" \
    --add-db "$guid" "$cert" --sb $(cat "$here/boot-entries.args") \
    -o "$out/firmware/enrolled.fd" --output-json "$out/firmware/enrolled.json" > "$out/virt-fw-vars.log" 2>&1 ||
    { cat "$out/virt-fw-vars.log"; fail 'virt-fw-vars'; }
cp "$here/boot-entries.stamp" "$out/firmware/boot-entries"
(cd "$out/firmware" && sha256sum code.fd blank.fd enrolled.fd enrolled.json) > "$out/firmware.sha256"
echo "WAY-SECUREBOOT firmware made in the guest: ovmf $(dpkg-query -W -f='${Version}' ovmf), virt-fw-vars $(dpkg-query -W -f='${Version}' python3-virt-firmware)"
rm -rf -- "$work"
echo 'WAY-SECUREBOOT boot chain made and signed in the guest'

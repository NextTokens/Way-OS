#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, on the Debian base: image/guest/boot-purge.sh with Debian's names (its kernel
# packages linux-image-*-cloud-amd64 and the meta package linux-image-cloud-amd64, Debian's
# shim, signed GRUB, signed systemd-boot and their helpers, the installer's netboot images, a
# package the derivation could not examine to its end (two at this pin), the /EFI/debian folder; the set is derived from the pinned archive by
# tools/instance/payloads/boot-packages and recorded in image/debian/boot-packages.txt), run by image/debian/builder.sh
# on the private builder disk. Owner decision 9: the image
# boots this project's kernel only. This removes the distribution kernel's boot PATH, not its
# menu entry: every distribution kernel package with its modules, initrds, headers and boot
# links, and the distributor's Secure Boot loaders (shim, its signed GRUB and MOK manager, the
# signed firmware updater) with their copies on the EFI system partition. An APT pin
# (way-boot.pref) keeps all of them out of later installs and upgrades. The built image is
# judged from outside by tools/preview-kernels.py; this script's own checks are the builder's.
# Usage: sh guest/boot-purge.sh <our kernel release> <results directory>
set -eu
release=${1:?release}
results=${2:?results}
fail() { echo "WAY-IMAGE FAILED $*"; exit 1; }
recheck() {
    sh /way/payload/.way-apt-snapshot.sh --recheck "boot-purge-$1" ||
        fail "the package indexes in use are not the pinned ones (before boot-purge-$1)"
}
[ "$(uname -r)" = "$release" ] || fail 'boot purge must run on our kernel'
export DEBIAN_FRONTEND=noninteractive
install -m 644 guest/way-boot.pref /etc/apt/preferences.d/way-boot.pref
# Installed (or half-installed, or remembered) packages of the two kinds, by the pin's patterns.
kernel_re='^linux-(image|headers|kbuild|signed)-'
# grub-cloud-amd64 (the cloud image's GRUB configuration) depends on the signed loaders: it goes
# with them, named, so that the plan check sees no removal it was not told of.
loader_re='^(shim|shim-signed|shim-signed-common|shim-unsigned|shim-helpers-amd64-signed|grub-efi-amd64-signed|grub-efi-amd64|fwupd-amd64-signed|systemd-boot-efi-amd64-signed|debian-installer-.+-netboot-.+|golang-1\.24-src|ipxe|grub-cloud-amd64)$'
dpkg-query -W -f='${db:Status-Abbrev} ${Package}\n' |
    awk -v k="$kernel_re" -v l="$loader_re" '$1 !~ /^u?n/ && ($2 ~ k || $2 ~ l) {print $2}' |
    LC_ALL=C sort > /var/tmp/way-boot-purge.list
cp /var/tmp/way-boot-purge.list "$results/boot-purge.list"
if [ -s /var/tmp/way-boot-purge.list ]; then
    # The purge may remove only these packages: a reverse dependency would go with them unsaid.
    recheck plan
    apt-get -s purge $(cat /var/tmp/way-boot-purge.list) > "$results/boot-purge-plan.log" 2>&1 ||
        fail 'boot purge cannot be planned'
    # Every way apt names a removal, and its count, is read (guest/purge-plan.sh).
    sh guest/purge-plan.sh /var/tmp/way-boot-purge.list "$results/boot-purge-plan.log" \
        > /var/tmp/way-boot-purge.plan || fail "boot purge plan refused: $(cat /var/tmp/way-boot-purge.plan)"
    # A distribution may mark its loaders protected, to keep a UEFI machine bootable through
    # them; here they are what must go, and the plan above shows nothing else does.
    recheck purge
    apt-get purge -y --allow-remove-essential $(cat /var/tmp/way-boot-purge.list) \
        > "$results/boot-purge.log" 2>&1 || fail 'boot purge failed'
fi
rm -f /var/tmp/way-boot-purge.list /var/tmp/way-boot-purge.plan
# What the packages' removal scripts leave behind for a kernel that is no longer there.
for dir in /usr/lib/modules/* /var/lib/initramfs-tools/*; do
    [ -e "$dir" ] || continue
    [ "${dir##*/}" = "$release" ] || rm -rf -- "${dir:?}"
done
for file in /boot/*; do
    name=${file##*/}
    case "$name" in
    grub|efi|lost+found|*-"$release") ;;
    vmlinuz*|vmlinux*|initrd*|initramfs*|System.map*|config-*|abi-*|retpoline-*|memtest*)
        rm -f -- "${file:?}" ;;
    esac
done
# The distributor's loaders on the EFI system partition (the cloud image's shim, signed GRUB,
# MOK manager and their configuration). The Secure Boot builder writes this project's own.
esp=$(lsblk -nrpo NAME,PARTTYPE /dev/vda | awk 'tolower($2)=="c12a7328-f81f-11d2-ba4b-00a0c93ec93b" {print $1}')
if [ -b "$esp" ]; then
    mkdir -p /boot/efi
    mountpoint -q /boot/efi || mount "$esp" /boot/efi
    rm -rf /boot/efi/EFI/debian /boot/efi/EFI/BOOT
fi
# The pin is proved, not assumed: with it, apt has no candidate for a kernel or a distributor
# loader; without it (the same indexes), it has one.
held='linux-image-cloud-amd64 linux-image-amd64 linux-headers-amd64 shim-signed grub-efi-amd64-signed systemd-boot-efi-amd64-signed debian-installer-13-netboot-amd64 golang-1.24-src ipxe'
unpinned='-o Dir::Etc::PreferencesParts=/nonexistent -o Dir::Etc::Preferences=/nonexistent'
recheck policy
# shellcheck disable=SC2086
# The indexes are the ones the package-source step proved; none is fetched again here.
if ! apt-cache $unpinned policy linux-image-cloud-amd64 | grep -q 'Candidate: [0-9]'; then
    fail 'the pinned package indexes are missing (no step fetches them again after the proof)'
fi
# shellcheck disable=SC2086
apt-cache $unpinned policy $held > "$results/boot-hold-unpinned.log"
apt-cache policy $held > "$results/boot-hold.log"
[ "$(grep -c 'Candidate: [0-9]' "$results/boot-hold-unpinned.log")" = 9 ] ||
    fail 'the archive offers no kernel to prove the pin against'
[ "$(grep -c 'Candidate: (none)' "$results/boot-hold.log")" = 9 ] || fail 'the APT pin does not hold'
recheck install-plan
if apt-get -s install linux-image-amd64 > "$results/boot-hold-install.log" 2>&1; then
    fail 'apt would install a distribution kernel'
fi
recheck upgrade-plan
if apt-get -s dist-upgrade 2>&1 | grep -E '^Inst (linux-(image|headers|kbuild)|shim|grub-efi|systemd-boot-efi-amd64-signed|debian-installer-)'; then
    fail 'an upgrade would install a distribution kernel or loader'
fi
ls /boot/vmlinuz-* /usr/lib/modules | grep -v -e "^/boot/vmlinuz-$release\$" -e "^$release\$" -e '^/usr/lib/modules:$' -e '^$' &&
    fail 'a kernel other than ours remains'
echo "WAY-IMAGE boot purge: $(wc -l < "$results/boot-purge.list") packages removed, pin holds, only $release remains"

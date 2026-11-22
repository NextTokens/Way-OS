#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, on the Debian base: the Secure Boot refusal probes, assembled and signed in a builder
# guest (tests/way-secureboot/build-probes.sh stages this as the payload's run.sh). With Debian's
# tools from the pinned snapshot (systemd-ukify, systemd-boot-efi, python3-pefile, sbsigntool, cpio), installed
# here by name from the pinned indexes and recorded with their versions:
#   - the rogue module (rogue.ko, the trusted module without its signature) signed with the
#     scratch's rogue test key by the kernel output's own scripts/sign-file, and added to the
#     probe's initramfs as a second archive segment (/way/rogue.ko);
#   - the probe UKI assembled by ukify with Debian's stub, and signed with the project test key;
#   - the product's UKI without its signature (the unsigned case) and signed with the rogue key
#     (the wrong-key case).
# The test keys travel on the read-only payload disk (deleted by the runner when the run ends)
# and are copied to a tmpfs of this guest (refused unless /run is one), removed before anything
# is written to the results. Results (probes/): signed.efi, uki.unsigned.efi, wrong-key.efi,
# tools.tsv and probes.sha256, the digests of the three.
set -eu
[ "$(id -u)" = 0 ] && [ "$PWD" = /way/payload ] && grep -q 'way.payload' /proc/cmdline &&
    [ "$(findmnt -n -o SOURCE /)" = /dev/vda1 ] || {
    echo 'WAY-PROBES FAILED refusing to run outside the builder guest'; exit 2;
}
fail() { echo "WAY-PROBES FAILED $*"; exit 1; }
here=/way/payload
export DEBIAN_FRONTEND=noninteractive
n=0
until ip route | grep -q '^default' || [ $n -ge 30 ]; do sleep 1; n=$((n + 1)); done
ip route | grep -q '^default' || fail 'no network for the archive snapshot (WL_INSTANCE_NET=1)'
sh "$here/.way-apt-snapshot.sh" || fail 'the archive snapshot could not be used'
tools='systemd-ukify systemd-boot-efi python3-pefile sbsigntool cpio'
# shellcheck disable=SC2086  # one package name a word
apt-get install -y --no-install-recommends $tools > "$WAY_RESULTS/apt-install.log" 2>&1 ||
    { tail -n 25 "$WAY_RESULTS/apt-install.log"; fail 'the probe tools could not be installed'; }
apt-get clean
out=$WAY_RESULTS/probes
mkdir -p "$out"
# shellcheck disable=SC2086
dpkg-query -W -f='${Package}\t${Version}\n' $tools > "$out/tools.tsv"
echo "WAY-PROBES tools in the guest: $(awk -F '\t' '{ printf "%s=%s ", $1, $2 }' "$out/tools.tsv")"

[ "$(findmnt -n -o FSTYPE /run)" = tmpfs ] || fail '/run is not a tmpfs: the test keys go on no disk'
keys=$(mktemp -d /run/way-probe-keys.XXXXXXXX)
trap 'rm -rf -- "$keys"' EXIT
install -m 600 "$here/keys/project.key" "$here/keys/rogue.key" "$keys/"
w=$(mktemp -d /var/tmp/way-probes.XXXXXXXX)

# The rogue module, signed with the rogue test key, as a second initramfs segment.
mkdir -p "$w/seg/way"
cp "$here/rogue.ko" "$w/seg/way/rogue.ko"
"$here/sign-file" sha256 "$keys/rogue.key" "$here/keys/rogue.crt" "$w/seg/way/rogue.ko" ||
    fail 'sign-file refused the rogue module'
[ "$(tail -c 28 "$w/seg/way/rogue.ko")" = '~Module signature appended~' ] || fail 'the rogue module carries no signature'
cp "$here/initramfs.cpio.gz" "$w/initrd"
(cd "$w/seg" && printf 'way\nway/rogue.ko\n' | cpio -o -H newc -R 0:0 --quiet | gzip -n -1) >> "$w/initrd" ||
    fail 'the rogue module could not be added to the initramfs'
echo 'WAY-PROBES rogue module signed in the guest with the rogue test key'

# The probe UKI, assembled and signed with the project test key.
/usr/lib/systemd/ukify build --stub=/usr/lib/systemd/boot/efi/linuxx64.efi.stub \
    --linux="$here/bzImage" --initrd="$w/initrd" \
    --cmdline='console=ttyS0,115200 panic=-1' --uname="$(cat "$here/kernel.release")" \
    --os-release='ID=way-probe' --output="$w/probe.unsigned.efi" > "$WAY_RESULTS/ukify.log" 2>&1 ||
    { cat "$WAY_RESULTS/ukify.log"; fail 'ukify'; }
sbsign --key "$keys/project.key" --cert "$here/keys/project.crt" --output "$out/signed.efi" "$w/probe.unsigned.efi" \
    > /dev/null 2>&1 || fail 'sbsign (the probe UKI)'
sbverify --cert "$here/keys/project.crt" "$out/signed.efi" > /dev/null 2>&1 || fail 'the probe UKI does not verify'
echo "WAY-PROBES probe UKI assembled and signed in the guest: ukify $(dpkg-query -W -f='${Version}' systemd-ukify)"

# The product's UKI without its signature, and signed with the rogue key.
cp "$here/product.efi" "$out/uki.unsigned.efi"
while sbverify --list "$out/uki.unsigned.efi" 2>&1 | grep -q '^signature [0-9]'; do
    sbattach --remove "$out/uki.unsigned.efi" > /dev/null 2>&1 || fail 'sbattach --remove'
done
sbsign --key "$keys/rogue.key" --cert "$here/keys/rogue.crt" --output "$out/wrong-key.efi" "$out/uki.unsigned.efi" \
    > /dev/null 2>&1 || fail 'sbsign (the wrong-key UKI)'
echo 'WAY-PROBES unsigned and wrong-key UKIs made in the guest'

rm -rf -- "$keys" "$w"
trap - EXIT
[ ! -e "$keys" ] || fail 'the test keys were not removed from the tmpfs'
(cd "$out" && sha256sum signed.efi uki.unsigned.efi wrong-key.efi) > "$WAY_RESULTS/probes.sha256"
mv "$WAY_RESULTS/probes.sha256" "$out/probes.sha256"
sync
echo 'WAY-PROBES built and signed in the guest'

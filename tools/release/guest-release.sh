#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, on the Debian base: the release steps that sign or finalise, in a builder guest
# (tools/release/guest-release-run.sh stages this as the payload's run.sh). With Debian's tools
# from the pinned snapshot (sbsigntool, python3-virt-firmware, python3-cryptography, python3-pefile, mtools, dosfstools,
# qemu-utils), installed here by name from the pinned indexes and recorded with their versions:
#   - the gate's manifest and signing record of the release kernel's modules, which its own guest
#     build signed (release.py record-guest-modules: the approval role signs the manifest);
#   - the release image: tools/release/resign-image.py on the staging image, every boot file
#     re-signed with the release subkeys through the manifest gate (approval role, then the boot
#     and kernel roles), the kernel embedded in the UKI, the EFI partition normalised;
#   - the release firmware variables: Debian's OVMF blank store (made by the image's builder
#     guest) with the test PK and KEK and the release boot, kernel and kernel-next certificates
#     enrolled by virt-fw-vars.
# The payload (read-only, deleted by the runner when the run ends) holds the release hierarchy;
# its private keys are copied to a tmpfs this script mounts for them (the release scripts take
# their material only below the checkout's local/tmp/way-releasekeys) and removed, the tmpfs
# unmounted, before anything is written to the results. Results: the release image, the gate's files (no
# key), the variable store, tools.tsv and digests of every file returned (release.sha256).
set -eu
[ "$(id -u)" = 0 ] && [ "$PWD" = /way/payload ] && grep -q 'way.payload' /proc/cmdline &&
    [ "$(findmnt -n -o SOURCE /)" = /dev/vda1 ] || {
    echo 'WAY-RELEASE FAILED refusing to run outside the builder guest'; exit 2;
}
fail() { echo "WAY-RELEASE FAILED $*"; exit 1; }
here=/way/payload
export DEBIAN_FRONTEND=noninteractive
n=0
until ip route | grep -q '^default' || [ $n -ge 30 ]; do sleep 1; n=$((n + 1)); done
ip route | grep -q '^default' || fail 'no network for the archive snapshot (WL_INSTANCE_NET=1)'
sh "$here/.way-apt-snapshot.sh" || fail 'the archive snapshot could not be used'
tools='sbsigntool python3-virt-firmware python3-cryptography python3-pefile mtools dosfstools qemu-utils openssl e2fsprogs'
# qemu-utils exactly the staged version (the tool root's [host-run] one): it writes the release qcow2.
# shellcheck disable=SC2086  # one package name a word
apt-get install -y --no-install-recommends $(echo "$tools" | sed "s/qemu-utils/qemu-utils=$(cat "$here/qemu-utils.version")/") \
    > "$WAY_RESULTS/apt-install.log" 2>&1 ||
    { tail -n 25 "$WAY_RESULTS/apt-install.log"; fail 'the release tools could not be installed'; }
apt-get clean
# shellcheck disable=SC2086
dpkg-query -W -f='${Package}\t${Version}\n' $tools > "$WAY_RESULTS/tools.tsv"
echo "WAY-RELEASE tools in the guest: $(awk -F '\t' '{ printf "%s=%s ", $1, $2 }' "$WAY_RESULTS/tools.tsv")"

w=/var/tmp/way-release
mkdir -p "$w"
scratch_disk=$(blkid -L way-scratch) && [ -b "$scratch_disk" ] || fail 'no scratch disk (label way-scratch)'
mount -o noatime "$scratch_disk" "$w" || fail 'the scratch disk could not be mounted'
mkdir -p "$w/tree"
tar -xf "$here/tree.tar" -C "$w/tree"
rk=$w/tree/local/tmp/way-releasekeys
mkdir -p "$rk/build" "$rk/out" "$rk/release"
cp "$here/staging/way-test.qcow2" "$here/staging/manifest" "$rk/out/"

# The private keys: on a tmpfs mounted for them, removed before the results are written.
keys=$rk/release
mount -t tmpfs -o size=16m,mode=0700 way-release-keys "$keys" || fail 'no tmpfs for the release keys'
[ "$(findmnt -n -o FSTYPE "$keys")" = tmpfs ] || fail 'the release keys folder is not a tmpfs'
trap 'rm -rf -- "${keys:?}"/* 2>/dev/null; umount "$keys" 2>/dev/null' EXIT
cp -a "$here/release/." "$keys/"
chmod 600 "$keys"/*.key
cd "$w/tree"
sh tools/guest-qemu-img.sh check "$here/qemu-utils.version" || fail 'the pinned qemu-utils'
export TMPDIR=$rk/build PYTHONDONTWRITEBYTECODE=1 WL_GUEST_QEMU_UTILS=$here/qemu-utils.version
gate=$TMPDIR/gate
mkdir -m 700 "$gate"
# The release kernel's modules, signed in its own guest build: the gate's manifest and record.
python3 tools/release/release.py record-guest-modules "$keys" "$gate/modules.manifest" "$here"/modules/*.ko ||
    fail 'the gate record of the guest-signed modules'
echo "WAY-RELEASE module manifest approved in the guest: $(ls "$here"/modules/*.ko | wc -l) modules"
# The release image, re-signed through the gate. Its tool root is this guest's own system (/), whose
# mtools the step installed: the tree here has no local/toolroot-debian (image/secureboot/disk.py).
SOURCE_DATE_EPOCH=$(cat "$here/source-date-epoch") WL_TOOLROOT=/ python3 tools/release/resign-image.py \
    "$rk/out/way-test.qcow2" "$keys" "$rk/out/way-release.qcow2" || fail 'the release image could not be signed'
echo 'WAY-RELEASE image re-signed in the guest through the manifest gate'
# The release firmware variables.
guid=9ee20b23-c64d-4cdb-a0b1-6db8c8510aad
# shellcheck disable=SC2046  # the boot entry arguments, one a word
virt-fw-vars -i "$here/firmware/blank.fd" --set-pk "$guid" "$here/keys/pk.crt" --add-kek "$guid" "$here/keys/kek.crt" \
    --add-db "$guid" "$keys/boot.crt" --add-db "$guid" "$keys/kernel.crt" --add-db "$guid" "$keys/kernel-next.crt" \
    $(cat "$here/boot-entries.args") --sb -o "$rk/out/enrolled.fd" > "$WAY_RESULTS/enrol.log" 2>&1 ||
    { tail -n 20 "$WAY_RESULTS/enrol.log"; fail 'the release certificates could not be enrolled'; }
echo "WAY-RELEASE firmware variables enrolled in the guest: virt-fw-vars $(dpkg-query -W -f='${Version}' python3-virt-firmware)"
rm -rf -- "${keys:?}"/*
umount "$keys" || fail 'the release keys tmpfs could not be unmounted'
trap - EXIT
[ -z "$(ls -A "$keys")" ] || fail 'the release keys folder is not empty after its tmpfs'

out=$WAY_RESULTS/release
mkdir -p "$out/gate"
cp "$rk/out/way-release.qcow2" "$rk/out/way-release.qcow2.sha256" "$rk/out/enrolled.fd" "$out/"
for file in "$gate"/*; do
    case "$file" in *.key) fail "a key in the gate folder: $file" ;; esac
    cp "$file" "$out/gate/"
done
(cd "$out" && find . -type f ! -name release.sha256 | LC_ALL=C sort | xargs sha256sum) > "$WAY_RESULTS/release.sha256"
mv "$WAY_RESULTS/release.sha256" "$out/release.sha256"
cd /
sync
umount "$w" || fail 'the scratch disk could not be unmounted'
echo 'WAY-RELEASE signed and finalised in the guest'

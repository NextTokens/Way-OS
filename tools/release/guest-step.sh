#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, on the Debian base: one release or test-key step that signs, issues or finalises,
# in a builder guest (tools/release/guest-step-run.sh stages this as the payload's run.sh).
# The payload holds the tracked tree at the caller's commit (tree.tar), the step (steps.sh, written
# by the caller on the host), its inputs (in/) and the private keys it uses (keys/, optional).
# Debian's tools come from the pinned snapshot (openssl, python3-cryptography, python3-pefile,
# python3-virt-firmware, sbsigntool, systemd-boot-tools, qemu-utils, e2fsprogs, mtools,
# dosfstools, fsverity, python3-zstandard, zstd), installed here by name and recorded with their versions. With a scratch disk
# (label way-scratch) the tree and the step's own files are on it.
# The step runs from the tree's root with
#   IN    the inputs (read-only)
#   KEYS  a copy of keys/ on a tmpfs mounted for it, below the tree's local/tmp/way-releasekeys
#         (where tools/release/release.py takes its material)
#   WORK  an empty folder on that tmpfs
#   OUT   the folder whose files come back: on that tmpfs, always for a step with keys or one
#         that returns keys; on the disk only when the host asked for it (out-on-disk, for a
#         step that returns a whole image), which it never does for those (guest-step-run.sh)
#   WL_GUEST_QEMU_UTILS  the staged qemu-utils version (installed exactly), for a shipped qcow2
# Then OUT is written to the results (out/, with out.sha256, the digests of its files) and the
# tmpfs is emptied and unmounted. A step whose results are keys (the issuance) writes them to OUT;
# any other step returns none, which tools/release/guest-step-run.sh checks.
set -eu
[ "$(id -u)" = 0 ] && [ "$PWD" = /way/payload ] && grep -q 'way.payload' /proc/cmdline &&
    [ "$(findmnt -n -o SOURCE /)" = /dev/vda1 ] || {
    echo 'WAY-STEP FAILED refusing to run outside the builder guest'; exit 2;
}
fail() { echo "WAY-STEP FAILED $*"; exit 1; }
here=/way/payload
name=$(cat "$here/name")
export DEBIAN_FRONTEND=noninteractive
n=0
until ip route | grep -q '^default' || [ $n -ge 30 ]; do sleep 1; n=$((n + 1)); done
ip route | grep -q '^default' || fail 'no network for the archive snapshot (WL_INSTANCE_NET=1)'
sh "$here/.way-apt-snapshot.sh" || fail 'the archive snapshot could not be used'
tools='openssl python3-cryptography python3-pefile python3-virt-firmware python3-zstandard sbsigntool systemd-boot-tools qemu-utils e2fsprogs mtools dosfstools fsverity zstd'
# qemu-utils exactly the staged version (the tool root's [host-run] one): a step that writes a
# shipped qcow2 writes it with that (tools/guest-qemu-img.sh, WL_GUEST_QEMU_UTILS).
# shellcheck disable=SC2086  # one package name a word
apt-get install -y --no-install-recommends $(echo "$tools" | sed "s/qemu-utils/qemu-utils=$(cat "$here/qemu-utils.version")/") \
    > "$WAY_RESULTS/apt-install.log" 2>&1 ||
    { tail -n 25 "$WAY_RESULTS/apt-install.log"; fail 'the step tools could not be installed'; }
apt-get clean
# shellcheck disable=SC2086
dpkg-query -W -f='${Package}\t${Version}\n' $tools > "$WAY_RESULTS/tools.tsv"
echo "WAY-STEP tools in the guest: $(awk -F '\t' '{ printf "%s=%s ", $1, $2 }' "$WAY_RESULTS/tools.tsv")"

w=/var/tmp/way-step
mkdir -p "$w"
if scratch_disk=$(blkid -L way-scratch 2>/dev/null) && [ -b "$scratch_disk" ]; then
    mount -o noatime "$scratch_disk" "$w" || fail 'the scratch disk could not be mounted'
fi
mkdir -p "$w/tree"
tar -xf "$here/tree.tar" -C "$w/tree"
step=$w/tree/local/tmp/way-releasekeys/step
mkdir -p "$step"
mount -t tmpfs -o size=256m,mode=0700 way-step "$step" || fail 'no tmpfs for the step'
[ "$(findmnt -n -o FSTYPE "$step")" = tmpfs ] || fail 'the step folder is not a tmpfs'
trap 'rm -rf -- "${step:?}"/* 2>/dev/null; umount "$step" 2>/dev/null' EXIT
mkdir -m 700 "$step/keys" "$step/work"
# OUT on the tmpfs by default (nothing private reaches a disk). On the disk (the scratch disk when
# given) only when the host staged out-on-disk, for a step that returns a whole image, and never
# for a step with keys or one that returns keys (keys-back), whatever was staged.
if [ -f "$here/out-on-disk" ] && [ ! -d "$here/keys" ] && [ ! -e "$here/keys-back" ]; then
    out=/var/tmp/way-step/out; rm -rf /var/tmp/way-step/out
else
    out=$step/out
fi
mkdir -m 700 "$out"
if [ -d "$here/keys" ]; then
    cp -a "$here/keys/." "$step/keys/"
    find "$step/keys" -name '*.key' -exec chmod 600 {} +
fi
sh "$w/tree/tools/guest-qemu-img.sh" check "$here/qemu-utils.version" || fail 'the pinned qemu-utils'
export IN=$here/in KEYS=$step/keys WORK=$step/work OUT=$out PYTHONDONTWRITEBYTECODE=1
export WL_GUEST_QEMU_UTILS=$here/qemu-utils.version
# Debian 13's Python 3.13 has no compression.zstd, which the release readers use: the tree's
# stand-in over python3-zstandard (tools/py313), on the path only then.
if ! python3 -c 'import compression.zstd' 2>/dev/null; then
    PYTHONPATH=$w/tree/tools/py313${PYTHONPATH:+:$PYTHONPATH}
    export PYTHONPATH
fi
cd "$w/tree"
status=0
sh "$here/steps.sh" > "$WAY_RESULTS/steps.log" 2>&1 || status=$?
cd /
[ "$status" = 0 ] || { tail -n 30 "$WAY_RESULTS/steps.log"; fail "the step $name exited $status"; }
# A shipped qcow2's line, on the console too: the host binds the qcow2's record to it.
grep -E '^WAY-QCOW2 ' "$WAY_RESULTS/steps.log" || :
mkdir -p "$WAY_RESULTS/out"
cp -a "$out/." "$WAY_RESULTS/out/"
[ "$out" = "$step/out" ] || rm -rf /var/tmp/way-step/out
(cd "$WAY_RESULTS/out" && find . -type f | sed 's@^\./@@' | LC_ALL=C sort | xargs -r sha256sum) > "$WAY_RESULTS/out.sha256"
rm -rf -- "${step:?}"/*
umount "$step" || fail 'the step tmpfs could not be unmounted'
trap - EXIT
[ -z "$(ls -A "$step")" ] || fail 'the step folder is not empty after its tmpfs'
sync
if findmnt -n "$w" > /dev/null; then umount "$w" || fail 'the scratch disk could not be unmounted'; fi
echo "WAY-STEP done in the guest: $name"

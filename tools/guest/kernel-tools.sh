#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, in the Debian instance: the payload's run.sh that makes the kernel builder's
# prepared disk, once (tools/build-kernel-guest.sh keeps the disk with WL_INSTANCE_COMMIT). It
# grows the root file system to the disk the host made (20G or more), installs exactly the tools
# of kernel-tools.list (each at its pinned version, from the pinned archive snapshot, the only
# package source), checks every one, and records them in /etc/way/kernel-tools. Builds then
# start from this disk without a network and install nothing.
set -eu
[ "$(id -u)" = 0 ] && [ "$PWD" = /way/payload ] && grep -q 'way.payload' /proc/cmdline &&
    [ "$(findmnt -n -o SOURCE /)" = /dev/vda1 ] || {
    echo 'WAY-KTOOLS FAILED refusing to prepare outside the builder guest'; exit 2;
}
fail() { echo "WAY-KTOOLS FAILED $*"; exit 1; }
here=/way/payload
DEBIAN_FRONTEND=noninteractive
export DEBIAN_FRONTEND
# The root partition is the disk's last: it grows to the disk's end, then its file system.
if command -v growpart > /dev/null; then
    growpart /dev/vda 1 > "$WAY_RESULTS/grow.log" 2>&1 || grep -q NOCHANGE "$WAY_RESULTS/grow.log" ||
        { cat "$WAY_RESULTS/grow.log"; fail 'the root partition could not be grown'; }
else
    { sfdisk --relocate gpt-bak-std /dev/vda && echo ', +' | sfdisk --no-reread --force -N 1 /dev/vda &&
        partx -u /dev/vda; } > "$WAY_RESULTS/grow.log" 2>&1 ||
        { cat "$WAY_RESULTS/grow.log"; fail 'the root partition could not be grown'; }
fi
resize2fs /dev/vda1 >> "$WAY_RESULTS/grow.log" 2>&1 || { cat "$WAY_RESULTS/grow.log"; fail 'the root file system could not be grown'; }
echo "WAY-KTOOLS root $(df -h --output=size,avail / | tail -n 1 | tr -s ' ')"
n=0
until ip route | grep -q '^default' || [ $n -ge 30 ]; do sleep 1; n=$((n + 1)); done
ip route | grep -q '^default' || fail 'no network for the archive snapshot (WL_INSTANCE_NET=1)'
sh "$here/.way-apt-snapshot.sh" || fail 'the archive snapshot could not be used'
wanted=$(sed -e '/^#/d' -e '/^[[:space:]]*$/d' "$here/kernel-tools.list")
[ -n "$wanted" ] || fail 'kernel-tools.list names no tool'
# shellcheck disable=SC2086  # package=version, one a word
apt-get install -y --no-install-recommends $(printf '%s\n' "$wanted" | awk 'NF == 2 { print $1 "=" $2 }') \
    > "$WAY_RESULTS/apt-install.log" 2>&1 ||
    { tail -n 25 "$WAY_RESULTS/apt-install.log"; fail 'the pinned tools could not be installed'; }
apt-get clean
# shellcheck disable=SC2086  # package names, one a word
have=$(dpkg-query -W -f='${Package} ${Version}\n' $(printf '%s\n' "$wanted" | awk '{ print $1 }') | LC_ALL=C sort)
[ "$have" = "$(printf '%s\n' "$wanted" | LC_ALL=C sort)" ] ||
    fail "the installed tools are not the pinned ones: $(printf '%s\n' "$have" | tr '\n' ' ')"
install -d -m 755 /etc/way
printf '%s\n' "$have" > /etc/way/kernel-tools
echo "WAY-KTOOLS installed $(printf '%s\n' "$have" | wc -l) pinned tools; root $(df -h --output=avail / | tail -n 1 | tr -d ' ') free"

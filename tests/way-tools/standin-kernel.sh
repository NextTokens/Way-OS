#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Shapes a host test's stand-in kernel output as a guest build booted from the pinned image's own
# kernel: a manifest of every file now in the folder, a record naming that manifest and the pinned
# boot-kernel link (tools/instance/debian/image.env), an empty fragment list. The runners then take
# it as they take any such build (tools/kernel-guest-verify.sh --boot) and the test judges only what
# it tests. Call it after the folder holds its files; a file added later is refused by the check.
# Usage: sh tests/way-tools/standin-kernel.sh <kernel output folder>   (WL: the checkout)
set -eu
[ $# -eq 1 ] && [ -d "$1" ] || { echo "usage: standin-kernel.sh <kernel output folder>" >&2; exit 2; }
if [ -z "${WL:-}" ]; then
    WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .)
    WL=${WL%?}; WL=${WL%?}
fi
. "$WL/tools/instance/debian/image.env"
cd "$1"
find . -type f ! -name '.way-*' | sed 's@^\./@@' | LC_ALL=C sort | while IFS= read -r file; do
    printf '%s  %s\n' "$(sha256sum < "$file" | cut -d ' ' -f 1)" "$file"
done > .way-guest-manifest
: > .way-fragments
printf 'boot-kernel debian-image image=%s release=%s bzImage=%s initrd=%s\nmanifest %s\n' \
    "$WL_INSTANCE_SHA256" "$WL_INSTANCE_KERNEL_RELEASE" "$WL_INSTANCE_KERNEL_SHA256" "$WL_INSTANCE_INITRD_SHA256" \
    "$(sha256sum < .way-guest-manifest | cut -d ' ' -f 1)" > .way-guest-built

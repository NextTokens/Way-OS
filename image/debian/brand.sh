#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, in the Debian image builder (image/debian/builder.sh), ONE call:
#     sh ./debian-brand.sh ROOT
# builds this project's two brand packages (waylinux-brand, waylinux-base-files) here, from the
# brand's sources staged by image/build.sh (brand-src/), with Debian's own python3, python3-pil
# and dpkg-deb from the archive snapshot, at the source date: no file of the brand is made on
# the build machine. The packages land in /var/tmp/way-brand on the builder.
#   ROOT /         the image is the builder's own disk: called BEFORE the package step, which
#                  installs them with the list in its one solver run (packages/debian.py reads
#                  them from /var/tmp/way-brand); its enforce purges python3-pil and
#                  desktop-base with everything else unlisted.
#   ROOT a mount   a root installed fresh (the fresh-root builder's $TARGET): installed into it
#                  here (dpkg --root); python3-pil stays on the builder, which is thrown away.
# The packages' digests and the tools' versions go to the run's results (brand-debs.sha256,
# brand-build-tools.tsv).
set -eu
[ "$(id -u)" = 0 ] && [ "$PWD" = /way/payload ] && grep -q 'way.payload' /proc/cmdline &&
    [ "$(findmnt -n -o SOURCE /)" = /dev/vda1 ] || {
    echo 'WAY-IMAGE FAILED refusing to build the brand outside the builder guest'; exit 2;
}
fail() { echo "WAY-IMAGE FAILED $*"; exit 1; }
[ "$#" = 1 ] || fail 'the brand step takes the target root (/ for the builder'"'"'s own disk)'
root=$1
case "$root" in
    /) ;;
    /*) [ "$(findmnt -n -o TARGET "$root")" = "$root" ] && [ -d "$root/var/lib/dpkg" ] ||
            fail "the brand's target root $root is not a mounted root" ;;
    *) fail "the brand's target root must be an absolute path" ;;
esac
case "${SOURCE_DATE_EPOCH:-}" in ''|*[!0-9]*) fail 'the brand build has no source date';; esac
build=$(cat brand-src/build-id)
case "$build" in *[!0-9a-f]*|'') fail 'the brand build has no commit id';; esac
# The build tool from the snapshot (the only package source here); enforce purges it again.
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3-pil \
    > "$WAY_RESULTS/brand-build-tools.log" 2>&1 || {
    tail -5 "$WAY_RESULTS/brand-build-tools.log"; fail 'python3-pil could not be installed for the brand build';
}
rm -rf /var/tmp/way-brand
python3 -I brand-src/brand.py --base debian stage /var/tmp/way-brand "$build" \
    > "$WAY_RESULTS/brand-build.log" 2>&1 || {
    tail -5 "$WAY_RESULTS/brand-build.log"; fail 'the brand packages did not build in the guest';
}
for name in waylinux-brand waylinux-base-files; do
    [ "$(dpkg-deb -f "/var/tmp/way-brand/$name.deb" Package)" = "$name" ] || fail "the brand build gave no $name"
done
(cd /var/tmp/way-brand && sha256sum waylinux-brand.deb waylinux-base-files.deb) > "$WAY_RESULTS/brand-debs.sha256"
dpkg-query -W -f='${Package}\t${Version}\n' python3 python3-pil dpkg > "$WAY_RESULTS/brand-build-tools.tsv"
sed 's/^/WAY-IMAGE brand package /' "$WAY_RESULTS/brand-debs.sha256"
[ "$root" = / ] && exit 0
# A fresh root: both packages into it in one dpkg run (their maintainer scripts run in it).
dpkg --root="$root" -i /var/tmp/way-brand/waylinux-base-files.deb \
    /var/tmp/way-brand/waylinux-brand.deb > "$WAY_RESULTS/brand-install.log" 2>&1 || {
    tail -5 "$WAY_RESULTS/brand-install.log"; fail "the brand packages could not be installed into $root";
}
for name in waylinux-brand waylinux-base-files; do
    [ "$(dpkg-query --admindir="$root/var/lib/dpkg" -W -f='${db:Status-Abbrev}' "$name")" = 'ii ' ] ||
        fail "$name is not installed in $root"
done
echo "WAY-IMAGE brand installed into $root"

#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, in the Debian image builder (image/debian/builder.sh): this project's two brand
# packages (waylinux-brand, waylinux-base-files). Two entry points:
#
#   sh ./debian-brand.sh build ROOT OUT
#       BEFORE the package step (today's builder) or the bootstrap (the fresh-root builder):
#       builds both packages here, from the brand's sources staged by image/build.sh
#       (brand-src/), with Debian's own python3, python3-pil and dpkg-deb from the archive
#       snapshot, at the source date (no file of the brand is made on the build machine), and
#       leaves exactly the two .deb files in OUT (absolute, not there yet; on the builder, not in
#       a fresh ROOT). The package step or the bootstrap takes OUT as one more local source, so
#       the list resolves in one transaction (waylinux-brand provides desktop-base, which
#       gnome-control-center needs by name) and the enforce step sees them as own.list declares.
#       python3-pil is purged by today's enforce; on the fresh-root builder it never enters the root.
#   sh ./debian-brand.sh check ROOT
#       AFTER the package checks: both packages installed in ROOT, desktop-base not, and ROOT's
#       os-release is the brand's. The strict brand check of the built disk (image/brand-check.py
#       --base debian) is image/build.sh's, on the build machine, and accepts only a pass.
#
# ROOT is / (the image is the builder's own disk) or the mounted fresh root. The packages'
# digests and the tools' versions go to the run's results (brand-debs.sha256, brand-build-tools.tsv).
set -eu
[ "$(id -u)" = 0 ] && [ "$PWD" = /way/payload ] && grep -q 'way.payload' /proc/cmdline &&
    [ "$(findmnt -n -o SOURCE /)" = /dev/vda1 ] || {
    echo 'WAY-IMAGE FAILED refusing to build the brand outside the builder guest'; exit 2;
}
fail() { echo "WAY-IMAGE FAILED $*"; exit 1; }
usage='debian-brand.sh build ROOT OUT | check ROOT (ROOT: / or the mounted fresh root)'
[ "$#" -ge 2 ] || fail "usage: $usage"
step=$1 root=$2
case "$root" in
    /) ;;
    /*) [ "$(findmnt -n -o TARGET "$root")" = "$root" ] || fail "the brand's root $root is not mounted" ;;
    *) fail "the brand's root must be an absolute path" ;;
esac

build() {
    out=$1
    case "$out" in
        /*/*) ;;
        *) fail "the brand's output folder must be an absolute path below a folder" ;;
    esac
    case "$out" in *[!A-Za-z0-9/._-]*|*/../*|*/..|*/./*) fail "the brand's output folder $out is not a plain path";; esac
    [ "$root" = / ] || case "$out/" in "$root"/*) fail "the brand's output folder must be on the builder, not in $root";; esac
    [ ! -e "$out" ] || fail "the brand's output folder $out exists already"
    case "${SOURCE_DATE_EPOCH:-}" in ''|*[!0-9]*) fail 'the brand build has no source date';; esac
    build=$(cat brand-src/build-id)
    case "$build" in *[!0-9a-f]*|'') fail 'the brand build has no commit id';; esac
    # The build tool from the snapshot (the only package source here). Immediately before this,
    # the brand's one package transaction, the indexes in use are checked against the pins again
    # (the image pin unit's --recheck, step brand-build; its build-console.py list requires the
    # line). Where the staged snapshot script has no --recheck yet, there is none to make.
    if grep -q -- '--recheck <step>' /way/payload/.way-apt-snapshot.sh; then
        sh /way/payload/.way-apt-snapshot.sh --recheck brand-build ||
            fail 'the package indexes in use are not the pinned ones (before the brand build)'
    fi
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3-pil \
        > "$WAY_RESULTS/brand-build-tools.log" 2>&1 || {
        tail -5 "$WAY_RESULTS/brand-build-tools.log"; fail 'python3-pil could not be installed for the brand build';
    }
    # brand.py stage replaces its own work folder; only the two packages leave it.
    python3 -I brand-src/brand.py --base debian stage /var/tmp/way-brand-work "$build" \
        > "$WAY_RESULTS/brand-build.log" 2>&1 || {
        tail -5 "$WAY_RESULTS/brand-build.log"; fail 'the brand packages did not build in the guest';
    }
    mkdir "$out"
    for name in waylinux-brand waylinux-base-files; do
        [ "$(dpkg-deb -f "/var/tmp/way-brand-work/$name.deb" Package)" = "$name" ] || fail "the brand build gave no $name"
        cp "/var/tmp/way-brand-work/$name.deb" "$out/$name.deb"
    done
    [ "$(ls -A "$out" | wc -l)" = 2 ] || fail "the brand's output folder $out holds more than its two packages"
    (cd "$out" && sha256sum waylinux-brand.deb waylinux-base-files.deb) > "$WAY_RESULTS/brand-debs.sha256"
    dpkg-query -W -f='${Package}\t${Version}\n' python3 python3-pil dpkg > "$WAY_RESULTS/brand-build-tools.tsv"
    sed 's/^/WAY-IMAGE brand package /' "$WAY_RESULTS/brand-debs.sha256"
}

check() {
    admin=$root/var/lib/dpkg
    [ "$root" != / ] || admin=/var/lib/dpkg
    for name in waylinux-brand waylinux-base-files; do
        [ "$(dpkg-query --admindir="$admin" -W -f='${db:Status-Abbrev}' "$name" 2>/dev/null)" = 'ii ' ] ||
            fail "$name is not installed in $root"
    done
    if dpkg-query --admindir="$admin" -W -f='${db:Status-Abbrev}' desktop-base 2>/dev/null | grep -q '^.i'; then
        fail "desktop-base is installed in $root"
    fi
    release=$root/etc/os-release
    [ "$root" != / ] || release=/etc/os-release
    grep -q '^ID=waylinux$' "$release" || fail "the os-release of $root is not the brand's"
    echo "WAY-IMAGE brand installed in $root (waylinux-brand, waylinux-base-files; os-release ID=waylinux)"
}

case "$step:$#" in
    build:3) build "$3" ;;
    check:2) check ;;
    *) fail "usage: $usage" ;;
esac

#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Unpack the build tools the host lacks into local/toolroot.
#
# Nothing is installed and no root is needed: the packages are fetched from the
# distribution's own archive with `apt-get download` (which checks them against
# the signed package index) and only unpacked. Run: sh tools/fetch-toolroot.sh
set -eu

WL=$(cd "$(dirname "$0")/.." && pwd)
DEBS="$WL/local/downloads/debs"
ROOT="$WL/local/toolroot"
MULTIARCH="x86_64-linux-gnu"

# Kernel build: lexer and parser generators, BTF generator, host-tool headers,
# binding generator. BPF programs: clang and the LLVM tools.
PACKAGES="
m4 flex bison
pahole libdwarves1
libelf-dev zlib1g-dev libzstd-dev libssl-dev libcurl4-openssl-dev libjitterentropy3-dev
pkgconf pkgconf-bin libpkgconf7
bindgen
clang-21 libclang-common-21-dev llvm-21 llvm-21-linker-tools
systemd-ukify systemd-boot-efi
libpam0g-dev
gzip xz-utils zstd lz4 systemd libsystemd-shared systemd-journal-remote libmicrohttpd12t64
e2fsprogs mtools dosfstools
fsverity libfsverity0
"

mkdir -p "$DEBS" "$ROOT"
cd "$DEBS"
for package in $PACKAGES; do
    if ls "${package}_"*.deb >/dev/null 2>&1; then
        continue
    fi
    echo "fetching $package"
    apt-get download "$package"
done

: > "$ROOT/MANIFEST"
for deb in "$DEBS"/*.deb; do
    dpkg-deb -x "$deb" "$ROOT"
    printf '%s %s\n' "$(dpkg-deb -f "$deb" Package)" "$(dpkg-deb -f "$deb" Version)" >> "$ROOT/MANIFEST"
done

# Development packages carry links such as libelf.so -> libelf.so.1 whose
# target belongs to a runtime package the host already has. Point those links
# at the host's copy so the link step finds the library.
for link in "$ROOT/usr/lib/$MULTIARCH"/*.so; do
    [ -L "$link" ] || continue
    [ -e "$link" ] && continue
    target=$(basename "$(readlink "$link")")
    if [ -e "/usr/lib/$MULTIARCH/$target" ]; then
        ln -sfn "/usr/lib/$MULTIARCH/$target" "$link"
    else
        echo "warning: $link has no target on this host ($target)" >&2
    fi
done

# pkg-config is the name the kernel build asks for.
[ -e "$ROOT/usr/bin/pkg-config" ] || ln -s pkgconf "$ROOT/usr/bin/pkg-config"

sort -o "$ROOT/MANIFEST" "$ROOT/MANIFEST"
echo "tool root ready: $(wc -l < "$ROOT/MANIFEST") packages under local/toolroot"

#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, in the image builder after `packages/guest.py sync` installed the build
# tools from the archive snapshot. Compiles and links the Ask programs (broker, answer
# route, CLI) here, against this image's own C library and libcurl, so the image runs them
# on its packaged libraries: no library of the build machine is in an image. The tools are
# purged again by `packages/guest.py enforce`; their versions are recorded beside the
# programs' hashes in /etc/way/guest-built.
set -eu
[ "$(id -u)" = 0 ] && [ "$PWD" = /way/payload ] && grep -q 'way.payload' /proc/cmdline &&
    [ "$(findmnt -n -o SOURCE /)" = /dev/vda1 ] || {
    echo 'WAY-IMAGE FAILED refusing to build outside the builder guest'; exit 2;
}
fail() { echo "WAY-IMAGE FAILED $*"; exit 1; }
out=/var/tmp/way-ask-build
rm -rf /var/tmp/way-ask-build
# The same make file and flags as a build on the development machine; the curl headers
# and library are the image's (its libcurl4-openssl-dev, at the snapshot's version).
# The source and output paths are mapped to the same neutral names there. The product build:
# TEST_MOCK=0 leaves the answer test double out (services/broker/Makefile writes product/).
env -u HOME make -C ask-src/services -f broker/Makefile OUT_ROOT="$out" ASK_ROOT= \
    TEST_MOCK=0 EXTRA_CFLAGS=-Werror > "$WAY_RESULTS/ask-build.log" 2>&1 || {
    tail -20 "$WAY_RESULTS/ask-build.log"; fail 'Ask programs did not build in the guest';
}
# No test double and no test credential in what is installed (image/product_ai_check.py,
# staged with the sources; image/packages/check.py applies the same rule to the built image).
python3 -I ask-src/product_ai_check.py --binaries "$out/product/bin" ||
    fail 'the Ask programs built in the guest are not the product'
install -d /opt/way-ask/bin
for name in wayllm-broker way-askd ai; do
    install -m 755 "$out/product/bin/$name" "/opt/way-ask/bin/$name"
done
rm -rf /var/tmp/way-ask-build
# The builder makes /etc/way only after the package step; this record is written before that.
install -d -m 755 /etc/way
{
    echo '# Built in the image builder from this image'"'"'s staged sources (image/build.sh),'
    echo '# linked against the libraries of the packages below. Format: sha256  path.'
    dpkg-query -W -f='# tool ${Package} ${Version}\n' make gcc libc6-dev libcurl4-openssl-dev
    sha256sum /opt/way-ask/bin/wayllm-broker /opt/way-ask/bin/way-askd /opt/way-ask/bin/ai
} > /etc/way/guest-built
# Each program must run on the image's own loader and find every library in a package.
for name in wayllm-broker way-askd ai; do
    libraries=$(ldd "/opt/way-ask/bin/$name") || fail "$name does not load"
    if printf '%s\n' "$libraries" | grep -q 'not found'; then
        fail "$name lacks a library: $(printf '%s\n' "$libraries" | grep 'not found' | head -1)"
    fi
    for library in $(printf '%s\n' "$libraries" | awk '$2 == "=>" {print $3} $1 ~ /^\// {print $1}'); do
        dpkg -S "$(readlink -f "$library")" > /dev/null 2>&1 ||
            fail "$name loads $library, which no package of the image owns"
    done
done
echo 'WAY-IMAGE Ask programs built in the guest on the image libraries'

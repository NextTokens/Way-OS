#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, in the image builder after its package step installed the build tools from the
# archive snapshot. Compiles and links every program of image/programs.policy that the image
# carries (the standard image's; with the agentic image's two as well when the payload holds
# agentic/, as services/agentic/image.sh stages it), here, with the distribution's own compilers, from the tracked sources
# image/build.sh staged in src/ (and the kernel's interface headers in src/linux), through the
# same recipes and the one flag set (services/compat/buildflags.sh) a build on the development
# machine uses; each program is linked as its policy row states (LINK=dynamic: against this
# image's own libraries, statically only where the row says why). No program is staged built
# (image/packages/check.py --payload refuses a staged file that begins as an ELF object or an
# object archive, and any link or special file).
# The tools are purged again by the package step's enforce; their versions are recorded beside
# the programs' hashes in /etc/way/guest-built, which image/packages/check.py judges on the
# built disk against the policy.
#
#   sh ./guest-build.sh [DESTDIR]
#
# DESTDIR (default /) is the root the programs are installed into, at their rows' paths; the
# record is written to its /etc/way/guest-built. When DESTDIR is the builder's own root, each
# dynamic program is also loaded here (ldd) and every library it loads must be a package's; a
# root built beside the builder may not have its libraries yet, so there that check is left to
# image/packages/check.py, which judges the loader and libraries of every recorded program
# against the built disk's own packages.
#
# To build one more thing: a `recipe <name> <command...>` line below (the command builds into
# "$out/<name>" from "$s", the staged sources); its sources go into the staged list of
# image/build.sh; a compiled file the image carries gets a row in image/programs.policy (with
# <name> as its recipe, a name tools/linkpolicy.py knows), and the loop below installs and
# records it. A file that is not a program (a package to install, for instance) is the
# caller's to take from "$out/<name>" before this script removes the build folder: pass
# WAY_GUEST_BUILD_KEEP=<folder> and the outputs are copied there first.
set -eu
[ "$(id -u)" = 0 ] && [ "$PWD" = /way/payload ] && grep -q 'way.payload' /proc/cmdline &&
    [ "$(findmnt -n -o SOURCE /)" = /dev/vda1 ] || {
    echo 'WAY-IMAGE FAILED refusing to build outside the builder guest'; exit 2;
}
fail() { echo "WAY-IMAGE FAILED $*"; exit 1; }
dest=${1:-/}
case $dest in /*) ;; *) fail "the destination root is not an absolute path: $dest" ;; esac
dest=${dest%/}
[ -d src/linux/include/uapi/linux ] && [ -f src/image/programs.policy ] || fail 'the staged sources are missing'
# The build tools of the package step (image/debian/builder.sh); their versions go into the record.
tools='make gcc libc6-dev libcurl4-openssl-dev rustc libpam0g-dev libssl-dev'
# A fresh build folder: no output of an earlier build can be installed from it.
rm -rf /var/tmp/way-guest-build
mkdir -p /var/tmp/way-guest-build/tmp
cp -a src /var/tmp/way-guest-build/src
s=/var/tmp/way-guest-build/src
out=/var/tmp/way-guest-build/out
kernel=$s/linux
export TMPDIR=/var/tmp/way-guest-build/tmp
# The recipes run in the source folder, whose path the flag set maps to a neutral name.
cd "$s"
log=$WAY_RESULTS/guest-build.log
: > "$log"
# recipe <name> <command...>: one recipe, its output appended to the log, the home folder unset
# (the flag set maps it away only when it is set).
recipe() {
    name=$1
    shift
    echo "== $name" >> "$log"
    env -u HOME "$@" >> "$log" 2>&1 || { tail -n 30 "$log"; fail "the $name programs did not build in the guest"; }
}
recipe w1 make -C "$s/services" BACKEND=kernel OUT="$out/w1" KERNEL_SRC="$kernel" CC=gcc
recipe auditlog make -C "$s/services/auditlog" OUT="$out/auditlog" KERNEL_SRC="$kernel" \
    CC=gcc AR=ar RUSTC=rustc LINK=dynamic OPENSSL_ROOT=/usr
# The product build: TEST_MOCK=0 leaves the answer test double out (services/broker/Makefile);
# the curl headers and library are the image's (ASK_ROOT empty).
recipe ask make -C "$s/services" -f broker/Makefile way-ask OUT_ROOT="$out/ask" ASK_ROOT= \
    TEST_MOCK=0 SAN=0 EXTRA_CFLAGS=-Werror CC=gcc AR=ar
recipe desktop sh "$s/desktop/build.sh" OUT="$out/desktop" KERNEL_SRC="$kernel" SCRATCH="$TMPDIR" \
    CC=gcc AR=ar RUSTC=rustc
recipe prompt sh "$s/desktop/prompt/build.sh" OUT="$out/prompt" KERNEL_SRC="$kernel" SCRATCH="$TMPDIR" \
    PAM_INCLUDE=/usr/include PAM_LIB=/usr/lib/x86_64-linux-gnu CC=gcc AR=ar RUSTC=rustc LINK=dynamic
recipe image sh "$s/image/programs.sh" OUT="$out/image" KERNEL_SRC="$kernel" CC=gcc AR=ar RUSTC=rustc \
    LINK=dynamic
agentic=no
if [ -d /way/payload/agentic ]; then
    agentic=yes
    recipe agentic env WL_AGENTIC_OUT="$out/agentic" WL_AGENTIC_SCRATCH="$TMPDIR/agentic" \
        WL_KERNEL_SRC="$kernel" sh "$s/services/agentic/build.sh" kernel CC=gcc AR=ar RUSTC=rustc LINK=dynamic
fi
# No test double and no test credential in what is installed (image/product_ai_check.py,
# staged with the sources; image/packages/check.py applies the same rule to the built image).
python3 -I "$s/image/product_ai_check.py" --binaries "$out/ask/product/bin" ||
    fail 'the Ask programs built in the guest are not the product'
# The rows of the policy: name, recipe, built path, installed path. The agentic recipe's rows
# belong to the agentic image (services/agentic/image.sh) alone.
rows=$(awk -F ' = ' '
    /^\[/ { if (name != "") print name, recipe, built, path; name = substr($0, 2, length($0) - 2); recipe = built = path = "" }
    $1 == "recipe" { recipe = $2 } $1 == "built" { built = $2 } $1 == "path" { path = $2 }
    END { if (name != "") print name, recipe, built, path }' "$s/image/programs.policy" |
    awk -v agentic="$agentic" '$2 != "agentic" || agentic == "yes"')
[ -n "$rows" ] && [ "$(printf '%s\n' "$rows" | awk 'NF != 4' | wc -l)" = 0 ] ||
    fail 'a row of the policy has no recipe, built file or path'
record=/var/tmp/way-guest-build/guest-built
{
    echo '# Built in the image builder from this image'"'"'s staged sources (image/build.sh) by'
    echo '# image/guest-build.sh, with the tools below from the archive snapshot, each program'
    echo '# linked as image/programs.policy states. Format: sha256  path.'
    # shellcheck disable=SC2086  # package names, one word each
    dpkg-query -W -f='# tool ${Package} ${Version}\n' $tools
    printf '# compiler gcc %s\n' "$(gcc --version | head -n 1)"
    printf '# compiler rustc %s\n' "$(rustc --version)"
} > "$record"
printf '%s\n' "$rows" > /var/tmp/way-guest-build/rows
while read -r name recipe built path; do
    [ -f "$out/$recipe/$built" ] || fail "$name was not built ($recipe/$built)"
    install -D -m 755 "$out/$recipe/$built" "$dest$path"
    printf '%s  %s\n' "$(sha256sum < "$dest$path" | cut -d ' ' -f 1)" "$path" >> "$record"
    # Each dynamic program must run on the image's own loader and find every library in a
    # package (a static program and a file that links no library have neither).
    [ -z "$dest" ] || continue
    status=0
    libraries=$(ldd "$dest$path" 2>&1) || status=$?
    case $libraries in *'not a dynamic executable'*|*'statically linked'*) continue ;; esac
    [ "$status" -eq 0 ] || fail "$name does not load: $(printf '%s\n' "$libraries" | head -n 1)"
    if printf '%s\n' "$libraries" | grep -q 'not found'; then
        fail "$name lacks a library: $(printf '%s\n' "$libraries" | grep 'not found' | head -n 1)"
    fi
    for library in $(printf '%s\n' "$libraries" | awk '$2 == "=>" {print $3} $1 ~ /^\// {print $1}'); do
        dpkg -S "$(readlink -f "$library")" > /dev/null 2>&1 ||
            fail "$name loads $library, which no package of the image owns"
    done
done < /var/tmp/way-guest-build/rows
cd /way/payload
if [ -n "${WAY_GUEST_BUILD_KEEP:-}" ]; then
    mkdir -p "$WAY_GUEST_BUILD_KEEP"
    cp -a "$out/." "$WAY_GUEST_BUILD_KEEP/"
fi
install -d -m 755 "$dest/etc/way"
install -m 644 "$record" "$dest/etc/way/guest-built"
rm -rf /var/tmp/way-guest-build
echo "WAY-IMAGE built in the guest: $(grep -c '^[0-9a-f]\{64\}  /' "$dest/etc/way/guest-built") programs of the policy, on the image libraries"

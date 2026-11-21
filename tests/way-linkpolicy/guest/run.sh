#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY (tests/way-linkpolicy/debian.sh): Debian's compilers from the pinned snapshot,
# every row of image/programs.policy compiled through its recipe from the sources staged
# beside this file, and everything brought back on the results disk. A measurement: nothing
# built here is installed anywhere.
#
# Results: tools.txt (the version of every tool and package used), defaults.txt (what the
# compiler turns on by itself), recipes.txt (one line per recipe: name, exit status), the
# recipes' logs under logs/, the built files under out/<recipe>/, and probe/ (a dynamic Rust
# program and a dynamic C program built with the flag set, for the libraries a target row
# names, and one built with no flag of ours, for the compiler's defaults).
set -u
here=$(cd "$(dirname "$0")" && pwd)
results=${WAY_RESULTS:-/way/results}
work=/var/tmp/way-build
packages='gcc make binutils libc6-dev rustc libpam0g-dev libssl-dev zlib1g-dev libzstd-dev libcurl4-openssl-dev'
sh /way/payload/.way-apt-snapshot.sh || exit 1
apt-get clean
# shellcheck disable=SC2086  # package names, one word each
if ! DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends $packages > "$results/install.log" 2>&1; then
    tail -n 20 "$results/install.log"
    echo 'WAY-LINKPOLICY FAILED the compilers did not install'
    exit 1
fi
crypto_libs='-l static=crypto -l static=z -l static=zstd'
# Debian's static OpenSSL may or may not take its entropy from the jitter library; the recipe
# links it only when the archive's library asks for it.
if nm /usr/lib/x86_64-linux-gnu/libcrypto.a 2>/dev/null | grep -q ' U jent_'; then
    if DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libjitterentropy-dev >> "$results/install.log" 2>&1; then
        packages="$packages libjitterentropy-dev"
        crypto_libs="$crypto_libs -l static=jitterentropy"
    else
        echo 'WAY-LINKPOLICY FAILED libcrypto.a needs the jitter entropy library, which did not install'
    fi
fi
{
    for package in $packages $(dpkg-query -W -f '${source:Package}\n' gcc rustc | sort -u); do
        printf 'package %s %s\n' "$package" "$(dpkg-query -W -f '${Version}' "$package" 2>/dev/null || echo absent)"
    done
    for package in gcc-14 cpp-14 libgcc-14-dev libstd-rust-dev libc6 libpam0g libssl3t64 libcurl4t64 zlib1g libzstd1; do
        printf 'package %s %s\n' "$package" "$(dpkg-query -W -f '${Version}' "$package" 2>/dev/null || echo absent)"
    done
    printf 'tool gcc %s\n' "$(gcc --version | head -n 1)"
    printf 'tool cc %s\n' "$(readlink -f "$(command -v cc)")"
    printf 'tool rustc %s\n' "$(rustc --version)"
    rustc -vV | sed 's/^/tool rustc-vV /'
    printf 'tool ld %s\n' "$(ld --version | head -n 1)"
    printf 'tool ar %s\n' "$(ar --version | head -n 1)"
    printf 'tool make %s\n' "$(make --version | head -n 1)"
} > "$results/tools.txt"
{
    echo '# predefined macros'
    echo | gcc -dM -E - | grep -E '_FORTIFY_SOURCE|__SSP|__CET__|__PIE__|__pie__' | LC_ALL=C sort
    echo '# options on by default'
    gcc -Q --help=common 2>/dev/null | grep -E 'fstack-protector|fstack-clash|fcf-protection|fPIE|fpie|fPIC|fasynchronous-unwind' | tr -s ' \t' ' '
    echo '# linker defaults of the driver (gcc -dumpspecs)'
    gcc -dumpspecs | grep -oE -- '-z [a-z]+|--as-needed|--build-id|-pie|relro|now|--hash-style=[a-z]+' | LC_ALL=C sort | uniq -c
    echo '# ar default'
    ar --help 2>&1 | grep -iE 'deterministic|\[D\]|\[U\]' | sed 's/^ *//'
} > "$results/defaults.txt"
rm -rf "$work"
mkdir -p "$work" "$results/logs" "$results/out" "$results/probe"
cp -a "$here/src" "$work/src"
src=$work/src
out=$work/out
kernel=$src/linux
cd "$src"
# recipe <name> <command...>: run one recipe, its output in a log of its own.
recipe() {
    name=$1
    shift
    status=0
    env -u HOME "$@" > "$results/logs/$name.log" 2>&1 || status=$?
    printf '%s %s\n' "$name" "$status" >> "$results/recipes.txt"
    echo "WAY-LINKPOLICY recipe $name exit=$status"
}
: > "$results/recipes.txt"
recipe w1 make -C "$src/services" BACKEND=kernel OUT="$out/w1" KERNEL_SRC="$kernel" CC=gcc
recipe auditlog make -C "$src/services/auditlog" OUT="$out/auditlog" KERNEL_SRC="$kernel" \
    CC=gcc AR=ar RUSTC=rustc OPENSSL_ROOT=/usr CRYPTO=/usr/lib/x86_64-linux-gnu/libcrypto.a \
    "CRYPTO_LIBS=$crypto_libs"
recipe ask make -C "$src/services" -f broker/Makefile way-ask OUT_ROOT="$out/ask" ASK_ROOT= \
    TEST_MOCK=0 SAN=0 EXTRA_CFLAGS=-Werror CC=gcc AR=ar
recipe agentic env WL_AGENTIC_OUT="$out/agentic" WL_AGENTIC_SCRATCH="$work/agentic-scratch" \
    WL_KERNEL_SRC="$kernel" sh "$src/services/agentic/build.sh" kernel CC=gcc AR=ar RUSTC=rustc
recipe desktop sh "$src/desktop/build.sh" OUT="$out/desktop" KERNEL_SRC="$kernel" CC=gcc AR=ar RUSTC=rustc
recipe prompt sh "$src/desktop/prompt/build.sh" OUT="$out/prompt" KERNEL_SRC="$kernel" \
    PAM_INCLUDE=/usr/include PAM_LIB=/usr/lib/x86_64-linux-gnu CC=gcc AR=ar RUSTC=rustc
recipe image sh "$src/image/programs.sh" OUT="$out/image" KERNEL_SRC="$kernel" CC=gcc RUSTC=rustc
# The libraries a dynamic file needs with these compilers: one small program of each language,
# with the flag set, dynamically linked (the target rows' needed sets).
flags=$src/services/compat/buildflags.sh
printf 'fn main() { println!("{}", std::env::args().count()); }\n' > "$work/probe.rs"
printf '#include <stdio.h>\nint main(int c, char **v) { char b[16]; snprintf(b, sizeof b, "%%s", v[c - 1]); puts(b); return 0; }\n' > "$work/probe.c"
# Each set read on its own (a failure of the flag script ends the payload here, under set -e).
set -e
probe_rust=$(env -u HOME sh "$flags" rust "$src" "$work" /build/probe)
probe_c=$(env -u HOME sh "$flags" c-exe "$src" "$work" /build/probe)
probe_pie=$(sh "$flags" ld-pie)
probe_static=$(sh "$flags" ld-static-pie)
set +e
recipe probe-rust env -u HOME rustc --edition=2024 $probe_rust \
    "$work/probe.rs" -o "$results/probe/rust-dynamic"
recipe probe-c env -u HOME gcc -std=gnu11 -Wall -Wextra -Werror $probe_c \
    $probe_pie "$work/probe.c" -o "$results/probe/c-dynamic"
recipe probe-c-static env -u HOME gcc -std=gnu11 -Wall -Wextra -Werror $probe_c \
    $probe_static "$work/probe.c" -o "$results/probe/c-static-pie"
# What the compiler does with no flag of ours at all (its defaults, as the file shows them).
printf '#include <stdio.h>\n#include <string.h>\nint main(int c, char **v) { char b[16]; strcpy(b, v[c - 1]); puts(b); return 0; }\n' > "$work/plain.c"
recipe probe-plain env -u HOME gcc -O2 -g "$work/plain.c" -o "$results/probe/c-plain"
# Whether a static program keeps the control-flow note depends on the C library's own objects.
for object in /usr/lib/x86_64-linux-gnu/crt1.o /usr/lib/x86_64-linux-gnu/rcrt1.o /usr/lib/x86_64-linux-gnu/crti.o; do
    printf '%s: %s\n' "$object" "$(readelf -n "$object" 2>/dev/null | grep -o 'x86 feature: .*' || echo 'no feature note')"
done > "$results/probe/crt-notes.txt"
# The built files, as they are, beside their logs.
cp -a "$out/." "$results/out/"
find "$results/out" -type f \( -name '*.o' -o -name '*.a' -o -name '*.d' -o -name '*.h' -o -name '*.lock' \) -delete
echo "WAY-LINKPOLICY built $(find "$results/out" -type f | wc -l) files"
failed=$(awk '$2 != 0' "$results/recipes.txt" | wc -l)
echo "WAY-LINKPOLICY recipes failed=$failed"
exit 0

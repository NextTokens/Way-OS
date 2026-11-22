#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, in the Debian builder guest: the payload's run.sh of tools/build-kernel-guest.sh.
# Builds the kernel with Debian's own tools from the pinned archive snapshot, from the tracked
# inputs the host staged, through the same tools/build-kernel.sh with its toolchain set to
# Debian's (WL_KERNEL_TOOLCHAIN=debian), and writes the results with a manifest of their digests
# under $WAY_RESULTS/kernel. The tools are installed into this throwaway instance only; no image
# carries them.
#
# The payload, as tools/build-kernel-guest.sh stages it:
#   linux.tar.xz      the upstream release tarball (kernel/base.env pins its SHA-256)
#   series/, series.tree   kernel/series/*.patch and the tree they must give
#   commit-date       "<seconds> <zone>": the committer date of the kernel tree the caller named,
#                     given to the commits made here, so that the build's time stamp and the
#                     source date are that tree's, as in a host build of it
#   name, fragments   the configuration: way-<name>.config and the further fragments, relative
#                     to the staged checkout
#   waylinux/         the staged checkout: tools/build-kernel.sh, env.sh, kernel/base.env and
#                     the fragments
# The tree is made as tools/check-series.sh makes it (the tarball imported into a fresh
# repository, the series applied with git am) and must hold the tree kernel/series.tree names,
# with nothing else in its folder; the build never sees another tree.
set -eu
[ "$(id -u)" = 0 ] && [ "$PWD" = /way/payload ] && grep -q 'way.payload' /proc/cmdline &&
    [ "$(findmnt -n -o SOURCE /)" = /dev/vda1 ] || {
    echo 'WAY-KBUILD FAILED refusing to build outside the builder guest'; exit 2;
}
fail() { echo "WAY-KBUILD FAILED $*"; exit 1; }
here=/way/payload
started=$(date +%s)
os_id=$(. /etc/os-release && printf '%s' "$ID")
[ "$os_id" = debian ] || fail "this guest is not Debian ($os_id)"
DEBIAN_FRONTEND=noninteractive
export DEBIAN_FRONTEND
n=0
until ip route | grep -q '^default' || [ $n -ge 30 ]; do sleep 1; n=$((n + 1)); done
ip route | grep -q '^default' || fail 'no network for the archive snapshot (WL_INSTANCE_NET=1)'
sh "$here/.way-apt-snapshot.sh" || fail 'the archive snapshot could not be used'
# What the kernel build takes (the table of point 1 in the unit's record): the C compiler and
# binutils, make, the lexer and parser generators, bc and perl, the host tools' headers (libelf,
# OpenSSL), the certificate tool, pahole for the type information, bindgen with libclang and its
# headers, Debian's rustc-web with its standard library and library sources, git for the tree,
# and the compression and module tools.
tools='make gcc libc6-dev binutils flex bison m4 bc perl python3 libelf-dev libssl-dev openssl
    dwarves bindgen libclang1-19 libclang-common-19-dev rustc-web libstd-rust-web-dev rust-web-src
    git xz-utils gzip zstd cpio kmod pkgconf'
# shellcheck disable=SC2086  # one package name a word
apt-get install -y --no-install-recommends $tools > "$WAY_RESULTS/apt-install.log" 2>&1 ||
    { tail -n 25 "$WAY_RESULTS/apt-install.log"; fail 'the build tools could not be installed'; }
apt-get clean
echo "WAY-KBUILD tools installed in $(( $(date +%s) - started ))s"

# Debian's rustc-web: the compiler its package installs, its library sources, and libclang.
rustc=
for file in $(dpkg -L rustc-web | grep '/bin/rustc'); do
    [ -f "$file" ] && [ -x "$file" ] || continue
    case $("$file" --version 2>/dev/null) in "rustc 1."*) rustc=$file; break ;; esac
done
[ -n "$rustc" ] || fail "rustc-web installs no rustc ($(dpkg -L rustc-web | grep /bin/ | tr '\n' ' '))"
core=$(dpkg -L rust-web-src | grep '/library/core/src/lib\.rs$' | head -n 1)
[ -n "$core" ] || fail 'rust-web-src holds no library/core/src/lib.rs'
rust_lib_src=${core%/core/src/lib.rs}
libclang=$(dpkg -L libclang1-19 | grep '/llvm-19/lib/libclang[-.0-9]*\.so[.0-9]*$' | head -n 1)
[ -n "$libclang" ] || fail 'libclang1-19 holds no libclang under llvm-19/lib'

w=/var/tmp/way-kbuild
rm -rf "$w"
mkdir -p "$w/tmp"
cp -a "$here/waylinux" "$w/waylinux"
. "$w/waylinux/kernel/base.env"
have=$(sha256sum < "$here/linux.tar.xz" | cut -d ' ' -f 1)
[ "$have" = "$WL_KERNEL_SHA256" ] || fail "the tarball has the SHA-256 $have, not the one kernel/base.env pins"
# The tree, as tools/check-series.sh makes it; the commits carry a placeholder identity and the
# caller's tree's committer date.
read -r seconds zone < "$here/commit-date"
case "$seconds:$zone" in
*[!0-9:+-]*|:*|*:) fail "commit-date is not '<seconds> <zone>'" ;;
esac
export GIT_AUTHOR_NAME=check-series GIT_AUTHOR_EMAIL=check-series@example.invalid
export GIT_COMMITTER_NAME=check-series GIT_COMMITTER_EMAIL=check-series@example.invalid
export GIT_COMMITTER_DATE="$seconds $zone"
mkdir "$w/linux"
tar -xf "$here/linux.tar.xz" -C "$w/linux" --strip-components=1
git -C "$w/linux" init -q -b main
git -C "$w/linux" add -A
GIT_AUTHOR_DATE="$seconds $zone" git -C "$w/linux" commit -q -m "Import Linux $WL_KERNEL_VERSION"
git -C "$w/linux" tag "base-v$WL_KERNEL_VERSION"
git -C "$w/linux" -c commit.gpgsign=false am -q --keep-cr "$here"/series/*.patch ||
    fail "the series does not apply to base-v$WL_KERNEL_VERSION"
# Files of the tarball that its .gitignore files name are not in the tree: they go, so the
# folder holds the tree and nothing else.
git -C "$w/linux" clean -q -f -d -x
tree=$(git -C "$w/linux" rev-parse 'HEAD^{tree}')
[ "$tree" = "$(cat "$here/series.tree")" ] || fail "the series gives the tree $tree, not the one kernel/series.tree names"
[ -z "$(git -C "$w/linux" status --porcelain --ignored --untracked-files=all)" ] ||
    fail 'the kernel tree holds files outside its commit'
echo "WAY-KBUILD tree $tree from linux-$WL_KERNEL_VERSION.tar.xz and $(ls "$here"/series/*.patch | wc -l) patches"

name=$(cat "$here/name")
fragments=
for fragment in $(cat "$here/fragments"); do
    fragments="${fragments:+$fragments }$w/waylinux/$fragment"
done
df -h / > "$WAY_RESULTS/disk-before.txt"
status=0
(cd "$w" && env -u LOCALVERSION HOME=/root TMPDIR="$w/tmp" WL_KERNEL_TOOLCHAIN=debian \
    WL_KERNEL_RUSTC="$rustc" WL_KERNEL_RUST_LIB_SRC="$rust_lib_src" \
    WL_KERNEL_LIBCLANG_PATH="$(dirname "$libclang")" WL_KERNEL_SRC="$w/linux" WL_KERNEL_OUT="$w/out" \
    WL_KERNEL_FRAGMENTS="$fragments" WL_JOBS="$(cat "$here/jobs")" \
    sh "$w/waylinux/tools/build-kernel.sh" "$name") > "$WAY_RESULTS/build.log" 2>&1 || status=$?
df -h / > "$WAY_RESULTS/disk-after.txt"
[ "$status" -eq 0 ] || { grep -E 'error|Error|build-kernel:' "$WAY_RESULTS/build.log" | tail -n 30; fail "tools/build-kernel.sh exited $status"; }
# The build's own verdicts, as it printed them here: the fragment validation and, for a product
# configuration, the product gate (tools/product-kernel.py).
grep -E '^(product-kernel|build-kernel): ' "$WAY_RESULTS/build.log" | sed 's/^/WAY-KBUILD gate: /'
echo "WAY-KBUILD built in $(( $(date +%s) - started ))s"

# The results: the kernel image, the map, the configuration and release, the module lists and
# every module, and the type information (the .BTF section of vmlinux); vmlinux itself stays
# here, its digest in the record.
out=$w/out
res=$WAY_RESULTS/kernel
mkdir -p "$res"
files='arch/x86/boot/bzImage System.map .config include/config/kernel.release Module.symvers
    modules.order modules.builtin modules.builtin.modinfo'
while read -r object; do
    files="$files ${object%.o}.ko"
done < "$out/modules.order"
for file in $files; do
    [ -f "$out/$file" ] || fail "the build left no $file"
    install -D -m 644 "$out/$file" "$res/$file"
done
objcopy -O binary --only-section=.BTF "$out/vmlinux" "$res/vmlinux.btf"
[ -s "$res/vmlinux.btf" ] || fail 'vmlinux has no type information (.BTF)'
(cd "$res" && find . -type f ! -name MANIFEST | sed 's@^\./@@' | LC_ALL=C sort | xargs sha256sum) > "$WAY_RESULTS/MANIFEST"
mv "$WAY_RESULTS/MANIFEST" "$res/MANIFEST"
{
    echo '# Built in the Debian builder guest by tools/guest/build-kernel.sh with these tools from'
    echo '# the pinned archive snapshot. Format: tool <package> <version>, then the compilers.'
    # shellcheck disable=SC2086  # one package name a word
    dpkg-query -W -f='tool ${Package} ${Version}\n' $tools
    printf 'compiler %s\n' "$(gcc --version | head -n 1)"
    printf 'compiler %s (%s)\n' "$("$rustc" --version)" "$rustc"
    printf 'compiler %s\n' "$(bindgen --version | head -n 1)"
    printf 'compiler pahole %s\n' "$(pahole --version)"
    printf 'tree %s\n' "$tree"
    printf 'vmlinux %s\n' "$(sha256sum < "$out/vmlinux" | cut -d ' ' -f 1)"
} > "$WAY_RESULTS/BUILD"
mv "$WAY_RESULTS/BUILD" "$res/BUILD"
echo "WAY-KBUILD results: $(wc -l < "$res/MANIFEST") files, release $(cat "$res/include/config/kernel.release"), $(( $(date +%s) - started ))s"

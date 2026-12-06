#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, in the Debian builder guest: the payload's run.sh of tools/build-kernel-guest.sh.
# Builds the kernel with Debian's own tools from the pinned archive snapshot, from the tracked
# inputs the host staged, through the same tools/build-kernel.sh with its toolchain set to
# Debian's (WL_KERNEL_TOOLCHAIN=debian), and writes the results with a manifest of their digests
# under $WAY_RESULTS/kernel. It runs on an overlay of the builder's prepared disk, which holds
# the pinned tools (tools/guest/kernel-tools.sh), without a network: nothing is installed here,
# and no image carries the tools.
#
# The payload, as tools/build-kernel-guest.sh stages it:
#   linux.tar.xz      the upstream release tarball (kernel/base.env pins its SHA-256)
#   series/, series.tree   kernel/series/*.patch and the tree they must give
#   commit-date       "<seconds> <zone>": the committer date of the kernel tree the caller named,
#                     given to the commits made here, so that the build's time stamp and the
#                     source date are that tree's, as in a host build of it
#   waylinux/kernel/series.commit and series.epoch, when the caller uses the canonical
#                     checkout: run the same public materializer and verify its HEAD
#   name, fragments   the configuration: way-<name>.config and the further fragments, relative
#                     to the staged checkout
#   waylinux/         the staged checkout: what tools/build-kernel.sh and its helpers read
#                     (tools/build-kernel-guest.sh derives it) and the fragments; a fragment from
#                     outside the checkout is under waylinux/.fragments/
#   out-inputs/       files the configuration names that the build reads from its output folder
#                     (the module signing certificate, never a private key), put into the output
#                     before the build
#   sign/             present for a variant whose modules are signed: the private key (key.pem)
#                     and its certificate (cert.pem), on this read-only payload disk only; the key
#                     is copied to a tmpfs of this guest for the signing pass after the build and
#                     removed there before the export; it never enters the output
#   kernel-tools.list the pinned tools; the prepared disk (tools/guest/kernel-tools.sh) holds
#                     exactly these, checked here
#   export.list       what the build tree gives back besides the image and the modules
#                     (tools/guest/kernel-export.list)
#   compare-off.py    the hook's compiled-off comparison (tests/way-hook/compare-off.py), run here
#                     in the build tree for a configuration with CONFIG_WAY_HOOK; its report comes
#                     back as compare-off.txt, in the manifest
#   builder_guest.py  the shared builder-guest test (tools/builder_guest.py) when the tree has it:
#                     compare-off.py takes this guest's own binutils only when it says so
#   min-free-mb       the free space the build needs at its start, in MiB; less fails at once
#   modules           the external module folders to build after the kernel (paths in the
#                     staged checkout, one a line; empty for most variants)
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
# The tools: the prepared disk's record, the installed packages and the pinned list agree.
wanted=$(sed -e '/^#/d' -e '/^[[:space:]]*$/d' "$here/kernel-tools.list" | LC_ALL=C sort)
[ -f /etc/way/kernel-tools ] || fail 'this disk is not the kernel builder'"'"'s prepared disk (no /etc/way/kernel-tools)'
[ "$(LC_ALL=C sort /etc/way/kernel-tools)" = "$wanted" ] ||
    fail 'the prepared disk holds other tools than kernel-tools.list pins'
# shellcheck disable=SC2086  # package names, one a word
tools=$(printf '%s\n' "$wanted" | awk '{ print $1 }')
# shellcheck disable=SC2086
have=$(dpkg-query -W -f='${Package} ${Version}\n' $tools | LC_ALL=C sort)
[ "$have" = "$wanted" ] || fail "the installed tools are not the pinned ones: $(printf '%s\n' "$have" | tr '\n' ' ')"
# Their installed files, against the checksums their packages carry (dpkg --verify): a changed
# file refuses the build.
# shellcheck disable=SC2086
changed=$(dpkg --verify $tools 2>&1) || :
[ -z "$changed" ] || fail "a file of the pinned tools is not the one its package installed: $(printf '%s\n' "$changed" | head -n 3 | tr '\n' ' ')"
echo "WAY-KBUILD tools: $(printf '%s\n' "$have" | wc -l) pinned, versions and installed files checked"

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

# The build folder is the run's empty scratch disk (WL_INSTANCE_SCRATCH_SIZE, label way-scratch).
w=/var/tmp/way-kbuild
scratch_disk=$(blkid -L way-scratch) && [ -b "$scratch_disk" ] || fail 'no scratch disk (label way-scratch)'
mkdir -p "$w"
mount -o noatime "$scratch_disk" "$w" || fail 'the scratch disk could not be mounted'
[ -z "$(ls -A "$w" | grep -v '^lost+found$')" ] || fail 'the scratch disk is not empty'
mkdir -p "$w/tmp"
# The free space the largest build needs, or nothing starts.
need=$(cat "$here/min-free-mb")
free=$(df -m --output=avail "$w" | tail -n 1 | tr -d ' ')
[ "$free" -ge "$need" ] ||
    fail "the build's scratch disk has ${free} MiB free at the start; a build needs ${need} MiB (WL_KERNEL_GUEST_MIN_FREE_MB): give it a larger one (WL_KERNEL_GUEST_DISK)"
echo "WAY-KBUILD scratch: ${free} MiB free"
cp -a "$here/waylinux" "$w/waylinux"
. "$w/waylinux/kernel/base.env"
have=$(sha256sum < "$here/linux.tar.xz" | cut -d ' ' -f 1)
[ "$have" = "$WL_KERNEL_SHA256" ] || fail "the tarball has the SHA-256 $have, not the one kernel/base.env pins"
# For a canonical input, run the public materializer on this read-only payload.
# A historical or explicitly supplied same-tree commit keeps its original replay.
canonical_head=
if [ -f "$w/waylinux/kernel/series.commit" ]; then
    mkdir "$w/downloads"
    ln -s "$here/linux.tar.xz" "$w/downloads/linux-$WL_KERNEL_VERSION.tar.xz"
    ln -s "$here/series" "$w/waylinux/kernel/series"
    ln -s "$here/series.tree" "$w/waylinux/kernel/series.tree"
    WL_KERNEL_OFFLINE=1 WL_KERNEL_DOWNLOADS="$w/downloads" \
        python3 -B "$w/waylinux/tools/materialize-kernel.py" --into "$w/linux" ||
        fail 'the public kernel commit did not materialize'
    canonical_head=$(git -C "$w/linux" rev-parse HEAD)
    [ "$canonical_head" = "$(cat "$w/waylinux/kernel/series.commit")" ] ||
        fail 'the materialized kernel HEAD differs from the requested commit'
    echo "WAY-KBUILD source-commit $canonical_head"
else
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
fi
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
ext_modules=
for rel in $(cat "$here/modules"); do
    ext_modules="${ext_modules:+$ext_modules }$w/waylinux/$rel"
done
mkdir -p "$w/out"
[ ! -d "$here/out-inputs" ] || cp -a "$here/out-inputs/." "$w/out/"
df -h "$w" > "$WAY_RESULTS/disk-before.txt"
status=0
libclang_dir=$(dirname -- "$libclang" && echo .)
libclang_dir=${libclang_dir%?}; libclang_dir=${libclang_dir%?}
(cd "$w" && env -u LOCALVERSION HOME=/root TMPDIR="$w/tmp" WL_KERNEL_TOOLCHAIN=debian \
    WL_KERNEL_RUSTC="$rustc" WL_KERNEL_RUST_LIB_SRC="$rust_lib_src" \
    WL_KERNEL_LIBCLANG_PATH="$libclang_dir" WL_KERNEL_SRC="$w/linux" WL_KERNEL_OUT="$w/out" \
    WL_KERNEL_FRAGMENTS="$fragments" WL_KERNEL_MODULES="$ext_modules" WL_JOBS="$(cat "$here/jobs")" \
    sh "$w/waylinux/tools/build-kernel.sh" "$name") > "$WAY_RESULTS/build.log" 2>&1 || status=$?
df -h "$w" > "$WAY_RESULTS/disk-after.txt"
[ "$status" -eq 0 ] || { grep -E 'error|Error|build-kernel:' "$WAY_RESULTS/build.log" | tail -n 30; fail "tools/build-kernel.sh exited $status"; }
# The build's own verdicts, as it printed them here: the fragment validation and, for a product
# configuration, the product gate (tools/product-kernel.py).
grep -E '^(product-kernel|build-kernel): ' "$WAY_RESULTS/build.log" | sed 's/^/WAY-KBUILD gate: /'
echo "WAY-KBUILD built in $(( $(date +%s) - started ))s"

# The module signing pass, in this guest (sign/ staged by tools/build-kernel-guest.sh): every
# module of modules.order and of the external module folders, with this tree's own
# scripts/sign-file and the staged key; the signed modules are what the export lists. The key is on
# a tmpfs of this guest only and is removed before anything is exported.
if [ -d "$here/sign" ]; then
    [ -f "$here/sign/key.pem" ] && [ -f "$here/sign/cert.pem" ] || fail 'sign/ without key.pem and cert.pem'
    [ -x "$w/out/scripts/sign-file" ] || fail 'the build made no scripts/sign-file to sign its modules with'
    [ "$(findmnt -n -o FSTYPE /run)" = tmpfs ] || fail '/run is not a tmpfs: the signing key goes on no disk'
    keys=$(mktemp -d /run/way-ksign.XXXXXXXX)
    install -m 600 "$here/sign/key.pem" "$keys/key.pem"
    signed=0
    for ko in $(sed 's/\.o$/.ko/' "$w/out/modules.order") \
              $(for rel in $(cat "$here/modules"); do (cd "$w/out" && find "extmod/$rel" -maxdepth 1 -type f -name '*.ko'); done); do
        [ -f "$w/out/$ko" ] || { rm -rf -- "$keys"; fail "no module $ko to sign"; }
        "$w/out/scripts/sign-file" sha256 "$keys/key.pem" "$here/sign/cert.pem" "$w/out/$ko" ||
            { rm -rf -- "$keys"; fail "sign-file refused $ko"; }
        [ "$(tail -c 28 "$w/out/$ko")" = '~Module signature appended~' ] ||
            { rm -rf -- "$keys"; fail "$ko carries no signature after sign-file"; }
        signed=$((signed + 1))
    done
    rm -rf -- "$keys"
    [ ! -e "$keys" ] || fail 'the signing key was not removed from the tmpfs'
    cert_digest=$(sha256sum < "$here/sign/cert.pem" | cut -d ' ' -f 1)
    tool_digest=$(sha256sum < "$w/out/scripts/sign-file" | cut -d ' ' -f 1)
    printf 'module-signing guest modules=%s cert=%s sign-file=%s\n' "$signed" "$cert_digest" "$tool_digest" \
        > "$WAY_RESULTS/module-signing"
    echo "WAY-KBUILD modules signed in the guest: $signed, certificate sha256 $cert_digest, this tree's scripts/sign-file"
fi

# The hook's compiled-off comparison (tests/way-hook/compare-off.py --tree), for a configuration
# with the hook: it compiles in this build tree (the fork's mm/oom_kill.o command, the generated
# configuration and headers) with this guest's compiler, against base-v$WL_KERNEL_VERSION's source
# in this tree's repository, which no output gives back; its report and exit status come back in
# the results (compare-off.txt), which the host judges (compare-off.py with no argument). A
# comparison that fails does not fail the build: it is the report's verdict.
if grep -Eq '^CONFIG_WAY_HOOK=[ym]$' "$w/out/.config"; then
    compare_status=0
    (cd "$w" && env HOME=/root TMPDIR="$w/tmp" WL_KERNEL_SRC="$w/linux" WL_KERNEL_OUT="$w/out" \
        python3 -I "$here/compare-off.py" --tree) > "$w/compare-off.txt" 2>&1 || compare_status=$?
    echo "compare-off: exit $compare_status" >> "$w/compare-off.txt"
    echo "WAY-KBUILD compare-off: exit $compare_status ($(grep -c ': PASS (' "$w/compare-off.txt") PASS lines)"
fi

# The results: the files of export.list (the kernel image and vmlinux with its type
# information, the map, the configuration and release, the module lists, the signing program),
# every module, and the comparison's report when it ran.
out=$w/out
res=$WAY_RESULTS/kernel
mkdir -p "$res"
# A file marked if-built is given back when this configuration made it.
files=$(sed -e '/^#/d' -e '/^[[:space:]]*$/d' "$here/export.list" | while read -r file flags; do
    case " $flags " in *' if-built '*) [ -e "$w/out/$file" ] || continue ;; esac
    printf '%s\n' "$file"
done)
while read -r object; do
    files="$files ${object%.o}.ko"
done < "$out/modules.order"
# The external modules (extmod/<folder>/*.ko), each folder's modules.
for rel in $(cat "$here/modules"); do
    built=$(cd "$out" && find "extmod/$rel" -maxdepth 1 -type f -name '*.ko' | LC_ALL=C sort)
    [ -n "$built" ] || fail "the external module folder $rel built no module"
    files="$files $built"
done
for file in $files; do
    [ -f "$out/$file" ] || fail "the build left no $file"
    if [ -x "$out/$file" ]; then mode=755; else mode=644; fi
    install -D -m "$mode" "$out/$file" "$res/$file"
done
[ ! -f "$w/compare-off.txt" ] || install -m 644 "$w/compare-off.txt" "$res/compare-off.txt"
objcopy -O binary --only-section=.BTF "$out/vmlinux" "$WAY_RESULTS/btf" && [ -s "$WAY_RESULTS/btf" ] ||
    fail 'vmlinux has no type information (.BTF)'
rm -f "$WAY_RESULTS/btf"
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
    [ -z "$canonical_head" ] || printf 'source-commit %s\n' "$canonical_head"
    printf 'tree %s\n' "$tree"
    printf 'vmlinux %s\n' "$(sha256sum < "$out/vmlinux" | cut -d ' ' -f 1)"
    printf 'disk free-at-start-mib=%s free-after-mib=%s used-by-build-mib=%s\n' "$free" \
        "$(df -m --output=avail "$w" | tail -n 1 | tr -d ' ')" "$(du -sm "$w" | cut -f 1)"
} > "$WAY_RESULTS/BUILD"
mv "$WAY_RESULTS/BUILD" "$res/BUILD"
echo "WAY-KBUILD results: $(wc -l < "$res/MANIFEST") files, release $(cat "$res/include/config/kernel.release"), $(( $(date +%s) - started ))s"
# Nothing in flight on the scratch disk when the run ends.
cd /
umount "$w" || fail 'the scratch disk could not be unmounted'

#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The guest path of tools/build-kernel.sh (WL_KERNEL_BUILDER=guest; that script calls this one
# after its own checks, with the variant's name, the kernel tree, the output and the resolved
# fragments). The kernel and its modules are built in the Debian builder guest
# (tools/guest/build-kernel.sh) with Debian's compilers from the pinned archive snapshot,
# installed into that throwaway instance only, from tracked inputs only:
#   - the tree: the upstream tarball kernel/base.env pins, with kernel/series applied, which must
#     give the tree kernel/series.tree names (as tools/check-series.sh checks). The tree the
#     caller names (WL_KERNEL_SRC) must hold that very tree, committed and clean: it is the tree
#     that is built, rebuilt from the tracked inputs, and its commit's committer date is the
#     build's source date, as in a host build of it;
#   - the configuration: the same fragments, through the same tools/build-kernel.sh (with
#     Debian's toolchain, WL_KERNEL_TOOLCHAIN=debian), with the same fixed values for
#     reproducibility: the build identity, the time stamp, the path maps.
# The results come back as files with a manifest of their SHA-256 digests (the files of
# tools/guest/kernel-export.list: the kernel image, vmlinux with its type information, the map,
# the configuration, the module lists, the signing program; and every module), checked here
# before anything is put into the output; the output gets .way-guest-built (the guest's record of
# the pinned tools, the compilers, the fragments' digests and the scratch disk's free space) and
# is never a host build tree.
#
# The guest is CPU work, not a timing-sensitive test: it does not take the guest lane. It takes
# one of the two kernel build slots (local/locks/build.0, build.1) as a host build does, with at
# most 8 virtual CPUs (WL_JOBS, default 8), under nice -n 10.
#   WL_KERNEL_GUEST_BOOT     the kernel output the builder guest itself boots, used as it is
#                            (required: asking tools/kernel-out.sh for one could start a build,
#                            and with WL_KERNEL_BUILDER=guest a guest build waiting for itself)
#   WL_KERNEL_GUEST_SECONDS  time limit of the guest (default 7200)
set -eu
unset CDPATH
WL=$(cd -P -- "$(dirname -- "$0")/.." && pwd -P)
fail() { echo "build-kernel-guest: $*" >&2; exit 1; }
[ $# -ge 4 ] || fail "usage (from tools/build-kernel.sh): build-kernel-guest.sh <name> <kernel tree> <output> <fragment>..."
NAME=$1 SRC=$2 OUT=$3
shift 3
case "$NAME" in ''|*[!a-z0-9-]*) fail "the name $NAME: refused: only a-z, 0-9 and '-'" ;; esac
JOBS=${WL_JOBS:-8}
case "$JOBS" in ''|*[!0-9]*) fail "WL_JOBS $JOBS is not a number" ;; esac
[ "$JOBS" -ge 1 ] && [ "$JOBS" -le 8 ] || fail "WL_JOBS $JOBS: the builder guest has at most 8 virtual CPUs"
. "$WL/kernel/base.env"

# The tree asked for is the series' tree, committed, with nothing beside it.
want=$(cat "$WL/kernel/series.tree")
have=$(git -C "$SRC" rev-parse 'HEAD^{tree}' 2>/dev/null) ||
    fail "the kernel tree $SRC is not a git tree: the guest builds the tree of kernel/series only"
[ "$have" = "$want" ] ||
    fail "the kernel tree $SRC holds the tree $have, not the one kernel/series.tree names ($want): the guest builds that one only"
[ -z "$(git -C "$SRC" status --porcelain --untracked-files=all)" ] ||
    fail "the kernel tree $SRC has changes or untracked files: the guest builds its commit only"
# '<seconds> <zone>' ('%ci' ends with the zone; '%cz' is not known to every git).
commit_date=$(git -C "$SRC" show -s --format='%ct %ci' HEAD | awk 'NF == 4 { print $1, $4 }')
case "$commit_date" in [0-9]*' '[+-][0-9][0-9][0-9][0-9]) ;; *) fail "cannot read the committer date of $SRC" ;; esac
tarball=$WL/local/downloads/linux-$WL_KERNEL_VERSION.tar.xz
[ -f "$tarball" ] || fail "no $tarball (sh tools/fetch-kernel.sh fetches and checks it)"
[ "$(sha256sum < "$tarball" | cut -d ' ' -f 1)" = "$WL_KERNEL_SHA256" ] ||
    fail "$tarball has not the SHA-256 kernel/base.env pins"

# The output: new, an earlier guest build's (whose files are replaced), or one holding only
# what a builder script put there for the build (a signing key); never a host build tree.
mkdir -p -- "$OUT"
OUT=$(cd -P -- "$OUT" && pwd -P)
[ "$OUT" != / ] || fail "the output cannot be the root directory"
if [ ! -f "$OUT/.way-guest-built" ]; then
    for tree_file in .config Makefile vmlinux arch scripts; do
        [ ! -e "$OUT/$tree_file" ] ||
            fail "the output $OUT holds a build that was not made in the builder guest ($tree_file): refused"
    done
fi

# The payload.
scratch_parent=$WL/local/tmp/kernel-guest
mkdir -p "$scratch_parent"
scratch=$(mktemp -d "$scratch_parent/build.XXXXXXXX")
trap 'rm -rf "${scratch:?}"' EXIT
payload=$scratch/payload
mkdir -p "$payload/waylinux/tools" "$payload/waylinux/kernel"
cp "$WL/tools/guest/build-kernel.sh" "$payload/run.sh"
printf 'debian\n' > "$payload/bases"
cp "$tarball" "$payload/linux.tar.xz"
cp -R "$WL/kernel/series" "$payload/series"
cp "$WL/kernel/series.tree" "$payload/series.tree"
printf '%s\n' "$commit_date" > "$payload/commit-date"
printf '%s\n' "$NAME" > "$payload/name"
printf '%s\n' "$JOBS" > "$payload/jobs"
# The checkout the guest build reads, derived from what reads it: tools/build-kernel.sh and,
# file by file until nothing new is found, every file of the checkout a staged file names by a
# literal path: from the checkout's root as the shell scripts do ($WL/<path> or ${WL}/<path>,
# sourced, run or read), and as the Python helpers do (ROOT / '<path>', ROOT being the checkout;
# Path(__file__).with_name('<name>'), beside the helper). A named path that is a tracked file is
# staged, and an untracked file fails (it is no tracked input); a folder or a path that does not
# exist (the default kernel tree linux/) is not a file read; local/ (locks, scratch) is the
# guest's own. A name built from a variable cannot be followed: it is allowed only under
# kernel/configs/ (the variant's fragments, staged below from the fragment list itself); any
# other fails here, before the guest is started. So a helper the build script starts to call is
# staged with what it reads, or the guest build stops and says which.
# A function: its own positional parameters, so the fragments in this script's stay as they are.
stage_checkout() {
    staged=
    stage_queue=tools/build-kernel.sh
    while [ -n "$stage_queue" ]; do
        set -- $stage_queue
        stage_queue=
        for rel in "$@"; do
            case " $staged " in *" $rel "*) continue ;; esac
            git -C "$WL" ls-files --error-unmatch -- "$rel" > /dev/null 2>&1 ||
                fail "the build reads $rel, which is not a tracked file"
            staged="$staged $rel"
            mkdir -p "$payload/waylinux/$(dirname -- "$rel")"
            cp "$WL/$rel" "$payload/waylinux/$rel"
            dir=$(dirname -- "$rel")
            names=$( {
                grep -oE '\$\{?WL\}?/[A-Za-z0-9._/-]*(\$\{?[A-Za-z_][A-Za-z0-9_]*)?' "$WL/$rel" | sed -E 's@^\$\{?WL\}?/@@'
                grep -oE "ROOT / '[A-Za-z0-9._/-]+'" "$WL/$rel" | sed -E "s@^ROOT / '(.*)'\$@\\1@"
                grep -oE "with_name\('[A-Za-z0-9._-]+'\)" "$WL/$rel" | sed -E "s@^with_name\('(.*)'\)\$@$dir/\\1@"
            } | LC_ALL=C sort -u) || :
            for named in $names; do
                case "$named" in
                local/*|'') ;;
                # This script: the guest path's host side, never run in the guest.
                tools/build-kernel-guest.sh) ;;
                kernel/configs/*'$'*) ;;
                # The tool root (env.sh): a folder, never a staged file; WL_KERNEL_TOOLCHAIN=debian
                # drops it in the guest.
                '$WL_TOOLROOT'|'${WL_TOOLROOT') ;;
                *'$'*) fail "$rel names a file of the checkout through a variable (${named}): the guest build cannot tell what to stage" ;;
                *) [ ! -f "$WL/$named" ] || stage_queue="$stage_queue $named" ;;
                esac
            done
        done
    done
}
stage_checkout
echo "build-kernel-guest: staged the build's own files:$staged" >&2
# The fragments, what the build reads besides the checkout: a tracked one at its place in the
# checkout; one from elsewhere (a scratch's signing.config, which a Secure Boot build writes) under
# .fragments/<n>/ with its own name, its digest recorded in the output's manifest. The first is
# way-<name>.config, which tools/build-kernel.sh adds itself.
first=yes
: > "$payload/fragments"
fragment_list=
n=0
for fragment in "$@"; do
    n=$((n + 1))
    rel=
    case "$fragment" in
    "$WL"/*) rel=${fragment#"$WL"/}
             git -C "$WL" ls-files --error-unmatch -- "$rel" > /dev/null 2>&1 || rel= ;;
    esac
    [ -n "$rel" ] || rel=.fragments/$n/$(basename -- "$fragment")
    mkdir -p "$payload/waylinux/$(dirname -- "$rel")"
    cp "$fragment" "$payload/waylinux/$rel"
    fragment_list="$fragment_list$fragment
"
    if [ "$first" = yes ]; then
        [ "$rel" = "kernel/configs/way-$NAME.config" ] || fail "the first fragment is not way-$NAME.config"
        first=
    else
        printf '%s\n' "$rel" >> "$payload/fragments"
    fi
    printf '%s  %s\n' "$(sha256sum < "$fragment" | cut -d ' ' -f 1)" "$fragment" >> "$scratch/fragment-digests"
done
# Files the configuration names that the build reads from its output folder: a string option of
# a fragment whose value is a relative path to a file that is in the output before the build
# (CONFIG_MODULE_SIG_KEY="way-module-signing.pem", copied there by image/secureboot/build-kernel.sh
# and tools/release/build-kernel.sh). They go into the guest's output at the same place. An
# absolute path a fragment names cannot be the same in the guest: refused.
for fragment in "$@"; do
    for value in $(sed -n 's/^CONFIG_[A-Z0-9_]*="\([^"]*\)"$/\1/p' "$fragment"); do
        case "$value" in
        ''|pkcs11:*) continue ;;
        /*) [ ! -e "$value" ] || fail "the fragment $fragment names the file $value by an absolute path, which the guest build cannot have" ;;
        *) if [ -f "$OUT/$value" ]; then
               case "$value" in *..*) fail "the fragment $fragment names $value, outside the output" ;; esac
               mkdir -p "$payload/out-inputs/$(dirname -- "$value")"
               cp "$OUT/$value" "$payload/out-inputs/$value"
               chmod 600 "$payload/out-inputs/$value"
               echo "build-kernel-guest: the output's $value goes to the guest's output (the configuration names it)" >&2
           fi ;;
        esac
    done
done
cp "$WL/tools/guest/kernel-tools.list" "$payload/kernel-tools.list"
cp "$WL/tools/guest/kernel-export.list" "$payload/export.list"
printf '%s\n' "${WL_KERNEL_GUEST_MIN_FREE_MB:-16000}" > "$payload/min-free-mb"

# The builder's prepared disk: an overlay of the Debian base with the pinned tools installed once
# by tools/guest/kernel-tools.sh from the pinned snapshot, kept as kbuild-<digest>.qcow2 among the
# base's prepared disks. The digest covers the tool list, that script and the archive pins, so a
# change makes a new disk. Every build starts from it read-only, through an overlay of its own,
# without a network, and builds on a scratch disk of its own of WL_KERNEL_GUEST_DISK (default
# 40G, at least 20G; a sparse file, thrown away with the run). The scratch disk, not a larger
# root: a disk larger than its partition table makes the kernel warn at boot, which fails the run.
# Made under local/locks/kguest-disk.lock, so two builds never make it twice.
disk_size=${WL_KERNEL_GUEST_DISK:-40G}
case "$disk_size" in [0-9]*G) ;; *) fail "WL_KERNEL_GUEST_DISK $disk_size: a size in G" ;; esac
[ "${disk_size%G}" -ge 20 ] || fail "WL_KERNEL_GUEST_DISK $disk_size: the build's scratch disk is 20G or more"
instance_out=$(WL="$WL" WL_INSTANCE_DIST=debian sh -c '. "$WL/tools/instance/base.sh" && printf %s "$INSTANCE_OUT"')
layer=kbuild-$( { cat "$WL/tools/guest/kernel-tools.list" "$WL/tools/guest/kernel-tools.sh" \
    "$WL/tools/instance/debian/archive-pins"; } | sha256sum | cut -c1-12)
# The kernel the builder guest boots: named, existing, used as it is (never built from here).
[ -n "${WL_KERNEL_GUEST_BOOT:-}" ] ||
    fail "WL_KERNEL_GUEST_BOOT is not set: name the kernel output the builder guest boots (an instance kernel, such as local/build/kernel-instance)"
[ -f "$WL_KERNEL_GUEST_BOOT/arch/x86/boot/bzImage" ] ||
    fail "WL_KERNEL_GUEST_BOOT $WL_KERNEL_GUEST_BOOT holds no kernel image"
# Runs "$@" (assignments, then the command) with that kernel, without WL_KERNEL_BUILDER and with
# no network unless an assignment asks for one: env's own options come first.
boot_env() {
    env -u WL_INSTANCE_NET -u WL_KERNEL_BUILDER WL_KERNEL_OUT="$WL_KERNEL_GUEST_BOOT" "$@"
}
mkdir -p "$WL/local/locks"
exec 8>"$WL/local/locks/kguest-disk.lock"
flock 8
if [ ! -f "$instance_out/$layer.qcow2" ]; then
    echo "build-kernel-guest: making the builder's prepared disk $layer with the pinned tools" >&2
    [ -f "$instance_out/base.qcow2" ] || fail "no Debian base disk $instance_out/base.qcow2 (WL_INSTANCE_DIST=debian sh tools/instance/prepare.sh)"
    prep=$scratch/prepare
    mkdir -p "$prep"
    cp "$WL/tools/guest/kernel-tools.sh" "$prep/run.sh"
    cp "$WL/tools/guest/kernel-tools.list" "$prep/kernel-tools.list"
    printf 'debian\n' > "$prep/bases"
    status=0
    boot_env WL_INSTANCE_DIST=debian WL_INSTANCE_BASE=base WL_INSTANCE_COMMIT="$layer" \
        WL_INSTANCE_NET=1 WL_VM_CPUS=4 WL_VM_MEMORY=4096 WL_VM_SECONDS=1200 \
        nice -n 10 sh "$WL/tools/instance/run-instance.sh" "$prep" > "$scratch/prepare.log" 2>&1 || status=$?
    sed 's/^/build-kernel-guest: /' "$scratch/prepare.log" | grep -E 'WAY-KTOOLS|run-instance:' >&2 || :
    [ "$status" -eq 0 ] && [ -f "$instance_out/$layer.qcow2" ] ||
        fail "the builder's prepared disk could not be made (status $status; $scratch/prepare.log is removed: see the run's serial log)"
    echo "build-kernel-guest: prepared disk $layer: $(du -h "$instance_out/$layer.qcow2" | cut -f 1) on disk" >&2
fi
exec 8>&-

# One of the two build slots, held until this script exits.
mkdir -p "$WL/local/locks"
exec 9>"$WL/local/locks/build.0"
if ! flock -n 9; then
    exec 9>"$WL/local/locks/build.1"
    if ! flock -n 9; then
        echo "build-kernel-guest: two builds are already running; waiting for a slot" >&2
        flock 9
    fi
fi

log=$scratch/instance.log
echo "build-kernel-guest: building $NAME in the Debian builder guest ($JOBS CPUs)" >&2
status=0
boot_env WL_INSTANCE_DIST=debian WL_INSTANCE_BASE="$layer" WL_INSTANCE_SCRATCH_SIZE="$disk_size" WL_VM_CPUS="$JOBS" \
    WL_VM_MEMORY=12288 WL_VM_SECONDS="${WL_KERNEL_GUEST_SECONDS:-7200}" WL_INSTANCE_RESULTS_SIZE=4096M \
    nice -n 10 sh "$WL/tools/instance/run-instance.sh" "$payload" > "$log" 2>&1 || status=$?
sed 's/^/build-kernel-guest: /' "$log" | grep -E 'WAY-|run-instance:' >&2 || :
[ "$status" -eq 0 ] && grep -q '^run-instance: PASS ' "$log" || fail "the builder guest failed (status $status)"
results=$(sed -n 's@^run-instance: PASS .*results in \(.*\))$@\1@p' "$log" | tail -n 1)
res=$results/kernel
[ -f "$res/MANIFEST" ] && [ -f "$res/BUILD" ] || fail "the guest brought back no manifest ($res)"

# Every file the manifest names, with its digest, and no other.
listed=$(awk '{ print $2 }' "$res/MANIFEST" | LC_ALL=C sort)
found=$(cd "$res" && find . -type f ! -name MANIFEST ! -name BUILD | sed 's@^\./@@' | LC_ALL=C sort)
[ "$listed" = "$found" ] || fail "the files the guest brought back are not the ones its manifest names"
(cd "$res" && prlimit --core=1:1 -- sha256sum --quiet --strict -c MANIFEST) ||
    fail "a file the guest brought back does not match its manifest"
for file in $(sed -e '/^#/d' -e '/^[[:space:]]*$/d' "$WL/tools/guest/kernel-export.list" | awk '!/ if-built/ { print $1 }'); do
    [ -f "$res/$file" ] || fail "the guest brought back no $file"
done
# The fragments the build read, by digest, beside the guest's record.
sed "s/^/fragment /" "$scratch/fragment-digests" >> "$res/BUILD"

# Into the output: the files at their places, the record, the fragments as this checkout names
# them (tools/kernel-variant.sh and tools/instance/run-instance.sh read them).
: > "$OUT/.way-guest-built"
(cd "$res" && awk '{ print $2 }' MANIFEST | while IFS= read -r file; do
    mkdir -p "$OUT/$(dirname -- "$file")"
    cp "$file" "$OUT/$file"
done)
# The programs of the export list run on this machine (scripts/sign-file): executable here.
for file in $(sed -e '/^#/d' -e '/^[[:space:]]*$/d' "$WL/tools/guest/kernel-export.list" | awk '$2 == "exec" { print $1 }'); do
    [ ! -f "$OUT/$file" ] || [ -f "$res/$file" ] || rm -f "$OUT/$file"
    [ ! -f "$res/$file" ] || chmod 755 "$OUT/$file"
done
cp "$res/MANIFEST" "$OUT/.way-guest-manifest"
cp "$res/BUILD" "$OUT/.way-guest-built"
printf '%s' "$fragment_list" > "$OUT/.way-fragments"
echo "build-kernel-guest: tree $want, $(wc -l < "$res/MANIFEST") files, release $(cat "$OUT/include/config/kernel.release"); $(grep -c '^tool ' "$res/BUILD") tools" >&2
echo "build-kernel: done: $OUT"

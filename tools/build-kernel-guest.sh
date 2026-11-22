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
# The results come back as files with a manifest of their SHA-256 digests (the kernel image,
# the modules, the map, the configuration, the type information), checked here before anything
# is put into the output; the output gets .way-guest-built (the guest's record of tools,
# compilers and the digest of vmlinux, which stays in the guest) and is never a host build tree.
#
# The guest is CPU work, not a timing-sensitive test: it does not take the guest lane. It takes
# one of the two kernel build slots (local/locks/build.0, build.1) as a host build does, with at
# most 8 virtual CPUs (WL_JOBS, default 8), under nice -n 10.
#   WL_KERNEL_GUEST_BOOT     the kernel build the builder guest itself boots (default: the
#                            instance variant, tools/kernel-out.sh)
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

# The output: new, empty, or an earlier guest build's (whose files are replaced).
mkdir -p -- "$OUT"
OUT=$(cd -P -- "$OUT" && pwd -P)
[ "$OUT" != / ] || fail "the output cannot be the root directory"
if [ -n "$(ls -A "$OUT")" ] && [ ! -f "$OUT/.way-guest-built" ]; then
    fail "the output $OUT holds a build that was not made in the builder guest: refused"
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
                grep -oE '\$\{?WL\}?/[A-Za-z0-9._/-]*\$?' "$WL/$rel" | sed -E 's@^\$\{?WL\}?/@@'
                grep -oE "ROOT / '[A-Za-z0-9._/-]+'" "$WL/$rel" | sed -E "s@^ROOT / '(.*)'\$@\\1@"
                grep -oE "with_name\('[A-Za-z0-9._-]+'\)" "$WL/$rel" | sed -E "s@^with_name\('(.*)'\)\$@$dir/\\1@"
            } | LC_ALL=C sort -u) || :
            for named in $names; do
                case "$named" in
                local/*|'') ;;
                # This script: the guest path's host side, never run in the guest.
                tools/build-kernel-guest.sh) ;;
                kernel/configs/*'$') ;;
                *'$') fail "$rel names a file of the checkout through a variable (${named%\$}...): the guest build cannot tell what to stage" ;;
                *) [ ! -f "$WL/$named" ] || stage_queue="$stage_queue $named" ;;
                esac
            done
        done
    done
}
stage_checkout
echo "build-kernel-guest: staged the build's own files:$staged" >&2
# The fragments, at their places in the checkout; the first is way-<name>.config, which
# tools/build-kernel.sh adds itself.
first=yes
: > "$payload/fragments"
fragment_list=
for fragment in "$@"; do
    case "$fragment" in
    "$WL"/*) rel=${fragment#"$WL"/} ;;
    *) fail "the fragment $fragment lies outside the checkout: it is not a tracked input" ;;
    esac
    git -C "$WL" ls-files --error-unmatch -- "$rel" > /dev/null 2>&1 ||
        fail "the fragment $rel is not tracked"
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
done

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
if [ -n "${WL_KERNEL_GUEST_BOOT:-}" ]; then
    set -- env WL_KERNEL_OUT="$WL_KERNEL_GUEST_BOOT"
else
    set -- env -u WL_KERNEL_OUT
fi
"$@" WL_INSTANCE_DIST=debian WL_INSTANCE_BASE=base WL_INSTANCE_NET=1 WL_VM_CPUS="$JOBS" \
    WL_VM_MEMORY=12288 WL_VM_SECONDS="${WL_KERNEL_GUEST_SECONDS:-7200}" WL_INSTANCE_RESULTS_SIZE=2048M \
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
for file in arch/x86/boot/bzImage System.map .config include/config/kernel.release modules.order vmlinux.btf; do
    [ -f "$res/$file" ] || fail "the guest brought back no $file"
done

# Into the output: the files at their places, the record, the fragments as this checkout names
# them (tools/kernel-variant.sh and tools/instance/run-instance.sh read them).
: > "$OUT/.way-guest-built"
(cd "$res" && awk '{ print $2 }' MANIFEST | while IFS= read -r file; do
    mkdir -p "$OUT/$(dirname -- "$file")"
    cp "$file" "$OUT/$file"
done)
cp "$res/MANIFEST" "$OUT/.way-guest-manifest"
cp "$res/BUILD" "$OUT/.way-guest-built"
printf '%s' "$fragment_list" > "$OUT/.way-fragments"
echo "build-kernel-guest: tree $want, $(wc -l < "$res/MANIFEST") files, release $(cat "$OUT/include/config/kernel.release"); $(grep -c '^tool ' "$res/BUILD") tools" >&2
echo "build-kernel: done: $OUT"

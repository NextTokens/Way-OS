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
# The guest is CPU work, not a timing-sensitive test: it does not take the guest lane. Both
# preparation and building take one of the two kernel build slots (local/locks/build.0,
# build.1), so at most two builder guests run at once. A build uses at most 8 virtual CPUs
# (WL_JOBS, default 8), under nice -n 10.
#   WL_KERNEL_GUEST_BOOT     the kernel output the builder guest itself boots, used as it is
#                            (required: asking tools/kernel-out.sh for one could start a build,
#                            and with WL_KERNEL_BUILDER=guest a guest build waiting for itself).
#                            Unset: the pinned Debian image's own kernel
#                            (sh tools/instance/debian/image-kernel.sh), the root of the chain.
#   WL_KERNEL_REQUIRE_GUEST_BOOT  1 (the default here): the boot kernel's chain must pass the
#                            allowlist (tools/kernel-guest-verify.sh --chain: only guest-built
#                            links ending in the pinned image's own kernel) BEFORE any guest
#                            starts, and the output is checked against it on import; 0 allows a
#                            kernel built on this machine, recorded as host-built-bootstrap
#   WL_KERNEL_GUEST_SECONDS  time limit of the guest (default 7200)
set -eu
unset CDPATH
WL=$(CDPATH= cd -P -- "${0%"${0##*/}"}.." && pwd -P && echo .)
WL=${WL%?}; WL=${WL%?}
. "$WL/tools/toolroot-select.sh"
toolroot_select && toolroot_python_prepare || exit 1
fail() { echo "build-kernel-guest: $*" >&2; exit 1; }
WL_KERNEL_REQUIRE_GUEST_BOOT=${WL_KERNEL_REQUIRE_GUEST_BOOT:-1}
case "$WL_KERNEL_REQUIRE_GUEST_BOOT" in 0|1) ;; *) fail "WL_KERNEL_REQUIRE_GUEST_BOOT is 0 or 1, not $WL_KERNEL_REQUIRE_GUEST_BOOT" ;; esac
export WL_KERNEL_REQUIRE_GUEST_BOOT

# The external module folders, held to the rule of the kernel tree below (its commit, nothing
# beside it): module_check <folder> refuses a folder whose working tree differs from the commit in
# any way (git status: modified, type-changed, deleted or untracked; ignored files are not staged),
# and one whose commit holds a link; it sets $module_tree (the folder's tree id at HEAD) and
# $module_files (its files at HEAD, top level). Staged with `git show HEAD:<file>`: the commit's
# bytes, never a link's target. module_identity <folder> names it for the stamp of any build, host
# or guest: its tree id at HEAD and a digest of how its working tree differs (empty for a clean one).
module_check() {
    case "$1" in ''|/*|*..*|-*) fail "the external module folder '$1': not a folder of the checkout" ;; esac
    module_tree=$(git -C "$WL" rev-parse --verify -q "HEAD:$1") &&
        [ "$(git -C "$WL" cat-file -t "$module_tree")" = tree ] ||
        fail "the external module folder $1 is not a folder of the checkout's commit"
    state=$(git -C "$WL" status --porcelain=v1 --untracked-files=all -- "$1") ||
        fail "cannot read the state of the external module folder $1"
    [ -z "$state" ] ||
        fail "the external module folder $1 differs from the commit ($(printf '%s\n' "$state" | head -n 1)): the guest builds committed sources only"
    links=$(git -C "$WL" ls-tree "$module_tree" | awk '$1 == "120000"' | cut -f 2)
    [ -z "$links" ] || fail "the external module folder $1 holds a link in its commit ($links): refused"
    module_files=$(git -C "$WL" ls-tree "$module_tree" | awk -F '\t' '{ split($1, a, " "); if (a[2] == "blob") print $2 }')
    [ -n "$module_files" ] || fail "the external module folder $1 holds no file in its commit"
}
module_identity() {
    tree=$(git -C "$WL" rev-parse --verify -q "HEAD:$1") || tree=none
    printf 'tree=%s state=%s\n' "$tree" "$( { git -C "$WL" status --porcelain=v1 --untracked-files=all -- "$1"
        git -C "$WL" diff HEAD --binary -- "$1"; } 2>&1 | sha256sum | cut -c1-64)"
}
case "${1:-}" in
--check-module)
    [ $# -eq 2 ] || fail 'usage: build-kernel-guest.sh --check-module <folder>'
    module_check "$2"
    printf 'tree=%s files=%s\n' "$module_tree" "$(printf '%s\n' "$module_files" | tr '\n' ' ')"
    exit 0 ;;
--module-identity)
    [ $# -eq 2 ] || fail 'usage: build-kernel-guest.sh --module-identity <folder>'
    module_identity "$2"
    exit 0 ;;
esac

# The builder's prepared disk: an overlay of the Debian base with the pinned tools installed once
# by tools/guest/kernel-tools.sh from the pinned snapshot, kept as kbuild-<digest>.qcow2 among the
# base's prepared disks. The name's digest covers the tool list, that script and the archive
# pins, so a change makes a new disk. Records beside the disks DETECT a change made after they
# were written (they do not authenticate a disk: whoever can write a disk and its record can
# make them agree; the anchor is the caller that made the build, which records the digests the
# output's record names at that moment): <base disk>.record, written by tools/instance/prepare.sh
# when it made the base ("made prepare") or once later by `prepare.sh --record` for a base made
# before that record existed ("made before-record"), and <disk>.record, written here when the
# builder disk was made, with its SHA-256, the base's and the Debian image pin
# (tools/instance/debian/image.env). The output's builder-disk line names which kind of base
# record it rests on: base-record=at-creation or base-record=after-the-fact. Both disks
# are checked against them before every boot; a mismatch or a missing record refuses (a disk is
# never made again over it). Every build starts from the builder disk read-only, through an
# overlay of its own, without a network.
# Made under local/locks/kguest-disk.lock, so two builds never make it twice. The caller also
# holds a build slot before entering ensure_layer; identity queries only check an existing disk.
instance_out=$(WL="$WL" WL_INSTANCE_DIST=debian sh -c '. "$WL/tools/instance/base.sh" && printf %s "$INSTANCE_OUT"')
image_pin=$(WL="$WL" WL_INSTANCE_DIST=debian sh -c '. "$WL/tools/instance/base.sh" && printf %s "$WL_INSTANCE_SHA256"')
# The base disk (tools/instance/base.sh: the environment file's WL_INSTANCE_BASE_DISK); the
# layer's name covers it, so a builder disk made on another base never takes the same name.
base_disk=$(WL="$WL" WL_INSTANCE_DIST=debian sh -c '. "$WL/tools/instance/base.sh" && instance_prepared base')
layer=kbuild-$( { cat "$WL/tools/guest/kernel-tools.list" "$WL/tools/guest/kernel-tools.sh" \
    "$WL/tools/instance/debian/archive-pins"; printf 'base-disk %s\n' "$base_disk"; } | sha256sum | cut -c1-12)
# check_base <base disk>: its record from tools/instance/prepare.sh, and its bytes.
check_base() {
    [ -f "$1.record" ] || fail "the base disk $1 has no record of its bytes ($1.record, written by tools/instance/prepare.sh): refused; sh tools/instance/prepare.sh --record records an existing one once"
    base_recorded=$(sed -n 's/^base \([0-9a-f]\{64\}\)$/\1/p' "$1.record")
    [ -n "$base_recorded" ] && [ "$(sed -n 's/^image //p' "$1.record")" = "$image_pin" ] ||
        fail "the base disk's record $1.record names no digest or another image than the pinned one: refused"
    [ "$(sha256sum < "$1" | cut -d ' ' -f 1)" = "$base_recorded" ] ||
        fail "the base disk $1 differs from its record (changed after it was made): refused"
    case "$(sed -n 's/^made //p' "$1.record")" in
    prepare) base_origin=at-creation ;;
    before-record) base_origin=after-the-fact ;;
    *) fail "the base disk's record $1.record does not say when it was written: refused" ;;
    esac
}
# check_layer <layer disk> <base disk>: the base, the record beside the layer, and the layer's bytes.
check_layer() {
    check_base "$2"
    [ -f "$1.record" ] || fail "the builder's prepared disk $1 is incomplete or being prepared (no $1.record): refused"
    want_layer=$(sed -n 's/^layer \([0-9a-f]\{64\}\)$/\1/p' "$1.record")
    want_base=$(sed -n 's/^base \([0-9a-f]\{64\}\)$/\1/p' "$1.record")
    want_image=$(sed -n 's/^image \([0-9a-f]\{64\}\)$/\1/p' "$1.record")
    [ -n "$want_layer" ] && [ -n "$want_base" ] && [ -n "$want_image" ] ||
        fail "the record $1.record is not one this script wrote: refused"
    [ "$want_image" = "$image_pin" ] || fail "the builder's prepared disk $1 stands on another Debian image than the pinned one: refused"
    [ "$base_recorded" = "$want_base" ] ||
        fail "the builder's prepared disk $1 was made on another base disk than $2: refused"
    [ "$(sha256sum < "$1" | cut -d ' ' -f 1)" = "$want_layer" ] ||
        fail "the builder's prepared disk $1 differs from its record (changed after it was made): refused"
    builder_disk="builder-disk layer=$want_layer base=$want_base image=$want_image base-record=$base_origin"
}
# boot_identity: the kernel the builder guest boots, named by WL_KERNEL_GUEST_BOOT, existing and
# used as it is (asking tools/kernel-out.sh for one could start a build, with
# WL_KERNEL_BUILDER=guest one that waits for itself). A guest build's output is named by its
# manifest's digest after the shared check (tools/kernel-guest-verify.sh); the pinned Debian
# image's own kernel (tools/instance/debian/image-kernel.sh, .way-image-kernel) by the image pin,
# its release and the digests of the kernel and its initramfs, after that script's check: the
# bootstrap with no kernel built on this machine; any other is the host-built bootstrap, named by
# its kernel image's digest.
boot_identity() {
    if [ -z "${WL_KERNEL_GUEST_BOOT:-}" ]; then
        WL_KERNEL_GUEST_BOOT=$(sh "$WL/tools/instance/debian/image-kernel.sh") ||
            fail "WL_KERNEL_GUEST_BOOT is not set and the pinned image's own kernel could not be taken out of the image"
        export WL_KERNEL_GUEST_BOOT
    fi
    [ -f "$WL_KERNEL_GUEST_BOOT/arch/x86/boot/bzImage" ] ||
        fail "WL_KERNEL_GUEST_BOOT $WL_KERNEL_GUEST_BOOT holds no kernel image"
    if [ -f "$WL_KERNEL_GUEST_BOOT/.way-guest-built" ]; then
        sh "$WL/tools/kernel-guest-verify.sh" --guest "$WL_KERNEL_GUEST_BOOT" ||
            fail "the boot kernel $WL_KERNEL_GUEST_BOOT does not pass the shared check"
        # Its own boot line goes along (via=), so the chain of builders is visible.
        boot_via=$(sed -n 's/^boot-kernel //p' "$WL_KERNEL_GUEST_BOOT/.way-guest-built" | head -n 1)
        [ -n "$boot_via" ] || fail "the boot kernel $WL_KERNEL_GUEST_BOOT has a record without a boot-kernel line"
        boot_kernel="boot-kernel guest manifest=$(sha256sum < "$WL_KERNEL_GUEST_BOOT/.way-guest-manifest" | cut -d ' ' -f 1) via=($boot_via)"
    elif [ -e "$WL_KERNEL_GUEST_BOOT/.way-image-kernel" ] || [ -L "$WL_KERNEL_GUEST_BOOT/.way-image-kernel" ]; then
        image_kernel=$(sh "$WL/tools/instance/debian/image-kernel.sh" --identity "$WL_KERNEL_GUEST_BOOT") ||
            fail "the boot kernel $WL_KERNEL_GUEST_BOOT does not pass the image kernel's check"
        boot_kernel="boot-kernel $image_kernel"
    else
        boot_kernel="boot-kernel host-built-bootstrap bzImage=$(sha256sum < "$WL_KERNEL_GUEST_BOOT/arch/x86/boot/bzImage" | cut -d ' ' -f 1)"
    fi
    # The allowlist over the whole chain, before any guest boots this kernel.
    if [ "$WL_KERNEL_REQUIRE_GUEST_BOOT" = 1 ]; then
        reason=$( (sh "$WL/tools/kernel-guest-verify.sh" --chain "$boot_kernel") 2>&1 ) ||
            fail "the boot kernel $WL_KERNEL_GUEST_BOOT is refused (WL_KERNEL_REQUIRE_GUEST_BOOT=1; =0 allows a kernel built on this machine): ${reason#kernel-guest-verify: }"
    fi
}
# Runs "$@" (assignments, then the command) with the boot kernel, without WL_KERNEL_BUILDER and
# with no network unless an assignment asks for one: env's own options come first.
boot_env() {
    env -u WL_INSTANCE_NET -u WL_KERNEL_BUILDER WL_KERNEL_OUT="$WL_KERNEL_GUEST_BOOT" "$@"
}
# ensure_layer <scratch>: the prepared disk made if it is not there, checked; sets $builder_disk.
ensure_layer() {
    mkdir -p "$WL/local/locks"
    exec 8>"$WL/local/locks/kguest-disk.lock"
    flock 8
    [ -f "$instance_out/$base_disk" ] || fail "no Debian base disk $instance_out/$base_disk (WL_INSTANCE_DIST=debian WL_KERNEL_OUT=\$(sh tools/instance/debian/image-kernel.sh) sh tools/instance/prepare.sh)"
    if [ ! -f "$instance_out/$layer.qcow2" ]; then
        [ ! -e "$instance_out/$layer.qcow2.record" ] || fail "$instance_out/$layer.qcow2.record exists without its disk: refused"
        used=$(df -P "$WL" | awk 'NR == 2 { gsub(/%/, "", $5); print $5 }')
        [ "$used" -le 85 ] || fail "the drive is ${used}% full; not preparing a builder disk above 85%"
        echo "build-kernel-guest: making the builder's prepared disk $layer with the pinned tools" >&2
        check_base "$instance_out/$base_disk"
        base_before=$base_recorded
        prep=$1/prepare
        mkdir -p "$prep"
        cp "$WL/tools/guest/kernel-tools.sh" "$prep/run.sh"
        cp "$WL/tools/guest/kernel-tools.list" "$prep/kernel-tools.list"
        printf 'debian\n' > "$prep/bases"
        status=0
        boot_env WL_INSTANCE_DIST=debian WL_INSTANCE_BASE=base WL_INSTANCE_COMMIT="$layer" \
            WL_INSTANCE_NET=1 WL_VM_CPUS=4 WL_VM_MEMORY=4096 WL_VM_SECONDS=1200 \
            nice -n 10 sh "$WL/tools/instance/run-instance.sh" "$prep" > "$1/prepare.log" 2>&1 || status=$?
        sed 's/^/build-kernel-guest: /' "$1/prepare.log" | grep -E 'WAY-KTOOLS|run-instance:' >&2 || :
        [ "$status" -eq 0 ] && [ -f "$instance_out/$layer.qcow2" ] ||
            fail "the builder's prepared disk could not be made (status $status; see the run's serial log)"
        [ "$(sha256sum < "$instance_out/$base_disk" | cut -d ' ' -f 1)" = "$base_before" ] ||
            fail "the base disk changed while the builder's prepared disk was made: refused"
        # Its last line names the kernel the guest that made it booted (boot_identity), for the
        # reader: check_layer does not judge it, and a record without it (an older one) passes.
        printf 'layer %s\nbase %s\nimage %s\nmade-under %s\n' "$(sha256sum < "$instance_out/$layer.qcow2" | cut -d ' ' -f 1)" \
            "$base_before" "$image_pin" "$boot_kernel" > "$instance_out/$layer.qcow2.record.new"
        mv "$instance_out/$layer.qcow2.record.new" "$instance_out/$layer.qcow2.record"
        echo "build-kernel-guest: prepared disk $layer: $(du -h "$instance_out/$layer.qcow2" | cut -f 1) on disk, its bytes recorded" >&2
    fi
    check_layer "$instance_out/$layer.qcow2" "$instance_out/$base_disk"
    exec 8>&-
}

# A build slot is held on fd 9 until this process exits. Take it before ensure_layer, including
# its preparation boot, so the preparation and build guests share one two-guest limit.
build_slot() {
    mkdir -p "$WL/local/locks"
    exec 9>"$WL/local/locks/build.0"
    if ! flock -n 9; then
        exec 9>"$WL/local/locks/build.1"
        if ! flock -n 9; then
            echo "build-kernel-guest: both kernel build slots are occupied; waiting for a slot" >&2
            flock 9
        fi
    fi
}

case "${1:-}" in
--identity)
    # For the guest stamp (tools/kernel-variant.sh): only read an existing builder disk.
    [ $# -eq 1 ] || fail 'usage: build-kernel-guest.sh --identity'
    [ -f "$instance_out/$layer.qcow2" ] ||
        fail "the builder's prepared disk $instance_out/$layer.qcow2 is absent; run --prepare-layer before building"
    check_layer "$instance_out/$layer.qcow2" "$instance_out/$base_disk"
    boot_identity
    printf '%s\n%s\n' "$builder_disk" "$boot_kernel"
    exit 0 ;;
--prepare-layer)
    [ $# -eq 1 ] || fail 'usage: build-kernel-guest.sh --prepare-layer'
    # A complete layer needs no builder guest, so checking it must not wait behind builds.
    # A missing or incomplete one takes a slot; ensure_layer then rechecks under the disk lock.
    if [ -f "$instance_out/$layer.qcow2" ] && [ -f "$instance_out/$layer.qcow2.record" ]; then
        check_layer "$instance_out/$layer.qcow2" "$instance_out/$base_disk"
        exit 0
    fi
    build_slot
    boot_identity
    prep_parent=$WL/local/tmp/kernel-guest
    mkdir -p "$prep_parent"
    prep_scratch=$(mktemp -d "$prep_parent/prepare.XXXXXXXX")
    trap 'rm -rf "${prep_scratch:?}"' EXIT
    ensure_layer "$prep_scratch"
    exit 0 ;;
--boot-identity)
    # The boot kernel's line alone, without the builder disk (the host cases of the selection).
    [ $# -eq 1 ] || fail 'usage: build-kernel-guest.sh --boot-identity'
    boot_identity
    printf '%s\n' "$boot_kernel"
    exit 0 ;;
--check-layer)
    # A prepared disk against its record (the host cases): build-kernel-guest.sh --check-layer <disk> <base>.
    [ $# -eq 3 ] || fail 'usage: build-kernel-guest.sh --check-layer <disk> <base disk>'
    check_layer "$2" "$3"
    printf '%s\n' "$builder_disk"
    exit 0 ;;
esac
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
OUT=$(CDPATH= cd -P -- "$OUT" && pwd -P && echo .)
OUT=${OUT%?}; OUT=${OUT%?}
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
# The hook's comparison and, beside it, the shared builder-guest test: the staged copy (no tools/
# beside it) takes the guest's own binutils only when both are regular files of one link, owned by
# root and writable by nobody else, in such a folder, and tools/builder_guest.py says this is a
# builder guest (tests/way-hook/compare-off.py). Staged 0644 here (tools/instance/run-instance.sh
# packs the payload owned by root, go-w, its top folder 0755); without tools/builder_guest.py the
# guest's comparison refuses. Each byte for byte this tree's file (stamp inputs,
# tools/kernel-variant.sh).
install -m 644 "$WL/tests/way-hook/compare-off.py" "$payload/compare-off.py"
staged="compare-off.py"
if [ -f "$WL/tools/builder_guest.py" ] && [ ! -L "$WL/tools/builder_guest.py" ]; then
    install -m 644 "$WL/tools/builder_guest.py" "$payload/builder_guest.py"
    staged="$staged builder_guest.py"
fi
for file in $staged; do
    case "$file" in compare-off.py) source=$WL/tests/way-hook/$file ;; *) source=$WL/tools/$file ;; esac
    cmp -s "$source" "$payload/$file" || fail "the staged $file is not this tree's file"
    [ "$(stat -c '%a %h' "$payload/$file")" = "644 1" ] || fail "the staged $file is not mode 0644 with one link"
done
printf 'debian\n' > "$payload/bases"
cp "$tarball" "$payload/linux.tar.xz"
cp -R "$WL/kernel/series" "$payload/series"
cp "$WL/kernel/series.tree" "$payload/series.tree"
printf '%s\n' "$commit_date" > "$payload/commit-date"
source_commit=$(git -C "$SRC" rev-parse HEAD)
canonical_commit=
if [ -f "$WL/kernel/series.commit" ] && [ "$source_commit" = "$(cat "$WL/kernel/series.commit")" ]; then
    canonical_commit=$source_commit
    cp "$WL/kernel/series.commit" "$WL/kernel/series.epoch" "$payload/waylinux/kernel/"
    cp "$WL/tools/materialize-kernel.py" "$WL/tools/check-series.sh" "$WL/tools/fetch-kernel.sh" "$payload/waylinux/tools/"
fi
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
            dir=$(dirname -- "$rel" && echo .)
            dir=${dir%?}; dir=${dir%?}
            mkdir -p "$payload/waylinux/$dir"
            cp "$WL/$rel" "$payload/waylinux/$rel"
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
    if [ -z "$rel" ]; then
        frag_base=$(basename -- "$fragment" && echo .)
        frag_base=${frag_base%?}; frag_base=${frag_base%?}
        rel=.fragments/$n/$frag_base
    fi
    rel_dir=$(dirname -- "$rel" && echo .)
    rel_dir=${rel_dir%?}; rel_dir=${rel_dir%?}
    mkdir -p "$payload/waylinux/$rel_dir"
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
# a fragment whose value is a relative path to a file that is in the output before the build. They
# go into the guest's output at the same place. An absolute path a fragment names cannot be the
# same in the guest: refused.
# The module signing certificate (CONFIG_MODULE_SIG_KEY="way-module-signing.pem") is the caller's
# WL_KERNEL_GUEST_MODULE_CERT, staged as that file: nothing is copied into this output before the
# build. With WL_KERNEL_GUEST_MODULE_KEY the guest signs every module itself after the build
# (tools/guest/build-kernel.sh, sign/): the key travels on the run's read-only payload disk, which
# the runner deletes when the run ends, and on a tmpfs of the guest; it never enters an output.
# Every file the build reads from its output, and the certificate, must be certificates only
# and is staged by tools/key-absent.py --stage: opened once without following a link (for an
# output file, no link anywhere below the output either), a regular file, checked (certificates
# only: a private key in PEM or DER, or any other byte, is refused), and exactly the checked bytes
# written to a new file. The certificate is staged once, into this script's scratch, and every
# copy of it is made from there.
sign_key=${WL_KERNEL_GUEST_MODULE_KEY:-} sign_cert=${WL_KERNEL_GUEST_MODULE_CERT:-}
[ -z "$sign_key" ] || [ -n "$sign_cert" ] || fail 'WL_KERNEL_GUEST_MODULE_KEY without WL_KERNEL_GUEST_MODULE_CERT'
if [ -n "$sign_cert" ]; then
    staged_cert=$scratch/module-cert.pem
    toolroot_python_core --site "$WL/tools/key-absent.py" --stage "$sign_cert" "$staged_cert" >&2 ||
        fail "the certificate $sign_cert is not a regular file of certificates only"
    sign_cert=$staged_cert
fi
if [ -n "$sign_key" ]; then
    [ -f "$sign_key" ] && grep -q 'PRIVATE KEY' "$sign_key" || fail "no private key in $sign_key"
    mkdir -m 700 "$payload/sign"
    install -m 600 "$sign_key" "$payload/sign/key.pem"
    install -m 644 "$sign_cert" "$payload/sign/cert.pem"
    echo "build-kernel-guest: the modules are signed in the guest (certificate $(sha256sum < "$sign_cert" | cut -c1-16)...)" >&2
fi
for fragment in "$@"; do
    for value in $(sed -n 's/^CONFIG_[A-Z0-9_]*="\([^"]*\)"$/\1/p' "$fragment"); do
        case "$value" in
        ''|pkcs11:*) continue ;;
        /*) [ ! -e "$value" ] || fail "the fragment $fragment names the file $value by an absolute path, which the guest build cannot have" ;;
        *) if [ -n "$sign_cert" ] && [ "${value##*/}" = way-module-signing.pem ]; then
               val_dir=$(dirname -- "$value" && echo .)
               val_dir=${val_dir%?}; val_dir=${val_dir%?}
               mkdir -p "$payload/out-inputs/$val_dir"
               install -m 644 "$sign_cert" "$payload/out-inputs/$value"
               echo "build-kernel-guest: the module signing certificate goes to the guest's output as $value (the configuration names it)" >&2
           elif [ -e "$OUT/$value" ] || [ -L "$OUT/$value" ]; then
               case "$value" in *..*) fail "the fragment $fragment names $value, outside the output" ;; esac
               val_dir=$(dirname -- "$value" && echo .)
               val_dir=${val_dir%?}; val_dir=${val_dir%?}
               mkdir -p "$payload/out-inputs/$val_dir"
               toolroot_python_core --site "$WL/tools/key-absent.py" --stage --below "$OUT" "$OUT/$value" "$payload/out-inputs/$value" >&2 ||
                   fail "the output's $value is not a regular file of certificates only below the output: a guest build takes no other file from its output"
               chmod 600 "$payload/out-inputs/$value"
               echo "build-kernel-guest: the output's $value goes to the guest's output (the configuration names it)" >&2
           fi ;;
        esac
    done
done
cp "$WL/tools/guest/kernel-tools.list" "$payload/kernel-tools.list"
cp "$WL/tools/guest/kernel-export.list" "$payload/export.list"
printf '%s\n' "${WL_KERNEL_GUEST_MIN_FREE_MB:-16000}" > "$payload/min-free-mb"
# The external module folders (WL_KERNEL_EXT_MODULES, checked by tools/build-kernel.sh: folders
# of the checkout with a Kbuild file): each held to its commit (module_check), its files staged
# from the commit at their places. Built in the guest after the kernel, their modules come back in
# the manifest under extmod/<folder>/, each folder named in the record by its tree id at HEAD.
: > "$payload/modules"
: > "$scratch/module-digests"
set -f
for rel in ${WL_KERNEL_EXT_MODULES:-}; do
    set +f
    module_check "$rel"
    mkdir -p "$payload/waylinux/$rel"
    for name in $module_files; do
        git -C "$WL" show "HEAD:$rel/$name" > "$payload/waylinux/$rel/$name" ||
            fail "cannot take $rel/$name from the commit"
    done
    printf '%s\n' "$rel" >> "$payload/modules"
    printf 'module tree=%s  %s\n' "$module_tree" "$rel" >> "$scratch/module-digests"
    set -f
done
set +f

# The build's scratch disk: WL_KERNEL_GUEST_DISK (default 40G, at least 20G; a sparse file, thrown
# away with the run). A scratch disk, not a larger root: a disk larger than its partition table
# makes the kernel warn at boot, which fails the run.
disk_size=${WL_KERNEL_GUEST_DISK:-40G}
case "$disk_size" in [0-9]*G) ;; *) fail "WL_KERNEL_GUEST_DISK $disk_size: a size in G" ;; esac
[ "${disk_size%G}" -ge 20 ] || fail "WL_KERNEL_GUEST_DISK $disk_size: the build's scratch disk is 20G or more"
build_slot
boot_identity
ensure_layer "$scratch"

log=$scratch/instance.log
echo "build-kernel-guest: building $NAME in the Debian builder guest ($JOBS CPUs)" >&2
status=0
# The guest's memory scope: its 12288 MiB, and 3072 MiB above that (WL_VM_MEMORY_HEADROOM) for
# QEMU itself (a few hundred MiB) and the page cache of its disks here: the scratch disk, where
# the build writes, bypasses that cache (cache=none, tools/instance/run-instance.sh); what is left
# is the overlay of the builder disk and the results disk, which holds about 0.7 GiB of results
# (vmlinux and the modules). A guest that touched all its memory (a build's final link reached
# 12.7 GB) then still has more than 1.5 GiB beside it, where 1024 MiB with the scratch disk
# cached was exhausted once.
boot_env WL_VM_MEMORY_HEADROOM=3072 WL_INSTANCE_DIST=debian WL_INSTANCE_BASE="$layer" WL_INSTANCE_SCRATCH_SIZE="$disk_size" WL_VM_CPUS="$JOBS" \
    WL_VM_MEMORY=12288 WL_VM_SECONDS="${WL_KERNEL_GUEST_SECONDS:-7200}" WL_INSTANCE_RESULTS_SIZE=4096M \
    nice -n 10 sh "$WL/tools/instance/run-instance.sh" "$payload" > "$log" 2>&1 || status=$?
sed 's/^/build-kernel-guest: /' "$log" | grep -E 'WAY-|run-instance:' >&2 || :
[ "$status" -eq 0 ] && grep -q '^run-instance: PASS ' "$log" || fail "the builder guest failed (status $status)"
results=$(sed -n 's@^run-instance: PASS .*results in \(.*\))$@\1@p' "$log" | tail -n 1)
res=$results/kernel
[ -f "$res/MANIFEST" ] && [ -f "$res/BUILD" ] || fail "the guest brought back no manifest ($res)"

# Check the guest's actual HEAD before importing any canonical build output.
if [ -n "$canonical_commit" ]; then
    [ "$(grep '^source-commit' "$res/BUILD" || :)" = "source-commit $canonical_commit" ] ||
        fail 'the builder guest did not report the requested canonical kernel commit'
fi
# Every file the manifest names, with its digest, and no other.
listed=$(awk '{ print $2 }' "$res/MANIFEST" | LC_ALL=C sort)
found=$(cd "$res" && find . -type f ! -name MANIFEST ! -name BUILD | sed 's@^\./@@' | LC_ALL=C sort)
[ "$listed" = "$found" ] || fail "the files the guest brought back are not the ones its manifest names"
(cd "$res" && prlimit --core=1:1 -- sha256sum --quiet --strict -c MANIFEST) ||
    fail "a file the guest brought back does not match its manifest"
for file in $(sed -e '/^#/d' -e '/^[[:space:]]*$/d' "$WL/tools/guest/kernel-export.list" | awk '!/ if-built/ { print $1 }'); do
    [ -f "$res/$file" ] || fail "the guest brought back no $file"
done
# The modules signed in the guest: its record of the pass, for the certificate this build staged;
# every module carries the signature marker; no private byte of the key is in what came back.
if [ -n "$sign_key" ]; then
    signing=$(prlimit --core=1:1 -- sed -n 's/^\(module-signing guest modules=[0-9]* cert=[0-9a-f]\{64\} sign-file=[0-9a-f]\{64\}\)$/\1/p' "$results/module-signing" 2>/dev/null)
    [ -n "$signing" ] || fail 'the guest brought back no record of its module signing pass'
    case "$signing" in *" cert=$(sha256sum < "$sign_cert" | cut -d ' ' -f 1) "*) ;; *) fail "the guest signed with another certificate: $signing" ;; esac
    unsigned=$(cd "$res" && awk '{ print $2 }' MANIFEST | grep '\.ko$' | while IFS= read -r ko; do
        [ "$(tail -c 28 "$ko" | tr -d '\n')" = '~Module signature appended~' ] || printf '%s\n' "$ko"; done | head -n 3)
    [ -z "$unsigned" ] || fail "modules came back unsigned: $unsigned"
    toolroot_python_core --site "$WL/tools/key-absent.py" "$sign_key" "$results" ||
        fail 'the private key is in what the guest brought back'
    printf '%s\n' "$signing" >> "$res/BUILD"
fi
# The record: the guest's, then the fragments the build read by digest, the builder disk and the
# boot kernel, and the manifest's own digest, which the shared check holds the manifest to.
sed "s/^/fragment /" "$scratch/fragment-digests" >> "$res/BUILD"
cat "$scratch/module-digests" >> "$res/BUILD"
printf '%s\n%s\n' "$builder_disk" "$boot_kernel" >> "$res/BUILD"
printf 'manifest %s\n' "$(sha256sum < "$res/MANIFEST" | cut -d ' ' -f 1)" >> "$res/BUILD"

# Into the output, emptied first (it held at most an earlier guest build and the inputs this
# build staged, such as a signing key, which do not stay): the files at their places, the
# manifest, the record, the fragment list as this checkout names it; then the shared check of
# the copied folder, every file with its digest and nothing else. The stamp is written after
# this, last, by tools/kernel-variant.sh.
find "$OUT" -mindepth 1 -delete
(cd "$res" && awk '{ print $2 }' MANIFEST | while IFS= read -r file; do
    file_dir=$(dirname -- "$file" && echo .)
    file_dir=${file_dir%?}; file_dir=${file_dir%?}
    mkdir -p "$OUT/$file_dir"
    cp "$file" "$OUT/$file"
done)
# The programs of the export list run on this machine (scripts/sign-file): executable here.
for file in $(sed -e '/^#/d' -e '/^[[:space:]]*$/d' "$WL/tools/guest/kernel-export.list" | awk '$2 == "exec" { print $1 }'); do
    [ ! -f "$OUT/$file" ] || chmod 755 "$OUT/$file"
done
cp "$res/MANIFEST" "$OUT/.way-guest-manifest"
printf '%s' "$fragment_list" > "$OUT/.way-fragments"
cp "$res/BUILD" "$OUT/.way-guest-built"
sh "$WL/tools/kernel-guest-verify.sh" --guest "$OUT" || fail "the imported output does not pass the shared check"
[ -z "$sign_key" ] || toolroot_python_core --site "$WL/tools/key-absent.py" "$sign_key" "$OUT" ||
    fail 'the private key is in the output'
echo "build-kernel-guest: tree $want, $(wc -l < "$res/MANIFEST") files, release $(cat "$OUT/include/config/kernel.release"); $(grep -c '^tool ' "$res/BUILD") tools; $boot_kernel" >&2
echo "build-kernel: done: $OUT"

#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The shared check of a kernel output a guest build made (tools/build-kernel-guest.sh), run before
# anything uses it (tools/kernel-variant.sh on a stamped output, tools/kernel-out.sh on an explicit
# one, the guest build on its own import):
#   - its record (.way-guest-built) is there and names the manifest's SHA-256 (a line
#     "manifest <sha256>"), which the manifest (.way-guest-manifest) has;
#   - every file the manifest lists has its digest, and the folder holds NO other file but the
#     record files: .way-guest-built, .way-guest-manifest, .way-fragments, .way-stamp;
#   - .way-fragments lists the fragments the record names, in its order;
#   - with WL_KERNEL_REQUIRE_GUEST_BOOT=1, the chain of kernels its builder guests booted holds
#     no kernel built on this machine, by an allowlist over the WHOLE chain (--chain below): its
#     record has exactly one boot-kernel line, and that line, followed through every via=(...)
#     to its root, is made of "guest manifest=<sha256> via=(...)" links only, ending in the
#     pinned image's own kernel, "debian-image image=<the image's pinned SHA-256>
#     release=<pinned> bzImage=<pinned SHA-256> initrd=<pinned SHA-256>" (tools/instance/debian/
#     image.env). A host-built-bootstrap link anywhere, a missing line, an unknown or malformed
#     link, a debian-image link with another value: refused, the link named.
# An output holding .way-image-kernel is the pinned Debian image's own kernel
# (tools/instance/debian/image-kernel.sh), no guest build: that script's --verify judges it
# (its record, the pinned image, exactly its files with their digests); --guest refuses it.
# A module signed in place on this machine afterwards (image/secureboot/build-kernel.sh,
# tools/release/build-kernel.sh) no longer matches the manifest: the check refuses it.
# The folder is judged by its RESOLVED path (links followed first) and by what it holds, never by
# the spelling a caller used: it is a guest output when it holds a guest record or a manifest, or
# when its resolved name ends in -guest; a link to one is one. A host build's output that is none
# of these passes as before, unless --guest asks for a guest one. A removed record never turns a
# guest output into an acceptable host one. Exit 0, or 1 with one line saying what is wrong.
# What this detects, and what it does not: a change made to the output after its record was
# written (a file changed, added or removed, a manifest or fragment list swapped). It does not
# authenticate the record: whoever can write both an output and its record can make them agree,
# as with any record kept on the same machine. The anchor is the caller that made the build: it
# records the manifest digest at that moment (the integration driver does) and compares it later.
#
#   sh tools/kernel-guest-verify.sh [--guest] [--show] [--commit EXPECTED] <kernel output>
#       --commit requires the actual kernel HEAD recorded by a canonical guest build.
#   sh tools/kernel-guest-verify.sh --boot <kernel output>
#       The check of every place that BOOTS or packs a kernel (tools/instance/boot.sh,
#       run-instance.sh through tools/kernel-out.sh, mk-modules.sh, prepare.sh, tools/run-vm.sh,
#       tools/mk-initramfs.sh, tools/kernel-variant.sh, and the suites that read an output they
#       boot). It prints one word for what it accepted, and accepts only:
#         image-kernel  the pinned Debian image's own kernel (tools/instance/debian/image-kernel.sh)
#         guest         a guest build's output, its whole boot kernel chain held to the allowlist
#                       (as WL_KERNEL_REQUIRE_GUEST_BOOT=1, whatever that variable says)
#       Anything else is refused with one line naming the check that failed: a kernel built on this
#       machine (no guest record) in EVERY mode, the development mode WL_KERNEL_BUILDER=
#       host-development too, so no runner, image builder or suite ever boots or packs one and no
#       run of one exists to be taken for evidence; WL_KERNEL_BUILDER=host and other values are
#       refused as tools/kernel-builder.sh refuses them.
#   sh tools/kernel-guest-verify.sh --chain '<boot-kernel line>'
#       the allowlist alone, on one record line ("boot-kernel ..."), exit 0 or 1 with one line
#       (tools/build-kernel-guest.sh runs it on its own boot kernel before any guest starts)
# --show prints, when the output passes, its record's builder-disk and boot-kernel lines (the
# builder disk's base record: at creation or after the fact).
set -eu
WL=$(CDPATH= cd -P -- "${0%"${0##*/}"}.." && pwd -P && echo .)
WL=${WL%?}; WL=${WL%?}
# chain <boot-kernel line>: the allowlist over the whole chain; exit 1 naming the first link refused.
chain() {
    _pins=$(WL="$WL" WL_INSTANCE_DIST=debian sh -c '. "$WL/tools/instance/base.sh" &&
        printf "%s %s %s %s" "$WL_INSTANCE_SHA256" "$WL_INSTANCE_KERNEL_RELEASE" "$WL_INSTANCE_KERNEL_SHA256" "$WL_INSTANCE_INITRD_SHA256"') ||
        { echo 'kernel-guest-verify: cannot read the image pins (tools/instance/debian/image.env)' >&2; exit 1; }
    set -- $_pins "$1"
    [ $# -eq 5 ] || { echo 'kernel-guest-verify: the image pins of the boot kernel chain are not all set' >&2; exit 1; }
    _root="debian-image image=$1 release=$2 bzImage=$3 initrd=$4"
    case "$5" in 'boot-kernel '*) _link=${5#boot-kernel } ;;
    *) echo "kernel-guest-verify: not a boot-kernel line: $5" >&2; exit 1 ;; esac
    _depth=0
    while :; do
        _depth=$((_depth + 1))
        [ "$_depth" -le 64 ] || { echo 'kernel-guest-verify: a boot kernel chain of more than 64 links: refused' >&2; exit 1; }
        case "$_link" in
        "$_root") return 0 ;;
        'host-built-bootstrap '*)
            echo "kernel-guest-verify: its builder guest booted a host-built kernel (WL_KERNEL_REQUIRE_GUEST_BOOT=1): link $_depth of its chain is '$_link'" >&2; exit 1 ;;
        'debian-image '*)
            echo "kernel-guest-verify: link $_depth of its boot kernel chain is not the pinned image's own kernel ($_root): '$_link'" >&2; exit 1 ;;
        'guest manifest='*)
            _inner=$(printf '%s\n' "$_link" | sed -n 's/^guest manifest=[0-9a-f]\{64\} via=(\(.*\))$/\1/p')
            [ -n "$_inner" ] && [ "$(printf '%s\n' "$_link" | wc -l)" -eq 1 ] ||
                { echo "kernel-guest-verify: link $_depth of its boot kernel chain is a malformed guest link: '$_link'" >&2; exit 1; }
            _link=$_inner ;;
        *) echo "kernel-guest-verify: link $_depth of its boot kernel chain is of no known kind: '$_link'" >&2; exit 1 ;;
        esac
    done
}
if [ "${1:-}" = --chain ]; then
    [ $# -eq 2 ] || { echo "usage: kernel-guest-verify.sh --chain '<boot-kernel line>'" >&2; exit 2; }
    chain "$2"
    exit 0
fi
expect=
expected_commit=
show=
boot=
while :; do
    case "${1:-}" in
    --commit)
        [ $# -ge 2 ] && [ "${#2}" -eq 40 ] &&
            case "$2" in *[!0-9a-f]*) false ;; *) true ;; esac ||
            { echo 'kernel-guest-verify: --commit requires a full lowercase Git ID' >&2; exit 2; }
        expected_commit=$2; expect=guest; shift 2 ;;
    --guest) expect=guest; shift ;;
    --boot) boot=yes; shift ;;
    --show) show=yes; shift ;;
    *) break ;;
    esac
done
[ $# -eq 1 ] || { echo 'usage: kernel-guest-verify.sh [--guest | --boot] [--show] [--commit EXPECTED] <kernel output>' >&2; exit 2; }
out=$1
fail() { echo "kernel-guest-verify: $out: $*" >&2; exit 1; }
[ -d "$out" ] || fail 'no such folder'
given=$out
out=$(CDPATH= cd -P -- "$given" && pwd -P && echo .) || fail 'cannot resolve it'
out=${out%?}; out=${out%?}
case "$out" in *-guest) expect=guest ;; esac
[ ! -e "$out/.way-guest-manifest" ] && [ ! -L "$out/.way-guest-manifest" ] || expect=guest
[ ! -e "$out/.way-guest-built" ] && [ ! -L "$out/.way-guest-built" ] || expect=guest
if [ -n "$boot" ]; then
    # The builder's rule, as every build script has it; refused here as there (host, other values).
    [ -f "$WL/tools/kernel-builder.sh" ] || fail 'no tools/kernel-builder.sh beside this script: the boot check cannot tell the development mode: refused'
    . "$WL/tools/kernel-builder.sh"
    reason=$( (kernel_builder) 2>&1 ) || fail "${reason#kernel builder: }"
    kernel_builder
    # Every guest output a kernel is booted from is held to the allowlist over its whole chain.
    WL_KERNEL_REQUIRE_GUEST_BOOT=1
fi
if [ -e "$out/.way-image-kernel" ] || [ -L "$out/.way-image-kernel" ]; then
    [ -z "$expect" ] || fail 'the pinned image'"'"'s own kernel (.way-image-kernel), not a guest build'"'"'s output: refused'
    if [ -n "$boot" ]; then
        sh "$WL/tools/instance/debian/image-kernel.sh" --verify "$out" || exit 1
        echo image-kernel
        exit 0
    fi
    exec sh "$WL/tools/instance/debian/image-kernel.sh" --verify "$out"
fi
if [ ! -f "$out/.way-guest-built" ]; then
    [ -z "$expect" ] || fail 'a guest build'"'"'s output without its record (.way-guest-built): refused'
    # Booted or packed nowhere, in any mode: the development mode builds and checks a kernel on
    # this machine and boots none (there is no development boot; a change is booted as a guest build).
    [ -z "$boot" ] ||
        fail "a kernel built on this machine, not in the builder guest (no .way-guest-built), is booted and packed by no runner, image builder or suite (decision 10), in the development mode WL_KERNEL_BUILDER=$WL_KERNEL_BUILDER too: refused; to boot a change, build it in the builder guest (unset WL_KERNEL_BUILDER)"
    exit 0
fi
cd "$out" || fail 'cannot enter it'
work=$(mktemp -d "${TMPDIR:-/tmp}/kernel-guest-verify.XXXXXXXX") || fail 'no scratch folder'
trap 'rm -rf "${work:?}"' EXIT
[ -f .way-guest-manifest ] && [ ! -L .way-guest-manifest ] && [ ! -L .way-guest-built ] ||
    fail 'no manifest, or a record file that is a link'
source_line=$(grep '^source-commit' .way-guest-built || :)
if [ -n "$expected_commit" ]; then
    [ "$source_line" = "source-commit $expected_commit" ] ||
        fail "its guest record does not name the expected kernel commit $expected_commit"
elif [ -n "$source_line" ]; then
    [ "$source_line" = "$(sed -n 's/^source-commit [0-9a-f]\{40\}$/&/p' .way-guest-built | head -n 1)" ] ||
        fail 'its guest record has a malformed or repeated kernel commit'
fi
recorded=$(sed -n 's/^manifest \([0-9a-f]\{64\}\)$/\1/p' .way-guest-built)
[ "$(printf '%s\n' "$recorded" | grep -c .)" = 1 ] || fail 'its record names no manifest digest, or more than one'
[ "$(sha256sum < .way-guest-manifest | cut -d ' ' -f 1)" = "$recorded" ] ||
    fail 'its manifest is not the one its record names'
prlimit --core=1:1 -- sha256sum --quiet --strict -c .way-guest-manifest > "$work/check" 2>&1 ||
    fail "a file does not match its manifest: $(grep -v ': OK$' "$work/check" | head -n 1)"
{ awk '{ print $2 }' .way-guest-manifest; printf '%s\n' .way-guest-built .way-guest-manifest .way-fragments .way-stamp; } |
    LC_ALL=C sort -u > "$work/listed"
find . ! -type d | sed 's@^\./@@' | LC_ALL=C sort > "$work/found"
extra=$(LC_ALL=C comm -23 "$work/found" "$work/listed")
[ -z "$extra" ] || fail "a file its manifest does not list: $(printf '%s\n' "$extra" | head -n 1)"
[ -f .way-fragments ] || fail 'no fragment list (.way-fragments)'
[ "$(cat .way-fragments)" = "$(sed -n 's/^fragment [0-9a-f]\{64\}  //p' .way-guest-built)" ] ||
    fail 'its fragment list is not the one its record names'
if [ "${WL_KERNEL_REQUIRE_GUEST_BOOT:-0}" = 1 ]; then
    [ "$(grep -c '^boot-kernel' .way-guest-built)" = 1 ] ||
        fail 'its record has not exactly one boot-kernel line (WL_KERNEL_REQUIRE_GUEST_BOOT=1)'
    line=$(grep '^boot-kernel' .way-guest-built)
    reason=$( (chain "$line") 2>&1 ) || fail "${reason#kernel-guest-verify: }"
fi
if [ -n "$show" ]; then
    [ -z "$source_line" ] || printf '%s\n' "$source_line"
    disk=$(grep '^builder-disk ' .way-guest-built || :)
    case "$disk" in
    *' base-record='*) printf '%s\n' "$disk" ;;
    ?*) printf '%s (its base record not named: the output predates that field)\n' "$disk" ;;
    *) echo 'builder-disk not named (the output predates that line)' ;;
    esac
    grep '^boot-kernel ' .way-guest-built || echo 'boot-kernel not named'
fi
[ -z "$boot" ] || echo guest
exit 0

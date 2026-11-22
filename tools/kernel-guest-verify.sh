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
#   - with WL_KERNEL_REQUIRE_GUEST_BOOT=1, its builder guest booted no kernel built on this machine
#     (a record line "boot-kernel host-built-bootstrap ..." is refused; "boot-kernel guest ..." and
#     "boot-kernel debian-image ...", the pinned image's own kernel, pass).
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
#   sh tools/kernel-guest-verify.sh [--guest] [--show] <kernel output>
# --show prints, when the output passes, its record's builder-disk and boot-kernel lines (the
# builder disk's base record: at creation or after the fact).
set -eu
expect=
show=
while :; do
    case "${1:-}" in
    --guest) expect=guest; shift ;;
    --show) show=yes; shift ;;
    *) break ;;
    esac
done
[ $# -eq 1 ] || { echo 'usage: kernel-guest-verify.sh [--guest] [--show] <kernel output>' >&2; exit 2; }
out=$1
fail() { echo "kernel-guest-verify: $out: $*" >&2; exit 1; }
[ -d "$out" ] || fail 'no such folder'
given=$out
out=$(cd -P -- "$given" && pwd -P) || fail 'cannot resolve it'
case "$out" in *-guest) expect=guest ;; esac
[ ! -e "$out/.way-guest-manifest" ] && [ ! -L "$out/.way-guest-manifest" ] || expect=guest
[ ! -e "$out/.way-guest-built" ] && [ ! -L "$out/.way-guest-built" ] || expect=guest
if [ -e "$out/.way-image-kernel" ] || [ -L "$out/.way-image-kernel" ]; then
    [ -z "$expect" ] || fail 'the pinned image'"'"'s own kernel (.way-image-kernel), not a guest build'"'"'s output: refused'
    exec sh "$(cd -P -- "$(dirname -- "$0")/.." && pwd -P)/tools/instance/debian/image-kernel.sh" --verify "$out"
fi
if [ ! -f "$out/.way-guest-built" ]; then
    [ -z "$expect" ] || fail 'a guest build'"'"'s output without its record (.way-guest-built): refused'
    exit 0
fi
cd "$out" || fail 'cannot enter it'
work=$(mktemp -d "${TMPDIR:-/tmp}/kernel-guest-verify.XXXXXXXX") || fail 'no scratch folder'
trap 'rm -rf "${work:?}"' EXIT
[ -f .way-guest-manifest ] && [ ! -L .way-guest-manifest ] && [ ! -L .way-guest-built ] ||
    fail 'no manifest, or a record file that is a link'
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
if [ "${WL_KERNEL_REQUIRE_GUEST_BOOT:-0}" = 1 ] && grep -q '^boot-kernel host-built-bootstrap' .way-guest-built; then
    fail 'its builder guest booted a host-built kernel (WL_KERNEL_REQUIRE_GUEST_BOOT=1)'
fi
if [ -n "$show" ]; then
    disk=$(grep '^builder-disk ' .way-guest-built || :)
    case "$disk" in
    *' base-record='*) printf '%s\n' "$disk" ;;
    ?*) printf '%s (its base record not named: the output predates that field)\n' "$disk" ;;
    *) echo 'builder-disk not named (the output predates that line)' ;;
    esac
    grep '^boot-kernel ' .way-guest-built || echo 'boot-kernel not named'
fi
exit 0

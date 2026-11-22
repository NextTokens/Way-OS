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
#   - with WL_KERNEL_REQUIRE_GUEST_BOOT=1, its builder guest booted a guest-built kernel (a record
#     line "boot-kernel host-built-bootstrap ..." is refused).
# A module signed in place on this machine afterwards (image/secureboot/build-kernel.sh,
# tools/release/build-kernel.sh) no longer matches the manifest: the check refuses it.
# An output that is not a guest build's passes, unless it is expected to be one: --guest, a
# folder name ending in -guest, or a manifest without a record (a removed marker never turns a
# guest output into an acceptable host one). Exit 0, or 1 with one line saying what is wrong.
#
#   sh tools/kernel-guest-verify.sh [--guest] <kernel output>
set -eu
expect=
if [ "${1:-}" = --guest ]; then expect=guest; shift; fi
[ $# -eq 1 ] || { echo 'usage: kernel-guest-verify.sh [--guest] <kernel output>' >&2; exit 2; }
out=$1
fail() { echo "kernel-guest-verify: $out: $*" >&2; exit 1; }
[ -d "$out" ] || fail 'no such folder'
case "${out%/}" in *-guest) expect=guest ;; esac
[ ! -e "$out/.way-guest-manifest" ] || expect=guest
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
exit 0

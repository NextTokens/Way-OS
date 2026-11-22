#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The compile and link properties of this project's programs, written in one place.
#
# Every make file and build script of a program the image carries takes its flags from here
# (docs/interfaces/way-linkpolicy.md); nothing relies on what a distribution's compiler turns
# on by itself. image/programs.policy says which properties each built file must show, and
# tools/linkpolicy.py reads them back from the file.
#
# Its place is for this slice only: it lies beside the shared sources of the services because
# the image builder stages those sources and no other folder of tools. The next slice (the
# guest build, B4.2) widens the staged sources and moves this file to tools/buildflags.sh;
# nothing is to be built on the present place.
#
#   sh services/compat/buildflags.sh SET [TREE OUT NAME]
#
# prints the flags of SET on one line. The compile sets (c-*, rust*) need TREE, OUT and NAME:
# the build-path remapping maps TREE (the sources) to /waylinux, OUT (the output folder) to
# NAME (an absolute neutral path, /build/<something>), and, when HOME names a folder, maps it
# to /home/build as well. Paths must be absolute and hold no blank, quote, backslash or '='.
#
# Sets:
#   c-exe          compile C code that goes into an executable (dynamic or static PIE)
#   c-pic          compile C code that goes into a shared object
#   ld-pie         link a dynamic position-independent executable
#   ld-static      link a static executable at a fixed address
#   ld-static-pie  link a static position-independent executable
#   ld-shared      link a shared object
#   rust           rustc options for every program (position-independent, linked as above)
#   rust-static    rustc options added for a static program (the C library linked in)
#
# What the stable Rust compiler cannot give (no stack protector, no control-flow marking of
# its own code) is stated in image/programs.policy, not worked around here.
set -eu

# C: stack protection, stack-clash protection, control-flow protection (IBT and shadow stack
# marking), source fortification at level 3 (one compiler predefines the macro, so it is
# undefined first; redefining it would be a warning, and warnings are errors), format checks,
# optimisation (fortification needs it) and debug information (the record the check reads).
c_common='-O2 -g3 -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wformat -Wformat-security'
# Link: full read-only relocations with immediate binding, no executable stack, a build id, and
# only the libraries a file uses (one distribution's linker does that by default, one does not).
ld_common='-Wl,-z,relro,-z,now -Wl,-z,noexecstack -Wl,--build-id=sha1 -Wl,--as-needed'
# Rust (stable options only): position-independent code, full read-only relocations (relro and
# now), no executable stack and a build id, through the same linker driver.
rust_common='-C opt-level=2 -C relocation-model=pie -C relro-level=full -C link-arg=-Wl,-z,noexecstack -C link-arg=-Wl,--build-id=sha1 -C link-arg=-Wl,--as-needed'

die() { echo "buildflags: $*" >&2; exit 2; }

checked_path() {
    case $1 in
        /*) ;;
        *) die "not an absolute path: $1" ;;
    esac
    case $1 in
        *[[:space:]]*|*\'*|*\"*|*\\*|*=*) die "a path with a blank, quote, backslash or '=' cannot be remapped: $1" ;;
    esac
    [ "$1" != / ] || die 'the root folder cannot be remapped'
    printf '%s' "${1%/}"
}

# remap C|RUST TREE OUT NAME
remap() {
    tree=$(checked_path "$2")
    out=$(checked_path "$3")
    name=$(checked_path "$4")
    case $1 in
        C) opt=-ffile-prefix-map ;;
        RUST) opt=--remap-path-prefix ;;
    esac
    maps=
    if [ -n "${HOME:-}" ] && [ "$HOME" != / ]; then
        maps="$opt=$(checked_path "$HOME")=/home/build "
    fi
    # The selected tool root, by its physical path: the compiler wrapper (tools/toolroot-bin)
    # gives the compilers that path as their sysroot, and a checkout's tool root is often a link
    # to a shared one outside the checkout, which the checkout's own map does not cover. Mapped
    # ONLY when it is a tool root: it carries the marker tools/fetch-toolroot.py writes at its top
    # (MANIFEST, first line "<package> <version> <arch> <sha256>"), and it is neither /, nor the
    # checkout this script belongs to, the caller's TREE or the home folder, nor a folder that
    # holds any of them. The map
    # names the folder with its separator on both sides (<root>/=/toolroot/), so a sibling whose
    # name only begins with the root's is not rewritten. With no tool root (the image's builder
    # guest, whose compilers are the system's), nothing is added.
    # This script's own checkout, from the script FILE resolved physically (a link to it from
    # elsewhere, also one whose last component is buildflags.sh, names the real checkout).
    script_physical=$(readlink -f -- "$0") || script_physical=
    checkout_physical=
    [ -z "$script_physical" ] ||
        checkout_physical=$(cd "$(dirname -- "$script_physical")/../.." && pwd -P) || checkout_physical=
    root=$([ -n "$checkout_physical" ] && WL=$checkout_physical && [ -f "$WL/tools/toolroot-select.sh" ] &&
        . "$WL/tools/toolroot-select.sh" &&
        toolroot_select 2>/dev/null && printf '%s' "$WL_TOOLROOT_SELECTED") || root=
    if [ -n "$root" ] && [ "$root" != / ] &&
        head -n 1 "$root/MANIFEST" 2>/dev/null |
            grep -qE '^[a-z0-9][a-z0-9+.-]* [^ ]+ (amd64|all) [0-9a-f]{64}$'; then
        tree_physical=$(cd "$tree" 2>/dev/null && pwd -P) || tree_physical=$tree
        home_physical=
        [ -z "${HOME:-}" ] || home_physical=$(cd "$HOME" 2>/dev/null && pwd -P) || home_physical=
        broad=0
        case "$tree_physical/" in "$root"/*) broad=1 ;; esac
        if [ -n "$checkout_physical" ]; then
            case "$checkout_physical/" in "$root"/*) broad=1 ;; esac
        fi
        if [ -n "$home_physical" ]; then
            case "$home_physical/" in "$root"/*) broad=1 ;; esac
        fi
        if [ "$broad" = 0 ]; then
            root=$(checked_path "$root")
            maps="$maps$opt=$root/=/toolroot/ "
        fi
    fi
    printf '%s' "$maps$opt=$tree=/waylinux $opt=$out=$name"
}

way_flags() {
    [ $# -ge 1 ] || die 'usage: buildflags.sh SET [TREE OUT NAME]'
    set_name=$1
    shift
    case $set_name in
        c-exe|c-pic|rust)
            [ $# -eq 3 ] || die "$set_name needs TREE OUT NAME" ;;
        ld-pie|ld-static|ld-static-pie|ld-shared|rust-static)
            [ $# -eq 0 ] || die "$set_name takes no paths" ;;
        *) die "unknown set: $set_name" ;;
    esac
    # A failed remapping ends the script here (set -e), before anything is printed.
    case $set_name in
        c-*) maps=$(remap C "$@") ;;
        rust) maps=$(remap RUST "$@") ;;
    esac
    case $set_name in
        c-exe) printf '%s -fPIE %s\n' "$c_common" "$maps" ;;
        c-pic) printf '%s -fPIC %s\n' "$c_common" "$maps" ;;
        ld-pie) printf '%s %s\n' -pie "$ld_common" ;;
        ld-static) printf '%s %s\n' '-static -no-pie' "$ld_common" ;;
        ld-static-pie) printf '%s %s\n' -static-pie "$ld_common" ;;
        ld-shared) printf '%s %s\n' '-shared -Wl,-z,defs' "$ld_common" ;;
        rust) printf '%s %s\n' "$rust_common" "$maps" ;;
        rust-static) printf '%s\n' '-C target-feature=+crt-static' ;;
    esac
}

way_flags "$@"

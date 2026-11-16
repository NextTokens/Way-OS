#!/bin/sh
# The kernel build a suite boots, by the variant names of kernel/variants.conf.
#
# Usage:
#   sh tools/kernel-variant.sh <variant>
#       Prints the variant's output directory, local/build/kernel-<variant>, after building
#       WL_KERNEL_SRC (default linux/, kernel main) into it when it has no kernel image, was
#       configured with other fragments or was built from another commit. Build output goes
#       to stderr. Another tree than linux/ gets an output of its own,
#       local/build/kernel-<variant>-<tree directory name>, so a unit's branch never replaces
#       the build of main.
#   sh tools/kernel-variant.sh --fragments <variant>
#       Prints the variant's fragments as absolute paths, without way-dev.config (always the
#       base) and without a generated fragment its build script adds.
#   sh tools/kernel-variant.sh --make <output> [make arguments]
#       Runs tools/build-kernel.sh on an existing output with the fragments it was configured
#       with, so building an external module (M=<dir> modules) never reconfigures it.
# Builds are refused when the drive is more than 85% full.
set -eu

WL=$(cd "$(dirname "$0")/.." && pwd)
REGISTRY=$WL/kernel/variants.conf
# tools/build-kernel.sh bounds the build in a user scope only when it can reach the bus.
XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
DBUS_SESSION_BUS_ADDRESS=${DBUS_SESSION_BUS_ADDRESS:-unix:path=$XDG_RUNTIME_DIR/bus}
export XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS

fail() { echo "kernel-variant: $*" >&2; exit 2; }

# Sets $builder (empty or a script) and $fragments (absolute paths) for variant $1.
read_variant() {
    words=$(awk -v name="$1" '$1 == name { $1 = ""; print; found = 1 } END { exit !found }' \
        "$REGISTRY") || fail "no variant '$1' in kernel/variants.conf"
    builder=
    fragments=
    for word in $words; do
        case "$word" in
        @*) builder=$WL/${word#@} ;;
        *)  [ -f "$WL/$word" ] || fail "variant $1 names a missing fragment $word"
            fragments="${fragments:+$fragments }$WL/$word" ;;
        esac
    done
}

check_space() {
    used=$(df -P "$WL" | awk 'NR == 2 { gsub(/%/, "", $5); print $5 }')
    [ "$used" -le 85 ] || fail "the drive is ${used}% full; not building above 85%"
}

ensure() {
    variant=$1
    read_variant "$variant"
    src=${WL_KERNEL_SRC:-$WL/linux}
    [ -f "$src/Makefile" ] || fail "no kernel tree at $src"
    src=$(cd "$src" && pwd)
    out=$WL/local/build/kernel-$variant
    [ "$src" = "$WL/linux" ] || out=$out-$(basename "$src")
    commit=$(git -C "$src" rev-parse HEAD 2>/dev/null) || commit=unknown
    # One builder per output; a second suite waits and then finds it current.
    mkdir -p "$WL/local/locks"
    exec 7>"$WL/local/locks/$(basename "$out").lock"
    flock 7
    current=0
    # A build script that adds a generated fragment always runs: its build carries the keys of
    # the caller's scratch, which neither the commit nor the fragment list shows. Its make
    # step is incremental.
    if [ -z "$builder" ] && [ -f "$out/arch/x86/boot/bzImage" ] && [ -f "$out/.way-source" ] &&
       [ "$(cat "$out/.way-source")" = "$commit" ] && [ "$commit" != unknown ]; then
        # shellcheck disable=SC2086
        wanted=$(printf '%s\n' "$WL/kernel/configs/way-dev.config" $fragments)
        [ "$(cat "$out/.way-fragments" 2>/dev/null)" = "$wanted" ] && current=1
    fi
    if [ "$current" -eq 0 ]; then
        check_space
        echo "kernel-variant: building $variant from $src at $commit into $out" >&2
        rm -f "$out/.way-source"
        if [ -n "$builder" ]; then
            WL_KERNEL_SRC=$src WL_KERNEL_OUT=$out sh "$builder" >&2
        else
            WL_KERNEL_SRC=$src WL_KERNEL_OUT=$out WL_KERNEL_FRAGMENTS=$fragments \
                WL_JOBS=${WL_JOBS:-8} sh "$WL/tools/build-kernel.sh" dev >&2
        fi
        printf '%s\n' "$commit" > "$out/.way-source"
    fi
    printf '%s\n' "$out"
}

make_in() {
    out=$1
    shift
    [ -f "$out/.way-fragments" ] || fail "no configured kernel build at $out"
    base=$(head -n 1 "$out/.way-fragments")
    case "$base" in
    /*/kernel/configs/way-*.config) ;;
    *) fail "$out was not configured by tools/build-kernel.sh" ;;
    esac
    # The build script of the checkout that configured it: its paths are in the
    # build's flags and fragment list, so another checkout's would reconfigure it.
    repo=${base%/kernel/configs/way-*}
    name=${base#"$repo"/kernel/configs/way-}
    name=${name%.config}
    [ -f "$repo/tools/build-kernel.sh" ] || fail "no tools/build-kernel.sh in $repo"
    rest=$(tail -n +2 "$out/.way-fragments" | tr '\n' ' ')
    WL_KERNEL_OUT=$out WL_KERNEL_FRAGMENTS=$rest WL_JOBS=${WL_JOBS:-8} \
        sh "$repo/tools/build-kernel.sh" "$name" "$@" >&2
}

case "${1:-}" in
--fragments) [ $# -eq 2 ] || fail "usage: --fragments <variant>"
             read_variant "$2"; printf '%s\n' "$fragments" ;;
--make)      [ $# -ge 2 ] || fail "usage: --make <output> [make arguments]"
             shift; make_in "$@" ;;
''|-*)       fail "usage: kernel-variant.sh <variant> | --fragments <variant> | --make <output> [args]" ;;
*)           [ $# -eq 1 ] || fail "usage: kernel-variant.sh <variant>"
             ensure "$1" ;;
esac

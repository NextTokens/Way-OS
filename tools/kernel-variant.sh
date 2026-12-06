#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The kernel build a suite boots, by the variant names of kernel/variants.conf.
#
# Usage:
#   sh tools/kernel-variant.sh <variant>
#       Prints the variant's output directory, local/build/kernel-<variant>, after building
#       WL_KERNEL_SRC (default linux/, kernel main) into it unless its stamp is current. Build
#       output goes to stderr. Another tree than linux/ gets an output of its own,
#       local/build/kernel-<variant>-<tree directory name>, so a unit's branch never replaces
#       the build of main. A variant built by a script (`@script` in variants.conf) may add a
#       scope of its own to the name (the Secure Boot scratch whose keys it carries).
#       By default (WL_KERNEL_BUILDER unset or guest, tools/kernel-builder.sh) the variant is built
#       in the Debian builder guest (tools/build-kernel-guest.sh) into an output of its own, ending
#       in -guest; WL_KERNEL_BUILDER=host-development builds it on this machine (development only),
#       and host is refused.
#   sh tools/kernel-variant.sh --into <output> <variant>
#       The same, into a given output directory (an explicit request to build there).
#   sh tools/kernel-variant.sh --stamp <variant>
#       Prints what the variant's output must carry to be current, without preparing a builder
#       disk or booting. An absent builder disk makes the query fail until it is prepared.
#   sh tools/kernel-variant.sh --fragments <variant>
#       Prints the variant's fragments as absolute paths, without way-dev.config (always the
#       base) and without a generated fragment its build script adds.
#   sh tools/kernel-variant.sh --make <output> [make arguments]
#       Runs tools/build-kernel.sh on an existing output with the fragments it was configured
#       with, so building an external module (M=<dir> modules) never reconfigures it. A build tree
#       is a build on this machine: only with WL_KERNEL_BUILDER=host-development.
#
# The stamp is a hash of the tree's commit, `git diff HEAD`, the untracked files under the tree,
# the contents of every fragment, tools/build-kernel.sh with what it sources (env.sh,
# kernel/base.env), and a build script and what it reports (its signing material). Any change
# rebuilds; a tree outside git always rebuilds, and so does a build script that reports
# `always-build` (one whose signing it cannot describe, such as the release build's).
#
# Every build, rebuild and --make that changes the output holds <output>.lock exclusively;
# suites hold it shared while they use the output (tools/kernel-out.sh), so a build waits for
# them. An output this run already holds shared (WL_KERNEL_HELD) is never rebuilt under its
# holder: that is refused. An output a caller holds exclusively for its whole run
# (WL_KERNEL_OWNED, kernel_own in tools/kernel-out.sh) is built without taking the lock again.
# Lock order: an output's lock before the Secure Boot keys lock, never the other way: a run that
# holds keys (WL_SECUREBOOT_KEYS_HELD) and asks for an output it does not hold is refused.
# Builds are refused when the drive is more than 85% full.
# Directories are resolved physically (cd -P), as tools/build-kernel.sh and Kbuild resolve them:
# an output spelled through a link is the same output, under the same lock, as its target, and
# the tree linux/ links to gets the same output as linux/ itself.
set -eu
unset CDPATH

WL=$(CDPATH= cd -P -- "${0%"${0##*/}"}.." && pwd -P && echo .)
WL=${WL%?}; WL=${WL%?}
REGISTRY=$WL/kernel/variants.conf
# tools/build-kernel.sh bounds the build in a user scope only when it can reach the bus.
XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
DBUS_SESSION_BUS_ADDRESS=${DBUS_SESSION_BUS_ADDRESS:-unix:path=$XDG_RUNTIME_DIR/bus}
export XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS

fail() { echo "kernel-variant: $*" >&2; exit 2; }
case "${WL_INSTANCE_DIST:-debian}" in
debian) ;;
ubuntu) fail 'WL_INSTANCE_DIST=ubuntu is the retired earlier base' ;;
*) fail "unsupported base $WL_INSTANCE_DIST; only debian" ;;
esac
# The builder, decided once for the output's name, its stamp and the build (tools/kernel-builder.sh):
# guest unless WL_KERNEL_BUILDER=host-development; host is refused.
. "$WL/tools/kernel-builder.sh"
kernel_builder || exit 2

# kernel_tmpdir: a suite's TMPDIR that does not exist yet (a clean checkout's local/tmp/<suite>) is
# made before the shared check (tools/kernel-guest-verify.sh) makes its scratch in it, when the
# path, resolved physically from its nearest existing folder, lies inside the checkout's
# local/tmp; any other TMPDIR is left as it is (and the check fails as before).
kernel_tmpdir() {
    _kt_dir=${TMPDIR:-}
    case "$_kt_dir" in /*) ;; *) return 0 ;; esac
    case "/$_kt_dir/" in */../*|*/./*) return 0 ;; esac
    [ ! -e "$_kt_dir" ] && [ ! -L "$_kt_dir" ] || return 0
    _kt_wl=$(CDPATH= cd -P -- "${WL:?}" 2> /dev/null && pwd -P && echo .) || return 0
    _kt_wl=${_kt_wl%?}; _kt_wl=${_kt_wl%?}
    _kt_base=$_kt_wl/local/tmp
    # The checkout's own local/tmp only: one that is a link, or resolves anywhere but there, is not.
    [ ! -L "$WL/local/tmp" ] || return 0
    if [ -d "$WL/local/tmp" ]; then
        _kt_base=$(CDPATH= cd -P -- "$WL/local/tmp" && pwd -P && echo .) || return 0
        _kt_base=${_kt_base%?}; _kt_base=${_kt_base%?}
    fi
    [ "$_kt_base" = "$_kt_wl/local/tmp" ] || return 0
    _kt_up=${_kt_dir%/} _kt_rest=
    while [ ! -e "$_kt_up" ] && [ ! -L "$_kt_up" ]; do
        _kt_rest=/${_kt_up##*/}$_kt_rest
        _kt_up=${_kt_up%/*}
        [ -n "$_kt_up" ] || return 0
    done
    _kt_real=$(CDPATH= cd -P -- "$_kt_up" 2> /dev/null && pwd -P && echo .) || return 0
    _kt_real=${_kt_real%?}; _kt_real=${_kt_real%?}
    _kt_real=$_kt_real$_kt_rest
    case "$_kt_real" in "$_kt_base"/?*) mkdir -p -- "$_kt_real" 2> /dev/null || : ;; esac
}
kernel_tmpdir

# Sets $builder (empty or a script) and $fragments (absolute paths) for variant $1.
read_variant() {
    words=$(awk -v name="$1" '$1 == name { $1 = ""; print; found = 1 } END { exit !found }' \
        "$REGISTRY") || fail "no variant '$1' in kernel/variants.conf"
    builder=
    fragments=
    modules=
    for word in $words; do
        case "$word" in
        @*) builder=$WL/${word#@} ;;
        +*) [ -f "$WL/${word#+}/Kbuild" ] || fail "variant $1 names a module folder without a Kbuild file: ${word#+}"
            modules="${modules:+$modules }$WL/${word#+}" ;;
        *)  [ -f "$WL/$word" ] || fail "variant $1 names a missing fragment $word"
            fragments="${fragments:+$fragments }$WL/$word" ;;
        esac
    done
}

check_space() {
    # WL_KERNEL_DISK_LIMIT lowers the limit (the self-test uses it); it never raises it.
    limit=${WL_KERNEL_DISK_LIMIT:-85}
    [ "$limit" -le 85 ] || limit=85
    used=$(df -P "$WL" | awk 'NR == 2 { gsub(/%/, "", $5); print $5 }')
    [ "$used" -le "$limit" ] || fail "the drive is ${used}% full; not building above ${limit}%"
}

# Takes <output>.lock on fd 7: -s to read the output, -x to change it.
lock_output() {
    case ":${WL_KERNEL_OWNED:-}:" in *":$2:"*) return 0 ;; esac
    case ":${WL_KERNEL_HELD:-}:" in
    *":$2:"*) ;;
    *) [ -z "${WL_SECUREBOOT_KEYS_HELD:-}" ] ||
           fail "lock order: this run holds Secure Boot keys ($WL_SECUREBOOT_KEYS_HELD); take $2 first" ;;
    esac
    if [ "$1" = -x ]; then
        case ":${WL_KERNEL_HELD:-}:" in
        *":$2:"*) fail "$2 is in use by this run (WL_KERNEL_HELD); it cannot be rebuilt under itself" ;;
        esac
    fi
    exec 7>>"$2.lock"
    flock "$1" 7
}

source_tree() {
    src=${WL_KERNEL_SRC:-$WL/linux}
    [ -f "$src/Makefile" ] || fail "no kernel tree at $src"
    src=$(CDPATH= cd -P -- "$src" && pwd -P && echo .)
    src=${src%?}; src=${src%?}
}

# Prints the stamp inputs of variant $variant from tree $src.
stamp_inputs() {
    echo "variant=$variant"
    if commit=$(git -C "$src" rev-parse HEAD 2>/dev/null); then
        echo "commit=$commit"
        echo "diff=$(git -C "$src" diff HEAD --binary | sha256sum | cut -c1-64)"
        echo "untracked=$(git -C "$src" ls-files --others --exclude-standard -z |
            (cd -P -- "$src" && xargs -0r sha256sum --) | sha256sum | cut -c1-64)"
    else
        echo "no-git=$(date +%s%N)-$$"
    fi
    for fragment in "$WL/kernel/configs/way-dev.config" $fragments; do
        echo "fragment=$fragment $(sha256sum < "$fragment" | cut -c1-64)"
    done
    # The external module folders, by git: the folder's tree id at HEAD and how its working tree
    # differs from it (tools/build-kernel-guest.sh --module-identity), not a walk of its files.
    for module in $modules; do
        echo "module=$module $(sh "$WL/tools/build-kernel-guest.sh" --module-identity "${module#"$WL"/}")"
    done
    # tools/build-kernel.sh and what it sources: env.sh, and kernel/base.env through it.
    for input in tools/build-kernel.sh env.sh kernel/base.env; do
        echo "input=$input $(sha256sum < "$WL/$input" | cut -c1-64)"
    done
    # A build in the Debian builder guest (WL_KERNEL_BUILDER=guest): its scripts, the archive
    # snapshot its tools come from, the Debian image pin, and what build-kernel-guest.sh --identity
    # names: the prepared builder disk by its recorded bytes and the kernel its guest boots. A
    # host build's stamp has no such line.
    if [ "$WL_KERNEL_BUILDER" = guest ]; then
        echo "builder=guest"
        for input in tools/build-kernel-guest.sh tools/guest/build-kernel.sh tools/guest/kernel-tools.sh \
                tools/guest/kernel-tools.list tools/guest/kernel-export.list tools/kernel-guest-verify.sh \
                tools/materialize-kernel.py tools/check-series.sh tools/fetch-kernel.sh kernel/series.commit kernel/series.epoch \
                tests/way-hook/compare-off.py tools/builder_guest.py \
                tools/instance/debian/archive-pins tools/instance/debian/image.env kernel/series.tree; do
            # The shared builder-guest test is staged beside compare-off.py when this tree has it;
            # a tree without it says so in the stamp.
            if [ -f "$WL/$input" ]; then
                echo "input=$input $(sha256sum < "$WL/$input" | cut -c1-64)"
            else
                echo "input=$input absent"
            fi
        done
        sh "$WL/tools/build-kernel-guest.sh" --identity || {
            echo "identity-failed=$(date +%s%N)-$$" >&2
            return 1
        }
    fi
    if [ -n "$builder" ]; then
        echo "builder=$builder $(sha256sum < "$builder" | cut -c1-64)"
        WL_KERNEL_SRC=$src sh "$builder" --stamp
    fi
}
stamp_of() {
    inputs=$(stamp_inputs) || return 1
    case "$inputs" in
    *always-build*) echo always-build ;;
    *) printf '%s\n' "$inputs" | sha256sum | cut -c1-64 ;;
    esac
}

default_output() {
    out=$WL/local/build/kernel-$variant
    if [ -n "$builder" ]; then
        scope=$(WL_KERNEL_SRC=$src sh "$builder" --scope)
        [ -z "$scope" ] || out=$out-$scope
    fi
    if linux=$(CDPATH= cd -P -- "$WL/linux" 2>/dev/null && pwd -P && echo .); then
        linux=${linux%?}; linux=${linux%?}
    else
        linux=
    fi
    if [ "$src" != "$linux" ]; then
        src_base=$(basename -- "$src" && echo .)
        src_base=${src_base%?}; src_base=${src_base%?}
        out=$out-$src_base
    fi
    # A guest build has an output of its own, beside the host build of the same variant.
    [ "$WL_KERNEL_BUILDER" != guest ] || out=$out-guest
}

# A fragment newer than .config (same contents, touched) would make tools/build-kernel.sh
# configure again; that is a build, so such an output is not current either.
fragments_older() {
    [ -f "$1/.config" ] && [ -f "$1/.way-fragments" ] || return 1
    while read -r fragment; do
        [ ! "$fragment" -nt "$1/.config" ] || return 1
    done < "$1/.way-fragments"
}
current() {
    case "$stamp" in always-build) return 1 ;; esac
    [ -f "$out/arch/x86/boot/bzImage" ] && [ -f "$out/.way-stamp" ] &&
        [ "$(cat "$out/.way-stamp")" = "$stamp" ] && fragments_older "$out" || return 1
    # A guest build's output is current only when it passes the shared check; one that does not is
    # refused, never built over in silence.
    guest_checked "$out" || fail "$out does not pass the shared check of a guest build (tools/kernel-guest-verify.sh)"
}
# The shared check of a guest output (expected to be one with WL_KERNEL_BUILDER=guest).
guest_checked() {
    if [ "$WL_KERNEL_BUILDER" = guest ]; then
        sh "$WL/tools/kernel-guest-verify.sh" --guest "$1" && sh "$WL/tools/kernel-guest-verify.sh" --boot "$1" > /dev/null
    else
        # The development mode: an output built here is checked, never booted (--boot refuses it).
        sh "$WL/tools/kernel-guest-verify.sh" "$1"
    fi
}

# Is this process run under the heavy lane? An ancestor is then
# "flock <...>/lane-heavy.lock <command>", which is how the lane is taken, by a
# caller or by the script itself (one that holds it on a descriptor of its own
# says so with WL_HEAVY_LANE=held). The lane is for guests that need the whole
# machine, and everybody else waits for it: a kernel build of many minutes is
# not done there.
under_lane() {
    [ "${WL_HEAVY_LANE:-}" != held ] || return 0
    pid=$$
    while [ "${pid:-1}" -gt 1 ]; do
        if tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null |
            grep -q -E '^flock( -[A-Za-z]+)* [^ ]*lane-heavy\.lock '; then
            return 0
        fi
        pid=$(ps -o ppid= -p "$pid" 2>/dev/null | tr -d ' ')
    done
    return 1
}

ensure() {
    mkdir -p -- "$out"
    out=$(CDPATH= cd -P -- "$out" && pwd -P && echo .)
    out=${out%?}; out=${out%?}
    # The stamp names the prepared disk's recorded bytes. Prepare it explicitly before asking
    # for a stamp, except when the heavy lane forbids a build; there a missing disk gives the
    # same stale-output refusal as any other missing build input. The release variant may build
    # under its caller's lane, so it may prepare there too. Preparation itself takes a build slot.
    if [ "$WL_KERNEL_BUILDER" = guest ] &&
        { ! under_lane || [ "${WL_KERNEL_BUILD_IN_LANE:-}" = "$variant" ]; }; then
        sh "$WL/tools/build-kernel-guest.sh" --prepare-layer
    fi
    if ! stamp=$(stamp_of); then
        if under_lane && [ "${WL_KERNEL_BUILD_IN_LANE:-}" != "$variant" ]; then
            fail "the $variant kernel is not built for this tree, and this is the heavy lane, where nothing is built: run first, outside the lane: sh tools/kernel-variant.sh $variant"
        fi
        fail "cannot stamp $variant: a build input is unavailable"
    fi
    lock_output -s "$out"
    if ! current; then
        lock_output -x "$out"
        # Another caller may have built it while this one waited.
        if ! current; then
            # A variant that cannot be built before the lane is taken says so itself
            # (WL_KERNEL_BUILD_IN_LANE=<variant>: the release kernel, whose module
            # certificate its suite makes first).
            if under_lane && [ "${WL_KERNEL_BUILD_IN_LANE:-}" != "$variant" ]; then
                fail "the $variant kernel is not built for this tree, and this is the heavy lane, where nothing is built: run first, outside the lane: sh tools/kernel-variant.sh $variant"
            fi
            check_space
            echo "kernel-variant: building $variant from $src into $out" >&2
            rm -f "$out/.way-stamp"
            if [ -n "$builder" ]; then
                WL_KERNEL_SRC=$src WL_KERNEL_OUT=$out WL_KERNEL_VARIANT=$variant WL_KERNEL_VARIANT_BUILD=1 \
                    sh "$builder" >&2
            else
                WL_KERNEL_SRC=$src WL_KERNEL_OUT=$out WL_KERNEL_VARIANT=$variant WL_KERNEL_FRAGMENTS=$fragments \
                    WL_KERNEL_MODULES=$modules WL_JOBS=${WL_JOBS:-8} sh "$WL/tools/build-kernel.sh" dev >&2
            fi
            # The inputs may have moved during a build of several minutes.
            [ "$(stamp_of)" = "$stamp" ] ||
                fail "$src or a fragment changed during the build; run it again"
            # A guest build passes the shared check before its stamp is written, last.
            guest_checked "$out" || fail "$out does not pass the shared check of a guest build"
            [ "$stamp" = always-build ] || printf '%s\n' "$stamp" > "$out/.way-stamp"
        fi
    fi
    printf '%s\n' "$out"
}

make_in() {
    [ "$WL_KERNEL_BUILDER" = host-development ] ||
        fail "--make runs make in a build tree on this machine: only in the development mode (WL_KERNEL_BUILDER=host-development, tools/kernel-builder.sh)"
    out=$(CDPATH= cd -P -- "$1" 2>/dev/null && pwd -P && echo .) || fail "no kernel build at $1"
    out=${out%?}; out=${out%?}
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
    # An external module (M=) is built in its own directory and only reads the output.
    mode=-x
    for arg in "$@"; do case "$arg" in M=*) mode=-s ;; esac; done
    lock_output "$mode" "$out"
    [ "$mode" = -x ] || fragments_older "$out" ||
        fail "$out would be configured again; bring it up to date (kernel-variant.sh) first"
    check_space
    rest=$(tail -n +2 "$out/.way-fragments" | tr '\n' ' ')
    WL_KERNEL_OUT=$out WL_KERNEL_FRAGMENTS=$rest WL_JOBS=${WL_JOBS:-8} \
        sh "$repo/tools/build-kernel.sh" "$name" "$@" >&2
    # A rebuild in place is no longer what the stamp describes.
    [ "$mode" = -s ] || rm -f "$out/.way-stamp"
}

case "${1:-}" in
--fragments) [ $# -eq 2 ] || fail "usage: --fragments <variant>"
             read_variant "$2"; printf '%s\n' "$fragments" ;;
--stamp)     [ $# -eq 2 ] || fail "usage: --stamp <variant>"
             variant=$2; read_variant "$variant"; source_tree; stamp_of ;;
--make)      [ $# -ge 2 ] || fail "usage: --make <output> [make arguments]"
             shift; make_in "$@" ;;
--into)      [ $# -eq 3 ] || fail "usage: --into <output> <variant>"
             variant=$3; read_variant "$variant"; source_tree; out=$2; ensure ;;
''|-*)       fail "usage: kernel-variant.sh <variant> | --into <output> <variant> | --stamp <variant> | --fragments <variant> | --make <output> [args]" ;;
*)           [ $# -eq 1 ] || fail "usage: kernel-variant.sh <variant>"
             variant=$1; read_variant "$variant"; source_tree; default_output; ensure ;;
esac

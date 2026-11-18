#!/bin/sh
# Configure and build the forked kernel for a guest.
#
# Runs as an ordinary user, bounded in memory and CPU, and writes only under
# local/build. Nothing is installed: the result is booted in a virtual machine
# by tools/run-vm.sh. At most two builds run at once on the machine; a third
# waits for a slot.
#
# Usage: sh tools/build-kernel.sh [name] [make targets...]
#   name                 base fragment kernel/configs/way-<name>.config (default dev)
#   WL_KERNEL_SRC        kernel tree to build (default linux/); a git worktree works
#   WL_KERNEL_OUT        output directory (default local/build/kernel-<name>)
#   WL_KERNEL_FRAGMENTS  further configuration fragments, space separated
#   WL_JOBS              parallel jobs (default 12)
set -eu

WL=$(cd "$(dirname "$0")/.." && pwd)
. "$WL/env.sh"

NAME="${1:-dev}"
[ $# -gt 0 ] && shift
SRC="${WL_KERNEL_SRC:-$WL/linux}"
OUT="${WL_KERNEL_OUT:-$WL/local/build/kernel-$NAME}"
FRAGMENTS="$WL/kernel/configs/way-$NAME.config ${WL_KERNEL_FRAGMENTS:-}"
JOBS="${WL_JOBS:-12}"

# The image must not carry the builder's user or machine name.
KBUILD_BUILD_USER="way"
KBUILD_BUILD_HOST="waylinux"
export KBUILD_BUILD_USER KBUILD_BUILD_HOST

fail() { echo "build-kernel: $*" >&2; exit 1; }

# Only the fragments change the configuration: everything after the validation below must leave
# .config as it was validated. So the make arguments a caller may add are targets that do not
# configure, and M=, V= and W=; anything that configures, cleans the configuration away, or
# points make at another output, file or configuration is refused here, before anything runs.
for arg in "$@"; do
    case "$arg" in
    M=?*|V=*|W=*) ;;
    *=*) fail "make argument $arg: only M=, V= and W= are passed on; the output, the configuration and the toolchain are this script's" ;;
    -*) fail "make option $arg: this script sets make's options itself" ;;
    '') fail "an empty make argument" ;;
    *config|mrproper|distclean|kselftest-merge)
        fail "make target $arg would change or remove the configuration; the fragments (kernel/configs, WL_KERNEL_FRAGMENTS) are the only way to change it" ;;
    esac
done
for var in $(env | sed -n 's/^\(KCONFIG_[A-Z0-9_]*\)=.*/\1/p') KBUILD_DEFCONFIG KBUILD_KCONFIG KBUILD_OUTPUT; do
    if [ -n "$(printenv "$var" 2>/dev/null || :)" ]; then
        fail "$var is set in the environment: it would make Kbuild read or write another configuration than the one validated here"
    fi
done
# An outer make's flags, variables and extra makefiles reach make through these; none applies.
unset MAKEFLAGS MFLAGS GNUMAKEFLAGS MAKEFILES MAKEOVERRIDES MAKELEVEL
[ -f "$SRC/Makefile" ] || fail "no kernel tree at $SRC (run tools/fetch-kernel.sh)"
SRC=$(cd "$SRC" && pwd)
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
for fragment in $FRAGMENTS; do
    [ -f "$fragment" ] || fail "no configuration fragment $fragment"
done

# Kbuild's built-in prefix maps cover __FILE__, but not all C debug data or
# Rust diagnostics. Map both trees before compiling built-in code and modules.
add_mapping() {
    mapping=$1
    KCFLAGS="${KCFLAGS:-} -ffile-prefix-map=$mapping"
    KCPPFLAGS="${KCPPFLAGS:-} -ffile-prefix-map=$mapping"
    KRUSTFLAGS="${KRUSTFLAGS:-} --remap-path-prefix=$mapping"
}
if [ -n "${HOME:-}" ] && [ "$HOME" != / ]; then
    add_mapping "$HOME=/home/build"
fi
add_mapping "$WL=/waylinux"
add_mapping "$OUT=/build"
add_mapping "$SRC=/src"
KBUILD_BUILD_VERSION=1
if [ -e "$SRC/.git" ] &&
   KBUILD_BUILD_TIMESTAMP=$(git -C "$SRC" show -s --format=%cD HEAD 2>/dev/null) &&
   SOURCE_DATE_EPOCH=$(git -C "$SRC" show -s --format=%ct HEAD 2>/dev/null) &&
   [ -n "$KBUILD_BUILD_TIMESTAMP" ] && [ -n "$SOURCE_DATE_EPOCH" ]; then
    :
else
    SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0}
    KBUILD_BUILD_TIMESTAMP=$(date -u -d "@$SOURCE_DATE_EPOCH" '+%a, %d %b %Y %H:%M:%S +0000')
fi
export KCFLAGS KCPPFLAGS KRUSTFLAGS KBUILD_BUILD_VERSION KBUILD_BUILD_TIMESTAMP SOURCE_DATE_EPOCH

# One of two build slots, held until this script exits.
mkdir -p "$WL/local/locks"
exec 9>"$WL/local/locks/build.0"
if ! flock -n 9; then
    exec 9>"$WL/local/locks/build.1"
    if ! flock -n 9; then
        echo "build-kernel: two builds are already running; waiting for a slot" >&2
        flock 9
    fi
fi

# Keep the build inside limits on the shared host.
bounded() {
    if command -v systemd-run >/dev/null 2>&1 && systemd-run --user --scope --quiet true 2>/dev/null; then
        systemd-run --user --scope --quiet \
            -p MemoryMax="${WL_BUILD_MEMORY:-24G}" -p CPUQuota="$((JOBS * 100))%" \
            nice -n 10 "$@"
    else
        nice -n 10 "$@"
    fi
}
kmake() { bounded make -C "$SRC" O="$OUT" "$@"; }

stale=0
[ -f "$OUT/.config" ] || stale=1
fragment_set=$(printf '%s\n' $FRAGMENTS)
if [ ! -f "$OUT/.way-fragments" ] ||
   [ "$(cat "$OUT/.way-fragments")" != "$fragment_set" ]; then
    stale=1
fi
for fragment in $FRAGMENTS; do
    [ "$stale" -eq 0 ] && [ "$fragment" -nt "$OUT/.config" ] && stale=1
done
if [ "$stale" -eq 1 ]; then
    kmake defconfig kvm_guest.config >/dev/null
    # shellcheck disable=SC2086
    (cd "$OUT" && "$SRC/scripts/kconfig/merge_config.sh" -m -O "$OUT" "$OUT/.config" $FRAGMENTS >/dev/null)
    kmake olddefconfig >/dev/null
fi

kmake rustavailable

# The configuration is validated before the final make and, if make changed it, again after it.
validate() {
# What the fragments ask for, in their order. A fragment may change a value an earlier one set
# (turn it off, y to m, another number) only on purpose: the line directly above the change
# must be "# override: <why>". Any other change fails the build, naming the option and both
# fragments, so a stray "is not set" cannot quietly remove what way-hardening.config asks for.
# An override line that changes nothing fails too. Naming an option again with the same value
# is no change. With the overrides checked, the last fragment to name an option decides.
wanted=$OUT/.way-wanted.$$
missing=0
# shellcheck disable=SC2086
awk -v wanted="$wanted" '
function err(msg) { print "build-kernel: " msg > "/dev/stderr"; bad = 1 }
function show(v) { return v == "is not set" ? "off" : v }
function dangling() {
    if (marker != "") err(name ":" mline ": an override line must be directly above the option it overrides")
}
FNR == 1 { dangling(); marker = ""; name = FILENAME; sub(/.*\//, "", name) }
{
    opt = ""
    if ($0 ~ /^CONFIG_[A-Z0-9_]+=/) {
        opt = $0; sub(/=.*/, "", opt); val = substr($0, length(opt) + 2)
    } else if ($0 ~ /^# CONFIG_[A-Z0-9_]+ is not set$/) {
        opt = $2; val = "is not set"
    } else if ($0 ~ /^# override:/) {
        reason = $0; sub(/^# override:[ \t]*/, "", reason)
        if (reason == "") err(name ":" FNR ": an override line must say why (# override: <why>)")
        if (marker != "") err(name ":" FNR ": two override lines in a row")
        marker = "yes"; mline = FNR; next
    } else {
        dangling(); marker = ""; next
    }
    if (opt in value) {
        if (value[opt] != val && marker == "")
            err(name " changes " opt " from " show(value[opt]) " (set by " from[opt] ") to " show(val) \
                " without an override line")
        if (value[opt] == val && marker != "")
            err(name ":" mline ": the override of " opt " changes nothing (" from[opt] " sets the same)")
    } else if (marker != "") {
        err(name ":" mline ": the override of " opt " overrides nothing (no earlier fragment sets it)")
    }
    value[opt] = val; from[opt] = name; marker = ""
}
END {
    dangling()
    for (o in value) printf "%s\t%s\t%s\n", o, value[o], from[o] > wanted
    exit bad
}' $FRAGMENTS || missing=1
# The configuration must then hold every last value: nothing lost to a dependency or a
# conflict, and nothing turned off brought back by a select or a default.
tab=$(printf '\t')
while IFS=$tab read -r opt val from; do
    if [ "$val" = "is not set" ]; then
        if grep -q "^$opt=" "$OUT/.config"; then
            echo "build-kernel: configuration turned on $(grep "^$opt=" "$OUT/.config"), which $from turns off" >&2
            missing=1
        fi
    elif ! grep -qxF "$opt=$val" "$OUT/.config"; then
        # Values are compared as text (kernel/README.md): Kconfig keeps a valid value as the
        # fragment spells it and replaces an invalid one by its default, which is named here.
        has=$(grep "^$opt=" "$OUT/.config" || :)
        echo "build-kernel: configuration lost $opt=$val (from $from)${has:+; the configuration has $has}" >&2
        missing=1
    fi
done < "$wanted"
rm -f "$wanted"

# way-hardening.config names every symbol whose value its requests change (Kconfig defaults,
# selects, and symbols that appear or vanish with them), so the check above holds each one and a
# later fragment changes one only with an override line. This keeps that list whole: the
# variant is resolved again, with and without the fragment, and a symbol whose value differs
# but that the fragment does not name fails the build (a rebase that adds a dependant, say).
# It runs on every call but one: a build of external modules (M=) on an output this call did
# not configure skips it, since nothing it checks has changed and such builds run often and
# side by side. It runs again, with the rest of the validation, if the final make changed .config.
hardening_check() {
    hard=
    rest=
    for fragment in $FRAGMENTS; do
        case "$fragment" in
        */way-hardening.config) hard=$fragment ;;
        *) rest="$rest $fragment" ;;
        esac
    done
    [ -n "$hard" ] || return 0
    if [ "$stale" -eq 0 ]; then
        for arg in "$@"; do case "$arg" in M=*) return 0 ;; esac; done
    fi
    check=$OUT/.way-hardening-check.$$
    rm -rf "$check"
    for side in with without; do
        mkdir -p "$check/$side"
        case "$side" in with) set -- $FRAGMENTS ;; without) set -- $rest ;; esac
        bounded make -C "$SRC" O="$check/$side" defconfig kvm_guest.config >/dev/null
        (cd "$check/$side" && "$SRC/scripts/kconfig/merge_config.sh" -m -O "$check/$side" \
            "$check/$side/.config" "$@" >/dev/null)
        bounded make -C "$SRC" O="$check/$side" olddefconfig >/dev/null
        sed -n -e 's/^\(CONFIG_[A-Z0-9_]*\)=\(.*\)$/\1 \2/p' \
            -e 's/^# \(CONFIG_[A-Z0-9_]*\) is not set$/\1 n/p' "$check/$side/.config" |
            LC_ALL=C sort > "$check/$side.list"
    done
    sed -n -e 's/^\(CONFIG_[A-Z0-9_]*\)=.*$/\1/p' -e 's/^# \(CONFIG_[A-Z0-9_]*\) is not set$/\1/p' \
        "$hard" | LC_ALL=C sort -u > "$check/named"
    LC_ALL=C comm -3 "$check/with.list" "$check/without.list" | sed 's/^\t//; s/ .*//' |
        LC_ALL=C sort -u > "$check/changed"
    unnamed=$(LC_ALL=C comm -23 "$check/changed" "$check/named" | tr '\n' ' ')
    rm -rf "$check"
    [ -z "$unnamed" ] && return 0
    echo "build-kernel: way-hardening.config changes these symbols without naming them: $unnamed" >&2
    return 1
}
hardening_check "$@" || missing=1
[ "$missing" -eq 0 ]
}
validate "$@" || fail "the final configuration does not match its fragments"
# Written only when it changes, through a name of this call's own: builds of external
# modules (M=) may run side by side on one output (tools/kernel-variant.sh --make).
if [ ! -f "$OUT/.way-fragments" ] || [ "$(cat "$OUT/.way-fragments")" != "$fragment_set" ]; then
    printf '%s\n' "$fragment_set" > "$OUT/.way-fragments.new.$$"
    mv "$OUT/.way-fragments.new.$$" "$OUT/.way-fragments"
fi

if [ $# -eq 0 ]; then
    set -- bzImage modules
fi
# A successful exit means the output holds the validated configuration. If the final make
# changed .config (Kbuild's own syncconfig after a kernel or toolchain change, or anything not
# foreseen above), the symbols that changed are named and the whole validation runs again on
# the new file, the hardening dependant check included; the build fails unless it passes.
validated=$OUT/.way-validated.$$
trap 'rm -f "$validated"' EXIT
config_list() {
    sed -n -e 's/^\(CONFIG_[A-Z0-9_]*\)=\(.*\)$/\1 \2/p' \
        -e 's/^# \(CONFIG_[A-Z0-9_]*\) is not set$/\1 n/p' "$1" | LC_ALL=C sort
}
config_list "$OUT/.config" > "$validated"
sum=$(sha256sum < "$OUT/.config")
kmake -j"$JOBS" "$@"
[ -f "$OUT/.config" ] || fail "make removed the validated configuration"
if [ "$(sha256sum < "$OUT/.config")" != "$sum" ]; then
    changed=$(config_list "$OUT/.config" | LC_ALL=C comm -3 "$validated" - | sed 's/^\t//; s/ .*//' |
        LC_ALL=C sort -u | tr '\n' ' ')
    echo "build-kernel: make changed the validated configuration (${changed:-no symbol, only its text}); validating it again" >&2
    stale=1
    validate "$@" || fail "the configuration make left does not match its fragments"
fi
echo "build-kernel: done: $OUT"

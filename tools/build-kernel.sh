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

# An option a fragment asks for must not be dropped silently. A later fragment may turn it off
# on purpose (the product fragment does, for the samples the development base builds); the
# check below then holds it off, so the last fragment to name an option decides, in both.
missing=0
for fragment in $FRAGMENTS; do
    for wanted in $(grep -E '^CONFIG_[A-Z0-9_]+=(y|m)$' "$fragment"); do
        # shellcheck disable=SC2086
        last=$(grep -h -E "^(# ${wanted%%=*} is not set|${wanted%%=*}=.*)$" $FRAGMENTS | tail -n 1)
        [ "$last" != "# ${wanted%%=*} is not set" ] || continue
        if ! grep -qx "$wanted" "$OUT/.config"; then
            echo "build-kernel: configuration lost $wanted (from $(basename "$fragment"))" >&2
            missing=1
        fi
    done
done
# Nor may one a fragment turns off come back (through a select or a default), unless a later
# fragment turns it on again: that is how test code is kept out of the product kernels.
# shellcheck disable=SC2086
for off in $(sed -n 's/^# \(CONFIG_[A-Z0-9_]*\) is not set$/\1/p' $FRAGMENTS | sort -u); do
    last=$(grep -h -E "^(# $off is not set|$off=.*)$" $FRAGMENTS | tail -n 1)
    [ "$last" = "# $off is not set" ] || continue
    if grep -q "^$off=" "$OUT/.config"; then
        echo "build-kernel: configuration turned on $(grep "^$off=" "$OUT/.config"), which a fragment turns off" >&2
        missing=1
    fi
done
[ "$missing" -eq 0 ] || fail "the final configuration does not match its fragments"
# Written only when it changes, through a name of this call's own: builds of external
# modules (M=) may run side by side on one output (tools/kernel-variant.sh --make).
if [ ! -f "$OUT/.way-fragments" ] || [ "$(cat "$OUT/.way-fragments")" != "$fragment_set" ]; then
    printf '%s\n' "$fragment_set" > "$OUT/.way-fragments.new.$$"
    mv "$OUT/.way-fragments.new.$$" "$OUT/.way-fragments"
fi

if [ $# -eq 0 ]; then
    set -- bzImage modules
fi
kmake -j"$JOBS" "$@"
echo "build-kernel: done: $OUT"

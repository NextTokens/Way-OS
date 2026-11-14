#!/bin/sh
# Configure and build the forked kernel for a guest.
#
# Runs as an ordinary user, bounded in memory and CPU, and writes only under
# local/build. Nothing is installed: the result is booted in a virtual machine
# by tools/run-vm.sh. Usage: sh tools/build-kernel.sh [name] [make targets...]
#   name     configuration fragment kernel/configs/way-<name>.config (default dev)
#   WL_KERNEL_SRC   kernel tree to build (default linux/); a git worktree works
#   WL_JOBS         parallel jobs (default 12)
set -eu

WL=$(cd "$(dirname "$0")/.." && pwd)
. "$WL/env.sh"

NAME="${1:-dev}"
[ $# -gt 0 ] && shift
SRC="${WL_KERNEL_SRC:-$WL/linux}"
OUT="${WL_KERNEL_OUT:-$WL/local/build/kernel-$NAME}"
FRAGMENT="$WL/kernel/configs/way-$NAME.config"
JOBS="${WL_JOBS:-12}"

fail() { echo "build-kernel: $*" >&2; exit 1; }
[ -f "$SRC/Makefile" ] || fail "no kernel tree at $SRC (run tools/fetch-kernel.sh)"
[ -f "$FRAGMENT" ] || fail "no configuration fragment $FRAGMENT"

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

mkdir -p "$OUT"
if [ ! -f "$OUT/.config" ] || [ "$FRAGMENT" -nt "$OUT/.config" ]; then
    kmake defconfig kvm_guest.config >/dev/null
    (cd "$OUT" && "$SRC/scripts/kconfig/merge_config.sh" -m -O "$OUT" "$OUT/.config" "$FRAGMENT" >/dev/null)
    kmake olddefconfig >/dev/null
fi

kmake rustavailable

# An option the fragment asks for must not be dropped silently.
missing=0
for wanted in $(grep -E '^CONFIG_[A-Z0-9_]+=(y|m)$' "$FRAGMENT"); do
    if ! grep -qx "$wanted" "$OUT/.config"; then
        echo "build-kernel: configuration lost $wanted" >&2
        missing=1
    fi
done
[ "$missing" -eq 0 ] || fail "the final configuration does not match $FRAGMENT"

if [ $# -eq 0 ]; then
    set -- bzImage modules
fi
kmake -j"$JOBS" "$@"
echo "build-kernel: done: $OUT"

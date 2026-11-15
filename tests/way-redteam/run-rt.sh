#!/bin/sh
# Run the second attack battery (the rt program) in its own guest. The first
# battery is run by run.sh; this one shares its kernel build but not its
# initramfs or scratch, so the two can be run and judged separately.
#
# Usage: sh tests/way-redteam/run-rt.sh [normal|debug]
#   normal  the unit's kernel build (default local/build/kernel-way-redteam,
#           built with the fragments run.sh names)
#   debug   the debug build (local/build/kernel-way-redteam-debug, built with
#           kernel/configs/way-debug.config added)
# Takes WL_KERNEL_SRC and WL_KERNEL_OUT from the environment.
set -eu

WL=$(cd "$(dirname "$0")/../.." && pwd)
MODE="${1:-normal}"
case "$MODE" in
normal) NAME=way-redteam-rt;      OUT=kernel-way-redteam ;;
debug)  NAME=way-redteam-rt-debug; OUT=kernel-way-redteam-debug ;;
*) echo "run-rt: mode must be normal or debug" >&2; exit 2 ;;
esac
WL_KERNEL_SRC="${WL_KERNEL_SRC:-$WL/linux}"
WL_KERNEL_OUT="${WL_KERNEL_OUT:-$WL/local/build/$OUT}"
export WL_KERNEL_SRC WL_KERNEL_OUT

PAYLOAD=$(sh "$WL/tests/way-redteam/build-rt.sh")
cp "$WL/tests/way-redteam/test.sh" "$PAYLOAD/"

# The first battery rides along when its build works, so one guest runs both.
if sh "$WL/tests/way-redteam/build.sh" >/dev/null 2>&1; then
	cp "$WL/local/tmp/way-redteam/payload/redteam" "$PAYLOAD/" 2>/dev/null || true
	cp "$WL/local/tmp/way-redteam/payload/"*.sh "$PAYLOAD/" 2>/dev/null || true
fi

# The engine and decide modules, when this build carries them as modules; the
# unit's own fragment builds both in, and the store is built in everywhere.
MODULES=""
for m in drivers/way/engine/way_engine.ko drivers/way/decide/way_decide.ko; do
	[ -f "$WL_KERNEL_OUT/$m" ] && MODULES="$MODULES $m"
done
[ -n "$MODULES" ] || MODULES=none

TMPDIR="$WL/local/tmp/way-redteam-rt" \
WL_GUEST_PAYLOAD="$PAYLOAD" WL_GUEST_MODULES="$MODULES" \
	WL_VM_SECONDS=1500 \
	sh "$WL/tools/mk-initramfs.sh" "$NAME"
TMPDIR="$WL/local/tmp/way-redteam-rt" WL_VM_SECONDS=1500 \
	sh "$WL/tools/run-vm.sh" "$NAME"

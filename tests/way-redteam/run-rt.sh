#!/bin/sh
# Run the second attack battery (the rt program) in its own guest. The first
# battery is run by run.sh; this one shares its kernel build but not its
# initramfs or scratch, so the two can be run and judged separately.
#
# Usage: sh tests/way-redteam/run-rt.sh [normal|debug|engine]
#   normal  the unit's kernel build (default local/build/kernel-way-redteam,
#           built with the fragments run.sh names: store built in, engine and
#           decide as modules)
#   debug   the debug build (local/build/kernel-way-redteam-debug, built with
#           kernel/configs/way-debug.config added)
#   engine  a build without the store (local/build/kernel-way-redteam-engine,
#           way-lsm + way-consent + way-decide.config), where the engine's
#           legacy user-buffer load is open: the hostile-model sweep needs it,
#           because a store kernel seals raw loads by design
# Takes WL_KERNEL_SRC and WL_KERNEL_OUT from the environment.
set -eu

WL=$(cd "$(dirname "$0")/../.." && pwd)
MODE="${1:-normal}"
case "$MODE" in
normal) NAME=way-redteam-rt;        OUT=kernel-way-redteam ;;
debug)  NAME=way-redteam-rt-debug;  OUT=kernel-way-redteam-debug ;;
engine) NAME=way-redteam-rt-engine; OUT=kernel-way-redteam-engine ;;
*) echo "run-rt: mode must be normal, debug or engine" >&2; exit 2 ;;
esac
WL_KERNEL_SRC="${WL_KERNEL_SRC:-$WL/linux}"
WL_KERNEL_OUT="${WL_KERNEL_OUT:-$WL/local/build/$OUT}"
export WL_KERNEL_SRC WL_KERNEL_OUT

PAYLOAD=$(sh "$WL/tests/way-redteam/build-rt.sh")
cp "$WL/tests/way-redteam/test.sh" "$PAYLOAD/"

# The first battery's binary rides along when its build works, so one guest
# runs both. Only the binary: its payload directory carries an older
# test.sh that must not replace this one.
if sh "$WL/tests/way-redteam/build.sh" >/dev/null 2>&1; then
	cp "$WL/local/tmp/way-redteam/payload/redteam" "$PAYLOAD/" 2>/dev/null || true
fi

# Modules are packed into the payload and loaded by test.sh in dependency
# order: the init script loads /lib/modules/*.ko alphabetically, and
# way_decide would come before way_engine and print a failure line the
# outside judge counts as a failed test.
# way_engine_test.ko exists in dev builds (CONFIG_WAY_ENGINE_TEST=m) and
# switches the engine to accept user-buffer models: without it the store
# refusal blocks the parser attacks, with it they run against the real
# inference paths. It loads only in this disposable guest.
MODULES=none
for m in drivers/way/engine/way_engine.ko drivers/way/decide/way_decide.ko \
	 drivers/way/engine/way_engine_test.ko; do
	[ -f "$WL_KERNEL_OUT/$m" ] && cp "$WL_KERNEL_OUT/$m" "$PAYLOAD/"
done

TMPDIR="$WL/local/tmp/way-redteam-rt" \
WL_GUEST_PAYLOAD="$PAYLOAD" WL_GUEST_MODULES="$MODULES" \
	WL_VM_SECONDS=1500 \
	sh "$WL/tools/mk-initramfs.sh" "$NAME"
TMPDIR="$WL/local/tmp/way-redteam-rt" WL_VM_SECONDS=1500 \
	sh "$WL/tools/run-vm.sh" "$NAME"

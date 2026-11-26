#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run the second attack battery (the rt program) in its own guest. The first
# battery is run by run.sh; this one shares its kernel build but not its
# initramfs or scratch, so the two can be run and judged separately.
#
# Usage: sh tests/way-redteam/run-rt.sh [normal|debug|engine]
#   normal  the redteam variant of kernel/variants.conf (store built in,
#           engine and decide as modules)
#   debug   the redteam-debug variant (kernel/configs/way-debug.config added)
#   engine  the engine variant (way-engine.config: the test-only engine
#           module), where the engine's legacy user-buffer load is open: the
#           hostile-model sweep needs it, because a store kernel seals raw
#           loads by design
# Takes WL_KERNEL_SRC and WL_KERNEL_OUT from the environment; without
# WL_KERNEL_OUT, tools/kernel-variant.sh builds the variant when absent.
set -eu

WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
MODE="${1:-normal}"
case "$MODE" in
normal) NAME=way-redteam-rt;        VARIANT=redteam ;;
debug)  NAME=way-redteam-rt-debug;  VARIANT=redteam-debug ;;
engine) NAME=way-redteam-rt-engine; VARIANT=engine ;;
*) echo "run-rt: mode must be normal, debug or engine" >&2; exit 2 ;;
esac
NAME="${WL_RT_NAME:-$NAME}"
SCRATCH="${WL_RT_RT_SCRATCH:-$WL/local/tmp/way-redteam-rt}"
WL_KERNEL_SRC="${WL_KERNEL_SRC:-$WL/linux}"
export WL_KERNEL_SRC
. "$WL/tools/kernel-out.sh"
kernel_out "$VARIANT"
export WL_KERNEL_OUT

PAYLOAD=$(sh "$WL/tests/way-redteam/build-rt.sh")
cp "$WL/tests/way-redteam/test.sh" "$PAYLOAD/"

# Both batteries are required. Only copy the first binary: its payload
# directory carries a different test.sh that must not replace this one.
FIRST_PAYLOAD=$(sh "$WL/tests/way-redteam/build.sh")
cp "$FIRST_PAYLOAD/redteam" "$PAYLOAD/"

# Modules are packed into the payload and loaded by test.sh in dependency
# order: the init script loads /lib/modules/*.ko alphabetically, and
# way_decide would come before way_engine and print a failure line the
# outside judge counts as a failed test.
# way_engine_test.ko is built only where CONFIG_WAY_ENGINE_TEST=m (the engine
# and hook variants); no case of the battery opens its device. The switch that
# opens user-buffer models to the parser attacks is way_engine.ko's own
# allow_unverified, which the same option compiles in (test.sh). Only what the
# booted build made is packed (pack-modules.sh): a module left in the output
# from an earlier configuration, or in the payload from another mode, was
# built for another kernel. They load only in this disposable guest.
MODULES=none
. "$WL/tests/way-redteam/pack-modules.sh"
pack_modules "$WL_KERNEL_OUT" "$PAYLOAD" drivers/way/engine/way_engine.ko \
	drivers/way/decide/way_decide.ko drivers/way/engine/way_engine_test.ko

# Engine mode exists for the hostile-model sweep: test.sh refuses to run it
# without the test-only switch, and judge.sh requires the battery's line for
# the unsealed engine group and a long run that was really interrupted.
rm -f "$PAYLOAD/rt-mode" "$PAYLOAD/rt-engine-fail"
[ "$MODE" != engine ] || echo engine > "$PAYLOAD/rt-mode"
# WL_RT_ENGINE_FAIL=<group> makes that engine group's child fail (tests/way-redteam/engine-fail.sh).
[ -z "${WL_RT_ENGINE_FAIL:-}" ] || printf '%s\n' "$WL_RT_ENGINE_FAIL" > "$PAYLOAD/rt-engine-fail"

TMPDIR="$SCRATCH" \
WL_GUEST_PAYLOAD="$PAYLOAD" WL_GUEST_MODULES="$MODULES" \
	WL_VM_SECONDS=1500 \
	sh "$WL/tools/mk-initramfs.sh" "$NAME"
mkdir -p "$SCRATCH"
LOG="$SCRATCH/$NAME.log"
status=0
TMPDIR="$SCRATCH" WL_VM_SECONDS=1500 \
	sh "$WL/tools/run-vm.sh" "$NAME" > "$LOG" 2>&1 || status=$?
cat "$LOG"
[ "$status" -eq 0 ] || exit "$status"
# run-vm.sh passed the log; judge.sh requires what a run that did its work prints.
JUDGE=rt
[ "$MODE" != engine ] || JUDGE=engine
sh "$WL/tests/way-redteam/judge.sh" "$JUDGE" "$LOG"

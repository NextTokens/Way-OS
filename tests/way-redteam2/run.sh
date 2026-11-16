#!/bin/sh
# Run the second red-team battery (tests/way-redteam2) in its own guest.
#
# Usage: sh tests/way-redteam2/run.sh [normal|debug]
#   normal  the redteam variant of kernel/variants.conf (store built in,
#           engine and decide as modules, fanotify and kexec_file for the
#           capped-agent routes)
#   debug   the redteam-debug variant (kernel/configs/way-debug.config added)
#
# WL_RT2_VARIANT  another variant by name (the instance variant builds user
#                 namespaces, which the unprivileged overlay probe needs);
#                 the battery tolerates what a variant does not build.
# WL_RT2_GROUPS   run only these groups (default all)
#
# Takes WL_KERNEL_SRC from the environment; without WL_KERNEL_OUT,
# tools/kernel-out.sh builds the variant when absent or stale.
#
# Judging: WAY-RT2 ok - behaved as the interface promises; WAY-RT2-OPEN - a
# confirmed weakness, kept open for the report (the run still passes);
# WAY-RT2-FAILED or a kernel splat fails the run.
set -eu

WL=$(cd "$(dirname "$0")/../.." && pwd)
MODE="${1:-normal}"
case "$MODE" in
normal) NAME=way-redteam2;        VARIANT=redteam ;;
debug)  NAME=way-redteam2-debug;  VARIANT=redteam-debug ;;
*) echo "run-rt2: mode must be normal or debug" >&2; exit 2 ;;
esac
NAME="${WL_RT2_NAME:-$NAME}"
SCRATCH="${WL_RT2_SCRATCH:-$WL/local/tmp/way-redteam2}"
WL_KERNEL_SRC="${WL_KERNEL_SRC:-$WL/linux}"
export WL_KERNEL_SRC
VARIANT="${WL_RT2_VARIANT:-$VARIANT}"

df -h . | tail -1
. "$WL/tools/kernel-out.sh"
kernel_out "$VARIANT"
export WL_KERNEL_OUT

PAYLOAD=$(sh "$WL/tests/way-redteam2/build.sh")
cp "$WL/tests/way-redteam2/test.sh" "$PAYLOAD/"
rm -f "$PAYLOAD/rt2-groups"
[ -z "${WL_RT2_GROUPS:-}" ] || printf '%s\n' "$WL_RT2_GROUPS" > "$PAYLOAD/rt2-groups"

# The engine and decide modules are packed like the first battery's runner:
# the module unload probe names way_engine, and no product kernel is touched.
MODULES=none
for m in drivers/way/engine/way_engine.ko drivers/way/decide/way_decide.ko \
	 drivers/way/engine/way_engine_test.ko; do
	[ -f "$WL_KERNEL_OUT/$m" ] && cp "$WL_KERNEL_OUT/$m" "$PAYLOAD/"
done

mkdir -p "$SCRATCH"
TMPDIR="$SCRATCH" \
WL_GUEST_PAYLOAD="$PAYLOAD" WL_GUEST_MODULES="$MODULES" \
	WL_VM_SECONDS=1200 \
	sh "$WL/tools/mk-initramfs.sh" "$NAME"
LOG="$SCRATCH/$NAME.log"
status=0
TMPDIR="$SCRATCH" WL_VM_SECONDS=1200 \
	sh "$WL/tools/run-vm.sh" "$NAME" > "$LOG" 2>&1 || status=$?
cat "$LOG"
[ "$status" -eq 0 ] || exit "$status"

tr -d '\r' < "$LOG" > "$LOG.lines"
if grep -q '^WAY-RT2-FAILED' "$LOG.lines"; then
	echo "run-rt2: FAIL (WAY-RT2-FAILED in $LOG)" >&2
	exit 1
fi
# rt2_main.c names the groups it ran on its last line.
if ! grep -qF "WAY-RT2 done ${WL_RT2_GROUPS:-all} failed=0" "$LOG.lines"; then
	echo "run-rt2: FAIL (the battery did not finish; see $LOG)" >&2
	exit 1
fi
echo "run-rt2: PASS${WAY_RT2_REPORT:+ (open findings are the report's product)}"
grep -c '^WAY-RT2-OPEN' "$LOG.lines" || true
exit 0

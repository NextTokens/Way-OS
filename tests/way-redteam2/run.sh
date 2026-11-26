#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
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
# WL_RT2_GROUPS   run only these groups, in this order: names separated by spaces or commas
#                 (default all). A name that is no group fails here, before anything is built.
#
# Takes WL_KERNEL_SRC from the environment; without WL_KERNEL_OUT,
# tools/kernel-out.sh builds the variant when absent or stale.
#
# Judging: WAY-RT2 ok - behaved as the interface promises; WAY-RT2-OPEN - a
# confirmed weakness, kept open for the report (the run still passes);
# WAY-RT2-FAILED or a kernel splat fails the run, and so does a run that did
# not finish every group it was asked for (judge.sh).
set -eu

WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
MODE="${1:-normal}"
case "$MODE" in
normal) NAME=way-redteam2;        VARIANT=redteam ;;
debug)  NAME=way-redteam2-debug;  VARIANT=redteam-debug ;;
*) echo "run-rt2: mode must be normal or debug" >&2; exit 2 ;;
esac
# The instance profile's boot has a name of its own (the allow-list scopes the overlay
# records its user-namespace probe provokes to it: tools/kernel-log.allow).
# No other name may stand in for it there.
if [ "${WL_RT2_VARIANT:-}" = instance ]; then
    NAME=way-redteam2-instance
    if [ -n "${WL_RT2_NAME:-}" ] && [ "$WL_RT2_NAME" != "$NAME" ]; then
        echo "run-rt2: the instance profile's boot is named $NAME; WL_RT2_NAME=$WL_RT2_NAME is refused" >&2
        exit 2
    fi
fi
if [ "${WL_RT2_VARIANT:-}" != instance ] && [ "${WL_RT2_NAME:-}" = way-redteam2-instance ]; then
    echo "run-rt2: the name way-redteam2-instance is the instance profile's boot; WL_RT2_NAME=$WL_RT2_NAME is refused for the $MODE profile" >&2
    exit 2
fi
NAME="${WL_RT2_NAME:-$NAME}"
. "$WL/tests/way-redteam2/groups.sh"
GROUPS_ASKED=$(rt2_groups "${WL_RT2_GROUPS:-all}") || exit 2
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
printf '%s\n' "$GROUPS_ASKED" > "$PAYLOAD/rt2-groups"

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

# The profile of cases.toml: the mode, or the variant asked for by name.
PROFILE=$MODE
[ -z "${WL_RT2_VARIANT:-}" ] || PROFILE=$WL_RT2_VARIANT
sh "$WL/tests/way-redteam2/judge.sh" "$LOG" "$GROUPS_ASKED" "$PROFILE"

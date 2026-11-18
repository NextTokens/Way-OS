#!/bin/sh
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR=${TMPDIR:-$WL/local/tmp/way-hook}
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out hook
export WL_KERNEL_OUT
mkdir -p "$TMPDIR"
PAYLOAD=$(sh "$WL/tests/way-hook/build.sh")
MODE=${1:-test}
NAME=${WL_HOOK_NAME:-way-hook}
if [ "$MODE" = measure ] || [ "$MODE" = trace ]; then
    NAME=$NAME-$MODE
    WL_VM_APPEND="way.hook.measure way.hook.passes=${WL_HOOK_PASSES:-10}"
    if [ "$MODE" = trace ]; then
        WL_VM_APPEND="$WL_VM_APPEND way.hook.trace"
    fi
    export WL_VM_APPEND WL_VM_SECONDS=300 WL_VM_CPU_QUOTA=600
elif [ "$MODE" != test ]; then
    echo "usage: sh tests/way-hook/run.sh [test|measure|trace]" >&2
    exit 2
fi
WL_GUEST_PAYLOAD="$PAYLOAD" WL_GUEST_MODULES=none sh "$WL/tools/mk-initramfs.sh" "$NAME"
sh "$WL/tools/run-vm.sh" "$NAME" > "$TMPDIR/$NAME.log" 2>&1 || {
    cat "$TMPDIR/$NAME.log"
    exit 1
}
cat "$TMPDIR/$NAME.log"
# Work queued on a queue this kernel calls deprecated gets a warning-level line, not a splat,
# so the boot's verdict above does not see it. The kernel prints it once a boot, for the
# first such work item whoever queued it: a line that names one of ours fails the run; a
# line that names anything else means this boot cannot show ours clean, and is said.
DEPRECATED='workqueue: work func ([^ ]+) .*enqueued on deprecated workqueue'
deprecated=$(grep -a -o -E "$DEPRECATED" "$TMPDIR/$NAME.log" | sort -u || true)
case "$deprecated" in
"") ;;
*"work func way_"*) ;;
*) echo "way-hook: NOTE: the once-a-boot deprecated-workqueue warning went to other code;" \
        "this boot does not show the hook's queue: $deprecated" ;;
esac
if [ "$MODE" = measure ] || [ "$MODE" = trace ]; then
    python3 "$WL/tests/way-hook/summarize.py" "$TMPDIR/$NAME.log"
else
    python3 "$WL/tests/way-hook/verify.py" "$TMPDIR/$NAME.log"
fi
case "$deprecated" in
*"work func way_"*)
    echo "way-hook: FAIL: Way code queued work on a deprecated workqueue: $deprecated" >&2
    exit 1 ;;
"") echo "way-hook: no work item on a queue the kernel calls deprecated" ;;
esac

#!/bin/sh
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR="$WL/local/tmp/way-hook"
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/.worktrees/way-hook}
export WL_KERNEL_OUT=${WL_KERNEL_OUT:-$WL/local/build/kernel-way-hook}
mkdir -p "$TMPDIR"
PAYLOAD=$(sh "$WL/tests/way-hook/build.sh")
MODE=${1:-test}
NAME=way-hook
if [ "$MODE" = measure ]; then
    NAME=way-hook-measure
    export WL_VM_APPEND=way.hook.measure WL_VM_SECONDS=300 WL_VM_CPU_QUOTA=600
elif [ "$MODE" != test ]; then
    echo "usage: sh tests/way-hook/run.sh [test|measure]" >&2
    exit 2
fi
WL_GUEST_PAYLOAD="$PAYLOAD" WL_GUEST_MODULES=none sh "$WL/tools/mk-initramfs.sh" "$NAME"
sh "$WL/tools/run-vm.sh" "$NAME" > "$TMPDIR/$NAME.log" 2>&1 || {
    cat "$TMPDIR/$NAME.log"
    exit 1
}
cat "$TMPDIR/$NAME.log"
if [ "$MODE" = measure ]; then
    python3 "$WL/tests/way-hook/summarize.py" "$TMPDIR/$NAME.log"
else
    python3 "$WL/tests/way-hook/verify.py" "$TMPDIR/$NAME.log"
fi

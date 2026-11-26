#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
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
# Work queued on a queue this kernel calls deprecated gets a warning-level record. The
# general rule of tools/judge-log.sh fails the boot above for it (every kernel record of
# priority 0 to 4 that tools/kernel-log.allow does not name, whoever queued the work), read
# from the kernel's own records rather than from the console's text.
if [ "$MODE" = measure ] || [ "$MODE" = trace ]; then
    python3 "$WL/tests/way-hook/summarize.py" "$TMPDIR/$NAME.log"
else
    python3 "$WL/tests/way-hook/verify.py" "$TMPDIR/$NAME.log"
fi

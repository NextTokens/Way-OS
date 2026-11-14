#!/bin/sh
# Build artifacts only. These programs and modules run exclusively in the guest.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR="$WL/local/tmp/way-decide"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
SRC=${WL_KERNEL_SRC:-$WL/.worktrees/way-decide}
OUT=${WL_KERNEL_OUT:-$WL/local/build/kernel-way-decide}
PAYLOAD="$TMPDIR/payload"
HEADERS="$TMPDIR/include"
MODULE="$TMPDIR/probe"
mkdir -p "$PAYLOAD" "$HEADERS/linux" "$MODULE"
for h in way.h way_decide.h way_engine.h lsm.h; do cp "$SRC/include/uapi/linux/$h" "$HEADERS/linux/"; done
gcc -static -O2 -D_GNU_SOURCE -Wall -Wextra -Werror -pthread \
    -I "$HEADERS" -I "$WL/tests/way-lsm/guest" -I "$WL/tests/way-audit/verify" \
    -o "$PAYLOAD/decide_guest" "$WL/tests/way-decide/guest/decide.c" \
    "$WL/tests/way-audit/verify/wa_chain.c" "$WL/tests/way-audit/verify/sha256.c"
cp "$WL/tests/way-decide/guest/decide_probe.c" "$MODULE/"
echo 'obj-m := decide_probe.o' > "$MODULE/Makefile"
WL_KERNEL_SRC="$SRC" WL_KERNEL_OUT="$OUT" WL_JOBS=8 \
    WL_KERNEL_FRAGMENTS="$WL/kernel/configs/way-decide.config" \
    sh "$WL/tools/build-kernel.sh" dev M="$MODULE" modules >&2
cp "$MODULE/decide_probe.ko" "$PAYLOAD/"
cp "$OUT/drivers/way/engine/way_engine.ko" "$OUT/drivers/way/decide/way_decide.ko" "$PAYLOAD/"
for scorer in oom sched placement compositor sectel; do
    case "$scorer" in sectel) file=sectel.waym ;; *) file=$scorer-trained.waym ;; esac
    cp "$WL/models/small/$file" "$PAYLOAD/"
done
python3 "$WL/tests/way-decide/mk-stress.py" "$PAYLOAD/stress.waym"
cp "$WL/tests/way-decide/test.sh" "$PAYLOAD/"
echo "$PAYLOAD"

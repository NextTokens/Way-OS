#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build artifacts run only inside the project's QEMU guest.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
export TMPDIR=${TMPDIR:-$WL/local/tmp/way-hook}
SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out hook
OUT=$WL_KERNEL_OUT
PAYLOAD="$TMPDIR/payload"
mkdir -p "$PAYLOAD/include/linux"
for h in way.h way_decide.h way_engine.h; do
    cp "$SRC/include/uapi/linux/$h" "$PAYLOAD/include/linux/"
done
gcc -static -O2 -Wall -Wextra -Werror -pthread -I "$PAYLOAD/include" \
    -o "$PAYLOAD/hook_guest" "$WL/tests/way-hook/guest/hook.c"
for module in "$OUT/drivers/way/engine/way_engine.ko" \
              "$OUT/drivers/way/decide/way_decide.ko" \
              "$OUT/drivers/way/hook/way_hook_oom.ko"; do
    cp "$module" "$PAYLOAD/"
done
cp "$WL/models/small/oom-trained.waym" "$WL/tests/way-hook/test.sh" "$PAYLOAD/"
python3 "$WL/tests/way-hook/mk-stress.py" "$PAYLOAD/stress.waym"
echo "$PAYLOAD"

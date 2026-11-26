#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build artifacts only. These programs and modules run exclusively in the guest.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
export TMPDIR="$WL/local/tmp/way-decide"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out engine
OUT=$WL_KERNEL_OUT
PAYLOAD="$TMPDIR/payload"
HEADERS="$TMPDIR/include"

mkdir -p "$PAYLOAD" "$HEADERS/linux"
for h in way.h way_decide.h way_engine.h lsm.h; do cp "$SRC/include/uapi/linux/$h" "$HEADERS/linux/"; done
gcc -static -O2 -D_GNU_SOURCE -Wall -Wextra -Werror -pthread \
    -I "$HEADERS" -I "$WL/tests/way-lsm/guest" -I "$WL/tests/way-audit/verify" \
    -o "$PAYLOAD/decide_guest" "$WL/tests/way-decide/guest/decide.c" \
    "$WL/tests/way-audit/verify/wa_chain.c" "$WL/tests/way-audit/verify/sha256.c"
# The probe is built with the engine kernel, in the same run (kernel/variants.conf names its folder;
# tools/build-kernel.sh builds it into the output's extmod/): nothing is compiled against the
# output here.
[ -f "$OUT/extmod/tests/way-decide/guest/decide_probe.ko" ] ||
    { echo "way-decide: no probe module in $OUT/extmod/tests/way-decide/guest (the engine variant builds it with its kernel)" >&2; exit 1; }
cp "$OUT/extmod/tests/way-decide/guest/decide_probe.ko" "$PAYLOAD/"
cp "$OUT/drivers/way/engine/way_engine.ko" "$OUT/drivers/way/decide/way_decide.ko" "$PAYLOAD/"
for scorer in oom sched placement compositor sectel; do
    case "$scorer" in sectel) file=sectel.waym ;; *) file=$scorer-trained.waym ;; esac
    cp "$WL/models/small/$file" "$PAYLOAD/"
done
python3 "$WL/tests/way-decide/mk-stress.py" "$PAYLOAD/stress.waym"
cp "$WL/tests/way-decide/test.sh" "$PAYLOAD/"
echo "$PAYLOAD"

#!/bin/sh
# Build the first attack battery (the redteam program: guest/redteam.c). The
# second battery is guest/rt_*.c with its own build-rt.sh; run-rt.sh packs
# both into one guest, and this script's payload directory is where it picks
# this battery up from. No guest program is ever executed on the host.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
SRC=${WL_KERNEL_SRC:-$WL/linux}
PAYLOAD="$WL/local/tmp/way-redteam/payload"
HEADERS="$WL/local/tmp/way-redteam/include"
TMPDIR="$WL/local/tmp/way-redteam"
export TMPDIR
mkdir -p "$PAYLOAD" "$HEADERS/linux"
for h in way.h lsm.h way_consent.h way_store.h way_engine.h way_decide.h; do
	[ -f "$SRC/include/uapi/linux/$h" ] && cp "$SRC/include/uapi/linux/$h" "$HEADERS/linux/"
done
gcc -static -O2 -D_GNU_SOURCE -Wall -Wextra -Werror -pthread \
    -I "$HEADERS" \
    -o "$PAYLOAD/redteam" "$WL/tests/way-redteam/guest/redteam.c"
echo "$PAYLOAD"

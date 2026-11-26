#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Build only; the resulting program must run in the project guest.
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
MODE=${1:-normal}
SRC=${WL_KERNEL_SRC:-$WL/linux}
PAYLOAD="$WL/local/tmp/way-consent/payload-$MODE"
HEADERS="$WL/local/tmp/way-consent/include"
TMPDIR="$WL/local/tmp/way-consent"
export TMPDIR
mkdir -p "$PAYLOAD" "$HEADERS/linux"
cp "$SRC/include/uapi/linux/way.h" "$SRC/include/uapi/linux/way_consent.h" \
   "$SRC/include/uapi/linux/lsm.h" "$HEADERS/linux/"
gcc -static -O2 -D_GNU_SOURCE -Wall -Wextra -Werror -pthread \
    -I "$HEADERS" -I "$WL/tests/way-lsm/guest" -I "$WL/tests/way-audit/verify" \
    -o "$PAYLOAD/consent_guest" "$WL/tests/way-consent/guest/consent.c" \
    "$WL/tests/way-audit/verify/wa_chain.c" "$WL/tests/way-audit/verify/sha256.c"
cp "$WL/tests/way-consent/test.sh" "$PAYLOAD/"
echo "$MODE" > "$PAYLOAD/mode"
echo "$PAYLOAD"

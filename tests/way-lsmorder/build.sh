#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds the guest payload of one mode of tests/way-lsmorder and prints its
# directory: the static audit probe, test.sh, the mode and the LSM order the
# guest must report in it.
#
# Usage: sh tests/way-lsmorder/build.sh <product|default|bpffirst> [order]
#   order  the list the boot passes with lsm= (bpffirst), which the guest must
#          then report; product and default must report lsm-order
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
HERE=$WL/tests/way-lsmorder
MODE=${1:?mode}
PAYLOAD=${WL_TEST_OUT:-$WL/local/tmp/way-lsmorder/payload-$MODE}
case "$MODE" in
product|default) order=$(cat "$HERE/lsm-order") ;;
bpffirst) order=${2:?bpffirst needs the lsm= list it boots with} ;;
*) echo "build: mode must be product, default or bpffirst" >&2; exit 2 ;;
esac
rm -rf "${PAYLOAD:?}"
mkdir -p "$PAYLOAD"
gcc -static -O2 -D_GNU_SOURCE -Wall -Wextra -Werror \
    -o "$PAYLOAD/audit_probe" "$HERE/guest/audit_probe.c"
cp "$HERE/test.sh" "$PAYLOAD/"
echo "$MODE" > "$PAYLOAD/mode"
echo "$order" > "$PAYLOAD/expected-order"
chmod 755 "$PAYLOAD" "$PAYLOAD/audit_probe" "$PAYLOAD/test.sh"
chmod 644 "$PAYLOAD/mode" "$PAYLOAD/expected-order"
echo "$PAYLOAD"

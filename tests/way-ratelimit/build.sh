#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds the guest payload of tests/way-ratelimit and prints its directory: the static programs
# that make the audit records (guest/auditrec.c) and write the sysctl (guest/setval.c), and test.sh.
#
# Usage: sh tests/way-ratelimit/build.sh
#   WL_TEST_OUT  payload directory (default local/tmp/way-ratelimit/payload)
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
HERE=$WL/tests/way-ratelimit
PAYLOAD=${WL_TEST_OUT:-$WL/local/tmp/way-ratelimit/payload}
rm -rf "${PAYLOAD:?}"
mkdir -p "$PAYLOAD"
for program in auditrec setval; do
    gcc -static -O2 -D_GNU_SOURCE -Wall -Wextra -Werror -o "$PAYLOAD/$program" "$HERE/guest/$program.c"
done
cp "$HERE/test.sh" "$PAYLOAD/"
chmod 755 "$PAYLOAD" "$PAYLOAD/auditrec" "$PAYLOAD/setval" "$PAYLOAD/test.sh"
echo "$PAYLOAD"

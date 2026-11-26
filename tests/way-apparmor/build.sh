#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds the guest payload of tests/way-apparmor and prints its directory: the static program
# that writes the profiles (guest/aa_perms.c) and test.sh.
#
# Usage: sh tests/way-apparmor/build.sh
#   WL_TEST_OUT  payload directory (default local/tmp/way-apparmor/payload)
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
HERE=$WL/tests/way-apparmor
PAYLOAD=${WL_TEST_OUT:-$WL/local/tmp/way-apparmor/payload}
rm -rf "${PAYLOAD:?}"
mkdir -p "$PAYLOAD"
gcc -static -O2 -D_GNU_SOURCE -Wall -Wextra -Werror -o "$PAYLOAD/aa_perms" "$HERE/guest/aa_perms.c"
cp "$HERE/test.sh" "$PAYLOAD/"
chmod 755 "$PAYLOAD" "$PAYLOAD/aa_perms" "$PAYLOAD/test.sh"
echo "$PAYLOAD"

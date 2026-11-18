#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Outside walk of the release image: boot, dbx revocation, boot under the next
# kernel subkey. The last step of the sequence, so the private test keys end
# here whatever happens.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
. tools/release/common.sh
WL_RELEASE_KEEP_TEST_KEYS=0
release_key_lifetime
release_space
release_need_keys
release_socket_room
# Held shared until this step ends, so retirement cannot remove the keys under it.
release_hold_keys
python3 tests/way-release/run.py

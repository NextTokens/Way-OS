#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The whole release sequence in one command. The private test keys are made by
# its first step and never outlive it: whichever step fails or is interrupted,
# they are retired, and the last step retires them on success.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
. tools/release/common.sh
WL_RELEASE_KEEP_TEST_KEYS=0
release_key_lifetime
WL_RELEASE_KEEP_TEST_KEYS=1 sh tools/release/build-test-image.sh
python3 tests/way-release/host.py
sh tests/way-release/paths.sh
WL_RELEASE_KEEP_TEST_KEYS=1 sh tests/way-release/quote.sh
sh tests/way-release/run.sh
echo 'way-release: build, host checks, path scan, quote and revocation walks PASS'

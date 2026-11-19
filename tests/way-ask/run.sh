#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Ordinary-user host tests. All fixtures, credentials, sockets and logs are private.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
work="${WAY_ASK_SCRATCH:-$root/local/tmp/way-ask}/run-$$"
mkdir -p "$work"
chmod 700 "$work"
export TMPDIR="$work"
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
export ASAN_OPTIONS=detect_leaks=1:exitcode=97 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1:exitcode=97
builds=${*:-plain san}
rustc --edition=2024 -D warnings --cfg way_ai_setup_test "$root/image/ai_setup.rs" \
    -o "$work/way-ai-setup-test"
for variant in $builds; do
    case "$variant" in plain) san=0 ;; san) san=1 ;; *) exit 2 ;; esac
    mkdir -p "$work/$variant"
    echo "== way-ask $variant"
    if ! make -C "$root/services" -f broker/Makefile way-ask TEST_MOCK=0 SAN="$san" EXTRA_CFLAGS=-Werror \
        > "$work/$variant/product-build.log" 2>&1; then
        cat "$work/$variant/product-build.log"
        exit 1
    fi
    product=product
    [ "$san" = 0 ] || product=product-san
    python3 "$root/tests/way-ask/modes.py" "$root/local/build/way-ask/$product/bin" \
        "$work/way-ai-setup-test" "$work/$variant/modes"
    if ! make -C "$root/services" -f broker/Makefile way-ask TEST_MOCK=1 SAN="$san" EXTRA_CFLAGS=-Werror \
        > "$work/$variant/build.log" 2>&1; then
        cat "$work/$variant/build.log"
        exit 1
    fi
    python3 "$root/tests/way-ask/scenarios.py" "$root/local/build/way-ask/$variant/bin" \
        "$work/$variant/test"
done
echo "PASS way-ask (logs: $work)"

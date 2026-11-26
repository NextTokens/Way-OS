#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
export TMPDIR=$WL/local/tmp/way-desktop
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
PAYLOAD=$TMPDIR/payload
OUT=$WL/local/build/way-desktop
mkdir -p "$PAYLOAD/bin" "$PAYLOAD/ask-bin" "$PAYLOAD/lib" "$PAYLOAD/systemd"
sh "$WL/desktop/build.sh" >&2
make -C "$WL/services" BACKEND=kernel OUT="$OUT/w1" KERNEL_SRC="${WL_KERNEL_SRC:-$WL/linux}" >&2
make -C "$WL/services" -f broker/Makefile OUT_ROOT="$OUT/ask" TEST_MOCK=1 EXTRA_CFLAGS=-Werror >&2
cp "$OUT/w1/bin/"* "$PAYLOAD/bin/"
cp "$OUT/bin/way-desktop-presenter" "$WL/services/tools/way-agent-run" "$PAYLOAD/bin/"
cc -static -std=gnu11 -O2 -Wall -Wextra -Werror -o "$PAYLOAD/bin/desktop-probe" "$WL/tests/way-desktop/probe.c"
cp "$WL/services/systemd/way-w1-plane.service" "$WL/services/systemd/way-w1-gate.service" "$PAYLOAD/systemd/"
sh "$WL/tools/toolroot-closure.sh" "$OUT/ask/plain/bin/wayllm-broker" "$OUT/ask/plain/bin/way-askd" \
    "$OUT/ask/plain/bin/ai" --into "$PAYLOAD/ask-bin" --lib "$PAYLOAD/lib" >&2
cp -R "$WL/desktop/extension" "$PAYLOAD/"
cp "$WL/tests/way-desktop/cover.js" "$WL/tests/way-desktop/x_probe.py" "$PAYLOAD/"
cp "$WL/tools/instance/payloads/way-desktop/"*.sh "$PAYLOAD/"
# The bases it runs on, the base's desktop account in the guest (no name in a payload) and the
# check that the disk under test is Wayland-only.
cp "$WL/tools/instance/payloads/way-desktop/bases" "$WL/tools/instance/payloads/desktop/account.sh" \
    "$WL/tools/instance/payloads/desktop/wayland-only.sh" "$PAYLOAD/"
cp "$WL/tools/instance/payloads/brand-overlay.sh" "$PAYLOAD/"
python3 "$WL/brand/brand.py" overlay "$PAYLOAD/brand"
printf '%s\n' "$PAYLOAD"

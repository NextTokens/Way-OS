#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR=${TMPDIR:-$WL/local/tmp/way-auditlog}
OUT=${WL_AUDITLOG_OUT:-$WL/local/build/way-auditlog}
PAYLOAD=$TMPDIR/payload
mkdir -p "$TMPDIR" "$PAYLOAD/bin" "$PAYLOAD/swtpm/lib" "$PAYLOAD/systemd"
make -C "$WL/services/auditlog" OUT="$OUT" KERNEL_SRC="${WL_KERNEL_SRC:-$WL/linux}" >&2
cp "$OUT/way-auditlog" "$PAYLOAD/bin/"
cc -static -O2 -Wall -Wextra -Werror -I "$OUT/include" -o "$PAYLOAD/bin/probe" "$WL/tests/way-auditlog/probe.c"
cp "$WL/services/auditlog/way-auditlog.service" "$PAYLOAD/systemd/"
cp "$WL/services/auditlog/way-auditlog.sysusers" "$PAYLOAD/systemd/"
cp "$WL/tests/way-auditlog/check.py" "$PAYLOAD/"
cp "$WL"/tools/instance/payloads/way-auditlog/*.sh "$PAYLOAD/"
cp "$WL/tools/instance/payloads/way-auditlog/bases" "$PAYLOAD/"
# The image's audit check chain, run by test.sh against a paused collector.
mkdir -p "$PAYLOAD/image"
cp "$WL/image/guest/way-audit-check" "$WL/image/guest/audit-check" \
    "$WL/image/guest/way-image-audit.service" "$PAYLOAD/image/"
SWTPM=${WL_SWTPM:-/usr/bin/swtpm}
cp "$SWTPM" "$PAYLOAD/swtpm/swtpm"
ldd "$SWTPM" | awk '$2 == "=>" && $3 ~ /^\// { print $3 } $1 ~ /^\/.*ld-linux/ { print $1 }' |
while read -r library; do cp -L "$library" "$PAYLOAD/swtpm/lib/"; done
chmod 755 "$PAYLOAD/bin/"* "$PAYLOAD/"*.sh
printf '%s\n' "$PAYLOAD"

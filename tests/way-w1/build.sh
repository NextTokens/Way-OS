#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds only; never executes a guest binary on the host.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
SRC=${WL_KERNEL_SRC:-$WL/linux}
. "$WL/tools/kernel-out.sh"
kernel_out instance
OUT=$WL_KERNEL_OUT
export TMPDIR=${WL_W1_SCRATCH:-$WL/local/tmp/way-w1}
PAYLOAD=$TMPDIR/payload
mkdir -p "$TMPDIR" "$PAYLOAD/bin" "$PAYLOAD/systemd" "$PAYLOAD/swtpm/lib"
make -C "$WL/services" BACKEND=kernel KERNEL_SRC="$SRC" >&2
cp "$WL"/local/build/way-services/kernel/bin/* "$PAYLOAD/bin/"
cp "$WL/services/tools/way-agent-run" "$PAYLOAD/bin/"
cp "$WL"/services/systemd/way-w1-*.service "$PAYLOAD/systemd/"
HEADERS=$WL/local/build/way-services/kernel/include
cc -static -O2 -g -std=gnu11 -Wall -Wextra -Werror -DWAY_KERNEL \
    -I "$HEADERS" -I "$WL/services/compat" -I "$WL/services/gate" \
    -o "$PAYLOAD/bin/w1-probe" "$WL/tests/way-w1/probe.c" \
    "$WL/services/compat/way_ipc.c" "$WL/services/compat/way_proc.c" \
    "$WL/services/compat/way_rights_kernel.c" "$WL/services/compat/way_ticket_kernel.c" \
    "$WL/services/compat/way_audit_kernel.c" "$WL/services/compat/sha256.c" \
    "$WL/services/gate/restart_executor_systemd.c"
cc -static -O2 -D_GNU_SOURCE -Wall -Wextra -Werror -I "$HEADERS" \
    -o "$PAYLOAD/bin/way-audit-verify" "$WL"/tests/way-audit/verify/*.c
# A module the instance kernel ships anyway (it has no samples), loaded and removed by the probe.
cp "$OUT/net/netfilter/xt_mark.ko" "$PAYLOAD/test_module.ko"
SWTPM=${WL_SWTPM:-/usr/bin/swtpm}
cp "$SWTPM" "$PAYLOAD/swtpm/swtpm"
ldd "$SWTPM" | awk '$2 == "=>" && $3 ~ /^\// { print $3 }
                    $1 ~ /^\/.*ld-linux/ { print $1 }' |
while read -r library; do cp -L "$library" "$PAYLOAD/swtpm/lib/"; done
cp "$WL"/tools/instance/payloads/way-w1/*.sh "$PAYLOAD/"
cp "$WL/tools/instance/payloads/way-w1/bases" "$PAYLOAD/"
chmod 755 "$PAYLOAD"/bin/* "$PAYLOAD"/*.sh
printf '%s\n' "$PAYLOAD"

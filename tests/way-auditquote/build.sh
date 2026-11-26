#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
export TMPDIR=${TMPDIR:-$WL/local/tmp/way-auditquote}
OUT=${WL_AUDITQUOTE_OUT:-$WL/local/build/way-auditquote}
PAYLOAD=$TMPDIR/payload
mkdir -p "$PAYLOAD/bin" "$PAYLOAD/swtpm/lib" "$PAYLOAD/systemd"
make -C "$WL/services/auditlog" OUT="$OUT" KERNEL_SRC="${WL_KERNEL_SRC:-$WL/linux}" >&2
cp "$OUT/way-auditlog" "$PAYLOAD/bin/"
cc -static -O2 -Wall -Wextra -Werror -I "$OUT/include" -o "$PAYLOAD/bin/probe" "$WL/tests/way-auditlog/probe.c"
cc -static -O2 -Wall -Wextra -Werror -I "$WL/tests/way-audit/verify" -o "$PAYLOAD/bin/tpm-fault" \
    "$WL/tests/way-auditquote/tpm-fault.c" "$WL/tests/way-audit/verify/wa_tpm.c"
cp "$WL/services/auditlog/way-auditlog.service" "$PAYLOAD/systemd/"
cp "$WL/services/auditlog/way-auditlog.sysusers" "$PAYLOAD/systemd/"
cp "$WL/tests/way-auditquote/test.sh" "$PAYLOAD/"
cp "$WL/tests/way-auditquote/guest-run.sh" "$PAYLOAD/run.sh"
cp "$WL/tests/way-auditquote/bases" "$PAYLOAD/"
cp "$WL/tests/way-auditquote/tamper.py" "$PAYLOAD/"
cp "$WL/tests/way-auditquote/replay.py" "$WL/tests/way-auditquote/replay-forge.sh" "$PAYLOAD/"
TOOLROOT=${WL_TOOLROOT:-$WL/local/toolroot-debian}
case "$TOOLROOT" in /*) ;; *) TOOLROOT=$WL/$TOOLROOT ;; esac
jitter_lib=
[ -f "$TOOLROOT/usr/lib/x86_64-linux-gnu/libjitterentropy.a" ] && jitter_lib=-ljitterentropy
cc -static -O2 -Wall -Wextra -Werror -I "$OUT/include" -I "$WL/tests/way-audit/verify" \
    -o "$PAYLOAD/bin/replay-tpm" \
    "$WL/tests/way-auditquote/replay-tpm.c" "$WL/tests/way-audit/verify/wa_tpm.c" \
    "$OUT/libauditlog.a" -L "$TOOLROOT/usr/lib/x86_64-linux-gnu" -lcrypto \
    -lz -lzstd $jitter_lib
SWTPM=${WL_SWTPM:-$(sh "$WL/tools/toolroot-closure.sh" --which swtpm)}
sh "$WL/tools/toolroot-closure.sh" --tool "$SWTPM" --into "$PAYLOAD/swtpm" >&2
chmod 755 "$PAYLOAD/bin/"* "$PAYLOAD/"*.sh
printf '%s\n' "$PAYLOAD"

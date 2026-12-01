#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
. "$WL/env.sh"
. "$WL/tools/toolroot-select.sh"
toolroot_select && toolroot_python_prepare || exit 1
export TMPDIR=${WL_PROMPT_SCRATCH:-$WL/local/tmp/way-prompt}
OUT=${WL_PROMPT_OUT:-$WL/local/build/way-prompt}
PAYLOAD=$TMPDIR/payload
SRC=${WL_KERNEL_SRC:-$WL/linux}
mkdir -p "$PAYLOAD/bin" "$PAYLOAD/systemd" "$PAYLOAD/prompt"
sh "$WL/desktop/prompt/build.sh" >&2
make -C "$WL/services" BACKEND=kernel OUT="$OUT/w1" KERNEL_SRC="$SRC" >&2
cp "$OUT/w1/bin/"* "$PAYLOAD/bin/"
cp "$OUT/bin/"* "$WL/services/tools/way-agent-run" "$PAYLOAD/bin/"
# The PAM module as its recipe builds it (desktop/prompt/build.sh, image/programs.policy).
cp "$OUT/pam/pam_way_rights.so" "$PAYLOAD/prompt/"
cp "$WL/desktop/prompt/"*.js "$WL/desktop/prompt/"*.sh "$WL/desktop/prompt/session-control" \
    "$WL/desktop/prompt/restore-session" "$WL/desktop/prompt/kiosk-session" "$WL/desktop/prompt/"*.service "$PAYLOAD/prompt/"
cp "$WL/services/systemd/way-w1-plane.service" "$WL/services/systemd/way-w1-gate.service" "$PAYLOAD/systemd/"
cc -static -std=gnu11 -O2 -Wall -Wextra -Werror -I "$OUT/include" "$WL/tests/way-prompt/probe.c" -o "$PAYLOAD/bin/prompt-probe"
# The audit verifier as its recipe builds it (image/programs.sh, image/programs.policy).
sh "$WL/image/programs.sh" OUT="$OUT/image" KERNEL_SRC="$SRC" >&2
cp "$OUT/image/bin/way-audit-verify" "$PAYLOAD/bin/way-audit-verify"
cc -static -std=gnu11 -O2 -Wall -Wextra -Werror -I "$OUT/include" "$WL/tests/way-prompt/audit.c" -o "$PAYLOAD/bin/prompt-audit"
cp "$WL/tests/way-desktop/cover.js" "$PAYLOAD/"
cp "$WL/tests/way-prompt/kiosk_isolation.py" "$PAYLOAD/"
cp "$WL/tools/instance/payloads/way-prompt/"*.sh "$PAYLOAD/"
# The bases it runs on, the base's desktop account in the guest (no name in a payload) and the
# check that the disk under test is Wayland-only.
cp "$WL/tools/instance/payloads/way-prompt/bases" "$WL/tools/instance/payloads/desktop/account.sh" \
    "$WL/tools/instance/payloads/desktop/wayland-only.sh" "$PAYLOAD/"
cp "$WL/tools/instance/payloads/brand-overlay.sh" "$PAYLOAD/"
LD_LIBRARY_PATH=$toolroot_py_libs toolroot_python --site "$WL/brand/brand.py" overlay "$PAYLOAD/brand"
printf '%s\n' "$PAYLOAD"

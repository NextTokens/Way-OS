#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
export TMPDIR=${WL_PROMPT_SCRATCH:-$WL/local/tmp/way-prompt}
OUT=${WL_PROMPT_OUT:-$WL/local/build/way-prompt}
SRC=${WL_KERNEL_SRC:-$WL/linux}
mkdir -p "$TMPDIR" "$OUT/obj" "$OUT/bin" "$OUT/include/linux"
for h in way way_consent lsm landlock; do cp "$SRC/include/uapi/linux/$h.h" "$OUT/include/linux/"; done
objects=""
for src in desktop/prompt/adapter.c services/consent/prompt_rules.c services/compat/way_ipc.c services/compat/way_proc.c services/compat/way_rights_kernel.c; do
    obj=$OUT/obj/$(basename "$src" .c).o
    cc -std=gnu11 -O2 -g -Wall -Wextra -Werror -DWAY_KERNEL -I "$OUT/include" -c "$WL/$src" -o "$obj"
    objects="$objects $obj"
done
ar rcs "$OUT/libprompt.a" $objects
rustc --edition=2024 -D warnings -C opt-level=2 -C target-feature=+crt-static -L "$OUT" -l static=prompt "$WL/desktop/prompt/main.rs" -o "$OUT/bin/way-prompt"
rustc --edition=2024 -D warnings -C opt-level=2 -C target-feature=+crt-static "$WL/desktop/prompt/attention.rs" -o "$OUT/bin/way-sak-listener"
cc -static -std=gnu11 -O2 -Wall -Wextra -Werror -I "$OUT/include" "$WL/desktop/prompt/failure.c" "$WL/services/compat/way_audit_kernel.c" -o "$OUT/bin/way-prompt-failure"
cc -std=gnu11 -O2 -fPIC -shared -nostdlib -Wall -Wextra -Werror -Wl,-z,defs -Wl,-z,relro,-z,now \
    "$WL/desktop/prompt/no_xwayland.c" -o "$OUT/bin/no-xwayland.so"
echo 'prompt build: PASS'

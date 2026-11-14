#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
WL=$(cd "$(dirname "$0")/.." && pwd)
export TMPDIR=$WL/local/tmp/way-desktop
OUT=$WL/local/build/way-desktop
SRC=${WL_KERNEL_SRC:-$WL/linux}
repro_cflags=
repro_rustflags=
if [ -n "${HOME:-}" ] && [ "$HOME" != / ]; then
    repro_cflags="-ffile-prefix-map=$HOME=/home/build"
    repro_rustflags="--remap-path-prefix=$HOME=/home/build"
fi
repro_cflags="$repro_cflags -ffile-prefix-map=$WL=/waylinux"
repro_rustflags="$repro_rustflags --remap-path-prefix=$WL=/waylinux"
mkdir -p "$TMPDIR" "$OUT/obj" "$OUT/bin" "$OUT/include/linux"
for h in way way_consent lsm landlock; do cp "$SRC/include/uapi/linux/$h.h" "$OUT/include/linux/"; done
objects=""
for src in desktop/helper/adapter.c services/consent/prompt_rules.c services/compat/way_ipc.c services/compat/way_proc.c services/compat/way_rights_kernel.c; do
    obj=$OUT/obj/$(basename "$src" .c).o
    cc -std=gnu11 -O2 -g -Wall -Wextra -Werror $repro_cflags -DWAY_KERNEL -I "$OUT/include" -c "$WL/$src" -o "$obj"
    objects="$objects $obj"
done
ar rcs "$OUT/libdesktop.a" $objects
rustc --edition=2024 -D warnings -C opt-level=2 -C target-feature=+crt-static $repro_rustflags \
    -L "$OUT" -l static=desktop "$WL/desktop/helper/main.rs" -o "$OUT/bin/way-desktop-presenter"
echo "desktop build: PASS"

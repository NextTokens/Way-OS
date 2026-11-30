#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The recipe of the desktop presenter (image/programs.policy, way-desktop-presenter).
#
#   sh desktop/build.sh [OUT=dir] [KERNEL_SRC=dir] [SCRATCH=dir] [CC=cc] [AR=ar] [RUSTC=rustc]
#
# OUT is the output folder (the presenter is OUT/bin/way-desktop-presenter), KERNEL_SRC the
# kernel tree whose interface headers are copied in (default: WL_KERNEL_SRC, then linux/),
# SCRATCH the compilers' temporary folder (default: WL_DESKTOP_SCRATCH, then
# local/tmp/way-desktop), so that the sources may lie on a read-only folder.
# The compile and link properties come from services/compat/buildflags.sh alone.
set -eu
WL=$(cd "$(dirname "$0")/.." && pwd)
# A checkout build uses the selected tool root's compilers (env.sh). The builder guest stages
# this recipe without env.sh and names its own compilers.
way_rustc=rustc
if [ -f "$WL/env.sh" ]; then
    . "$WL/env.sh"
    # The Rust wrapper runs on the tool root's own sh (toolroot_sh, decision 23).
    . "$WL/tools/toolroot-select.sh"
    way_rustc="toolroot_sh $WL/tools/toolroot-bin/rustc"
fi
TMPDIR=${WL_DESKTOP_SCRATCH:-$WL/local/tmp/way-desktop}
OUT=$WL/local/build/way-desktop
SRC=${WL_KERNEL_SRC:-$WL/linux}
CC=cc AR=ar RUSTC=$way_rustc
for arg; do
    case $arg in
        OUT=/?*) OUT=${arg#OUT=} ;;
        KERNEL_SRC=/?*) SRC=${arg#KERNEL_SRC=} ;;
        SCRATCH=/?*) TMPDIR=${arg#SCRATCH=} ;;
        CC=?*) CC=${arg#CC=} ;;
        AR=?*) AR=${arg#AR=} ;;
        RUSTC=?*) RUSTC=${arg#RUSTC=} ;;
        *) echo "desktop/build.sh: unknown parameter: $arg" >&2; exit 2 ;;
    esac
done
export TMPDIR
mkdir -p "$TMPDIR" "$OUT/obj" "$OUT/bin" "$OUT/include/linux"
cflags="-std=gnu11 -Wall -Wextra -Werror $(sh "$WL/services/compat/buildflags.sh" c-exe "$WL" "$OUT" /build/desktop)"
rustflags="-D warnings $(sh "$WL/services/compat/buildflags.sh" rust "$WL" "$OUT" /build/desktop)"
static=$(sh "$WL/services/compat/buildflags.sh" rust-static)
for h in way way_consent lsm landlock; do cp "$SRC/include/uapi/linux/$h.h" "$OUT/include/linux/"; done
objects=""
for src in desktop/helper/adapter.c services/consent/prompt_rules.c services/compat/way_ipc.c services/compat/way_proc.c services/compat/way_rights_kernel.c; do
    obj=$OUT/obj/$(basename "$src" .c).o
    $CC $cflags -DWAY_KERNEL -I "$OUT/include" -c "$WL/$src" -o "$obj"
    objects="$objects $obj"
done
rm -f "$OUT/libdesktop.a"
$AR rcs "$OUT/libdesktop.a" $objects
$RUSTC --edition=2024 $rustflags $static \
    -L "$OUT" -l static=desktop "$WL/desktop/helper/main.rs" -o "$OUT/bin/way-desktop-presenter"
echo "desktop build: PASS"

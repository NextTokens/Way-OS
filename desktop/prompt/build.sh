#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The recipes of the prompt's programs (image/programs.policy): way-prompt, way-sak-listener,
# way-prompt-failure and no-xwayland.so in OUT/bin, and the two that link the PAM library,
# pam_way_rights.so and way-phrase, in OUT/pam.
#
#   sh desktop/prompt/build.sh [OUT=dir] [KERNEL_SRC=dir] [PAM_INCLUDE=dir] [PAM_LIB=dir]
#                              [SCRATCH=dir] [CC=cc] [AR=ar] [RUSTC=rustc] [LINK=static|dynamic]
#
# OUT defaults to WL_PROMPT_OUT, then local/build/way-prompt; KERNEL_SRC to WL_KERNEL_SRC,
# then linux/. PAM_INCLUDE and PAM_LIB are the PAM headers and library folder (the tool
# root's by default; the build machine's own are never searched for them). The compile and
# link properties come from services/compat/buildflags.sh alone. SCRATCH is the compilers'
# temporary folder (default: WL_PROMPT_SCRATCH, then local/tmp/way-prompt), so that the
# sources may lie on a read-only folder. LINK=dynamic links way-prompt, way-sak-listener and
# way-prompt-failure as their policy rows state (against the C library of the system that
# builds them: the image builder guest, image/guest-build.sh); LINK=static, the default, links
# them statically, for the test guests that carry a build of this machine.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
# A checkout build uses the selected tool root's compiler wrappers. The builder guest
# stages this recipe without env.sh and supplies its own compilers and PAM paths.
way_rustc=rustc
if [ -f "$WL/env.sh" ]; then
    . "$WL/env.sh"
    # The Rust wrapper runs on the tool root's own sh (toolroot_sh, decision 23).
    . "$WL/tools/toolroot-select.sh"
    way_rustc="toolroot_sh $WL/tools/toolroot-bin/rustc"
fi
TMPDIR=${WL_PROMPT_SCRATCH:-$WL/local/tmp/way-prompt}
OUT=${WL_PROMPT_OUT:-$WL/local/build/way-prompt}
SRC=${WL_KERNEL_SRC:-$WL/linux}
TOOLROOT=${WL_TOOLROOT:-$WL/local/toolroot-debian}
case "$TOOLROOT" in /*) ;; *) TOOLROOT=$WL/$TOOLROOT ;; esac
PAM_INCLUDE=$TOOLROOT/usr/include
PAM_LIB=$TOOLROOT/usr/lib/x86_64-linux-gnu
CC=cc AR=ar RUSTC=$way_rustc LINK=static
for arg; do
    case $arg in
        OUT=/?*) OUT=${arg#OUT=} ;;
        KERNEL_SRC=/?*) SRC=${arg#KERNEL_SRC=} ;;
        PAM_INCLUDE=/?*) PAM_INCLUDE=${arg#PAM_INCLUDE=} ;;
        PAM_LIB=/?*) PAM_LIB=${arg#PAM_LIB=} ;;
        SCRATCH=/?*) TMPDIR=${arg#SCRATCH=} ;;
        CC=?*) CC=${arg#CC=} ;;
        AR=?*) AR=${arg#AR=} ;;
        RUSTC=?*) RUSTC=${arg#RUSTC=} ;;
        LINK=static|LINK=dynamic) LINK=${arg#LINK=} ;;
        *) echo "desktop/prompt/build.sh: unknown parameter: $arg" >&2; exit 2 ;;
    esac
done
export TMPDIR
mkdir -p "$TMPDIR" "$OUT/obj" "$OUT/bin" "$OUT/pam" "$OUT/include/linux"
flags=$WL/services/compat/buildflags.sh
cflags="-std=gnu11 -Wall -Wextra -Werror $(sh "$flags" c-exe "$WL" "$OUT" /build/prompt)"
picflags="-std=gnu11 -Wall -Wextra -Werror $(sh "$flags" c-pic "$WL" "$OUT" /build/prompt)"
rustflags="-D warnings $(sh "$flags" rust "$WL" "$OUT" /build/prompt)"
rust_static=$(sh "$flags" rust-static)
ld_static=$(sh "$flags" ld-static-pie)
ld_pie=$(sh "$flags" ld-pie)
ld_shared=$(sh "$flags" ld-shared)
if [ "$LINK" = dynamic ]; then
    rust_static=
    ld_static=$ld_pie
fi
for h in way way_consent lsm landlock; do cp "$SRC/include/uapi/linux/$h.h" "$OUT/include/linux/"; done
objects=""
for src in desktop/prompt/adapter.c services/consent/prompt_rules.c services/compat/way_ipc.c services/compat/way_proc.c services/compat/way_rights_kernel.c; do
    obj=$OUT/obj/$(basename "$src" .c).o
    $CC $cflags -DWAY_KERNEL -I "$OUT/include" -c "$WL/$src" -o "$obj"
    objects="$objects $obj"
done
rm -f "$OUT/libprompt.a"
$AR rcs "$OUT/libprompt.a" $objects
$RUSTC --edition=2024 $rustflags $rust_static -L "$OUT" -l static=prompt "$WL/desktop/prompt/main.rs" -o "$OUT/bin/way-prompt"
$RUSTC --edition=2024 $rustflags $rust_static "$WL/desktop/prompt/attention.rs" -o "$OUT/bin/way-sak-listener"
$CC $cflags $ld_static -I "$OUT/include" "$WL/desktop/prompt/failure.c" "$WL/services/compat/way_audit_kernel.c" -o "$OUT/bin/way-prompt-failure"
# No C library at all: it is preloaded into the kiosk compositor and defines one function.
$CC $picflags -nostdlib $ld_shared "$WL/desktop/prompt/no_xwayland.c" -o "$OUT/bin/no-xwayland.so"
$CC $picflags -I "$OUT/include" -I "$PAM_INCLUDE" "$WL/desktop/prompt/pam_way_rights.c" \
    $ld_shared -L "$PAM_LIB" -lpam -o "$OUT/pam/pam_way_rights.so"
$CC $cflags -I "$PAM_INCLUDE" "$WL/desktop/prompt/phrase.c" $ld_pie -L "$PAM_LIB" -lpam -o "$OUT/pam/way-phrase"
echo 'prompt build: PASS'

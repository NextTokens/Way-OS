# SPDX-License-Identifier: GPL-3.0-or-later
# Build environment for this repository. Sourced by the scripts in tools/ after
# they set WL to the repository root; not meant to be run.
#
# The host is never changed: build tools it lacks are distribution packages
# unpacked under local/toolroot by tools/fetch-toolroot.sh, and this file only
# points the build at them.

: "${WL:?set WL to the repository root before sourcing env.sh}"

WL_LOCAL="$WL/local"
WL_TOOLROOT="$WL_LOCAL/toolroot"
WL_MULTIARCH="x86_64-linux-gnu"
WL_LLVM="21"

PATH="$WL_TOOLROOT/usr/bin:$WL_TOOLROOT/usr/lib/llvm-$WL_LLVM/bin:$PATH"
LD_LIBRARY_PATH="$WL_TOOLROOT/usr/lib/$WL_MULTIARCH${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

# Headers and link-time libraries for the kernel's own host tools (objtool,
# resolve_btfids, sign-file). The compiler reads these two variables itself.
C_INCLUDE_PATH="$WL_TOOLROOT/usr/include:$WL_TOOLROOT/usr/include/$WL_MULTIARCH${C_INCLUDE_PATH:+:$C_INCLUDE_PATH}"
LIBRARY_PATH="$WL_TOOLROOT/usr/lib/$WL_MULTIARCH${LIBRARY_PATH:+:$LIBRARY_PATH}"
PKG_CONFIG_PATH="$WL_TOOLROOT/usr/lib/$WL_MULTIARCH/pkgconfig:$WL_TOOLROOT/usr/share/pkgconfig"

# bison and flex run m4 and read data files from fixed paths unless told otherwise.
M4="$WL_TOOLROOT/usr/bin/m4"
BISON_PKGDATADIR="$WL_TOOLROOT/usr/share/bison"

# bindgen loads libclang at run time. Use the tool root's copy when it has one,
# otherwise the runtime library the host already carries.
LIBCLANG_PATH="/usr/lib/llvm-$WL_LLVM/lib"
for wl_candidate in "$WL_TOOLROOT/usr/lib/llvm-$WL_LLVM/lib" "$WL_TOOLROOT/usr/lib/$WL_MULTIARCH"; do
    if ls "$wl_candidate"/libclang-*.so* >/dev/null 2>&1; then
        LIBCLANG_PATH="$wl_candidate"
        break
    fi
done
unset wl_candidate

# The Rust toolchain used for kernel builds (see kernel/base.env).
if [ -f "$WL/kernel/base.env" ]; then
    . "$WL/kernel/base.env"
    RUSTUP_TOOLCHAIN="$WL_RUST_TOOLCHAIN"
    export RUSTUP_TOOLCHAIN
fi

export WL WL_LOCAL WL_TOOLROOT WL_MULTIARCH WL_LLVM PATH LD_LIBRARY_PATH \
       C_INCLUDE_PATH LIBRARY_PATH PKG_CONFIG_PATH M4 BISON_PKGDATADIR LIBCLANG_PATH

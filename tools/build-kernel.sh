#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Configure and build the forked kernel for a guest.
#
# Runs as an ordinary user, bounded in memory and CPU, and writes only under
# local/build. Nothing is installed: the result is booted in a virtual machine
# by tools/run-vm.sh. At most two builds run at once on the machine; a third
# waits for a slot.
#
# Usage: sh tools/build-kernel.sh [name] [make targets...]
#   name                 base fragment kernel/configs/way-<name>.config (default dev)
#   WL_KERNEL_SRC        kernel tree to build (default linux/); a git worktree works
#   WL_KERNEL_OUT        output directory (default local/build/kernel-<name>)
#   WL_KERNEL_FRAGMENTS  further configuration fragments, space separated
#   WL_JOBS              parallel jobs (default 12)
#   WL_KERNEL_MODULES    folders of the checkout, space separated, each an external module (a
#                        Kbuild file and its sources; kernel/variants.conf names them with +):
#                        built against this kernel in the same run, into <output>/extmod/<folder>
#   WL_KERNEL_BUILDER    guest (the default, also when unset): build in the Debian builder guest
#                        with Debian's compilers from the pinned snapshot (tools/build-kernel-guest.sh);
#                        host-development: build on this machine, a development mode only; host is
#                        refused (tools/kernel-builder.sh says what each means). Inside the builder
#                        guest (WL_KERNEL_TOOLCHAIN=debian, tools/guest/build-kernel.sh) the build is
#                        that guest's own, there, and WL_KERNEL_BUILDER is not set
set -eu
unset CDPATH

fail() { echo "build-kernel: $*" >&2; exit 1; }

# Every directory the build names (the checkout, the kernel tree, the output, the home, an
# external module, each fragment) is spelled with these characters only, and does not begin
# with '-'. Kbuild expands the compiler flags that carry the prefix maps unquoted in the shell
# of its recipes, so a quote, a backslash, '$', a backquote, a glob character, a blank or any
# other character that shell or make would read is refused, as is '=' (it ends the old path of
# a map) and a newline anywhere, a trailing one included: each path is checked as it was given,
# before any command substitution could strip it, and again once resolved. A refusal is one
# line, before anything is created or run.
path_chars='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._/+,@-'
nl='
'
check_path() {
    case "$2" in
    '') fail "$1 is empty: refused" ;;
    -*|*[!$path_chars]*)
        shown=$(printf '%s' "$2" | tr -c "$path_chars" '?')
        case "$2" in
        -*) fail "$1 $shown: refused: a path beginning with '-' would be read as an option" ;;
        *) fail "$1 $shown: refused: only letters, digits and . _ / + , @ - may name a directory of the build (a '?' above stands for another character)" ;;
        esac ;;
    esac
}
# Sets $resolved to the physical path of directory $2 (cd -P: '..' after a link leaves the
# link's target, as the kernel's own lookup does), or refuses. Each directory is resolved once
# and that value is used everywhere after: make, the environment, the maps.
resolve() {
    check_path "$1" "$2"
    resolved=$(cd -P -- "$2" 2>/dev/null && pwd -P && echo .) || fail "$1 $2: refused: no such directory"
    resolved=${resolved%.}
    resolved=${resolved%"$nl"}
    check_path "$1 (resolved)" "$resolved"
}
# The checkout, the kernel tree and the output are each mapped to a prefix of their own (below),
# and the root directory cannot be: a map of '/' would rename every path. Refused as soon as each
# is resolved, before anything is written.
not_root() {
    [ "$2" != / ] || fail "$1 $2: refused: the root directory cannot be mapped"
}

check_path "this script's path" "$0"
script_dir=$(dirname -- "$0" && echo .)
script_dir=${script_dir%?}; script_dir=${script_dir%?}
resolve "the checkout" "$script_dir/.."
WL=$resolved
not_root "the checkout" "$WL"
kernel_caller_path=$PATH
. "$WL/env.sh"

NAME="${1:-dev}"
[ $# -gt 0 ] && shift
SRC="${WL_KERNEL_SRC:-$WL/linux}"
OUT="${WL_KERNEL_OUT:-$WL/local/build/kernel-$NAME}"
FRAGMENTS="$WL/kernel/configs/way-$NAME.config ${WL_KERNEL_FRAGMENTS:-}"
JOBS="${WL_JOBS:-12}"

# The image must not carry the builder's user or machine name.
KBUILD_BUILD_USER="way"
KBUILD_BUILD_HOST="waylinux"
export KBUILD_BUILD_USER KBUILD_BUILD_HOST

# Only the fragments change the configuration: everything after the validation below must leave
# .config as it was validated. So the make arguments a caller may add are targets that do not
# configure, and M=, V= and W=; anything that configures, cleans the configuration away, or
# points make at another output, file or configuration is refused here, before anything runs.
# The Kconfig variables below are refused too, so that a caller who meant to change the
# configuration with one hears so; any other variable is simply not passed on (make_env).
for arg in "$@"; do
    case "$arg" in
    M=?*|V=*|W=*) ;;
    *=*) fail "make argument $arg: only M=, V= and W= are passed on; the output, the configuration and the toolchain are this script's" ;;
    -*) fail "make option $arg: this script sets make's options itself" ;;
    '') fail "an empty make argument" ;;
    *config|mrproper|distclean|kselftest-merge)
        fail "make target $arg would change or remove the configuration; the fragments (kernel/configs, WL_KERNEL_FRAGMENTS) are the only way to change it" ;;
    esac
done
for var in $(env | sed -n 's/^\(KCONFIG_[A-Z0-9_]*\)=.*/\1/p') KBUILD_DEFCONFIG KBUILD_KCONFIG KBUILD_OUTPUT; do
    if [ -n "$(printenv "$var" 2>/dev/null || :)" ]; then
        fail "$var is set in the environment: it would make Kbuild read or write another configuration than the one validated here"
    fi
done
# The three compiler flag sets are this script's: they carry the prefix maps below, and a flag a
# caller added (an include directory, a define, a map of its own) could put any path into the
# kernel. No caller of this script sets them.
for var in KCFLAGS KCPPFLAGS KRUSTFLAGS; do
    if [ -n "$(printenv "$var" 2>/dev/null || :)" ]; then
        fail "$var is set in the environment: refused; the compiler flags are this script's (they carry its path maps)"
    fi
done
# Kbuild compiles under resolved paths: the source tree is $(realpath) of the directory make
# enters with -C, the output is $(realpath) of O=, an external module is $(realpath) of M=, and
# the compilers take the working directory from getcwd(). A directory reached through a symbolic
# link is therefore compiled under the link's target. So every directory is resolved once, here,
# and only the resolved path is handed on: to make (-C, O=, M=), to its environment (HOME;
# env.sh's paths come from the resolved checkout) and to the maps. The spelling a caller used
# is handed to nothing, so it needs no map. Everything that can be refused is refused before
# anything is written: the output is created last, after rustc was asked for its sysroot, and
# rustc is asked only when that cannot write either (below).
# The fragments: WL_KERNEL_FRAGMENTS is a list split on blanks, so a path holding a blank
# cannot be named in it (its pieces are refused as missing files). Each fragment is recorded in
# the output (.way-fragments) with its directory resolved, as every other directory here. An
# output whose record holds another spelling of the same fragments (written before this rule)
# is configured afresh once, to the same .config, and its record rewritten resolved.
set -f
fragments_resolved=
for fragment in $FRAGMENTS; do
    check_path "configuration fragment" "$fragment"
    [ -f "$fragment" ] || fail "no configuration fragment $fragment: refused (WL_KERNEL_FRAGMENTS is split on blanks)"
    fragment_dir=$(dirname -- "$fragment" && echo .)
    fragment_dir=${fragment_dir%?}; fragment_dir=${fragment_dir%?}
    resolve "the directory of configuration fragment $fragment" "$fragment_dir"
    fragments_resolved="${fragments_resolved:+$fragments_resolved }${resolved%/}/${fragment##*/}"
done
set +f
FRAGMENTS=$fragments_resolved
# The external module folders: inside the checkout, each with its Kbuild file; each is built
# after the kernel, in a copy under the output (extmod/<its path in the checkout>), so the kernel's
# own build and its bytes are the same with or without them.
set -f
ext_modules=
ext_dirs=
for module in ${WL_KERNEL_MODULES:-}; do
    check_path "external module folder" "$module"
    resolve "external module folder" "$module"
    case "$resolved" in
    "$WL"/?*) ;;
    *) fail "external module folder $module: refused: not a folder of the checkout $WL" ;;
    esac
    [ -f "$resolved/Kbuild" ] || fail "external module folder $module: refused: it has no Kbuild file"
    ext_modules="${ext_modules:+$ext_modules }${resolved#"$WL"/}"
    ext_dirs="${ext_dirs:+$ext_dirs }$resolved"
done
set +f
check_path "the kernel tree" "$SRC"
[ -f "$SRC/Makefile" ] || fail "no kernel tree at $SRC (run tools/fetch-kernel.sh)"
resolve "the kernel tree" "$SRC"
SRC=$resolved
not_root "the kernel tree" "$SRC"
# The output: an existing directory, or a path whose missing part is plain names under an
# existing directory. A file, a link to nothing, or '.' or '..' among the missing names (where
# mkdir -p would go somewhere the walk up cannot see) is refused; the existing directory it would
# be made in is resolved and checked. It is created only after every refusal below.
check_path "the output" "$OUT"
out_path=$OUT
while :; do case "$out_path" in ?*/) out_path=${out_path%/} ;; *) break ;; esac; done
out_create=
if [ -d "$out_path" ]; then
    resolve "the output" "$out_path"
    not_root "the output" "$resolved"
else
    parent=$out_path
    while [ ! -d "$parent" ]; do
        if [ -L "$parent" ] || [ -e "$parent" ]; then
            fail "the output $OUT: refused: $parent exists and is not a directory (or is a link to nothing)"
        fi
        case "${parent##*/}" in
        .|..) fail "the output $OUT: refused: '.' or '..' in the part of its path that does not exist yet" ;;
        esac
        parent=$(dirname -- "$parent" && echo .)
        parent=${parent%?}; parent=${parent%?}
    done
    resolve "the output's nearest existing directory" "$parent"
    out_create=yes
fi
# The builder (WL_KERNEL_BUILDER, tools/kernel-builder.sh): guest, the default, builds the
# configuration in the Debian builder guest with Debian's compilers from the pinned archive
# snapshot, from tracked inputs only, and brings the results back into the output with a manifest
# of their digests (tools/build-kernel-guest.sh); host-development builds here with the toolchain
# env.sh and kernel/base.env name, for development only. The builder guest's own build
# (WL_KERNEL_TOOLCHAIN=debian, below) is built here, in that guest. An output a guest build made
# holds those results only, never a build tree: a build here into it is refused.
if [ "${WL_KERNEL_TOOLCHAIN:-}" = debian ]; then
    [ -z "${WL_KERNEL_BUILDER:-}" ] ||
        fail "WL_KERNEL_TOOLCHAIN is set by the builder guest itself, not by a caller of the guest build (WL_KERNEL_BUILDER=$WL_KERNEL_BUILDER): inside the guest the build is its own"
    builder=here
else
    . "$WL/tools/kernel-builder.sh"
    kernel_builder || exit 1
    builder=$WL_KERNEL_BUILDER
fi
case "$builder" in
here|host-development)
    [ ! -e "$out_path/.way-guest-built" ] ||
        fail "the output $OUT was built in the builder guest (WL_KERNEL_BUILDER=guest): a build on this machine into it is refused" ;;
guest)
    [ $# -eq 0 ] || fail "WL_KERNEL_BUILDER=guest builds bzImage and the modules only: make arguments ($*) need a host build"
    [ -z "${WL_KERNEL_TOOLCHAIN:-}" ] || fail "WL_KERNEL_TOOLCHAIN is set by the builder guest itself, not by a caller of the guest build"
    set -f
    # shellcheck disable=SC2086  # the fragments are resolved paths without blanks
    # The external module folders go along checked, as paths in the checkout.
    WL_KERNEL_EXT_MODULES=$ext_modules
    export WL_KERNEL_EXT_MODULES
    exec sh "$WL/tools/build-kernel-guest.sh" "$NAME" "$SRC" "$out_path" $FRAGMENTS ;;
esac
# The toolchain (WL_KERNEL_TOOLCHAIN): rustup, the default, is the one env.sh and kernel/base.env
# name, the Rust compiler rustup's (checked below). debian is the builder guest's own
# (tools/guest/build-kernel.sh): every tool is the Debian system's, installed from the pinned
# archive snapshot, nothing of env.sh's tool root is used, and the Rust compiler is Debian's
# rustc-web, named by the guest with its library sources and the folder of the libclang bindgen
# loads (WL_KERNEL_RUSTC, WL_KERNEL_RUST_LIB_SRC, WL_KERNEL_LIBCLANG_PATH). Kbuild is handed the
# compiler and the library sources as make variables (rust_make); the library sources are mapped
# to /rust/library in the Rust flags. Refused on any system that is not Debian.
rust_make=
rust_lib_src=
case "${WL_KERNEL_TOOLCHAIN:-rustup}" in
rustup) rust_from=rustup ;;
debian)
    rust_from=debian
    os_id=$(. /etc/os-release 2>/dev/null && printf '%s' "${ID:-}") || os_id=
    [ "$os_id" = debian ] || fail "WL_KERNEL_TOOLCHAIN=debian: refused: this system is not Debian"
    PATH=/usr/sbin:/usr/bin:/sbin:/bin
    unset LD_LIBRARY_PATH C_INCLUDE_PATH LIBRARY_PATH PKG_CONFIG_PATH M4 BISON_PKGDATADIR \
        RUSTUP_TOOLCHAIN RUSTUP_HOME CARGO_HOME
    for var in WL_KERNEL_RUSTC WL_KERNEL_RUST_LIB_SRC WL_KERNEL_LIBCLANG_PATH; do
        eval "value=\${$var:-}"
        case "$value" in /*) ;; *) fail "$var '$value': refused: not an absolute path (WL_KERNEL_TOOLCHAIN=debian)" ;; esac
    done
    check_path WL_KERNEL_RUSTC "$WL_KERNEL_RUSTC"
    [ -f "$WL_KERNEL_RUSTC" ] && [ -x "$WL_KERNEL_RUSTC" ] ||
        fail "WL_KERNEL_RUSTC $WL_KERNEL_RUSTC: refused: not a program"
    resolve WL_KERNEL_RUST_LIB_SRC "$WL_KERNEL_RUST_LIB_SRC"
    rust_lib_src=$resolved
    not_root WL_KERNEL_RUST_LIB_SRC "$rust_lib_src"
    [ -f "$rust_lib_src/core/src/lib.rs" ] ||
        fail "WL_KERNEL_RUST_LIB_SRC $rust_lib_src: refused: it holds no core/src/lib.rs"
    resolve WL_KERNEL_LIBCLANG_PATH "$WL_KERNEL_LIBCLANG_PATH"
    LIBCLANG_PATH=$resolved
    rust_make="RUSTC=$WL_KERNEL_RUSTC HOSTRUSTC=$WL_KERNEL_RUSTC RUST_LIB_SRC=$rust_lib_src" ;;
*) fail "WL_KERNEL_TOOLCHAIN is rustup or debian, not ${WL_KERNEL_TOOLCHAIN:-}" ;;
esac
# HOME: unset or empty, it is left so; otherwise it must be an absolute path to a directory and
# is used resolved.
home_map=
if [ -n "${HOME:-}" ]; then
    check_path "HOME" "$HOME"
    case "$HOME" in /*) ;; *) fail "HOME $HOME: refused: not an absolute path" ;; esac
    [ -d "$HOME" ] || fail "HOME $HOME: refused: not a directory"
    resolve "HOME" "$HOME"
    HOME=$resolved
    [ "$HOME" = / ] || home_map=$HOME
fi
if [ "$rust_from" = rustup ]; then
    # env.sh puts the selected tool root first for C builds. This host kernel
    # mode has its own checked rustup toolchain: retain the caller's proxy,
    # skipping the tool-root wrapper and the selected root's packaged rustc.
    selected_root_physical=$(CDPATH= cd -P -- "$WL_TOOLROOT" && pwd -P && echo .) ||
        fail "the selected tool root $WL_TOOLROOT is not a folder"
    selected_root_physical=${selected_root_physical%?}; selected_root_physical=${selected_root_physical%?}
    rustup_proxy=
    old_ifs=$IFS
    IFS=:
    for path_dir in $kernel_caller_path; do
        case "$path_dir" in
        /*) ;;
        *) continue ;;
        esac
        if [ -x "$path_dir/rustc" ]; then
            candidate_real=$(readlink -f -- "$path_dir/rustc" && echo .) || continue
            candidate_real=${candidate_real%?}; candidate_real=${candidate_real%?}
            case "$candidate_real" in
            "$WL/tools/toolroot-bin"/*|"$selected_root_physical"/*) continue ;;
            esac
            rustup_proxy=$path_dir/rustc
            break
        fi
    done
    IFS=$old_ifs
    [ -n "$rustup_proxy" ] || fail "rustup's rustc: refused: no proxy outside the selected tool root on PATH"
    check_path "rustup's rustc" "$rustup_proxy"
    rust_make="RUSTC=$rustup_proxy HOSTRUSTC=$rustup_proxy"
    # The kernel's Rust toolchain is rustup's (kernel/base.env names it; rustup_proxy
    # is passed to Kbuild explicitly). The proxy takes its home from RUSTUP_HOME, else HOME/.rustup (with
    # HOME unset or empty, from the password database); it creates that home if it is missing, and
    # when the toolchain it is asked for (RUSTUP_TOOLCHAIN, which overrides every other choice) is
    # not installed there it downloads and installs it. So nothing runs rustc until it is certain the
    # proxy only has to run an installed toolchain: its home exists with its settings, and the
    # toolchain's rustc is there. RUSTUP_HOME and CARGO_HOME, when set, are used resolved.
    case "${RUSTUP_TOOLCHAIN:-}" in
    ''|-*|*/*|*[!$path_chars]*) fail "RUSTUP_TOOLCHAIN '${RUSTUP_TOOLCHAIN:-}': refused: not a toolchain name (kernel/base.env sets it)" ;;
    esac
    for var in RUSTUP_HOME CARGO_HOME; do
        eval "value=\${$var:-}"
        [ -n "$value" ] || continue
        check_path "$var" "$value"
        case "$value" in /*) ;; *) fail "$var $value: refused: not an absolute path" ;; esac
        [ -d "$value" ] || fail "$var $value: refused: not a directory (rustup would create it)"
        resolve "$var" "$value"
        eval "$var=\$resolved"
        export "$var"
    done
    if [ -n "${RUSTUP_HOME:-}" ]; then
        rustup_home=$RUSTUP_HOME
    elif [ -n "${HOME:-}" ]; then
        rustup_home=${HOME%/}/.rustup
    else
        fail "HOME is unset or empty and RUSTUP_HOME is not set: refused: rustup would choose a home of its own"
    fi
    [ -d "$rustup_home" ] && [ -f "$rustup_home/settings.toml" ] ||
        fail "rustup's home $rustup_home: refused: it does not exist or has no settings.toml, so rustc would create it and download a toolchain"
    # The proxy completes a toolchain name without a target with its default host triple: the one
    # settings.toml names (default_host_triple, a top-level key, before any [table]; TOML allows any
    # blanks around '=' and either quote), else the host it detects. That detection is read here
    # without running anything only where it is known: Linux on x86_64, whose triple is
    # x86_64-unknown-linux-gnu for the distribution's rustup this project uses. Elsewhere, with no
    # triple in the settings, the build is refused. An empty triple in quotes is not a triple: it is
    # refused, never taken as no triple named.
    host=$(awk '/^[[:space:]]*\[/ { exit }
        /^[[:space:]]*default_host_triple[[:space:]]*=/ {
            v = $0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]*(#.*)?$/, "", v)
            if (v ~ /^"[^"]+"$/ || v ~ /^\047[^\047]+\047$/) print substr(v, 2, length(v) - 2); else print "?"
            exit
        }' "$rustup_home/settings.toml") || fail "rustup's settings $rustup_home/settings.toml: cannot be read"
    case "$host" in
    '')
        if [ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ]; then
            host=x86_64-unknown-linux-gnu
        else
            fail "rustup's settings $rustup_home/settings.toml name no default_host_triple and this machine is not Linux on x86_64: refused: the host triple rustup would complete the toolchain name with is not known without running it"
        fi ;;
    -*|*[!$path_chars]*|*/*)
        fail "rustup's settings $rustup_home/settings.toml: refused: default_host_triple is not a plain triple in quotes" ;;
    esac
    # The toolchain rustup would run: RUSTUP_TOOLCHAIN with the host triple added, unless the name
    # already ends with it. It must be installed as rustup and its installer leave a release
    # toolchain: bin/rustc, the installer's records under lib/rustlib (rust-installer-version, the
    # components list naming rustc-<host>, and that component's manifest) and rustup's own
    # (multirust-channel-manifest.toml, multirust-config.toml). With any of them missing the
    # toolchain is not taken as installed and the build is refused, as rustup might install it
    # again in place.
    case "$RUSTUP_TOOLCHAIN" in
    *-"$host") name=$RUSTUP_TOOLCHAIN ;;
    *) name=$RUSTUP_TOOLCHAIN-$host ;;
    esac
    toolchain=$rustup_home/toolchains/$name
    rustlib=$toolchain/lib/rustlib
    [ -x "$toolchain/bin/rustc" ] ||
        fail "the Rust toolchain $name: refused: not installed in rustup's home $rustup_home, so rustc would download it"
    for record in rust-installer-version components "manifest-rustc-$host" \
            multirust-channel-manifest.toml multirust-config.toml; do
        [ -f "$rustlib/$record" ] && [ -s "$rustlib/$record" ] ||
            fail "the Rust toolchain $name: refused: lib/rustlib/$record is missing or empty, so rustup may not take it as installed and install it again"
    done
    grep -Fqx -- "rustc-$host" "$rustlib/components" ||
        fail "the Rust toolchain $name: refused: its lib/rustlib/components does not list rustc-$host"
    resolve "the Rust toolchain" "$toolchain"
    toolchain=$resolved
fi
# Is $1 one of the mapped directories or inside one? (The output does not exist yet.)
mapped_dirs="$home_map$nl$WL$nl$SRC"
inside_mapped() {
    while IFS= read -r dir; do
        [ -n "$dir" ] || continue
        case "$1" in "$dir"|"$dir"/*) return 0 ;; esac
    done <<EOF
$mapped_dirs
EOF
    return 1
}
# An external module (M=) must be an absolute path inside the checkout, the kernel tree or HOME
# (the one caller, tests/way-decide/build.sh, builds in its checkout's scratch, against an output
# its checkout configured). It is handed to make resolved, so Kbuild's $(realpath) of it is a
# path the maps name.
argc=$#
for arg in "$@"; do
    case "$arg" in
    M=*)
        module=${arg#M=}
        check_path "the external module M=" "$module"
        case "$module" in /*) ;; *) fail "the external module M=$module: refused: not an absolute path" ;; esac
        resolve "the external module M=" "$module"
        inside_mapped "$resolved" ||
            fail "the external module M=$module: refused: it lies outside the checkout, the kernel tree and HOME, which the prefix maps name"
        arg=M=$resolved ;;
    esac
    set -- "$@" "$arg"
done
shift "$argc"
# env_words <name>...: the names that are set, as name='value' words for env -i (by eval).
env_words() {
    words=
    for mk_name in "$@"; do
        eval "mk_set=\${$mk_name+set}"
        [ "$mk_set" = set ] || continue
        eval "mk_value=\$$mk_name"
        mk_value=$(printf '%s\n' "$mk_value" | sed "s/'/'\\\\''/g") || fail "cannot pass $mk_name to make"
        words="$words $mk_name='$mk_value'"
    done
}
# Kbuild compiles Rust's core library from the sysroot rustc reports (rust/Makefile,
# RUST_LIB_SRC) and its file names stay in the kernel (panic locations, debug data), spelled as
# reported. So the answer must be a resolved path, the toolchain found above, and inside a
# mapped directory (under HOME, for rustup's home). rustc is asked with the variables it reads
# from the environment make will have.
if [ "$rust_from" = rustup ]; then
    env_words PATH HOME LD_LIBRARY_PATH RUSTUP_TOOLCHAIN RUSTUP_HOME CARGO_HOME
    rust_sysroot=$(eval "exec env -i $words '$rustup_proxy' --print sysroot") || fail "rustc --print sysroot failed"
    resolve "the Rust sysroot" "$rust_sysroot"
    [ "$resolved" = "$rust_sysroot" ] ||
        fail "the Rust sysroot $rust_sysroot: refused: reported through a link or with '.' or '..' (it is $resolved), which no map names"
    [ "$rust_sysroot" = "$toolchain" ] ||
        fail "the Rust sysroot $rust_sysroot: refused: not the toolchain rustup's home holds ($toolchain)"
    inside_mapped "$rust_sysroot" ||
        fail "the Rust sysroot $rust_sysroot: refused: it lies outside HOME, the checkout and the kernel tree, so the paths of Rust's core library would stay in the kernel"
fi
# Nothing above wrote anything. Now the output is made, if it is new, and resolved once.
if [ -n "$out_create" ]; then
    mkdir -p -- "$out_path" || fail "the output $OUT: cannot be created"
fi
resolve "the output" "$out_path"
OUT=$resolved

# Kbuild's built-in prefix maps cover __FILE__, but not all C debug data or Rust diagnostics.
# Each directory is mapped, resolved, to its neutral prefix: in KCFLAGS (C), in KCPPFLAGS (the
# preprocessor and the assembler: Kbuild adds it to the flags of .S files too, and GCC hands the
# map to the assembler as --debug-prefix-map) and in KRUSTFLAGS (Rust). GCC and rustc apply the
# last map that matches, so the maps are given shortest directory first and the most specific
# one wins (the output inside the checkout maps to /build, not /waylinux/...).
map_list=
add_mapping() {
    [ "$1" != / ] || fail "$2: refused: the root directory cannot be mapped"
    map_list="$map_list${#1} $1=$2$nl"
}
[ -z "$home_map" ] || add_mapping "$home_map" /home/build
add_mapping "$WL" /waylinux
add_mapping "$OUT" /build
add_mapping "$SRC" /src
KCFLAGS=
KCPPFLAGS=
KRUSTFLAGS=
set -f
for mapping in $(printf '%s' "$map_list" | awk '!seen[$0]++' | LC_ALL=C sort -s -n -k1,1 | cut -d' ' -f2-); do
    KCFLAGS="${KCFLAGS:+$KCFLAGS }-ffile-prefix-map=$mapping"
    KCPPFLAGS="${KCPPFLAGS:+$KCPPFLAGS }-ffile-prefix-map=$mapping"
    KRUSTFLAGS="${KRUSTFLAGS:+$KRUSTFLAGS }--remap-path-prefix=$mapping"
done
set +f
# Debian's Rust library sources lie outside every directory above: Rust alone is told their name.
[ -z "$rust_lib_src" ] || KRUSTFLAGS="$KRUSTFLAGS --remap-path-prefix=$rust_lib_src=/rust/library"
KBUILD_BUILD_VERSION=1
if [ -e "$SRC/.git" ] &&
   KBUILD_BUILD_TIMESTAMP=$(git -C "$SRC" show -s --format=%cD HEAD 2>/dev/null) &&
   SOURCE_DATE_EPOCH=$(git -C "$SRC" show -s --format=%ct HEAD 2>/dev/null) &&
   [ -n "$KBUILD_BUILD_TIMESTAMP" ] && [ -n "$SOURCE_DATE_EPOCH" ]; then
    :
else
    SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0}
    KBUILD_BUILD_TIMESTAMP=$(date -u -d "@$SOURCE_DATE_EPOCH" '+%a, %d %b %Y %H:%M:%S +0000')
fi
export KCFLAGS KCPPFLAGS KRUSTFLAGS KBUILD_BUILD_VERSION KBUILD_BUILD_TIMESTAMP SOURCE_DATE_EPOCH

# Every make this script runs, and merge_config.sh, gets an environment built here and nothing
# else: env -i with the variables named below, each with the value it has at this point (the
# ones set above included); a name that is unset is left out. Nothing else inherited reaches
# Kbuild (KBUILD_EXTMOD, CONFIG_ for merge_config.sh, an outer make's MAKEFLAGS or MAKEFILES,
# and the rest). The list is in kernel/README.md too.
#   PATH HOME TMPDIR LANG LC_ALL        the tools, rustup's home, scratch files, the locale
#   LD_LIBRARY_PATH C_INCLUDE_PATH LIBRARY_PATH PKG_CONFIG_PATH M4 BISON_PKGDATADIR
#   LIBCLANG_PATH RUSTUP_TOOLCHAIN RUSTUP_HOME CARGO_HOME     the toolchain (env.sh, base.env)
#   KBUILD_BUILD_USER KBUILD_BUILD_HOST KBUILD_BUILD_VERSION KBUILD_BUILD_TIMESTAMP
#   SOURCE_DATE_EPOCH KCFLAGS KCPPFLAGS KRUSTFLAGS            identity and reproducibility, above
env_words PATH HOME TMPDIR LANG LC_ALL LD_LIBRARY_PATH C_INCLUDE_PATH LIBRARY_PATH \
        PKG_CONFIG_PATH M4 BISON_PKGDATADIR LIBCLANG_PATH RUSTUP_TOOLCHAIN RUSTUP_HOME CARGO_HOME \
        KBUILD_BUILD_USER KBUILD_BUILD_HOST KBUILD_BUILD_VERSION KBUILD_BUILD_TIMESTAMP \
        SOURCE_DATE_EPOCH KCFLAGS KCPPFLAGS KRUSTFLAGS
make_env=$words

# One of two build slots, held until this script exits.
mkdir -p "$WL/local/locks"
exec 9>"$WL/local/locks/build.0"
if ! flock -n 9; then
    exec 9>"$WL/local/locks/build.1"
    if ! flock -n 9; then
        echo "build-kernel: two builds are already running; waiting for a slot" >&2
        flock 9
    fi
fi

# Keep the build inside limits on the shared host. Every make and merge_config.sh this script
# runs goes through here, with the environment built above and nothing else.
bounded() {
    eval "set -- env -i $make_env \"\$@\""
    if command -v systemd-run >/dev/null 2>&1 && systemd-run --user --scope --quiet true 2>/dev/null; then
        systemd-run --user --scope --quiet \
            -p MemoryMax="${WL_BUILD_MEMORY:-24G}" -p CPUQuota="$((JOBS * 100))%" \
            nice -n 10 "$@"
    else
        nice -n 10 "$@"
    fi
}
# Linux's out-of-tree Makefile adds --remap-path-scope=macro when rustc accepts it (1.96+),
# limiting every --remap-path-prefix in KRUSTFLAGS to macros and leaving raw paths in Rust
# DWARF (.debug_line, .debug_str); rustc rejects a duplicate --remap-path-scope. Strip only
# Kbuild's macro-only scope from inherited KBUILD_RUSTFLAGS in recursive sub-makes without
# overriding Makefile rustflags-remove-y assignments or other scopes (no-op on older rustc).
# shellcheck disable=SC2086,SC2016  # rust_make: words of checked paths, empty for rustup; --eval: Make expression
kmake() { bounded make -C "$SRC" O="$OUT" $rust_make '--eval=KBUILD_RUSTFLAGS:=$(filter-out --remap-path-scope=macro,$(KBUILD_RUSTFLAGS))' "$@"; }

# Resolves the configuration of output directory $1 from the fragments that follow, the way
# every output here is configured: the x86_64 defconfig with kvm_guest.config, the fragments
# merged over it, then olddefconfig. Each step is tested; a failure names it.
resolve_into() {
    rdir=$1
    shift
    if ! bounded make -C "$SRC" O="$rdir" $rust_make defconfig kvm_guest.config >/dev/null; then
        echo "build-kernel: resolving the configuration in $rdir: defconfig kvm_guest.config failed" >&2
        return 1
    fi
    if ! (cd "$rdir" && bounded "$SRC/scripts/kconfig/merge_config.sh" -m -O "$rdir" "$rdir/.config" "$@" >/dev/null); then
        echo "build-kernel: resolving the configuration in $rdir: merging the fragments failed" >&2
        return 1
    fi
    if ! bounded make -C "$SRC" O="$rdir" $rust_make olddefconfig >/dev/null; then
        echo "build-kernel: resolving the configuration in $rdir: olddefconfig failed" >&2
        return 1
    fi
    return 0
}

# Succeeds only when file $1 is a configuration Kconfig wrote: present, not empty, Kconfig's
# header at its top and at least one option. $2 names it in the refusal.
is_resolution() {
    if [ ! -f "$1" ] || [ ! -s "$1" ]; then
        echo "build-kernel: $2 left no configuration ($1 is missing or empty)" >&2
        return 1
    fi
    if ! res=$(awk 'NR == 2 && $0 == "# Automatically generated file; DO NOT EDIT." { a = 1 }
                    NR == 3 && /^# Linux\/.* Kernel Configuration$/ { b = 1 }
                    /^CONFIG_[A-Z0-9_]+=/ { n++ }
                    END { if (a && b && n > 0) print "resolution " n }' "$1"); then
        echo "build-kernel: $2: $1 could not be read" >&2
        return 1
    fi
    case "$res" in
    "resolution "*) return 0 ;;
    esac
    echo "build-kernel: $2: $1 is not a configuration Kconfig wrote (no Kconfig header or no option)" >&2
    return 1
}

# The positional parameters belong to this helper, leaving validate's make targets intact.
check_product_config() {
    set -- $test_fragments
    if [ "$#" -gt 0 ]; then
        python3 "$WL/tools/product-kernel.py" --check-config "$OUT/.config" 'build-kernel' \
            --allow-fragments "$@" >&2
    else
        python3 "$WL/tools/product-kernel.py" --check-config "$OUT/.config" 'build-kernel' >&2
    fi
}

stale=0
[ -f "$OUT/.config" ] || stale=1
fragment_set=$(printf '%s\n' $FRAGMENTS)
if [ ! -f "$OUT/.way-fragments" ] ||
   [ "$(cat "$OUT/.way-fragments")" != "$fragment_set" ]; then
    stale=1
fi
for fragment in $FRAGMENTS; do
    [ "$stale" -eq 0 ] && [ "$fragment" -nt "$OUT/.config" ] && stale=1
done
# shellcheck disable=SC2086
if [ "$stale" -eq 1 ]; then
    resolve_into "$OUT" $FRAGMENTS || fail "the configuration of $OUT could not be resolved"
fi

kmake rustavailable || fail "the Rust toolchain is not usable for this kernel tree"

# The configuration is validated before the final make and, if make changed it, again after it.
# Nothing here relies on the shell's exit-on-error, which is off inside a function called in a
# test: every command is tested where it runs, each check prints a verdict line of its own that
# is required below, and a check that read nothing is a failure, not a pass.
# validate returns 0 when every check passed, 3 when the only failure is that the output's
# configuration is no longer what its fragments resolve to (the kernel tree or the toolchain
# changed since it was configured), and 1 otherwise.
validate() {
mismatch=0
for fragment in $FRAGMENTS; do
    if [ ! -r "$fragment" ]; then
        echo "build-kernel: cannot read configuration fragment $fragment" >&2
        return 1
    fi
done
is_resolution "$OUT/.config" "the configuration of $OUT" || return 1

# What the fragments ask for, in their order. A fragment may change a value an earlier one set
# (turn it off, y to m, another number) only on purpose: the line directly above the change
# must be "# override: <why>". Any other change fails the build, naming the option and both
# fragments, so a stray "is not set" cannot quietly remove what way-hardening.config asks for.
# An override line that changes nothing fails too. Naming an option again with the same value
# is no change. With the overrides checked, the last fragment to name an option decides, and
# the configuration must hold every last value: nothing lost to a dependency or a conflict,
# nothing turned off brought back by a select or a default. Values are compared as text
# (kernel/README.md); a lost value names what .config holds. The list of last values is kept
# for the dependant check, with a closing line that says how many it holds.
wanted=$OUT/.way-wanted.$$
# shellcheck disable=SC2086
if ! guard=$(awk -v cfg="$OUT/.config" -v wanted="$wanted" '
function err(msg) { print "build-kernel: " msg > "/dev/stderr"; bad = 1 }
function show(v) { return v == "is not set" ? "off" : v }
function dangling() {
    if (marker != "") err(name ":" mline ": an override line must be directly above the option it overrides")
}
FILENAME == cfg {
    if ($0 ~ /^CONFIG_[A-Z0-9_]+=/) {
        o = $0; sub(/=.*/, "", o); have[o] = substr($0, length(o) + 2); ncfg++
    }
    next
}
FNR == 1 { dangling(); marker = ""; name = FILENAME; sub(/.*\//, "", name); nfiles++ }
{
    opt = ""
    if ($0 ~ /^CONFIG_[A-Z0-9_]+=/) {
        opt = $0; sub(/=.*/, "", opt); val = substr($0, length(opt) + 2)
    } else if ($0 ~ /^# CONFIG_[A-Z0-9_]+ is not set$/) {
        opt = $2; val = "is not set"
    } else if ($0 ~ /^# override:/) {
        reason = $0; sub(/^# override:[ \t]*/, "", reason)
        if (reason == "") err(name ":" FNR ": an override line must say why (# override: <why>)")
        if (marker != "") err(name ":" FNR ": two override lines in a row")
        marker = "yes"; mline = FNR; next
    } else {
        dangling(); marker = ""; next
    }
    if (opt in value) {
        if (value[opt] != val && marker == "")
            err(name " changes " opt " from " show(value[opt]) " (set by " from[opt] ") to " show(val) \
                " without an override line")
        if (value[opt] == val && marker != "")
            err(name ":" mline ": the override of " opt " changes nothing (" from[opt] " sets the same)")
    } else {
        if (marker != "") err(name ":" mline ": the override of " opt " overrides nothing (no earlier fragment sets it)")
        nopt++
    }
    if (marker != "" && reason ~ /^product-test-allow /) {
        allowed = reason
        sub(/^product-test-allow /, "", allowed)
        sub(/:.*/, "", allowed)
        if (allowed != opt || (val != "y" && val != "m"))
            err(name ":" mline ": product-test-allow must name the enabled option " opt)
    }
    value[opt] = val; from[opt] = name; marker = ""
}
END {
    dangling()
    if (ncfg == 0) err("read no option from " cfg)
    if (nopt == 0) err("read no option from the fragments")
    n = 0
    for (o in value) {
        v = value[o]
        if (v == "is not set") {
            if ((o in have) && have[o] != "")
                err("configuration turned on " o "=" have[o] ", which " from[o] " turns off")
        } else if (!(o in have) || have[o] != v) {
            err("configuration lost " o "=" v " (from " from[o] ")" \
                ((o in have) ? "; the configuration has " o "=" have[o] : ""))
        }
        printf "%s\t%s\t%s\n", o, v, from[o] > wanted
        n++
    }
    printf "#done %d\n", n > wanted
    close(wanted)
    if (!bad && n == nopt) print "guard pass " n
}' $FRAGMENTS "$OUT/.config"); then
    rm -f "$wanted"
    return 1
fi
case "$guard" in
"guard pass "*) ;;
*) echo "build-kernel: the fragment check did not complete" >&2; rm -f "$wanted"; return 1 ;;
esac
product_seen=
test_fragments=
for fragment in $FRAGMENTS; do
    if [ "$fragment" -ef "$WL/kernel/configs/way-product.config" ]; then
        product_seen=yes
        test_fragments=
    elif [ -n "$product_seen" ]; then
        test_fragments="${test_fragments:+$test_fragments }$fragment"
    fi
done
if [ -n "$product_seen" ]; then
    if ! check_product_config; then
        rm -f "$wanted"
        return 1
    fi
fi

# way-hardening.config names every symbol whose value its requests change (Kconfig defaults,
# selects, and symbols that appear or vanish with them), so the check above holds each one and a
# later fragment changes one only with an override line. This keeps that list whole: the
# variant is resolved again in two scratch directories, with and without the fragment, and a
# symbol whose value differs but that the fragment does not name fails the build (a rebase that
# adds a dependant, say). Before comparing anything it establishes that both resolutions
# happened: each step succeeded, each left a configuration Kconfig wrote, the one with the
# fragment holds every last value the fragments ask for and is byte for byte the output's own
# configuration (the same inputs, resolved again). It runs on every call but one: a build of
# external modules (M=) on an output this call did not configure skips it, since nothing it
# checks has changed and such builds run often and side by side. It runs again, with the rest
# of the validation, if the final make changed .config.
hard=
rest=
for fragment in $FRAGMENTS; do
    case "$fragment" in
    */way-hardening.config) hard=$fragment ;;
    *) rest="$rest $fragment" ;;
    esac
done
skip=
[ -n "$hard" ] || skip="no way-hardening.config among the fragments"
if [ -z "$skip" ] && [ "$stale" -eq 0 ]; then
    for arg in "$@"; do case "$arg" in M=*) skip="an external module build on an output this call did not configure" ;; esac; done
fi
if [ -n "$skip" ]; then
    rm -f "$wanted" || return 1
    echo "build-kernel: validated ${guard#guard pass } fragment options; dependant check skipped: $skip" >&2
    return 0
fi
check=$OUT/.way-hardening-check.$$
if ! rm -rf "$check" || ! mkdir -p "$check/with" "$check/without"; then
    echo "build-kernel: cannot make the scratch directories $check" >&2
    rm -f "$wanted"
    return 1
fi
# shellcheck disable=SC2086
if ! resolve_into "$check/with" $FRAGMENTS || ! resolve_into "$check/without" $rest ||
   ! is_resolution "$check/with/.config" "the scratch resolution with way-hardening.config" ||
   ! is_resolution "$check/without/.config" "the scratch resolution without way-hardening.config"; then
    rm -rf "$check" "$wanted"
    return 1
fi
if ! dep=$(awk -v hard="$hard" -v wantedf="$wanted" -v with="$check/with/.config" \
        -v without="$check/without/.config" '
function parse(line) {
    popt = ""
    if (line ~ /^CONFIG_[A-Z0-9_]+=/) { popt = line; sub(/=.*/, "", popt); pval = substr(line, length(popt) + 2) }
    else if (line ~ /^# CONFIG_[A-Z0-9_]+ is not set$/) { split(line, w, " "); popt = w[2]; pval = "n" }
    return popt != ""
}
FILENAME == hard { if (parse($0)) { named[popt] = 1; nnamed++ } next }
FILENAME == wantedf {
    if ($0 ~ /^#done /) { wdone = $2; next }
    split($0, w, "\t"); want[w[1]] = w[2]; nwant++; next
}
FILENAME == with { if (parse($0)) { W[popt] = pval; nw++ } next }
FILENAME == without { if (parse($0)) { O[popt] = pval; no++ } next }
END {
    if (nnamed == 0 || nw == 0 || no == 0 || wdone == "" || nwant != wdone + 0) {
        print "incomplete named=" nnamed " with=" nw " without=" no " wanted=" nwant "/" wdone
        exit
    }
    for (o in want) {
        v = want[o]
        if (v == "is not set") { if ((o in W) && W[o] != "n") { print "lacks " o "=n"; bad = 1 } }
        else if (!(o in W) || W[o] != v) { print "lacks " o "=" v; bad = 1 }
    }
    for (o in W) if (!(o in O) || O[o] != W[o]) changed[o] = 1
    for (o in O) if (!(o in W)) changed[o] = 1
    for (o in changed) if (!(o in named)) { print "unnamed " o; bad = 1 }
    print "verdict " (bad ? "fail" : "pass") " with=" nw " without=" no " named=" nnamed
}' "$hard" "$wanted" "$check/with/.config" "$check/without/.config"); then
    echo "build-kernel: the dependant comparison could not run" >&2
    rm -rf "$check" "$wanted"
    return 1
fi
if cmp -s "$check/with/.config" "$OUT/.config"; then same=0; else same=$?; fi
rm -rf "$check" "$wanted" || { echo "build-kernel: cannot remove $check" >&2; return 1; }
bad=0
lacks=$(printf '%s\n' "$dep" | sed -n 's/^lacks //p' | tr '\n' ' ')
unnamed=$(printf '%s\n' "$dep" | sed -n 's/^unnamed //p' | tr '\n' ' ')
verdict=$(printf '%s\n' "$dep" | sed -n 's/^verdict //p')
if [ -n "$lacks" ]; then
    echo "build-kernel: the scratch resolution with way-hardening.config lacks what the fragments ask for: $lacks" >&2
    bad=1
fi
if [ -n "$unnamed" ]; then
    echo "build-kernel: way-hardening.config changes these symbols without naming them: $unnamed" >&2
    bad=1
fi
case "$verdict" in
pass*) ;;
fail*) bad=1 ;;
*) echo "build-kernel: the dependant comparison did not complete (${dep:-no output})" >&2; return 1 ;;
esac
[ "$bad" -eq 0 ] || return 1
case "$same" in
0) ;;
1) echo "build-kernel: the output's configuration is not what its fragments resolve to in this tree now" >&2
   mismatch=1
   return 3 ;;
*) echo "build-kernel: cannot compare $OUT/.config with its scratch resolution" >&2; return 1 ;;
esac
echo "build-kernel: validated ${guard#guard pass } fragment options; dependants checked ($verdict)" >&2
return 0
}

configured=$stale
if validate "$@"; then
    :
else
    rc=$?
    if [ "$rc" -eq 3 ] && [ "$configured" -eq 0 ]; then
        # An output configured before the kernel tree or the toolchain changed: configured
        # afresh, as a new output would be, and validated again from the start.
        echo "build-kernel: configuring $OUT afresh" >&2
        stale=1
        configured=1
        # shellcheck disable=SC2086
        resolve_into "$OUT" $FRAGMENTS || fail "the configuration of $OUT could not be resolved"
        validate "$@" || fail "the final configuration does not match its fragments"
    else
        fail "the final configuration does not match its fragments"
    fi
fi
# Written only when it changes, through a name of this call's own: builds of external
# modules (M=) may run side by side on one output (tools/kernel-variant.sh --make).
if [ ! -f "$OUT/.way-fragments" ] || [ "$(cat "$OUT/.way-fragments")" != "$fragment_set" ]; then
    printf '%s\n' "$fragment_set" > "$OUT/.way-fragments.new.$$" ||
        fail "cannot write $OUT/.way-fragments"
    mv "$OUT/.way-fragments.new.$$" "$OUT/.way-fragments" || fail "cannot write $OUT/.way-fragments"
fi

build_ext=
if [ $# -eq 0 ]; then
    set -- bzImage modules
    build_ext=yes
elif [ -n "$ext_modules" ]; then
    fail "WL_KERNEL_MODULES is built with the default targets only, not with make arguments ($*)"
fi
# A successful exit means the output holds the validated configuration. If the final make
# changed .config (Kbuild's own syncconfig, or anything not foreseen above), the symbols that
# changed are named and the whole validation runs again on the new file, the hardening
# dependant check included; the build fails unless it passes, and the output is not configured
# afresh behind make's back.
validated=$OUT/.way-validated.$$
trap 'rm -f "$validated"' EXIT
cp "$OUT/.config" "$validated" || fail "cannot keep a copy of the validated configuration"
kmake -j"$JOBS" "$@" || fail "make $* failed"
[ -f "$OUT/.config" ] || fail "make removed the validated configuration"
if cmp -s "$validated" "$OUT/.config"; then same=0; else same=$?; fi
case "$same" in
0) ;;
1) changed=$(awk 'function key(l) { if (l ~ /^CONFIG_[A-Z0-9_]+=/) { sub(/=.*/, "", l); return l }
                                    if (l ~ /^# CONFIG_[A-Z0-9_]+ is not set$/) { split(l, w, " "); return w[2] }
                                    return "" }
                  FNR == NR { k = key($0); if (k != "") a[k] = $0; next }
                  { k = key($0); if (k != "") { b[k] = $0; if (a[k] != $0) c[k] = 1 } }
                  END { for (k in a) if (!(k in b)) c[k] = 1; for (k in c) printf "%s ", k }' \
            "$validated" "$OUT/.config") || changed="(could not be listed)"
   echo "build-kernel: make changed the validated configuration (${changed:-no symbol, only its text}); validating it again" >&2
   stale=1
   validate "$@" || fail "the configuration make left does not match its fragments" ;;
*) fail "cannot compare $OUT/.config with the validated configuration" ;;
esac
# The external modules, against the kernel just built: each folder's files copied into a fresh
# extmod/<folder> of the output (inside the output, which the path maps name), built there.
if [ -n "$build_ext" ] && [ -n "$ext_modules" ]; then
    set -f
    for dir in $ext_dirs; do
        rel=${dir#"$WL"/}
        dest=$OUT/extmod/$rel
        case "$dest" in "$OUT"/extmod/?*) ;; *) fail "external module folder $rel: no place in the output" ;; esac
        rm -rf -- "$dest" || fail "cannot clear $dest"
        mkdir -p -- "$dest" || fail "cannot make $dest"
        # Its files as the guest path selects them: the tracked files at its top level (in the
        # builder guest, whose staged checkout is no git checkout, the files staged there, which
        # are exactly those); a link or any other non-regular file is refused, never followed.
        if git -C "$WL" rev-parse --is-inside-work-tree > /dev/null 2>&1; then
            names=$(git -C "$WL" ls-files -- "$rel" | awk -v d="$rel/" 'index($0, d) == 1 { r = substr($0, length(d) + 1); if (r !~ /\//) print r }')
        else
            names=$(cd "$dir" && find . -mindepth 1 -maxdepth 1 ! -type d | sed 's@^\./@@')
        fi
        [ -n "$names" ] || fail "external module folder $rel: no file to build"
        for name in $names; do
            [ ! -L "$dir/$name" ] && [ -f "$dir/$name" ] ||
                fail "external module folder $rel: $name is not a regular file: refused"
            cp -p -- "$dir/$name" "$dest/" || fail "cannot copy $rel/$name"
        done
        kmake -j"$JOBS" M="$dest" modules || fail "the external module $rel did not build"
        echo "build-kernel: built the external module $rel into $dest" >&2
    done
    set +f
fi
echo "build-kernel: done: $OUT"

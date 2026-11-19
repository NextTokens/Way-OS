#!/bin/sh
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
set -eu

WL=$(cd "$(dirname "$0")/.." && pwd)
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

fail() { echo "build-kernel: $*" >&2; exit 1; }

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
[ -f "$SRC/Makefile" ] || fail "no kernel tree at $SRC (run tools/fetch-kernel.sh)"
mkdir -p "$OUT"
# Kbuild compiles under resolved paths: the source tree is $(realpath) of the directory make
# enters with -C, the output is $(realpath) of O=, and the compilers take the working
# directory from getcwd(). A tree or an output reached through a symbolic link is therefore
# compiled under the link's target. So both are resolved once, here, and make is given only
# the resolved form; the form they were given in is kept for the prefix maps below.
SRC_GIVEN=$(cd "$SRC" && pwd) && SRC=$(cd "$SRC" && pwd -P) || fail "cannot resolve the kernel tree $SRC"
OUT_GIVEN=$(cd "$OUT" && pwd) && OUT=$(cd "$OUT" && pwd -P) || fail "cannot resolve the output $OUT"
for fragment in $FRAGMENTS; do
    [ -f "$fragment" ] || fail "no configuration fragment $fragment"
done

# Kbuild's built-in prefix maps cover __FILE__, but not all C debug data or Rust diagnostics.
# Each directory below is mapped to its neutral prefix in every spelling a compiler can see:
# the one it was given in and its resolved one (pwd -P: what realpath and getcwd() return, one
# string per directory). Make is given only resolved paths and its environment is built from
# scratch (no PWD), so no other spelling reaches a compiler. The maps go to C (KCFLAGS), to the
# preprocessor and the assembler (KCPPFLAGS: Kbuild uses it for .S files too, and GCC passes
# the map to the assembler) and to Rust (KRUSTFLAGS). GCC and rustc apply the last map that
# matches, so the maps are given shortest directory first and the most specific one wins.
map_list=
add_mapping() {
    for spelling in "$1" "$(cd "$1" 2>/dev/null && pwd -P)"; do
        case "$spelling" in
        ''|/) continue ;;
        *[[:space:]=]*) fail "cannot map $spelling to $2: a path with a blank or '=' cannot be named in a prefix map" ;;
        esac
        map_list="$map_list${#spelling} $spelling=$2
"
    done
}
if [ -n "${HOME:-}" ] && [ "$HOME" != / ]; then
    add_mapping "$HOME" /home/build
fi
add_mapping "$WL" /waylinux
add_mapping "$OUT_GIVEN" /build
add_mapping "$SRC_GIVEN" /src
set -f
for mapping in $(printf '%s' "$map_list" | awk '!seen[$0]++' | LC_ALL=C sort -s -n -k1,1 | cut -d' ' -f2-); do
    KCFLAGS="${KCFLAGS:-} -ffile-prefix-map=$mapping"
    KCPPFLAGS="${KCPPFLAGS:-} -ffile-prefix-map=$mapping"
    KRUSTFLAGS="${KRUSTFLAGS:-} --remap-path-prefix=$mapping"
done
set +f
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
make_env=
for mk_name in PATH HOME TMPDIR LANG LC_ALL LD_LIBRARY_PATH C_INCLUDE_PATH LIBRARY_PATH \
        PKG_CONFIG_PATH M4 BISON_PKGDATADIR LIBCLANG_PATH RUSTUP_TOOLCHAIN RUSTUP_HOME CARGO_HOME \
        KBUILD_BUILD_USER KBUILD_BUILD_HOST KBUILD_BUILD_VERSION KBUILD_BUILD_TIMESTAMP \
        SOURCE_DATE_EPOCH KCFLAGS KCPPFLAGS KRUSTFLAGS; do
    eval "mk_set=\${$mk_name+set}"
    [ "$mk_set" = set ] || continue
    eval "mk_value=\$$mk_name"
    mk_value=$(printf '%s\n' "$mk_value" | sed "s/'/'\\\\''/g") || fail "cannot pass $mk_name to make"
    make_env="$make_env $mk_name='$mk_value'"
done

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
kmake() { bounded make -C "$SRC" O="$OUT" "$@"; }

# Resolves the configuration of output directory $1 from the fragments that follow, the way
# every output here is configured: the x86_64 defconfig with kvm_guest.config, the fragments
# merged over it, then olddefconfig. Each step is tested; a failure names it.
resolve_into() {
    rdir=$1
    shift
    if ! bounded make -C "$SRC" O="$rdir" defconfig kvm_guest.config >/dev/null; then
        echo "build-kernel: resolving the configuration in $rdir: defconfig kvm_guest.config failed" >&2
        return 1
    fi
    if ! (cd "$rdir" && bounded "$SRC/scripts/kconfig/merge_config.sh" -m -O "$rdir" "$rdir/.config" "$@" >/dev/null); then
        echo "build-kernel: resolving the configuration in $rdir: merging the fragments failed" >&2
        return 1
    fi
    if ! bounded make -C "$SRC" O="$rdir" olddefconfig >/dev/null; then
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

if [ $# -eq 0 ]; then
    set -- bzImage modules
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
echo "build-kernel: done: $OUT"

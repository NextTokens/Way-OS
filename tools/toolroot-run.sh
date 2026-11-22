# SPDX-License-Identifier: GPL-3.0-or-later
# How a host program of the tool root's [host-run] section runs on this machine: through its
# OWN Debian loader and C library, never the machine's. Sourced by the wrappers in
# tools/toolroot-bin/ after toolroot_select (tools/toolroot-select.sh); not run.
#
# toolroot_run <package> <program inside <root>/host-run> <argv0> [args...]
#   Execs <root>/host-run/usr/lib64/ld-linux-x86-64.so.2 (libc6 of the [host-run] section) with
#     --inhibit-cache            the machine's /etc/ld.so.cache is never read
#     --library-path <folders>   the section's library folders, and only those
#     --argv0 <argv0>            the name the program sees as argv[0]
#   on the program. Before anything runs: the section's MANIFEST lists <package> and libc6,
#   and the loader, the program and the library folder resolve PHYSICALLY inside the selected
#   tool root. LD_PRELOAD and LD_AUDIT are refused (they would load the machine's files into
#   the program); LD_LIBRARY_PATH is not read by the program (--library-path replaces it) but
#   stays in the environment for what the program starts.
#   Extra library folders inside <root>/host-run: TOOLROOT_RUN_LIBS (':'-separated, relative
#   to <root>/host-run), set by the wrapper.
# toolroot_run_resolve <package> <program inside <root>/host-run>
#   Prints the program file (the checks above), and nothing else.
# toolroot_run_list <package> <program inside <root>/host-run>
#   Prints what the loader would load for the program (ld.so --list), one line per library.
#
# The C library's data folders (character set modules, locales) are the section's too:
# GCONV_PATH and LOCPATH are set to <root>/host-run's folders for the program unless
# TOOLROOT_RUN_KEEP_DATA_ENV=1 (python3: what it starts must not inherit a Debian GCONV_PATH).

toolroot_run_fail() {
    echo "toolroot-run: $*" >&2
    exit 1
}

toolroot_run_inside() { # <path> <what> <realpath mode>
    toolroot_run_resolved=$(realpath "$3" -- "$1" 2>/dev/null) ||
        toolroot_run_fail "the selected tool root $WL_TOOLROOT_SELECTED has no $2 ($1): run sh tools/fetch-toolroot.sh"
    case "$toolroot_run_resolved" in
        "$WL_TOOLROOT_SELECTED"/host-run/*) printf '%s\n' "$toolroot_run_resolved" ;;
        *) toolroot_run_fail "the $2 $1 resolves to $toolroot_run_resolved, outside $WL_TOOLROOT_SELECTED/host-run: refused" ;;
    esac
}

# Shell builtins only (a caller's PATH may be a test's short list of programs).
toolroot_run_listed() { # <package>: is it a line of host-run/MANIFEST?
    [ -f "$WL_TOOLROOT_SELECTED/host-run/MANIFEST" ] || return 1
    while read -r toolroot_run_name _rest; do
        [ "$toolroot_run_name" != "$1" ] || return 0
    done < "$WL_TOOLROOT_SELECTED/host-run/MANIFEST"
    return 1
}

toolroot_run_prepare() { # <package> <program>
    toolroot_run_root=$WL_TOOLROOT_SELECTED/host-run
    for toolroot_run_pkg in libc6 "$1"; do
        toolroot_run_listed "$toolroot_run_pkg" ||
            toolroot_run_fail "the selected tool root $WL_TOOLROOT_SELECTED lists no $toolroot_run_pkg in host-run/MANIFEST: run sh tools/fetch-toolroot.sh"
    done
    toolroot_run_program=$(toolroot_run_inside "$toolroot_run_root/$2" "$1 program" -e) || exit 1
    [ -f "$toolroot_run_program" ] && [ -x "$toolroot_run_program" ] ||
        toolroot_run_fail "$toolroot_run_program is not a program"
    toolroot_run_loader=$(toolroot_run_inside "$toolroot_run_root/usr/lib64/ld-linux-x86-64.so.2" "Debian loader" -e) || exit 1
    toolroot_run_libs=$(toolroot_run_inside "$toolroot_run_root/usr/lib/x86_64-linux-gnu" "library folder" -e) || exit 1
    toolroot_run_rest=${TOOLROOT_RUN_LIBS:-}
    while [ -n "$toolroot_run_rest" ]; do
        toolroot_run_one=${toolroot_run_rest%%:*}
        case "$toolroot_run_rest" in *:*) toolroot_run_rest=${toolroot_run_rest#*:} ;; *) toolroot_run_rest= ;; esac
        [ -n "$toolroot_run_one" ] || continue
        toolroot_run_one=$(toolroot_run_inside "$toolroot_run_root/$toolroot_run_one" "library folder" -e) || exit 1
        toolroot_run_libs=$toolroot_run_libs:$toolroot_run_one
    done
}

toolroot_run_resolve() {
    toolroot_run_prepare "$1" "$2"
    printf '%s\n' "$toolroot_run_program"
}

toolroot_run_list() {
    toolroot_run_prepare "$1" "$2"
    exec "$toolroot_run_loader" --inhibit-cache --library-path "$toolroot_run_libs" --list "$toolroot_run_program"
}

toolroot_run() {
    toolroot_run_prepare "$1" "$2"
    toolroot_run_argv0=$3
    shift 3
    [ -z "${LD_PRELOAD:-}" ] || toolroot_run_fail "LD_PRELOAD is set ($LD_PRELOAD): it would load another C library's files into $toolroot_run_program; refused"
    [ -z "${LD_AUDIT:-}" ] || toolroot_run_fail "LD_AUDIT is set: refused"
    if [ "${TOOLROOT_RUN_KEEP_DATA_ENV:-}" != 1 ]; then
        GCONV_PATH=$toolroot_run_root/usr/lib/x86_64-linux-gnu/gconv
        LOCPATH=$toolroot_run_root/usr/lib/locale
        export GCONV_PATH LOCPATH
    fi
    exec "$toolroot_run_loader" --inhibit-cache --library-path "$toolroot_run_libs" \
        --argv0 "$toolroot_run_argv0" "$toolroot_run_program" "$@"
}

# SPDX-License-Identifier: GPL-3.0-or-later
# How a host program of the tool root's [host-run] section runs on this machine: through its
# OWN Debian loader and C library, never the machine's, and failing closed: anything the
# program would load from outside the section is refused before it runs. Sourced by the
# wrappers in tools/toolroot-bin/ after toolroot_select (tools/toolroot-select.sh); not run.
# Shell builtins only (a caller's PATH may be a test's short list of programs), but for the
# machine's /usr/bin/readlink, by its absolute path, to read a symbolic link.
#
# toolroot_run <package> <program inside <root>/host-run> <argv0> [args...]
#   Execs <root>/host-run/usr/lib64/ld-linux-x86-64.so.2 (libc6 of the [host-run] section) with
#     --inhibit-cache            the machine's /etc/ld.so.cache is never read
#     --library-path <folders>   the section's library folders, and only those
#     --argv0 <argv0>            the name the program sees as argv[0]
#   on the program. Before anything runs:
#   - the section's MANIFEST lists <package> and libc6, and the loader, the program and the
#     library folders resolve PHYSICALLY inside the selected tool root;
#   - the loader's own list of what the program loads (ld.so --list, with the same
#     --inhibit-cache and --library-path) names only files inside <root>/host-run and nothing
#     "not found": the loader still searches the machine's /lib and /usr/lib for a library
#     missing from --library-path, so a section without one of the program's libraries is
#     refused here instead of loading the machine's copy;
#   - LD_PRELOAD and LD_AUDIT are refused (they would load other files into the program).
#   LD_LIBRARY_PATH is not read by the program (--library-path replaces it) but stays in the
#   environment for what the program starts.
#   Extra library folders inside <root>/host-run: TOOLROOT_RUN_LIBS (':'-separated, relative
#   to <root>/host-run), set by the wrapper.
#   The section: toolroot_run_section, host-run when this file is sourced (never taken from the
#   environment); a wrapper sets it after sourcing. The one other value is guest, the guest
#   runtime (<root>/guest, with its own libc6 and loader), for a guest program a host script
#   also starts on this machine (tools/toolroot-bin/swtpm): every rule above then holds for
#   <root>/guest and its MANIFEST in place of <root>/host-run.
# toolroot_run_resolve <package> <program inside <root>/host-run>
#   Prints the program file (the checks above), and nothing else.
# toolroot_run_list <package> <program inside <root>/host-run>
#   Prints what the loader would load for the program (ld.so --list), one line per library.
# toolroot_run_inside <path> <what> [-d|-f]
#   Prints <path> by its physical path when that lies inside <root>/host-run (and is a folder,
#   -d, or a regular file, -f); fails with a line otherwise.
# toolroot_run_physical <path>
#   Prints the physical path of an existing <path> (links followed); status 1 otherwise.
#
# The C library's data folders (character set modules, locales) are the section's too:
# GCONV_PATH and LOCPATH are set to <root>/host-run's folders for the program unless
# TOOLROOT_RUN_KEEP_DATA_ENV=1 (python3: what it starts must not inherit a Debian GCONV_PATH).
# What the program loads at run time by dlopen (QEMU's modules) is the wrapper's to keep
# inside the section (tools/toolroot-bin/qemu-img: the qemu-bundle folder).

toolroot_run_section=host-run

toolroot_run_fail() {
    echo "toolroot-run: $*" >&2
    exit 1
}

toolroot_run_physical() {
    toolroot_run_p=$1
    toolroot_run_hops=0
    while [ -L "$toolroot_run_p" ]; do
        toolroot_run_hops=$((toolroot_run_hops + 1))
        [ "$toolroot_run_hops" -le 40 ] || return 1
        toolroot_run_t=$(/usr/bin/readlink -- "$toolroot_run_p" && echo .) || return 1
        toolroot_run_t=${toolroot_run_t%?}; toolroot_run_t=${toolroot_run_t%?}
        case "$toolroot_run_t" in
            /*) toolroot_run_p=$toolroot_run_t ;;
            *) toolroot_run_p=${toolroot_run_p%/*}/$toolroot_run_t ;;
        esac
    done
    [ -e "$toolroot_run_p" ] || return 1
    if [ -d "$toolroot_run_p" ]; then
        (CDPATH= cd -P -- "$toolroot_run_p" && pwd -P)
    else
        case "$toolroot_run_p" in */*) ;; *) toolroot_run_p=./$toolroot_run_p ;; esac
        toolroot_run_d=$(CDPATH= cd -P -- "${toolroot_run_p%/*}/" && pwd -P && echo .) || return 1
        toolroot_run_d=${toolroot_run_d%?}; toolroot_run_d=${toolroot_run_d%?}
        printf '%s/%s\n' "${toolroot_run_d%/}" "${toolroot_run_p##*/}"
    fi
}

toolroot_run_inside() { # <path> <what> [-d|-f]
    toolroot_run_resolved=$(toolroot_run_physical "$1" && echo .) ||
        toolroot_run_fail "the selected tool root $WL_TOOLROOT_SELECTED has no $2 ($1): run sh tools/fetch-toolroot.sh"
    toolroot_run_resolved=${toolroot_run_resolved%?}; toolroot_run_resolved=${toolroot_run_resolved%?}
    case "$toolroot_run_resolved" in
        "$WL_TOOLROOT_SELECTED/$toolroot_run_section"/*) ;;
        *) toolroot_run_fail "the $2 $1 resolves to $toolroot_run_resolved, outside $WL_TOOLROOT_SELECTED/$toolroot_run_section: refused" ;;
    esac
    case "${3:-}" in
        -d) [ -d "$toolroot_run_resolved" ] || toolroot_run_fail "the $2 $toolroot_run_resolved is not a folder: refused" ;;
        -f) [ -f "$toolroot_run_resolved" ] || toolroot_run_fail "the $2 $toolroot_run_resolved is not a regular file: refused" ;;
    esac
    printf '%s\n' "$toolroot_run_resolved"
}

toolroot_run_listed() { # <package>: is it a line of the section's MANIFEST?
    [ -f "$WL_TOOLROOT_SELECTED/$toolroot_run_section/MANIFEST" ] || return 1
    while read -r toolroot_run_name _rest; do
        [ "$toolroot_run_name" != "$1" ] || return 0
    done < "$WL_TOOLROOT_SELECTED/$toolroot_run_section/MANIFEST"
    return 1
}

toolroot_run_require() { # <package>...: each listed in the section's MANIFEST, or fail
    for toolroot_run_pkg do
        toolroot_run_listed "$toolroot_run_pkg" ||
            toolroot_run_fail "the selected tool root $WL_TOOLROOT_SELECTED lists no $toolroot_run_pkg in $toolroot_run_section/MANIFEST: run sh tools/fetch-toolroot.sh"
    done
}

toolroot_run_prepare() { # <package> <program>
    case "$toolroot_run_section" in
        host-run|guest) ;;
        *) toolroot_run_fail "the section $toolroot_run_section is not host-run or guest: refused" ;;
    esac
    toolroot_run_root=$WL_TOOLROOT_SELECTED/$toolroot_run_section
    toolroot_run_require libc6 "$1"
    [ -z "${LD_PRELOAD:-}" ] || toolroot_run_fail "LD_PRELOAD is set ($LD_PRELOAD): it would load other files into the tool root's $2; refused"
    [ -z "${LD_AUDIT:-}" ] || toolroot_run_fail "LD_AUDIT is set: refused"
    toolroot_run_program=$(toolroot_run_inside "$toolroot_run_root/$2" "$1 program" -f && echo .) || exit 1
    toolroot_run_program=${toolroot_run_program%?}; toolroot_run_program=${toolroot_run_program%?}
    [ -x "$toolroot_run_program" ] || toolroot_run_fail "$toolroot_run_program is not a program"
    toolroot_run_loader=$(toolroot_run_inside "$toolroot_run_root/usr/lib64/ld-linux-x86-64.so.2" "Debian loader" -f && echo .) || exit 1
    toolroot_run_loader=${toolroot_run_loader%?}; toolroot_run_loader=${toolroot_run_loader%?}
    toolroot_run_libs=$(toolroot_run_inside "$toolroot_run_root/usr/lib/x86_64-linux-gnu" "library folder" -d && echo .) || exit 1
    toolroot_run_libs=${toolroot_run_libs%?}; toolroot_run_libs=${toolroot_run_libs%?}
    toolroot_run_rest=${TOOLROOT_RUN_LIBS:-}
    while [ -n "$toolroot_run_rest" ]; do
        toolroot_run_one=${toolroot_run_rest%%:*}
        case "$toolroot_run_rest" in *:*) toolroot_run_rest=${toolroot_run_rest#*:} ;; *) toolroot_run_rest= ;; esac
        [ -n "$toolroot_run_one" ] || continue
        toolroot_run_one=$(toolroot_run_inside "$toolroot_run_root/$toolroot_run_one" "library folder" -d && echo .) || exit 1
        toolroot_run_one=${toolroot_run_one%?}; toolroot_run_one=${toolroot_run_one%?}
        toolroot_run_libs=$toolroot_run_libs:$toolroot_run_one
    done
}

# Every library the loader would load lies inside the section, none is missing.
toolroot_run_closed() {
    toolroot_run_listing=$("$toolroot_run_loader" --inhibit-cache --library-path "$toolroot_run_libs" \
        --list "$toolroot_run_program" 2>&1) ||
        toolroot_run_fail "the Debian loader cannot load $toolroot_run_program from the section: $toolroot_run_listing"
    while read -r toolroot_run_lib toolroot_run_arrow toolroot_run_path _rest; do
        [ "$toolroot_run_arrow" = '=>' ] || continue
        case "$toolroot_run_path" in
            "$toolroot_run_root"/*) ;;
            *) toolroot_run_fail "$toolroot_run_program would load $toolroot_run_lib from $toolroot_run_path, outside $toolroot_run_root: refused (run sh tools/fetch-toolroot.sh; the section lacks it)" ;;
        esac
    done <<EOF
$toolroot_run_listing
EOF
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
    toolroot_run_closed
    # A Python of the section writes no __pycache__ into the tool root.
    PYTHONDONTWRITEBYTECODE=1
    export PYTHONDONTWRITEBYTECODE
    # UTC by rule: the section's C library reads no machine /etc/localtime or zone file.
    TZ=UTC0
    export TZ
    # No machine configuration by name (as toolroot_host_env): e2fsck, libblkid, mtools.
    E2FSCK_CONFIG=/dev/null BLKID_FILE=/dev/null BLKID_CONF=/dev/null MTOOLSRC=/dev/null
    [ ! -f "$WL_TOOLROOT_SELECTED/etc/mtools.conf" ] || [ -L "$WL_TOOLROOT_SELECTED/etc/mtools.conf" ] ||
        MTOOLSRC=$WL_TOOLROOT_SELECTED/etc/mtools.conf
    export E2FSCK_CONFIG BLKID_FILE BLKID_CONF MTOOLSRC
    if [ "${TOOLROOT_RUN_KEEP_DATA_ENV:-}" != 1 ]; then
        GCONV_PATH=$toolroot_run_root/usr/lib/x86_64-linux-gnu/gconv
        LOCPATH=$toolroot_run_root/usr/lib/locale
        export GCONV_PATH LOCPATH
    fi
    exec "$toolroot_run_loader" --inhibit-cache --library-path "$toolroot_run_libs" \
        --argv0 "$toolroot_run_argv0" "$toolroot_run_program" "$@"
}

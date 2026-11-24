# SPDX-License-Identifier: GPL-3.0-or-later
# Which tool root is selected: the one rule for
# scripts that need its programs (BusyBox, cc, gcc, and tools/toolroot-bin/).
# Sourced once WL is the repository root; not run.
#
# toolroot_select
#   Resolves WL_TOOLROOT as env.sh does (unset or empty: local/toolroot-debian, but the guest's own
#   system, /, in a Debian builder guest by tools/builder-guest.sh's test when the tree has it;
#   relative: under WL) and sets
#     WL_TOOLROOT_SELECTED  the selected tool root by physical path (links and '.' followed);
#                           fails when the selected root does not exist
#   A selected tool root that is not a folder: a line on stderr, status 1.
#   Every selected root supplies its own programs or the caller fails (toolroot_program).
# toolroot_program <path inside the tool root> <what>
#   Prints the selected tool root's file (the path as asked, so a multi-call program sees its
#   name), once it resolves PHYSICALLY (every link followed, by the machine's /usr/bin/readlink:
#   a caller's PATH may be a test's short list) inside the selected root and is an executable
#   regular file there; fails (one stderr line, status 1) otherwise: the fetcher's line when
#   it is not there, a refusal naming both paths when it resolves outside the root.
# toolroot_library <folder inside the tool root> <what>
#   Prints the PHYSICAL path of a folder of the selected tool root (a library folder a program
#   is run with), once it lies inside the root; fails as toolroot_program does.
# toolroot_machine_program <name> [folder to skip]
#   Prints the machine's <name> from PATH, as the PATH entry (not its link target), skipping
#   every candidate whose PHYSICAL path is in the given folder (a wrapper's own, also
#   through a link from elsewhere), in the selected tool root, or in any checkout's
#   tools/toolroot-bin.

# toolroot_in_builder_guest: tools/builder-guest.sh's test, run only when the tree has it and the
# payload's token is on the kernel command line (shell builtins up to there, as off a guest).
toolroot_in_builder_guest() {
    [ -f "$WL/tools/builder-guest.sh" ] || return 1
    read -r toolroot_cmdline < /proc/cmdline 2>/dev/null || return 1
    case " $toolroot_cmdline " in
        *" way.payload "* | *" way.payload="*) ;;
        *) return 1 ;;
    esac
    . "$WL/tools/builder-guest.sh"
    builder_guest_inside
}

toolroot_select() {
    toolroot_default_path="$WL/local/toolroot-debian"
    [ -n "${WL_TOOLROOT:-}" ] || ! toolroot_in_builder_guest || toolroot_default_path=/
    toolroot_path="${WL_TOOLROOT:-$toolroot_default_path}"
    case "$toolroot_path" in
        /*) ;;
        *) toolroot_path="$WL/$toolroot_path" ;;
    esac
    WL_TOOLROOT_SELECTED=$(cd "$toolroot_path" 2>/dev/null && pwd -P) || {
        echo "the selected tool root $toolroot_path is not a folder: run sh tools/fetch-toolroot.sh" >&2
        return 1
    }
    return 0
}

# toolroot_inside <path inside the tool root> <what>: sets toolroot_real to its physical path when
# it exists and lies inside the selected root; fails with the line otherwise.
toolroot_inside() {
    toolroot_real=$(/usr/bin/readlink -e -- "${WL_TOOLROOT_SELECTED%/}/$1" 2>/dev/null) || {
        echo "the selected tool root $WL_TOOLROOT_SELECTED has no $2 ($1): run sh tools/fetch-toolroot.sh" >&2
        return 1
    }
    case "$toolroot_real" in
        "${WL_TOOLROOT_SELECTED%/}"/*) return 0 ;;
    esac
    echo "the $2 ${WL_TOOLROOT_SELECTED%/}/$1 resolves to $toolroot_real, outside the selected tool root $WL_TOOLROOT_SELECTED: refused" >&2
    return 1
}

toolroot_program() {
    toolroot_inside "$1" "$2" || return 1
    if [ ! -f "$toolroot_real" ] || [ ! -x "$toolroot_real" ]; then
        echo "the $2 ${WL_TOOLROOT_SELECTED%/}/$1 is not an executable regular file ($toolroot_real): refused" >&2
        return 1
    fi
    printf '%s\n' "${WL_TOOLROOT_SELECTED%/}/$1"
}

toolroot_library() {
    toolroot_inside "$1" "$2" || return 1
    if [ ! -d "$toolroot_real" ]; then
        echo "the $2 ${WL_TOOLROOT_SELECTED%/}/$1 is not a folder ($toolroot_real): refused" >&2
        return 1
    fi
    printf '%s\n' "$toolroot_real"
}

toolroot_machine_program() {
    toolroot_skip=
    [ -z "${2:-}" ] || toolroot_skip=$(cd "$2" 2>/dev/null && pwd -P) || toolroot_skip=
    # Every PATH component in order, as the shell searches them: an empty one (leading,
    # trailing or doubled colon) is the current folder. Split by hand: field splitting on ':'
    # drops a trailing empty field.
    toolroot_rest=$PATH:
    while [ -n "$toolroot_rest" ]; do
        toolroot_dir=${toolroot_rest%%:*}
        toolroot_rest=${toolroot_rest#*:}
        [ -n "$toolroot_dir" ] || toolroot_dir=.
        [ -f "$toolroot_dir/$1" ] && [ -x "$toolroot_dir/$1" ] || continue
        # Each candidate by physical path: one that is, or leads to, a file of the skipped
        # folder (the wrapper's own folder, also as the current folder or through a link from
        # another folder) is skipped.
        toolroot_real=$(readlink -f -- "$toolroot_dir/$1") || continue
        case "$toolroot_real" in "$WL_TOOLROOT_SELECTED"/*) continue ;; esac
        # No checkout's tools/toolroot-bin is the machine's (another checkout's wrapper, reached
        # through a PATH that selects the tool root, would lead back into a wrapper).
        case "$toolroot_real" in */tools/toolroot-bin/*) continue ;; esac
        if [ -n "$toolroot_skip" ]; then
            case "$toolroot_real" in "$toolroot_skip"/*) continue ;; esac
        fi
        # The PATH entry as found, not its target: a multi-call program picks its behaviour
        # from the name it is run by.
        printf '%s\n' "$toolroot_dir/$1"
        return 0
    done
    echo "no $1 in PATH" >&2
    return 1
}

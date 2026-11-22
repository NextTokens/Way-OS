# SPDX-License-Identifier: GPL-3.0-or-later
# Which tool root is selected, and whether it is the DEFAULT one: the one rule for every
# script that may fall back to a program of the development machine (BusyBox, cc, gcc,
# and what tools/toolroot-bin/ adds). Sourced once WL is the repository root; not run.
#
# toolroot_select
#   Resolves WL_TOOLROOT as env.sh does (unset or empty: local/toolroot; relative: under WL)
#   and sets
#     WL_TOOLROOT_SELECTED  the selected tool root by physical path (links and '.' followed);
#                           empty when the default is selected and does not exist
#     WL_TOOLROOT_DEFAULT   1 when WL_TOOLROOT is unset or empty, or names the same folder as
#                           local/toolroot by physical path; 0 for ANY other tool root,
#                           whatever its name
#   A selected tool root (WL_TOOLROOT set) that is not a folder: a line on stderr, status 1.
#   Only a default tool root may fall back to the machine's programs; any other supplies its
#   own or the caller fails (toolroot_program).
# toolroot_program <path inside the tool root> <what>
#   Prints the selected tool root's file; fails (stderr line naming the fetcher, status 1)
#   when it is not there. For a non-default tool root only.
# toolroot_machine_program <name> [folder to skip]
#   Prints the machine's <name> from PATH, as the PATH entry (not its link target), skipping
#   every candidate whose PHYSICAL path is in the given folder (a wrapper's own, also
#   through a link from elsewhere).

toolroot_select() {
    toolroot_default_path="$WL/local/toolroot"
    toolroot_path="${WL_TOOLROOT:-$toolroot_default_path}"
    case "$toolroot_path" in
        /*) ;;
        *) toolroot_path="$WL/$toolroot_path" ;;
    esac
    toolroot_default_physical=$(cd "$toolroot_default_path" 2>/dev/null && pwd -P) ||
        toolroot_default_physical=
    if [ -z "${WL_TOOLROOT:-}" ]; then
        WL_TOOLROOT_SELECTED=$(cd "$toolroot_path" 2>/dev/null && pwd -P) || WL_TOOLROOT_SELECTED=
        WL_TOOLROOT_DEFAULT=1
        return 0
    fi
    WL_TOOLROOT_SELECTED=$(cd "$toolroot_path" 2>/dev/null && pwd -P) || {
        echo "the selected tool root $toolroot_path is not a folder: run sh tools/fetch-toolroot.sh" >&2
        return 1
    }
    WL_TOOLROOT_DEFAULT=0
    if [ -n "$toolroot_default_physical" ] && [ "$WL_TOOLROOT_SELECTED" = "$toolroot_default_physical" ]; then
        WL_TOOLROOT_DEFAULT=1
    fi
    return 0
}

toolroot_program() {
    if [ -f "$WL_TOOLROOT_SELECTED/$1" ] && [ -x "$WL_TOOLROOT_SELECTED/$1" ]; then
        printf '%s\n' "$WL_TOOLROOT_SELECTED/$1"
        return 0
    fi
    echo "the selected tool root $WL_TOOLROOT_SELECTED has no $2 ($1): run sh tools/fetch-toolroot.sh" >&2
    return 1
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
